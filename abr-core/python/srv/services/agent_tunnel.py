# SPDX-License-Identifier: Apache-2.0
# Copyright © 2026 Norvitex OÜ (AltaStor.com)

"""The local network behind a Windows agent, for a server that is not in it.

A server on the internet reaches neither a NAS nor anything else behind a customer's router. An agent in that network
does, and it can always reach the server. So every agent (1.5.0 or later) keeps a channel open, a WebSocket it opens
itself to the server's one HTTPS port:

- /agent/v1/channel carries this server's requests to the agent and the answers, one JSON object a message: list the
  computers, shares and folders the agent sees, make a folder, connect to an address.
- /agent/v1/tunnel is opened by the agent once for each connection the server asked for. Its binary messages are the
  bytes of a TCP connection the agent made in its network.

local_port() ties the two together: it gives a port of 127.0.0.1 that leads to an address in an agent's network, for
whatever speaks TCP, like the kernel's SMB client. proxy_port() gives one with an HTTP proxy, for clients that take a
proxy and need the address's own name. The port stays the same while the server runs, also while the
agent is away: connections to it are then closed at once, and work again when the agent is back.

Everything here runs in the server's event loop; the functions for the rest of the server are called from its threads.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Coroutine
from urllib.parse import urlsplit
from uuid import uuid4

from starlette.websockets import WebSocket, WebSocketDisconnect, WebSocketState

from python.srv.services.api_errors import ApiError, api_error
from python.srv.services.machine_platform import WINDOWS, platform_of

logger = logging.getLogger(__name__)

# The first agent that opens a channel
CHANNEL_AGENT_VERSION = "1.5.0"
LOOPBACK = "127.0.0.1"
HELLO_SECONDS = 15.0
# A message at least this often lets the agent tell a channel that is gone, and keeps routers from forgetting it
PING_SECONDS = 25.0
CONNECT_SECONDS = 25.0
REQUEST_SECONDS = 60.0
CHUNK_BYTES = 64 * 1024
MAX_MESSAGE_BYTES = 4 * 1024 * 1024
# How long a tunnel may wait for the other end to take what is left when one end has closed
DRAIN_SECONDS = 30.0
# A channel that ended less than this ago is taken for an interruption, and waited for this long
BRIEF_SECONDS = 120.0
RECONNECT_SECONDS = 45.0
CLOSE_UNAUTHORIZED = 4401
CLOSE_REPLACED = 4409


# What a tunnel ends with when one of its ends has gone, or speaks no HTTP to the proxy
ENDS_OF_A_TUNNEL = (OSError, WebSocketDisconnect, RuntimeError, ValueError, asyncio.LimitOverrunError)


class AgentRequestError(RuntimeError):
    """The agent's refusal of a request: its code and message."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(eq=False)
class Channel:
    agent_id: str
    socket: WebSocket
    requests: dict[str, asyncio.Future] = field(default_factory=dict)
    sending: asyncio.Lock = field(default_factory=asyncio.Lock)

    async def send(self, message: dict[str, Any]) -> None:
        async with self.sending:
            await self.socket.send_text(json.dumps(message, ensure_ascii=False))


@dataclass(eq=False)
class Listener:
    agent_id: str
    host: str
    port: int
    local_port: int
    server: asyncio.Server


_LOCK = threading.Lock()
_LOOP: asyncio.AbstractEventLoop | None = None
_CHANNELS: dict[str, Channel] = {}
# Connections the agent was asked for, by stream ID, until it opens their tunnel
_STREAMS: dict[str, tuple[str, asyncio.Future]] = {}
_LISTENERS: dict[tuple[str, str, int], Listener] = {}
# When the agents' channels ended and this server started, on the monotonic clock
_LEFT: dict[str, float] = {}
_STARTED = -1e9
# Told with the agent's ID, in a thread of its own, whenever an agent's channel opened
_ON_CONNECT: list[Callable[[str], None]] = []


def _no_agents(*_: Any) -> Any:
    raise api_error(401, "agent_unauthorized", "This server knows no agents yet.")


# The agents' records by ID, and the check of an agent's key (know_agents)
_FIND_AGENT: Callable[[str], dict[str, Any] | None] = lambda _agent_id: None
_AUTHENTICATE: Callable[[Any, Any], dict[str, Any]] = _no_agents


def on_connect(callback: Callable[[str], None]) -> None:
    if callback not in _ON_CONNECT:
        _ON_CONNECT.append(callback)


def start(loop: asyncio.AbstractEventLoop) -> None:
    """Remember the server's event loop, which everything here runs in."""
    global _LOOP, _STARTED
    with _LOCK:
        _LOOP = loop
        _STARTED = time.monotonic()


async def stop() -> None:
    global _LOOP
    with _LOCK:
        _LOOP = None
        listeners = list(_LISTENERS.values())
        _LISTENERS.clear()
        _CHANNELS.clear()
    for listener in listeners:
        listener.server.close()


def _call(coroutine: Any, seconds: float) -> Any:
    """Run a coroutine in the server's loop and wait for it, from another thread."""
    loop = _LOOP
    if loop is None or loop.is_closed():
        coroutine.close()
        raise api_error(503, "agent_channel_unavailable", "The server is starting or stopping; try again in a moment.")
    future = asyncio.run_coroutine_threadsafe(coroutine, loop)
    try:
        return future.result(timeout=seconds)
    except TimeoutError:
        future.cancel()
        raise


# ------------------------------------------------------------------ devices --


def know_agents(
    find: Callable[[str], dict[str, Any] | None], authenticate: Callable[[Any, Any], dict[str, Any]]
) -> None:
    """Called by the service that keeps the agents, which this module does not import: what stores and mounts
    repositories uses this module, and that service uses them."""
    global _FIND_AGENT, _AUTHENTICATE
    _FIND_AGENT, _AUTHENTICATE = find, authenticate


def agent_name(agent_id: str) -> str:
    return str((_FIND_AGENT(agent_id) or {}).get("hostname") or agent_id)


def network_device(agent_id: Any) -> str:
    """The ID of an agent a request names as the device into a network; refused when there is none or it is too old."""
    device = str(agent_id or "").strip()
    record = _FIND_AGENT(device)
    if record is None:
        raise api_error(404, "agent_not_found", f"Agent {device} not found.", id=device)
    if not supports_channel(record):
        raise api_error(422, "device_too_old", offline_message(device), agent_id=device)
    return device


def is_connected(agent_id: str) -> bool:
    return agent_id in _CHANNELS


def device_view(agent_id: str) -> dict[str, Any]:
    """A device as the records of what this server reaches through it show it."""
    return {"id": agent_id, "name": agent_name(agent_id), "connected": is_connected(agent_id)}


def offline_message(agent_id: str) -> str:
    record = _FIND_AGENT(agent_id)
    if not isinstance(record, dict):
        return "The device that reaches this network is no longer in the inventory; choose another one"
    name = agent_name(agent_id)
    if not supports_channel(record):
        return (
            f"The agent on {name} is version {record.get('agent_version') or 'unknown'}; reaching the network of a device "
            f"needs {CHANNEL_AGENT_VERSION} or later. Install the current agent over it"
        )
    return (
        f"The device {name}, through which this server reaches the network, is not connected: it is off, asleep or "
        "without internet"
    )


def version_tuple(text: Any) -> tuple[int, ...]:
    numbers: list[int] = []
    for part in str(text or "").split("."):
        digits = part[: len(part) - len(part.lstrip("0123456789"))]
        if not digits:
            break
        numbers.append(int(digits))
    return tuple(numbers)


def supports_channel(record: dict[str, Any]) -> bool:
    if platform_of(record) != WINDOWS:
        return False
    return version_tuple(record.get("agent_version")) >= version_tuple(CHANNEL_AGENT_VERSION)


def require_connected(agent_id: str) -> None:
    if not is_connected(agent_id):
        raise api_error(409, "device_offline", offline_message(agent_id), agent_id=agent_id)


def wait_connected(agent_id: str, seconds: float, *, step: float = 1.0, on_wait: Callable[[], None] | None = None) -> bool:
    """Wait until the device is connected. on_wait is called at each step and may raise to end the wait."""
    deadline = time.monotonic() + seconds
    while not is_connected(agent_id):
        if time.monotonic() >= deadline:
            return False
        if on_wait is not None:
            on_wait()
        time.sleep(step)
    return True


def _is_brief(agent_id: str) -> bool:
    return time.monotonic() - max(_LEFT.get(agent_id, 0.0), _STARTED) < BRIEF_SECONDS


def wait_if_brief(agent_id: str) -> None:
    """Give a device that was connected a moment ago, or a server that has just started, the time to connect again."""
    if not is_connected(agent_id) and _is_brief(agent_id):
        wait_connected(agent_id, RECONNECT_SECONDS)


# ----------------------------------------------------------------- requests --


async def _ask(agent_id: str, message: dict[str, Any], seconds: float) -> dict[str, Any]:
    channel = _CHANNELS.get(agent_id)
    if channel is None:
        raise api_error(409, "device_offline", offline_message(agent_id), agent_id=agent_id)
    request_id = str(message.get("id") or uuid4())
    answer: asyncio.Future = asyncio.get_running_loop().create_future()
    channel.requests[request_id] = answer
    try:
        await channel.send({**message, "id": request_id})
        return await asyncio.wait_for(answer, seconds)
    except TimeoutError:
        raise api_error(
            504, "device_timeout", f"The device {agent_name(agent_id)} did not answer within {seconds:.0f} seconds.",
            agent_id=agent_id,
        ) from None
    except (WebSocketDisconnect, RuntimeError) as exc:
        if isinstance(exc, AgentRequestError):
            raise
        raise api_error(409, "device_offline", offline_message(agent_id), agent_id=agent_id) from None
    finally:
        channel.requests.pop(request_id, None)


def request(agent_id: str, operation: str, *, seconds: float = REQUEST_SECONDS, **arguments: Any) -> dict[str, Any]:
    """Have an agent do something in its network and answer. Raises ApiError when it is away, AgentRequestError when it
    refuses."""
    return _call(_ask(agent_id, {**arguments, "op": operation}, seconds), seconds + 10)


# ------------------------------------------------------------------ tunnels --


async def _connect(agent_id: str, host: str, port: int) -> tuple[WebSocket, asyncio.Future]:
    """Have the agent connect to an address in its network; the tunnel it opened, and the future that ends it."""
    stream_id = str(uuid4())
    opened: asyncio.Future = asyncio.get_running_loop().create_future()
    _STREAMS[stream_id] = (agent_id, opened)
    try:
        await _ask(agent_id, {"op": "connect", "id": stream_id, "host": host, "port": port}, CONNECT_SECONDS)
        return await asyncio.wait_for(opened, CONNECT_SECONDS)
    except TimeoutError:
        raise api_error(504, "device_timeout", f"The device {agent_name(agent_id)} opened no tunnel.") from None
    finally:
        _STREAMS.pop(stream_id, None)


async def _to_agent(reader: asyncio.StreamReader, socket: WebSocket) -> None:
    while data := await reader.read(CHUNK_BYTES):
        await socket.send_bytes(data)


async def _from_agent(socket: WebSocket, writer: asyncio.StreamWriter) -> None:
    while True:
        message = await socket.receive()
        if message["type"] == "websocket.disconnect":
            return
        if data := message.get("bytes"):
            writer.write(data)
            await writer.drain()


async def _pump(to_agent: Coroutine[Any, Any, None], from_agent: Coroutine[Any, Any, None]) -> None:
    """Carry bytes both ways until either end closes."""
    up = asyncio.create_task(to_agent)
    down = asyncio.create_task(from_agent)
    try:
        await asyncio.wait({up, down}, return_when=asyncio.FIRST_COMPLETED)
    finally:
        for task in (up, down):
            task.cancel()
        for result in await asyncio.gather(up, down, return_exceptions=True):
            if isinstance(result, Exception) and not isinstance(result, ENDS_OF_A_TUNNEL):
                logger.warning("A tunnel to a device's network ended with %r", result)


async def _close_writer(writer: asyncio.StreamWriter) -> None:
    with contextlib.suppress(OSError, TimeoutError):
        if writer.can_write_eof():
            writer.write_eof()
        writer.close()
        await asyncio.wait_for(writer.wait_closed(), DRAIN_SECONDS)


async def _serve_connection(
    agent_id: str, host: str, port: int, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
) -> None:
    ended: asyncio.Future | None = None
    try:
        socket, ended = await _connect(agent_id, host, port)
        await _pump(_to_agent(reader, socket), _from_agent(socket, writer))
    except (ApiError, AgentRequestError) as exc:
        logger.info("%s:%s in the network of %s was not reached: %s", host, port, agent_name(agent_id),
                    exc.message if isinstance(exc, ApiError) else exc)
    finally:
        await _close_writer(writer)
        if ended is not None and not ended.done():
            ended.set_result(None)


async def _listen(
    key: tuple[str, str, int],
    accepted: Callable[[asyncio.StreamReader, asyncio.StreamWriter], Awaitable[None]],
    preferred: int | None,
) -> int:
    existing = _LISTENERS.get(key)
    if existing is not None:
        return existing.local_port

    try:
        server = await asyncio.start_server(accepted, LOOPBACK, preferred or 0)
    except OSError:
        if not preferred:
            raise
        server = await asyncio.start_server(accepted, LOOPBACK, 0)
    if key in _LISTENERS:  # another caller was faster while this one waited
        server.close()
        return _LISTENERS[key].local_port
    local = int(server.sockets[0].getsockname()[1])
    _LISTENERS[key] = Listener(*key, local, server)
    return local


async def _listen_for(agent_id: str, host: str, port: int, preferred: int | None) -> int:
    async def accepted(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await _serve_connection(agent_id, host, port, reader, writer)

    return await _listen((agent_id, host.lower(), port), accepted, preferred)


def local_port(agent_id: str, host: str, port: int, *, preferred: int | None = None) -> int:
    """The port of 127.0.0.1 that leads to host:port in the agent's network: preferred, when it is free, for one that
    is to stay the same over a restart of the server."""
    return _call(_listen_for(agent_id, host, int(port), preferred), 30)


# -------------------------------------------------------------------- proxy --


async def _head(reader: asyncio.StreamReader) -> tuple[str, str, str, list[bytes]] | None:
    """The method, target, version and header lines of an HTTP request; None when the client has gone."""
    try:
        head = await reader.readuntil(b"\r\n\r\n")
    except asyncio.IncompleteReadError:
        return None
    request, *headers = head[:-4].split(b"\r\n")
    method, target, version = request.decode("ascii").split(" ")
    return method, target, version, headers


def _host_and_port(target: str, default: int | None = None) -> tuple[str, int]:
    parts = urlsplit(target if "://" in target else f"//{target}")
    port = parts.port or default
    if not parts.hostname or not port:
        raise ValueError(f"{target} names no host and port")
    return parts.hostname, port


async def _refuse(writer: asyncio.StreamWriter, status: int, reason: str) -> None:
    # The reason in the status line, which is what clients quote
    line = " ".join(str(reason).split())[:500].encode("latin-1", "replace")
    writer.write(b"HTTP/1.1 %d %s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n" % (status, line))
    await writer.drain()


async def _forward_requests(
    first: tuple[str, str, str, list[bytes]], reader: asyncio.StreamReader, socket: WebSocket
) -> None:
    """Carry the requests of a client that speaks plain HTTP to the proxy (WinRM on port 5985), naming only the path as
    the server behind it expects."""
    request: tuple[str, str, str, list[bytes]] | None = first
    while request is not None:
        method, target, version, headers = request
        parts = urlsplit(target)
        path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        kept = [line for line in headers if not line.lower().startswith(b"proxy-")]
        await socket.send_bytes(b"\r\n".join([f"{method} {path} {version}".encode("ascii"), *kept]) + b"\r\n\r\n")
        lengths = [int(line.split(b":", 1)[1]) for line in kept if line.lower().startswith(b"content-length:")]
        left = lengths[0] if lengths else 0
        while left > 0:
            data = await reader.read(min(CHUNK_BYTES, left))
            if not data:
                return
            await socket.send_bytes(data)
            left -= len(data)
        request = await _head(reader)


async def _serve_proxy(agent_id: str, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    """One connection to an agent's proxy: CONNECT, or requests in plain HTTP to one server."""
    ended: asyncio.Future | None = None
    try:
        try:
            async with asyncio.timeout(HELLO_SECONDS):
                request = await _head(reader)
            if request is None:
                return
            connects = request[0].upper() == "CONNECT"
            if not connects and not request[1].lower().startswith("http://"):
                raise ValueError("the proxy takes CONNECT and http:// addresses")
            host, port = _host_and_port(request[1], None if connects else 80)
        except (ValueError, asyncio.LimitOverrunError, TimeoutError) as exc:
            await _refuse(writer, 400, f"Bad request: {exc}")
            return
        try:
            await _back_from_interruption(agent_id)
            socket, ended = await _connect(agent_id, host, port)
        except (ApiError, AgentRequestError) as exc:
            reason = exc.message if isinstance(exc, ApiError) else f"{agent_name(agent_id)}: {exc}"
            logger.info("%s:%s in the network of %s was not reached: %s", host, port, agent_name(agent_id), reason)
            await _refuse(writer, 502, reason)
            return
        if connects:
            writer.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
            await writer.drain()
            await _pump(_to_agent(reader, socket), _from_agent(socket, writer))
        else:
            await _pump(_forward_requests(request, reader, socket), _from_agent(socket, writer))
    except OSError:
        pass  # the client has gone
    finally:
        await _close_writer(writer)
        if ended is not None and not ended.done():
            ended.set_result(None)


async def _back_from_interruption(agent_id: str) -> None:
    """Give a device whose channel ended a moment ago the time to open it again."""
    deadline = time.monotonic() + RECONNECT_SECONDS
    while not is_connected(agent_id) and _is_brief(agent_id) and time.monotonic() < deadline:
        await asyncio.sleep(0.5)


async def _listen_as_proxy(agent_id: str) -> int:
    key = (agent_id, "", 0)

    async def accepted(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await _serve_proxy(agent_id, reader, writer)

    return await _listen(key, accepted, None)


def proxy_port(agent_id: str) -> int:
    """The port of 127.0.0.1 with an HTTP proxy into the agent's network, for whatever takes a proxy: it reaches any
    address there under its own name, which certificates and sign-ins go by."""
    return _call(_listen_as_proxy(agent_id), 30)


async def _reach(agent_id: str, host: str, port: int) -> None:
    _socket, ended = await _connect(agent_id, host, port)
    ended.set_result(None)


def reach(agent_id: str, host: str, port: int) -> None:
    """Prove that an address in the agent's network answers. Raises AgentRequestError with the reason when not."""
    _call(_reach(agent_id, host, port), 2 * CONNECT_SECONDS + 10)


async def _disconnect(agent_id: str) -> None:
    channel = _CHANNELS.pop(agent_id, None)
    for key in [key for key in _LISTENERS if key[0] == agent_id]:
        _LISTENERS.pop(key).server.close()
    if channel is not None:
        with contextlib.suppress(RuntimeError, WebSocketDisconnect):
            await channel.socket.close(CLOSE_UNAUTHORIZED, "The agent was removed")


def disconnect(agent_id: str) -> None:
    """End everything that goes through an agent, which was removed."""
    if _LOOP is not None:
        _call(_disconnect(agent_id), 30)


# ---------------------------------------------------------- the agent's side --


async def _hello(socket: WebSocket) -> dict[str, Any] | None:
    """The first message of a connection, with the agent's ID and key; None when it is not that."""
    from starlette.concurrency import run_in_threadpool

    try:
        text = await asyncio.wait_for(socket.receive_text(), HELLO_SECONDS)
        hello = json.loads(text)
        if not isinstance(hello, dict):
            raise ValueError("not an object")
        record = await run_in_threadpool(_AUTHENTICATE, hello.get("agent_id"), hello.get("agent_key"))
    except (TimeoutError, ValueError, KeyError, ApiError):
        with contextlib.suppress(RuntimeError, WebSocketDisconnect):
            await socket.close(CLOSE_UNAUTHORIZED, "Unknown agent or wrong agent key")
        return None
    except WebSocketDisconnect:
        return None
    return {**hello, "agent_id": record["id"]}


def _notify_connected(agent_id: str) -> None:
    for callback in list(_ON_CONNECT):
        try:
            callback(agent_id)
        except Exception:  # noqa: BLE001 - one listener's failure must not keep the others from hearing of it
            logger.exception("What waited for the device %s failed", agent_name(agent_id))


async def _keep_alive(channel: Channel) -> None:
    while True:
        await asyncio.sleep(PING_SECONDS)
        await channel.send({"op": "ping"})


async def serve_channel(socket: WebSocket) -> None:
    await socket.accept()
    hello = await _hello(socket)
    if hello is None:
        return
    channel = Channel(hello["agent_id"], socket)
    previous = _CHANNELS.get(channel.agent_id)
    _CHANNELS[channel.agent_id] = channel
    if previous is not None:
        # The agent came back before its old connection was noticed to be gone
        with contextlib.suppress(Exception):
            await previous.socket.close(CLOSE_REPLACED, "The agent opened another channel")
    logger.info("The device %s is connected", agent_name(channel.agent_id))
    keep_alive = asyncio.create_task(_keep_alive(channel))
    try:
        await channel.send({"op": "ready"})
        threading.Thread(target=_notify_connected, args=(channel.agent_id,), name="device-connected", daemon=True).start()
        while True:
            _take_answer(channel, await socket.receive_text())
    except (WebSocketDisconnect, RuntimeError, KeyError):
        pass
    finally:
        keep_alive.cancel()
        with contextlib.suppress(asyncio.CancelledError, Exception):
            await keep_alive
        if _CHANNELS.get(channel.agent_id) is channel:
            del _CHANNELS[channel.agent_id]
            _LEFT[channel.agent_id] = time.monotonic()
            logger.info("The device %s is no longer connected", agent_name(channel.agent_id))
        for answer in channel.requests.values():
            if not answer.done():
                answer.set_exception(WebSocketDisconnect(1006))


def _take_answer(channel: Channel, text: str) -> None:
    try:
        message = json.loads(text)
    except ValueError:
        return
    if not isinstance(message, dict):
        return
    answer = channel.requests.get(str(message.get("id") or ""))
    if answer is None or answer.done():
        return
    if message.get("ok") is True:
        answer.set_result(message)
    else:
        answer.set_exception(
            AgentRequestError(str(message.get("code") or "failed")[:64], str(message.get("message") or "no reason")[:1000])
        )


async def serve_tunnel(socket: WebSocket) -> None:
    await socket.accept()
    hello = await _hello(socket)
    if hello is None:
        return
    agent_id, opened = _STREAMS.get(str(hello.get("stream") or ""), ("", None))
    if opened is None or opened.done() or agent_id != hello["agent_id"]:
        await socket.close(CLOSE_UNAUTHORIZED, "No such connection is waited for")
        return
    ended: asyncio.Future = asyncio.get_running_loop().create_future()
    opened.set_result((socket, ended))
    # The connection that asked for the tunnel uses the socket; this keeps it open until that is done
    await ended
    if socket.application_state is WebSocketState.CONNECTED and socket.client_state is WebSocketState.CONNECTED:
        with contextlib.suppress(RuntimeError, WebSocketDisconnect):
            await socket.close()
