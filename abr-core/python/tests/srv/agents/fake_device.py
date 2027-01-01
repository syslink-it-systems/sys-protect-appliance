# SPDX-License-Identifier: Apache-2.0
# Copyright © 2026 Norvitex OÜ (AltaStor.com)

"""A device for tests: it speaks an agent's channel and tunnels to a real server, and connects to addresses that stand
for a network the server is not in."""

from __future__ import annotations

import asyncio
import contextlib
import json
import socket
import socketserver
import threading
import time
from typing import Any, Callable

import uvicorn
from websockets.exceptions import ConnectionClosed
from websockets.sync.client import connect

from python.srv.services import agent_tunnel, repository_mounts


class RunningServer:
    """The server's app on a port of this machine, with a real event loop and real WebSockets."""

    def __init__(self, app: Any) -> None:
        self.socket = socket.create_server(("127.0.0.1", 0))
        self.port = self.socket.getsockname()[1]
        # The test's client has started the app already
        config = uvicorn.Config(app, log_level="warning", lifespan="off", ws_ping_interval=None, ws_per_message_deflate=False)
        self.server = uvicorn.Server(config)
        self.thread = threading.Thread(target=lambda: asyncio.run(self._serve()), daemon=True)

    async def _serve(self) -> None:
        agent_tunnel.start(asyncio.get_running_loop())
        agent_tunnel.on_connect(repository_mounts.mount_through)
        await self.server.serve(sockets=[self.socket])
        await agent_tunnel.stop()

    def __enter__(self) -> "RunningServer":
        self.thread.start()
        deadline = time.monotonic() + 30
        while not self.server.started:
            if time.monotonic() > deadline or not self.thread.is_alive():
                raise AssertionError("the server did not start")
            time.sleep(0.02)
        return self

    def __exit__(self, *_: Any) -> None:
        self.server.should_exit = True
        self.thread.join(30)
        self.socket.close()


class _Echo(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        with contextlib.suppress(OSError):
            while data := self.request.recv(65536):
                self.request.sendall(data)


class EchoServer(socketserver.ThreadingTCPServer):
    """The file server in the device's network: it answers with what it is sent."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), _Echo)
        self.port = self.server_address[1]
        threading.Thread(target=self.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()


class FakeDevice:
    """network: what (host, port) of the device's network leads to, as a port of this machine."""

    def __init__(self, port: int, agent: dict[str, Any], network: dict[tuple[str, int], int]) -> None:
        self.url = f"ws://127.0.0.1:{port}/agent/v1"
        self.agent = agent
        self.network = network
        self.answers: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] = {}
        self.requests: list[dict[str, Any]] = []
        self.ready = threading.Event()
        self.closed = threading.Event()
        self.socket: Any = None

    def hello(self, **more: Any) -> str:
        return json.dumps({"agent_id": self.agent["agent_id"], "agent_key": self.agent["agent_key"], **more})

    def __enter__(self) -> "FakeDevice":
        self.closed.clear()
        self.socket = connect(f"{self.url}/channel", compression=None, proxy=None).__enter__()
        self.socket.send(self.hello())
        threading.Thread(target=self._serve, daemon=True).start()
        if not self.ready.wait(10):
            raise AssertionError("the server did not take the channel")
        return self

    def __exit__(self, *_: Any) -> None:
        self.socket.close()
        self.closed.wait(10)
        self.ready.clear()

    def _serve(self) -> None:
        with contextlib.suppress(ConnectionClosed, OSError):
            for text in self.socket:
                message = json.loads(text)
                if message["op"] == "ready":
                    self.ready.set()
                elif message["op"] != "ping":
                    self.requests.append(message)
                    threading.Thread(target=self._answer, args=(message,), daemon=True).start()
        self.closed.set()

    def _answer(self, message: dict[str, Any]) -> None:
        if message["op"] == "connect":
            self._connect(message)
            return
        answer = self.answers.get(message["op"], lambda _message: {"ok": False, "code": "invalid", "message": "unknown request"})
        with contextlib.suppress(ConnectionClosed):
            self.socket.send(json.dumps({"id": message["id"], **answer(message)}))

    def _connect(self, message: dict[str, Any]) -> None:
        port = self.network.get((message["host"], message["port"]))
        if port is None:
            refusal = {"id": message["id"], "ok": False, "code": "unreachable", "message": "the network path was not found"}
            self.socket.send(json.dumps(refusal))
            return
        peer = socket.create_connection(("127.0.0.1", port))
        self.socket.send(json.dumps({"id": message["id"], "ok": True}))
        tunnel = connect(f"{self.url}/tunnel", compression=None, max_size=None, proxy=None).__enter__()
        tunnel.send(self.hello(stream=message["id"]))

        def up() -> None:
            with contextlib.suppress(OSError, ConnectionClosed):
                while data := peer.recv(65536):
                    tunnel.send(data)
            with contextlib.suppress(Exception):
                tunnel.close()

        threading.Thread(target=up, daemon=True).start()
        with contextlib.suppress(OSError, ConnectionClosed):
            for data in tunnel:
                peer.sendall(data)
        with contextlib.suppress(OSError):
            peer.shutdown(socket.SHUT_RDWR)
        peer.close()
