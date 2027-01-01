# SPDX-License-Identifier: Apache-2.0
# Copyright © 2026 Norvitex OÜ (AltaStor.com)

"""How this server reaches a hypervisor: by itself, or through a device in the hypervisor's network.

A server on the internet does not reach an ESXi host, a Hyper-V host or a Proxmox VE node behind a customer's router. A
Windows agent there does (services/agent_tunnel), and this server has a proxy for each agent that leads into its
network. Everything that connects to a hypervisor is given the inventory's route, and keeps the hypervisor's own name
or address, so that certificates, messages and what the hypervisor itself is told stay as they are without a device.
"""

from __future__ import annotations

import os
import socket
import time
from dataclasses import dataclass
from typing import Any, Mapping

# In the metadata of an inventory, as in that of a repository: the device this server goes through
DEVICE = "via_agent_id"
# The proxy LibreVDDK connects through
PROXY_VARIABLE = "OPENVIX_PROXY"
MAX_ANSWER_BYTES = 8192


class RouteError(ConnectionError):
    """The device did not reach the address; says why, as the device does."""


@dataclass(frozen=True)
class LanRoute:
    agent_id: str

    def proxy(self) -> tuple[str, int]:
        """The HTTP proxy that leads into the device's network."""
        from python.srv.services import agent_tunnel

        return agent_tunnel.LOOPBACK, agent_tunnel.proxy_port(self.agent_id)

    def proxy_url(self) -> str:
        host, port = self.proxy()
        return f"http://{host}:{port}"

    def device_name(self) -> str:
        from python.srv.services import agent_tunnel

        return agent_tunnel.agent_name(self.agent_id)


def route_of(metadata: Any) -> LanRoute | None:
    """The route of an inventory with this metadata; None when this server reaches it itself."""
    device = str(metadata.get(DEVICE) or "").strip() if isinstance(metadata, Mapping) else ""
    return LanRoute(device) if device else None


def node_options(metadata: Any) -> dict[str, LanRoute]:
    """The argument the platforms' nodes take for an inventory behind a device, and none for any other."""
    route = route_of(metadata)
    return {"route": route} if route is not None else {}


def tool_environment(environment: Mapping[str, str] | None, route: LanRoute | None) -> dict[str, str] | None:
    """The environment of a data mover (None for the service's own) that has to reach the inventory's hosts. LibreVDDK
    connects through the proxy that PROXY_VARIABLE names."""
    if route is None:
        return environment
    return {**(os.environ if environment is None else environment), PROXY_VARIABLE: route.proxy_url()}


def create_connection(address: tuple[str, int], timeout: float, route: LanRoute | None = None) -> socket.socket:
    """socket.create_connection, through the route's device when there is one."""
    if route is None:
        return socket.create_connection(address, timeout=timeout)
    deadline = time.monotonic() + timeout
    connection = socket.create_connection(route.proxy(), timeout=timeout)
    try:
        host, port = address
        target = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
        connection.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
        status = _answer(connection, deadline)
        if status[:1] != ["200"]:
            raise RouteError(" ".join(status[1:]) or f"{target} was not reached")
        connection.settimeout(timeout)
        return connection
    except BaseException:
        connection.close()
        raise


def _answer(connection: socket.socket, deadline: float) -> list[str]:
    """The words of the proxy's status line after the version. Read byte by byte up to the end of the head: what follows
    is the other end's, such as the greeting of an SSH server."""
    head = b""
    while not head.endswith(b"\r\n\r\n"):
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("timed out")
        connection.settimeout(left)
        byte = connection.recv(1)
        if not byte or len(head) > MAX_ANSWER_BYTES:
            raise RouteError("The tunnel to the device's network ended")
        head += byte
    return head.split(b"\r\n", 1)[0].decode("utf-8", "replace").split()[1:]
