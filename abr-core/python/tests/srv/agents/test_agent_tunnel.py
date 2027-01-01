# SPDX-License-Identifier: Apache-2.0
# Copyright © 2026 Norvitex OÜ (AltaStor.com)

"""The way into a device's network: the agent's channel, tunnels through it, and looking around there. The server runs
for real, on a port of this machine, and a device made for the test connects to it."""

from __future__ import annotations

import hashlib
import json
import os
import socket
import threading
import time
from unittest.mock import patch

from websockets.exceptions import ConnectionClosed
from websockets.sync.client import connect

from python.srv.backup_server import app
from python.srv.core.mongo_db_wrapper import AGENT_TOKENS, AGENTS, REPOSITORIES
from python.srv.services import agent_tunnel, rbac
from python.srv.services.api_errors import ApiError
from python.tests.srv.rbac.rbac_case import RbacApiCase

from .fake_device import EchoServer, FakeDevice, RunningServer
from .test_agents_api import MACHINE


class DeviceCase(RbacApiCase):
    def setUp(self) -> None:
        super().setUp()
        for table in (AGENTS, AGENT_TOKENS):
            table.clear()
            self.addCleanup(table.clear)
        self.agent = self.register("FS01")
        self.agent_id = self.agent["agent_id"]
        self.server = self.enterContext(RunningServer(app))
        self.enterContext(patch.object(agent_tunnel, "RECONNECT_SECONDS", 0.2))
        self.nas = EchoServer()
        self.addCleanup(self.nas.server_close)
        self.addCleanup(self.nas.shutdown)

    def register(self, hostname: str, version: str = "1.5.0") -> dict:
        token = self.client.post(
            "/api/v1/agents/registration-tokens", json={}, headers=self.headers(rbac.ADMINISTRATOR)
        ).json()["token"]
        machine = {**MACHINE, "hostname": hostname, "machine_id": f"id-{hostname}", "agent_version": version}
        response = self.client.post("/agent/v1/register", json={**machine, "token": token})
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()

    def device(self, agent: dict | None = None) -> FakeDevice:
        return FakeDevice(self.server.port, agent or self.agent, {("nas", 445): self.nas.port})

    def wait_for(self, condition, seconds: float = 10.0) -> None:
        deadline = time.monotonic() + seconds
        while not condition():
            self.assertLess(time.monotonic(), deadline, "timed out")
            time.sleep(0.02)

    def exchange(self, port: int, data: bytes) -> bytes:
        with socket.create_connection(("127.0.0.1", port), timeout=20) as connection:
            sender = threading.Thread(target=connection.sendall, args=(data,))
            sender.start()
            received = bytearray()
            while len(received) < len(data):
                part = connection.recv(65536)
                if not part:
                    break
                received += part
            sender.join()
        return bytes(received)


class ChannelTests(DeviceCase):
    def test_the_inventory_says_whether_a_device_is_connected(self) -> None:
        def shown() -> dict:
            [item] = self.client.get("/api/v1/agents", headers=self.headers(rbac.ADMINISTRATOR)).json()["items"]
            return item

        self.assertEqual((shown()["connected"], shown()["reaches_network"]), (False, True))
        with self.device():
            self.assertTrue(shown()["connected"])
        self.wait_for(lambda: not shown()["connected"])

    def test_a_wrong_key_is_turned_away(self) -> None:
        for path in ("channel", "tunnel"):
            for first in (json.dumps({"agent_id": self.agent_id, "agent_key": "wrong", "stream": "x"}), "no json", "[]"):
                with self.subTest(path=path, first=first), connect(f"ws://127.0.0.1:{self.server.port}/agent/v1/{path}") as channel:
                    channel.send(first)
                    with self.assertRaises(ConnectionClosed) as caught:
                        channel.recv(timeout=10)
                    self.assertEqual(caught.exception.rcvd.code, agent_tunnel.CLOSE_UNAUTHORIZED)
        self.assertFalse(agent_tunnel.is_connected(self.agent_id))

    def test_a_tunnel_nobody_asked_for_is_turned_away(self) -> None:
        with connect(f"ws://127.0.0.1:{self.server.port}/agent/v1/tunnel") as tunnel:
            tunnel.send(self.device().hello(stream="made-up"))
            with self.assertRaises(ConnectionClosed) as caught:
                tunnel.recv(timeout=10)
        self.assertEqual(caught.exception.rcvd.code, agent_tunnel.CLOSE_UNAUTHORIZED)

    def test_a_device_that_connects_again_replaces_its_old_channel(self) -> None:
        with self.device() as first, self.device() as second:
            self.assertTrue(first.closed.wait(10))
            second.answers["browse"] = lambda _message: {"ok": True, "entries": []}
            self.assertEqual(agent_tunnel.request(self.agent_id, "browse")["entries"], [])

    def test_a_device_that_goes_away_ends_what_was_asked_of_it(self) -> None:
        with self.device() as device:
            device.answers["browse"] = lambda _message: device.socket.close() or {}
            with self.assertRaises(ApiError) as caught:
                agent_tunnel.request(self.agent_id, "browse", seconds=20)
        self.assertEqual(caught.exception.code, "device_offline")

    def test_a_removed_agent_is_disconnected(self) -> None:
        with self.device() as device:
            port = agent_tunnel.local_port(self.agent_id, "nas", 445)
            self.assertEqual(self.exchange(port, b"hello"), b"hello")
            response = self.client.delete(f"/api/v1/agents/{self.agent_id}", headers=self.headers(rbac.ADMINISTRATOR))
            self.assertEqual(response.status_code, 200, response.text)
            self.assertTrue(device.closed.wait(10))
            with self.assertRaises(OSError):
                socket.create_connection(("127.0.0.1", port), timeout=5)

    def test_an_agent_a_repository_goes_through_is_not_removed(self) -> None:
        REPOSITORIES["nas"] = {
            "id": "nas", "name": "NAS in the office", "type": "smb", "path": "/nowhere",
            "metadata": {"managed_mount": True, "server": "nas", "share": "b", "via_agent_id": self.agent_id},
        }
        self.addCleanup(REPOSITORIES.pop, "nas", None)
        response = self.client.delete(f"/api/v1/agents/{self.agent_id}", headers=self.headers(rbac.ADMINISTRATOR))
        self.assertEqual((response.status_code, response.json()["error"]["code"]), (409, "agent_in_use"), response.text)
        self.assertIn("NAS in the office", response.json()["error"]["message"])
        self.assertIn(self.agent_id, AGENTS)


class TunnelTests(DeviceCase):
    def test_bytes_go_through_whole_both_ways(self) -> None:
        with self.device():
            port = agent_tunnel.local_port(self.agent_id, "nas", 445)
            self.assertEqual(agent_tunnel.local_port(self.agent_id, "NAS", 445), port)
            data = os.urandom(12 * 1024 * 1024)
            received = self.exchange(port, data)
        self.assertEqual(hashlib.sha256(received).digest(), hashlib.sha256(data).digest())

    def test_several_connections_at_once_stay_apart(self) -> None:
        results: dict[int, bool] = {}
        with self.device():
            port = agent_tunnel.local_port(self.agent_id, "nas", 445)

            def one(number: int) -> None:
                data = bytes([number]) * 300_000
                results[number] = self.exchange(port, data) == data

            threads = [threading.Thread(target=one, args=(number,)) for number in range(8)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(30)
        self.assertEqual(results, dict.fromkeys(range(8), True))

    def test_the_port_works_again_when_the_device_is_back(self) -> None:
        with self.device():
            port = agent_tunnel.local_port(self.agent_id, "nas", 445)
            self.assertEqual(self.exchange(port, b"one"), b"one")
        self.wait_for(lambda: not agent_tunnel.is_connected(self.agent_id))
        self.assertEqual(self.exchange(port, b"two"), b"")
        with self.device():
            self.assertEqual(agent_tunnel.local_port(self.agent_id, "nas", 445), port)
            self.assertEqual(self.exchange(port, b"three"), b"three")

    def test_what_the_far_end_sends_before_it_closes_arrives(self) -> None:
        data = os.urandom(3_000_000)
        far = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(far.close)

        def serve() -> None:
            peer, _address = far.accept()
            with peer:
                peer.sendall(data)

        threading.Thread(target=serve, daemon=True).start()
        with self.device() as device:
            device.network[("web", 80)] = far.getsockname()[1]
            received = bytearray()
            with socket.create_connection(("127.0.0.1", agent_tunnel.local_port(self.agent_id, "web", 80)), timeout=20) as end:
                while part := end.recv(65536):
                    received += part
        self.assertEqual(len(received), len(data))
        self.assertEqual(bytes(received), data)

    def test_an_address_that_does_not_answer_says_why(self) -> None:
        with self.device():
            agent_tunnel.reach(self.agent_id, "nas", 445)
            with self.assertRaises(agent_tunnel.AgentRequestError) as caught:
                agent_tunnel.reach(self.agent_id, "elsewhere", 445)
            self.assertEqual(self.exchange(agent_tunnel.local_port(self.agent_id, "elsewhere", 445), b"x"), b"")
        self.assertIn("network path", str(caught.exception))

    def test_a_preferred_port_that_is_taken_gives_another(self) -> None:
        with socket.create_server(("127.0.0.1", 0)) as taken, self.device():
            port = agent_tunnel.local_port(self.agent_id, "nas", 445, preferred=taken.getsockname()[1])
            self.assertNotEqual(port, taken.getsockname()[1])
            self.assertEqual(self.exchange(port, b"hello"), b"hello")


class BrowseTests(DeviceCase):
    def browse(self, role: str = rbac.ADMINISTRATOR, where: str = "network", **body):
        return self.client.post(f"/api/v1/agents/{self.agent_id}/{where}", json=body, headers=self.headers(role))

    def test_the_network_of_a_device_is_listed(self) -> None:
        servers = [
            {"name": "NAS", "kind": "server", "path": "\\\\NAS", "address": "192.168.2.50", "surprise": 1},
            {"name": "backup", "kind": "server", "path": "\\\\192.168.2.9"},
            {"name": "bad", "kind": "printer", "path": "\\\\bad"},
            "nonsense",
        ]
        with self.device() as device:
            device.answers["browse"] = lambda _message: {"ok": True, "entries": servers}
            response = self.browse()
            self.assertEqual(response.status_code, 200, response.text)
            self.browse(path="//NAS/Backups/", username="CORP\\me", password="s3cret")
        entries = response.json()["entries"]
        self.assertEqual([entry["name"] for entry in entries], ["backup", "NAS"])
        self.assertEqual(entries[1]["address"], "192.168.2.50")
        self.assertEqual(device.requests[0]["path"], "")
        self.assertNotIn("password", device.requests[0])
        self.assertEqual(
            {key: device.requests[1][key] for key in ("path", "username", "password")},
            {"path": "\\\\NAS\\Backups", "username": "CORP\\me", "password": "s3cret"},
        )

    def test_a_refused_sign_in_and_a_missing_folder_have_codes_of_their_own(self) -> None:
        for code, status, expected in (("sign_in", 422, "network_sign_in_refused"), ("not_found", 404, "network_not_found"),
                                       ("failed", 502, "network_failed")):
            with self.subTest(code=code), self.device() as device:
                device.answers["browse"] = lambda _message, code=code: {"ok": False, "code": code, "message": "because"}
                response = self.browse(path="\\\\NAS\\x")
                self.assertEqual((response.status_code, response.json()["error"]["code"]), (status, expected), response.text)
                self.assertIn("because", response.json()["error"]["message"])

    def test_a_folder_is_made(self) -> None:
        with self.device() as device:
            device.answers["make_folder"] = lambda _message: {"ok": True}
            response = self.browse(where="network/folders", path="\\\\NAS\\Backups\\PCs")
            self.assertEqual((response.status_code, response.json()["path"]), (200, "\\\\NAS\\Backups\\PCs"))
            self.assertEqual(self.browse(where="network/folders", path="\\\\NAS\\Backups").status_code, 422)

    def test_only_places_in_the_network_are_asked_for(self) -> None:
        with self.device() as device:
            for path in ("C:\\Windows", "\\\\nas\\share\\..\\other", "\\\\?\\C:\\x", "\\\\nas\\a|b", "nas"):
                with self.subTest(path=path):
                    self.assertEqual(self.browse(path=path).status_code, 422)
            self.assertEqual(device.requests, [])

    def test_it_needs_a_connected_device_and_the_right_to_add_repositories(self) -> None:
        response = self.browse()
        self.assertEqual((response.status_code, response.json()["error"]["code"]), (409, "device_offline"))
        self.assertIn("FS01", response.json()["error"]["message"])
        self.assertEqual(self.browse(rbac.AUDITOR).status_code, 403)

    def test_an_agent_too_old_says_so(self) -> None:
        old = self.register("OLD", "1.4.0")
        self.agent_id = old["agent_id"]
        self.assertIn("1.5.0", self.browse().json()["error"]["message"])
