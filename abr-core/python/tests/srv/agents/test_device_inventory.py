# SPDX-License-Identifier: Apache-2.0
# Copyright © 2026 Norvitex OÜ (AltaStor.com)

"""Hypervisors behind a device: this server's connections go through the device's proxy under the hypervisor's own
name, and an inventory keeps the device it is reached through."""

from __future__ import annotations

import datetime
import http.server
import socket
import ssl
import tempfile
import threading
from pathlib import Path
from unittest.mock import patch

import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from python.srv.core import lan_route
from python.srv.core.mongo_db_wrapper import HYPERVISORS, SYSTEM_STATE
from python.srv.plugins.hyperv import hyperv, vhdx_tool
from python.srv.plugins.pve import inventory as pve_inventory
from python.srv.plugins.pve.pve_api import PveApi, PveUnreachableError
from python.srv.plugins.pve.ssh import NodeShell, SshUnreachableError
from python.srv.plugins.vcenter import disk_transport, esxi_ssh, host_cluster
from python.srv.plugins.vcenter.vcenter import VCenterNode
from python.srv.services import agent_tunnel, inventory_management, rbac
from python.srv.services.engine import inventory_admin
from python.tests.srv.pve.fake_ssh import FakeSshNode, ed25519_host_key, key_line

from .fake_device import FakeDevice
from .test_agent_tunnel import DeviceCase


class _Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_args) -> None:
        pass

    def _answer(self) -> None:
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self.server.seen.append((self.command, self.path, self.headers["Host"], len(body), self.client_address))
        answer = b'{"data": {"version": "9.0"}}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(answer)))
        self.end_headers()
        self.wfile.write(answer)

    do_GET = do_POST = _answer


def _certificate(name: str) -> tuple[str, str]:
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    private = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    return certificate.public_bytes(serialization.Encoding.PEM).decode(), private.decode()


class RouteCase(DeviceCase):
    def setUp(self) -> None:
        super().setUp()
        HYPERVISORS.clear()
        self.addCleanup(HYPERVISORS.clear)
        self.route = lan_route.LanRoute(self.agent_id)
        self.network = {("nas", 445): self.nas.port}
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)

    def device(self, agent: dict | None = None) -> FakeDevice:
        return FakeDevice(self.server.port, agent or self.agent, self.network)

    def web_server(self, name: str, port: int, *, tls: bool) -> tuple[http.server.HTTPServer, str]:
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        server.daemon_threads = True
        server.seen = []
        certificate = ""
        if tls:
            certificate, private = _certificate(name)
            pem = self.folder / f"{name}.pem"
            pem.write_text(certificate + private)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(pem)
            server.socket = context.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.network[(name, port)] = server.server_address[1]
        return server, certificate


class ProxyTests(RouteCase):
    def test_a_connection_reaches_an_address_by_its_name(self) -> None:
        with self.device() as device, lan_route.create_connection(("nas", 445), 10, self.route) as connection:
            connection.sendall(b"hello")
            self.assertEqual(connection.recv(100), b"hello")
            self.assertEqual([(item["host"], item["port"]) for item in device.requests], [("nas", 445)])

    def test_an_address_the_device_does_not_reach_says_what_the_device_said(self) -> None:
        with self.device(), self.assertRaises(lan_route.RouteError) as caught:
            lan_route.create_connection(("elsewhere", 443), 10, self.route)
        self.assertEqual(str(caught.exception), "FS01: the network path was not found")

    def test_a_device_that_is_off_is_named(self) -> None:
        with self.assertRaises(lan_route.RouteError) as caught:
            lan_route.create_connection(("nas", 445), 10, self.route)
        self.assertIn("FS01", str(caught.exception))

    def test_the_proxy_keeps_its_port_while_the_device_is_away(self) -> None:
        with self.device():
            before = self.route.proxy_url()
        self.wait_for(lambda: not agent_tunnel.is_connected(self.agent_id))
        with self.device():
            self.assertEqual(self.route.proxy_url(), before)
            lan_route.create_connection(("nas", 445), 10, self.route).close()

    def test_what_is_no_request_is_refused(self) -> None:
        for sent in (b"nonsense\r\n\r\n", b"GET /path HTTP/1.1\r\n\r\n", b"CONNECT nas HTTP/1.1\r\n\r\n", b"CONNECT nas:x HTTP/1.1\r\n\r\n"):
            with self.subTest(sent=sent), socket.create_connection(self.route.proxy(), timeout=10) as connection:
                connection.sendall(sent)
                self.assertTrue(connection.recv(1000).startswith(b"HTTP/1.1 400 "))

    def test_plain_http_goes_to_the_server_as_it_expects_it_over_one_connection(self) -> None:
        """WinRM on port 5985: its sign-in belongs to the connection."""
        server, _ = self.web_server("hv01", 5985, tls=False)
        with self.device(), requests.Session() as session:
            session.proxies = {"http": self.route.proxy_url()}
            for size in (0, 10, 300_000):
                answer = session.post("http://hv01:5985/wsman?x=1", data=b"x" * size, timeout=10)
                self.assertEqual(answer.json()["data"]["version"], "9.0")
        self.assertEqual([seen[:4] for seen in server.seen], [("POST", "/wsman?x=1", "hv01:5985", size) for size in (0, 10, 300_000)])
        self.assertEqual(len({seen[4] for seen in server.seen}), 1)


class PlatformTests(RouteCase):
    def test_the_api_of_a_proxmox_node_is_reached_and_its_certificate_checked(self) -> None:
        _, certificate = self.web_server("pve1", 8006, tls=True)
        other, _ = _certificate("pve1")
        access = {"token_id": "abr@pve!x", "token_secret": "s", "route": self.route}
        with self.device():
            with PveApi(["pve1"], trusted_certificates=[certificate], **access) as api:
                self.assertEqual(api.get("/version")["version"], "9.0")
            with PveApi(["pve1"], trusted_certificates=[other], **access) as api, self.assertRaisesRegex(Exception, "(?i)certificate"):
                api.get("/version")
            with PveApi(["pve2"], trusted_certificates=[certificate], **access) as api, self.assertRaises(PveUnreachableError) as caught:
                api.get("/version")
        self.assertIn("the network path was not found", str(caught.exception))

    def test_ssh_reaches_a_node_and_an_esxi_host(self) -> None:
        host_key = ed25519_host_key()
        node = FakeSshNode(self.folder, host_keys=[host_key])
        self.addCleanup(node.close)
        self.network[("pve1", 22)] = node.port
        with self.device():
            with NodeShell("pve1", password=node.password, host_keys=[key_line(host_key)], route=self.route) as shell:
                self.assertEqual(shell.run("echo $((40 + 2))").text.strip(), "42")
            with self.assertRaises(SshUnreachableError) as caught:
                NodeShell("pve2", password="x", route=self.route).connect()
        self.assertIn("the network path was not found", str(caught.exception))

        metadata = {"host": "esx", "ssh": {"port": 22}, "via_agent_id": self.agent_id}
        self.assertEqual(esxi_ssh.connection(metadata).route, self.route)

    def test_a_vcenter_is_asked_through_the_device(self) -> None:
        server, _ = self.web_server("vcenter", 443, tls=True)
        node = VCenterNode("vcenter", "user", "password", route=self.route)
        with self.device() as device:
            with self.assertRaises(Exception):  # the answer is no vCenter's
                node.connect()
            self.assertTrue(node.get_thumbprint())
        self.assertTrue(any(path.startswith("/sdk") for _, path, *_ in server.seen), server.seen)
        self.assertEqual({(item["host"], item["port"]) for item in device.requests}, {("vcenter", 443)})

    def test_winrm_uses_the_proxy_and_ntlm(self) -> None:
        self.web_server("hv01", 5985, tls=False)
        options = hyperv.node_options({"protocol": "http", "kerberos": {"realm": "X"}, "via_agent_id": self.agent_id})
        node = hyperv.HyperVNode("hv01", "user@example.com", "password", **options)
        with self.device():
            self.assertTrue(hyperv._port_is_open("hv01", 5985, route=node.route))
            self.assertFalse(hyperv._port_is_open("hv02", 5985, route=node.route))
            self.assertIsNone(node._sign_in_with_kerberos("hv01", 5985, "http"))
            with patch("pypsrp.client.Client") as client:
                node._build_client("hv01", 5985, "http")
        self.assertEqual(client.call_args.kwargs["proxy"], self.route.proxy_url())
        self.assertEqual(client.call_args.kwargs["auth"], "ntlm")

    def test_a_folder_this_server_shares_is_refused_to_hosts_behind_a_device(self) -> None:
        shared = {"name": "Local", "metadata": {"support_hyperv": True}}
        with self.assertRaisesRegex(vhdx_tool.VhdxToolError, "device FS01"):
            vhdx_tool.for_hyperv_host(shared, "hv01", self.route)
        nas = {"name": "NAS", "metadata": {}}
        self.assertIs(vhdx_tool.for_hyperv_host(nas, "hv01", self.route), nas)


class DiskAccessTests(RouteCase):
    def setUp(self) -> None:
        super().setUp()
        self.addCleanup(SYSTEM_STATE.clear)
        self.tool = self.folder / "tools" / "bin" / disk_transport.DISK_TOOL_LAUNCHER
        self.record = {"id": "i", "type": "vsphere", "metadata": {"host": "esx", "via_agent_id": self.agent_id}}
        self.libre = self.folder / "libre.so"
        self.libre.write_bytes(b"\0OPENVIX_PROXY\0")
        self.vmware = self.folder / "vmware.so"
        self.vmware.write_bytes(b"\0something\0")
        self.enterContext(patch.object(disk_transport, "usable_librevddk", return_value=str(self.libre)))

    def test_librevddk_is_what_an_inventory_behind_a_device_uses(self) -> None:
        settings = {"api": "soap", "vddk_library": str(self.vmware)}
        access = disk_transport.resolve_access(self.record, settings=settings)
        self.assertEqual((access["api"], access["api_source"]), ("vddk", "device"))
        self.assertEqual((access["vddk_library"], access["vddk_library_source"]), (str(self.libre), "device"))
        self.assertEqual(disk_transport.explicit_library(str(self.libre), "device"), str(self.libre))
        direct = disk_transport.resolve_access({"type": "vsphere", "metadata": {}}, settings=settings)
        self.assertEqual((direct["api"], direct["vddk_library"]), ("soap", str(self.vmware)))

    def test_what_does_not_go_through_a_device_says_so(self) -> None:
        self.assertIsNone(disk_transport.device_problem(self.record, "vddk", str(self.libre), self.tool))
        self.assertIn("use the VDDK", disk_transport.device_problem(self.record, "soap", None, self.tool))
        self.assertIn(
            "does not go through a device", disk_transport.device_problem(self.record, "vddk", str(self.vmware), self.tool)
        )
        self.assertIsNone(disk_transport.device_problem({"metadata": {}}, "soap", None, self.tool))

    def test_the_data_mover_gets_the_proxy(self) -> None:
        self.assertEqual(lan_route.tool_environment({"A": "b"}, self.route), {"A": "b", "OPENVIX_PROXY": self.route.proxy_url()})
        self.assertIn("PATH", lan_route.tool_environment(None, self.route))
        self.assertIsNone(lan_route.tool_environment(None, None))


class InventoryTests(RouteCase):
    def setUp(self) -> None:
        super().setUp()
        self.enterContext(patch.object(inventory_admin, "assert_inventory_registrable", return_value={}))

    def add(self, name: str, *, expect: int = 200, **more) -> dict:
        body = {"name": name, "type": "vsphere", "address": "192.168.2.10", "username": "root", "password": "secret", **more}
        response = self.client.post("/api/v1/inventories", json=body, headers=self.headers(rbac.ADMINISTRATOR))
        self.assertEqual(response.status_code, expect, response.text)
        return response.json()

    def edit(self, item: dict, body: dict) -> dict:
        response = self.client.patch(
            f"/api/v1/inventories/{item['id']}", json=body, headers=self.headers(rbac.ADMINISTRATOR)
        )
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()

    def test_an_inventory_shows_its_device_and_can_change_it(self) -> None:
        item = self.add("office", agent_id=self.agent_id)
        self.assertEqual(item["via_agent"], {"id": self.agent_id, "name": "FS01", "connected": False})
        self.assertEqual(HYPERVISORS[item["id"]]["metadata"]["via_agent_id"], self.agent_id)

        self.assertEqual(self.edit(item, {"description": "x"})["via_agent"]["id"], self.agent_id)
        self.assertIsNone(self.edit(item, {"agent_id": ""}).get("via_agent"))
        self.assertIsNone(lan_route.route_of(HYPERVISORS[item["id"]]["metadata"]))
        other = self.register("FS02")
        self.assertEqual(self.edit(item, {"agent_id": other["agent_id"]})["via_agent"]["name"], "FS02")

    def test_the_same_address_behind_another_device_is_another_host(self) -> None:
        other = self.register("FS02")
        self.add("direct")
        self.add("one", agent_id=self.agent_id)
        self.add("two", agent_id=other["agent_id"])
        refused = self.add("again", agent_id=self.agent_id, expect=409)
        self.assertIn("'one'", str(refused))

    def test_a_device_that_cannot_is_refused(self) -> None:
        old = self.register("OLD", version="1.4.0")
        self.assertIn("device_too_old", str(self.add("a", agent_id=old["agent_id"], expect=422)))
        self.assertIn("agent_not_found", str(self.add("b", agent_id="missing", expect=404)))
        self.assertIn("proxmox-ve", str(self.add("c", type="xcp-ng", agent_id=self.agent_id, expect=422)))

    def test_an_agent_an_inventory_goes_through_is_not_removed(self) -> None:
        item = self.add("office", agent_id=self.agent_id)
        admin = self.headers(rbac.ADMINISTRATOR)
        refused = self.client.delete(f"/api/v1/agents/{self.agent_id}", headers=admin)
        self.assertEqual(refused.status_code, 409)
        self.assertIn("office", refused.text)
        self.edit(item, {"agent_id": ""})
        self.assertEqual(self.client.delete(f"/api/v1/agents/{self.agent_id}", headers=admin).status_code, 200)

    def test_only_the_same_network_is_searched_for_what_is_registered_already(self) -> None:
        here = {"id": "new", "type": "hyper-v", "metadata": {"via_agent_id": self.agent_id}}
        there = {"computer_name": "HV01", "cluster_name": ""}
        HYPERVISORS["hv"] = {"id": "hv", "name": "hv", "type": "hyper-v", "metadata": there}
        HYPERVISORS["pve"] = {
            "id": "pve", "name": "pve", "type": "proxmox-ve", "kind": "proxmox-ve",
            "metadata": {"cluster_name": "", "pve": {"nodes": [{"name": "pve"}]}},
        }
        vcenter = {"id": "vc", "name": "vc", "type": "vsphere", "metadata": {"host": "192.168.2.5"}}
        inventory_management.assert_hyperv_identity_is_new(here, {"computer": "HV01"})
        pve_inventory.assert_cluster_is_new(here, None, ["pve"])
        self.assertIsNone(host_cluster.registered_vcenter("192.168.2.5", here, [vcenter]))

        direct = {"id": "new", "type": "hyper-v", "metadata": {}}
        with self.assertRaises(inventory_management.HyperVAlreadyRegisteredError):
            inventory_management.assert_hyperv_identity_is_new(direct, {"computer": "HV01"})
        with self.assertRaises(pve_inventory.PveAlreadyRegisteredError):
            pve_inventory.assert_cluster_is_new(direct, None, ["pve"])
        self.assertIs(host_cluster.registered_vcenter("192.168.2.5", direct, [vcenter]), vcenter)
