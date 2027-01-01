# SPDX-License-Identifier: Apache-2.0

"""Linux machines with the agent, and web servers over SFTP, FTPS and FTP: backed up whole and incrementally, opened,
and written back. The agent's own code does its part here, against the server's API; the web servers are real ones."""

from __future__ import annotations

import errno
import hashlib
import http.server
import json
import os
import socket
import ssl
import stat
import tempfile
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from unittest import TestCase
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.x509.oid import NameOID

from python.srv.core.mongo_db_wrapper import AGENTS, TASKS
from python.srv.linux_agent import sys_protect_agent as agent
from python.srv.services import flr_sessions, rbac, web_files
from python.srv.services.file_backup import restores, web_worker
from python.tests.srv.pve.fake_ssh import FakeSshNode

from .fake_ftp import FakeFtp
from .test_file_backup import AgentFileCase

SECRET = "root-password"


def certificate(folder: Path, name: str = "server") -> tuple[Path, str]:
    """A certificate no authority vouches for, with its key in one file, and its SHA-256."""
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.now(timezone.utc)
    made = (
        x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30)).sign(key, hashes.SHA256())
    )
    path = folder / f"{name}.pem"
    path.write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        + made.public_bytes(serialization.Encoding.PEM)
    )
    return path, made.fingerprint(hashes.SHA256()).hex().upper()


def tls_context(pem: Path) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(pem)
    return context


class PosixCase(AgentFileCase):
    """A folder tree that is backed up, changed, backed up again and restored."""

    def setUp(self) -> None:
        super().setUp()
        self.enterContext(patch.object(restores, "WAIT_STEP_SECONDS", 0.05))
        self.addCleanup(restores.reset_for_tests)
        self.addCleanup(self._close_sessions)
        self.site = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()

    def _close_sessions(self) -> None:
        for live in list(flr_sessions.LIVE.values()):
            flr_sessions._end(live, "completed", "test ended")

    def api(self, method: str, path: str, expect: int = 200, **kwargs: Any) -> Any:
        response = self.client.request(method, f"/api/v1{path}", headers=self.headers(rbac.ADMINISTRATOR), **kwargs)
        self.assertEqual(response.status_code, expect, response.text)
        return response.json()

    def fill(self, root: Path) -> None:
        (root / "app" / "cache").mkdir(parents=True)
        (root / ".htaccess").write_bytes(b"Deny from all\n")
        (root / "index.php").write_bytes(b"<?php echo 1;")
        (root / "app" / "big.bin").write_bytes(os.urandom(700_001))
        (root / "app" / "größe & mehr.txt").write_text("umlaut")
        (root / "app" / "empty").write_bytes(b"")
        (root / "app" / "old.txt").write_bytes(b"goes away")
        (root / "app" / "cache" / "x.tmp").write_bytes(b"excluded")
        (root / "current").symlink_to("app")
        for path in [*root.rglob("*")]:
            os.utime(path, (1_766_000_000, 1_766_000_000), follow_symlinks=False)

    def job(self, machine: str, folder: str, **body: Any) -> str:
        return self.create(agent_id=machine, paths=[folder], excludes=["*.tmp"], backup_mode="incremental", **body)["id"]

    def run_job(self, job_id: str, work: Any = None) -> dict[str, Any]:
        for task_id in [key for key, task in TASKS.items() if task.get("job_id") == job_id]:
            del TASKS[task_id]
        self.start(job_id)
        if work is not None:
            work()
        ended = self.ended(job_id)
        self.assertEqual(ended["status"], "completed", ended["result"].get("message"))
        return ended["result"]

    def open_newest(self, machine: str) -> str:
        point = self.api("GET", f"/agents/{machine}/backups")["items"][0]
        session = self.api("POST", "/restore/files/sessions", json={"restore_point_id": point["id"]})["id"]

        def state() -> str:
            return self.api("GET", f"/restore/files/sessions/{session}")["file_browse"]["state"]

        self.wait_for(lambda: state() not in ("starting", "opening"))
        self.assertEqual(state(), "ready")
        return session

    def restore(self, session: str, path: str, machine: str, work: Any = None, **body: Any) -> dict[str, Any]:
        task = self.api(
            "POST", f"/restore/files/sessions/{session}/restores",
            json={"items": [{"volume": "rootfs", "path": path}], "agent_id": machine, **body},
        )["id"]
        if work is not None:
            work()
        self.wait_for(lambda: TASKS[task]["status"] in ("completed", "failed"))
        self.assertEqual(TASKS[task]["status"], "completed", TASKS[task]["result"]["message"])
        return TASKS[task]["result"]["file_restore"]["report"]

    def assert_same_tree(self, one: Path, other: Path, *, links: bool = True) -> None:
        def tree(root: Path) -> dict[str, Any]:
            return {
                str(path.relative_to(root)): os.readlink(path) if path.is_symlink() else path.read_bytes() if path.is_file() else None
                for path in root.rglob("*")
                if path.suffix != ".tmp" and (links or not path.is_symlink())
            }

        self.assertEqual(tree(one), tree(other))

    def change(self, root: Path) -> None:
        (root / "app" / "old.txt").unlink()
        (root / "index.php").write_bytes(b"<?php echo 2;")
        (root / "new.txt").write_bytes(b"new")


class LinuxAgentTests(PosixCase):
    def setUp(self) -> None:
        super().setUp()
        token = self.api("POST", "/agents/registration-tokens", json={})
        self.token = token
        answer = self.client.post("/agent/v1/register", json={
            **agent.machine_report({}), "machine_id": "linux-1", "token": token["token"], "hostname": "web1"}).json()
        self.linux = answer["agent_id"]
        self.settings = {"agent_id": answer["agent_id"], "agent_key": answer["agent_key"]}

    def post(self, path: str, payload: dict, data: bytes | None = None, raw: bool = False, **_: Any) -> Any:
        """Server.post of the agent, over the test's client."""
        body = json.dumps({**payload, **self.settings}).encode()
        response = self.client.post(path, content=body if data is None else body + b"\n" + data,
                                    headers={"Content-Type": "application/json" if data is None else "application/octet-stream"})
        return agent.Server._answer(response.status_code, response.content, raw)

    def work(self) -> None:
        def orders() -> list[dict]:
            return self.post("/agent/v1/heartbeat", {**agent.machine_report({}), "hostname": "web1"})["orders"]

        [order] = self.wait_for(orders)
        agent.work(self, order)

    def test_a_machine_is_backed_up_by_its_changes_and_written_back(self) -> None:
        self.fill(self.site)
        os.chmod(self.site / "index.php", 0o640)
        job = self.job(self.linux, str(self.site))
        first = self.run_job(job, self.work)
        self.assertEqual((first["backup_type"], first["files"], first["warnings"]), ("full", 6, []))

        time.sleep(1.1)  # a backup's name has its time in seconds
        self.change(self.site)
        os.chmod(self.site / "app" / "empty", 0o600)  # which changes neither its size nor its time
        second = self.run_job(job, self.work)
        self.assertEqual((second["backup_type"], second["files"], second["unchanged"], second["removed"]), ("incremental", 3, 3, 1))

        session = self.open_newest(self.linux)
        shown = self.api("GET", f"/restore/files/sessions/{session}")["file_browse"]
        self.assertEqual([(volume["id"], volume["device"]) for volume in shown["volumes"]], [("rootfs", "/")])
        target = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        report = self.restore(session, str(self.site), self.linux, self.work, target_folder=str(target))
        self.assertEqual((report["files"], report["verified_count"], report["failed"]), (6, 6, []))
        back = Path(f"{target}{self.site}")
        self.assert_same_tree(self.site, back)
        self.assertEqual(stat.S_IMODE((back / "index.php").stat().st_mode), 0o640)
        self.assertEqual((back / "index.php").stat().st_mtime_ns, (self.site / "index.php").stat().st_mtime_ns)
        self.assertEqual((back / "app").stat().st_mtime_ns, (self.site / "app").stat().st_mtime_ns)

        # A file that is there stays unless the operator says otherwise
        (self.site / "new.txt").write_bytes(b"newer")
        session = self.open_newest(self.linux)
        report = self.restore(session, f"{self.site}/new.txt", self.linux, self.work)
        self.assertEqual((report["files"], report["existing_count"]), (0, 1))
        self.restore(session, f"{self.site}/new.txt", self.linux, self.work, overwrite=True)
        self.assertEqual((self.site / "new.txt").read_bytes(), b"new")

    def test_the_console_offers_the_command_that_installs_it(self) -> None:
        command = self.token["linux_install_command"]
        served = self.client.get("/agent/v1/linux/sys-protect-agent.py")
        self.assertEqual(served.status_code, 200)
        self.assertIn(hashlib.sha256(served.content).hexdigest(), command)
        self.assertIn(f"--token {self.token['token']}", command)
        shown = self.api("GET", f"/agents/{self.linux}")
        self.assertEqual((shown["type"], shown["platform"], shown["reaches_network"]), ("linux-agent", "linux", False))

    def test_windows_and_linux_machines_do_not_share_a_job(self) -> None:
        for paths, machine in ((["C:\\Users"], self.linux), (["/home"], self.agent["agent_id"]), (["/home", "C:\\Users"], self.linux),
                               (["/home/../etc"], self.linux)):
            body = {"name": "Mixed", "agent_id": machine, "paths": paths, "repo": "Files"}
            self.assertEqual(self.api("POST", "/jobs/file-backup", 422, json=body)["error"]["code"], "invalid_job", paths)
        self.fill(self.site)
        self.run_job(self.job(self.linux, str(self.site)), self.work)
        session = self.open_newest(self.linux)
        body = {"items": [{"volume": "rootfs", "path": "/"}], "agent_id": self.agent["agent_id"]}
        refused = self.api("POST", f"/restore/files/sessions/{session}/restores", 422, json=body)
        self.assertEqual(refused["error"]["code"], "flr_restore_not_supported")

    def test_a_folder_that_is_missing_does_not_count_as_emptied(self) -> None:
        self.fill(self.site)
        (self.site / "other").mkdir()
        job = self.create(agent_id=self.linux, paths=[f"{self.site}/app", f"{self.site}/other"], backup_mode="incremental")["id"]
        self.run_job(job, self.work)
        time.sleep(1.1)
        (self.site / "app").rename(self.site / "away")
        second = self.run_job(job, self.work)
        self.assertEqual((second["removed"], second["skipped_count"]), (0, 1))


class AgentPartsTests(TestCase):
    def setUp(self) -> None:
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()

    def test_exclusions(self) -> None:
        rules = agent.Rules(["*.tmp", "/home/*/.cache", "a?c"])
        for path, excluded in (("/x/a.tmp", True), ("/home/anna/.cache", True), ("/home/anna/.cached", False), ("/abc", True), ("/abbc", False)):
            self.assertIs(rules.excluded(path, path.rsplit("/", 1)[1]), excluded, path)

    def test_a_link_that_is_not_roots_is_not_followed_when_writing(self) -> None:
        (self.folder / "elsewhere").mkdir()
        (self.folder / "link").symlink_to(self.folder / "elsewhere")
        if os.geteuid() == 0:
            os.close(agent.open_folder(str(self.folder / "link")))  # root's own is
            os.lchown(self.folder / "link", 65534, 65534)
        with self.assertRaises(OSError) as refused:
            agent.open_folder(str(self.folder / "link"))
        self.assertEqual(refused.exception.errno, errno.ELOOP)

    def test_a_file_that_shrinks_is_filled_up_and_named(self) -> None:
        out = bytearray()
        archive = agent.Archive(out.extend, None, changes=True)
        pieces = [b"12345", b""]
        archive.file("/a", agent.Entry(size=9), lambda size: pieces.pop(0))
        archive.close()
        self.assertEqual((archive.incomplete, archive.skipped_count, len(out) % 512), (["rootfs/a"], 1, 0))

    def test_signatures(self) -> None:
        key = ec.generate_private_key(ec.SECP256R1())
        numbers = key.public_key().public_numbers()
        public = (numbers.x.to_bytes(32, "big") + numbers.y.to_bytes(32, "big")).hex()
        for message in (b"one", b"two", b"three"):
            r, s = decode_dss_signature(key.sign(message, ec.ECDSA(hashes.SHA256())))
            signature = (r.to_bytes(32, "big") + s.to_bytes(32, "big")).hex()
            self.assertTrue(agent.signature_holds(public, message, signature))
            self.assertFalse(agent.signature_holds(public, message + b".", signature))
            self.assertFalse(agent.signature_holds(public, message, signature[:-2] + "00"))
        self.assertFalse(agent.signature_holds("", b"", ""))

    def test_the_agent_talks_only_to_the_server_it_knows_and_follows_it_to_a_new_certificate(self) -> None:
        key = ec.generate_private_key(ec.SECP256R1())
        numbers = key.public_key().public_numbers()
        public = (numbers.x.to_bytes(32, "big") + numbers.y.to_bytes(32, "big")).hex()
        pem, shown = certificate(self.folder)
        asked: list[tuple[str, dict]] = []

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_POST(self) -> None:
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                asked.append((self.path, body))
                answer: dict[str, Any] = {"ok": True}
                if self.path.endswith("server-proof"):
                    message = f"SYS-PROTECT agent server proof v1\n{body['nonce']}\n{shown}\n".encode()
                    r, s = decode_dss_signature(key.sign(message, ec.ECDSA(hashes.SHA256())))
                    answer = {"signature": (r.to_bytes(32, "big") + s.to_bytes(32, "big")).hex()}
                data = json.dumps(answer).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *_: Any) -> None:
                pass

        class Listener(http.server.ThreadingHTTPServer):
            def handle_error(self, *_: Any) -> None:
                pass  # a client that refused the certificate

        listener = Listener(("127.0.0.1", 0), Handler)
        listener.socket = tls_context(pem).wrap_socket(listener.socket, server_side=True)
        self.addCleanup(listener.server_close)
        self.addCleanup(listener.shutdown)
        threading.Thread(target=listener.serve_forever, daemon=True).start()
        base = {"server": f"https://127.0.0.1:{listener.server_port}", "agent_id": "a", "agent_key": "k"}

        # Another certificate and no identity to prove: nothing is sent
        for settings in ({"thumbprint": "0" * 64}, {"thumbprint": "0" * 64, "server_key": "11" * 64}, {"thumbprint": ""}):
            server = agent.Server({**base, **settings})
            with self.assertRaises(agent.ServerError):
                server.post("/agent/v1/heartbeat", {}, patience=0)
        self.assertNotIn("/agent/v1/heartbeat", [path for path, _ in asked])
        self.assertNotIn("agent_key", str(asked))

        saved: list[int] = []
        settings = {**base, "thumbprint": "0" * 64, "server_key": public}
        server = agent.Server(settings, lambda: saved.append(1))
        self.assertEqual(server.post("/agent/v1/heartbeat", {}, patience=0), {"ok": True})
        self.assertEqual((settings["thumbprint"], saved, asked[-1][1]["agent_key"]), (shown, [1], "k"))
        server.close()


class WebServerTests(PosixCase):
    def setUp(self) -> None:
        super().setUp()
        self.enterContext(patch.object(web_worker, "RECONNECT_PAUSES", (0.01, 0.01)))
        self.enterContext(patch.object(web_files, "TIMEOUT_SECONDS", 5))

    def add(self, port: int, protocol: str, **body: Any) -> str:
        payload = {"name": "Shop", "protocol": protocol, "host": "127.0.0.1", "port": port, "username": "root", "password": SECRET, **body}
        response = self.client.post("/api/v1/websites", json=payload, headers=self.headers(rbac.ADMINISTRATOR))
        if response.status_code == 409 and "fingerprint" not in body:
            error = response.json()["error"]
            self.assertEqual(error["code"], "website_unknown_identity")
            return self.add(port, protocol, **body, fingerprint=error["details"]["fingerprint"])
        self.assertEqual(response.status_code, 200, response.text)
        self.assertNotIn(SECRET, response.text)
        self.assertNotIn(SECRET, str(AGENTS))
        return response.json()["id"]

    def round_trip(self, website: str, *, links: bool) -> None:
        self.assertEqual([entry["path"] for entry in self.api("POST", f"/websites/{website}/folders", json={"path": "/www"})["folders"]],
                         ["/www/app"])
        job = self.job(website, "/www")
        first = self.run_job(job)
        self.assertEqual((first["backup_type"], first["files"], first["warnings"]), ("full", 6, []))
        time.sleep(1.1)
        self.change(self.site / "www")
        second = self.run_job(job)
        self.assertEqual((second["files"], second["unchanged"], second["removed"]), (2, 4, 1))
        session = self.open_newest(website)
        report = self.restore(session, "/www", website, target_folder="/back")
        self.assertEqual((report["files"], report["verified_count"], report["failed_count"]), (6, 6, 0 if links else 1))
        self.assert_same_tree(self.site / "www", self.site / "back" / "www", links=links)
        (self.site / "www" / "index.php").write_bytes(b"broken")
        session = self.open_newest(website)
        self.restore(session, "/www/index.php", website, overwrite=True)
        self.assertEqual((self.site / "www" / "index.php").read_bytes(), b"<?php echo 2;")
        self.assertEqual(list(self.site.rglob("*.partial")), [])

    def test_sftp(self) -> None:
        self.fill(self.site / "www")
        node = FakeSshNode(self.site, password=SECRET)
        self.addCleanup(node.close)
        website = self.add(node.port, "sftp")
        self.round_trip(website, links=True)
        # An edit that leads elsewhere needs the password again, a new name does not
        self.assertEqual(self.api("PUT", f"/websites/{website}", json={"name": "Shop 2"})["hostname"], "Shop 2")
        refused = self.api("PUT", f"/websites/{website}", 422, json={"host": "localhost"})
        self.assertEqual(refused["error"]["details"]["field"], "password")

    def test_another_host_key_gets_no_password(self) -> None:
        node = FakeSshNode(self.site, password=SECRET)
        self.addCleanup(node.close)
        website = self.add(node.port, "sftp")
        logins = len(node.logins)
        AGENTS[website]["web"].update(fingerprint="SHA256:" + "A" * 43, host_key="")
        self.assertEqual(self.api("POST", f"/websites/{website}/check", 409)["error"]["code"], "website_wrong_identity")
        self.assertEqual(len(node.logins), logins)
        self.assertEqual(self.api("GET", f"/agents/{website}")["status"], "offline")

    def test_ftp(self) -> None:
        self.fill(self.site / "www")
        with FakeFtp(self.site, password=SECRET) as server:
            self.round_trip(self.add(server.port, "ftp"), links=False)

    def test_ftp_of_a_server_without_mlsd(self) -> None:
        self.fill(self.site / "www")
        with FakeFtp(self.site, password=SECRET, mlsd=False) as server:
            self.round_trip(self.add(server.port, "ftp"), links=False)
            self.assertIn("LIST -a", server.commands)

    def test_ftps(self) -> None:
        self.fill(self.site / "www")
        pem, shown = certificate(Path(self.enterContext(tempfile.TemporaryDirectory())))
        with FakeFtp(self.site, password=SECRET, tls=tls_context(pem)) as server:
            website = self.add(server.port, "ftps")
            self.assertEqual(self.api("GET", f"/agents/{website}")["website"]["fingerprint"], shown)
            self.assertIn("PROT P", server.commands)
            self.round_trip(website, links=False)

    def test_a_connection_that_breaks_in_a_file_goes_on_where_it_stopped(self) -> None:
        self.fill(self.site / "www")
        with FakeFtp(self.site, password=SECRET) as server:
            website = self.add(server.port, "ftp")
            server.break_after = 300_000
            result = self.run_job(self.job(website, "/www"))
            self.assertEqual((result["files"], result["warnings"]), (6, []))
            self.assertIn("REST 300000", server.commands)
            session = self.open_newest(website)
            self.restore(session, "/www/app/big.bin", website, target_folder="/back")
            self.assertEqual((self.site / "back/www/app/big.bin").read_bytes(), (self.site / "www/app/big.bin").read_bytes())

    def test_a_server_that_is_gone_fails_the_run_and_shows_offline(self) -> None:
        with FakeFtp(self.site, password=SECRET) as server:
            website = self.add(server.port, "ftp")
            refused = self.client.post("/api/v1/websites", headers=self.headers(rbac.ADMINISTRATOR), json={
                "protocol": "ftp", "host": "127.0.0.1", "port": server.port, "username": "root", "password": "wrong"})
            self.assertEqual(refused.json()["error"]["code"], "website_refused")
        with socket.create_server(("127.0.0.1", 0)) as free:
            AGENTS[website]["web"]["port"] = free.getsockname()[1]
        job = self.job(website, "/")
        self.start(job)
        ended = self.ended(job)
        self.assertEqual(ended["status"], "failed")
        shown = self.api("GET", f"/agents/{website}")
        self.assertEqual(shown["status"], "offline")
        self.assertIn("cannot be reached", shown["website"]["message"])


class ListingTests(TestCase):
    NOW = datetime(2026, 1, 10, tzinfo=timezone.utc)

    def parse(self, line: str) -> web_files.Item:
        item = web_files.parse_list_line(line, self.NOW)
        assert item is not None, line
        return item

    def test_unix_and_dos_lines(self) -> None:
        item = self.parse("-rw-r--r--   1 web      www          1234 Dec 24 18:05 a file.txt")
        self.assertEqual((item.name, item.kind, item.size, item.mode), ("a file.txt", "file", 1234, 0o644))
        self.assertEqual(datetime.fromtimestamp(item.mtime_ns / 1e9, timezone.utc), datetime(2025, 12, 24, 18, 5, tzinfo=timezone.utc))
        self.assertEqual(self.parse("drwxr-sr-x 2 0 0 4096 Jan  3  2024 app").mode, 0o2755)
        link = self.parse("lrwxrwxrwx 1 web www 6 Jan  3 10:00 current -> app/v2")
        self.assertEqual((link.name, link.kind, link.target), ("current", "link", "app/v2"))
        self.assertEqual(self.parse("-rw-r--r-- 1 web 99 Jan  3 10:00 no group").size, 99)
        dos = self.parse("01-09-26  03:07PM                  512 web.config")
        self.assertEqual((dos.name, dos.size), ("web.config", 512))
        self.assertEqual(self.parse("01-09-2026  15:07       <DIR>          bin").kind, "folder")
        self.assertIsNone(web_files.parse_list_line("total 12", self.NOW))

    def test_mlsd_lines(self) -> None:
        item = web_files.parse_mlsd_line("Type=file;Size=5;Modify=20260103100000.123;UNIX.mode=0644; a b;c.txt")
        assert item is not None
        self.assertEqual((item.name, item.size, item.mode), ("a b;c.txt", 5, 0o644))
        self.assertIsNone(web_files.parse_mlsd_line("type=cdir; ."))
