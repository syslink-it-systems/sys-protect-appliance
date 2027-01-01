# SPDX-License-Identifier: Apache-2.0

"""Active Directory domains: reading one, directly and through a device, and taking its computers into the backup."""

from __future__ import annotations

import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from python.srv.core.mongo_db_wrapper import AGENT_TOKENS, AGENTS, DIRECTORIES, JOBS, REPOSITORIES
from python.srv.services import agents, rbac
from python.srv.services.directory import domains, rollout
from python.tests.srv.agents.fake_device import FakeDevice
from python.tests.srv.agents.test_agent_tunnel import DeviceCase
from python.tests.srv.agents.test_agents_api import MACHINE
from python.tests.srv.agents.test_device_inventory import _certificate
from python.tests.srv.rbac.rbac_case import RbacApiCase

from .fake_controller import ADMIN, ADMIN_PASSWORD, PASSWORD, USER, FakeController, computer, computer_id

LONG_AGO = str(int((datetime(2020, 1, 1, tzinfo=timezone.utc) - datetime(1601, 1, 1, tzinfo=timezone.utc)).total_seconds()) * 10**7)


class DirectoryCase(RbacApiCase):
    def setUp(self) -> None:
        super().setUp()
        for table in (AGENTS, AGENT_TOKENS, DIRECTORIES, REPOSITORIES):
            table.clear()
            self.addCleanup(table.clear)
        self.controller = self.enterContext(FakeController([
            computer("FS01"),
            computer("PC07", r"OU=Clients\, neu", "Windows 11 Pro", lastLogonTimestamp=LONG_AGO),
            computer("DC01", "OU=Domain Controllers", userAccountControl="532480"),
            computer("LNX1", system="Ubuntu"),
            computer("FS02"),
        ]))

    def call(self, method: str, path: str, role: str = rbac.ADMINISTRATOR, **body):
        options = {"json": body} if method in ("POST", "PATCH") else {}
        return self.client.request(method, f"/api/v1/directories{path}", headers=self.headers(role), **options)

    def request(self, **changes) -> dict:
        return {
            "domain": "corp.example", "server": "127.0.0.1", "port": self.controller.port, "username": "svc-abr",
            "password": PASSWORD, **changes,
        }

    def add(self, **changes) -> dict:
        response = self.call("POST", "", **self.request(**changes))
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()

    def refused(self, response, status: int, code: str) -> dict:
        self.assertEqual((response.status_code, response.json()["error"]["code"]), (status, code), response.text)
        return response.json()["error"]

    def computers(self, directory_id: str) -> dict[str, dict]:
        response = self.call("GET", f"/{directory_id}/computers")
        self.assertEqual(response.status_code, 200, response.text)
        return {item["name"]: item for item in response.json()["items"]}

    def sign_up(self, name: str, token: str | None = None, domain: str = "corp.example") -> dict:
        token = token or agents.create_registration_token()["token"]
        machine = {**MACHINE, "hostname": name, "domain": domain, "machine_id": f"id-{name}", "token": token}
        response = self.client.post("/agent/v1/register", json=machine)
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()


class ReadingTests(DirectoryCase):
    def test_a_domain_is_added_with_all_its_computers(self) -> None:
        added = self.add()
        self.assertEqual((added["name"], added["username"], added["computer_count"]), ("corp.example", USER, 5))
        self.assertEqual((added["security"], added["via_agent"], added["scan_error"]), ("sealed", None, None))
        found = self.computers(added["id"])
        self.assertEqual(list(found), ["DC01", "FS01", "FS02", "LNX1", "PC07"])
        self.assertEqual((found["FS01"]["folder"], found["FS01"]["os_kind"]), ("Wien/Server", "server"))
        self.assertEqual((found["PC07"]["folder"], found["PC07"]["os_kind"]), ("Clients, neu", "client"))
        self.assertEqual((found["PC07"]["inactive"], found["FS01"]["inactive"]), (True, False))
        self.assertEqual(found["LNX1"]["os_kind"], "other")
        self.assertEqual([name for name, item in found.items() if item["domain_controller"]], ["DC01"])
        self.assertEqual(found["FS01"]["id"], computer_id("FS01"))

    def test_the_password_is_stored_encrypted_and_never_shown(self) -> None:
        added = self.add()
        self.assertNotIn("password", added)
        self.assertNotIn(PASSWORD, str(DIRECTORIES))
        self.assertNotIn(PASSWORD, str(self.audit(function_id="inventory.create")))

    def test_a_refused_account_adds_nothing_and_says_why(self) -> None:
        error = self.refused(self.call("POST", "", **self.request(password="wrong")), 422, "directory_sign_in_refused")
        self.assertIn("password is wrong", error["message"])
        self.assertEqual(DIRECTORIES, {})

    def test_an_account_without_a_password_is_not_tried(self) -> None:
        self.refused(self.call("POST", "", **self.request(password="")), 422, "directory_password_required")
        self.assertEqual(self.controller.sign_ins, [])

    def test_a_controller_that_is_not_there(self) -> None:
        self.refused(self.call("POST", "", **self.request(port=1)), 502, "directory_unreachable")

    def test_a_controller_of_another_domain_is_named(self) -> None:
        self.controller.base = "DC=other,DC=example"
        error = self.refused(self.call("POST", "", **self.request()), 422, "directory_other_domain")
        self.assertIn("other.example", error["message"])

    def test_only_the_computers_below_a_place(self) -> None:
        self.assertEqual(self.add(search_base="OU=Wien,DC=corp,DC=example")["computer_count"], 3)

    def test_the_same_domain_is_added_once(self) -> None:
        self.add()
        self.refused(self.call("POST", "", **self.request()), 409, "directory_exists")

    def test_a_rescan_finds_new_computers_and_a_failed_one_keeps_the_list(self) -> None:
        added = self.add()
        self.controller.computers.append(computer("FS03"))
        self.assertEqual(self.call("POST", f"/{added['id']}/rescan").json()["computer_count"], 6)
        self.controller.accounts.clear()
        with patch.object(domains, "_read", side_effect=domains.api_error(502, "directory_unreachable", "gone")):
            self.refused(self.call("POST", f"/{added['id']}/rescan"), 502, "directory_unreachable")
        shown = self.call("GET", f"/{added['id']}").json()
        self.assertEqual((shown["computer_count"], shown["scan_error"]), (6, "gone"))

    def test_the_stored_password_does_not_go_to_another_server(self) -> None:
        added = self.add()
        before = len(self.controller.sign_ins)
        self.refused(self.call("PATCH", f"/{added['id']}", server="localhost"), 422, "directory_password_required")
        self.assertEqual(len(self.controller.sign_ins), before)
        changed = self.call("PATCH", f"/{added['id']}", search_base="OU=Wien,DC=corp,DC=example")
        self.assertEqual(changed.json()["computer_count"], 3, changed.text)
        changed = self.call("PATCH", f"/{added['id']}", server="localhost", password=PASSWORD)
        self.assertEqual(changed.json()["server"], "localhost", changed.text)

    def test_roles(self) -> None:
        added = self.add()
        self.assertEqual(self.call("GET", f"/{added['id']}/computers", rbac.AUDITOR).status_code, 200)
        for method, path in (("POST", ""), ("PATCH", f"/{added['id']}"), ("DELETE", f"/{added['id']}"),
                             ("POST", "/startup-script"), ("POST", f"/{added['id']}/computers/protect")):
            self.assertEqual(self.call(method, path, rbac.BACKUP_OPERATOR).status_code, 403, (method, path))
        self.assertEqual(self.call("DELETE", f"/{added['id']}").json(), {"id": added["id"], "removed": True})
        self.assertEqual(DIRECTORIES, {})


class CertificateTests(DirectoryCase):
    def setUp(self) -> None:
        super().setUp()
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        pem = Path(folder.name) / "dc.pem"
        pem.write_text("".join(_certificate("dc01.corp.example")))
        self.controller = self.enterContext(FakeController([computer("FS01")], pem=pem))

    def test_an_unknown_certificate_gets_no_password_until_it_is_confirmed(self) -> None:
        error = self.refused(
            self.call("POST", "", **self.request(security="ldaps")), 409, "directory_certificate_untrusted"
        )
        self.assertEqual(self.controller.sign_ins, [])
        fingerprint = error["details"]["certificate_sha256"]
        added = self.add(security="ldaps", certificate_sha256=fingerprint)
        self.assertEqual(added["certificate_sha256"], fingerprint.replace(":", ""))
        self.assertEqual(self.controller.sign_ins, [USER])

    def test_confirming_another_certificate_takes_the_password_again(self) -> None:
        error = self.refused(
            self.call("POST", "", **self.request(security="ldaps")), 409, "directory_certificate_untrusted"
        )
        fingerprint = error["details"]["certificate_sha256"]
        added = self.add(security="ldaps", certificate_sha256=fingerprint)
        path = f"/{added['id']}"
        self.refused(self.call("PATCH", path, certificate_sha256="AB" * 32), 422, "directory_password_required")
        self.assertEqual(self.controller.sign_ins, [USER])
        same = self.call("PATCH", path, certificate_sha256=fingerprint)
        self.assertEqual(same.status_code, 200, same.text)

    def test_another_certificate_than_the_confirmed_one_gets_no_password(self) -> None:
        self.refused(
            self.call("POST", "", **self.request(security="ldaps", certificate_sha256="AB" * 32)),
            409, "directory_certificate_untrusted",
        )
        self.assertEqual(self.controller.sign_ins, [])


class DeviceTests(DeviceCase):
    def test_a_domain_is_read_through_a_device_by_the_name_the_device_knows(self) -> None:
        DIRECTORIES.clear()
        self.addCleanup(DIRECTORIES.clear)
        headers = self.headers(rbac.ADMINISTRATOR)
        with FakeController([computer("FS01"), computer("FS02"), computer("FS03")]) as controller:
            body = {"domain": "corp.example", "username": USER, "password": PASSWORD, "agent_id": self.agent_id}
            response = self.client.post("/api/v1/directories", json=body, headers=headers)
            self.assertEqual(response.json()["error"]["code"], "device_offline", response.text)
            with FakeDevice(self.server.port, self.agent, {("corp.example", 389): controller.port}) as device:
                response = self.client.post("/api/v1/directories", json=body, headers=headers)
                self.assertEqual(response.status_code, 200, response.text)
                self.assertEqual(
                    {(item["host"], item["port"]) for item in device.requests}, {("corp.example", 389)}
                )
        added = response.json()
        self.assertEqual((added["computer_count"], added["via_agent"]["name"]), (3, "FS01"))
        response = self.client.delete(f"/api/v1/agents/{self.agent_id}", headers=headers)
        self.assertEqual(response.json()["error"]["details"]["directories"], ["corp.example"], response.text)


class _WindowsMachine:
    """Stands for the WinRM client: takes the MSI, and runs the installation the way a test says."""

    def __init__(self, case: "RolloutTests", host: str) -> None:
        self.case, self.host = case, host

    def copy(self, source: str, target: str) -> None:
        self.case.copied.append((self.host, target))

    def execute_ps(self, script: str):
        self.case.scripts[self.host] = script
        return self.case.outcome(self.host, script)

    def close(self) -> None:
        pass


class RolloutTests(DirectoryCase):
    def setUp(self) -> None:
        super().setUp()
        self.copied: list[tuple[str, str]] = []
        self.scripts: dict[str, str] = {}
        self.accounts: list[tuple[str, str]] = []
        self.outcome = lambda host, script: ("0\r\n", None, False)
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        msi = Path(folder.name) / "agent.msi"
        msi.write_bytes(b"msi")

        def client(host, _port, _tls, account, password, _route):
            self.accounts.append((account, password))
            return _WindowsMachine(self, host)

        self.enterContext(patch.dict("os.environ", {agents.INSTALLER_ENV: str(msi)}))
        self.enterContext(patch.object(rollout, "_client", client))
        self.enterContext(patch.object(rollout, "_winrm_port", lambda *_: (5985, False)))
        self.enterContext(patch.object(rollout, "_address_of", lambda name, _record: name))
        self.directory = self.add()["id"]
        REPOSITORIES["repo-1"] = {"id": "repo-1", "name": "NAS", "type": "local", "path": "/srv/nas"}
        response = self.client.post(
            "/api/v1/jobs/file-backup",
            json={"name": "Server", "repo_id": "repo-1", "agent_ids": [], "paths": ["D:\\Data"]},
            headers=self.headers(rbac.ADMINISTRATOR),
        )
        self.assertEqual(response.status_code, 200, response.text)
        self.job = response.json()["id"]

    def protect(self, *names: str, **body):
        ids = [computer_id(name) for name in names]
        return self.call("POST", f"/{self.directory}/computers/protect", computer_ids=ids, **body)

    def install(self, *names: str, **body):
        return self.protect(*names, **{"username": "admin", "password": ADMIN_PASSWORD, "job_id": self.job, **body})

    def settled(self) -> dict[str, dict]:
        deadline = time.monotonic() + 15
        while rollout._RUNNING:
            self.assertLess(time.monotonic(), deadline)
            time.sleep(0.01)
        return self.computers(self.directory)

    def token_of(self, host: str) -> str:
        return self.scripts[host].split("TOKEN=")[1].split("'")[0]

    def members(self) -> list[str]:
        return [item["name"] for item in JOBS[self.job]["file_backup"]["agents"]]

    def test_a_computer_with_an_agent_goes_into_the_job_at_once(self) -> None:
        self.sign_up("fs01")
        self.assertEqual(self.protect("FS01", job_id=self.job).json(), {"added_to_job": 1, "installing": 0})
        self.assertEqual(self.protect("FS01", job_id=self.job).json(), {"added_to_job": 0, "installing": 0})
        row = self.computers(self.directory)["FS01"]
        self.assertEqual((row["agent"]["status"], [job["name"] for job in row["jobs"]]), ("online", ["Server"]))

    def test_no_agent_goes_into_the_job_while_two_say_they_are_the_computer(self) -> None:
        self.sign_up("FS01")
        token = agents.create_registration_token()["token"]
        machine = {**MACHINE, "hostname": "fs01", "domain": "corp.example", "machine_id": "id-other", "token": token}
        other = self.client.post("/agent/v1/register", json=machine).json()["agent_id"]
        error = self.refused(self.protect("FS01", job_id=self.job), 409, "directory_agent_ambiguous")
        self.assertEqual((error["details"]["computers"], self.members()), (["FS01"], []))
        self.client.delete(f"/api/v1/agents/{other}", headers=self.headers(rbac.ADMINISTRATOR))
        self.assertEqual(self.protect("FS01", job_id=self.job).json()["added_to_job"], 1)

    def test_an_agent_of_another_domain_is_not_the_computers(self) -> None:
        self.sign_up("FS01", domain="elsewhere.example")
        self.assertIsNone(self.computers(self.directory)["FS01"]["agent"])

    def test_the_agent_is_installed_and_the_computer_joins_the_job_when_it_signs_up(self) -> None:
        self.assertEqual(self.install("FS01", "FS02").json(), {"added_to_job": 0, "installing": 2})
        rows = self.settled()
        self.assertEqual({rows[name]["install"]["state"] for name in ("FS01", "FS02")}, {"waiting"})
        self.assertEqual(set(self.accounts), {(ADMIN, ADMIN_PASSWORD)})
        self.assertNotIn(ADMIN_PASSWORD, str(DIRECTORIES))
        self.assertEqual(self.members(), [])

        self.sign_up("FS01", self.token_of("fs01.corp.example"))
        self.assertEqual(self.members(), ["FS01"])
        self.assertIsNone(self.computers(self.directory)["FS01"]["install"])
        self.assertEqual(len(AGENT_TOKENS), 1)  # the one of FS02: a token signs up its own computer, once

    def test_an_agent_that_signs_up_while_the_installer_still_runs(self) -> None:
        def outcome(host, _script):
            self.sign_up("FS01", self.token_of(host))
            return "3010", None, False

        self.outcome = outcome
        self.install("FS01")
        row = self.settled()["FS01"]
        self.assertEqual((row["install"], self.members()), (None, ["FS01"]))

    def test_another_machine_with_the_token_does_not_get_into_the_job(self) -> None:
        self.install("FS01")
        self.settled()
        self.sign_up("PC07", self.token_of("fs01.corp.example"))
        row = self.computers(self.directory)["FS01"]
        self.assertEqual((row["install"]["state"], self.members()), ("failed", []))
        self.assertIn("PC07", row["install"]["message"])

    def test_a_machine_that_only_says_it_is_the_computer_does_not_get_into_the_job(self) -> None:
        self.install("FS01")
        self.settled()
        self.sign_up("FS01")
        self.assertEqual(self.members(), [])

    def test_a_wrong_administrator_password_is_tried_once_and_on_no_computer(self) -> None:
        before = len(self.controller.sign_ins)
        self.refused(self.install("FS01", "FS02", password="wrong"), 422, "directory_sign_in_refused")
        self.assertLessEqual(len(self.controller.sign_ins) - before, 2)  # the two messages of one NTLM sign-in
        self.assertEqual(self.accounts, [])

    def test_failures_are_told_in_the_computers_row_and_leave_no_token(self) -> None:
        for output, expected in (("-1", "has a backup agent already"), ("1603", "error 1603"), ("", "no result")):
            self.outcome = lambda _host, _script, output=output: (output, None, False)
            self.install("FS01")
            row = self.settled()["FS01"]
            self.assertEqual(row["install"]["state"], "failed")
            self.assertIn(expected, row["install"]["message"])
            self.assertEqual(AGENT_TOKENS, {})

    def test_an_installation_the_server_did_not_finish_shows_as_failed(self) -> None:
        domains.update_fields(self.directory, {"installs": {computer_id("FS01"): {"state": "installing"}}})
        self.assertEqual(self.computers(self.directory)["FS01"]["install"]["state"], "failed")

    def test_an_agent_that_never_signs_up_shows_as_failed(self) -> None:
        since = (datetime.now(timezone.utc) - timedelta(days=2)).isoformat()
        domains.update_fields(
            self.directory, {"installs": {computer_id("FS01"): {"state": "waiting", "updated_at": since}}}
        )
        self.assertEqual(self.computers(self.directory)["FS01"]["install"]["state"], "failed")

    def test_what_cannot_be_installed_is_refused_as_a_whole(self) -> None:
        self.refused(self.install("FS01", "LNX1"), 422, "directory_computer_not_windows")
        self.refused(self.protect("FS01", job_id=self.job), 422, "directory_admin_required")
        self.refused(self.protect("NOPE", job_id=self.job), 404, "directory_computer_not_found")
        self.refused(self.protect("FS01", job_id="nope"), 404, "job_not_found")
        self.assertEqual(self.copied, [])

    def test_the_startup_script_carries_a_token_for_thirty_days(self) -> None:
        response = self.call("POST", "/startup-script")
        self.assertEqual(response.status_code, 200, response.text)
        self.assertIn("attachment", response.headers["content-disposition"])
        self.assertIn("SysProtectAgent", response.text)
        self.sign_up("FS01", response.text.split("TOKEN=")[1].split("'")[0])
        self.assertEqual(self.members(), [])
        self.assertIsNotNone(self.computers(self.directory)["FS01"]["agent"])


class RemoteManagementTests(unittest.TestCase):
    def test_messages_are_sealed_over_http_and_https(self) -> None:
        for port, tls in rollout.WINRM_PORTS:
            client = rollout._client("fs01.corp.example", port, tls, ADMIN, ADMIN_PASSWORD, None)
            self.addCleanup(client.close)
            self.assertTrue(client.wsman.transport.wrap_required, port)
