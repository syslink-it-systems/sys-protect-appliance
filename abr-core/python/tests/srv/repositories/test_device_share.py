# SPDX-License-Identifier: Apache-2.0
# Copyright © 2026 Norvitex OÜ (AltaStor.com)

"""An SMB repository whose share is in the network of a device: the server mounts it through a port of its own that
leads there (agent_tunnel), and touches nothing of it while the device is away."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

from python.srv.core.mongo_db_wrapper import AGENTS, REPOSITORIES
from python.srv.core.storage_tool import StorageToolError
from python.srv.services import agent_tunnel, agents, repository_catalog, repository_mounts, share_mount
from python.srv.services.api_errors import ApiError
from python.srv.services.engine import repository_records

from .test_repository_mounts import PASSWORD, _MountsCase


class DeviceShareTests(_MountsCase):
    def setUp(self) -> None:
        super().setUp()
        AGENTS.clear()
        self.addCleanup(AGENTS.clear)
        AGENTS["pc"] = {"id": "pc", "hostname": "OFFICE-PC", "agent_version": "1.5.0"}
        AGENTS["fs"] = {"id": "fs", "hostname": "FS01", "agent_version": "1.5.0"}
        AGENTS["old"] = {"id": "old", "hostname": "OLD-PC", "agent_version": "1.4.0"}
        agent_tunnel.know_agents(AGENTS.get, agents.authenticate)
        self.connected = {"pc", "fs", "old"}
        self.unreachable: set[str] = set()
        self.ports = {"pc": 40001, "fs": 40002}
        self.preferred: list[int | None] = []

        def local_port(agent_id, host, port, *, preferred=None):
            self.assertEqual(port, 445)
            self.preferred.append(preferred)
            return self.ports[agent_id]

        def reach(agent_id, host, port):
            if host in self.unreachable:
                raise agent_tunnel.AgentRequestError("unreachable", "the network path was not found")

        for name, replacement in (
            ("local_port", local_port), ("reach", reach), ("is_connected", lambda agent_id: agent_id in self.connected),
            ("wait_if_brief", lambda agent_id: None),
        ):
            self.enterContext(patch.object(agent_tunnel, name, side_effect=replacement))

    def stored(self, record: dict) -> dict:
        return REPOSITORIES[record["id"]]

    def shown(self, record: dict) -> dict:
        return repository_records.normalize_repository_record(self.stored(record))

    def test_the_share_is_mounted_through_the_device(self) -> None:
        created = self.add(agent_id="pc")

        [arguments] = self.mount_arguments()
        self.assertEqual(
            (arguments["server"], arguments["port"], arguments["share"], arguments["subfolder"]),
            ("127.0.0.1", 40001, "backups", "vm"),
        )
        self.assertEqual(created["status"], "available")
        self.assertEqual(created["server"], "nas.example")
        self.assertEqual(created["via_agent"], {"id": "pc", "name": "OFFICE-PC", "connected": True})
        self.assertEqual(self.stored(created)["metadata"]["via_port"], 40001)
        self.assertTrue(repository_mounts.is_mounted(self.stored(created)))
        self.assertIsNone(share_mount.unmounted_share_message(self.stored(created)))

    def test_a_share_with_other_files_is_searched_once_and_not_for_long(self) -> None:
        limits: list[int] = []

        def listing(_repository, _path, *, recursive, timeout):
            limits.append(timeout)
            raise StorageToolError("it timed out")

        with (
            patch.object(repository_catalog, "_catalog_usable", return_value=True),
            patch.object(repository_catalog, "_is_new_folder", return_value=False),
            patch.object(repository_catalog, "read_marker", return_value=None),
            patch.object(repository_catalog, "write_marker"),
            patch.object(repository_catalog, "list_repository_names", side_effect=listing),
        ):
            created = self.add(agent_id="pc")
            self.assertEqual(limits, [repository_catalog.DEVICE_LISTING_SECONDS])
            self.add(name="Direct")
        self.assertEqual(limits[1:], [repository_catalog.LISTING_SECONDS])
        self.assertIn("it timed out", " ".join(created["warnings"]))
        self.assertIn(created["id"], REPOSITORIES)

    def test_a_repository_without_a_device_is_as_before(self) -> None:
        for number, given in enumerate(({}, {"agent_id": ""}, {"agent_id": None})):
            with self.subTest(given=given):
                created = self.add(name=f"NAS {number}", **given)
                self.assertNotIn("via_agent", created)
                self.assertNotIn("port", self.mount_arguments()[-1])
                self.assertEqual(self.mount_arguments()[-1]["server"], "nas.example")

    def test_the_connection_test_goes_through_the_device(self) -> None:
        from python.srv.services.engine import repository_checks

        payload = {"type": "smb", "address": "\\\\nas\\backups", "username": "me", "password": PASSWORD, "agent_id": "pc"}
        result = repository_checks.test_smb_connection(payload)
        self.assertEqual(result["status"], "success")
        self.assertIn("\\\\nas\\backups", result["message"])
        self.assertEqual(self.mount_arguments()[0]["port"], 40001)
        self.assertEqual(self.broker.mounts, {})

    def test_what_cannot_go_through_a_device_is_refused(self) -> None:
        for changes, code, words in (
            ({"agent_id": "nobody"}, "agent_not_found", "nobody"),
            ({"agent_id": "old"}, "device_too_old", "1.5.0"),
            ({"agent_id": "pc", "path": "/mnt/nas"}, "invalid_repository", "not path"),
            ({"agent_id": "pc", "type": "local", "path": "/mnt/nas", "address": None}, "invalid_repository", "agent_id"),
            ({"agent_id": "pc", "host_username": "host", "host_password": "x"}, "invalid_repository", "host account"),
        ):
            with self.subTest(changes=changes):
                error = self.refused(lambda changes=changes: self.add(**changes))
                self.assertEqual(error.code, code, error.message)
                self.assertIn(words, error.message)
        self.assertEqual((self.broker.calls, REPOSITORIES), ([], {}))

    def test_a_file_server_the_device_does_not_reach_is_named(self) -> None:
        self.unreachable.add("nas.example")
        error = self.refused(lambda: self.add(agent_id="pc"))
        self.assertEqual(error.code, "share_not_reached")
        self.assertIn("OFFICE-PC does not reach the file server nas.example on port 445", error.message)
        self.assertEqual(self.broker.calls, [])

    def test_a_refused_mount_names_the_share_and_not_this_machine(self) -> None:
        from python.srv.core import broker_client

        self.broker.refuse["mount"] = broker_client.BrokerRefused(
            "refused", "//127.0.0.1/backups/vm could not be mounted: mount error 13 (Permission denied)"
        )
        error = self.refused(lambda: self.add(agent_id="pc"))
        self.assertIn("//nas.example/backups/vm could not be mounted", error.message)
        self.assertIn("OFFICE-PC", error.message)
        self.assertNotIn("127.0.0.1", error.message)

    def test_nothing_of_the_folder_is_touched_while_the_device_is_away(self) -> None:
        created = self.add(agent_id="pc")
        self.connected.clear()
        with patch.object(repository_records.shutil, "disk_usage", side_effect=AssertionError("touched")), patch.object(
            repository_records, "_local_path_permissions", side_effect=AssertionError("touched")
        ):
            shown = self.shown(created)
        self.assertEqual((shown["status"], shown["storage"]["available"]), ("unavailable", False))
        self.assertIn("OFFICE-PC", shown["storage"]["error"])
        self.assertIn("not connected", shown["storage"]["error"])
        self.assertFalse(shown["via_agent"]["connected"])
        with self.assertRaises(ApiError) as caught:
            repository_mounts.ensure_mounted(self.stored(created))
        self.assertEqual(caught.exception.code, "device_offline")

    def test_the_share_is_mounted_when_its_device_connects(self) -> None:
        created = self.add(agent_id="pc")
        other = self.add(name="Other", agent_id="fs")
        self.broker.mounts.clear()
        self.broker.write()
        self.broker.calls.clear()
        repository_mounts.mount_through("pc")
        self.assertTrue(repository_mounts.is_mounted(self.stored(created)))
        self.assertFalse(repository_mounts.is_mounted(self.stored(other)))

    def test_a_restarted_server_asks_for_the_same_port_and_keeps_the_mount(self) -> None:
        created = self.add(agent_id="pc")
        self.broker.calls.clear()
        self.preferred.clear()
        repository_mounts.ensure_mounted(self.stored(created))
        self.assertEqual((self.preferred, self.broker.calls), ([40001], []))

    def test_another_port_mounts_the_share_again_and_is_kept(self) -> None:
        created = self.add(agent_id="pc")
        self.broker.calls.clear()
        self.ports["pc"] = 40009
        repository_mounts.ensure_mounted(self.stored(created))
        self.assertEqual(self.broker.operations(), ["unmount", "mount"])
        self.assertEqual(self.mount_arguments()[-1]["port"], 40009)
        self.assertEqual(self.stored(created)["metadata"]["via_port"], 40009)

    def test_another_device_and_the_direct_way_are_an_edit(self) -> None:
        from python.srv.services.engine import repository_admin

        created = self.add(agent_id="pc")
        self.broker.calls.clear()
        edited = repository_admin.edit_repository_record(created["id"], {"agent_id": "fs"})
        self.assertEqual(self.broker.operations(), ["mount.trial", "unmount.trial", "unmount", "mount"])
        self.assertEqual((edited["via_agent"]["name"], self.mount_arguments()[-1]["port"]), ("FS01", 40002))
        self.assertEqual(self.stored(created)["metadata"]["via_port"], 40002)

        edited = repository_admin.edit_repository_record(created["id"], {"agent_id": ""})
        self.assertNotIn("via_agent", edited)
        self.assertEqual(self.mount_arguments()[-1]["server"], "nas.example")
        self.assertNotIn("port", self.mount_arguments()[-1])
        self.assertTrue(Path(edited["path"]).is_dir())

    def test_a_share_that_went_away_while_writing_is_explained(self) -> None:
        created = self.add(agent_id="pc")
        self.assertIsNone(repository_mounts.share_lost_message(self.stored(created)))
        self.connected.clear()
        self.assertIn("OFFICE-PC", repository_mounts.share_lost_message(self.stored(created)))
