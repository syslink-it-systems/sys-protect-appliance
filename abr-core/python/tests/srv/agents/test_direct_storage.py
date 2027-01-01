# SPDX-License-Identifier: Apache-2.0
# Copyright © 2026 Norvitex OÜ (AltaStor.com)

"""File backups into a repository behind a device: the agent writes the archive to the share itself and sends its list
of contents, and one that cannot reach the share sends the archive as before."""

from __future__ import annotations

import gzip
import hashlib
import io
import tarfile
from pathlib import Path
from typing import Any
from unittest.mock import patch

from python.srv.core.mongo_db_wrapper import AGENTS, REPOSITORIES
from python.srv.services import agent_tunnel, share_mount
from python.srv.services.file_backup import browse, chain, orders, points

from .test_file_backup import AgentFileCase

FILES = {"C/Users/a.txt": b"alpha", "C/Users/Größe\u00a0b.txt": b"beta" * 5000, "C/Users/empty": b""}


def tar_of(files: dict[str, bytes], folders: tuple[str, ...] = ("C/Users",), removed: tuple[str, ...] = (), mode: bool = False) -> bytes:
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for name in folders:
            info = tarfile.TarInfo(name)
            info.type, info.pax_headers = tarfile.DIRTYPE, {"mtime": "1700000000.5"}
            tar.addfile(info)
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size, info.pax_headers = len(data), {"mtime": "1700000001.1234567"}
            tar.addfile(info, io.BytesIO(data))
        if mode:
            data = "".join(f"R\t{name}\n" for name in removed).encode()
            info = tarfile.TarInfo(chain.CHANGES_MEMBER)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return out.getvalue()


def contents_of(archive: bytes) -> bytes:
    """The list of contents as the agent writes it."""
    lines = []
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        for info in tar.getmembers():
            if info.name == chain.CHANGES_MEMBER:
                lines += [f"{line[0]}\t\t\t\t{line[2:]}" for line in tar.extractfile(info).read().decode().splitlines()]
            elif info.isdir():
                lines.append(f"d\t\t{info.pax_headers['mtime']}\t\t{info.name}")
            else:
                lines.append(f"f\t{info.size}\t{info.pax_headers['mtime']}\t{info.offset_data}\t{info.name}")
    return "".join(f"{line}\n" for line in lines).encode()


class DirectStorageTests(AgentFileCase):
    def setUp(self) -> None:
        super().setUp()
        self.connected = True
        REPOSITORIES["repo-files"] = {
            "id": "repo-files", "name": "Files", "type": "smb", "path": str(self.root),
            "metadata": {
                "managed_mount": True, "server": "NAS", "share": "Backups/PCs", "username": "backup", "password": "pw",
                "via_agent_id": "gateway", "via_port": 40001,
            },
        }
        AGENTS["gateway"] = {"id": "gateway", "hostname": "OFFICE-PC", "agent_version": "1.5.0"}
        self.version = AGENTS[self.agent["agent_id"]]["agent_version"] = "1.5.0"
        self.enterContext(patch.object(agent_tunnel, "is_connected", side_effect=lambda _agent: self.connected))
        self.enterContext(patch.object(share_mount, "ensure_share_mounted"))
        # A test that fails halfway leaves no session behind that waits for its agent
        self.addCleanup(lambda: [orders.cancel_order(order, "the test is over") for order in list(orders._ORDERS.values())])

    def report(self) -> list[dict[str, Any]]:
        # With the agent's version, as a real one sends it
        response = self.client.post(
            "/agent/v1/heartbeat",
            json={"agent_id": self.agent["agent_id"], "agent_key": self.agent["agent_key"], "hostname": "FS01",
                  "agent_version": self.version},
        )
        return response.json()["orders"]

    @property
    def folder(self) -> Path:
        return self.root / ".abr-files"

    def names(self) -> list[str]:
        return sorted(path.name for path in self.folder.iterdir())

    def progress(self, order: dict[str, Any], written: int):
        body = {"agent_id": self.agent["agent_id"], "agent_key": self.agent["agent_key"], "written_bytes": written}
        return self.client.post(f"/agent/v1/orders/{order['id']}/progress", json=body)

    def write_and_finish(self, order: dict[str, Any], archive: bytes, **report: Any):
        (self.folder / order["storage"]["file"]).write_bytes(archive)
        self.assertEqual(self.progress(order, len(archive)).status_code, 200)
        contents = contents_of(archive)
        self.assertEqual(self.send_part(order["id"], 0, contents).status_code, 200)
        return self.finish(order["id"], contents, **{"stored_bytes": len(archive), **report})

    def one_run(self, job: dict[str, Any], archive: bytes, **report: Any) -> dict[str, Any]:
        self.start(job["id"])
        order = self.order()
        self.write_and_finish(order, archive, **report)
        return order

    def test_the_agent_writes_the_archive_to_the_share(self) -> None:
        job = self.create()
        self.start(job["id"])
        order = self.order()
        self.assertEqual(
            {key: order["storage"][key] for key in ("path", "username", "password")},
            {"path": "\\\\NAS\\Backups\\PCs\\.abr-files", "username": "backup", "password": "pw"},
        )
        archive = tar_of(FILES)
        self.write_and_finish(order, archive)
        task = self.ended(job["id"])
        self.assertEqual(task["status"], "completed", task)

        backup = task["result"]["backup"]
        self.assertEqual((backup["type"], backup["size_bytes"]), ("full", len(archive)))
        self.assertEqual(task["result"]["transferred_bytes"], len(archive))
        self.assertEqual(self.names(), [f"{backup['name']}.tar", f"{backup['name']}.toc.gz"])
        self.assertEqual((self.folder / f"{backup['name']}.tar").read_bytes(), archive)
        self.assertNotIn("pw", str({key: value for key, value in task.items()}).replace("pwd", ""))

    def test_a_backup_opens_from_its_list_of_contents_alone(self) -> None:
        job = self.create()
        self.one_run(job, tar_of(FILES))
        name = self.ended(job["id"])["result"]["backup"]["name"]
        point = points.resolve_point(points.point_id("repo-files", name))
        with patch.object(tarfile.TarFile, "getmembers", side_effect=AssertionError("the archive was read through")):
            listed = browse.ArchiveWorker.open(point)
        self.addCleanup(listed.close)
        (self.folder / f"{name}.toc.gz").write_bytes(gzip.compress(b"nonsense\n"))
        read = browse.ArchiveWorker.open(point)
        self.addCleanup(read.close)
        for worker in (listed, read):
            entries = worker.list("C", "/Users")["entries"]
            self.assertEqual({entry["name"]: entry["size"] for entry in entries}, {"a.txt": 5, "empty": 0, "Größe\u00a0b.txt": 20000})
            target = self.root / "out.tar"
            worker.plain_tar([{"volume": "C", "path": "/"}], target)
            with tarfile.open(target) as tar:
                self.assertEqual({info.name: tar.extractfile(info).read() for info in tar if info.isreg()}, FILES)
        self.assertEqual(listed.list("C", "/Users"), read.list("C", "/Users"))

    def test_an_incremental_builds_on_what_the_agent_wrote(self) -> None:
        job = self.create(backup_mode="incremental")
        full = self.one_run(job, tar_of(FILES, mode=True))
        self.assertEqual(full["mode"], "full")
        first = self.ended(job["id"])["result"]["backup"]["name"]
        self.assertEqual(self.names(), [f"{first}.index.gz", f"{first}.tar", f"{first}.toc.gz"])
        from python.srv.core.mongo_db_wrapper import TASKS

        TASKS.clear()
        with patch("python.srv.services.file_backup.job._object_time", return_value="20991231T000000Z"):
            self.start(job["id"])
            order = self.order()
        self.assertEqual(order["mode"], "incremental")
        with tarfile.open(self.folder / f"{first}.tar") as tar:
            self.assertEqual(len(tar.getmembers()), 5)
        index = gzip.decompress((self.folder / f"{first}.index.gz").read_bytes())
        self.assertEqual(order["base"], {"size": len(index), "sha256": hashlib.sha256(index).hexdigest()})
        self.assertIn("f\t5\t1700000001.1234567\tC/Users/a.txt\n", index.decode())
        changed = tar_of({"C/Users/a.txt": b"changed"}, removed=("C/Users/empty",), mode=True)
        self.write_and_finish(order, changed, used_base=True, unchanged=1, removed=1)
        task = self.ended(job["id"])
        self.assertEqual(task["status"], "completed", task)
        name = task["result"]["backup"]["name"]
        self.assertTrue(name.endswith(f"_inc_{first.split('_')[1]}"), name)
        self.assertNotIn("C/Users/empty", gzip.decompress((self.folder / f"{name}.index.gz").read_bytes()).decode())
        worker = browse.ArchiveWorker.open(points.resolve_point(points.point_id("repo-files", name)))
        self.addCleanup(worker.close)
        self.assertEqual({entry["name"]: entry["size"] for entry in worker.list("C", "/Users")["entries"]},
                         {"a.txt": 7, "Größe\u00a0b.txt": 20000})

    def test_a_backup_that_did_not_build_on_its_base_is_kept_as_a_full_one(self) -> None:
        from python.srv.core.mongo_db_wrapper import TASKS

        job = self.create(backup_mode="incremental")
        self.one_run(job, tar_of(FILES, mode=True))
        self.ended(job["id"])
        TASKS.clear()
        with patch("python.srv.services.file_backup.job._object_time", return_value="20991231T000000Z"):
            self.start(job["id"])
            order = self.order()
        self.write_and_finish(order, tar_of(FILES, mode=True))
        backup = self.ended(job["id"])["result"]["backup"]
        self.assertEqual((backup["type"], backup["base"]), ("full", None))
        self.assertTrue(backup["name"].endswith("_20991231T000000Z"))
        self.assertIn(f"{backup['name']}.tar", self.names())

    def test_an_agent_that_does_not_reach_the_share_sends_the_archive(self) -> None:
        job = self.create()
        self.start(job["id"])
        order = self.order()
        archive = tar_of(FILES)
        self.send_part(order["id"], 0, archive)
        self.finish(order["id"], archive, storage_problem="\\\\NAS\\Backups was not found")
        task = self.ended(job["id"])
        self.assertEqual(task["status"], "completed", task)
        self.assertIn("was not found", " ".join(task["result"]["warnings"]))
        self.assertEqual(self.names(), [f"{task['result']['backup']['name']}.tar"])

    def test_an_older_agent_is_offered_no_share(self) -> None:
        self.version = AGENTS[self.agent["agent_id"]]["agent_version"] = "1.4.0"
        job = self.create()
        self.start(job["id"])
        order = self.order()
        self.assertNotIn("storage", order)
        self.assertEqual(self.progress(order, 1).status_code, 409)
        archive = tar_of(FILES)
        self.send_part(order["id"], 0, archive)
        self.finish(order["id"], archive, stored_bytes=5)
        self.assertEqual(self.ended(job["id"])["result"]["backup"]["size_bytes"], len(archive))

    def test_a_repository_this_server_reaches_itself_is_not_given_to_the_agent(self) -> None:
        REPOSITORIES["repo-files"]["metadata"].pop("via_agent_id")
        self.start(self.create()["id"])
        self.assertNotIn("storage", self.order())

    def test_an_archive_cut_short_is_not_kept(self) -> None:
        job = self.create()
        archive = tar_of(FILES)
        self.one_run(job, archive, stored_bytes=len(archive) + 512)
        task = self.ended(job["id"])
        self.assertEqual(task["status"], "failed")
        self.assertIn("the backup is not kept", str(task))
        self.assertEqual(self.names(), [])

    def test_what_an_ended_run_left_goes_with_the_next(self) -> None:
        job = self.create()
        self.start(job["id"])
        order = self.order()
        (self.folder / order["storage"]["file"]).write_bytes(b"half")
        self.finish(order["id"], b"", status="failed", message="the machine shut down")
        self.assertEqual(self.ended(job["id"])["status"], "failed")
        self.assertEqual(self.names(), [])

    def test_a_device_that_is_away_is_waited_for_and_then_named(self) -> None:
        self.connected = False
        self.enterContext(patch("python.srv.services.file_backup.job.PICKUP_TIMEOUT_SECONDS", 0.2))
        job = self.create()
        self.start(job["id"])
        task = self.ended(job["id"])
        self.assertEqual(task["status"], "failed")
        self.assertIn("OFFICE-PC", str(task))
        _found, problems = points.points_of_agent(self.agent["agent_id"])
        self.assertIn("OFFICE-PC", problems[0])
