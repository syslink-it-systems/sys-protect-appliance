# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from python.srv.core.mongo_db_wrapper import AGENTS, BACKUPS, JOBS, TASKS
from python.srv.services import provider_usage
from python.srv.services.api_errors import ApiError
from python.srv.services.engine import job_records
from python.srv.services.file_backup import job as file_backup_job

CLOUD = {"ABR_EDITION": "cloud", "ABR_PUBLIC_URL": "https://customer.example.com"}


def vm_job(job_id: str, vms: list[str], **more) -> dict:
    return {"id": job_id, "name": job_id, "job_type": "backup", "inventory_id": "inv", "vm_ids": vms, "vm_names": vms, "repo_id": "r", **more}


def file_job(job_id: str, agents: list[str], **more) -> dict:
    return {"id": job_id, "name": job_id, "job_type": "file-backup", "file_backup": {
        "agents": [{"id": agent, "name": agent, "set_id": agent} for agent in agents], "repository_id": "r", "paths": ["C:\\"]}, **more}


class ProviderCase(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.usage, self.limits = Path(folder.name) / "usage.json", Path(folder.name) / "limits.json"
        for patched in (
            patch.dict(os.environ, CLOUD),
            patch.dict(JOBS, clear=True), patch.dict(AGENTS, clear=True), patch.dict(BACKUPS, clear=True), patch.dict(TASKS, clear=True),
            patch.object(provider_usage, "USAGE_FILE", self.usage), patch.object(provider_usage, "LIMITS_FILE", self.limits),
        ):
            patched.start()
            self.addCleanup(patched.stop)

    def add(self, *jobs: dict) -> None:
        JOBS.update({job["id"]: job for job in jobs})


class UsageTests(ProviderCase):
    def test_each_machine_counts_once(self) -> None:
        self.add(
            vm_job("a", ["1", "2"]), vm_job("b", ["2", "3"]), vm_job("c", ["2"], inventory_id="other"),
            {"id": "copy", "name": "copy", "job_type": "backup-copy", "vm_ids": ["1", "9"]},
            file_job("f", ["pc1", "pc2"]), vm_job("g", [], file_backup={"agents": [{"id": "pc2", "name": "pc2", "set_id": "g"}]}),
        )
        BACKUPS.update({"p1": {"id": "p1", "size_bytes": 700}, "p2": {"id": "p2", "size_bytes": None}, "p3": {"id": "p3", "size_bytes": "300"}})
        TASKS.update({"t1": {"id": "t1", "status": "running"}, "t2": {"id": "t2", "status": "success"}})
        provider_usage.write()
        found = json.loads(self.usage.read_text())
        self.assertEqual((found["vms"], found["computers"], found["storage_bytes"]), (4, 2, 1000))
        self.assertEqual((found["jobs"], found["running"], found["failed"]), (6, 1, 0))

    def test_workstations_servers_and_web_servers_count_apart(self) -> None:
        AGENTS.update({
            "pc": {"id": "pc", "os_kind": "client"}, "srv": {"id": "srv", "os_kind": "server"},
            "lin": {"id": "lin", "os_kind": "server", "platform": "linux"}, "web": {"id": "web", "platform": "web"},
        })
        self.add(file_job("f", ["pc", "srv", "gone"]), file_job("g", ["lin", "web", "srv"]))
        found = provider_usage.measure()
        self.assertEqual([found[key] for key in ("workstations", "servers", "computers", "websites")], [1, 3, 4, 1])

    def test_a_job_whose_last_run_failed_is_named(self) -> None:
        self.add(vm_job("a", ["1"], last_run={"id": "r1", "session_ids": [], "error": "no", "started_at": "2026-12-01T00:00:00Z"}), vm_job("b", ["2"]))
        found = provider_usage.measure()
        self.assertEqual((found["failed"], found["failed_jobs"], found["last_run"]), (1, ["a"], "2026-12-01T00:00:00Z"))

    def test_the_sizes_of_file_backups_follow_the_repository(self) -> None:
        self.add(file_job("f", ["pc1", "pc2"]))

        def run(name: str, size: int, **more) -> None:
            file_backup_job._remember_result("f", "pc1", {
                "finished_at": "2026-12-01T00:00:00Z", "files": 1, "bytes": 1, "skipped_count": 0,
                "backup": {"name": name, "type": "full", "size_bytes": size, "removed": [], "stored": None, **more},
            })

        run("one", 100)
        run("two", 50)
        self.assertEqual(provider_usage.storage_bytes(), 150)
        run("three", 10, removed=["one"])
        self.assertEqual(provider_usage.storage_bytes(), 60)
        # Somebody removed "two" from the repository by hand
        run("four", 5, stored=["three", "four"])
        self.assertEqual(provider_usage.storage_bytes(), 15)
        self.assertEqual(job_records.normalize_job_record(JOBS["f"])["file_backup"]["agents"][0]["sizes"], {"three": 10, "four": 5})


class LimitTests(ProviderCase):
    def save(self, job: dict) -> None:
        job_records._persist_canonical_job(job)

    def refused(self, job: dict, kind: str) -> None:
        with self.assertRaises(ApiError) as caught:
            self.save(job)
        self.assertEqual((caught.exception.code, caught.exception.details["kind"]), ("provider_limit_reached", kind))
        self.assertNotEqual(JOBS.get(job["id"]), job)

    def test_no_machine_over_the_limit(self) -> None:
        self.limits.write_text('{"vms": 2, "computers": 1}')
        self.save(vm_job("a", ["1", "2"]))
        self.save(vm_job("b", ["2"]))
        self.refused(vm_job("b", ["3"]), "vms")
        self.save(file_job("f", ["pc1"]))
        self.refused(file_job("f", ["pc1", "pc2"]), "computers")

    def test_each_kind_has_a_limit_of_its_own(self) -> None:
        AGENTS.update({"pc": {"id": "pc", "os_kind": "client"}, "web1": {"id": "web1", "platform": "web"}, "web2": {"id": "web2", "platform": "web"}})
        self.limits.write_text('{"workstations": 0, "servers": 5, "websites": 1}')
        self.refused(file_job("f", ["pc"]), "workstations")
        self.save(file_job("f", ["web1"]))
        self.refused(file_job("f", ["web1", "web2"]), "websites")

    def test_a_lower_limit_leaves_what_there_is(self) -> None:
        self.save(vm_job("a", ["1", "2", "3"]))
        self.limits.write_text('{"vms": 1}')
        self.save(vm_job("a", ["1", "2", "3"], name="renamed"))
        self.save(vm_job("a", ["1", "2"]))
        self.refused(vm_job("a", ["1", "2", "3"]), "vms")

    def test_full_storage_takes_no_further_machine(self) -> None:
        self.limits.write_text('{"storage_bytes": 1000}')
        self.save(vm_job("a", ["1"]))
        BACKUPS["p"] = {"id": "p", "size_bytes": 2000}
        self.save(vm_job("a", ["1"], name="renamed"))
        self.refused(vm_job("a", ["1", "2"]), "storage_bytes")

    def test_a_limit_that_makes_no_sense_and_an_appliance_have_none(self) -> None:
        for text in ("", "[]", '{"vms": "1"}', '{"vms": -1}', '{"vms": true}'):
            self.limits.write_text(text)
            self.assertEqual(provider_usage.limits(), {})
        self.limits.write_text('{"vms": 0}')
        self.assertEqual(provider_usage.limits(), {"vms": 0})
        with patch.dict(os.environ, {"ABR_EDITION": "appliance"}):
            self.assertEqual(provider_usage.limits(), {})
            provider_usage.start()
            self.assertIsNone(provider_usage._THREAD)


if __name__ == "__main__":
    unittest.main()
