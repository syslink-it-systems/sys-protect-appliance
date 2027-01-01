# SPDX-License-Identifier: Apache-2.0

"""What a customer uses and may use, between an instance of the cloud edition and the machine it runs on.

The instance writes its figures into a file of its data folder every minute, and the provider's service on the machine
reads them for the portal. The other way the machine puts the customer's limits into a folder the instance can only
read. Neither needs a port, a password or a request to the other side. The appliance does none of this.

A limit never stops a backup: over it, no further machine can be added to a job, and what is in the jobs goes on.
"""

from __future__ import annotations

import json
import logging
import os
import threading
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from python.srv.core import edition
from python.srv.core.mongo_db_wrapper import AGENTS, BACKUPS, JOBS, TASKS, catalog_records
from python.srv.core.utils import utc_now

from .api_errors import api_error
from .machine_platform import WEB, platform_of

LOGGER = logging.getLogger(__name__)

USAGE_FILE = Path("/var/lib/altastor-backup/provider-usage.json")
LIMITS_FILE = Path("/run/sys-protect/limits.json")
INTERVAL_SECONDS = 60
VMS, COMPUTERS, STORAGE = "vms", "computers", "storage_bytes"
# computers is the workstations and servers together, as it was before these were told apart
WORKSTATIONS, SERVERS, WEBSITES = "workstations", "servers", "websites"
LIMITED = {
    VMS: "virtual machines",
    COMPUTERS: "computers",
    WORKSTATIONS: "workstations",
    SERVERS: "servers",
    WEBSITES: "web servers",
}
MAX_NAMED_JOBS = 10
ACTIVE = frozenset({"queued", "pending", "running", "stopping"})
_STOP = threading.Event()
_THREAD: threading.Thread | None = None


def machines(jobs: Iterable[dict[str, Any]]) -> dict[str, set[Any]]:
    """The VMs, the computers with the agent and the web servers that jobs back up, each once. Copies and replicas take
    them from a backup job."""
    from .file_backup import job_settings

    vms: set[tuple[str, str]] = set()
    computers: set[str] = set()
    for job in jobs:
        if str(job.get("job_type") or "backup") == "backup":
            vms.update((str(job.get("inventory_id") or ""), str(vm_id)) for vm_id in job.get("vm_ids") or [])
        if job_settings.backs_up_files(job):
            computers.update(member["id"] for member in job_settings.members_of(job))
    found: dict[str, set[Any]] = {VMS: vms, COMPUTERS: set(), WORKSTATIONS: set(), SERVERS: set(), WEBSITES: set()}
    for agent_id in computers:
        record = AGENTS.get(agent_id)
        if platform_of(record) == WEB:
            found[WEBSITES].add(agent_id)
            continue
        found[COMPUTERS].add(agent_id)
        found[WORKSTATIONS if (record or {}).get("os_kind") == "client" else SERVERS].add(agent_id)
    return found


def storage_bytes() -> int:
    """What the backups hold in the repositories, as the catalog knows it."""
    from .file_backup import job_settings

    total = 0
    for point in catalog_records(BACKUPS):
        try:
            total += max(int(point.get("size_bytes") or 0), 0)
        except (TypeError, ValueError):
            continue
    for job in catalog_records(JOBS):
        if job_settings.backs_up_files(job):
            total += sum(sum(member["sizes"].values()) for member in job_settings.members_of(job, former=True))
    return total


def measure() -> dict[str, Any]:
    from .engine import job_views

    jobs = catalog_records(JOBS)
    protected = machines(jobs)
    failed, warned, last = [], 0, ""
    for job in jobs:
        run = job_views.job_run_summary(job)
        if run is None:
            continue
        last = max(last, str(run.get("finished_at") or ""))
        if run["result"] == "failed" and not run["retry_at"]:
            failed.append(str(job.get("name") or job.get("id")))
        warned += run["result"] == "warning"
    return {
        "at": utc_now(),
        **{key: len(found) for key, found in protected.items()},
        STORAGE: storage_bytes(),
        "jobs": len(jobs),
        "failed": len(failed),
        "failed_jobs": sorted(failed)[:MAX_NAMED_JOBS],
        "warned": warned,
        "last_run": last or None,
        # The machine restarts an instance for an update only when nothing runs in it
        "running": sum(1 for task in catalog_records(TASKS) if str(task.get("status") or "") in ACTIVE),
    }


def write() -> None:
    new = USAGE_FILE.with_name(USAGE_FILE.name + ".new")
    new.write_text(json.dumps(measure()), encoding="utf-8")
    os.replace(new, USAGE_FILE)


def _loop() -> None:
    while True:
        try:
            write()
        except Exception:
            LOGGER.exception("Could not write what this instance uses")
        if _STOP.wait(INTERVAL_SECONDS):
            return


def start() -> None:
    global _THREAD
    if not edition.is_cloud() or _THREAD is not None:
        return
    _STOP.clear()
    _THREAD = threading.Thread(target=_loop, name="provider-usage", daemon=True)
    _THREAD.start()


def stop() -> None:
    global _THREAD
    if _THREAD is None:
        return
    _STOP.set()
    _THREAD.join(timeout=10)
    _THREAD = None


def limits() -> dict[str, int]:
    """The customer's limits; one that is not set is not in it."""
    if not edition.is_cloud():
        return {}
    try:
        found = json.loads(LIMITS_FILE.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as exc:
        LOGGER.warning("The provider's limits cannot be read, so none holds: %s", exc)
        return {}
    if not isinstance(found, dict):
        return {}
    return {key: found[key] for key in (*LIMITED, STORAGE) if type(found.get(key)) is int and found[key] >= 0}


def ensure_room(changed: dict[str, Any]) -> None:
    """Refuse a new or changed job that backs up more machines than before and more than the customer may."""
    allowed = limits()
    if not allowed:
        return
    jobs = catalog_records(JOBS)
    before = machines(jobs)
    after = machines([*(job for job in jobs if job.get("id") != changed.get("id")), changed])
    for key, what in LIMITED.items():
        if len(after[key]) <= len(before[key]):
            continue
        if key in allowed and len(after[key]) > allowed[key]:
            raise api_error(
                409,
                "provider_limit_reached",
                f"Your contract covers {allowed[key]} {what}, and with this job it would be {len(after[key])}. Ask your "
                "provider for more, or take others out of the jobs. The backups you have go on.",
                limit=allowed[key],
                kind=key,
            )
        if STORAGE in allowed and storage_bytes() > allowed[STORAGE]:
            raise api_error(
                409,
                "provider_limit_reached",
                f"The backups hold more than the {allowed[STORAGE] / 10**9:.0f} GB your contract covers, so no further "
                "machine can be added. Ask your provider for more, or keep fewer backups. The backups you have go on.",
                limit=allowed[STORAGE],
                kind=STORAGE,
            )
