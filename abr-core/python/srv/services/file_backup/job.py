# SPDX-License-Identifier: Apache-2.0
# Copyright © 2026 Norvitex OÜ (AltaStor.com)

"""Making, running and storing a file-backup job.

A job backs up any number of machines; a run has a session for each, and each keeps backups of its own. A backup job
may have machines beside its VMs, which run the same way under its schedule.

A session opens an order for its machine's agent and waits while the agent works: the session's progress shows what has come
in, and a stop of the session cancels the order, which the agent learns from the answer to its next part.
The run fails when the agent does not take the order in time, when it stops sending, or when it reports a failure.
A finished archive goes into the repository's folder .abr-files as <set ID>_<time>, the set ID being the job's for
its first machine and one of its own for each other (job_settings.py), and the newest keep of the machine stay there, with the backups they build on (chain.py).

An incremental or differential job hands its agent the index of the backup it builds on; the agent sends what changed
since. Whenever that is not possible, since there is no backup yet, its index or a backup of its chain is gone, or the
last full is older than the job allows, the run is a full one.
"""

from __future__ import annotations

import contextlib
import logging
import tarfile
import tempfile
import time
import zlib
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable
from uuid import uuid4

from python.srv.core.storage_tool import (
    StorageToolError,
    file_backup_folder,
    is_s3_repository,
    list_repository_names,
    load_metadata_to_file,
    remove_disk_tool_backup,
    save_metadata,
)
from python.srv.services import website_access
from python.srv.services.api_errors import api_error
from python.srv.services.machine_platform import WEB, WINDOWS, has_posix_paths, platform_of

from . import chain, job_settings, orders, web_worker
from .chain import OBJECT_NAME
from .job_settings import TASK_TYPE, WORKER_MODE, settings_of

logger = logging.getLogger(__name__)

ProgressCallback = Callable[[dict[str, Any]], None] | None

# The first agent that sends only what changed since an earlier backup
BASE_AGENT_VERSION = "1.3.0"
# The first agent that writes its archive to a share itself
STORAGE_AGENT_VERSION = "1.5.0"
# How long an order may wait for its agent to take it, and how long the agent may stay silent while it sends
PICKUP_TIMEOUT_SECONDS = 15 * 60
STALL_TIMEOUT_SECONDS = 10 * 60
WAIT_STEP_SECONDS = 5.0
LIST_TIMEOUT_SECONDS = 300
REMOVE_TIMEOUT_SECONDS = 300
# The tool's time to store an archive: a quarter of an hour, and a minute more for each 1 GiB
SAVE_TIMEOUT_SECONDS = 900
SAVE_SECONDS_PER_GIB = 60
# A run starts minutes or hours before its backup is stored: a full that is this much younger than the job's days
# counts as old enough, so that a weekly full stays on its day
FULL_AGE_TOLERANCE = timedelta(hours=6)


def resolve_agent(*, agent_id: str = "", name: str = "") -> dict[str, Any]:
    from python.srv.core.mongo_db_wrapper import AGENTS

    if agent_id:
        record = AGENTS.get(agent_id)
    else:
        matches = [entry for entry in AGENTS.values() if str(entry.get("hostname") or "").lower() == name.lower()]
        if len(matches) > 1:
            raise api_error(409, "agent_ambiguous", f"More than one agent is called {name}: name it by agent_id")
        record = matches[0] if matches else None
    if not isinstance(record, dict):
        raise api_error(404, "agent_not_found", f"Agent {agent_id or name} not found.", id=agent_id or None)
    return record


def resolve_agents(job: dict[str, Any], payload: dict[str, Any]) -> list[dict[str, Any]] | None:
    """The machines a request names, with agent_ids or, for one alone, agent_id or agent; None when it names none.

    A machine the job has already may stay when its agent is gone from the inventory, so that the rest can be changed.
    """
    raw = payload.get("agent_ids")
    if raw is None:
        agent_id = str(payload.get("agent_id") or "").strip()
        name = str(payload.get("agent") or "").strip()
        return [resolve_agent(agent_id=agent_id, name=name)] if agent_id or name else None
    if isinstance(raw, str):
        raw = raw.split(",")
    if not isinstance(raw, list):
        raise api_error(422, "invalid_job", "agent_ids is a list of agent IDs")
    ids = list(dict.fromkeys(text for value in raw if (text := str(value or "").strip())))
    if len(ids) > job_settings.MAX_AGENTS:
        raise api_error(422, "invalid_job", f"A job backs up at most {job_settings.MAX_AGENTS} machines")
    known = {entry["id"]: {"id": entry["id"], "hostname": entry["name"]} for entry in job_settings.members_of(job)}
    from python.srv.core.mongo_db_wrapper import AGENTS

    return [known[value] if value in known and value not in AGENTS else resolve_agent(agent_id=value) for value in ids]


def resolve_repository(payload: dict[str, Any], *, required: bool) -> dict[str, Any] | None:
    from python.srv.core.storage_tool import is_abr_repository
    from python.srv.services.engine import repository_records

    repositories = repository_records.selected_repositories(payload)
    if not repositories:
        if required:
            raise api_error(422, "invalid_job", "A file-backup job needs the repository its backups go into (--repo)")
        return None
    if len(repositories) > 1:
        raise api_error(422, "invalid_job", "A file-backup job stores its backups in one repository")
    repository = repositories[0]
    if not is_abr_repository(repository):
        raise api_error(
            422,
            "invalid_job",
            f"Repository {repository.get('name')} cannot hold file backups: choose a local, SMB or S3 repository",
        )
    return repository


def apply_file_backup_settings(job: dict[str, Any], payload: dict[str, Any], *, creating: bool) -> bool:
    agents = resolve_agents(job, payload)
    repository = resolve_repository(payload, required=creating)
    changed = job_settings.apply_settings(job, payload, agents=agents, repository=repository, creating=creating)
    _check_machines(job)
    return changed


def _check_machines(job: dict[str, Any]) -> None:
    """The machines of a job have the kind of paths that its folders are."""
    from python.srv.core.mongo_db_wrapper import AGENTS

    posix = job_settings.are_posix(settings_of(job).get("paths") or [])
    for member in job_settings.members_of(job):
        record = AGENTS.get(member["id"])
        if record is not None and has_posix_paths(record) != posix:
            raise api_error(
                422,
                "invalid_job",
                f"{member['name']} is not a machine with folders such as {'/home' if posix else 'C:' + chr(92) + 'Users'}: "
                "Windows machines need a job of their own, apart from Linux machines and web servers",
            )


def apply_group_settings(job: dict[str, Any], payload: dict[str, Any], *, backup_mode: str) -> bool:
    """Take the file_backup of a request into a backup job: the machines it backs up beside its VMs, and what
    of them. The repository and the backup mode are the job's. Answers whether anything changed."""
    from python.srv.core.mongo_db_wrapper import REPOSITORIES
    from python.srv.core.storage_tool import is_abr_repository

    requested = payload.get("file_backup")
    if requested is not None and not isinstance(requested, dict):
        raise api_error(422, "invalid_job", "file_backup must be an object")
    requested = {key: value for key, value in (requested or {}).items() if value is not None}
    foreign = sorted(set(requested) - job_settings.GROUP_FIELDS)
    if foreign:
        raise api_error(422, "invalid_job", f"{', '.join(foreign)} do not apply to the file_backup of a backup job")
    changed = False
    if requested:
        agents = resolve_agents(job, requested)
        if not settings_of(job) and not agents and not requested.get("paths"):
            return False  # a job without machines, as it was
        changed = job_settings.apply_settings(job, requested, agents=agents, repository=None, creating=False)
        if "keep" not in settings_of(job):
            job["file_backup"]["keep"] = job_settings.DEFAULT_KEEP
    if not settings_of(job):
        return changed
    job["file_backup"]["backup_mode"] = backup_mode
    if job_settings.members_of(job):
        if not settings_of(job).get("paths"):
            job_settings.normalize_paths([])  # raises: the machines need folders
        _check_machines(job)
        repository = REPOSITORIES.get(str(job.get("repo_id") or ""))
        if isinstance(repository, dict) and not is_abr_repository(repository):
            raise api_error(
                422,
                "invalid_job",
                f"Repository {repository.get('name')} cannot hold the files of machines: choose a local, SMB "
                "or S3 repository",
            )
    return changed


def create_file_backup_sessions(
    job: dict[str, Any], *, trigger: str, run_id: str, force_full: bool = False
) -> list[dict[str, Any]]:
    """One session for each machine of the job; none for a job that has no machine yet."""
    return [
        _create_session(job, member, trigger=trigger, run_id=run_id, force_full=force_full)
        for member in job_settings.members_of(job)
    ]


def _create_session(
    job: dict[str, Any], member: dict[str, Any], *, trigger: str, run_id: str, force_full: bool
) -> dict[str, Any]:
    from python.srv.core.mongo_db_wrapper import persist_task
    from python.srv.core.utils import utc_now
    from python.srv.services.engine import session_records

    settings = settings_of(job)
    name = member["name"] or member["id"]
    now = utc_now()
    task = {
        "id": str(uuid4()),
        "job_id": str(job["id"]),
        "task_type": TASK_TYPE,
        "hypervisor_id": "",
        "resource_type": "files",
        "resource_external_id": member["id"],
        "resource_name": name,
        "vm_name": name,
        "status": "queued",
        "trigger": trigger,
        "run_id": run_id,
        "parameters": {
            "agent_id": member["id"],
            "vm_name": name,
            "repository_id": settings.get("repository_id"),
            **({"force_full": True} if force_full else {}),
        },
        "result": {"progress": 0, "worker_mode": WORKER_MODE},
        "created_at": now,
        "updated_at": now,
        "logs": [],
    }
    session_records._append_task_log(
        task,
        level="info",
        message=(
            f"File backup of job {job.get('name')}: {', '.join(settings.get('paths') or [])} of {name} go into repository "
            f"{settings.get('repository_name') or settings.get('repository_id')}, trigger {trigger}"
        ),
        component="session",
    )
    persist_task(task)
    return task


# ---- a run -----------------------------------------------------------------------------------------------------


def _report(progress_callback: ProgressCallback, progress: int, message: str, **extra: Any) -> None:
    from python.srv.core.utils import utc_now

    if progress_callback is None:
        return
    progress_callback(
        {
            "stage": extra.pop("stage", "file-backup"),
            "progress": progress,
            "message": message,
            "worker_mode": WORKER_MODE,
            "updated_at": utc_now(),
            **extra,
        }
    )


def _size_text(size: int) -> str:
    value = float(size)
    for unit in ("bytes", "KiB", "MiB", "GiB", "TiB"):
        if value < 1024 or unit == "TiB":
            return f"{int(value)} {unit}" if unit == "bytes" else f"{value:.1f} {unit}"
        value /= 1024
    return f"{size} bytes"


def _run_context(task: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any]]:
    """The settings of the task's job, the machine as the job has it, its agent and the repository."""
    from python.srv.core.mongo_db_wrapper import AGENTS, JOBS, REPOSITORIES
    from python.srv.services.engine import job_records

    job = JOBS.get(str(task.get("job_id") or ""))
    if not isinstance(job, dict):
        raise RuntimeError("The file-backup job of this session is no longer in the catalog")
    normalized = job_records.normalize_job_record(job)
    settings = settings_of(normalized)
    agent_id = str((task.get("parameters") or {}).get("agent_id") or task.get("resource_external_id") or "")
    member = next((entry for entry in job_settings.members_of(normalized) if entry["id"] == agent_id), None)
    if member is None:
        raise RuntimeError(f"The machine {task.get('vm_name') or agent_id} was taken out of the job")
    agent = AGENTS.get(agent_id)
    if not isinstance(agent, dict):
        raise RuntimeError(
            f"The machine {member['name'] or agent_id} is no longer in the inventory: add it there and to the "
            "job again, or take it out of the job"
        )
    repository = REPOSITORIES.get(str(settings.get("repository_id") or ""))
    if not isinstance(repository, dict):
        raise RuntimeError(f"Repository {settings.get('repository_name') or settings.get('repository_id')} is no longer in the catalog")
    return settings, member, agent, repository


def _wait_for_agent(
    order: orders.Order, agent: dict[str, Any], progress_callback: ProgressCallback, clock: Callable[[], float]
) -> None:
    """Wait until the agent finished or failed the order, reporting what has come in. Raises RuntimeError when the
    agent fails it or goes silent; the progress callback raises when the session is stopped."""
    name = agent.get("hostname") or agent.get("id")
    started = clock()
    last_bytes = -1
    while True:
        state = order.state
        if state == orders.FINISHED:
            return
        if state == orders.FAILED:
            raise RuntimeError(f"The agent on {name} could not back up the files: {order.message}")
        if state == orders.CANCELLED:
            raise RuntimeError(order.message or "The order was cancelled")
        idle = time.monotonic() - order.last_activity
        if state == orders.QUEUED and order.handed_over == 0 and clock() - started > PICKUP_TIMEOUT_SECONDS:
            raise RuntimeError(
                f"The agent on {name} did not report in for {PICKUP_TIMEOUT_SECONDS // 60} minutes, so it did not "
                "take the backup: the machine is off, asleep or cannot reach this server"
            )
        if (state == orders.RECEIVING or order.handed_over) and idle > STALL_TIMEOUT_SECONDS:
            raise RuntimeError(
                f"The agent on {name} sent nothing for {STALL_TIMEOUT_SECONDS // 60} minutes: the machine was turned "
                "off or lost its connection, or the agent was restarted"
            )
        if state == orders.QUEUED:
            _report(
                progress_callback,
                1,
                f"Waiting for the agent on {name} to take the backup" if order.handed_over == 0 else f"The agent on {name} is reading the files",
                stage="waiting",
                log_entry=last_bytes < 0,
            )
            last_bytes = max(last_bytes, 0)
        else:
            # Reported on every step, also without news: the callback is where a stop of the session shows
            last_bytes = max(order.received_bytes, order.written_bytes)
            _report(
                progress_callback,
                5,
                f"{name} wrote {_size_text(last_bytes)} to the share"
                if order.written_bytes
                else f"Received {_size_text(last_bytes)} from {name}",
                stage="receive",
                transferred_bytes=last_bytes,
                log_entry=False,
            )
        orders.wait(order, WAIT_STEP_SECONDS)


def _object_time() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


# A folder repository (local, SMB) holds the archive as a plain file, <job ID>_<time>.tar, which any tar reads and
# which needs no tool; an S3 repository takes it through the disk tool, as a metadata object.
ARCHIVE_SUFFIX = ".tar"
# The index of a backup beside it (chain.py): <name>.index.gz in a folder, the metadata object <name>.index in S3
FOLDER_INDEX_SUFFIX = f"{chain.INDEX_SUFFIX}.gz"


def _in_folder(repository: dict[str, Any]) -> bool:
    return not is_s3_repository(repository)


def stored_names(repository: dict[str, Any], set_id: str) -> list[str]:
    """The backups of one machine of a job (its set ID, job_settings.members_of) in a repository, newest first. Raises StorageToolError (S3) or OSError (a folder) when it
    cannot be listed."""
    from python.srv.services.managed_shares import device_problem

    offline = device_problem(repository)
    if offline:
        raise OSError(offline)
    where = file_backup_folder(repository)
    if _in_folder(repository):
        folder = Path(where)
        entries = [path.name.removesuffix(ARCHIVE_SUFFIX) for path in folder.glob(f"*{ARCHIVE_SUFFIX}")] if folder.is_dir() else []
    else:
        _, metadata = list_repository_names(repository, where, recursive=False, timeout=LIST_TIMEOUT_SECONDS)
        entries = [name.removesuffix(".abrm") for name in metadata]
    found = []
    for name in entries:
        match = OBJECT_NAME.match(name)
        if match and match.group("job") == set_id:
            found.append((match.group("time"), name))
    return [name for _, name in sorted(found, reverse=True)]


def _save(
    repository: dict[str, Any], where: str, name: str, archive: Any, size: int, *, suffix: str = ARCHIVE_SUFFIX
) -> None:
    import os
    import shutil

    if not _in_folder(repository):
        save_metadata(
            repository,
            where,
            name,
            "",
            source=archive,
            timeout=SAVE_TIMEOUT_SECONDS + SAVE_SECONDS_PER_GIB * (size // (1024**3)),
            create_folder=True,
        )
        return
    folder = Path(where)
    if not folder.parent.is_dir():
        raise RuntimeError(f"The folder of repository {repository.get('name')}, {folder.parent}, is not there")
    folder.mkdir(mode=0o750, exist_ok=True)
    target = folder / f"{name}{suffix}"
    partial = folder / f".{name}{suffix}.partial"
    try:
        shutil.copyfile(archive, partial)
        os.chmod(partial, 0o640)
        os.replace(partial, target)
    except BaseException:
        partial.unlink(missing_ok=True)
        raise


def _remove(repository: dict[str, Any], where: str, name: str) -> None:
    """Remove a backup, and its index first: an index that stays behind would be of no use."""
    if _in_folder(repository):
        (Path(where) / f"{name}{FOLDER_INDEX_SUFFIX}").unlink(missing_ok=True)
        (Path(where) / f"{name}{chain.CONTENTS_SUFFIX}").unlink(missing_ok=True)
        (Path(where) / f"{name}{ARCHIVE_SUFFIX}").unlink()
        return
    with contextlib.suppress(StorageToolError):  # a backup of a job in full mode has none
        remove_disk_tool_backup(repository, where, f"{name}{chain.INDEX_SUFFIX}", timeout=REMOVE_TIMEOUT_SECONDS)
    remove_disk_tool_backup(repository, where, name, timeout=REMOVE_TIMEOUT_SECONDS)


def _load_index(repository: dict[str, Any], name: str, folder: Path) -> Path:
    """The stored index of a backup as a file. Raises OSError or StorageToolError when there is none."""
    where = file_backup_folder(repository)
    if _in_folder(repository):
        path = Path(where) / f"{name}{FOLDER_INDEX_SUFFIX}"
        if not path.is_file():
            raise FileNotFoundError(f"{path.name} is not in the repository")
        return path
    target = folder / f"{name}{FOLDER_INDEX_SUFFIX}"
    load_metadata_to_file(repository, where, f"{name}{chain.INDEX_SUFFIX}", target, timeout=LIST_TIMEOUT_SECONDS)
    return target


def choose_base(names: list[str], mode: str, full_every_days: int, now: datetime) -> tuple[str | None, str]:
    """The backup that the next one of a job builds on, or None for a full one, and why. names is newest first."""
    if mode == chain.FULL:
        return None, "every backup of this job is a full one"
    full = next((name for name in names if (entry := chain.parse(name)) and entry.kind == chain.FULL), None)
    if full is None:
        return None, "it is the first of this job in the repository"
    taken = datetime.strptime(chain.parse(full).time, "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc)  # type: ignore[union-attr]
    if full_every_days and now - taken >= timedelta(days=full_every_days) - FULL_AGE_TOLERANCE:
        return None, f"the last full backup is {full_every_days} day(s) old"
    base = names[0] if mode == chain.INCREMENTAL else full
    if chain.layers(base, names) is None:
        return None, f"a backup that {base} builds on is no longer in the repository"
    return base, f"it builds on {base}"


def _base_of_run(
    repository: dict[str, Any],
    set_id: str,
    settings: dict[str, Any],
    folder: Path,
    progress_callback: ProgressCallback,
    *,
    force_full: bool = False,
) -> tuple[str | None, tuple[Path, int, str] | None]:
    """The backup this run builds on, and its index as a file in folder with its size and SHA-256; neither for a full
    backup."""
    from python.srv.services.share_mount import ensure_share_mounted

    mode = job_settings.backup_mode_of(settings)
    if mode == chain.FULL:
        return None, None
    if force_full:
        _report(progress_callback, 1, "This is a full backup: the run was started as one", stage="prepare")
        return None, None
    index = None
    try:
        ensure_share_mounted(repository)
        base, reason = choose_base(
            stored_names(repository, set_id), mode, job_settings.full_every_days_of(settings), datetime.now(timezone.utc)
        )
        if base is not None:
            unpacked = folder / "base.index"
            index = (unpacked, *chain.unpack_index(_load_index(repository, base, folder), unpacked))
    except (StorageToolError, OSError, EOFError, zlib.error) as exc:
        base, reason = None, f"the earlier backups cannot be built on: {exc}"
    kind = "a full" if base is None else "an incremental" if mode == chain.INCREMENTAL else "a differential"
    _report(progress_callback, 1, f"This is {kind} backup: {reason}", stage="prepare")
    return base, index


def _storage_of_run(
    repository: dict[str, Any], agent: dict[str, Any], set_id: str, kind: str, base: str | None
) -> tuple[dict[str, str] | None, str | None]:
    """Where the agent writes the archive itself, the share of a repository that lies behind a device, and the name the
    backup then gets. Neither for a repository this server reaches itself, and for an agent that cannot do that."""
    from python.srv.plugins.hyperv.vhdx_tool import windows_share
    from python.srv.services import managed_shares
    from python.srv.services.agent_tunnel import version_tuple

    share = windows_share(repository)
    if managed_shares.device_of(repository) is None or not share or platform_of(agent) != WINDOWS:
        return None, None
    if version_tuple(agent.get("agent_version")) < version_tuple(STORAGE_AGENT_VERSION):
        return None, None
    folder = Path(file_backup_folder(repository))
    folder.mkdir(mode=0o750, exist_ok=True)
    metadata = repository.get("metadata") or {}
    name = chain.compose(set_id, _object_time(), kind, base)
    storage = {
        "path": f"{share}\\{folder.name}",
        "file": _partial_name(name),
        "username": str(metadata.get("username") or ""),
        "password": managed_shares.password_of(repository),
    }
    return storage, name


def _partial_name(name: str) -> str:
    return f".{name}{ARCHIVE_SUFFIX}.partial"


def _wait_for_device(repository: dict[str, Any], progress_callback: ProgressCallback) -> None:
    """A repository behind a device is there when the device is: a laptop that sleeps over the job's time gets the
    minutes an agent gets."""
    from python.srv.services import agent_tunnel, managed_shares
    from python.srv.services.share_mount import ensure_share_mounted

    device = managed_shares.device_of(repository)
    if device is None:
        return
    message = f"Waiting for the device {agent_tunnel.agent_name(device)}, through which repository {repository.get('name')} is reached"
    shown = {"logged": False}

    def waiting() -> None:
        _report(progress_callback, 1, message, stage="waiting", log_entry=not shown["logged"])
        shown["logged"] = True

    if not agent_tunnel.wait_connected(device, PICKUP_TIMEOUT_SECONDS, step=WAIT_STEP_SECONDS, on_wait=waiting):
        raise RuntimeError(agent_tunnel.offline_message(device))
    ensure_share_mounted(repository)


def _keep_written(
    repository: dict[str, Any], where: str, left_as: str, name: str, order: orders.Order, warnings: list[str]
) -> int:
    """Take the archive the agent wrote to the share into the backups, with its list of contents. Answers its size."""
    folder = Path(where)
    partial = folder / left_as
    expected = int(order.report.get("stored_bytes") or 0)
    try:
        actual = partial.stat().st_size
    except OSError as exc:
        raise RuntimeError(f"The archive the agent wrote is not in repository {repository.get('name')}: {exc}") from None
    if actual != expected:
        raise RuntimeError(
            f"The archive in repository {repository.get('name')} has {actual} bytes, and the agent wrote {expected}: the "
            "backup is not kept"
        )
    packed = order.folder / "contents.gz"
    try:
        chain.pack_contents(order.archive, packed)
        _save(repository, where, name, packed, packed.stat().st_size, suffix=chain.CONTENTS_SUFFIX)
    except (OSError, RuntimeError) as exc:
        warnings.append(f"The list of contents of this backup could not be stored, so opening it reads the whole archive: {exc}")
    partial.replace(folder / f"{name}{ARCHIVE_SUFFIX}")
    return expected


def _drop_written(repository: dict[str, Any], set_id: str) -> None:
    """Remove what runs of this machine left in the share without finishing; there is one run of it at a time."""
    from python.srv.services.managed_shares import device_of, device_problem

    if device_of(repository) is None or device_problem(repository):
        return
    folder = Path(file_backup_folder(repository))
    with contextlib.suppress(OSError):
        for left in list(folder.glob(f".{set_id}_*{ARCHIVE_SUFFIX}.partial")):
            with contextlib.suppress(OSError):
                left.unlink()


def _store_index(
    repository: dict[str, Any], where: str, name: str, order: orders.Order, has_base: bool, warnings: list[str]
) -> None:
    """Store what the machine held at this backup beside it, for the next one to build on."""
    packed = order.folder / "new.index"
    try:
        base = chain.read_plain_index(order.base) if has_base else None
        written = bool(order.report.get("stored_bytes"))
        build = chain.build_index_from_contents if written else chain.build_index
        chain.write_index(build(order.archive, base), packed)
        _save(repository, where, _index_name(repository, name), packed, packed.stat().st_size, suffix=FOLDER_INDEX_SUFFIX)
    except (tarfile.TarError, StorageToolError, OSError, ValueError, RuntimeError) as exc:
        warnings.append(f"The list of files of this backup could not be stored, so the next backup is a full one: {exc}")


def _index_name(repository: dict[str, Any], name: str) -> str:
    return name if _in_folder(repository) else f"{name}{chain.INDEX_SUFFIX}"


def _store(
    repository: dict[str, Any],
    set_id: str,
    order: orders.Order,
    keep: int,
    warnings: list[str],
    *,
    base: str | None = None,
    written: str | None = None,
) -> dict[str, Any]:
    """Store the order's archive, with its index when the job is not in full mode, and remove what is beyond keep.
    base is the backup it builds on, None for a full one; written is the name the backup was to have when the agent
    wrote its archive to the share itself."""
    from python.srv.services.share_mount import ensure_share_mounted

    kind = order.mode if base is not None else chain.FULL
    planned = chain.parse(written) if written else None
    name = chain.compose(set_id, planned.time if planned else _object_time(), kind, base)
    where = file_backup_folder(repository)
    # An unmounted share would take the folder onto the server's own disk under the mount point
    ensure_share_mounted(repository)
    if written:
        size = _keep_written(repository, where, _partial_name(written), name, order, warnings)
    else:
        size = order.archive.stat().st_size
        _save(repository, where, name, order.archive, size)
    if order.mode:
        _store_index(repository, where, name, order, base is not None, warnings)
    removed: list[str] = []
    try:
        names = stored_names(repository, set_id)
    except (StorageToolError, OSError) as exc:
        warnings.append(f"The older backups of this job cannot be listed, so none is removed: {exc}")
        names = []
    if names and name not in names:
        warnings.append("The new backup is not in the repository's listing, so no older backup is removed")
        names = []
    kept = chain.kept(names, keep)
    # Newest first, so that what is left when one cannot be removed still has everything it builds on
    for old in [entry for entry in names[keep:] if entry not in kept and entry < name]:
        try:
            _remove(repository, where, old)
        except (StorageToolError, OSError) as exc:
            warnings.append(f"The older backup {old} could not be removed: {exc}")
            continue
        removed.append(old)
    return {
        "name": name,
        # What the repository holds now; None when it could not be listed
        "stored": [entry for entry in names if entry not in removed] or None,
        "type": kind,
        "base": base,
        "folder": where,
        "file": f"{name}{ARCHIVE_SUFFIX}" if _in_folder(repository) else f"{name}.abrm",
        "size_bytes": size,
        "removed": removed,
    }


def run_file_backup(
    task: dict[str, Any], progress_callback: ProgressCallback = None, *, clock: Callable[[], float] = time.monotonic
) -> dict[str, Any]:
    """Have one machine's agent back up the job's folders, and store the archive it sends in the job's repository."""
    from python.srv.core.utils import utc_now

    started = time.time()
    settings, member, agent, repository = _run_context(task)
    job_id = str(task.get("job_id") or "")
    force_full = bool((task.get("parameters") or {}).get("force_full"))
    name = agent.get("hostname") or agent.get("id")
    mode = job_settings.backup_mode_of(settings)
    _wait_for_device(repository, progress_callback)
    _drop_written(repository, member["set_id"])
    with tempfile.TemporaryDirectory(prefix="abr-file-base-") as folder:
        base, index = _base_of_run(
            repository, member["set_id"], settings, Path(folder), progress_callback, force_full=force_full
        )
        kind = mode if base is not None else chain.FULL
        storage, planned = _storage_of_run(repository, agent, member["set_id"], kind, base)
        order = orders.open_order(
            agent_id=str(agent["id"]),
            job_id=job_id,
            task_id=str(task.get("id") or ""),
            paths=list(settings.get("paths") or []),
            excludes=list(settings.get("excludes") or []),
            # The agent is told what this run is: the first run of an incremental job is a full
            mode="" if mode == chain.FULL else mode if base is not None else chain.FULL,
            base_index=index,
            storage=storage,
        )
    if platform_of(agent) == WEB:
        from python.srv.core import mongo_db_wrapper as catalog

        web_worker.start_backup(agent, order, website_access.place_of(str(agent["id"]), catalog))
    warnings: list[str] = []
    try:
        try:
            _wait_for_agent(order, agent, progress_callback, clock)
        except BaseException as exc:
            orders.cancel_order(order, f"The session was stopped: {exc}" if not isinstance(exc, RuntimeError) else str(exc))
            raise
        report = order.report
        written = bool(report.get("stored_bytes"))
        if order.storage and not written:
            line = (
                f"{name} could not write to the share itself, so its files took the way through this server: "
                f"{report.get('storage_problem') or 'the agent gave no reason'}"
            )
            warnings.append(line)
            _report(progress_callback, 90, line, log_level="warn", warning={"code": "share_not_reached", "message": line})
        for entry in report.get("skipped") or []:
            line = f"Skipped {entry['path']}: {entry['message']}"
            warnings.append(line)
            _report(progress_callback, 90, line, log_level="warn", warning={"code": "file_skipped", "message": line})
        if report.get("skipped_count", 0) > len(report.get("skipped") or []):
            more = report["skipped_count"] - len(report.get("skipped") or [])
            line = f"{more} more files or folders were skipped; the agent's log on {name} names them"
            warnings.append(line)
            _report(progress_callback, 90, line, log_level="warn", warning={"code": "file_skipped", "message": line})
        if base is not None and not report.get("used_base"):
            base = None
            line = (
                f"The agent on {name} (version {agent.get('agent_version') or 'unknown'}) did not build on the earlier "
                f"backup and sent every file, so this is a full backup: {mode} backups need agent {BASE_AGENT_VERSION} or "
                "later"
            )
            warnings.append(line)
            _report(progress_callback, 91, line, log_level="warn", warning={"code": "agent_too_old", "message": line})
        _report(
            progress_callback,
            92,
            f"Keeping the {_size_text(report['stored_bytes'])} that {name} wrote to repository {repository.get('name')}"
            if written
            else f"Storing {_size_text(order.received_bytes)} in repository {repository.get('name')}",
            stage="store",
        )
        stored = _store(repository, member["set_id"], order, int(settings.get("keep") or job_settings.DEFAULT_KEEP), warnings, base=base,
                        written=planned if written else None)
    except BaseException:
        if order.storage:
            _drop_written(repository, member["set_id"])
        raise
    finally:
        orders.close_order(order)
    changed = "" if base is None else "changed "
    summary = (
        f"Backed up {report.get('files', 0)} {changed}files ({_size_text(int(report.get('bytes') or 0))}) of {name} into "
        f"repository {repository.get('name')}"
        + (f", {report.get('unchanged', 0)} unchanged, {report.get('removed', 0)} removed" if base is not None else "")
        + (f", {report.get('skipped_count')} skipped" if report.get("skipped_count") else "")
    )
    result = {
        "operation": "file-backup",
        "worker_mode": WORKER_MODE,
        "message": summary,
        "agent": {"id": agent["id"], "name": name},
        "repository": {"id": repository.get("id"), "name": repository.get("name")},
        "backup": stored,
        "files": report.get("files", 0),
        "folders": report.get("folders", 0),
        "bytes": report.get("bytes", 0),
        "backup_type": stored["type"],
        # The session names its type as a VM backup's does
        "resolved_backup_type": "ActiveFull" if stored["type"] == "full" else "Incremental",
        "resolved_backup_reason": None if stored["type"] == "full" else f"Standard{stored['type'].capitalize()}",
        "unchanged": report.get("unchanged", 0),
        "removed": report.get("removed", 0),
        # What the session's counters show: the files' size, and the archive's that came over the network
        "processed_bytes": report.get("bytes", 0),
        "transferred_bytes": report.get("stored_bytes") or order.received_bytes,
        "skipped_count": report.get("skipped_count", 0),
        "warnings": warnings,
        "duration_seconds": round(time.time() - started, 3),
        "finished_at": utc_now(),
    }
    _remember_result(job_id, str(agent["id"]), result)
    _report(progress_callback, 100, summary)
    return result


def _remember_result(job_id: str, agent_id: str, result: dict[str, Any]) -> None:
    from python.srv.core.mongo_db_wrapper import CATALOG_LOCK, JOBS, persist_job

    with CATALOG_LOCK:
        stored = JOBS.get(job_id)
        if not isinstance(stored, dict):
            return
        updated = dict(stored)
        settings = dict(settings_of(updated))
        last_result = {
            "at": result["finished_at"],
            "name": result["backup"]["name"],
            "type": result["backup"]["type"],
            "size_bytes": result["backup"]["size_bytes"],
            "files": result["files"],
            "bytes": result["bytes"],
            "skipped_count": result["skipped_count"],
        }
        backup = result["backup"]

        def sizes(entry: dict[str, Any]) -> dict[str, int]:
            known = {**entry["sizes"], backup["name"]: backup["size_bytes"]}
            gone = set(backup.get("removed") or [])
            held = backup.get("stored")
            return {name: size for name, size in known.items() if name not in gone and (held is None or name in held)}

        settings["agents"] = [
            {**entry, "last_result": last_result, "sizes": sizes(entry)} if entry["id"] == agent_id else entry
            for entry in job_settings.members_of(updated)
        ]
        for key in ("agent_id", "agent_name", "last_result"):
            settings.pop(key, None)
        updated["file_backup"] = settings
        persist_job(updated)
