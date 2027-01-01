# SPDX-License-Identifier: Apache-2.0
# Copyright © 2026 Norvitex OÜ (AltaStor.com)

"""Backup agents on Windows and Linux machines: the inventory sources "Windows Client / Server" and "Linux".

An agent is a service (on Windows sys-protect-agent, built in the abr-disk-tools repository, on Linux the one file
python/srv/linux_agent/sys_protect_agent.py) that always opens the connection itself: it signs up once with a registration token an operator takes from the console, receives an agent key, and
from then on reports in over HTTPS at the interval the server answers. The server never reaches the machine
and holds no credentials of it.

The web servers of the inventory (websites.py) are records of the same kind, without an agent or a key.

The server keeps only digests of the registration tokens and agent keys. A registration token serves any number of
installations until it expires, so one software deployment (GPO, Intune, a script) can sign up many machines. A
machine that signs up again, after a reinstall, keeps its agent record and receives a new key.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import os
import re
import secrets
import shlex
import shutil
import subprocess
import tempfile
import uuid
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from python.srv.core.credential_encryption import token_digest
from python.srv.core.lan_route import DEVICE
from python.srv.core.mongo_db_wrapper import (
    AGENT_TOKENS,
    AGENTS,
    CATALOG_LOCK,
    DIRECTORIES,
    HYPERVISORS,
    REPOSITORIES,
    catalog_records,
    delete_agent,
    delete_agent_token,
    persist_agent,
    persist_agent_token,
)
from python.srv.core.storage_tool import APP_ROOT, REPO_ROOT
from python.srv.services import agent_trust, agent_tunnel, website_access
from python.srv.services.api_errors import api_error
from python.srv.services.machine_platform import LINUX, WEB, WINDOWS, platform_of

logger = logging.getLogger(__name__)

APP_CODE = Path(__file__).resolve().parent.parent

INVENTORY_TYPE = "windows-agent"
INVENTORY_LABEL = "Windows Client / Server"
INSTALLER_NAME = "sys-protect-agent.msi"
INSTALLER_ENV = "ALTASTOR_AGENT_MSI_PATH"
LINUX_INVENTORY_TYPE = "linux-agent"
WEBSITE_INVENTORY_TYPE = "website"
INVENTORY_TYPES = {WINDOWS: INVENTORY_TYPE, LINUX: LINUX_INVENTORY_TYPE, WEB: WEBSITE_INVENTORY_TYPE}
LINUX_AGENT = APP_CODE / "linux_agent" / "sys_protect_agent.py"
LINUX_AGENT_URL = "/agent/v1/linux/sys-protect-agent.py"

POLL_SECONDS = 30
# An agent that has not reported in for this long is shown offline: three missed reports.
OFFLINE_AFTER_SECONDS = 3 * POLL_SECONDS
TOKEN_DAYS_DEFAULT = 7
TOKEN_DAYS_MAX = 30

MAX_NAME_LENGTH = 255
MAX_VOLUMES = 64
MAX_LABEL_LENGTH = 128
AGENT_KEY_PREFIX = "abra_"
REGISTRATION_TOKEN_PREFIX = "abrt_"
MACHINE_ID = re.compile(r"[A-Za-z0-9{}._:-]{1,128}")
# Told of each agent that signed up, with its record (services/directory/rollout.py)
ON_REGISTER: list[Callable[[dict[str, Any]], None]] = []
CONTROL_CHARACTERS = re.compile(r"[\x00-\x1f\x7f]")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(moment: datetime) -> str:
    return moment.isoformat()


def _parse(moment: Any) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(str(moment))
    except (TypeError, ValueError):
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _text(value: Any, field: str, *, limit: int = MAX_NAME_LENGTH, required: bool = False) -> str:
    text = "" if value is None else str(value).strip()
    if required and not text:
        raise api_error(422, "invalid_agent_report", f"{field} is required.", field=field)
    if len(text) > limit or CONTROL_CHARACTERS.search(text):
        raise api_error(
            422,
            "invalid_agent_report",
            f"{field} must be one line of at most {limit} characters.",
            field=field,
        )
    return text


def _size(value: Any, field: str) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise api_error(422, "invalid_agent_report", f"{field} must be a whole number of bytes, 0 or more.", field=field)
    return value


# ------------------------------------------------------------------ installer --


def installer_path() -> Path | None:
    """The agent's MSI the console offers for download: ALTASTOR_AGENT_MSI_PATH, else tools/sys-protect-agent/ of the
    installation or of this checkout. None when there is none."""
    configured = os.environ.get(INSTALLER_ENV, "").strip()
    candidates = [Path(configured).expanduser()] if configured else []
    candidates += [root / "tools" / "sys-protect-agent" / INSTALLER_NAME for root in (APP_ROOT, REPO_ROOT)]
    for candidate in candidates:
        if candidate.is_file():
            return candidate.resolve()
    return None


def require_installer() -> Path:
    path = installer_path()
    if path is None:
        raise api_error(
            404,
            "agent_installer_missing",
            f"The backup server has no agent installer. Build {INSTALLER_NAME} in the abr-disk-tools repository "
            f"and point {INSTALLER_ENV} at it, or put it in tools/sys-protect-agent/ of the installation.",
        )
    return path


# The values written into an MSI's Property table go into an SQL string: only characters that need no quoting.
MSI_VALUE = re.compile(r"[A-Za-z0-9:/._\-\[\]]{1,512}")
MSIBUILD_TIMEOUT_SECONDS = 60


def configured_installer(token: str, server_url: str, thumbprint: str | None) -> Path:
    """A copy of the agent's MSI with SERVER, TOKEN and THUMBPRINT in its Property table, so that a double click
    installs and signs up the agent. A temporary file the caller deletes. Needs msibuild (msitools) on the server."""
    source = require_installer()
    with CATALOG_LOCK:
        _prune_expired_tokens(_now())
        known = bool(token) and token_digest(token) in AGENT_TOKENS
    if not known:
        raise _registration_refused()
    msibuild = shutil.which("msibuild")
    if msibuild is None:
        raise api_error(
            503,
            "agent_installer_not_configurable",
            "The backup server cannot write the settings into the installer: msibuild (package msitools) is not "
            "installed. Download the plain installer and install it with the command shown.",
        )
    values = {"SERVER": server_url, "TOKEN": token, "THUMBPRINT": (thumbprint or "").replace(":", "")}
    for name, value in values.items():
        if value and not MSI_VALUE.fullmatch(value):
            raise api_error(
                422, "agent_installer_not_configurable", f"The {name.lower()} cannot be written into the installer."
            )
    handle, name = tempfile.mkstemp(prefix="sys-protect-agent-", suffix=".msi")
    os.close(handle)
    target = Path(name)
    try:
        shutil.copyfile(source, target)
        queries = [
            f"INSERT INTO `Property` (`Property`, `Value`) VALUES ('{key}', '{value}')"
            for key, value in values.items()
            if value
        ]
        command = [msibuild, str(target)]
        for query in queries:
            command += ["-q", query]
        result = subprocess.run(command, capture_output=True, text=True, timeout=MSIBUILD_TIMEOUT_SECONDS, check=False)
        if result.returncode != 0:
            raise api_error(
                500,
                "agent_installer_not_configurable",
                "The backup server could not write the settings into the installer: "
                f"{(result.stderr or result.stdout).strip()[:300] or 'msibuild failed'}",
            )
    except BaseException:
        target.unlink(missing_ok=True)
        raise
    return target


# ----------------------------------------------------------------- tokens --


def _token_view(record: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": record["id"],
        "created_at": record.get("created_at"),
        "created_by": record.get("created_by"),
        "expires_at": record.get("expires_at"),
        "registrations": int(record.get("registrations") or 0),
    }


def _prune_expired_tokens(now: datetime) -> None:
    for digest, record in list(AGENT_TOKENS.items()):
        expires = _parse(record.get("expires_at"))
        if expires is None or expires <= now:
            delete_agent_token(digest)


def create_registration_token(*, days: Any = None, created_by: str | None = None) -> dict[str, Any]:
    """A new registration token. Its value is returned once and only its digest is kept."""
    if days is None:
        days = TOKEN_DAYS_DEFAULT
    if isinstance(days, bool) or not isinstance(days, int) or not 1 <= days <= TOKEN_DAYS_MAX:
        raise api_error(
            422,
            "invalid_token_lifetime",
            f"valid_days must be a whole number from 1 to {TOKEN_DAYS_MAX}.",
            field="valid_days",
        )
    now = _now()
    token = REGISTRATION_TOKEN_PREFIX + secrets.token_urlsafe(24)
    record = {
        "id": str(uuid.uuid4()),
        "digest": token_digest(token),
        "created_at": _iso(now),
        "created_by": created_by,
        "expires_at": _iso(now + timedelta(days=days)),
        "registrations": 0,
    }
    with CATALOG_LOCK:
        _prune_expired_tokens(now)
        persist_agent_token(record)
    return {**_token_view(record), "token": token}


def list_registration_tokens() -> list[dict[str, Any]]:
    now = _now()
    with CATALOG_LOCK:
        _prune_expired_tokens(now)
        records = list(AGENT_TOKENS.values())
    return sorted((_token_view(record) for record in records), key=lambda item: str(item["created_at"]), reverse=True)


def revoke_registration_token(token_id: str) -> dict[str, Any]:
    with CATALOG_LOCK:
        for digest, record in list(AGENT_TOKENS.items()):
            if record.get("id") == token_id:
                delete_agent_token(digest)
                return {"id": token_id, "removed": True}
    raise api_error(404, "agent_token_not_found", f"Registration token {token_id} not found.", id=token_id)


# ----------------------------------------------------------------- agents --


def _volumes(value: Any) -> list[dict[str, Any]]:
    if value is None:
        return []
    if not isinstance(value, list) or len(value) > MAX_VOLUMES:
        raise api_error(
            422, "invalid_agent_report", f"volumes must be a list of at most {MAX_VOLUMES} volumes.", field="volumes"
        )
    volumes = []
    for index, item in enumerate(value):
        if not isinstance(item, dict):
            raise api_error(422, "invalid_agent_report", "Each volume must be an object.", field=f"volumes[{index}]")
        volumes.append({
            "mount_point": _text(item.get("mount_point"), f"volumes[{index}].mount_point", required=True),
            "label": _text(item.get("label"), f"volumes[{index}].label", limit=MAX_LABEL_LENGTH),
            "file_system": _text(item.get("file_system"), f"volumes[{index}].file_system", limit=32),
            "size_bytes": _size(item.get("size_bytes"), f"volumes[{index}].size_bytes"),
            "free_bytes": _size(item.get("free_bytes"), f"volumes[{index}].free_bytes"),
        })
    return volumes


def _machine_report(payload: dict[str, Any]) -> dict[str, Any]:
    return {
        "hostname": _text(payload.get("hostname"), "hostname", required=True),
        "domain": _text(payload.get("domain"), "domain"),
        "os_name": _text(payload.get("os_name"), "os_name"),
        "os_version": _text(payload.get("os_version"), "os_version", limit=64),
        "os_kind": _os_kind(payload.get("os_kind")),
        "platform": _platform(payload.get("platform")),
        "agent_version": _text(payload.get("agent_version"), "agent_version", limit=64),
        "volumes": _volumes(payload.get("volumes")),
    }


def _os_kind(value: Any) -> str:
    kind = str(value or "").strip().lower()
    if kind not in ("", "client", "server"):
        raise api_error(422, "invalid_agent_report", "os_kind must be client or server.", field="os_kind")
    return kind


def _platform(value: Any) -> str:
    platform = str(value or WINDOWS).strip().lower()
    if platform not in (WINDOWS, LINUX):
        raise api_error(422, "invalid_agent_report", "platform must be windows or linux.", field="platform")
    return platform


def _server_key(value: Any) -> str:
    """The identity key the agent holds of this server, as agents from 1.4.0 report it; empty for any other."""
    text = str(value or "").strip().upper()
    return text if re.fullmatch(r"[0-9A-F]{128}", text) else ""


def agent_view(record: dict[str, Any], *, now: datetime | None = None) -> dict[str, Any]:
    platform = platform_of(record)
    online = website_access.is_reached(record) if platform == WEB else _is_online(record, now or _now())
    return {
        "id": record["id"],
        "type": INVENTORY_TYPES[platform],
        "platform": platform,
        "hostname": record.get("hostname"),
        "domain": record.get("domain") or "",
        "os_name": record.get("os_name") or "",
        "os_version": record.get("os_version") or "",
        "os_kind": record.get("os_kind") or "",
        "agent_version": record.get("agent_version") or "",
        "address": record.get("address") or "",
        "volumes": list(record.get("volumes") or []),
        "registered_at": record.get("registered_at"),
        "last_seen_at": record.get("last_seen_at"),
        "status": "online" if online else "offline",
        "follows_certificate": platform == WEB or agent_trust.follows(record),
        "connected": agent_tunnel.is_connected(record["id"]),
        "reaches_network": platform == WINDOWS and agent_tunnel.supports_channel(record),
        **({"website": website_access.view(record)} if platform == WEB else {}),
    }


def list_agents() -> list[dict[str, Any]]:
    now = _now()
    return sorted(
        (agent_view(record, now=now) for record in list(AGENTS.values())),
        key=lambda item: str(item.get("hostname") or "").lower(),
    )


def get_agent(agent_id: str) -> dict[str, Any]:
    record = AGENTS.get(agent_id)
    if record is None:
        raise api_error(404, "agent_not_found", f"Agent {agent_id} not found.", id=agent_id)
    return agent_view(record)


def _reached_through(agent_id: str, catalog: Any) -> list[str]:
    return sorted(
        str(record.get("name"))
        for record in catalog_records(catalog)
        if (record.get("metadata") or {}).get(DEVICE) == agent_id
    )


def remove_agent(agent_id: str) -> dict[str, Any]:
    """Forgets an agent: its key stops working, and the machine must sign up again with a new token."""
    with CATALOG_LOCK:
        if agent_id not in AGENTS:
            raise api_error(404, "agent_not_found", f"Agent {agent_id} not found.", id=agent_id)
        used_by = _reached_through(agent_id, REPOSITORIES)
        if used_by:
            raise api_error(
                409,
                "agent_in_use",
                f"This server reaches the repository {', '.join(used_by)} through {AGENTS[agent_id].get('hostname')}: "
                "choose another device in the settings of the repository, or remove it, first.",
                repositories=used_by,
            )
        environments = _reached_through(agent_id, HYPERVISORS)
        if environments:
            raise api_error(
                409,
                "agent_in_use",
                f"This server reaches the environment {', '.join(environments)} through "
                f"{AGENTS[agent_id].get('hostname')}: choose another device in the settings of the environment, or "
                "remove it, first.",
                inventories=environments,
            )
        domains = _reached_through(agent_id, DIRECTORIES)
        if domains:
            raise api_error(
                409,
                "agent_in_use",
                f"This server reaches the domain {', '.join(domains)} through {AGENTS[agent_id].get('hostname')}: "
                "choose another device in the settings of the domain, or remove it, first.",
                directories=domains,
            )
        delete_agent(agent_id)
    agent_tunnel.disconnect(agent_id)
    agent_trust.sync_renewal_hold()
    return {"id": agent_id, "removed": True}


def _is_online(record: dict[str, Any], now: datetime) -> bool:
    last_seen = _parse(record.get("last_seen_at"))
    return last_seen is not None and (now - last_seen).total_seconds() <= OFFLINE_AFTER_SECONDS


def _is_same_agent(record: dict[str, Any], payload: dict[str, Any]) -> bool:
    """Whether a sign-up comes from the agent that has the record: it knows the key, whose SHA-256 it sends."""
    digest = str(payload.get("previous_key_digest") or "").strip().lower()
    return payload.get("previous_agent_id") == record["id"] and hmac.compare_digest(
        str(record.get("key_digest") or "").encode(), digest.encode()
    )


def _registration_refused() -> Exception:
    return api_error(
        401,
        "registration_refused",
        "The registration token is unknown or expired. Take a new one in the console: Inventory, "
        "Download agent.",
    )


def register(
    payload: dict[str, Any], *, address: str | None = None, secure: bool = False, port: int | None = None
) -> dict[str, Any]:
    """Signs a machine up with a registration token and answers its agent ID and key, which it uses from then on."""
    token = str(payload.get("token") or "").strip()
    machine_id = str(payload.get("machine_id") or "").strip()
    if not MACHINE_ID.fullmatch(machine_id):
        raise api_error(
            422,
            "invalid_agent_report",
            "machine_id must be 1 to 128 letters, digits or {}._:- characters.",
            field="machine_id",
        )
    report = _machine_report(payload)
    now = _now()
    key = AGENT_KEY_PREFIX + secrets.token_urlsafe(32)
    with CATALOG_LOCK:
        _prune_expired_tokens(now)
        token_record = AGENT_TOKENS.get(token_digest(token)) if token else None
        if token_record is None:
            raise _registration_refused()
        existing = next((record for record in AGENTS.values() if record.get("machine_id") == machine_id), None)
        if existing is not None and _is_online(existing, now) and not _is_same_agent(existing, payload):
            # A machine's ID is no secret and a token signs up any machine: the two must not be enough to take an agent's
            # place, and with it the passwords in its orders and the files restored to it.
            logger.warning(
                "Sign-up from %s as %s refused: that agent is online.", address or "an unknown address", existing["id"]
            )
            raise api_error(
                409,
                "agent_online",
                f"This machine is signed up already, as {existing.get('hostname')}, and its agent reported in a moment "
                "ago. The sign-up works once that agent has been silent for "
                f"{OFFLINE_AFTER_SECONDS} seconds, or was removed from the inventory.",
            )
        record = {
            **(existing or {}),
            **report,
            "id": (existing or {}).get("id") or str(uuid.uuid4()),
            "machine_id": machine_id,
            "key_digest": token_digest(key),
            "server_key": _server_key(payload.get("server_key")),
            "registered_at": _iso(now),
            "registered_with": token_record["id"],
            "last_seen_at": _iso(now),
            "address": address or "",
        }
        persist_agent(record)
        persist_agent_token({**token_record, "registrations": int(token_record.get("registrations") or 0) + 1})
    agent_trust.sync_renewal_hold()
    for callback in ON_REGISTER:
        try:
            callback(record)
        except Exception:  # noqa: BLE001 - the agent has signed up, whatever becomes of what waited for it
            logger.exception("What waited for the sign-up of %s failed", record["hostname"])
    return {
        "agent_id": record["id"],
        "agent_key": key,
        "poll_seconds": POLL_SECONDS,
        **agent_trust.introduction(secure=secure, port=port),
    }


def authenticate(agent_id: str | None, key: str | None) -> dict[str, Any]:
    record = AGENTS.get(str(agent_id or ""))
    if record is None or not key or not hmac.compare_digest(str(record.get("key_digest") or ""), token_digest(key)):
        raise api_error(
            401,
            "agent_unauthorized",
            "Unknown agent or wrong agent key. The agent was removed from the inventory, or its key was replaced: "
            "sign it up again with a new registration token.",
        )
    return record


agent_tunnel.know_agents(lambda agent_id: AGENTS.get(agent_id), authenticate)


def heartbeat(
    record: dict[str, Any],
    payload: dict[str, Any],
    *,
    address: str | None = None,
    secure: bool = False,
    port: int | None = None,
) -> dict[str, Any]:
    """Stores what the agent reports about its machine and answers when to report again and the work it has: the
    orders of the file-backup sessions waiting for it."""
    from python.srv.services.file_backup import orders as file_backup_orders

    report = {**_machine_report(payload), "server_key": _server_key(payload.get("server_key"))}
    with CATALOG_LOCK:
        current = AGENTS.get(record["id"])
        if current is None:
            authenticate(None, None)  # removed since the request was authenticated: refused the same way
        persist_agent({**current, **report, "last_seen_at": _iso(_now()), "address": address or current.get("address") or ""})
    if report["server_key"] != (current.get("server_key") or ""):
        agent_trust.sync_renewal_hold()
    from python.srv.services.file_backup import restores as file_restores

    orders = [*file_backup_orders.orders_for(record["id"]), *file_restores.orders_for(record["id"])]
    return {"poll_seconds": POLL_SECONDS, "orders": orders, **agent_trust.introduction(secure=secure, port=port)}


def touch(record: dict[str, Any]) -> None:
    """Note that the agent was heard from, as while it sends a backup and does not report in."""
    with CATALOG_LOCK:
        current = AGENTS.get(record["id"])
        last_seen = _parse((current or {}).get("last_seen_at"))
        now = _now()
        if current is not None and (last_seen is None or (now - last_seen).total_seconds() >= POLL_SECONDS / 2):
            persist_agent({**current, "last_seen_at": _iso(now)})


def install_command(server_url: str, token: str, thumbprint: str | None) -> str:
    """The msiexec line that installs the agent and signs it up, for a software deployment."""
    parts = [f"msiexec /i {INSTALLER_NAME} /qn", f'SERVER="{server_url}"', f'TOKEN="{token}"']
    if thumbprint:
        parts.append(f'THUMBPRINT="{thumbprint}"')
    return " ".join(parts)


def linux_install_command(server_url: str, token: str, thumbprint: str | None) -> str:
    """The line that fetches, checks and installs the agent on a Linux machine, for root's shell. The certificate of an
    appliance is its own, which curl does not know: the file is held against its SHA-256 instead, before it runs, and
    the agent then accepts the server with this certificate alone."""
    url = shlex.quote(f"{server_url}{LINUX_AGENT_URL}")
    digest = hashlib.sha256(LINUX_AGENT.read_bytes()).hexdigest()
    settings = f"--server {shlex.quote(server_url)} --token {shlex.quote(token)}"
    if thumbprint:
        settings += f" --thumbprint {shlex.quote(thumbprint.replace(':', ''))}"
    return (
        f"(f=$(mktemp) && trap 'rm -f $f' EXIT && "
        f"{{ curl -fsSk -o $f {url} || wget -qO $f --no-check-certificate {url}; }} && "
        f'echo "{digest}  $f" | sha256sum -c --quiet && '
        f"$(command -v python3 || echo /usr/libexec/platform-python) $f install {settings})"
    )
