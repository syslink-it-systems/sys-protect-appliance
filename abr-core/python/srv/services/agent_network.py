# SPDX-License-Identifier: Apache-2.0
# Copyright © 2026 Norvitex OÜ (AltaStor.com)

"""Looking around in the network of a Windows agent: its file servers, their shares and folders, for choosing where a
repository goes."""

from __future__ import annotations

import re
from typing import Any

from python.srv.services import agent_tunnel
from python.srv.services.api_errors import ApiError, api_error

MAX_PATH_LENGTH = 1024
MAX_ENTRIES = 5000
KINDS = ("server", "share", "folder")
# What Windows takes in no name of a server, share or folder
FORBIDDEN = re.compile(r'[<>:"|?*\x00-\x1f]')
# The refusals an operator puts right in the form; everything else is the network's fault
SIGN_IN_CODES = {"sign_in"}
STATUS = {"sign_in": 422, "not_found": 404, "invalid": 422, "exists": 409}
# Looking through a network takes the agent a few seconds, a NAS that has to spin its disks up some more
BROWSE_SECONDS = 60.0


def network_path(value: Any, *, folder: bool = False) -> str:
    """A path as the agent takes it: empty, \\\\server, \\\\server\\share or a folder below."""
    text = str(value or "").strip().replace("/", "\\")
    if not text.strip("\\"):
        if folder:
            raise api_error(422, "invalid_path", "Give the folder as \\\\server\\share\\folder.", field="path")
        return ""
    parts = [part for part in text.split("\\") if part]
    if (
        not text.startswith("\\\\")
        or len(text) > MAX_PATH_LENGTH
        or FORBIDDEN.search(text)
        or any(part.strip() in (".", "..") for part in parts)
        or (folder and len(parts) < 3)
    ):
        raise api_error(
            422, "invalid_path", f"{text[:200]} is not a place in the network: give \\\\server\\share or a folder in it.",
            field="path",
        )
    return "\\\\" + "\\".join(parts)


def _account(username: Any, password: Any) -> dict[str, str]:
    from python.srv.services.repository_mounts import account_and_domain

    name = str(username or "").strip()
    if not name:
        return {}
    account_and_domain(name)  # raises for one that is no account
    return {"username": name, "password": str(password or "")}


def _ask(agent_id: str, operation: str, **arguments: Any) -> dict[str, Any]:
    from python.srv.services import agents

    agents.get_agent(agent_id)
    agent_tunnel.require_connected(agent_id)
    try:
        return agent_tunnel.request(agent_id, operation, seconds=BROWSE_SECONDS, **arguments)
    except agent_tunnel.AgentRequestError as exc:
        code = "network_sign_in_refused" if exc.code in SIGN_IN_CODES else f"network_{exc.code}"
        raise api_error(
            STATUS.get(exc.code, 502), code, f"{agent_tunnel.agent_name(agent_id)}: {exc}", agent_id=agent_id
        ) from None


def _entry(value: Any) -> dict[str, str] | None:
    if not isinstance(value, dict) or value.get("kind") not in KINDS or not value.get("name"):
        return None
    try:
        path = network_path(value.get("path"))
    except ApiError:
        return None
    found = {"name": str(value["name"])[:255], "kind": str(value["kind"]), "path": path}
    for key in ("address", "comment"):
        if value.get(key):
            found[key] = str(value[key])[:255]
    return found


def browse(agent_id: str, path: Any, *, username: Any = None, password: Any = None) -> dict[str, Any]:
    where = network_path(path)
    answer = _ask(agent_id, "browse", path=where, **_account(username, password))
    listed = answer.get("entries")
    entries = [found for value in (listed if isinstance(listed, list) else [])[:MAX_ENTRIES] if (found := _entry(value))]
    entries.sort(key=lambda entry: entry["name"].lower())
    return {"path": where, "entries": entries}


def make_folder(agent_id: str, path: Any, *, username: Any = None, password: Any = None) -> dict[str, Any]:
    where = network_path(path, folder=True)
    _ask(agent_id, "make_folder", path=where, **_account(username, password))
    return {"path": where, "entries": []}
