# SPDX-License-Identifier: Apache-2.0

"""Web servers in the inventory: a web space this server backs up over SFTP, FTPS or FTP, with nothing installed there.

One is a record beside the agents' (agents.py), with the platform web, so that jobs, backups and restores treat it as
they treat a machine; file_backup/web_worker.py does what an agent does for its machine. Its password or SSH key is
stored encrypted, is never given out, and has to be entered again when the connection leads elsewhere.
"""

from __future__ import annotations

import posixpath
import uuid
from collections.abc import Mapping
from typing import Any

from python.srv.core import mongo_db_wrapper as catalog
from python.srv.core.credential_encryption import encrypt_secret
from python.srv.core.utils import utc_now

from . import web_files, website_access
from .api_errors import api_error
from .file_backup.job_settings import normalize_posix_path
from .machine_platform import WEB
from .website_access import access_from, line_of, place_of

STATUS = {web_files.UNREACHABLE: 502, web_files.REFUSED: 422, web_files.UNKNOWN_IDENTITY: 409, web_files.WRONG_IDENTITY: 409}


def _refusal(exc: web_files.WebError) -> Exception:
    details = {"fingerprint": exc.fingerprint} if exc.fingerprint else {}
    return api_error(STATUS[exc.code], f"website_{exc.code}", f"{exc}.", **details)


def _look(access: web_files.Access, path: str = "") -> tuple[str, list[web_files.Item], str]:
    """The folder path, or the one the account starts in, with what is in it, and the server's host key."""
    try:
        files = web_files.connect(access)
        try:
            folder = path or files.home()
            return folder, files.list(folder), files.host_key
        finally:
            files.close()
    except web_files.WebError as exc:
        raise _refusal(exc) from exc
    except OSError as exc:
        raise api_error(422, "website_folder_unreadable", f"{path or 'The folder'} cannot be read: {exc}.", path=path) from exc


def save(payload: Mapping[str, Any], website_id: str | None = None) -> dict[str, Any]:
    """Add a web server, or change one. Nothing is stored that this server could not sign in to a moment ago."""
    known = website_access.resolve(website_id, catalog) if website_id else None
    access = access_from(payload, (known or {}).get("web"))
    name = line_of(payload, "name") or (known or {}).get("hostname") or access.host
    _folder, _items, host_key = _look(access)
    now = utc_now()
    record = {
        **(known or {"id": str(uuid.uuid4()), "platform": WEB, "machine_id": "", "key_digest": "", "registered_at": now}),
        "hostname": name,
        "address": access.host,
        "last_seen_at": now,
        "web": {
            "protocol": access.protocol,
            "host": access.host,
            "port": access.port,
            "username": access.username,
            "password": encrypt_secret(access.password) if access.password else "",
            "private_key": encrypt_secret(access.private_key) if access.private_key else "",
            "fingerprint": access.fingerprint,
            "host_key": host_key,
            "message": "",
        },
    }
    with catalog.CATALOG_LOCK:
        if website_id:
            website_access.resolve(website_id, catalog)  # removed meanwhile
        catalog.persist_agent(record)
    return record


def check(website_id: str) -> dict[str, Any]:
    """Sign in once more, and remember how it went."""
    place = place_of(website_id, catalog)
    access = place.access()
    try:
        _look(access)
    except Exception as exc:
        place.note(str(getattr(exc, "message", exc)))
        raise
    place.note("")
    return website_access.resolve(website_id, catalog)


def browse(website_id: str, path: Any) -> dict[str, Any]:
    """The folders in a folder of a web server, for choosing what a job backs up."""
    asked = normalize_posix_path(str(path), "invalid_argument") if str(path or "").strip() else ""
    folder, items, _host_key = _look(place_of(website_id, catalog).access(), asked)
    return {
        "path": folder,
        "parent": posixpath.dirname(folder) if folder != "/" else None,
        "folders": [
            {"name": item.name, "path": posixpath.join(folder, item.name)}
            for item in sorted(items, key=lambda entry: entry.name.casefold())
            if item.kind == web_files.FOLDER
        ],
        "files": sum(item.kind == web_files.FILE for item in items),
    }
