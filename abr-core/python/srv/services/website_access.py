# SPDX-License-Identifier: Apache-2.0

"""How this server gets into a web server of the inventory: the connection its record describes, and a handle on that
record for the thread that backs up or restores there. Imports nothing of the catalog, which leads back to the jobs."""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from python.srv.core.credential_encryption import decrypt_secret
from python.srv.core.utils import utc_now

from . import web_files
from .api_errors import api_error
from .machine_platform import WEB, platform_of

HOST = re.compile(r"(?!-)[A-Za-z0-9.:_-]{1,253}")
FTPS_FINGERPRINT = re.compile(r"[0-9A-F]{64}")
SFTP_FINGERPRINT = re.compile(r"SHA256:[A-Za-z0-9+/]{43}")
MAX_KEY_LENGTH = 16384


def _invalid(field: str, message: str) -> Exception:
    return api_error(422, "invalid_website", message, field=field)


def line_of(payload: Mapping[str, Any], field: str, limit: int = 255) -> str:
    text = str(payload.get(field) or "").strip()
    if len(text) > limit or re.search(r"[\x00-\x1f\x7f]", text):
        raise _invalid(field, f"{field} must be one line of at most {limit} characters.")
    return text


def access_from(payload: Mapping[str, Any], known: Mapping[str, Any] | None) -> web_files.Access:
    """The connection a request describes. What it leaves out of an edit stays; the secret stays only while it goes to
    the same account of the same server."""
    known = known or {}

    def given(field: str, default: Any = "") -> Any:
        return payload[field] if payload.get(field) is not None else known.get(field, default)

    protocol = str(given("protocol", web_files.SFTP)).strip().lower()
    if protocol not in web_files.PORTS:
        raise _invalid("protocol", "protocol must be sftp, ftps or ftp.")
    host = str(given("host")).strip().strip("[]")
    if not HOST.fullmatch(host):
        raise _invalid("host", "host must be a name such as www.example.com or an IP address, without ftp:// before it.")
    port = given("port", None) or web_files.PORTS[protocol]
    if payload.get("protocol") not in (None, known.get("protocol")) and payload.get("port") is None:
        port = web_files.PORTS[protocol]
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise _invalid("port", "port must be a number from 1 to 65535.")
    username = line_of({"username": given("username")}, "username")
    if not username:
        raise _invalid("username", "username is needed.")
    same = known.get("protocol") == protocol and (known.get("host"), known.get("port"), known.get("username")) == (host, port, username)
    password, private_key = str(payload.get("password") or ""), str(payload.get("private_key") or "").strip()
    if re.search(r"[\r\n\x00]", password):
        raise _invalid("password", "password must be one line.")
    if private_key and protocol != web_files.SFTP:
        raise _invalid("private_key", "Only SFTP signs in with an SSH key.")
    if len(private_key) > MAX_KEY_LENGTH:
        raise _invalid("private_key", "The SSH private key is too long to be one.")
    if private_key:
        private_key += "\n"
        password = ""
    elif not password:
        if not same:
            raise _invalid("password", "Enter the password, or for SFTP the SSH private key"
                           + (", again: the connection leads elsewhere now." if known else "."))
        password = str(decrypt_secret(known.get("password")) or "")
        private_key = str(decrypt_secret(known.get("private_key")) or "")
    fingerprint = str(payload.get("fingerprint") or (known.get("fingerprint") if same else "") or "").strip()
    if protocol == web_files.FTPS:
        fingerprint = fingerprint.replace(":", "").upper()
    shape = {web_files.FTPS: FTPS_FINGERPRINT, web_files.SFTP: SFTP_FINGERPRINT}.get(protocol)
    if fingerprint and shape is not None and not shape.fullmatch(fingerprint):
        raise _invalid("fingerprint", "fingerprint is the SHA-256 that the refusal website_unknown_identity names.")
    return web_files.Access(
        protocol, host, port, username, password, private_key, fingerprint if shape else "",
        str(known.get("host_key") or "") if same and fingerprint == known.get("fingerprint") else "",
    )


def is_reached(record: Mapping[str, Any]) -> bool:
    return not (record.get("web") or {}).get("message")


def view(record: Mapping[str, Any]) -> dict[str, Any]:
    web = record.get("web") or {}
    return {
        **{key: web.get(key) or "" for key in ("protocol", "host", "username", "fingerprint", "message")},
        "port": web.get("port"),
        "uses_key": bool(web.get("private_key")),
    }


@dataclass(frozen=True)
class Place:
    """A web server's record: its connection as it is now, which an edit may have changed, and how the last one went."""

    access: Callable[[], web_files.Access]
    note: Callable[[str], None]


def resolve(website_id: str, catalog: Any) -> dict[str, Any]:
    record = catalog.AGENTS.get(website_id)
    if record is None or platform_of(record) != WEB:
        raise api_error(404, "website_not_found", f"Web server {website_id} not found.", id=website_id)
    return record


def place_of(website_id: str, catalog: Any) -> Place:
    """catalog: the mongo_db_wrapper module."""

    def note(message: str) -> None:
        with catalog.CATALOG_LOCK:
            record = catalog.AGENTS.get(website_id)
            if record is None:
                return
            catalog.persist_agent({
                **record,
                "web": {**record["web"], "message": message},
                **({} if message else {"last_seen_at": utc_now()}),
            })

    return Place(access=lambda: access_from({}, resolve(website_id, catalog)["web"]), note=note)
