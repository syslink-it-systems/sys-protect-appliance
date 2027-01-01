# SPDX-License-Identifier: Apache-2.0

"""The Active Directory domains of the inventory: how this server reaches each, and the computers it found there.

A domain is reached directly, by a server in its network, or through a device (a Windows agent, services/agent_tunnel)
by one that is not. The server only reads: an ordinary account of the domain is enough. A computer of the domain is
backed up through the Windows agent on it, so each is matched with the agents that signed up.
"""

from __future__ import annotations

import ipaddress
import logging
import re
import uuid
from collections.abc import Iterable, Mapping
from datetime import datetime, timedelta, timezone
from typing import Any

from python.srv.core import lan_route
from python.srv.core.credential_encryption import decrypt_secret, encrypt_secret, is_encrypted
from python.srv.core.mongo_db_wrapper import (
    AGENTS,
    CATALOG_LOCK,
    DIRECTORIES,
    catalog_records,
    delete_directory,
    persist_directory,
)
from python.srv.services import agent_tunnel
from python.srv.services.api_errors import api_error

from . import ldap_client

logger = logging.getLogger(__name__)

MAX_COMPUTERS = 20_000
MAX_TEXT = 255
# Computers that are switched off in the domain are no machines to back up
COMPUTER_FILTER = "(&(objectCategory=computer)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))"
ATTRIBUTES = [
    "objectGUID",
    "name",
    "dNSHostName",
    "operatingSystem",
    "operatingSystemVersion",
    "lastLogonTimestamp",
    "userAccountControl",
    "description",
]
SERVER_TRUST_ACCOUNT = 0x2000
# The domain controllers tell each other of a sign-in only every 9 to 14 days, so this is well beyond that
INACTIVE_AFTER = timedelta(days=60)
_FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)
_LABEL = r"[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?"
DOMAIN_NAME = re.compile(rf"{_LABEL}(?:\.{_LABEL})+")
HOST_NAME = re.compile(rf"{_LABEL}(?:\.{_LABEL})*")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
# What decides who is given the password: a change of these takes the password again
_CONNECTION_FIELDS = ("name", "server", "port", "security", "username")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _parse(value: Any) -> datetime | None:
    try:
        return datetime.fromisoformat(str(value))
    except ValueError:
        return None


def _invalid(field: str, message: str) -> Exception:
    return api_error(422, "invalid_directory", message, field=field)


def _line(value: Any, field: str, limit: int = MAX_TEXT) -> str:
    text = str(value or "").strip()
    if len(text) > limit or _CONTROL.search(text):
        raise _invalid(field, f"{field} must be one line of at most {limit} characters.")
    return text


def _host(value: Any, field: str) -> str:
    text = _line(value, field).rstrip(".")
    if not text:
        return ""
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        pass
    if not HOST_NAME.fullmatch(text):
        raise _invalid(field, f"{text} is neither a host name nor an IP address.")
    return text.lower()


def _port(value: Any, security: str) -> int:
    if value in (None, ""):
        return ldap_client.PORTS[security]
    if isinstance(value, bool) or not str(value).isdigit() or not 1 <= int(value) <= 65535:
        raise _invalid("port", "port must be a number from 1 to 65535.")
    return int(value)


def account_of(username: Any, domain: str) -> str:
    """The account as the domain takes it: user@domain and DOMAIN\\user as they are, a bare name with the domain."""
    text = _line(username, "username")
    if not text:
        raise _invalid("username", "The account name is required.")
    return text if "@" in text or "\\" in text else f"{text}@{domain}"


# ---- records ---------------------------------------------------------------------------------------------------


def resolve(directory_id: str) -> dict[str, Any]:
    record = DIRECTORIES.get(directory_id)
    if record is None:
        raise api_error(404, "directory_not_found", f"Domain {directory_id} not found.", id=directory_id)
    return record


def _settings(payload: Mapping[str, Any], current: Mapping[str, Any]) -> dict[str, Any]:
    """The record with what a request gives; what it leaves out stays as it is."""

    def given(field: str) -> Any:
        return payload[field] if payload.get(field) is not None else current.get(field)

    name = _line(payload.get("domain") or current.get("name"), "domain").rstrip(".").lower()
    if not DOMAIN_NAME.fullmatch(name):
        raise _invalid("domain", "Give the domain's DNS name, such as firma.local.")
    security = str(given("security") or ldap_client.SEALED).strip().lower()
    if security not in ldap_client.PORTS:
        raise _invalid("security", f"security must be one of {', '.join(ldap_client.PORTS)}.")
    changes_security = payload.get("security") is not None and security != current.get("security")
    port = payload.get("port") if payload.get("port") is not None or changes_security else current.get("port")
    record = {
        **current,
        "name": name,
        "server": _host(given("server"), "server"),
        "port": _port(port, security),
        "security": security,
        "username": account_of(given("username"), name),
        "search_base": _line(given("search_base"), "search_base", 1024),
        "certificate_sha256": _fingerprint(given("certificate_sha256")),
        "metadata": dict(current.get("metadata") or {}),
    }
    if payload.get("agent_id") is not None:
        device = str(payload["agent_id"]).strip()
        record["metadata"].pop(lan_route.DEVICE, None)
        if device:
            record["metadata"][lan_route.DEVICE] = agent_tunnel.network_device(device)

    password = str(payload.get("password") or "")
    moved = [field for field in _CONNECTION_FIELDS if record.get(field) != current.get(field)]
    if (record["metadata"].get(lan_route.DEVICE)) != (current.get("metadata") or {}).get(lan_route.DEVICE):
        moved.append("agent_id")
    # Whoever confirms a certificate decides who is given the password, just as one who names the server does
    if record["certificate_sha256"] and record["certificate_sha256"] != current.get("certificate_sha256"):
        moved.append("certificate_sha256")
    if password:
        record["password"] = encrypt_secret(password)
    elif moved:
        raise api_error(
            422,
            "directory_password_required",
            "Give the password of the account: it is not sent to another place than the one it was entered for."
            if current
            else "The password of the account is required.",
            field="password",
        )
    return record


def _fingerprint(value: Any) -> str:
    text = ldap_client.normalize_fingerprint(str(value or ""))
    if text and len(text) != 64:
        raise _invalid("certificate_sha256", "certificate_sha256 is a SHA-256 fingerprint: 64 hexadecimal digits.")
    return text


def _password_of(record: Mapping[str, Any]) -> str:
    password = decrypt_secret(record.get("password"))
    if not password or is_encrypted(password):
        raise api_error(
            409,
            "directory_password_unreadable",
            f"The stored password for the domain {record.get('name')} cannot be decrypted with this server's credential "
            "key. Enter it again in the settings of the domain.",
        )
    return str(password)


def view(record: Mapping[str, Any]) -> dict[str, Any]:
    device = str((record.get("metadata") or {}).get(lan_route.DEVICE) or "")
    computers = record.get("computers") or []
    found = _AgentIndex()
    return {
        "id": record["id"],
        "name": record["name"],
        "server": record.get("server") or "",
        "port": record["port"],
        "security": record["security"],
        "username": record["username"],
        "search_base": record.get("search_base") or "",
        "certificate_sha256": record.get("certificate_sha256") or "",
        "via_agent": agent_tunnel.device_view(device) if device else None,
        "created_at": record.get("created_at"),
        "scanned_at": record.get("scanned_at"),
        "scan_error": record.get("scan_error") or None,
        "computer_count": len(computers),
        "agent_count": sum(1 for computer in computers if found.agent_of(computer, record["name"]) is not None),
        "truncated": bool(record.get("truncated")),
    }


def list_directories() -> list[dict[str, Any]]:
    return sorted((view(record) for record in catalog_records(DIRECTORIES)), key=lambda item: item["name"])


def get_directory(directory_id: str) -> dict[str, Any]:
    return view(resolve(directory_id))


def create_directory(payload: Mapping[str, Any]) -> dict[str, Any]:
    """Adds a domain once it was reached and read; nothing is kept of one that was not."""
    record = {**_settings(payload, {}), "id": str(uuid.uuid4()), "created_at": _now().isoformat()}
    _refuse_twice(record)
    record.update(_read(record))
    with CATALOG_LOCK:
        _refuse_twice(record)
        persist_directory(record)
    logger.info("Added the domain %s with %d computers.", record["name"], len(record["computers"]))
    return view(record)


def _refuse_twice(record: Mapping[str, Any]) -> None:
    device = (record.get("metadata") or {}).get(lan_route.DEVICE)
    for other in catalog_records(DIRECTORIES):
        # firma.local exists in many a customer's network: the same name behind another device is another domain
        same_place = (other.get("metadata") or {}).get(lan_route.DEVICE) == device
        if other["id"] != record["id"] and other["name"] == record["name"] and same_place:
            raise api_error(
                409, "directory_exists", f"The domain {record['name']} is in the inventory already.", id=other["id"]
            )


def edit_directory(directory_id: str, payload: Mapping[str, Any]) -> dict[str, Any]:
    current = resolve(directory_id)
    record = _settings(payload, current)
    _refuse_twice(record)
    record.update(_read(record))
    with CATALOG_LOCK:
        latest = resolve(directory_id)
        persist_directory({**record, "installs": latest.get("installs") or {}})
    return get_directory(directory_id)


def remove_directory(directory_id: str) -> dict[str, Any]:
    """Forgets the domain. The agents of its computers, their jobs and their backups stay."""
    with CATALOG_LOCK:
        resolve(directory_id)
        delete_directory(directory_id)
    return {"id": directory_id, "removed": True}


def update_fields(directory_id: str, fields: Mapping[str, Any]) -> None:
    """Change fields of a domain that may have been changed or removed in the meantime."""
    with CATALOG_LOCK:
        current = DIRECTORIES.get(directory_id)
        if current is not None:
            persist_directory({**current, **fields})


# ---- reading a domain ------------------------------------------------------------------------------------------


def connect(
    record: Mapping[str, Any], *, username: str | None = None, password: str | None = None
) -> ldap_client.DirectoryConnection:
    """A connection to the domain, with its own account or with the one given."""
    route = lan_route.route_of(record.get("metadata"))
    if route is not None:
        agent_tunnel.require_connected(route.agent_id)
    return ldap_client.DirectoryConnection(
        # A domain's name leads to its controllers, for whoever uses the domain's DNS
        record.get("server") or record["name"],
        int(record["port"]),
        security=record["security"],
        username=username or record["username"],
        password=password if password is not None else _password_of(record),
        fingerprint=record.get("certificate_sha256") or "",
        route=route,
    )


def refusal(record: Mapping[str, Any], exc: ldap_client.DirectoryError) -> Exception:
    if isinstance(exc, ldap_client.DirectoryCertificateError):
        return api_error(
            409, "directory_certificate_untrusted", f"{exc}.", field="certificate_sha256", certificate_sha256=exc.fingerprint
        )
    if isinstance(exc, ldap_client.DirectorySignInError):
        return api_error(422, "directory_sign_in_refused", f"{exc}.", field="password")
    hint = ""
    if not record.get("server"):
        hint = " If this name is not known there, give the address of a domain controller."
    return api_error(502, "directory_unreachable", f"{exc}.{hint}", field="server")


def _read(record: Mapping[str, Any]) -> dict[str, Any]:
    """Reads the computers of the domain. Answers the fields of the record that a scan sets."""
    computers: list[dict[str, Any]] = []
    truncated = False
    try:
        with connect(record) as connection:
            served = domain_of_dn(connection.base_dn())
            if served != record["name"]:
                raise api_error(
                    422,
                    "directory_other_domain",
                    f"The domain controller serves the domain {served}, not {record['name']}.",
                    field="domain",
                    served=served,
                )
            base = record.get("search_base") or connection.base_dn()
            for entry in connection.search(base, COMPUTER_FILTER, ATTRIBUTES):
                if len(computers) >= MAX_COMPUTERS:
                    truncated = True
                    break
                if (computer := _computer(entry)) is not None:
                    computers.append(computer)
    except ldap_client.DirectoryError as exc:
        raise refusal(record, exc) from exc
    computers.sort(key=lambda item: item["name"].lower())
    return {"computers": computers, "truncated": truncated, "scanned_at": _now().isoformat(), "scan_error": None}


def rescan(directory_id: str) -> dict[str, Any]:
    record = resolve(directory_id)
    try:
        found = _read(record)
    except Exception as exc:
        update_fields(directory_id, {"scan_error": str(getattr(exc, "message", None) or exc)[:1000]})
        raise
    update_fields(directory_id, found)
    return get_directory(directory_id)


def _split_dn(dn: str) -> list[tuple[str, str]]:
    """The parts of a name, the closest first, without the escapes: a comma in an OU's name is written \\, there."""
    parts = []
    for part in re.findall(r"(?:\\.|[^,\\])+", dn):
        kind, _, value = part.strip().partition("=")
        parts.append((kind.strip().upper(), re.sub(r"\\(.)", r"\1", value)))
    return parts


def domain_of_dn(dn: str) -> str:
    return ".".join(value for kind, value in _split_dn(dn) if kind == "DC").lower()


def folder_of_dn(dn: str) -> str:
    """Where a computer is in the domain, from the top: Wien/Server."""
    return "/".join(reversed([value for kind, value in _split_dn(dn)[1:] if kind != "DC"]))


def _computer(entry: ldap_client.Entry) -> dict[str, Any] | None:
    guid, name = entry.raw("objectGUID"), entry.text("name")
    if len(guid) != 16 or not name:
        return None
    system = entry.text("operatingSystem")
    if "windows" not in system.lower():
        kind = "other" if system else ""
    else:
        kind = "server" if "server" in system.lower() else "client"
    last_logon = entry.number("lastLogonTimestamp")
    return {
        "id": str(uuid.UUID(bytes_le=guid)),
        "name": name[:MAX_TEXT],
        "dns_name": entry.text("dNSHostName").rstrip(".").lower()[:MAX_TEXT],
        "folder": folder_of_dn(entry.dn)[:1024],
        "os_name": system[:MAX_TEXT],
        "os_version": entry.text("operatingSystemVersion")[:MAX_TEXT],
        "os_kind": kind,
        "domain_controller": bool(entry.number("userAccountControl") & SERVER_TRUST_ACCOUNT),
        "description": entry.text("description")[:MAX_TEXT],
        "last_logon_at": _filetime(last_logon),
    }


def _filetime(value: int) -> str | None:
    if value <= 0:
        return None
    try:
        return (_FILETIME_EPOCH + timedelta(microseconds=value // 10)).isoformat()
    except OverflowError:
        return None


# ---- the computers and their agents ----------------------------------------------------------------------------


def dns_name_of(computer: Mapping[str, Any], domain: str) -> str:
    return str(computer.get("dns_name") or f"{computer['name']}.{domain}").lower()


class _AgentIndex:
    """The agents by the DNS names their machines report."""

    def __init__(self) -> None:
        self._by_name: dict[str, list[dict[str, Any]]] = {}
        for record in sorted(catalog_records(AGENTS), key=lambda item: str(item.get("last_seen_at") or "")):
            host, domain = str(record.get("hostname") or "").lower(), str(record.get("domain") or "").lower()
            if domain:
                self._by_name.setdefault(f"{host}.{domain}", []).append(record)

    def all_of(self, computer: Mapping[str, Any], domain: str) -> list[dict[str, Any]]:
        names = {dns_name_of(computer, domain), f"{computer['name']}.{domain}".lower()}
        return [record for name in sorted(names) for record in self._by_name.get(name, [])]

    def agent_of(self, computer: Mapping[str, Any], domain: str) -> dict[str, Any] | None:
        """Of several that say they are the computer, the one heard from last: good for showing, not for trusting it."""
        found = self.all_of(computer, domain)
        return max(found, key=lambda item: str(item.get("last_seen_at") or "")) if found else None


def agents_of(record: Mapping[str, Any], computers: Iterable[Mapping[str, Any]]) -> dict[str, dict[str, Any]]:
    """The agents of the computers that have one, by the computer's ID."""
    index = _AgentIndex()
    return {
        computer["id"]: found
        for computer in computers
        if (found := index.agent_of(computer, record["name"])) is not None
    }


def claimed_twice(record: Mapping[str, Any], computers: Iterable[Mapping[str, Any]]) -> list[str]:
    """The computers that more than one agent says it is."""
    index = _AgentIndex()
    return [computer["name"] for computer in computers if len(index.all_of(computer, record["name"])) > 1]
