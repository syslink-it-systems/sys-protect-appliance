# SPDX-License-Identifier: Apache-2.0

"""Sign-in from the provider's portal, in the cloud edition.

The portal knows its own users and has checked their password and second factor. It opens a customer's console with a
ticket: a few claims signed with its Ed25519 key, for this instance alone, valid for a minute and used once. The instance
has only the public key, so whoever reads an instance's settings can sign in nowhere.

A portal user gets a user of their own here, without a password, always as an Administrator. It is not among the users the
console and the API list, and nobody here can change it: who may open a console is decided in the portal. What it did is in
the audit log, under its name.
"""

from __future__ import annotations

import base64
import binascii
import json
import os
import re
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from python.srv.core import edition
from python.srv.core.mongo_db_wrapper import load_system_state, persist_system_state

from .api_errors import api_error

PUBLIC_KEY_ENV = "ABR_PORTAL_PUBLIC_KEY"
# Signed together with the claims, so that no other signature of the portal's key passes for a ticket
CONTEXT = b"sys-protect-portal-sign-in:v1\n"
MAX_TICKET_LENGTH = 4096
MAX_LIFETIME_SECONDS = 60
CLOCK_SKEW_SECONDS = 30
_STATE_ID = "portal_tickets"
_ID_PATTERN = re.compile(r"^[A-Za-z0-9_-]{16,64}$")
_USED_LOCK = threading.Lock()


@dataclass(frozen=True, slots=True)
class PortalUser:
    portal_id: str
    email: str
    full_name: str


def public_key() -> Ed25519PublicKey | None:
    """The portal's key; None: this server takes no sign-in from a portal."""
    value = os.environ.get(PUBLIC_KEY_ENV, "").strip()
    if not value:
        return None
    if not edition.is_cloud():
        raise RuntimeError(f"{PUBLIC_KEY_ENV} is for the cloud edition only")
    try:
        return Ed25519PublicKey.from_public_bytes(base64.b64decode(value, validate=True))
    except (binascii.Error, ValueError) as exc:
        raise RuntimeError(f"{PUBLIC_KEY_ENV} must be an Ed25519 public key, 32 bytes in base64") from exc


def _now() -> float:
    return datetime.now(timezone.utc).timestamp()


def _refused() -> Exception:
    # One answer for every reason: a ticket is made by a program, and a stranger learns nothing
    return api_error(401, "invalid_portal_ticket", "This sign-in from the portal is not valid any more. Open the console from the portal again.")


def _decoded(part: str) -> bytes:
    return base64.b64decode(part + "=" * (-len(part) % 4), altchars=b"-_", validate=True)


def _claims(ticket: str, key: Ed25519PublicKey) -> dict[str, Any]:
    try:
        payload, signature = (_decoded(part) for part in ticket.split("."))
        key.verify(signature, CONTEXT + payload)
        claims = json.loads(payload)
    except (InvalidSignature, ValueError):
        raise _refused() from None
    if not isinstance(claims, dict):
        raise _refused()
    return claims


def _use_up(ticket_id: str, expires: int, now: float) -> None:
    """In the database, so that a restart does not make a ticket good again."""
    with _USED_LOCK:
        used = (load_system_state(_STATE_ID) or {}).get("used") or {}
        if ticket_id in used:
            raise _refused()
        kept = {known: until for known, until in used.items() if until > now}
        persist_system_state({"id": _STATE_ID, "used": {**kept, ticket_id: expires}})


def redeem(ticket: str) -> PortalUser:
    key = public_key()
    if key is None:
        raise api_error(404, "portal_sign_in_off", "This server takes no sign-in from a portal.")
    claims = _claims(ticket, key)
    issued, expires, ticket_id = claims.get("iat"), claims.get("exp"), claims.get("jti")
    now = _now()
    if (
        claims.get("aud") != edition.public_url()
        or type(issued) is not int
        or type(expires) is not int
        or not 0 < expires - issued <= MAX_LIFETIME_SECONDS
        or not issued - CLOCK_SKEW_SECONDS <= now < expires
        or not isinstance(ticket_id, str)
        or not _ID_PATTERN.fullmatch(ticket_id)
    ):
        raise _refused()
    portal_id, email, full_name = (str(claims.get(name) or "").strip() for name in ("sub", "email", "name"))
    if not portal_id or not email:
        raise _refused()
    _use_up(ticket_id, expires, now)
    return PortalUser(portal_id[:64], email[:256], full_name[:200])
