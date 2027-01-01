# SPDX-License-Identifier: Apache-2.0
# Copyright © 2026 Norvitex OÜ (AltaStor.com)

"""What the record of an SMB repository says of its share: whether this server mounts it (repository_mounts), with which
password, and the device behind whose router it lies, when this server does not reach it itself."""

from __future__ import annotations

from typing import Any

from python.srv.core.credential_encryption import is_encrypted
from python.srv.core.lan_route import DEVICE
from python.srv.services import agent_tunnel
from python.srv.services.api_errors import api_error

MANAGED_MARK = "managed_mount"
DEVICE_PORT = "via_port"


def metadata_of(record: dict[str, Any]) -> dict[str, Any]:
    return dict(record.get("metadata") if isinstance(record.get("metadata"), dict) else {})


def is_managed(record: dict[str, Any] | None) -> bool:
    return isinstance(record, dict) and str(record.get("type") or "").lower() == "smb" and bool(metadata_of(record).get(MANAGED_MARK))


def device_of(record: dict[str, Any] | None) -> str | None:
    """The ID of the device whose network a repository's share is in; None for a share this server reaches itself."""
    return str(metadata_of(record).get(DEVICE) or "") or None if is_managed(record) else None


def device_problem(record: dict[str, Any] | None) -> str | None:
    """Why a repository behind a device cannot be reached right now: its device is away. While it is, no file of the
    repository may be touched, which would wait for the lost connection."""
    device = device_of(record)
    return agent_tunnel.offline_message(device) if device and not agent_tunnel.is_connected(device) else None


def password_of(record: dict[str, Any]) -> str:
    password = str(metadata_of(record).get("password") or "")
    if not password:
        raise api_error(422, "invalid_repository", f"Repository {record.get('name')} has no password to mount its share with; edit it with a password")
    if is_encrypted(password):
        raise api_error(
            503,
            "repository_password_unreadable",
            f"The password of repository {record.get('name')} cannot be decrypted with this server's credential key, so its "
            "share cannot be mounted; edit the repository with its password again",
        )
    return password
