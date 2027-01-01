# SPDX-License-Identifier: Apache-2.0

"""What kind of machine a record of the agents' inventory stands for: a Windows machine or a Linux one with the agent,
or a web server, whose files this server fetches itself over FTP or SFTP."""

from __future__ import annotations

from typing import Any

WINDOWS, LINUX, WEB = "windows", "linux", "web"


def platform_of(record: Any) -> str:
    """Agents from before Linux say nothing: they are Windows agents."""
    found = record.get("platform") if isinstance(record, dict) else None
    return found if found in (LINUX, WEB) else WINDOWS


def has_posix_paths(record: Any) -> bool:
    """/var/www rather than C:\\Data."""
    return platform_of(record) != WINDOWS
