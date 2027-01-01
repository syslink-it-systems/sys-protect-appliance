# SPDX-License-Identifier: Apache-2.0

"""Which of the two editions this server runs as.

The appliance is a server of its own in one customer's network. In the cloud edition every customer has an instance of
the same server, in a container on a machine it shares with others: a load balancer stands in front of it, and neither
the machine's disks nor its HTTPS certificate are the customer's.
"""

from __future__ import annotations

import os
from urllib.parse import urlsplit

EDITION_ENV = "ABR_EDITION"
PUBLIC_URL_ENV = "ABR_PUBLIC_URL"
TRUSTED_PROXIES_ENV = "ABR_TRUSTED_PROXIES"
APPLIANCE = "appliance"
CLOUD = "cloud"
EDITIONS = (APPLIANCE, CLOUD)


def edition() -> str:
    value = os.environ.get(EDITION_ENV, "").strip().lower() or APPLIANCE
    if value not in EDITIONS:
        # Never taken for the appliance: a mistyped cloud instance would offer the shared machine's disk
        raise RuntimeError(f"{EDITION_ENV} must be {' or '.join(EDITIONS)}, not {value!r}")
    return value


def is_cloud() -> bool:
    return edition() == CLOUD


def public_url() -> str | None:
    """The address browsers and agents reach this server at, when it is not the one they are seen to use."""
    value = os.environ.get(PUBLIC_URL_ENV, "").strip().rstrip("/")
    if not value:
        return None
    problem = f"{PUBLIC_URL_ENV} must be an address like https://customer.example.com, not {value!r}"
    try:
        parts = urlsplit(value)
        port = parts.port
    except ValueError as exc:
        raise RuntimeError(problem) from exc
    if parts.scheme != "https" or not parts.hostname or parts.path or parts.query or parts.fragment or "@" in parts.netloc:
        raise RuntimeError(problem)
    host = f"[{parts.hostname}]" if ":" in parts.hostname else parts.hostname
    return f"https://{host}" + ("" if port in (None, 443) else f":{port}")


def public_host() -> str | None:
    url = public_url()
    return urlsplit(url).hostname if url else None


def public_port() -> int | None:
    url = public_url()
    return (urlsplit(url).port or 443) if url else None


def trusted_proxies() -> list[str]:
    """Addresses and networks whose X-Forwarded-For and X-Forwarded-Proto are believed."""
    return [item.strip() for item in os.environ.get(TRUSTED_PROXIES_ENV, "").split(",") if item.strip()]


def check() -> None:
    """Refuse to start with settings that do not go together."""
    url = public_url()
    if not is_cloud():
        return
    if url is None:
        raise RuntimeError(f"The cloud edition needs {PUBLIC_URL_ENV}, the customer's address of this instance")
    if "*" in trusted_proxies():
        raise RuntimeError(f"{TRUSTED_PROXIES_ENV} must name the load balancers in the cloud edition, not *")
