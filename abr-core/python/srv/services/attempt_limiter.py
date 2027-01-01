# SPDX-License-Identifier: Apache-2.0
# Copyright © 2026 Norvitex OÜ (AltaStor.com)

"""Counts failed attempts, such as wrong passwords, and refuses further ones once a limit is reached.

An attempt takes its place before it is checked, so that requests sent side by side cannot get more guesses than
requests sent one after another. Counts are kept in memory and forgotten when the window has passed.
"""

from __future__ import annotations

import ipaddress
import threading
import time as time_module
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass

# How long an attempt waits for others on the same count that are being checked, before it is refused
WAIT_SECONDS = 15.0
SWEEP_SECONDS = 60.0


class TooManyAttempts(Exception):
    pass


@dataclass
class Attempt:
    """An attempt being checked. It counts as failed only when failed is set."""

    failed: bool = False


class AttemptLimiter:
    def __init__(self) -> None:
        self._changed = threading.Condition()
        self._failures: dict[str, list[float]] = {}
        self._pending: dict[str, int] = {}
        self._swept_at = 0.0

    def _failed(self, key: str, window_seconds: int, now: float) -> int:
        recent = [moment for moment in self._failures.get(key, ()) if now - moment < window_seconds]
        if recent:
            self._failures[key] = recent
        else:
            self._failures.pop(key, None)
        return len(recent)

    def _sweep(self, window_seconds: int, now: float) -> None:
        if now - self._swept_at < SWEEP_SECONDS:
            return
        self._swept_at = now
        for key in list(self._failures):
            self._failed(key, window_seconds, now)

    @contextmanager
    def attempt(self, limits: Mapping[str, int], window_seconds: int) -> Iterator[Attempt]:
        """One attempt that counts on every key of limits, each with its own limit. Raises TooManyAttempts when one
        of them is used up."""
        with self._changed:
            deadline = time_module.monotonic() + WAIT_SECONDS
            while True:
                now = time_module.monotonic()
                self._sweep(window_seconds, now)
                failed = {key: self._failed(key, window_seconds, now) for key in limits}
                if any(failed[key] >= limit for key, limit in limits.items()):
                    raise TooManyAttempts
                if all(failed[key] + self._pending.get(key, 0) < limit for key, limit in limits.items()):
                    break
                # The attempts being checked may still succeed, which leaves room for this one.
                if now >= deadline:
                    raise TooManyAttempts
                self._changed.wait(deadline - now)
            for key in limits:
                self._pending[key] = self._pending.get(key, 0) + 1

        attempt = Attempt()
        try:
            yield attempt
        finally:
            with self._changed:
                now = time_module.monotonic()
                for key in limits:
                    self._pending[key] -= 1
                    if not self._pending[key]:
                        del self._pending[key]
                    if attempt.failed:
                        self._failures.setdefault(key, []).append(now)
                self._changed.notify_all()

    def ensure_open(self, key: str, limit: int, window_seconds: int) -> None:
        """Raises TooManyAttempts when the key's limit is used up, without counting anything."""
        with self._changed:
            if self._failed(key, window_seconds, time_module.monotonic()) >= limit:
                raise TooManyAttempts

    def clear(self, *keys: str) -> None:
        with self._changed:
            for key in keys:
                self._failures.pop(key, None)
            self._changed.notify_all()

    def reset(self) -> None:
        with self._changed:
            self._failures.clear()
            self._swept_at = 0.0
            self._changed.notify_all()


def client_network(address: str | None) -> str:
    """What stands for one client in the counts: its IPv4 address, or the /64 network of an IPv6 one, since a single
    machine usually has a whole /64 to choose addresses from."""
    try:
        parsed = ipaddress.ip_address((address or "").split("%", 1)[0])
    except ValueError:
        return address or ""
    if isinstance(parsed, ipaddress.IPv6Address):
        if parsed.ipv4_mapped is not None:
            return str(parsed.ipv4_mapped)
        return str(ipaddress.ip_network((parsed, 64), strict=False))
    return str(parsed)
