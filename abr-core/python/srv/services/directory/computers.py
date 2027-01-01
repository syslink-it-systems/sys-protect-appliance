# SPDX-License-Identifier: Apache-2.0

"""The computers of a domain as the console lists them: each with its agent, its jobs and the agent's installation."""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime, timezone
from typing import Any

from python.srv.services import agents

from . import domains, rollout


def list_computers(directory_id: str) -> list[dict[str, Any]]:
    record = domains.resolve(directory_id)
    computers = record.get("computers") or []
    found = domains.agents_of(record, computers)
    jobs = rollout.jobs_by_agent()
    inactive_before = datetime.now(timezone.utc) - domains.INACTIVE_AFTER
    listed = []
    for computer in computers:
        agent = found.get(computer["id"])
        last_logon = domains._parse(computer.get("last_logon_at"))
        listed.append({
            **computer,
            "inactive": last_logon is not None and last_logon < inactive_before,
            "agent": _agent_summary(agent) if agent else None,
            "jobs": jobs.get(agent["id"], []) if agent else [],
            "install": rollout.install_view(record, computer["id"]) if agent is None else None,
        })
    return listed


def _agent_summary(record: Mapping[str, Any]) -> dict[str, Any]:
    shown = agents.agent_view(dict(record))
    return {key: shown[key] for key in ("id", "hostname", "status", "agent_version")}
