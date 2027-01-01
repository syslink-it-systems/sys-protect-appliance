# SPDX-License-Identifier: Apache-2.0
# Copyright © 2026 Norvitex OÜ (AltaStor.com)

"""The device (a Windows agent) through which the server reaches a file server or a hypervisor in another network."""

from __future__ import annotations

import argparse


def add_device_arguments(parser: argparse.ArgumentParser, *, reaches: str, can_reset: bool = False) -> None:
    group = parser.add_mutually_exclusive_group()
    group.add_argument(
        "--via-agent",
        metavar="NAME|ID",
        help=f"{reaches} through this device, a Windows machine in its network with the agent 1.5.0 or later, as when "
        "the backup server is on the internet",
    )
    if can_reset:
        group.add_argument("--direct", action="store_true", help=f"{reaches} directly again, without a device")


def device_payload(api_client, args: argparse.Namespace) -> dict[str, str]:
    """The request's agent_id: empty for the direct way, absent when neither option is given."""
    if getattr(args, "direct", False):
        return {"agent_id": ""}
    wanted = getattr(args, "via_agent", None)
    if wanted is None:
        return {}
    wanted = wanted.strip()
    if not wanted:
        raise ValueError("--via-agent needs the name or ID of a device")
    agents = api_client.get("api/v1/agents").get("items", [])
    for agent in agents:
        if str(agent.get("id")) == wanted:
            return {"agent_id": wanted}
    named = [agent for agent in agents if str(agent.get("hostname") or "").lower() == wanted.lower()]
    if len(named) > 1:
        raise ValueError(f"Several devices are named {wanted}, use the ID: " + ", ".join(str(a.get("id")) for a in named))
    if not named:
        known = ", ".join(sorted(str(agent.get("hostname") or agent.get("id")) for agent in agents))
        raise ValueError(f"Device not found: {wanted}. " + (f"Known devices: {known}" if known else "No Windows agent has signed up yet"))
    return {"agent_id": str(named[0]["id"])}
