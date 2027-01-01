# SPDX-License-Identifier: Apache-2.0
# Copyright © 2026 Norvitex OÜ (AltaStor.com)

from __future__ import annotations

import io
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import patch

from python.cli.parsing.parser_builder import build_parser

AGENTS = [
    {"id": "agent-1", "hostname": "FS01"},
    {"id": "agent-2", "hostname": "PC-A"},
    {"id": "agent-3", "hostname": "pc-a"},
]
INVENTORY = ["inventory", "add", "--name", "hv", "--type", "hyper-v", "--address", "192.0.2.90", "--username", "u", "--password", "p"]
SHARE = ["repo", "add", "--name", "nas", "--type", "smb", "--address", "\\\\nas\\backup", "--username", "u", "--password", "p"]


class DeviceOptionTests(unittest.TestCase):
    def _run(self, argv: list[str], method: str, *, repo_type: str = "smb", agents: list[dict] | None = None) -> dict:
        def get(_client, path: str, **_kwargs):
            if path == "api/v1/agents":
                return {"items": AGENTS if agents is None else agents}
            return {"id": "r1", "type": repo_type}

        args = build_parser().parse_args(["--base-url", "http://127.0.0.1:8000", "--output", "json", *argv])
        with (
            patch("python.cli.api.client.AltaStorApiClient.get", autospec=True, side_effect=get),
            patch(f"python.cli.api.client.AltaStorApiClient.{method}", return_value={"id": "x"}) as call,
            redirect_stdout(io.StringIO()),
            redirect_stderr(io.StringIO()),
        ):
            args.handler(args)
        return call.call_args.kwargs["json"]

    def test_a_device_is_named_by_its_host_name_or_its_id(self) -> None:
        for command in (INVENTORY, SHARE):
            for given in ("fs01", "agent-1"):
                with self.subTest(command=command[0], given=given):
                    self.assertEqual(self._run([*command, "--via-agent", given], "post")["agent_id"], "agent-1")

    def test_without_the_option_nothing_is_sent(self) -> None:
        for command in (INVENTORY, SHARE):
            self.assertNotIn("agent_id", self._run(command, "post"))
        for command in ("inventory", "repo"):
            self.assertNotIn("agent_id", self._run([command, "edit", "--id", "r1", "--new-name", "x"], "patch"))

    def test_an_edit_chooses_a_device_or_goes_back_to_the_direct_way(self) -> None:
        for command in ("inventory", "repo"):
            with self.subTest(command=command):
                self.assertEqual(self._run([command, "edit", "--id", "r1", "--via-agent", "FS01"], "patch"), {"agent_id": "agent-1"})
                self.assertEqual(self._run([command, "edit", "--id", "r1", "--direct"], "patch"), {"agent_id": ""})

    def test_an_unknown_or_ambiguous_name_is_refused_with_what_there_is(self) -> None:
        with self.assertRaisesRegex(ValueError, "Known devices: FS01, PC-A, pc-a"):
            self._run([*INVENTORY, "--via-agent", "nope"], "post")
        with self.assertRaisesRegex(ValueError, "No Windows agent has signed up yet"):
            self._run([*INVENTORY, "--via-agent", "nope"], "post", agents=[])
        with self.assertRaisesRegex(ValueError, "use the ID: agent-2, agent-3"):
            self._run([*INVENTORY, "--via-agent", "PC-A"], "post")
        with self.assertRaisesRegex(ValueError, "needs the name or ID"):
            self._run([*INVENTORY, "--via-agent", " "], "post")

    def test_only_an_smb_repository_takes_a_device(self) -> None:
        with self.assertRaisesRegex(ValueError, "only available for smb"):
            self._run(["repo", "add", "--name", "l", "--type", "local", "--path", "/srv/x", "--via-agent", "FS01"], "post")
        with self.assertRaisesRegex(ValueError, "only available for smb"):
            self._run(["repo", "edit", "--id", "r1", "--direct"], "patch", repo_type="s3")


if __name__ == "__main__":
    unittest.main()
