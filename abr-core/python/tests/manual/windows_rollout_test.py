# SPDX-License-Identifier: Apache-2.0

"""Installs the agent on this Windows machine the way the server does it on a computer of a domain. Run by the workflow
agent-rollout.yml, as an administrator of a machine that may be changed:

    python python/tests/manual/windows_rollout_test.py sys-protect-agent.msi
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import types
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))
# The server runs on Linux only; what is tested here locks no files
sys.modules.setdefault("fcntl", types.ModuleType("fcntl"))
os.environ.setdefault("MONGODB_DB_NAME", "none")

from python.srv.services import agents  # noqa: E402
from python.srv.services.directory import rollout  # noqa: E402

RECORD = {"id": "d", "name": "corp.example"}
COMPUTER = {"id": "c", "name": "HERE", "dns_name": "localhost"}
SERVER = "https://127.0.0.1:9"


def powershell(command: str) -> str:
    result = subprocess.run(
        ["powershell", "-NoProfile", "-Command", command], capture_output=True, text=True, timeout=180, check=False
    )
    return (result.stdout + result.stderr).strip()


def check(what: str, holds: bool, detail: object = "") -> None:
    print(("ok    " if holds else "FAILED"), what, "" if holds else detail, flush=True)
    if not holds:
        raise SystemExit(1)


def install(account: str, password: str, token: str) -> str:
    try:
        rollout._install(RECORD, COMPUTER, account, password, rollout._msi_arguments(SERVER, token, "AA:BB"))
    except rollout.InstallError as exc:
        return str(exc)
    return ""


def installed() -> tuple[str, str]:
    service = powershell("(Get-Service SysProtectAgent -ErrorAction SilentlyContinue).Status")
    settings = powershell("$s = Get-ItemProperty 'HKLM:\\SOFTWARE\\SYS-PROTECT\\Agent'; $s.Server + ' ' + $s.Token")
    return service, settings


def left_over() -> str:
    return powershell("(Get-ChildItem C:\\Windows\\Temp\\sys-protect-agent-*.msi).Name")


def main(msi: Path) -> None:
    os.environ[agents.INSTALLER_ENV] = str(msi)
    refused = install("rollout", "wrong", "abrt_wrong")
    check("a wrong password is refused", "refused rollout" in refused, refused)
    refused = install("nobody", "N0body!Pass-9", "abrt_nobody")
    check("an account without rights is refused", "no administrator" in refused, refused)
    check("nothing is installed yet", installed()[0] == "", installed())

    failure = install("rollout", "R0llout!Pass-9", "abrt_one")
    check("the agent is installed over WinRM", not failure, failure)
    check("its service runs with the settings given", installed() == ("Running", f"{SERVER} abrt_one"), installed())
    check("the installer is not left behind", left_over() == "", left_over())
    with patch.object(rollout, "WINRM_PORTS", ((5986, True),)):
        refused = install("nobody", "N0body!Pass-9", "abrt_nobody")
        check("over HTTPS an account without rights is refused", "no administrator" in refused, refused)
        failure = install("rollout", "R0llout!Pass-9", "abrt_two")
        check("over HTTPS the computer answers sealed messages", "has a backup agent already" in failure, failure)
    failure = install("rollout", "R0llout!Pass-9", "abrt_two")
    check("an agent that is there is left alone", "has a backup agent already" in failure, failure)
    check("with its settings", installed()[1].endswith("abrt_one"), installed())

    print(powershell(f"(Start-Process msiexec -Wait -PassThru -ArgumentList '/x \"{msi}\" /qn').ExitCode"))
    check("it is removed again", installed()[0] == "", installed())

    with tempfile.TemporaryDirectory() as folder, patch.object(agents, "persist_agent_token", lambda _record: None):
        shutil.copy(msi, Path(folder) / agents.INSTALLER_NAME)
        script = Path(folder) / rollout.SCRIPT_NAME
        script.write_bytes(rollout.startup_script(SERVER, "AA:BB", created_by=None).encode())
        for turn in ("the startup script installs the agent", "and does nothing at the next start"):
            result = subprocess.run(
                ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script)],
                capture_output=True, text=True, timeout=180, check=False,
            )
            check(turn, result.returncode == 0 and installed()[0] == "Running", (result, installed()))
    check("the startup script leaves no installer behind", left_over() == "", left_over())


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve())
