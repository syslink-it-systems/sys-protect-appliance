# SPDX-License-Identifier: Apache-2.0

"""The agent for Linux on a machine with systemd: installed with the console's command, backed up whole and by its
changes, written back, and removed.

    python python/tests/manual/linux_agent_test.py [COMMAND ...]

COMMAND runs a shell line as root on the machine that gets the agent, "sudo bash -c" when left out: this machine.
Another one, such as "docker exec box bash -c", reaches the server at the address in SERVER_ADDRESS. .github/workflows/
linux-agent.yml runs it on a fresh machine: it installs a service and writes below /srv/agent-test.
"""

from __future__ import annotations

import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any
from unittest.mock import patch

import uvicorn

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))

from python.srv.api import agents as agents_api  # noqa: E402
from python.srv.backup_server import app  # noqa: E402
from python.srv.core import edition  # noqa: E402
from python.srv.core.mongo_db_wrapper import TASKS  # noqa: E402
from python.srv.services import agent_trust  # noqa: E402
from python.srv.services import agents as agent_service  # noqa: E402
from python.tests.srv.agents.test_posix_machines import PosixCase, certificate  # noqa: E402

MACHINE = sys.argv[1:] or ["sudo", "bash", "-c"]
ADDRESS = os.environ.get("SERVER_ADDRESS", "127.0.0.1")
FILL = r"""
set -e; rm -rf /srv/agent-test /srv/agent-back; mkdir -p "/srv/agent-test/a b/deep"; cd /srv/agent-test
head -c 20000000 /dev/urandom > big; printf x > "a b/ü \"&.txt"; : > empty; ln -s "a b" link; mkfifo pipe; printf t > skip.tmp
printf tool > tool; chown nobody tool; chmod 4750 tool; for i in $(seq 500); do echo $i > "a b/deep/$i"; done
touch -d '2020-02-02 02:02:02.123456789' big; printf n > $'a b/latin-\xe9'
"""
LIST = "cd {0} && find . ! -name '*.tmp' ! -type p -printf '%p %y %m %u %g %s %T@ %l\\n' | grep -v '^\\. ' | sort; cd {0} && find . -type f ! -name '*.tmp' -exec sha256sum {{}} + | sort"


def on_machine(line: str) -> str:
    done = subprocess.run([*MACHINE, line], capture_output=True, timeout=300)
    text = done.stdout.decode("utf-8", "surrogateescape")
    if done.returncode:
        raise SystemExit(f"{line}\nfailed with {done.returncode}:\n{text}\n{done.stderr.decode('utf-8', 'replace')}")
    return text


class Check(PosixCase):
    def runTest(self) -> None:
        self.enterContext(patch.object(agent_service, "POLL_SECONDS", 5))
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        pem, shown = certificate(folder)
        self.serve(pem, shown)
        token = self.api("POST", "/agents/registration-tokens", json={})
        print("Installing with:", token["linux_install_command"].replace(token["token"], "TOKEN"))
        print(on_machine(token["linux_install_command"]))
        found = self.wait_for(lambda: [a for a in self.api("GET", "/agents")["items"] if a["platform"] == "linux"])[0]
        print({key: found[key] for key in ("hostname", "os_name", "os_version", "os_kind", "agent_version", "volumes")})
        before = self.api("GET", f"/agents/{found['id']}")["last_seen_at"]
        self.wait_for(lambda: self.api("GET", f"/agents/{found['id']}")["last_seen_at"] > before, 40)

        on_machine(FILL)
        job = self.job(found["id"], "/srv/agent-test")
        print(self.timed(job))
        on_machine("cd /srv/agent-test; rm 'a b/deep/7'; echo new > new; chmod 600 empty")
        want = on_machine(LIST.format("/srv/agent-test"))
        time.sleep(1.1)
        second = self.timed(job)
        print(second)
        self.assertEqual((second["files"], second["removed"], second["type"]), (2, 1, "incremental"))

        # A new certificate: the agent follows the server to it
        self.server.should_exit = True
        self.thread.join(20)
        pem, shown = certificate(folder, "second")
        self.serve(pem, shown)
        report = self.restore(self.open_newest(found["id"]), "/srv/agent-test", found["id"], target_folder="/srv/agent-back")
        print({key: report[key] for key in ("files", "folders", "verified_count", "failed")})
        got = on_machine(LIST.format("/srv/agent-back/srv/agent-test"))
        self.assertEqual(want.splitlines(), got.splitlines())
        print(on_machine("sys-protect-agent --version; sys-protect-agent uninstall; ls /etc/sys-protect-agent 2>&1 || true"))

    def timed(self, job: str) -> dict[str, Any]:
        started = time.monotonic()
        for task_id in [key for key, task in TASKS.items() if task.get("job_id") == job]:
            del TASKS[task_id]
        self.start(job)
        self.wait_for(lambda: any(t.get("job_id") == job and t["status"] in ("completed", "failed") for t in TASKS.values()), 90)
        result = self.ended(job)["result"]
        self.assertIn("files", result, result)
        return {"seconds": round(time.monotonic() - started, 1), "type": result["backup_type"],
                **{key: result[key] for key in ("files", "unchanged", "removed", "bytes", "warnings")}}

    def serve(self, pem: Path, shown: str) -> None:
        port = getattr(self, "port", None)
        if port is None:
            with socket.create_server(("0.0.0.0", 0)) as free:
                self.port = port = free.getsockname()[1]
        config = uvicorn.Config(app, host="0.0.0.0", port=port, ssl_certfile=str(pem), ssl_keyfile=str(pem), log_level="warning",
                                lifespan="off")
        self.server = uvicorn.Server(config)
        self.server.install_signal_handlers = lambda: None  # type: ignore[attr-defined]
        self.thread = threading.Thread(target=self.server.run, daemon=True)
        self.thread.start()
        self.wait_for(lambda: self.server.started, 20)
        for patched in getattr(self, "patched", []):
            patched.stop()
        self.patched = [
            patch.object(edition, "public_url", lambda: f"https://{ADDRESS}:{port}"),
            patch.object(agents_api, "_thumbprint", lambda: shown),
            patch.object(agent_trust.tls_certificate_service, "served_fingerprint", lambda: shown),
        ]
        for patched in self.patched:
            patched.start()

    def wait_for(self, condition: Any, seconds: float = 90.0) -> Any:
        return super().wait_for(condition, seconds)


if __name__ == "__main__":
    import unittest

    outcome = unittest.TextTestRunner().run(Check())
    sys.exit(0 if outcome.wasSuccessful() else 1)
