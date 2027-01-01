# SPDX-License-Identifier: Apache-2.0

"""Taking computers of a domain into the backup: the agent is brought to those without one, and a file-backup job takes
them in.

The agent is installed over WinRM, as Windows Server has it on from the start and Windows 10 and 11 do not; for these
there is a startup script for a group policy (startup_script). The administrator's account is given for the request,
checked once with the domain, used for the installations it was given for and never stored.

A computer whose agent this server installed goes into the job by itself when the agent signs up. What an agent says of
its machine is its own word, and a job hands its machines the repository's account. So each installation gets a
registration token of its own, and only the agent that signs up with it, under the computer's name, is taken in. An
agent that came by a group policy, whose token every computer of the domain can read, is taken in by an administrator.
"""

from __future__ import annotations

import logging
import socket
import threading
import uuid
from collections.abc import Iterable, Mapping
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from python.srv.core import lan_route
from python.srv.core.mongo_db_wrapper import CATALOG_LOCK, DIRECTORIES, JOBS, catalog_records
from python.srv.services import agent_tunnel, agents
from python.srv.services.api_errors import ApiError, api_error
from python.srv.services.file_backup import job_settings

from . import domains, ldap_client

logger = logging.getLogger(__name__)

AT_ONCE = 4
MAX_PER_REQUEST = 500
WINRM_PORTS = ((5985, False), (5986, True))
REACH_SECONDS = 8.0
INSTALL_SECONDS = 600
TOKEN_DAYS = 1
SCRIPT_TOKEN_DAYS = 30
SCRIPT_NAME = "install-sys-protect-agent.ps1"

QUEUED, INSTALLING, WAITING, FAILED = "queued", "installing", "waiting", "failed"
_RUNNING_STATES = (QUEUED, INSTALLING)
# What msiexec ends with when it worked, the second with a restart that is due
_INSTALLED = (0, 3010)
_ALREADY_THERE = -1

_POOL: ThreadPoolExecutor | None = None
_RUNNING: set[tuple[str, str]] = set()
_JOB_LOCK = threading.Lock()

# {msi}, {arguments}: the file and the MSI's properties, both of characters that need no quoting in PowerShell
INSTALL_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$msi = '{msi}'
try {{
    if (Get-Service -Name SysProtectAgent, AltaStorAgent -ErrorAction SilentlyContinue) {{ '-1'; return }}
    $run = Start-Process -FilePath msiexec.exe -Wait -PassThru -ArgumentList @('/i', "`"$msi`"", '/qn', '/norestart', {arguments})
    [string]$run.ExitCode
}} finally {{
    Remove-Item -LiteralPath $msi -Force -ErrorAction SilentlyContinue
}}
"""

STARTUP_SCRIPT = r"""# Installs the SYS-PROTECT backup agent when the computer starts.
#
# Group policy: Computer Configuration > Policies > Windows Settings > Scripts > Startup > PowerShell Scripts.
# Put sys-protect-agent.msi (the plain one) into the same folder as this script.
# The registration token works until {expires}; make a new script after that. Every computer and user of the domain can
# read this file, and with it the token: it signs up machines, and gives access to nothing else.

$ErrorActionPreference = 'Stop'
if (Get-Service -Name SysProtectAgent -ErrorAction SilentlyContinue) {{ exit 0 }}

# From a local copy: the share may not be there any more while Windows Installer still reads
$msi = Join-Path $env:SystemRoot ('Temp\sys-protect-agent-' + [guid]::NewGuid() + '.msi')
Copy-Item -LiteralPath (Join-Path $PSScriptRoot '{installer}') -Destination $msi
try {{
    $run = Start-Process -FilePath msiexec.exe -Wait -PassThru -ArgumentList @('/i', "`"$msi`"", '/qn', '/norestart', {arguments})
    exit $run.ExitCode
}} finally {{
    Remove-Item -LiteralPath $msi -Force -ErrorAction SilentlyContinue
}}
"""


class InstallError(Exception):
    """Why the agent is not on a computer, for its row in the console."""


def _pool() -> ThreadPoolExecutor:
    global _POOL
    with CATALOG_LOCK:
        if _POOL is None:
            _POOL = ThreadPoolExecutor(max_workers=AT_ONCE, thread_name_prefix="agent-rollout")
        return _POOL


def stop() -> None:
    """The server stops: installations that have not begun are left, and shown as interrupted after its next start."""
    global _POOL
    with CATALOG_LOCK:
        pool, _POOL = _POOL, None
        _RUNNING.clear()
    if pool is not None:
        pool.shutdown(wait=False, cancel_futures=True)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _msi_arguments(server_url: str, token: str, thumbprint: str | None) -> str:
    values = {"SERVER": server_url, "TOKEN": token, "THUMBPRINT": (thumbprint or "").replace(":", "")}
    for name, value in values.items():
        if value and not agents.MSI_VALUE.fullmatch(value):
            raise api_error(422, "agent_installer_not_configurable", f"The {name.lower()} cannot be given to the installer.")
    return ", ".join(f"'{name}={value}'" for name, value in values.items() if value)


def startup_script(server_url: str, thumbprint: str | None, *, created_by: str | None) -> str:
    created = agents.create_registration_token(days=SCRIPT_TOKEN_DAYS, created_by=created_by)
    text = STARTUP_SCRIPT.format(
        expires=str(created["expires_at"])[:10],
        installer=agents.INSTALLER_NAME,
        arguments=_msi_arguments(server_url, created["token"], thumbprint),
    )
    return text.replace("\n", "\r\n")


# ---- the state of an installation ------------------------------------------------------------------------------


def _installs(directory_id: str) -> dict[str, dict[str, Any]]:
    return dict((DIRECTORIES.get(directory_id) or {}).get("installs") or {})


def _note(directory_id: str, computer_id: str, **fields: Any) -> None:
    with CATALOG_LOCK:
        installs = _installs(directory_id)
        installs[computer_id] = {**installs.get(computer_id, {}), **fields, "updated_at": _now().isoformat()}
        domains.update_fields(directory_id, {"installs": installs})


def install_view(record: Mapping[str, Any], computer_id: str) -> dict[str, Any] | None:
    entry = (record.get("installs") or {}).get(computer_id)
    if not entry:
        return None
    state, message = entry.get("state"), entry.get("message") or None
    if state in _RUNNING_STATES and (record["id"], computer_id) not in _RUNNING:
        state, message = FAILED, "The server was restarted during the installation. Start it again."
    elif state == WAITING:
        since = domains._parse(entry.get("updated_at"))
        if since is None or _now() - since > timedelta(days=TOKEN_DAYS):
            state, message = FAILED, (
                "The agent is installed but did not sign up within a day. Check that the computer reaches this server's "
                "address over HTTPS."
            )
    return {
        "state": state,
        "message": message,
        "job_id": entry.get("job_id") or None,
        "updated_at": entry.get("updated_at"),
    }


# ---- jobs ------------------------------------------------------------------------------------------------------


def jobs_by_agent() -> dict[str, list[dict[str, str]]]:
    found: dict[str, list[dict[str, str]]] = {}
    for job in catalog_records(JOBS):
        for member in job_settings.members_of(job):
            found.setdefault(member["id"], []).append({"id": str(job["id"]), "name": str(job.get("name") or "")})
    return found


def _file_backup_job(job_id: str) -> dict[str, Any]:
    job = JOBS.get(job_id)
    if job is None:
        raise api_error(404, "job_not_found", f"Job {job_id} not found.", id=job_id)
    if not job_settings.is_file_backup_job(job):
        raise api_error(422, "invalid_job", f"{job.get('name')} is no file-backup job.", field="job_id")
    return job


def add_to_job(job_id: str, agent_ids: Iterable[str]) -> int:
    """Adds machines to a file-backup job. Answers how many it did not have."""
    from python.srv.services.engine import job_admin

    with _JOB_LOCK:
        members = [member["id"] for member in job_settings.members_of(_file_backup_job(job_id))]
        new = [agent_id for agent_id in dict.fromkeys(agent_ids) if agent_id not in members]
        if new:
            job_admin.edit_job_record(job_id, {"agent_ids": [*members, *new]})
        return len(new)


# ---- a request -------------------------------------------------------------------------------------------------


def protect(
    directory_id: str,
    computer_ids: Any,
    *,
    job_id: str = "",
    username: str = "",
    password: str = "",
    server_url: str,
    thumbprint: str | None,
    created_by: str | None,
) -> dict[str, Any]:
    """Adds the computers that have an agent to the job, and has the agent installed on the others."""
    record = domains.resolve(directory_id)
    if not isinstance(computer_ids, list) or not computer_ids or len(computer_ids) > MAX_PER_REQUEST:
        raise api_error(
            422, "invalid_directory", f"computer_ids is a list of 1 to {MAX_PER_REQUEST} computers.", field="computer_ids"
        )
    known = {computer["id"]: computer for computer in record.get("computers") or []}
    wanted = list(dict.fromkeys(str(value) for value in computer_ids))
    missing = [value for value in wanted if value not in known]
    if missing:
        raise api_error(
            404, "directory_computer_not_found", "The domain was read again since. Reload the list.", ids=missing[:20]
        )
    computers = [known[value] for value in wanted]
    with_agent = domains.agents_of(record, computers)
    without = [computer for computer in computers if computer["id"] not in with_agent]
    if job_id:
        _file_backup_job(job_id)
        # The job hands its machines the repository's account, and an agent's name is its own word
        if twice := domains.claimed_twice(record, computers):
            raise api_error(
                409,
                "directory_agent_ambiguous",
                f"More than one agent is signed up as {', '.join(twice[:10])}. Remove the one that is not this computer "
                "from the inventory, such as that of an earlier installation of Windows, and try again.",
                computers=twice[:20],
            )
    if without:
        _check_can_install(record, without, username=username, password=password)

    added = add_to_job(job_id, [agent["id"] for agent in with_agent.values()]) if job_id and with_agent else 0
    account = domains.account_of(username, record["name"]) if without else ""
    started = 0
    for computer in without:
        key = (directory_id, computer["id"])
        with CATALOG_LOCK:
            if key in _RUNNING:
                continue
            _RUNNING.add(key)
            _note(directory_id, computer["id"], state=QUEUED, message="", job_id=job_id, token_id="")
        started += 1
        _pool().submit(
            _install_and_note, record, computer, account, password, server_url, thumbprint, created_by
        )
    return {"added_to_job": added, "installing": started}


def _check_can_install(
    record: Mapping[str, Any], computers: list[dict[str, Any]], *, username: str, password: str
) -> None:
    agents.require_installer()
    foreign = [computer["name"] for computer in computers if computer["os_kind"] not in ("client", "server")]
    if foreign:
        raise api_error(
            422,
            "directory_computer_not_windows",
            f"The agent runs on Windows only: leave out {', '.join(foreign[:10])}.",
            field="computer_ids",
        )
    if not username or not password:
        raise api_error(
            422,
            "directory_admin_required",
            "Installing the agent takes an account of the domain that is an administrator of the computers.",
            field="username",
        )
    # Asked of the domain once, so that a mistyped password is not tried on every computer and locks the account
    try:
        with domains.connect(record, username=domains.account_of(username, record["name"]), password=password):
            pass
    except ldap_client.DirectoryError as exc:
        raise domains.refusal(record, exc) from exc


# ---- one computer ----------------------------------------------------------------------------------------------


def _install_and_note(
    record: dict[str, Any],
    computer: dict[str, Any],
    account: str,
    password: str,
    server_url: str,
    thumbprint: str | None,
    created_by: str | None,
) -> None:
    directory_id, computer_id = record["id"], computer["id"]
    token: dict[str, Any] | None = None
    try:
        _note(directory_id, computer_id, state=INSTALLING, message="")
        token = agents.create_registration_token(days=TOKEN_DAYS, created_by=created_by)
        # Before the installation: the agent signs up while msiexec is still running
        _note(directory_id, computer_id, token_id=token["id"])
        _install(record, computer, account, password, _msi_arguments(server_url, token["token"], thumbprint))
        with CATALOG_LOCK:
            if _installs(directory_id).get(computer_id, {}).get("state") == INSTALLING:
                _note(directory_id, computer_id, state=WAITING, message="")
        logger.info("Installed the agent on %s of the domain %s.", computer["name"], record["name"])
    except Exception as exc:  # noqa: BLE001 - every failure belongs into the computer's row
        if token is not None:
            _revoke(token["id"])
        if isinstance(exc, (InstallError, ApiError)):
            message = exc.message if isinstance(exc, ApiError) else str(exc)
        else:
            logger.exception("Installing the agent on %s failed", computer["name"])
            message = f"The installation failed: {type(exc).__name__}. The server's log has the details."
        logger.warning("The agent was not installed on %s: %s", computer["name"], message)
        _note(directory_id, computer_id, state=FAILED, message=message[:1000], token_id="")
    finally:
        _RUNNING.discard((directory_id, computer_id))


def _revoke(token_id: str) -> None:
    try:
        agents.revoke_registration_token(token_id)
    except ApiError:
        pass  # expired already


def _install(record: Mapping[str, Any], computer: Mapping[str, Any], account: str, password: str, arguments: str) -> None:
    name = domains.dns_name_of(computer, record["name"])
    route = lan_route.route_of(record.get("metadata"))
    if route is not None:
        agent_tunnel.wait_if_brief(route.agent_id)
        agent_tunnel.require_connected(route.agent_id)
    host = name if route is not None else _address_of(name, record)
    port, tls = _winrm_port(host, name, route)
    client = _client(host, port, tls, account, password, route)
    remote = rf"C:\Windows\Temp\sys-protect-agent-{uuid.uuid4()}.msi"
    try:
        _copy(client, agents.require_installer(), remote)
        output, streams, had_errors = client.execute_ps(INSTALL_SCRIPT.format(msi=remote, arguments=arguments))
    except Exception as exc:
        raise InstallError(_winrm_failure(exc, name, account)) from exc
    finally:
        client.close()
    if had_errors:
        errors = "; ".join(str(error) for error in streams.error)
        raise InstallError(f"{name} did not run the installation: {errors[:500] or 'no reason given'}")
    code = _exit_code(output)
    if code == _ALREADY_THERE:
        raise InstallError(
            f"{name} has a backup agent already that is not signed up here. Uninstall it there, or sign it up with a new "
            "token, and try again."
        )
    if code not in _INSTALLED:
        raise InstallError(f"Windows Installer ended with error {code} on {name}.")


def _exit_code(output: str) -> int:
    lines = str(output or "").strip().splitlines()
    try:
        return int(lines[-1])
    except (IndexError, ValueError):
        raise InstallError("The installation gave no result.") from None


def _copy(client: Any, source: Path, target: str) -> None:
    """The library checks the copy's hash."""
    client.copy(str(source), target)


def _client(host: str, port: int, tls: bool, account: str, password: str, route: lan_route.LanRoute | None) -> Any:
    from pypsrp.client import Client

    # The messages are sealed with the keys of the NTLM sign-in, over HTTPS too: there a computer has its own
    # certificate, as a rule, which no authority vouches for, so TLS alone does not say who reads the token in them.
    return Client(
        host,
        username=account,
        password=password,
        port=port,
        ssl=tls,
        auth="ntlm",
        encryption="always",
        cert_validation=False,
        operation_timeout=60,
        read_timeout=INSTALL_SECONDS,
        connection_timeout=int(REACH_SECONDS),
        proxy=route.proxy_url() if route else None,
        no_proxy=route is None,
    )


def _winrm_port(host: str, name: str, route: lan_route.LanRoute | None) -> tuple[int, bool]:
    reason: Exception | None = None
    for port, tls in WINRM_PORTS:
        try:
            lan_route.create_connection((host, port), REACH_SECONDS, route).close()
            return port, tls
        except OSError as exc:
            reason = exc
    raise InstallError(
        f"{name} does not take remote management (WinRM, ports 5985 and 5986): it is switched off, or WinRM is off, as it "
        f"is on Windows 10 and 11 from the start. Use the group policy script for it ({reason})."
    )


def _winrm_failure(exc: Exception, name: str, account: str) -> str:
    kind = type(exc).__name__
    if kind == "AuthenticationError" or getattr(exc, "code", None) == 401:
        return f"{name} refused {account}: the account is no administrator there, or NTLM sign-in is not allowed."
    if "access is denied" in str(exc).lower():
        return f"{account} is no administrator of {name}."
    return f"{name} did not take the installation: {str(exc)[:500] or kind}"


def _address_of(name: str, record: Mapping[str, Any]) -> str:
    """The computer's address. A server in the network often does not use the domain's DNS, so the domain controller,
    which as a rule is a DNS server, is asked for what this server does not know."""
    try:
        socket.getaddrinfo(name, None)
        return name
    except OSError:
        pass
    import dns.exception
    import dns.resolver

    resolver = dns.resolver.Resolver(configure=False)
    try:
        controller = record.get("server") or record["name"]
        resolver.nameservers = [socket.getaddrinfo(controller, None)[0][4][0]]
        resolver.lifetime = REACH_SECONDS
        return str(resolver.resolve(name, "A", search=False)[0])
    except (OSError, dns.exception.DNSException) as exc:
        raise InstallError(f"The address of {name} is not known to this server or to the domain controller.") from exc


# ---- the agent signs up ----------------------------------------------------------------------------------------


def agent_signed_up(agent: Mapping[str, Any]) -> None:
    """Called for each sign-up: one with the token of an installation completes it."""
    token_id = agent.get("registered_with")
    for record in catalog_records(DIRECTORIES):
        for computer_id, entry in (record.get("installs") or {}).items():
            if token_id and entry.get("token_id") == token_id:
                _complete(record, computer_id, entry, agent)
                return


def _complete(record: Mapping[str, Any], computer_id: str, entry: Mapping[str, Any], agent: Mapping[str, Any]) -> None:
    # The token was for this one computer
    _revoke(str(entry["token_id"]))
    computer = next((item for item in record.get("computers") or [] if item["id"] == computer_id), None)
    if computer is None or domains.agents_of(record, [computer]).get(computer_id, {}).get("id") != agent["id"]:
        _note(
            record["id"],
            computer_id,
            state=FAILED,
            token_id="",
            message=f"The agent signed up as {agent.get('hostname')}, not as this computer. It was added to no job.",
        )
        return
    job_id = str(entry.get("job_id") or "")
    if job_id:
        try:
            add_to_job(job_id, [str(agent["id"])])
        except ApiError as exc:
            logger.warning("%s has its agent, but was not added to its job: %s", computer["name"], exc.message)
    with CATALOG_LOCK:
        installs = _installs(record["id"])
        installs.pop(computer_id, None)
        domains.update_fields(record["id"], {"installs": installs})


agents.ON_REGISTER.append(agent_signed_up)
