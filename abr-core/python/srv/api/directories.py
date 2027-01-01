# SPDX-License-Identifier: Apache-2.0

"""Active Directory domains (/api/v1/directories): the computers in them, and taking these into the backup."""

from __future__ import annotations

from fastapi import Body, Depends, Request
from fastapi.responses import Response
from pydantic import Field

from python.srv.services import rbac
from python.srv.services.directory import computers, domains, rollout

from ._routing import build_router, register
from .agents import _server_url, _thumbprint
from .auth_guard import require_session
from .schemas import (
    DocBool,
    DocInt,
    DocObjectArray,
    DocStr,
    DocStrArray,
    DocStrOrNull,
    RemovedResult,
    _LenientModel,
)

router = build_router("/directories", tag="directories")


class DirectoryRequest(_LenientModel):
    domain: DocStr = Field(default=None, description="The domain's DNS name, such as firma.local")
    server: DocStr = Field(
        default=None,
        description="The name or address of a domain controller; empty for the domain's name, which leads to one where the "
        "domain's DNS is used",
    )
    port: DocInt = Field(default=None, description="389 for sealed and 636 for ldaps when omitted")
    security: DocStr = Field(
        default=None,
        description="sealed (the default): NTLM sign-in that encrypts the connection, for any domain controller. ldaps: "
        "TLS, for a domain controller with a certificate",
    )
    username: DocStr = Field(default=None, description="An ordinary account of the domain: name, user@domain or DOMAIN\\user")
    password: DocStr = Field(
        default=None, description="Its password. On an edit it is needed again when the domain, server, port, security, "
        "account, confirmed certificate or device changes"
    )
    search_base: DocStr = Field(
        default=None, description="Only computers below this place, such as OU=Server,DC=firma,DC=local; empty for all"
    )
    certificate_sha256: DocStr = Field(
        default=None,
        description="ldaps: the SHA-256 fingerprint of the domain controller's certificate, when no authority this server "
        "trusts vouches for it. The refusal directory_certificate_untrusted names it, to compare and confirm",
    )
    agent_id: DocStr = Field(
        default=None, description="The device (Windows agent 1.5.0 or later) that reaches the domain; empty for this server itself"
    )


class DirectoryDeviceDTO(_LenientModel):
    id: DocStr = None
    name: DocStr = None
    connected: DocBool = None


class DirectoryDTO(_LenientModel):
    id: DocStr = None
    name: DocStr = Field(default=None, description="The domain's DNS name")
    server: DocStr = None
    port: DocInt = None
    security: DocStr = None
    username: DocStr = None
    search_base: DocStr = None
    certificate_sha256: DocStr = None
    via_agent: DirectoryDeviceDTO | None = Field(default=None, description="The device the domain is reached through, or null")
    created_at: DocStr = None
    scanned_at: DocStrOrNull = Field(default=None, description="When the computers were last read")
    scan_error: DocStrOrNull = Field(default=None, description="Why the last scan failed; null when it did not")
    computer_count: DocInt = None
    agent_count: DocInt = Field(default=None, description="How many of the computers have an agent that signed up")
    truncated: DocBool = Field(default=None, description=f"The domain has more than the {domains.MAX_COMPUTERS} computers listed")


class DirectoryList(_LenientModel):
    items: list[DirectoryDTO]


class DirectoryAgentDTO(_LenientModel):
    id: DocStr = None
    hostname: DocStr = None
    status: DocStr = None
    agent_version: DocStr = None


class DirectoryInstallDTO(_LenientModel):
    state: DocStr = Field(default=None, description="queued, installing, waiting (for the agent to sign up) or failed")
    message: DocStrOrNull = None
    job_id: DocStrOrNull = Field(default=None, description="The job the computer goes into once its agent signed up")
    updated_at: DocStr = None


class DirectoryComputerDTO(_LenientModel):
    id: DocStr = Field(default=None, description="The computer's objectGUID")
    name: DocStr = None
    dns_name: DocStr = None
    folder: DocStr = Field(default=None, description="Its organizational unit from the top, such as Wien/Server")
    os_name: DocStr = None
    os_version: DocStr = None
    os_kind: DocStr = Field(default=None, description="server, client, other (not Windows), or empty when the domain does not say")
    domain_controller: DocBool = None
    description: DocStr = None
    last_logon_at: DocStrOrNull = Field(default=None, description="Its last sign-in to the domain, exact to about two weeks")
    inactive: DocBool = Field(default=None, description="Not signed in to the domain for 60 days")
    agent: DirectoryAgentDTO | None = None
    jobs: DocObjectArray = Field(default=None, description="The jobs that back it up: id and name")
    install: DirectoryInstallDTO | None = Field(default=None, description="An installation of the agent from here, until it signed up")


class DirectoryComputerList(_LenientModel):
    items: list[DirectoryComputerDTO]


class ProtectComputersRequest(_LenientModel):
    computer_ids: DocStrArray = Field(default=None, description=f"1 to {rollout.MAX_PER_REQUEST} computers of the domain")
    job_id: DocStr = Field(
        default=None, description="A file-backup job they go into, those without an agent as soon as it signed up. Needs job.edit"
    )
    username: DocStr = Field(
        default=None, description="An administrator of the computers without an agent, to install it over WinRM. Not stored"
    )
    password: DocStr = None


class ProtectComputersResult(_LenientModel):
    added_to_job: DocInt = Field(default=None, description="How many computers with an agent the job took in")
    installing: DocInt = Field(default=None, description="On how many computers the agent is being installed")


def list_directories() -> DirectoryList:
    """The Active Directory domains of the inventory."""
    return {"items": domains.list_directories()}


def create_directory(payload: DirectoryRequest = Body(...)) -> DirectoryDTO:
    """Connects to a domain, reads its computers and adds it. Nothing is stored when that fails."""
    return domains.create_directory(payload.model_dump(exclude_unset=True))


def get_directory(directory_id: str) -> DirectoryDTO:
    return domains.get_directory(directory_id)


def patch_directory(directory_id: str, payload: DirectoryRequest = Body(...)) -> DirectoryDTO:
    """Changes a domain once it was reached with the new settings; fields left out stay."""
    return domains.edit_directory(directory_id, payload.model_dump(exclude_unset=True))


def delete_directory(directory_id: str) -> RemovedResult:
    """Forgets a domain. The agents of its computers, their jobs and backups stay."""
    return domains.remove_directory(directory_id)


def rescan_directory(directory_id: str) -> DirectoryDTO:
    """Reads the computers of the domain again."""
    return domains.rescan(directory_id)


def list_directory_computers(directory_id: str) -> DirectoryComputerList:
    """The computers the last scan found that are not disabled in the domain, with their agents and jobs."""
    return {"items": computers.list_computers(directory_id)}


def protect_directory_computers(
    directory_id: str,
    request: Request,
    payload: ProtectComputersRequest = Body(...),
    session: dict = Depends(require_session),
) -> ProtectComputersResult:
    """Takes computers into the backup: those with an agent go into the job, and on the others the agent is installed
    over WinRM in the background, after which they go into it too."""
    job_id = str(payload.job_id or "")
    if job_id:
        rbac.require(session, "job.edit")
    return rollout.protect(
        directory_id,
        payload.computer_ids,
        job_id=job_id,
        username=str(payload.username or ""),
        password=str(payload.password or ""),
        server_url=_server_url(request),
        thumbprint=_thumbprint(),
        created_by=getattr(request.state, "user_name", None),
    )


def create_startup_script(request: Request) -> Response:
    """A PowerShell startup script for a group policy that installs the agent, with a registration token for 30 days."""
    script = rollout.startup_script(
        _server_url(request), _thumbprint(), created_by=getattr(request.state, "user_name", None)
    )
    return Response(
        script,
        media_type="text/plain; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{rollout.SCRIPT_NAME}"'},
    )


register(router, [
    ("", list_directories, ["GET"], "inventory.view"),
    ("", create_directory, ["POST"], "inventory.create"),
    ("/startup-script", create_startup_script, ["POST"], "inventory.create", {200: {"content": {"text/plain": {}}}}),
    ("/{directory_id}", get_directory, ["GET"], "inventory.view"),
    ("/{directory_id}", patch_directory, ["PATCH"], "inventory.edit"),
    ("/{directory_id}", delete_directory, ["DELETE"], "inventory.delete"),
    ("/{directory_id}/rescan", rescan_directory, ["POST"], "inventory.rescan"),
    ("/{directory_id}/computers", list_directory_computers, ["GET"], "inventory.view"),
    ("/{directory_id}/computers/protect", protect_directory_computers, ["POST"], "inventory.create"),
])
