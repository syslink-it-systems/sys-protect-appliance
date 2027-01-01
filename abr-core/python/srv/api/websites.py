# SPDX-License-Identifier: Apache-2.0

"""Web servers in the inventory (/api/v1/websites). GET /agents lists them with the machines, and DELETE /agents/{id}
removes one."""

from __future__ import annotations

from fastapi import Body
from pydantic import Field

from python.srv.services import agents, websites

from ._routing import build_router, register
from .agents import AgentDTO
from .schemas import DocInt, DocStr, DocStrOrNull, _LenientModel

router = build_router("/websites", tag="websites")


class WebsiteRequest(_LenientModel):
    name: DocStr = Field(default=None, description="Its name in the inventory; the host when left out")
    protocol: DocStr = Field(
        default=None, description="sftp (the default), ftps (FTP with explicit TLS), or ftp, which sends the password unencrypted"
    )
    host: DocStr = None
    port: DocInt = Field(default=None, description="22 for sftp and 21 for ftps and ftp when left out")
    username: DocStr = None
    password: DocStr = Field(
        default=None, description="On an edit it is needed again when the protocol, host, port or user name changes"
    )
    private_key: DocStr = Field(default=None, description="sftp: an SSH private key without a passphrase, instead of the password")
    fingerprint: DocStr = Field(
        default=None,
        description="The SHA-256 of the SSH host key, or of a certificate no public authority vouches for. The refusal "
        "website_unknown_identity names it, to compare and confirm",
    )


class WebsiteFolderRequest(_LenientModel):
    path: DocStr = Field(default=None, description="The folder to look into; empty for the one the account starts in")


class WebsiteFolderEntryDTO(_LenientModel):
    name: DocStr = None
    path: DocStr = None


class WebsiteFolderDTO(_LenientModel):
    path: DocStr = None
    parent: DocStrOrNull = None
    folders: list[WebsiteFolderEntryDTO] | None = None
    files: DocInt = Field(default=None, description="How many files lie in the folder itself")


def add_website(payload: WebsiteRequest = Body(...)) -> AgentDTO:
    """Adds a web server, after signing in to it. Its files are backed up by a file-backup job, as a machine's are."""
    return agents.agent_view(websites.save(payload.model_dump()))


def change_website(website_id: str, payload: WebsiteRequest = Body(...)) -> AgentDTO:
    return agents.agent_view(websites.save(payload.model_dump(), website_id))


def check_website(website_id: str) -> AgentDTO:
    """Signs in to the web server and answers how it went; status is online when it did."""
    return agents.agent_view(websites.check(website_id))


def browse_website(website_id: str, payload: WebsiteFolderRequest = Body(default_factory=WebsiteFolderRequest)) -> WebsiteFolderDTO:
    """The folders in a folder of the web server, for choosing what to back up or where to restore to."""
    return websites.browse(website_id, payload.path)


register(router, [
    ("", add_website, ["POST"], "inventory.create"),
    ("/{website_id}", change_website, ["PUT"], "inventory.edit"),
    ("/{website_id}/check", check_website, ["POST"], "inventory.test"),
    ("/{website_id}/folders", browse_website, ["POST"], "inventory.view"),
])
