# SPDX-License-Identifier: Apache-2.0

"""A domain controller for tests: it speaks LDAP on a port of this machine, takes sealed NTLM sign-ins as a real one does,
or a name and password over TLS, and answers searches in pages."""

from __future__ import annotations

import contextlib
import os
import socketserver
import ssl
import struct
import tempfile
import threading
import uuid
from pathlib import Path
from unittest.mock import patch

import sansldap
import spnego

USER, PASSWORD = "svc-abr@corp.example", "Str0ng!Pass"
ADMIN, ADMIN_PASSWORD = "admin@corp.example", "Adm1n!Pass"
PAGE = 2
OK = sansldap.LDAPResult(sansldap.LDAPResultCode.SUCCESS, "", "")
REFUSED = sansldap.LDAPResult(
    sansldap.LDAPResultCode.INVALID_CREDENTIALS, "", "80090308: LdapErr: DSID-0C09044E, comment: AcceptSecurityContext error, data 52e, v4f7c"
)


def computer(name: str, folder: str = "OU=Server,OU=Wien", system: str = "Windows Server 2022 Standard", **more: str) -> dict:
    return {
        "dn": f"CN={name},{folder},DC=corp,DC=example",
        "objectGUID": uuid.uuid5(uuid.NAMESPACE_DNS, name).bytes_le,
        "name": name,
        "dNSHostName": f"{name}.corp.example",
        "operatingSystem": system,
        "userAccountControl": "4096",
        **more,
    }


def computer_id(name: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_DNS, name))


class _Connection(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        with contextlib.suppress(OSError):
            if self.server.tls is not None:
                self.request = self.server.tls.wrap_socket(self.request, server_side=True)
            self._serve()

    def _serve(self) -> None:
        ldap, context, sealed, buffer = sansldap.LDAPServer(), None, False, b""
        while data := self.request.recv(65536):
            if sealed:
                buffer += data
                data = b""
                while len(buffer) >= 4 and len(buffer) >= 4 + (length := struct.unpack(">I", buffer[:4])[0]):
                    data += context.unwrap(buffer[4 : 4 + length]).data
                    buffer = buffer[4 + length :]
            for message in ldap.receive(data):
                if isinstance(message, sansldap.BindRequest):
                    self.server.sign_ins.append(message.name or "sealed")
                    result, token = OK, None
                    if isinstance(message.authentication, sansldap.SimpleCredential):
                        given = (message.name, message.authentication.password)
                        result = OK if given in self.server.accounts else REFUSED
                    else:
                        if context is None:
                            context = spnego.server(protocol="ntlm")
                        try:
                            token = context.step(message.authentication.credentials)
                        except spnego.exceptions.SpnegoError:
                            result = REFUSED
                        else:
                            if not context.complete:
                                result = sansldap.LDAPResult(sansldap.LDAPResultCode.SASL_BIND_IN_PROGRESS, "", "")
                    ldap._send(sansldap.BindResponse(message.message_id, [], result, token))
                    self.request.sendall(ldap.data_to_send())
                    if result.result_code == sansldap.LDAPResultCode.SUCCESS:
                        ldap.state = sansldap.SessionState.OPENED
                    sealed = context is not None and context.complete and result is OK
                elif isinstance(message, sansldap.SearchRequest):
                    self._search(ldap, message)
                    data = ldap.data_to_send()
                    if sealed:
                        wrapped = context.wrap(data).data
                        data = struct.pack(">I", len(wrapped)) + wrapped
                    self.request.sendall(data)

    def _search(self, ldap: sansldap.LDAPServer, request: sansldap.SearchRequest) -> None:
        controls = []
        if not request.base_object:
            rows = [{"dn": "", "defaultNamingContext": self.server.base}]
        else:
            self.server.searches.append(request.base_object)
            rows = [row for row in self.server.computers if row["dn"].endswith(request.base_object)]
            start = int(next(item for item in request.controls if isinstance(item, sansldap.PagedResultControl)).cookie or 0)
            more = start + PAGE < len(rows)
            rows = rows[start : start + PAGE]
            controls = [sansldap.PagedResultControl(False, 0, str(start + PAGE).encode() if more else b"")]
        for row in rows:
            attributes = [
                sansldap.PartialAttribute(key, [value if isinstance(value, bytes) else value.encode()])
                for key, value in row.items()
                if key != "dn"
            ]
            ldap._send(sansldap.SearchResultEntry(request.message_id, [], row["dn"], attributes))
        ldap._send(sansldap.SearchResultDone(request.message_id, controls, OK))


class FakeController(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, computers: list[dict], *, pem: Path | None = None) -> None:
        super().__init__(("127.0.0.1", 0), _Connection)
        self.port = self.server_address[1]
        self.computers = computers
        self.base = "DC=corp,DC=example"
        self.accounts = [(USER, PASSWORD), (ADMIN, ADMIN_PASSWORD)]
        self.sign_ins: list[str] = []
        self.searches: list[str] = []
        self.tls = None
        if pem is not None:
            self.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            self.tls.load_cert_chain(pem)

    def __enter__(self) -> "FakeController":
        self._folder = tempfile.TemporaryDirectory()
        users = Path(self._folder.name) / "users"
        # The file has DOMAIN:USER:PASSWORD; a name with @ has no domain
        users.write_text("".join(f":{name}:{password}\n" for name, password in self.accounts))
        self._environment = patch.dict(os.environ, {"NTLM_USER_FILE": str(users)})
        self._environment.start()
        threading.Thread(target=self.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        return self

    def __exit__(self, *_: object) -> None:
        self.shutdown()
        self.server_close()
        self._environment.stop()
        self._folder.cleanup()
