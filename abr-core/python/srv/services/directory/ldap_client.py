# SPDX-License-Identifier: Apache-2.0

"""A connection to a domain controller that reads the domain, directly or through a device in its network.

There are two ways to it. "sealed", on port 389, signs in with NTLM and encrypts everything after it with the keys of
that sign-in. It works with every domain controller, also one without a certificate, and never sends the password.
"ldaps", on port 636, is TLS with the name and password inside it, so the certificate is checked first: by the
authorities this server trusts, or by the fingerprint an administrator confirmed. Nothing is ever sent in the clear.
"""

from __future__ import annotations

import hashlib
import re
import socket
import ssl
import struct
from collections.abc import Iterator
from dataclasses import dataclass, field

import sansldap
import spnego
from spnego.exceptions import SpnegoError

from python.srv.core import lan_route

SEALED = "sealed"
LDAPS = "ldaps"
PORTS = {SEALED: 389, LDAPS: 636}
TIMEOUT_SECONDS = 20.0
PAGE_SIZE = 500
# Domain controllers send no more than this in one message
MAX_MESSAGE_BYTES = 16 * 1024 * 1024
# The Windows error a domain controller names in a refused sign-in: "... data 52e, v4f7c"
_SIGN_IN_DETAIL = re.compile(r"\bdata ([0-9a-f]{3,8})\b", re.IGNORECASE)
_SIGN_IN_REASONS = {
    "525": "the account does not exist",
    "52e": "the account name or the password is wrong",
    "52f": "the account may not sign in this way",
    "530": "the account may not sign in at this time",
    "531": "the account may not sign in from this computer",
    "532": "the password has expired",
    "533": "the account is disabled",
    "701": "the account has expired",
    "773": "the password has to be changed first",
    "775": "the account is locked out",
}


class DirectoryError(Exception):
    """The domain controller was not reached, or did not do what was asked."""


class DirectorySignInError(DirectoryError):
    """The domain controller refused the account."""


class DirectoryCertificateError(DirectoryError):
    """No authority this server trusts vouches for the domain controller's certificate."""

    def __init__(self, message: str, fingerprint: str) -> None:
        super().__init__(message)
        self.fingerprint = fingerprint


@dataclass(frozen=True)
class Entry:
    dn: str
    attributes: dict[str, list[bytes]] = field(default_factory=dict)

    def text(self, name: str) -> str:
        values = self.attributes.get(name.lower())
        return values[0].decode("utf-8", "replace") if values else ""

    def raw(self, name: str) -> bytes:
        values = self.attributes.get(name.lower())
        return values[0] if values else b""

    def number(self, name: str) -> int:
        try:
            return int(self.text(name))
        except ValueError:
            return 0


def normalize_fingerprint(value: str) -> str:
    return re.sub(r"[^0-9A-F]", "", value.upper())


def _shown_fingerprint(certificate: bytes) -> str:
    digest = hashlib.sha256(certificate).hexdigest().upper()
    return ":".join(digest[index : index + 2] for index in range(0, len(digest), 2))


class DirectoryConnection:
    """Signed in after open(). Use it in a with statement."""

    def __init__(
        self,
        host: str,
        port: int,
        *,
        security: str,
        username: str,
        password: str,
        fingerprint: str = "",
        route: lan_route.LanRoute | None = None,
        timeout: float = TIMEOUT_SECONDS,
    ) -> None:
        if security not in PORTS:
            raise ValueError(f"unknown security {security!r}")
        self.host, self.port, self.security = host, port, security
        self._username, self._password = username, password
        self._fingerprint = normalize_fingerprint(fingerprint)
        self._route = route
        self._timeout = timeout
        self._socket: socket.socket | None = None
        self._ldap = sansldap.LDAPClient()
        self._seal: spnego.ContextProxy | None = None
        self._sealed_input = bytearray()
        self._messages: list[sansldap.LDAPMessage] = []

    def __enter__(self) -> "DirectoryConnection":
        try:
            self.open()
        except BaseException:
            self.close()
            raise
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def open(self) -> None:
        # Without a password a directory answers a sign-in with yes and treats it as nobody's.
        if not self._username or not self._password:
            raise DirectorySignInError("The account name and the password are required")
        try:
            self._socket = lan_route.create_connection((self.host, self.port), self._timeout, self._route)
            if self.security == LDAPS:
                self._socket = self._secured(self._socket)
        except ssl.SSLError as exc:
            raise DirectoryError(
                f"{self.host}:{self.port} answers without TLS ({exc.reason or exc}). It may have no certificate: use the "
                f"sealed connection on port {PORTS[SEALED]} then"
            ) from exc
        except OSError as exc:
            raise DirectoryError(f"{self.host}:{self.port} was not reached: {exc}") from exc
        if self.security == LDAPS:
            self._sign_in_with_password()
        else:
            self._sign_in_sealed()

    def close(self) -> None:
        connection, self._socket = self._socket, None
        if connection is not None:
            connection.close()

    # ---- TLS ----------------------------------------------------------------------------------------------------

    def _secured(self, plain: socket.socket) -> ssl.SSLSocket:
        if not self._fingerprint:
            try:
                return ssl.create_default_context().wrap_socket(plain, server_hostname=self.host)
            except ssl.SSLCertVerificationError as exc:
                reason = exc.verify_message
            again = lan_route.create_connection((self.host, self.port), self._timeout, self._route)
            with self._unchecked(again) as seen:
                shown = _shown_fingerprint(seen.getpeercert(binary_form=True) or b"")
            raise DirectoryCertificateError(
                f"The certificate of {self.host} is not one this server trusts: {reason}. Compare its SHA-256 "
                f"fingerprint {shown} with the one on the domain controller and confirm it",
                shown,
            )
        secured = self._unchecked(plain)
        shown = _shown_fingerprint(secured.getpeercert(binary_form=True) or b"")
        if normalize_fingerprint(shown) != self._fingerprint:
            secured.close()
            raise DirectoryCertificateError(
                f"The certificate of {self.host} is another one than the one confirmed. It may have been renewed: compare "
                f"its SHA-256 fingerprint {shown} with the one on the domain controller and confirm it",
                shown,
            )
        return secured

    def _unchecked(self, plain: socket.socket) -> ssl.SSLSocket:
        """TLS whose certificate the caller checks by its fingerprint before anything is sent."""
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        return context.wrap_socket(plain, server_hostname=self.host)

    # ---- signing in ---------------------------------------------------------------------------------------------

    def _sign_in_with_password(self) -> None:
        self._ldap.bind_simple(self._username, self._password)
        self._check_sign_in(self._bind_answer())

    def _sign_in_sealed(self) -> None:
        wanted = (
            spnego.ContextReq.default
            | spnego.ContextReq.integrity
            | spnego.ContextReq.confidentiality
        )
        try:
            context = spnego.client(
                self._username, self._password, hostname=self.host, service="ldap", protocol="ntlm", context_req=wanted
            )
            token = context.step()
            while True:
                self._ldap.bind_sasl("GSS-SPNEGO", None, token)
                answer = self._bind_answer()
                if answer.result.result_code != sansldap.LDAPResultCode.SASL_BIND_IN_PROGRESS:
                    break
                token = context.step(answer.server_sasl_creds)
        except SpnegoError as exc:
            raise DirectorySignInError(f"{self.host} did not take the sign-in: {exc}") from exc
        self._check_sign_in(answer)
        if not context.complete:
            raise DirectorySignInError(f"{self.host} ended the sign-in early")
        self._seal = context

    def _bind_answer(self) -> sansldap.BindResponse:
        self._flush()
        message = self._next()
        if not isinstance(message, sansldap.BindResponse):
            raise DirectoryError(f"{self.host} answered the sign-in with something else")
        return message

    def _check_sign_in(self, answer: sansldap.BindResponse) -> None:
        code, detail = answer.result.result_code, answer.result.diagnostics_message or ""
        if code == sansldap.LDAPResultCode.SUCCESS:
            return
        found = _SIGN_IN_DETAIL.search(detail)
        reason = _SIGN_IN_REASONS.get(found.group(1).lower().lstrip("0")) if found else None
        if code == sansldap.LDAPResultCode.INVALID_CREDENTIALS:
            raise DirectorySignInError(
                f"The domain refused the account: {reason or 'the account name or the password is wrong'}"
            )
        raise DirectoryError(f"{self.host} refused the sign-in: {reason or detail or code.name}")

    # ---- searching ----------------------------------------------------------------------------------------------

    def base_dn(self) -> str:
        """The domain the controller serves."""
        wanted = ["defaultNamingContext"]
        # Read to its end: what is left of an answer would be taken for the next search's
        for entry in list(self._search("", "(objectClass=*)", wanted, sansldap.SearchScope.BASE, paged=False)):
            if name := entry.text("defaultNamingContext"):
                return name
        raise DirectoryError(f"{self.host} names no domain: it is no domain controller")

    def search(self, base: str, query: str, attributes: list[str]) -> Iterator[Entry]:
        """The entries below base, which have to be read to the end before the next search."""
        return self._search(base, query, attributes, sansldap.SearchScope.SUBTREE, paged=True)

    def _search(
        self, base: str, query: str, attributes: list[str], scope: sansldap.SearchScope, *, paged: bool
    ) -> Iterator[Entry]:
        cookie = b""
        while True:
            self._ldap.search_request(
                base_object=base,
                scope=scope,
                filter=sansldap.LDAPFilter.from_string(query),
                attributes=attributes,
                controls=[sansldap.PagedResultControl(critical=True, size=PAGE_SIZE, cookie=cookie)] if paged else [],
            )
            self._flush()
            while not isinstance(message := self._next(), sansldap.SearchResultDone):
                if isinstance(message, sansldap.SearchResultEntry):
                    yield Entry(
                        message.object_name, {item.name.lower(): list(item.values) for item in message.attributes}
                    )
            result = message.result
            if result.result_code == sansldap.LDAPResultCode.NO_SUCH_OBJECT:
                raise DirectoryError(f"{base} does not exist in the domain")
            if result.result_code != sansldap.LDAPResultCode.SUCCESS:
                raise DirectoryError(
                    f"{self.host} refused the search: {result.diagnostics_message or result.result_code.name}"
                )
            cookie = next(
                (item.cookie for item in message.controls if isinstance(item, sansldap.PagedResultControl)), b""
            )
            if not cookie:
                return

    # ---- bytes --------------------------------------------------------------------------------------------------

    def _flush(self) -> None:
        data = self._ldap.data_to_send()
        if self._seal is not None:
            sealed = self._seal.wrap(data).data
            data = struct.pack(">I", len(sealed)) + sealed
        try:
            self._connected().sendall(data)
        except OSError as exc:
            raise DirectoryError(f"The connection to {self.host} was lost: {exc}") from exc

    def _connected(self) -> socket.socket:
        if self._socket is None:
            raise DirectoryError(f"The connection to {self.host} is closed")
        return self._socket

    def _next(self) -> sansldap.LDAPMessage:
        while not self._messages:
            try:
                data = self._connected().recv(65536)
            except OSError as exc:
                raise DirectoryError(f"{self.host} did not answer: {exc}") from exc
            if not data:
                raise DirectoryError(f"{self.host} closed the connection")
            try:
                for part in self._opened(data):
                    self._messages += self._ldap.receive(part)
            except (sansldap.LDAPError, SpnegoError, ValueError) as exc:
                raise DirectoryError(f"The answer of {self.host} could not be read: {exc}") from exc
        return self._messages.pop(0)

    def _opened(self, data: bytes) -> Iterator[bytes]:
        if self._seal is None:
            yield data
            return
        self._sealed_input += data
        while len(self._sealed_input) >= 4:
            length = struct.unpack(">I", self._sealed_input[:4])[0]
            if length > MAX_MESSAGE_BYTES:
                raise ValueError("a message is too long")
            if len(self._sealed_input) < 4 + length:
                return
            sealed = bytes(self._sealed_input[4 : 4 + length])
            del self._sealed_input[: 4 + length]
            yield self._seal.unwrap(sealed).data
