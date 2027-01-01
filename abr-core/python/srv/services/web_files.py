# SPDX-License-Identifier: Apache-2.0

"""The files of a web server over SFTP, FTPS or FTP: listing, reading and writing them.

Both kinds of connection answer the same. What one path refuses is an OSError; a connection that cannot be made or went
away is a WebError, which says why (code).

A server proves who it is before anything secret is sent: over SFTP with the host key the operator confirmed, over FTPS
with a certificate of a public authority, or one whose SHA-256 the operator confirmed. FTP proves nothing and encrypts
nothing.
"""

from __future__ import annotations

import contextlib
import ftplib
import hashlib
import posixpath
import re
import socket
import ssl
import stat
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from typing import Any

import paramiko

from python.srv.plugins.pve import ssh

SFTP, FTPS, FTP = "sftp", "ftps", "ftp"
PORTS = {SFTP: 22, FTPS: 21, FTP: 21}
TIMEOUT_SECONDS = 60
BLOCK = 1 << 18
READ_AHEAD = 64

FILE, FOLDER, LINK, OTHER = "file", "folder", "link", "other"
UNREACHABLE, REFUSED, UNKNOWN_IDENTITY, WRONG_IDENTITY = "unreachable", "refused", "unknown_identity", "wrong_identity"


class WebError(RuntimeError):
    def __init__(self, code: str, message: str, *, fingerprint: str = "", host_key: str = "") -> None:
        super().__init__(message)
        self.code, self.fingerprint, self.host_key = code, fingerprint, host_key


@dataclass(frozen=True)
class Access:
    protocol: str
    host: str
    port: int
    username: str
    password: str = ""
    private_key: str = ""
    # SFTP: the host key as SHA256:..., with the key itself; FTPS: the certificate's SHA-256 in hex, or empty
    fingerprint: str = ""
    host_key: str = ""

    @property
    def place(self) -> str:
        return f"{self.host}:{self.port}"


@dataclass(frozen=True)
class Item:
    name: str
    kind: str
    size: int = 0
    mtime_ns: int = 0
    mode: int = 0
    uid: int = 0
    gid: int = 0
    target: str = ""


def connect(access: Access) -> SftpFiles | FtpFiles:
    return SftpFiles(access) if access.protocol == SFTP else FtpFiles(access)


# ---- SFTP ----------------------------------------------------------------------------------------------------------


@contextlib.contextmanager
def _sftp_errors(access: Access) -> Iterator[None]:
    try:
        yield
    except (paramiko.SSHException, EOFError, socket.timeout, ConnectionError) as exc:
        raise WebError(UNREACHABLE, f"The connection to {access.place} broke: {ssh.broken_because(exc)}") from exc
    except OSError as exc:
        if str(exc) == "Socket is closed":
            raise WebError(UNREACHABLE, f"The connection to {access.place} broke") from exc
        raise
    except UnicodeDecodeError as exc:
        raise OSError("it holds a name that is not UTF-8, which SFTP cannot carry") from exc


class SftpFiles:
    def __init__(self, access: Access) -> None:
        self.access = access
        self._transport = self._sign_in()
        try:
            with _sftp_errors(access):
                client = paramiko.SFTPClient.from_transport(self._transport)
                assert client is not None
                self._files = client
                client.get_channel().settimeout(TIMEOUT_SECONDS)  # type: ignore[union-attr]
        except BaseException:
            self._transport.close()
            raise

    def _sign_in(self) -> paramiko.Transport:
        access = self.access
        try:
            sock = socket.create_connection((access.host, access.port), TIMEOUT_SECONDS)
        except OSError as exc:
            raise WebError(UNREACHABLE, f"{access.place} cannot be reached: {exc}") from exc
        disabled: list[str] = []
        if access.host_key:
            allowed = ssh.HOST_KEY_ALGORITHMS.get(access.host_key.split()[0], ())
            disabled = [name for name in paramiko.Transport._preferred_keys if name not in allowed]
        transport = paramiko.Transport(sock, disabled_algorithms={"keys": disabled})
        try:
            try:
                transport.start_client(timeout=TIMEOUT_SECONDS)
                shown = ssh.host_key_line(transport.get_remote_server_key())
            except (paramiko.SSHException, OSError, EOFError) as exc:
                raise WebError(UNREACHABLE, f"{access.place} does not answer as an SSH server: {ssh.broken_because(exc)}") from exc
            fingerprint = ssh.key_fingerprint(shown)
            if not access.fingerprint:
                raise WebError(
                    UNKNOWN_IDENTITY, f"{access.place} shows the SSH host key {fingerprint}. Compare it with the server's "
                    "and confirm it", fingerprint=fingerprint, host_key=shown,
                )
            if fingerprint != access.fingerprint:
                raise WebError(
                    WRONG_IDENTITY, f"{access.place} shows the SSH host key {fingerprint}, not the confirmed one: the server "
                    "was set up again, or something answers in its place", fingerprint=fingerprint, host_key=shown,
                )
            self.host_key = shown
            try:
                if access.private_key:
                    transport.auth_publickey(access.username, load_private_key(access.private_key))
                else:
                    transport.auth_password(access.username, access.password)
            except paramiko.AuthenticationException as exc:
                how = "this SSH key" if access.private_key else "this password"
                raise WebError(REFUSED, f"{access.place} refuses {access.username} with {how}") from exc
            except (paramiko.SSHException, OSError, EOFError) as exc:
                raise WebError(UNREACHABLE, f"{access.place} broke off the sign-in: {ssh.broken_because(exc)}") from exc
            transport.set_keepalive(ssh.KEEPALIVE_SECONDS)
        except BaseException:
            transport.close()
            raise
        return transport

    def close(self) -> None:
        self._transport.close()

    def home(self) -> str:
        with _sftp_errors(self.access):
            return self._files.normalize(".")

    @staticmethod
    def _item(name: str, found: paramiko.SFTPAttributes) -> Item:
        mode = found.st_mode or 0
        kind = FILE if stat.S_ISREG(mode) else FOLDER if stat.S_ISDIR(mode) else LINK if stat.S_ISLNK(mode) else OTHER
        return Item(name, kind, found.st_size or 0, (found.st_mtime or 0) * 10**9, stat.S_IMODE(mode), found.st_uid or 0,
                    found.st_gid or 0)

    def look(self, path: str) -> Item:
        """What a path leads to, links followed."""
        with _sftp_errors(self.access):
            return self._item(posixpath.basename(path), self._files.stat(path))

    def list(self, path: str) -> list[Item]:
        found = []
        with _sftp_errors(self.access):
            for entry in self._files.listdir_attr(path):
                item = self._item(entry.filename, entry)
                if item.kind == LINK:
                    target = self._files.readlink(posixpath.join(path, item.name)) or ""
                    item = Item(item.name, LINK, 0, item.mtime_ns, item.mode, item.uid, item.gid, target)
                found.append(item)
        return found

    def read(self, path: str, offset: int = 0) -> Iterator[bytes]:
        """The file's data from offset on."""
        with _sftp_errors(self.access):
            size = self._files.stat(path).st_size or 0
            with self._files.open(path, "rb") as handle:
                if size > offset:
                    # Two megabytes are asked for at a time: one request after the other would wait for each answer
                    while offset < size:
                        chunks = [(at, min(32768, size - at)) for at in range(offset, min(size, offset + READ_AHEAD * 32768), 32768)]
                        for data in handle.readv(chunks):
                            if not data:
                                return
                            yield data
                            offset += len(data)

    def write(self, path: str, blocks: Iterable[bytes]) -> None:
        with _sftp_errors(self.access):
            with self._files.open(path, "wb") as handle:
                handle.set_pipelined(True)
                for block in blocks:
                    handle.write(block)

    def make_folder(self, path: str) -> None:
        with _sftp_errors(self.access):
            self._files.mkdir(path)

    def replace(self, source: str, target: str) -> None:
        with _sftp_errors(self.access):
            try:
                self._files.posix_rename(source, target)
            except OSError:  # a server without this extension
                with contextlib.suppress(FileNotFoundError):
                    self._files.remove(target)
                self._files.rename(source, target)

    def remove(self, path: str) -> None:
        with _sftp_errors(self.access):
            self._files.remove(path)

    def link(self, target: str, path: str) -> None:
        with _sftp_errors(self.access):
            self._files.symlink(target, path)

    def dress(self, path: str, mode: int, mtime: int) -> None:
        """Rights and time, as far as the server lets the account set them."""
        with contextlib.suppress(OSError), _sftp_errors(self.access):
            if mode:
                self._files.chmod(path, mode)
            self._files.utime(path, (mtime, mtime))


def load_private_key(text: str) -> paramiko.PKey:
    try:
        return ssh._load_private_key(text)
    except (ssh.SshError, paramiko.SSHException, ValueError) as exc:
        raise WebError(REFUSED, "The SSH private key cannot be read: it must be an Ed25519, ECDSA or RSA key without a "
                                "passphrase") from exc


# ---- FTP and FTPS --------------------------------------------------------------------------------------------------

UNIX_LINE = re.compile(
    r"^([-dlbcps])([rwxsStTlL-]{9})\S*\s+\d+\s+(\S+)\s+(?:(\S.*?)\s+)?(\d+)\s+([A-Za-z]{3})\s+(\d{1,2})\s+(\d{4}|\d{1,2}:\d{2}) (.+)$"
)
DOS_LINE = re.compile(r"^(\d{2})-(\d{2})-(\d{2,4})\s+(\d{1,2}):(\d{2})\s*([AP]M)?\s+(<DIR>|\d+)\s+(.+)$", re.I)
MONTHS = {name: number for number, name in enumerate("jan feb mar apr may jun jul aug sep oct nov dec".split(), 1)}


def _nanoseconds(moment: datetime) -> int:
    return int(moment.replace(tzinfo=timezone.utc).timestamp()) * 10**9


def _rights(text: str) -> int:
    mode = 0
    for index, letter in enumerate(text):
        if letter in "rwxst":
            mode |= 1 << (8 - index)
        if letter in "sStT":
            mode |= 1 << (11 - index // 3)
    return mode


def parse_list_line(line: str, now: datetime) -> Item | None:
    """A line of LIST as Unix servers and Microsoft's write it; None for one that names nothing."""
    match = UNIX_LINE.match(line)
    if match:
        kind, rights, _owner, _group, size, month, day, when, name = match.groups()
        try:
            if ":" in when:
                hour, minute = when.split(":")
                moment = datetime(now.year, MONTHS[month.lower()], int(day), int(hour), int(minute))
                if moment > now.replace(tzinfo=None) + timedelta(days=1):
                    moment = moment.replace(year=now.year - 1)
            else:
                moment = datetime(int(when), MONTHS[month.lower()], int(day))
        except (KeyError, ValueError):
            moment = datetime(1970, 1, 1)
        target = ""
        if kind == "l" and " -> " in name:
            name, target = name.split(" -> ", 1)
        kinds = {"-": FILE, "d": FOLDER, "l": LINK}
        return Item(name, kinds.get(kind, OTHER), int(size) if kind == "-" else 0, _nanoseconds(moment), _rights(rights), target=target)
    match = DOS_LINE.match(line)
    if match:
        month, day, year, hour, minute, half, size, name = match.groups()
        number = int(year) + (0 if len(year) == 4 else 1900 if int(year) >= 70 else 2000)
        clock = int(hour) % 12 + (12 if half.upper() == "PM" else 0) if half else int(hour)
        try:
            moment = datetime(number, int(month), int(day), clock, int(minute))
        except ValueError:
            moment = datetime(1970, 1, 1)
        folder = size.upper() == "<DIR>"
        return Item(name, FOLDER if folder else FILE, 0 if folder else int(size), _nanoseconds(moment))
    return None


def parse_mlsd_line(line: str) -> Item | None:
    """A line of MLSD: facts, a space and the name."""
    text, space, name = line.partition(" ")
    if not space:
        return None
    facts = {key.lower(): value for key, _, value in (part.partition("=") for part in text.split(";") if part)}
    kind = facts.get("type", "").lower()
    if kind in ("cdir", "pdir"):
        return None
    try:
        moment = _nanoseconds(datetime.strptime(facts.get("modify", "")[:14], "%Y%m%d%H%M%S"))
    except ValueError:
        moment = 0
    try:
        mode = int(facts.get("unix.mode", "0"), 8) & 0o7777
    except ValueError:
        mode = 0
    if kind.startswith("os.unix=s"):  # slink:/target or symlink
        return Item(name, LINK, 0, moment, mode, target=kind_target(text))
    size = facts.get("size", "0")
    return Item(name, {"file": FILE, "dir": FOLDER}.get(kind, OTHER), int(size) if kind == "file" and size.isdigit() else 0, moment, mode)


def kind_target(facts: str) -> str:
    match = re.search(r"type=OS\.unix=slink:([^;]*)", facts, re.I)
    return match.group(1) if match else ""


def _wire(path: str) -> str:
    """ftplib sends Latin-1, so that a name goes out with the very bytes the server gave it."""
    return path.encode("utf-8", "surrogateescape").decode("latin-1")


class _TlsControl(ftplib.FTP_TLS):
    """Data connections take up the TLS session of the control connection: many servers refuse them otherwise."""

    fingerprint = ""

    def ntransfercmd(self, cmd: str, rest: Any = None) -> tuple[socket.socket, int | None]:
        conn, size = ftplib.FTP.ntransfercmd(self, cmd, rest)
        try:
            conn = self.context.wrap_socket(conn, server_hostname=self.host, session=self.sock.session)  # type: ignore[union-attr]
            if self.fingerprint and not conn.session_reused and _certificate_of(conn) != self.fingerprint:
                raise WebError(WRONG_IDENTITY, f"{self.host} shows another certificate for its data")
        except BaseException:
            conn.close()
            raise
        return conn, size


def _certificate_of(sock: Any) -> str:
    return hashlib.sha256(sock.getpeercert(True) or b"").hexdigest().upper()


class FtpFiles:
    host_key = ""

    def __init__(self, access: Access) -> None:
        self.access = access
        self._ftp = self._sign_in()
        self._place = ""

    @contextlib.contextmanager
    def _errors(self) -> Iterator[None]:
        try:
            yield
        except ftplib.error_perm as exc:
            text = str(exc)
            if text.startswith("530"):
                raise WebError(REFUSED, f"{self.access.place} wants a sign-in: {text}") from exc
            raise (FileNotFoundError if "no such" in text.lower() or "not found" in text.lower() else OSError)(text) from exc
        except (ftplib.Error, EOFError, OSError) as exc:
            if isinstance(exc, ftplib.error_temp) and str(exc)[:3] in ("450", "451", "452"):
                raise OSError(str(exc)) from exc  # this file alone
            raise WebError(UNREACHABLE, f"The connection to {self.access.place} broke: {ssh.broken_because(exc)}") from exc

    def _sign_in(self) -> ftplib.FTP:
        access = self.access
        if access.protocol == FTPS:
            context = ssl.create_default_context()
            if access.fingerprint:
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE  # its SHA-256 is compared instead
            secured = _TlsControl(context=context, timeout=TIMEOUT_SECONDS, encoding="latin-1")
            secured.fingerprint = access.fingerprint
            ftp: ftplib.FTP = secured
        else:
            ftp = ftplib.FTP(timeout=TIMEOUT_SECONDS, encoding="latin-1")
        try:
            try:
                ftp.connect(access.host, access.port)
                if isinstance(ftp, ftplib.FTP_TLS):
                    self._secure(ftp)
            except (*ftplib.all_errors, UnicodeError) as exc:
                what = "does not offer FTPS" if isinstance(exc, ftplib.Error) else "cannot be reached"
                raise WebError(UNREACHABLE, f"{access.place} {what}: {ssh.broken_because(exc)}") from exc
            try:
                ftp.login(_wire(access.username), _wire(access.password))
                if isinstance(ftp, ftplib.FTP_TLS):
                    ftp.prot_p()
            except ftplib.error_perm as exc:
                raise WebError(REFUSED, f"{access.place} refuses {access.username}: {exc}") from exc
            except (*ftplib.all_errors, ValueError) as exc:
                raise WebError(UNREACHABLE, f"{access.place} broke off the sign-in: {ssh.broken_because(exc)}") from exc
            self._features(ftp)
        except BaseException:
            ftp.close()
            raise
        return ftp

    def _secure(self, ftp: ftplib.FTP_TLS) -> None:
        try:
            ftp.auth()
        except ssl.SSLCertVerificationError as exc:
            fingerprint = self._shown_certificate()
            raise WebError(
                UNKNOWN_IDENTITY, f"No public authority vouches for the certificate of {self.access.place} "
                f"({exc.verify_message}). Its SHA-256 is {fingerprint}: compare it with the server's and confirm it",
                fingerprint=fingerprint,
            ) from exc
        pinned = self.access.fingerprint
        if pinned and (shown := _certificate_of(ftp.sock)) != pinned:
            raise WebError(
                WRONG_IDENTITY, f"{self.access.place} shows the certificate {shown}, not the confirmed one: it was renewed, or "
                "something answers in its place", fingerprint=shown,
            )

    def _shown_certificate(self) -> str:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        with ftplib.FTP_TLS(context=context, timeout=TIMEOUT_SECONDS) as ftp:
            ftp.connect(self.access.host, self.access.port)
            ftp.auth()
            return _certificate_of(ftp.sock)

    def _features(self, ftp: ftplib.FTP) -> None:
        try:
            offered = ftp.sendcmd("FEAT").upper()
        except ftplib.error_perm:
            offered = ""
        self._has_mlsd = "MLST" in offered or "MLSD" in offered
        if "UTF8" in offered:
            with contextlib.suppress(ftplib.error_perm):
                ftp.sendcmd("OPTS UTF8 ON")
        if self._has_mlsd:
            with contextlib.suppress(ftplib.error_perm):
                ftp.sendcmd("OPTS MLST type;size;modify;UNIX.mode;")
        ftp.voidcmd("TYPE I")

    def close(self) -> None:
        with contextlib.suppress(*ftplib.all_errors):
            self._ftp.sock.settimeout(5)  # type: ignore[union-attr]
            self._ftp.quit()
        self._ftp.close()

    def home(self) -> str:
        with self._errors():
            found = self._ftp.pwd().encode("latin-1").decode("utf-8", "surrogateescape")
        return found if found.startswith("/") else "/"

    def _receive(self, command: str, offset: int = 0) -> Iterator[bytes]:
        conn = self._ftp.transfercmd(_wire(command), offset or None)
        with conn:
            while data := conn.recv(BLOCK):
                yield data
        self._ftp.voidresp()

    def _lines(self, command: str) -> list[str]:
        data = b"".join(self._receive(command))
        return [line for line in data.decode("utf-8", "surrogateescape").replace("\r\n", "\n").split("\n") if line]

    def _enter(self, path: str) -> None:
        if self._place != path:
            self._place = ""
            self._ftp.cwd(_wire(path))
            self._place = path

    def _listed(self, now: datetime) -> list[Item | None]:
        """LIST of the folder it is in, with -a for .htaccess and the like, which many servers leave out without it."""
        try:
            lines = self._lines("LIST -a")
        except ftplib.error_perm:
            lines = self._lines("LIST")
        return [parse_list_line(line, now) for line in lines]

    def list(self, path: str) -> list[Item]:
        now = datetime.now(timezone.utc)
        with self._errors():
            self._enter(path)
            if self._has_mlsd:
                found = [parse_mlsd_line(line) for line in self._lines("MLSD")]
                if any(item is not None and item.kind == LINK and not item.target for item in found):
                    targets = {item.name: item.target for item in self._listed(now) if item is not None}
                    found = [
                        replace(item, target=targets.get(item.name, "")) if item is not None and item.kind == LINK else item
                        for item in found
                    ]
            else:
                found = self._listed(now)
        return [item for item in found if item is not None and item.name not in (".", "..") and "/" not in item.name]

    def look(self, path: str) -> Item:
        with self._errors():
            self._enter(path)  # FTP has no question for a single path that all servers answer; only folders are asked for
        return Item(posixpath.basename(path), FOLDER)

    def read(self, path: str, offset: int = 0) -> Iterator[bytes]:
        with self._errors():
            yield from self._receive(f"RETR {path}", offset)

    def write(self, path: str, blocks: Iterable[bytes]) -> None:
        with self._errors():
            conn = self._ftp.transfercmd(_wire(f"STOR {path}"))
            with conn:
                for block in blocks:
                    conn.sendall(block)
                if isinstance(conn, ssl.SSLSocket):
                    with contextlib.suppress(OSError):
                        conn.unwrap()
            self._ftp.voidresp()

    def make_folder(self, path: str) -> None:
        with self._errors():
            self._ftp.mkd(_wire(path))

    def replace(self, source: str, target: str) -> None:
        with self._errors():
            try:
                self._ftp.rename(_wire(source), _wire(target))
            except ftplib.error_perm:  # a server that renames over no file
                self._ftp.delete(_wire(target))
                self._ftp.rename(_wire(source), _wire(target))

    def remove(self, path: str) -> None:
        with self._errors():
            self._ftp.delete(_wire(path))

    def link(self, target: str, path: str) -> None:
        raise OSError("FTP cannot make links")

    def dress(self, path: str, mode: int, mtime: int) -> None:
        when = datetime.fromtimestamp(max(mtime, 0), timezone.utc).strftime("%Y%m%d%H%M%S")
        for command in ([f"SITE CHMOD {mode:o} {path}"] if mode else []) + [f"MFMT {when} {path}"]:
            with contextlib.suppress(OSError), self._errors():
                self._ftp.sendcmd(_wire(command))
