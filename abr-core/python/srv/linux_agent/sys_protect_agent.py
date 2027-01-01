#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0

"""The SYS-PROTECT backup agent for Linux: servers, virtual machines and workstations.

One file that needs nothing but Python 3.6 or later and systemd. It speaks the protocol of the Windows agent
(doc/WindowsAgent.md of abr-core): it always opens the connection itself, accepts only the backup server whose
certificate it knows, and does what the answers to its reports order: back up files, and write files back.

    install --server URL --token TOKEN [--thumbprint SHA256]   sign this machine up and start the service
    status                                                     what it is signed up with
    uninstall                                                  stop the service and remove the agent
    run                                                        the service itself
"""

import argparse
import errno
import fcntl
import grp
import hashlib
import hmac
import http.client
import json
import logging
import os
import pwd
import re
import secrets
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import tarfile
import time
from urllib.parse import urlsplit

VERSION = "1.0.0"
PROGRAM = "/usr/local/lib/sys-protect-agent/sys_protect_agent.py"
COMMAND = "/usr/local/sbin/sys-protect-agent"
SETTINGS = "/etc/sys-protect-agent/agent.json"
UNIT_NAME = "sys-protect-agent.service"
UNIT = "/etc/systemd/system/" + UNIT_NAME

BLOCK = 1 << 20
MAX_LISTED = 200
REQUEST_TIMEOUT_SECONDS = 120
# How long a request is tried again when the server cannot be reached: it gives a silent agent ten minutes
RETRY_SECONDS = 300
KEEP_ALIVE_SECONDS = 45

# The names in an archive: rootfs/etc/hosts is /etc/hosts. The console shows the first part as the volume.
ROOT = "rootfs"
CHANGES_MEMBER = ".abr-changes"
XATTR_HEADER = "SCHILY.xattr."

LOG = logging.getLogger("sys-protect-agent")


# ---- archives ----------------------------------------------------------------------------------------------------
#
# Nothing here depends on the machine it runs on: the backup server writes the archives of web servers with it.


class Cancelled(Exception):
    """The server no longer wants the order."""


class Rules(object):
    """The exclusions of a job. A pattern without a slash is held against the name of every file and folder, one with a
    slash against the whole path. * stands for any characters, also slashes, ? for one."""

    def __init__(self, patterns):
        names, paths = [], []
        for pattern in patterns or []:
            pattern = pattern.rstrip("/") if len(pattern) > 1 else pattern
            text = "".join(".*" if c == "*" else "." if c == "?" else re.escape(c) for c in pattern)
            (paths if "/" in pattern else names).append(text)
        self.names = re.compile("(?:%s)\\Z" % "|".join(names), re.S) if names else None
        self.paths = re.compile("(?:%s)\\Z" % "|".join(paths), re.S) if paths else None

    def excluded(self, path, name):
        return bool(self.names and self.names.match(name) or self.paths and self.paths.match(path))


class Entry(object):
    """What an archive says of a file, folder or link beside its data."""

    __slots__ = ("size", "mode", "uid", "gid", "uname", "gname", "mtime_ns", "xattrs")

    def __init__(self, size=0, mode=0o644, uid=0, gid=0, uname="", gname="", mtime_ns=0, xattrs=None):
        self.size, self.mode, self.uid, self.gid = size, mode & 0o7777, uid, gid
        self.uname, self.gname, self.mtime_ns, self.xattrs = uname, gname, mtime_ns, xattrs or {}


def time_text(mtime_ns):
    seconds, rest = divmod(abs(mtime_ns), 1000000000)
    return "%s%d.%09d" % ("-" if mtime_ns < 0 else "", seconds, rest)


def file_mark(size, mtime, mode, uid, gid):
    """What the index of a backup says of a file (chain.build_index): any difference makes it changed."""
    return "f\t%d\t%s:%o:%d:%d" % (size, mtime, mode, uid, gid)


def read_index(lines):
    index = {}
    for line in lines:
        kind, size, mtime, name = line.decode("utf-8", "surrogateescape").rstrip("\n").split("\t", 3)
        index[name] = "%s\t%s\t%s" % (kind, size, mtime)
    return index


class Archive(object):
    """A pax tar of a machine's files, handed to send(data) piece by piece as it grows.

    With a base, the index of an earlier backup, only the files that differ from it are written, but every folder and
    link. With changes the archive ends with the list of what is gone (R) and whose copy is not whole (I)."""

    def __init__(self, send, base=None, changes=False):
        self.send, self.base, self.changes = send, base, changes
        self.written = self.files = self.folders = self.bytes = self.unchanged = self.removed = self.skipped_count = 0
        self.skipped, self.incomplete, self.unread, self._known = [], [], [], set()

    def _put(self, data):
        self.send(data)
        self.written += len(data)

    def skip(self, path, message, unread=False):
        """Note what could not be backed up. unread: what an earlier backup holds there does not count as gone."""
        self.skipped_count += 1
        if len(self.skipped) < MAX_LISTED:
            self.skipped.append({"path": path.encode("utf-8", "replace").decode("utf-8"), "message": str(message)})
        if unread:
            self.unread.append(ROOT + path.rstrip("/"))

    def _header(self, name, kind, entry, size=0, link=""):
        info = tarfile.TarInfo(name)
        info.type, info.size, info.linkname = kind, size, link
        info.mode, info.uid, info.gid = entry.mode, entry.uid, entry.gid
        info.uname, info.gname = entry.uname, entry.gname
        info.pax_headers = {"mtime": time_text(entry.mtime_ns)}
        for key, value in entry.xattrs.items():
            info.pax_headers[XATTR_HEADER + key] = value.decode("utf-8", "surrogateescape")
        self._put(info.tobuf(tarfile.PAX_FORMAT, "utf-8", "surrogateescape"))

    def _seen(self, name):
        return self.base.pop(name, None) if self.base else None

    def folder(self, path, entry):
        name = ROOT + path.rstrip("/")
        if name in self._known:
            return
        self._known.add(name)
        self._seen(name)
        self._header(name, tarfile.DIRTYPE, entry)
        self.folders += 1

    def link(self, path, entry, target):
        self._seen(ROOT + path)
        self._header(ROOT + path, tarfile.SYMTYPE, entry, link=target)

    def wants(self, path, entry):
        """Whether the file has to go into the archive: not when it is as the base has it."""
        known = self._seen(ROOT + path)
        mark = file_mark(entry.size, time_text(entry.mtime_ns), entry.mode, entry.uid, entry.gid)
        if known is None or known != mark:
            return True
        self.unchanged += 1
        self.bytes += entry.size
        return False

    def file(self, path, entry, read):
        """read(n) answers up to n bytes, and nothing at the end. A file that turns out shorter than it was, or whose
        reading fails, is filled up, since its size is in the archive already, and named as not whole."""
        self._header(ROOT + path, tarfile.REGTYPE, entry, size=entry.size)
        left, problem = entry.size, None
        while left:
            try:
                data = read(min(left, BLOCK))
            except OSError as exc:
                data, problem = b"", exc.strerror or str(exc)
            if not data:
                problem = problem or "it became shorter while it was read"
                break
            self._put(data)
            left -= len(data)
        while left:
            data = bytes(min(left, BLOCK))
            self._put(data)
            left -= len(data)
        if entry.size % 512:
            self._put(bytes(512 - entry.size % 512))
        self.files += 1
        self.bytes += entry.size
        if problem:
            self.incomplete.append(ROOT + path)
            self.skip(path, "the copy is not whole: %s" % problem)

    def close(self):
        if self.changes:
            gone = []
            for name in self.base or ():
                if not any(name == left or name.startswith(left + "/") for left in self.unread):
                    gone.append(name)
            self.removed = len(gone)
            text = "".join("R\t%s\n" % name for name in gone) + "".join(
                "I\t%s\n" % name for name in self.incomplete if "\n" not in name
            )
            data = text.encode("utf-8", "surrogateescape")
            self._header(CHANGES_MEMBER, tarfile.REGTYPE, Entry(), size=len(data))
            self._put(data + bytes(-len(data) % 512))
        self._put(bytes(1024))

    def report(self):
        return {
            "files": self.files, "folders": self.folders, "bytes": self.bytes, "unchanged": self.unchanged,
            "removed": self.removed, "skipped_count": self.skipped_count, "skipped": self.skipped,
            "used_base": self.base is not None,
        }


class Parts(object):
    """Collects an archive into the parts of an order. send_part(index, data) sends one."""

    def __init__(self, send_part, part_bytes):
        self.send_part, self.part_bytes = send_part, part_bytes
        self.buffer, self.index, self.size, self.digest = bytearray(), 0, 0, hashlib.sha256()
        self.last = time.monotonic()

    def write(self, data):
        self.buffer += data
        self.digest.update(data)
        self.size += len(data)
        while len(self.buffer) >= self.part_bytes:
            self._send(self.part_bytes)
        self.keep_alive()

    def keep_alive(self):
        """Send what there is when nothing was sent for a while: the server takes an agent for gone otherwise."""
        if time.monotonic() - self.last > KEEP_ALIVE_SECONDS:
            self._send(len(self.buffer))

    def _send(self, size):
        self.send_part(self.index, bytes(self.buffer[:size]))
        del self.buffer[:size]
        self.index += 1
        self.last = time.monotonic()

    def finish(self):
        if self.buffer or not self.index:
            self._send(len(self.buffer))


# ---- the server ----------------------------------------------------------------------------------------------------


class ServerError(Exception):
    def __init__(self, status, code, message):
        super(ServerError, self).__init__(message)
        self.status, self.code = status, code


P = 2**256 - 2**224 + 2**192 + 2**96 - 1
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
G = (0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
     0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5)


def _add(p, q):
    if p is None or q is None:
        return p or q
    if p[0] == q[0]:
        if (p[1] + q[1]) % P == 0:
            return None
        slope = (3 * p[0] * p[0] - 3) * pow(2 * p[1], P - 2, P) % P
    else:
        slope = (q[1] - p[1]) * pow(q[0] - p[0], P - 2, P) % P
    x = (slope * slope - p[0] - q[0]) % P
    return x, (slope * (p[0] - x) - p[1]) % P


def _times(k, point):
    result = None
    while k:
        if k & 1:
            result = _add(result, point)
        point = _add(point, point)
        k >>= 1
    return result


def signature_holds(key, message, signature):
    """ECDSA over P-256 with SHA-256; key is X and Y, signature r and s, each in hex. It handles nothing secret."""
    try:
        key, signature = bytes.fromhex(key), bytes.fromhex(signature)
    except (TypeError, ValueError):
        return False
    if len(key) != 64 or len(signature) != 64:
        return False
    x, y = int.from_bytes(key[:32], "big"), int.from_bytes(key[32:], "big")
    r, s = int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big")
    if not (0 < r < N and 0 < s < N and x < P and y < P and (y * y - x * x * x + 3 * x - B) % P == 0):
        return False
    inverse = pow(s, N - 2, N)
    digest = int.from_bytes(hashlib.sha256(message).digest(), "big")
    point = _add(_times(digest * inverse % N, G), _times(r * inverse % N, (x, y)))
    return point is not None and point[0] % N == r


class Server(object):
    """Requests to the backup server. settings is the agent's own; save() keeps a change of it."""

    def __init__(self, settings, save=lambda: None):
        self.settings, self.save, self.connection = settings, save, None

    def _connect(self, url):
        parts = urlsplit(url)
        if parts.scheme != "https" or not parts.hostname:
            raise ServerError(0, "bad_address", "The server's address must start with https://")
        pin = self.settings.get("thumbprint") or ""
        if pin:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE  # the fingerprint is checked instead, before anything is sent
        else:
            context = ssl.create_default_context()
        connection = http.client.HTTPSConnection(
            parts.hostname, parts.port or 443, timeout=REQUEST_TIMEOUT_SECONDS, context=context
        )
        connection.connect()
        if pin:
            shown = hashlib.sha256(connection.sock.getpeercert(True)).hexdigest().upper()
            if shown != pin and not self._proves(connection, shown):
                connection.close()
                raise ServerError(
                    0, "wrong_certificate",
                    "%s shows the certificate %s, not the one of the backup server (%s)" % (url, shown, pin),
                )
        self.connection = connection

    def _proves(self, connection, shown):
        """Whether the server at the other end proves with its identity key that the new certificate is its own."""
        key = self.settings.get("server_key") or ""
        if not key:
            return False
        nonce = secrets.token_hex(32)
        status, body = self._exchange(connection, "/agent/v1/server-proof", json.dumps({"nonce": nonce}).encode(), {})
        try:
            signature = json.loads(body.decode("utf-8")).get("signature") if status == 200 else ""
        except (ValueError, AttributeError):
            return False
        message = "SYS-PROTECT agent server proof v1\n%s\n%s\n" % (nonce, shown)
        if not signature_holds(key, message.encode("ascii"), signature):
            return False
        LOG.info("The server has a new certificate, %s, and proved that it is its own", shown)
        self.settings["thumbprint"] = shown
        self.save()
        return True

    @staticmethod
    def _exchange(connection, path, body, headers):
        connection.request("POST", path, body, dict({"Content-Type": "application/json"}, **headers))
        response = connection.getresponse()
        return response.status, response.read()

    def close(self):
        if self.connection is not None:
            self.connection.close()
        self.connection = None

    def post(self, path, payload, data=None, keyed=True, raw=False, patience=RETRY_SECONDS):
        """One request; keyed ones carry the agent's ID and key. A lost connection is tried again for patience
        seconds, also at the other addresses the server gave."""
        if keyed:
            payload = dict(payload, agent_id=self.settings["agent_id"], agent_key=self.settings["agent_key"])
        body = json.dumps(payload).encode("utf-8")
        headers = {}
        if data is not None:
            body, headers = body + b"\n" + data, {"Content-Type": "application/octet-stream"}
        started, pause = time.monotonic(), 1
        while True:
            urls = [self.settings["server"]] + [u for u in self.settings.get("server_urls") or []
                                                 if u != self.settings["server"]]
            problem = None
            for url in urls:
                reused = self.connection is not None
                try:
                    if not reused:
                        self._connect(url)
                    status, answer = self._exchange(self.connection, path, body, headers)
                except (OSError, http.client.HTTPException, ServerError) as exc:
                    self.close()
                    problem = problem or exc
                    if reused:  # it had only gone idle
                        try:
                            self._connect(url)
                            status, answer = self._exchange(self.connection, path, body, headers)
                        except (OSError, http.client.HTTPException, ServerError) as again:
                            self.close()
                            problem = again
                            continue
                    else:
                        continue
                if status in (502, 503, 504):  # a load balancer whose server is just starting
                    self.close()
                    problem = ServerError(status, "unavailable", "The server is not available (%d)" % status)
                    continue
                return self._answer(status, answer, raw)
            if time.monotonic() - started + pause > patience:
                raise problem if isinstance(problem, ServerError) else ServerError(0, "unreachable", str(problem))
            time.sleep(pause)
            pause = min(pause * 2, 30)

    @staticmethod
    def _answer(status, answer, raw):
        if status == 200 and raw:
            return answer
        try:
            found = json.loads(answer.decode("utf-8")) if answer else {}
        except ValueError:
            found = {}
        if status == 200:
            return found
        problem = found.get("error") if isinstance(found.get("error"), dict) else found.get("detail")
        problem = problem if isinstance(problem, dict) else found
        raise ServerError(status, str(problem.get("code") or ""),
                          str(problem.get("message") or "The server answered %d" % status))


# ---- this machine --------------------------------------------------------------------------------------------------

# File systems that hold no files of their own: the kernel's, a container's merged view of folders that are backed up
# where they lie, read-only images
PSEUDO = frozenset(
    "autofs binfmt_misc bpf cgroup cgroup2 configfs debugfs devpts devtmpfs efivarfs fuse.gvfsd-fuse fuse.lxcfs "
    "fuse.portal fusectl hugetlbfs iso9660 mqueue nsfs overlay proc pstore ramfs rpc_pipefs securityfs selinuxfs squashfs "
    "sysfs tmpfs tracefs".split()
)
# File systems of other machines, backed up only when the job names a folder in them
REMOTE = frozenset("9p afs ceph cifs fuse.glusterfs fuse.sshfs glusterfs nfs nfs4 smb3 smbfs".split())


def mounts(path="/proc/self/mountinfo"):
    """The mounted file systems: mount point, type and device."""
    found = []
    with open(path, "rb") as lines:
        for line in lines:
            left, _, right = os.fsdecode(line).partition(" - ")
            left, right = left.split(" "), right.split(" ")
            point = re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), left[4])
            found.append((point, right[0], right[1]))
    return found


def read_line(path):
    try:
        with open(path, "r", errors="replace") as handle:
            return handle.readline().strip()
    except OSError:
        return ""


def os_release():
    found = {}
    for path in ("/etc/os-release", "/usr/lib/os-release"):
        try:
            with open(path, "r", errors="replace") as lines:
                for line in lines:
                    key, equal, value = line.strip().partition("=")
                    if equal:
                        found[key] = value.strip("\"'")
            break
        except OSError:
            continue
    return found


def os_kind(release):
    laptop = read_line("/sys/class/dmi/id/chassis_type") in ("8", "9", "10", "14", "30", "31", "32")
    return "client" if laptop or release.get("VARIANT_ID") == "workstation" else "server"


def machine_id():
    """An ID that stays when the agent is installed again, and that a cloned VM does not share: many are cloned with
    their /etc/machine-id. Hashed, since that one is not to be given away."""
    parts = [read_line("/etc/machine-id"), read_line("/sys/class/dmi/id/product_uuid").lower()]
    if not any(parts):
        raise SystemExit("This machine has no /etc/machine-id. Create it with systemd-machine-id-setup.")
    return hashlib.sha256(("sys-protect-agent\n" + "\n".join(parts)).encode()).hexdigest()


def volumes():
    found, seen = [], set()
    # The shortest path to each device: containers and bind mounts show it at others too
    for point, kind, device in sorted(mounts(), key=lambda mount: (len(mount[0]), mount[0])):
        if kind in PSEUDO or kind in REMOTE or device in seen or len(found) >= 64 or not os.path.isdir(point):
            continue
        try:
            room = os.statvfs(point)
        except OSError:
            continue
        seen.add(device)
        found.append({
            "mount_point": point[:255], "label": "", "file_system": kind[:32],
            "size_bytes": room.f_blocks * room.f_frsize, "free_bytes": room.f_bavail * room.f_frsize,
        })
    return found


def machine_report(settings):
    release = os_release()
    host, _, domain = socket.gethostname().partition(".")
    return {
        "platform": "linux", "hostname": host, "domain": domain, "os_name": release.get("PRETTY_NAME") or "Linux",
        "os_version": os.uname().release[:64], "os_kind": os_kind(release), "agent_version": VERSION,
        "volumes": volumes(), "server_key": settings.get("server_key") or "",
    }


# ---- a backup ------------------------------------------------------------------------------------------------------


class Names(object):
    """The names of users and groups, looked up once each."""

    def __init__(self):
        self.users, self.groups = {}, {}

    @staticmethod
    def _look(known, number, find):
        if number not in known:
            try:
                known[number] = find(number)[0]
            except (KeyError, OSError):
                known[number] = ""
        return known[number]

    def of(self, info):
        return (self._look(self.users, info.st_uid, pwd.getpwuid), self._look(self.groups, info.st_gid, grp.getgrgid))


def xattrs_of(handle):
    """Access control lists, capabilities, SELinux labels and what else a file carries."""
    found = {}
    try:
        for name in os.listxattr(handle):
            if name.startswith(("user.", "security.", "system.posix_acl", "trusted.")):
                found[name] = os.getxattr(handle, name)
    except OSError:
        pass
    return found


class Walk(object):
    """Puts the folders of a job into an archive. Every folder is opened below the one that holds it and no link is
    followed, so that a user who swaps things around meanwhile cannot lead the agent elsewhere."""

    def __init__(self, archive, paths, excludes, alive=lambda: None):
        self.archive, self.rules, self.names, self.alive = archive, Rules(excludes), Names(), alive
        self.roots = [os.path.normpath(path) for path in paths]
        self.kinds = {point: kind for point, kind, _device in mounts()}

    def _entry(self, info, xattrs=None):
        user, group = self.names.of(info)
        return Entry(info.st_size, info.st_mode, info.st_uid, info.st_gid, user, group, info.st_mtime_ns, xattrs)

    def run(self):
        found = 0
        for root in self.roots:
            try:
                handle = os.open(root, os.O_RDONLY | os.O_NONBLOCK)
            except OSError as exc:
                self.archive.skip(root, exc.strerror, unread=True)
                continue
            found += 1
            try:
                self._parents(root)
                info = os.fstat(handle)
                if stat.S_ISDIR(info.st_mode):
                    self._folder(handle, root, info)
                elif stat.S_ISREG(info.st_mode):
                    if self.archive.base is None or self.archive.wants(root, self._entry(info)):
                        self._file(handle, root, info)
            finally:
                os.close(handle)
        if not found:
            raise RuntimeError("none of the job's folders is on this machine: %s" % ", ".join(self.roots))

    def _parents(self, root):
        path = os.path.dirname(root)
        above = []
        while path != root:
            above.append(path)
            path, root = os.path.dirname(path), path
        for path in reversed(above):
            self.archive.folder(path, self._entry(os.stat(path)))

    def _folder(self, handle, path, info):
        self.archive.folder(path, self._entry(info, xattrs_of(handle)))
        try:
            names = sorted(os.listdir(handle))
        except OSError as exc:
            self.archive.skip(path, exc.strerror, unread=True)
            return
        for name in names:
            child = path.rstrip("/") + "/" + name
            if child in self.roots or self.rules.excluded(child, name):
                continue  # a folder the job names itself has its own turn
            try:
                self._child(handle, name, child)
            except OSError as exc:
                if exc.errno in (errno.EMFILE, errno.ENFILE, errno.ENOMEM):
                    raise
                if exc.errno != errno.ENOENT:  # deleted meanwhile: it is gone
                    self.archive.skip(child, exc.strerror, unread=True)

    def _child(self, parent, name, path):
        self.alive()
        info = os.stat(name, dir_fd=parent, follow_symlinks=False)
        if stat.S_ISLNK(info.st_mode):
            self.archive.link(path, self._entry(info), os.readlink(name, dir_fd=parent))
        elif stat.S_ISDIR(info.st_mode):
            kind = self.kinds.get(path)
            if kind in PSEUDO or kind in REMOTE:
                self.archive.folder(path, self._entry(info))  # where it is mounted, without what it holds
                return
            handle = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
            try:
                self._folder(handle, path, os.fstat(handle))
            finally:
                os.close(handle)
        elif stat.S_ISREG(info.st_mode):
            # Not opened when it is unchanged, which spares most of the work of an incremental backup
            if self.archive.base is not None and not self.archive.wants(path, self._entry(info)):
                return
            handle = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
            try:
                opened = os.fstat(handle)
                if stat.S_ISREG(opened.st_mode):
                    self._file(handle, path, opened)
            finally:
                os.close(handle)

    def _file(self, handle, path, info):
        try:  # reading does not count as a use of the file
            fcntl.fcntl(handle, fcntl.F_SETFL, fcntl.fcntl(handle, fcntl.F_GETFL) | os.O_NOATIME)
        except OSError:
            pass
        self.archive.file(path, self._entry(info, xattrs_of(handle)), lambda size: os.read(handle, size))


def fetch_base(server, order):
    """The index of the backup that this one builds on."""
    wanted, data = order["base"], bytearray()
    path = "/agent/v1/orders/%s/base" % order["id"]
    while len(data) < wanted["size"]:
        piece = server.post(path, {"offset": len(data)}, raw=True)
        if not piece:
            break
        data += piece
    if hashlib.sha256(data).hexdigest() != wanted["sha256"]:
        raise RuntimeError("the list of files of the earlier backup did not arrive whole")
    return read_index(line for line in bytes(data).split(b"\n") if line)


def back_up(server, order):
    path = "/agent/v1/orders/%s/" % order["id"]
    parts = Parts(lambda index, data: server.post(path + "parts", {"index": index}, data=data),
                  int(order.get("part_bytes") or 8 << 20))
    try:
        base = fetch_base(server, order) if order.get("base") else None
        archive = Archive(parts.write, base, changes=bool(order.get("mode")))
        Walk(archive, order["paths"], order.get("excludes"), parts.keep_alive).run()
        archive.close()
        parts.finish()
        report = dict(archive.report(), status="completed", archive_bytes=parts.size,
                      archive_sha256=parts.digest.hexdigest())
        LOG.info("Backed up %d files, %d unchanged, %d skipped", archive.files, archive.unchanged,
                 archive.skipped_count)
        for entry in archive.skipped:
            LOG.warning("Skipped %s: %s", entry["path"], entry["message"])
    except (OSError, RuntimeError, ValueError, RecursionError) as exc:
        LOG.exception("The backup failed")
        report = {"status": "failed", "message": str(exc)}
    server.post(path + "finish", report)


# ---- a restore -----------------------------------------------------------------------------------------------------


class Download(object):
    """The archive of a restore as a file to read from front to end, checked against its SHA-256 at the end."""

    def __init__(self, server, order):
        self.server, self.order, self.path = server, order, "/agent/v1/restores/%s/data" % order["id"]
        self.offset, self.buffer, self.digest = 0, b"", hashlib.sha256()
        self.last = time.monotonic()

    def _more(self):
        data = self.server.post(self.path, {"offset": self.offset}, raw=True)
        self.last = time.monotonic()
        self.offset += len(data)
        self.digest.update(data)
        return data

    def read(self, size):
        while len(self.buffer) < size and self.offset < self.order["size"]:
            data = self._more()
            if not data:
                break
            self.buffer += data
        found, self.buffer = self.buffer[:size], self.buffer[size:]
        return found

    def keep_alive(self):
        if time.monotonic() - self.last > KEEP_ALIVE_SECONDS:
            self.server.post(self.path, {"offset": self.order["size"]}, raw=True)
            self.last = time.monotonic()

    def check(self):
        while self.offset < self.order["size"] and self._more():
            pass
        if self.offset != self.order["size"] or self.digest.hexdigest() != self.order["sha256"]:
            raise RuntimeError("the files did not arrive whole; restore them again")


def open_folder(path, create=None):
    """A folder opened part by part. A link on the way is followed only when it is root's, such as /var/run: any other
    user could have put it there to have root write elsewhere. create(name, handle) makes a missing part."""
    handle, waiting, links = os.open("/", os.O_RDONLY | os.O_DIRECTORY), [p for p in path.split("/") if p], 0
    try:
        while waiting:
            name = waiting.pop(0)
            if name == ".":
                continue
            try:
                below = os.open(name, os.O_PATH | os.O_NOFOLLOW, dir_fd=handle)
            except OSError as exc:
                if exc.errno != errno.ENOENT or create is None:
                    raise
                create(name, handle)
                below = os.open(name, os.O_PATH | os.O_NOFOLLOW, dir_fd=handle)
            try:
                info = os.fstat(below)
                if stat.S_ISLNK(info.st_mode):
                    links += 1
                    if info.st_uid != 0 or links > 40:
                        raise OSError(errno.ELOOP, "a link that is not root's leads elsewhere")
                    target = os.readlink("", dir_fd=below)
                    waiting = [p for p in target.split("/") if p] + waiting
                    if target.startswith("/"):
                        os.close(handle)
                        handle = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
                    continue
                if not stat.S_ISDIR(info.st_mode):
                    raise OSError(errno.ENOTDIR, os.strerror(errno.ENOTDIR))
                deeper = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=handle)
            finally:
                os.close(below)
            os.close(handle)
            handle = deeper
        return handle
    except BaseException:
        os.close(handle)
        raise


class Restore(object):
    def __init__(self, target, overwrite, alive):
        self.target, self.overwrite, self.alive = (target or "").rstrip("/"), overwrite, alive
        self.files = self.folders = self.bytes = self.verified = self.existing_count = self.failed_count = 0
        self.existing, self.failed, self.made = [], [], []

    @staticmethod
    def _list(found, path, message=""):
        if len(found) < MAX_LISTED:
            found.append({"path": path.encode("utf-8", "replace").decode("utf-8"), "message": message})

    def run(self, source):
        with tarfile.open(fileobj=source, mode="r|", encoding="utf-8", errors="surrogateescape") as tar:
            while True:
                info = tar.next()
                if info is None:
                    break
                tar.members = []
                self.alive()
                parts = [part for part in info.name.split("/") if part]
                if not parts or parts[0] != ROOT or ".." in parts:
                    raise RuntimeError("the archive holds %s, which is not a path of a Linux machine" % info.name)
                if len(parts) == 1:
                    continue
                path = self.target + "/" + "/".join(parts[1:])
                try:
                    self._member(tar, info, path)
                except OSError as exc:
                    if exc.errno == errno.ENOSPC:
                        raise
                    self.failed_count += 1
                    self._list(self.failed, path, exc.strerror or str(exc))
        for path, info in reversed(self.made):  # after what lies in them
            try:
                handle = open_folder(path)
                try:
                    os.utime(handle, ns=(mtime_ns(info),) * 2)
                finally:
                    os.close(handle)
            except OSError:
                pass

    def _member(self, tar, info, path):
        folder, name = os.path.split(path)
        if info.isdir():
            try:
                os.close(open_folder(path))
            except OSError as exc:
                if exc.errno != errno.ENOENT:
                    raise
                handle = open_folder(folder, self._make)
                try:
                    os.mkdir(name, 0o700, dir_fd=handle)
                    made = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=handle)
                    try:
                        dress(made, info)
                    finally:
                        os.close(made)
                finally:
                    os.close(handle)
                self.made.append((path, info))
            self.folders += 1
            return
        if not (info.isreg() or info.issym()):
            return
        parent = open_folder(folder, self._make)
        partial = ".sys-protect-%s.partial" % secrets.token_hex(8)
        try:
            try:
                there = os.stat(name, dir_fd=parent, follow_symlinks=False)
            except OSError as exc:
                if exc.errno != errno.ENOENT:
                    raise
                there = None
            if there is not None and stat.S_ISDIR(there.st_mode):
                raise OSError(errno.EISDIR, "a folder of this name is there")
            if there is not None and not self.overwrite:
                self.existing_count += 1
                self._list(self.existing, path)
                return
            try:
                if info.issym():
                    os.symlink(info.linkname, partial, dir_fd=parent)
                    user, group = owner(info)
                    os.chown(partial, user, group, dir_fd=parent, follow_symlinks=False)
                    os.utime(partial, ns=(mtime_ns(info),) * 2, dir_fd=parent, follow_symlinks=False)
                    os.replace(partial, name, src_dir_fd=parent, dst_dir_fd=parent)
                    return
                same = self._write(tar.extractfile(info), info, partial, parent)
                if not same:
                    raise OSError(errno.EIO, "what was written is not what was read back from the disk")
                os.replace(partial, name, src_dir_fd=parent, dst_dir_fd=parent)
            finally:
                try:
                    os.unlink(partial, dir_fd=parent)
                except OSError:
                    pass
        finally:
            os.close(parent)
        self.files += 1
        self.verified += 1
        self.bytes += info.size

    @staticmethod
    def _make(name, handle):
        os.mkdir(name, 0o755, dir_fd=handle)

    def _write(self, data, info, name, parent):
        handle = os.open(name, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=parent)
        try:
            digest = hashlib.sha256()
            while True:
                block = data.read(BLOCK)
                if not block:
                    break
                digest.update(block)
                view = memoryview(block)
                while view:
                    view = view[os.write(handle, view):]
                self.alive()
            os.fsync(handle)
            # Out of the memory, so that the check reads the disk
            os.posix_fadvise(handle, 0, 0, os.POSIX_FADV_DONTNEED)
            os.lseek(handle, 0, os.SEEK_SET)
            check = hashlib.sha256()
            while True:
                block = os.read(handle, BLOCK)
                if not block:
                    break
                check.update(block)
                self.alive()
            dress(handle, info)
            os.utime(handle, ns=(mtime_ns(info),) * 2)
            return check.digest() == digest.digest()
        finally:
            os.close(handle)

    def report(self):
        return {
            "status": "completed", "files": self.files, "folders": self.folders, "bytes": self.bytes,
            "verified_count": self.verified, "existing_count": self.existing_count, "existing": self.existing,
            "failed_count": self.failed_count, "failed": self.failed,
        }


def mtime_ns(info):
    text = info.pax_headers.get("mtime")
    if not text:
        return int(info.mtime) * 1000000000
    whole, _, rest = text.lstrip("-").partition(".")
    number = int(whole) * 1000000000 + int((rest + "000000000")[:9])
    return -number if text.startswith("-") else number


def owner(info):
    """The file's user and group by name when this machine has them, and else by number."""
    user, group = info.uid, info.gid
    try:
        user = pwd.getpwnam(info.uname).pw_uid if info.uname else user
    except KeyError:
        pass
    try:
        group = grp.getgrnam(info.gname).gr_gid if info.gname else group
    except KeyError:
        pass
    return user, group


def dress(handle, info):
    """Give a file or folder its owner, rights and extended attributes, the owner first: a change of it takes the
    set-user bit and capabilities away."""
    user, group = owner(info)
    os.fchown(handle, user, group)
    os.fchmod(handle, info.mode & 0o7777)
    for key, value in info.pax_headers.items():
        if key.startswith(XATTR_HEADER):
            try:
                os.setxattr(handle, key[len(XATTR_HEADER):], value.encode("utf-8", "surrogateescape"))
            except OSError:
                pass  # a file system or a kernel without them


def write_back(server, order):
    path = "/agent/v1/restores/%s/finish" % order["id"]
    source = Download(server, order)
    restore = Restore(order.get("target_folder"), bool(order.get("overwrite")), source.keep_alive)
    try:
        restore.run(source)
        source.check()
        report = restore.report()
        LOG.info("Restored %d files, %d failed", restore.files, restore.failed_count)
    except (OSError, RuntimeError, ValueError, tarfile.TarError) as exc:
        LOG.exception("The restore failed")
        report = dict(restore.report(), status="failed", message=str(exc))
    server.post(path, report)


# ---- the service ---------------------------------------------------------------------------------------------------


def load_settings():
    with open(SETTINGS, "r") as handle:
        return json.load(handle)


def save_settings(settings):
    folder = os.path.dirname(SETTINGS)
    if not os.path.isdir(folder):
        os.mkdir(folder, 0o700)
    new = SETTINGS + ".new"
    handle = os.open(new, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(handle, "w") as out:
        json.dump(settings, out, indent=2)
        out.flush()
        os.fsync(out.fileno())
    os.replace(new, SETTINGS)


def learn(settings, answer):
    """Keep what the server says about itself. Answers whether anything is new."""
    before = dict(settings)
    for key in ("server_key", "server_urls"):
        if answer.get(key):
            settings[key] = answer[key]
    return settings != before


def run():
    logging.basicConfig(level=logging.INFO, format="%(message)s")  # the journal has the time
    sys.setrecursionlimit(20000)
    settings = load_settings()
    server = Server(settings, lambda: save_settings(settings))
    LOG.info("Agent %s reports to %s", VERSION, settings["server"])
    trouble = ""
    while True:
        pause = 30
        try:
            answer = server.post("/agent/v1/heartbeat", machine_report(settings), patience=0)
            pause = max(5, min(int(answer.get("poll_seconds") or 30), 3600))
            if learn(settings, answer):
                save_settings(settings)
            if trouble:
                LOG.info("The server is reached again")
            trouble = ""
            for order in answer.get("orders") or []:
                try:
                    work(server, order)
                except ServerError as exc:
                    # The session was stopped, or the server was restarted: the next report brings what is to do
                    LOG.warning("The order was given up: %s", exc)
        except (OSError, http.client.HTTPException, ServerError, ValueError) as exc:
            if str(exc) != trouble:
                LOG.warning("No report to the server: %s", exc)
            trouble = str(exc)
            if isinstance(exc, ServerError) and exc.status == 401:
                pause = 300
        server.close()
        time.sleep(pause)


def work(server, order):
    kind = order.get("type")
    if kind == "file-backup":
        back_up(server, order)
    elif kind == "file-restore":
        write_back(server, order)


# ---- installing ----------------------------------------------------------------------------------------------------

UNIT_TEXT = """[Unit]
Description=SYS-PROTECT backup agent
Wants=network-online.target
After=network-online.target

[Service]
ExecStart=%s -I %s run
Restart=always
RestartSec=10
LimitNOFILE=65536
Nice=10
IOSchedulingClass=best-effort
IOSchedulingPriority=7

[Install]
WantedBy=multi-user.target
"""


def systemctl(*arguments):
    return subprocess.call(["systemctl", *arguments])


def need_root():
    if os.geteuid() != 0:
        raise SystemExit("Run this as root, with sudo or after su -.")


def install(options):
    need_root()
    if not os.path.isdir("/run/systemd/system"):
        raise SystemExit("The agent needs systemd, which this machine does not run.")
    thumbprint = re.sub("[^0-9A-F]", "", (options.thumbprint or "").upper())
    if options.thumbprint and len(thumbprint) != 64:
        raise SystemExit("--thumbprint is the SHA-256 fingerprint of the server's certificate: 64 hex digits.")
    settings = {"server": options.server.rstrip("/"), "thumbprint": thumbprint}
    request = dict(machine_report({}), token=options.token, machine_id=machine_id())
    try:
        before = load_settings()
        request["previous_agent_id"] = before["agent_id"]
        request["previous_key_digest"] = hashlib.sha256(before["agent_key"].encode()).hexdigest()
    except (OSError, ValueError, KeyError):
        pass
    server = Server(settings)
    try:
        answer = server.post("/agent/v1/register", request, keyed=False, patience=10)
    except (OSError, http.client.HTTPException, ServerError) as exc:
        raise SystemExit("This machine could not be signed up: %s" % exc)
    finally:
        server.close()
    settings.update(agent_id=answer["agent_id"], agent_key=answer["agent_key"])
    learn(settings, answer)
    save_settings(settings)
    os.makedirs(os.path.dirname(PROGRAM), mode=0o755, exist_ok=True)
    source = os.path.realpath(__file__)
    if source != PROGRAM:
        shutil.copyfile(source, PROGRAM + ".new")
        os.chmod(PROGRAM + ".new", 0o755)
        os.replace(PROGRAM + ".new", PROGRAM)
    interpreter = os.path.realpath(sys.executable)
    with open(COMMAND, "w") as out:
        out.write('#!/bin/sh\nexec %s -I %s "$@"\n' % (interpreter, PROGRAM))
    os.chmod(COMMAND, 0o755)
    with open(UNIT, "w") as out:
        out.write(UNIT_TEXT % (interpreter, PROGRAM))
    if systemctl("daemon-reload") or systemctl("enable", "--quiet", UNIT_NAME) or systemctl("restart", UNIT_NAME):
        raise SystemExit("This machine is signed up, but the service does not start: journalctl -u " + UNIT_NAME)
    print("%s is signed up with %s, and the backup agent runs." % (request["hostname"], settings["server"]))


def uninstall():
    need_root()
    systemctl("disable", "--now", "--quiet", UNIT_NAME)
    for path in (UNIT, COMMAND, SETTINGS):
        try:
            os.unlink(path)
        except OSError:
            pass
    for path in (os.path.dirname(SETTINGS), os.path.dirname(PROGRAM)):
        shutil.rmtree(path, ignore_errors=True)
    systemctl("daemon-reload")
    print("The agent is removed. Its backups stay; remove the machine from the inventory in the console.")


def status():
    need_root()
    try:
        settings = load_settings()
    except (OSError, ValueError):
        raise SystemExit("This machine is not signed up.")
    print("Agent %s, signed up with %s as %s" % (VERSION, settings["server"], settings["agent_id"]))
    return systemctl("--no-pager", "--lines=10", "status", UNIT_NAME)


def main():
    parser = argparse.ArgumentParser(prog="sys-protect-agent", description="SYS-PROTECT backup agent for Linux")
    parser.add_argument("--version", action="version", version=VERSION)
    commands = parser.add_subparsers(dest="command", metavar="COMMAND")
    adding = commands.add_parser("install", help="sign this machine up and start the service")
    adding.add_argument("--server", required=True, help="the backup server's address, https://...")
    adding.add_argument("--token", required=True, help="a registration token from the console")
    adding.add_argument("--thumbprint", help="the SHA-256 fingerprint of the server's certificate")
    for name, text in (("status", "what it is signed up with"), ("uninstall", "stop and remove the agent"),
                       ("run", "the service itself")):
        commands.add_parser(name, help=text)
    options = parser.parse_args()
    if options.command == "install":
        return install(options)
    if options.command in ("status", "uninstall", "run"):
        return {"status": status, "uninstall": uninstall, "run": run}[options.command]()
    parser.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
