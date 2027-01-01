# SPDX-License-Identifier: Apache-2.0

"""The orders of web servers, which this server carries out itself where a machine has its agent for it.

A web server has nothing installed: a thread here takes the order at once, fetches the files over SFTP, FTPS or FTP
(web_files.py) and hands the archive to the order in parts, as an agent does. So its jobs, backup modes, retention and
restores are those of any machine. A connection that breaks is made again, and a file goes on where it stopped.

The archive has the names, rights and links the server tells. What it does not tell, such as the owner over FTP, is
not in it. Databases are not files of the web space: they are in a backup only when the site puts a dump of them there.
"""

from __future__ import annotations

import contextlib
import hashlib
import logging
import posixpath
import tarfile
import threading
import time
from collections.abc import Callable, Iterator
from typing import Any
from uuid import uuid4

from python.srv.linux_agent.sys_protect_agent import ROOT, Archive, Download, Entry, Parts, Rules, mtime_ns, read_index
from python.srv.services import web_files
from python.srv.services.api_errors import ApiError
from python.srv.services.web_files import FILE, FOLDER, LINK, Access, Item, WebError
from python.srv.services.website_access import Place

from . import orders

logger = logging.getLogger(__name__)

RECONNECT_PAUSES = (2, 15, 60)
MAX_DEPTH = 200


class Site:
    """A web server through connections that are made again when they break."""

    def __init__(self, access: Access, *, pauses: tuple[float, ...] | None = None) -> None:
        self.access, self.pauses = access, RECONNECT_PAUSES if pauses is None else pauses
        self._files: Any = None

    def close(self) -> None:
        files, self._files = self._files, None
        if files is not None:
            files.close()

    def ask(self, what: str, *arguments: Any) -> Any:
        """One question or change. Asked again on a new connection when the one there is broke."""
        for pause in (*self.pauses, None):
            try:
                if self._files is None:
                    self._files = web_files.connect(self.access)
                return getattr(self._files, what)(*arguments)
            except WebError as exc:
                self.close()
                if exc.code != web_files.UNREACHABLE or pause is None:
                    raise
                logger.info("%s; trying again in %s seconds", exc, pause)
                time.sleep(pause)
        raise AssertionError("unreachable")

    def data(self, path: str) -> Iterator[bytes]:
        """A file's data, going on where a broken connection stopped it."""
        offset, pauses = 0, list(self.pauses)
        while True:
            try:
                for block in self.ask("read", path, offset):
                    offset += len(block)
                    yield block
                return
            except WebError as exc:
                self.close()
                if exc.code != web_files.UNREACHABLE or not pauses:
                    raise
                time.sleep(pauses.pop(0))
            except GeneratorExit:
                self.close()  # in the middle of a transfer, after which an FTP connection is of no use
                raise


class Reader:
    """read(size) of the data that comes in blocks."""

    def __init__(self, blocks: Iterator[bytes]) -> None:
        self.blocks, self.rest = blocks, b""

    def __call__(self, size: int) -> bytes:
        if not self.rest:
            self.rest = next(self.blocks, b"")
        found, self.rest = self.rest[:size], self.rest[size:]
        return found


def _entry(item: Item) -> Entry:
    default = 0o755 if item.kind == FOLDER else 0o777 if item.kind == LINK else 0o644
    return Entry(item.size, item.mode or default, item.uid, item.gid, mtime_ns=item.mtime_ns)


class Walk:
    def __init__(self, site: Site, archive: Archive, paths: list[str], excludes: list[str], alive: Callable[[], None]) -> None:
        self.site, self.archive, self.rules, self.alive = site, archive, Rules(excludes), alive
        self.roots = list(paths)

    def run(self) -> None:
        found = 0
        for root in self.roots:
            try:
                item = self.site.ask("look", root)
                if item.kind != FOLDER:
                    raise NotADirectoryError("it is not a folder")
            except OSError as exc:
                self.archive.skip(root, exc.strerror or str(exc), unread=True)
                continue
            found += 1
            above = root
            parents = []
            while above != "/":
                above = posixpath.dirname(above)
                parents.append(above)
            for folder in reversed(parents):
                self.archive.folder(folder, Entry(mode=0o755))
            self._folder(root, item, 0)
        if not found:
            raise RuntimeError("the job's folders are not on the web server: "
                               + "; ".join(f"{entry['path']}: {entry['message']}" for entry in self.archive.skipped[:5]))

    def _folder(self, path: str, item: Item, depth: int) -> None:
        self.archive.folder(path, _entry(item))
        self.alive()
        try:
            if depth > MAX_DEPTH:
                raise OSError(f"it lies more than {MAX_DEPTH} folders deep")
            items = sorted(self.site.ask("list", path), key=lambda entry: entry.name)
        except (OSError, ValueError) as exc:
            self.archive.skip(path, getattr(exc, "strerror", None) or str(exc), unread=True)
            return
        for entry in items:
            child = posixpath.join(path, entry.name)
            if child in self.roots or self.rules.excluded(child, entry.name):
                continue
            if "\n" in child or "\r" in child:
                self.archive.skip(child, "its name holds a line break")
            elif entry.kind == FOLDER:
                self._folder(child, entry, depth + 1)
            elif entry.kind == LINK:
                if entry.target:
                    self.archive.link(child, _entry(entry), entry.target)
                else:
                    self.archive.skip(child, "a link whose target the server does not tell", unread=True)
            elif entry.kind == FILE and self.archive.wants(child, _entry(entry)):
                self._file(child, entry)

    def _file(self, path: str, item: Item) -> None:
        self.alive()
        blocks = self.site.data(path)
        try:
            read = Reader(blocks)
            try:
                read.rest = next(blocks, b"") if item.size else b""
            except (OSError, ValueError) as exc:
                self.archive.skip(path, getattr(exc, "strerror", None) or str(exc), unread=True)
                return
            self.archive.file(path, _entry(item), read)
            if item.size:
                # The end of the transfer. A file that grew has more, and closing in the middle ends the connection
                with contextlib.suppress(OSError, WebError):
                    next(blocks, None)
        finally:
            blocks.close()  # type: ignore[attr-defined]


def _reason(exc: BaseException) -> str:
    return exc.message if isinstance(exc, ApiError) else str(exc) or type(exc).__name__


def start_backup(agent: dict[str, Any], order: orders.Order, place: Place) -> None:
    order.handed_over += 1
    threading.Thread(target=_back_up, args=(agent, order, place), name=f"web-backup-{order.id[:8]}", daemon=True).start()


def _back_up(agent: dict[str, Any], order: orders.Order, place: Place) -> None:
    agent_id = str(agent["id"])
    site = None
    parts = Parts(lambda index, data: orders.receive_part(agent_id, order.id, index, data), orders.PART_BYTES)
    try:
        site = Site(place.access())
        base = None
        if order.base_sha256:
            with order.base.open("rb") as lines:
                base = read_index(lines)
        archive = Archive(parts.write, base, changes=bool(order.mode))
        Walk(site, archive, order.paths, order.excludes, parts.keep_alive).run()
        archive.close()
        parts.finish()
        report = {**archive.report(), "status": "completed", "archive_bytes": parts.size,
                  "archive_sha256": parts.digest.hexdigest()}
        place.note("")
    except ApiError as exc:
        if exc.code in ("order_cancelled", "order_not_found", "order_closed"):
            return  # the session was stopped
        report = {"status": "failed", "message": exc.message}
    except Exception as exc:  # noqa: BLE001 - the session must end with the reason
        if not isinstance(exc, (WebError, OSError, RuntimeError)):
            logger.exception("The backup of web server %s failed", agent.get("hostname"))
        if isinstance(exc, WebError):
            place.note(str(exc))
        report = {"status": "failed", "message": _reason(exc)}
    finally:
        if site is not None:
            site.close()
    try:
        orders.finish(agent_id, order.id, report)
    except ApiError:
        pass  # stopped meanwhile


# ---- a restore -----------------------------------------------------------------------------------------------------


class _Local:
    """What the agent's Download asks its server for, answered here."""

    def __init__(self, read_part: Callable[[int], bytes]) -> None:
        self.read_part = read_part

    def post(self, _path: str, payload: dict[str, Any], *, raw: bool) -> bytes:
        return self.read_part(payload["offset"])


class Writer:
    def __init__(self, site: Site, target: str | None, overwrite: bool, alive: Callable[[], None]) -> None:
        self.site, self.target, self.overwrite, self.alive = site, (target or "").rstrip("/"), overwrite, alive
        self.known: dict[str, dict[str, str]] = {}
        self.report: dict[str, Any] = {
            "files": 0, "folders": 0, "bytes": 0, "verified_count": 0, "existing_count": 0, "existing": [],
            "failed_count": 0, "failed": [],
        }

    def _in(self, folder: str) -> dict[str, str]:
        """What a folder holds, asked once."""
        if folder not in self.known:
            self.known[folder] = {item.name: item.kind for item in self.site.ask("list", folder)}
        return self.known[folder]

    def _ensure(self, folder: str) -> None:
        if folder == "/" or folder in self.known:
            return
        try:
            self._in(folder)
            return
        except OSError:
            pass  # not there, or not to be listed: making it tells
        parent, name = posixpath.split(folder)
        self._ensure(parent)
        self.site.ask("make_folder", folder)
        self.known.setdefault(parent, {})[name] = FOLDER
        self.known[folder] = {}

    def _note(self, what: str, path: str, message: str = "") -> None:
        self.report[f"{what}_count"] += 1
        if len(self.report[what]) < 200:
            self.report[what].append({"path": path, "message": message})

    def run(self, source: Download) -> None:
        with tarfile.open(fileobj=source, mode="r|", encoding="utf-8", errors="surrogateescape") as tar:  # type: ignore[call-overload]
            while (info := tar.next()) is not None:
                tar.members = []
                self.alive()
                parts = [part for part in info.name.split("/") if part]
                if not parts or parts[0] != ROOT or ".." in parts:
                    raise RuntimeError(f"the archive holds {info.name}, which is not a path of a web server")
                if len(parts) == 1:
                    continue
                path = f"{self.target}/{'/'.join(parts[1:])}"
                try:
                    self._member(tar, info, path)
                except (OSError, ValueError) as exc:
                    self._note("failed", path, getattr(exc, "strerror", None) or str(exc))

    def _member(self, tar: tarfile.TarFile, info: tarfile.TarInfo, path: str) -> None:
        if info.isdir():
            self._ensure(path)
            self.report["folders"] += 1
            return
        folder, name = posixpath.split(path)
        self._ensure(folder)
        there = self._in(folder).get(name)
        if there == FOLDER:
            raise IsADirectoryError("a folder of this name is there")
        if there is not None and not self.overwrite:
            self._note("existing", path)
            return
        partial = posixpath.join(folder, f".sys-protect-{uuid4().hex}.partial")
        if info.issym():
            self.site.ask("link", info.linkname, partial)
            self.site.ask("replace", partial, path)
            self.known[folder][name] = LINK
            return
        if not info.isreg():
            return
        try:
            wanted = hashlib.sha256()
            self.site.ask("write", partial, self._blocks(tar, info, wanted))
            found = hashlib.sha256()
            for block in self.site.data(partial):
                found.update(block)
                self.alive()
            if found.digest() != wanted.digest():
                raise OSError("what the web server holds now is not what was sent")
            self.site.ask("dress", partial, info.mode & 0o7777, mtime_ns(info) // 10**9)
            self.site.ask("replace", partial, path)
        except (OSError, WebError):
            try:
                self.site.ask("remove", partial)
            except (OSError, WebError):
                pass
            raise
        self.known[folder][name] = FILE
        self.report["files"] += 1
        self.report["verified_count"] += 1
        self.report["bytes"] += info.size

    def _blocks(self, tar: tarfile.TarFile, info: tarfile.TarInfo, digest: Any) -> Iterator[bytes]:
        data = tar.extractfile(info)
        assert data is not None
        while block := data.read(web_files.BLOCK):
            digest.update(block)
            yield block
            self.alive()


def start_restore(
    agent: dict[str, Any], item: Any, place: Place, read_part: Callable[[int], bytes], finish: Callable[[dict[str, Any]], Any],
) -> None:
    """item: the restores.Restore, of which read_part gives the archive from an offset on; finish takes the report."""
    item.handed_over += 1
    threading.Thread(target=_write_back, args=(agent, item, place, read_part, finish), name=f"web-restore-{item.id[:8]}", daemon=True).start()


def _write_back(
    agent: dict[str, Any], item: Any, place: Place, read_part: Callable[[int], bytes], finish: Callable[[dict[str, Any]], Any],
) -> None:
    site = writer = None
    try:
        # A file cut off by a broken connection cannot be sent again from here, so writing does not reconnect in between
        site = Site(place.access(), pauses=())
        source = Download(_Local(read_part), item.as_order())
        writer = Writer(site, item.target_folder, item.overwrite, source.keep_alive)
        writer.run(source)
        source.check()
        report = {**writer.report, "status": "completed"}
        place.note("")
    except ApiError as exc:
        if exc.code in ("order_cancelled", "order_not_found", "order_closed"):
            return
        report = {"status": "failed", "message": exc.message}
    except Exception as exc:  # noqa: BLE001 - the session must end with the reason
        if not isinstance(exc, (WebError, OSError, RuntimeError)):
            logger.exception("The restore to web server %s failed", agent.get("hostname"))
        report = {**(writer.report if writer else {}), "status": "failed", "message": _reason(exc)}
    finally:
        if site is not None:
            site.close()
    try:
        finish(report)
    except ApiError:
        pass
