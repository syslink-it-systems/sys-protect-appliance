# SPDX-License-Identifier: Apache-2.0

"""An FTP server for tests on a local port, which serves a folder as its root: with MLSD or with LIST alone, as vsftpd
has it, and with explicit TLS when it gets a context."""

from __future__ import annotations

import os
import socket
import ssl
import stat
import threading
import time
from pathlib import Path
from typing import Any


class FakeFtp:
    def __init__(self, root: Path, *, mlsd: bool = True, tls: ssl.SSLContext | None = None, password: str = "secret") -> None:
        self.root, self.mlsd, self.tls, self.password = root, mlsd, tls, password
        # Bytes after which the next download breaks off, for once
        self.break_after: int | None = None
        self.commands: list[str] = []
        self._listener = socket.create_server(("127.0.0.1", 0))
        self.port = self._listener.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def __enter__(self) -> FakeFtp:
        return self

    def __exit__(self, *_: Any) -> None:
        self._listener.close()

    def _accept(self) -> None:
        while True:
            try:
                sock, _ = self._listener.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(sock,), daemon=True).start()

    def _serve(self, sock: socket.socket) -> None:
        state: dict[str, Any] = {"cwd": "/", "rest": 0, "passive": None, "from": "", "private": False}
        lines = sock.makefile("rb")

        def say(text: str) -> None:
            sock.sendall(text.encode("utf-8", "surrogateescape") + b"\r\n")

        def data() -> socket.socket:
            say("150 here it comes")
            conn = state["passive"].accept()[0]
            state["passive"].close()
            return self.tls.wrap_socket(conn, server_side=True) if state["private"] and self.tls else conn

        def finish(conn: socket.socket) -> None:
            if isinstance(conn, ssl.SSLSocket):
                try:
                    conn.unwrap()
                except OSError:
                    pass
            conn.close()

        try:
            say("220 ready")
            while line := lines.readline():
                text = line.decode("utf-8", "surrogateescape").rstrip("\r\n")
                command, _, argument = text.partition(" ")
                command = command.upper()
                self.commands.append(text if command != "PASS" else command)
                virtual = os.path.normpath(os.path.join(state["cwd"], argument))
                real = str(self.root) + virtual
                try:
                    if command == "AUTH" and self.tls:
                        say("234 go on")
                        lines.close()
                        sock = self.tls.wrap_socket(sock, server_side=True)
                        lines = sock.makefile("rb")
                    elif command == "PASS":
                        good = argument == self.password
                        say("230 in" if good else "530 Login incorrect.")
                    elif command == "USER":
                        say("331 password")
                    elif command == "FEAT":
                        sock.sendall(b"211-Features:\r\n" + (b" MLST type*;size*;modify*;\r\n" if self.mlsd else b"")
                                     + b" UTF8\r\n211 End\r\n")
                    elif command == "PROT":
                        state["private"] = argument == "P"
                        say("200 ok")
                    elif command in ("TYPE", "OPTS", "PBSZ"):
                        say("200 ok")
                    elif command == "PWD":
                        say(f'257 "{state["cwd"]}" is it')
                    elif command == "CWD":
                        os.listdir(real)
                        state["cwd"] = virtual
                        say("250 there")
                    elif command == "PASV":
                        state["passive"] = socket.create_server(("127.0.0.1", 0))
                        port = state["passive"].getsockname()[1]
                        say(f"227 Entering Passive Mode (127,0,0,1,{port >> 8},{port & 255})")
                    elif command == "REST":
                        state["rest"] = int(argument)
                        say("350 from there")
                    elif command in ("MLSD", "LIST"):
                        folder = str(self.root) + state["cwd"]
                        conn = data()
                        for name in sorted(os.listdir(folder)):
                            conn.sendall((self._line(command, folder, name) + "\r\n").encode("utf-8", "surrogateescape"))
                        finish(conn)
                        say("226 done")
                    elif command == "RETR":
                        content = Path(real).read_bytes()[state["rest"]:]
                        state["rest"] = 0
                        conn = data()
                        if self.break_after is not None and len(content) > self.break_after:
                            conn.sendall(content[: self.break_after])
                            self.break_after = None
                            conn.close()
                            return
                        conn.sendall(content)
                        finish(conn)
                        say("226 done")
                    elif command == "STOR":
                        if os.path.isdir(real):
                            raise IsADirectoryError
                        conn = data()
                        with open(real, "wb") as out:
                            while block := conn.recv(65536):
                                out.write(block)
                        finish(conn)
                        say("226 done")
                    elif command == "MKD":
                        os.mkdir(real)
                        say(f'257 "{virtual}" made')
                    elif command == "DELE":
                        os.unlink(real)
                        say("250 gone")
                    elif command == "RNFR":
                        state["from"] = real
                        say("350 to where")
                    elif command == "RNTO":
                        os.replace(state["from"], real)
                        say("250 moved")
                    elif command == "QUIT":
                        say("221 bye")
                        return
                    else:
                        say("502 not here")
                except OSError as exc:
                    say(f"550 {argument}: {exc.strerror}")
        except (OSError, ValueError):
            pass
        finally:
            sock.close()

    def _line(self, command: str, folder: str, name: str) -> str:
        info = os.lstat(os.path.join(folder, name))
        kind = stat.S_ISDIR(info.st_mode) and "dir" or stat.S_ISLNK(info.st_mode) and "link" or "file"
        if command == "MLSD":
            fact = {"link": "OS.unix=slink:"}.get(kind, kind)
            if kind == "link":
                fact += os.readlink(os.path.join(folder, name))
            when = time.strftime("%Y%m%d%H%M%S", time.gmtime(info.st_mtime))
            return f"type={fact};size={info.st_size};modify={when}; {name}"
        shown = name + (f" -> {os.readlink(os.path.join(folder, name))}" if kind == "link" else "")
        when = time.strftime("%b %d %H:%M", time.gmtime(info.st_mtime))
        return f"{stat.filemode(info.st_mode)} 1 web www-data {info.st_size} {when} {shown}"
