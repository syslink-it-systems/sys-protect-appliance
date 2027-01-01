# SPDX-License-Identifier: Apache-2.0
# Copyright © 2026 Norvitex OÜ (AltaStor.com)

"""The agent's way into its network, on a real Windows: this script plays the backup server, makes an account and a
share on the machine, and has the agent list the share, connect to it and write a backup there with that account.

    python windows_network_test.py path\\to\\sys-protect-agent.exe       (as an Administrator; needs aiohttp)

It changes the machine: an account, a share, and the agent's registration. Run it on a test machine only.
"""

from __future__ import annotations

import asyncio
import ctypes
import hashlib
import io
import json
import os
import secrets
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
import uuid
from pathlib import Path

from aiohttp import WSMsgType, web

USER, SHARE = "abrtest", "abrtest"
PASSWORD = "Ab1!" + secrets.token_hex(5)  # net user asks a question about one longer than 14 characters
KEY = "test-agent-key"


class Server:
    def __init__(self) -> None:
        self.channel: web.WebSocketResponse | None = None
        self.connected = asyncio.Event()
        self.answers: dict[str, asyncio.Future] = {}
        self.tunnels: dict[str, asyncio.Future] = {}
        self.orders: list[dict] = []
        self.parts: list[bytes] = []
        self.finished: asyncio.Future = asyncio.get_running_loop().create_future()
        self.archive = b""
        self.restored: asyncio.Future = asyncio.get_running_loop().create_future()

    def app(self) -> web.Application:
        app = web.Application(client_max_size=64 << 20)
        app.add_routes([
            web.post("/agent/v1/register", self.register), web.post("/agent/v1/heartbeat", self.heartbeat),
            web.get("/agent/v1/channel", self.open_channel), web.get("/agent/v1/tunnel", self.open_tunnel),
            web.post("/agent/v1/orders/o1/parts", self.part), web.post("/agent/v1/orders/o1/progress", self.progress),
            web.post("/agent/v1/orders/o1/finish", self.finish),
            web.post("/agent/v1/restores/r1/data", self.restore_data),
            web.post("/agent/v1/restores/r1/finish", self.restore_finish),
        ])
        return app

    async def register(self, _request: web.Request) -> web.Response:
        return web.json_response({"agent_id": "a1", "agent_key": KEY, "poll_seconds": 5})

    async def heartbeat(self, _request: web.Request) -> web.Response:
        orders, self.orders = self.orders, []
        return web.json_response({"poll_seconds": 5, "orders": orders})

    async def hello(self, request: web.Request) -> tuple[web.WebSocketResponse, dict]:
        socket_ = web.WebSocketResponse(max_msg_size=0)
        await socket_.prepare(request)
        hello = json.loads((await socket_.receive(timeout=20)).data)
        assert hello["agent_id"] == "a1" and hello["agent_key"] == KEY, "the hello"
        return socket_, hello

    async def open_channel(self, request: web.Request) -> web.WebSocketResponse:
        self.channel, _ = await self.hello(request)
        await self.channel.send_json({"op": "ready"})
        self.connected.set()
        async for message in self.channel:
            if message.type == WSMsgType.TEXT:
                answer = json.loads(message.data)
                self.answers.pop(answer["id"]).set_result(answer)
        self.connected.clear()
        return self.channel

    async def open_tunnel(self, request: web.Request) -> web.WebSocketResponse:
        socket_, hello = await self.hello(request)
        done = asyncio.get_running_loop().create_future()
        self.tunnels[hello["stream"]].set_result((socket_, done))
        await done
        await socket_.close()
        return socket_

    async def part(self, request: web.Request) -> web.Response:
        self.parts.append((await request.read()).split(b"\n", 1)[1])
        return web.json_response({"next_index": len(self.parts)})

    async def progress(self, _request: web.Request) -> web.Response:
        return web.json_response({"written_bytes": 0})

    async def finish(self, request: web.Request) -> web.Response:
        self.finished.set_result(await request.json())
        return web.json_response({"state": "finished"})

    async def restore_data(self, request: web.Request) -> web.Response:
        offset = (await request.json())["offset"]
        return web.Response(body=self.archive[offset:offset + 65536])

    async def restore_finish(self, request: web.Request) -> web.Response:
        self.restored.set_result(await request.json())
        return web.json_response({"state": "finished"})

    async def ask(self, op: str, **arguments: object) -> dict:
        request_id = str(uuid.uuid4())
        answer = self.answers[request_id] = asyncio.get_running_loop().create_future()
        await self.channel.send_json({"op": op, "id": request_id, **arguments})
        return await asyncio.wait_for(answer, 90)

    async def tunnel(self, host: str, port: int) -> tuple[web.WebSocketResponse, asyncio.Future]:
        request_id = str(uuid.uuid4())
        self.answers[request_id] = asyncio.get_running_loop().create_future()
        opened = self.tunnels[request_id] = asyncio.get_running_loop().create_future()
        answer = self.answers[request_id]
        await self.channel.send_json({"op": "connect", "id": request_id, "host": host, "port": port})
        assert (await asyncio.wait_for(answer, 60))["ok"], answer.result()
        return await asyncio.wait_for(opened, 60)


def run(*command: str) -> None:
    done = subprocess.run(command, capture_output=True, text=True)
    if done.returncode:
        raise SystemExit(f"{command[0]} {command[1]} failed: {done.stdout}{done.stderr}")


async def echo(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    while data := await reader.read(65536):
        writer.write(data)
        await writer.drain()
    writer.close()


async def checks(server: Server, folder: Path, source: Path) -> None:
    me = {"username": USER, "password": PASSWORD}
    host = socket.gethostname()

    found = await server.ask("browse", path="")
    assert found["ok"], found
    print("file servers:", found["entries"])
    assert found["entries"], "the machine's own file server is found"

    wrong = await server.ask("browse", path=f"\\\\{host}\\{SHARE}", username=USER, password="wrong")
    assert (wrong["ok"], wrong["code"]) == (False, "sign_in"), wrong
    nowhere = await server.ask("browse", path=f"\\\\{host}\\no-such-share", **me)
    assert (nowhere["ok"], nowhere["code"]) == (False, "not_found"), nowhere

    shares = await server.ask("browse", path=f"\\\\{host}", **me)
    assert shares["ok"], shares
    print("shares:", shares["entries"])
    names = [entry["name"] for entry in shares["entries"]]
    assert SHARE in names and not [name for name in names if name.endswith("$")], names

    made = await server.ask("make_folder", path=f"\\\\{host}\\{SHARE}\\PCs für Büro", **me)
    assert made["ok"], made
    again = await server.ask("make_folder", path=f"\\\\{host}\\{SHARE}\\PCs für Büro", **me)
    assert (again["ok"], again["code"]) == (False, "exists"), again
    folders = await server.ask("browse", path=f"\\\\{host}\\{SHARE}", **me)
    assert [entry["name"] for entry in folders["entries"]] == ["PCs für Büro"], folders

    refused = await server.ask("connect", host=host, port=1)
    assert (refused["ok"], refused["code"]) == (False, "unreachable"), refused
    unknown = await server.ask("no-such-thing")
    assert (unknown["ok"], unknown["code"]) == (False, "unsupported"), unknown

    listener = await asyncio.start_server(echo, "127.0.0.1", 0)
    port = listener.sockets[0].getsockname()[1]
    data = os.urandom(64 << 20)

    async def exchange(number: int) -> None:
        tunnel, done = await server.tunnel("127.0.0.1", port)
        mine = data[number:]

        async def send() -> None:
            for at in range(0, len(mine), 65536):
                await tunnel.send_bytes(mine[at:at + 65536])

        sending = asyncio.create_task(send())
        received = bytearray()
        while len(received) < len(mine):
            message = await tunnel.receive(timeout=60)
            assert message.type == WSMsgType.BINARY, message
            received += message.data
        await sending
        assert received == mine, "the bytes come back as they went"
        done.set_result(None)

    started = time.monotonic()
    await asyncio.gather(*(exchange(number) for number in range(4)))
    print(f"4 tunnels, 64 MiB each both ways: {512 / (time.monotonic() - started):.0f} MiB/s")
    listener.close()

    # A backup straight to the share
    target = f"\\\\{host}\\{SHARE}\\PCs für Büro"
    server.orders.append({
        "id": "o1", "type": "file-backup", "paths": [str(source)], "excludes": [], "part_bytes": 65536, "mode": "full",
        "storage": {"path": target, "file": ".x.tar.partial", **me},
    })
    report = await asyncio.wait_for(server.finished, 120)
    assert report["status"] == "completed", report
    archive = folder / "PCs für Büro" / ".x.tar.partial"
    assert report.get("stored_bytes") == archive.stat().st_size, report
    contents = b"".join(server.parts)
    assert report["archive_sha256"] == hashlib.sha256(contents).hexdigest(), "the list of contents"
    listed = [line.split("\t", 4) for line in contents.decode().splitlines()]
    whole = archive.read_bytes()
    files = {name.rsplit("/", 1)[1]: whole[int(offset):int(offset) + int(size)]
             for kind, size, _time, offset, name in listed if kind == "f"}
    assert files == {path.name: path.read_bytes() for path in source.iterdir()}, "the files in the archive"
    with tarfile.open(fileobj=io.BytesIO(whole)) as tar:
        assert len(tar.getmembers()) == len(listed) + 1  # and the list of changes
    print("backup:", {key: report[key] for key in ("files", "folders", "bytes", "stored_bytes")})

    # The channel comes back after an interruption
    await server.channel.close()
    await asyncio.sleep(0.5)
    await asyncio.wait_for(server.connected.wait(), 60)
    assert (await server.ask("browse", path=f"\\\\{host}\\{SHARE}", **me))["ok"], "after an interruption"


async def restore_checks(server: Server, folder: Path) -> None:
    """A restore into folders that an ordinary user of the machine turned into links does not leave them."""
    home, victim, moved = folder / "home", folder / "victim", folder / "moved"
    for made in (home / "plain", victim, moved):
        made.mkdir(parents=True)
    run("cmd", "/c", "mklink", "/J", str(home / "users"), str(victim))
    run("icacls", str(home / "users"), "/setowner", USER, "/L")
    # An Administrator's own link, which nobody else can change
    run("cmd", "/c", "mklink", "/J", str(home / "admins"), str(moved))
    run("icacls", str(home / "admins"), "/inheritance:r", "/grant", "*S-1-5-32-544:F", "/grant", "*S-1-5-18:F", "/L")
    run("icacls", str(home / "admins"), "/setowner", "*S-1-5-32-544", "/L")
    # An Administrator's link that users can change
    run("cmd", "/c", "mklink", "/J", str(home / "open"), str(victim))
    run("icacls", str(home / "open"), "/setowner", "*S-1-5-32-544", "/L")
    run("icacls", str(home / "open"), "/grant", f"{USER}:M", "/L")
    readonly = home / "plain" / "old.txt"
    readonly.write_text("old")
    readonly.chmod(0o444)
    (home / "plain" / "new.txt.abr-restore").write_text("in the way")

    names = {
        "plain/old.txt": b"replaced", "plain/new.txt": b"new" * 1_000_001, "plain/empty.txt": b"",
        "plain/sub/Größe/deep.txt": b"deep",
        "admins/kept.txt": b"kept", "users/evil.txt": b"evil", "users/sub/evil.txt": b"evil", "open/evil.txt": b"evil",
    }
    archive = io.BytesIO()
    with tarfile.open(fileobj=archive, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for name, data in names.items():
            entry = tarfile.TarInfo(str(home / name).replace("\\", "/").replace(":", "", 1))
            entry.size = len(data)
            tar.addfile(entry, io.BytesIO(data))
    server.archive = archive.getvalue()
    server.orders.append({
        "id": "r1", "type": "file-restore", "size": len(server.archive), "part_bytes": 65536, "overwrite": True,
        "sha256": hashlib.sha256(server.archive).hexdigest(), "target_folder": "",
    })
    report = await asyncio.wait_for(server.restored, 60)
    print("restore:", report)
    assert report["status"] == "completed" and report["files"] == 5 and report["failed_count"] == 3, report
    assert report["verified_count"] == 5, "every written file was read back and compared"
    assert not list(victim.iterdir()), "nothing is written through a user's link"
    assert (moved / "kept.txt").read_bytes() == b"kept", "an Administrator's link is followed"
    for name in ("plain/old.txt", "plain/new.txt", "plain/empty.txt", "plain/sub/Größe/deep.txt"):
        assert (home / name).read_bytes() == names[name], name
    assert not list(home.glob("plain/*.abr-restore")), "no temporary files stay"


async def main(agent: str) -> None:
    if not ctypes.windll.shell32.IsUserAnAdmin():
        raise SystemExit("Run this as an Administrator.")
    server = Server()
    runner = web.AppRunner(server.app())
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    url = f"http://127.0.0.1:{runner.addresses[0][1]}"
    environment = {**os.environ, "ABR_AGENT_ALLOW_HTTP": "1"}
    with tempfile.TemporaryDirectory() as shared, tempfile.TemporaryDirectory() as files:
        source = Path(files)
        (source / "Größe.txt").write_text("alpha", "utf-8")
        (source / "big.bin").write_bytes(os.urandom(20 << 20))
        (source / "empty").touch()
        run("net", "user", USER, PASSWORD, "/add")
        run("icacls", shared, "/grant", f"{USER}:(OI)(CI)M")
        run("net", "share", f"{SHARE}={shared}", f"/grant:{USER},CHANGE")
        process = None
        try:
            signed_up = await asyncio.create_subprocess_exec(
                agent, "register", "--server", url, "--token", "t", env=environment)
            assert await signed_up.wait() == 0, "signing up"
            process = await asyncio.create_subprocess_exec(agent, "run", env=environment)
            await asyncio.wait_for(server.connected.wait(), 60)
            await checks(server, Path(shared), source)
            with tempfile.TemporaryDirectory() as links:
                await restore_checks(server, Path(links).resolve())
        finally:
            if process is not None:
                process.kill()
                await process.wait()
            subprocess.run(["net", "share", SHARE, "/delete", "/y"], capture_output=True)
            subprocess.run(["net", "user", USER, "/delete"], capture_output=True)
    await runner.cleanup()
    print("all checks passed")


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1]))
