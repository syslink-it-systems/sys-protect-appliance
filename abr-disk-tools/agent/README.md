# sys-protect-agent

The SYS-PROTECT backup agent for Windows clients and servers (Windows 10 and Server 2016 and later), and its installer
`sys-protect-agent.msi`. It is the machine side of the backup server's inventory source **Windows Client / Server**
(`abr-core`, `doc/WindowsAgent.md`).

It signs the machine up with the backup server, reports it with its fixed volumes every 30 seconds, and backs up
folders when a file-backup job of the server asks for it, whole or only what changed, and writes files back.

## How it works

- The service `SysProtectAgent` (LocalSystem, automatic start) runs `sys-protect-agent.exe` from
  `C:\Program Files\SYS-PROTECT\Agent`.
- What it signs up with is in `HKLM\SOFTWARE\SYS-PROTECT\Agent`: `Server`, `Thumbprint` and `Token`. The installer
  writes them from the MSI properties `SERVER`, `THUMBPRINT` and `TOKEN`; `sys-protect-agent register` writes them by hand. A
  token there means "sign up", also for an agent that has signed up before, as when it moves to another server.
- After signing up it keeps its ID and key, with the server and fingerprint, in
  `%ProgramData%\SYS-PROTECT\Agent\state.json`, the key encrypted with DPAPI for the machine, in a folder only SYSTEM and
  the Administrators can open, and deletes the token. An upgrade, which writes the settings anew and empty when it is
  given none, leaves it as it is. Its log is `agent.log` there.
- The agent opens every connection itself, over HTTPS. With a fingerprint it accepts exactly the certificate whose
  SHA-256 that is, whoever issued it, and sends its secrets only after the check; without one Windows checks the
  certificate. When the server has another certificate, the agent asks it to prove that it is its own: the server signs
  a random nonce and the certificate's SHA-256 with the key it introduced itself with, and the agent checks that
  against the certificate it saw, then pins the new one (`abr-core`, `doc/WindowsAgent.md`). `http://` is refused unless `ABR_AGENT_ALLOW_HTTP=1` (for a test server only).
- A server that is not reached at its address is tried at `Server` in the registry, where the agent signed up, and at
  the addresses the server named; the one that answers is used from then on. So a new address can also be set by hand or
  by group policy: `reg add HKLM\SOFTWARE\SYS-PROTECT\Agent /v Server /d https://new-address /f`.
- A server that no longer knows the agent (removed from the inventory) is logged; the agent signs up again once it
  is given a new token.

## File backup

- A run of a file-backup job puts an order into the answer to the agent's next report: the folders, the exclusions
  and the size of the parts to send.
- The agent walks the folders and packs them into a POSIX tar (pax) archive as it goes, `C:\Users\a.txt` as
  `C/Users/a.txt`, with the full UTF-8 path of every entry. It sends the archive in parts of that size (8 MiB) to
  `/agent/v1/orders/<id>/parts`, each part after a line of JSON with the agent's ID, key and the part's number, so
  nothing of the backup's size is kept on the machine. A part that fails is sent again, up to six times.
- At the end it reports to `/agent/v1/orders/<id>/finish` the files and bytes, the archive's size and SHA-256, which
  the server checks, and what it skipped (the first 200; `agent.log` names all).
- An exclusion with a backslash is matched against the full path (`C:\Users\*\AppData`), any other against the
  name (`*.tmp`); `*` and `?` are wildcards, the case does not count.
- Files are read with the backup privilege and shared with other writers. A file that a program holds for itself
  (an open Outlook PST, a registry hive) is skipped and named; snapshots with VSS come later. Files that are only in
  the cloud (OneDrive) are skipped rather than downloaded, and folder junctions are not followed.
- Every entry carries its time to 100 ns in a pax record.
- An order of an incremental or differential job names the index of the backup it builds on (`base`: size and
  SHA-256). The agent fetches it from `/agent/v1/orders/<id>/base` and leaves out each file whose size and time are the
  same there. The archive then holds the new and changed files, every folder, and as its last entry `.abr-changes`: a
  line `R<tab>name` for each file and folder that is gone and `I<tab>name` for each file whose copy is not whole. What
  cannot be read (a locked file, a folder, a drive that is away) is not listed as gone: the earlier copy stays.
- When the index does not come whole, the agent sends every file and says so (`used_base` false). The index is held in
  memory while the backup runs, about 120 bytes for each file.
- A stop of the session on the server ends the backup at the agent's next part.

## Restoring files

- A restore order in the answer to a report names the archive to fetch (its size and SHA-256), the folder to
  restore below, if any, and whether files that are there are replaced.
- The agent fetches the archive from `/agent/v1/restores/<id>/data` in parts of 8 MiB and reads it as it comes:
  `C/Users/a.txt` goes to `C:\Users\a.txt`, or to `D:\Restore\C\Users\a.txt` below the folder `D:\Restore`. A
  name that is not a path on a drive (`..`, no drive letter, a character Windows does not take) is refused.
- Each file is written as `<name>.abr-restore` beside its place and moved there once whole, with its time from the
  backup, so a broken transfer leaves no half file. It takes the permissions of its folder. With the restore
  privilege the agent writes whatever the folders' permissions.
- A file that is there is left as it is and named in the report, unless the order says to replace it; a file another
  program holds open cannot be replaced and is named too.
- Before a file is moved to its place the agent reads it back from the disk, past Windows' cache, and compares its
  SHA-256 with that of the data that came. A file that differs is removed, named in the report as not restored, and
  leaves the file that was there as it is. `verified_count` in the report counts the files that passed.
- At the end the agent checks the archive's SHA-256 and reports to `/agent/v1/restores/<id>/finish`.

## The server's way into the network

- From 1.5.0 on the agent keeps a WebSocket open to `/agent/v1/channel`, at the same address and port as every other
  request and with the same check of the certificate. A backup server on the internet reaches the network the machine
  is in through it; nothing has to be opened in that network's firewall, and nothing listens on the machine.
- Over it the server asks for one thing at a time, in JSON: `browse` (the file servers in the machine's networks, the
  shares of one, the folders of a share), `make_folder`, and `connect` to a host and port as the machine sees them.
- For each `connect` the agent makes the TCP connection and opens a second WebSocket, `/agent/v1/tunnel`, that carries
  its bytes both ways. The server mounts a NAS through one, for one.
- File servers are found by trying port 445 of the addresses around the machine's own IPv4 addresses (the last number
  of each, in at most four networks); others are typed in. A share is opened with the account the server gives, which is
  used for the network alone and not stored on the machine.
- The server may connect to anything the machine reaches. It could write any file on the machine before, by a restore:
  an agent belongs to its server.
- A channel that is interrupted is opened again after 5 seconds, then at growing intervals up to a minute. Tunnels that
  are open go on.

An order of a file backup may name `storage`: a share in the machine's network, a file name and the account. The agent
then writes the archive there itself, in pieces of 4 MiB, and sends the server the archive's list of contents in the
parts instead: a line for each entry with its kind, size, time, where its data begins and its name. It says how far it
is at `/agent/v1/orders/<id>/progress`, whose answer also tells it that the session was stopped. When the share cannot
be opened, the archive goes to the server as before, and the report says why.

## Installing

**Inventory, Windows Client / Server, Download agent** in the console downloads a `sys-protect-agent.msi` with the server,
its fingerprint and a fresh token already in it (the backup server writes them into the MSI's Property table with
msibuild): double-clicked, it installs and signs up with nothing to type. It works until the token expires. For a
software deployment the console shows the command for the plain MSI:

```
msiexec /i sys-protect-agent.msi /qn SERVER="https://backup.example" TOKEN="abrt_..." THUMBPRINT="AB:CD:..."
```

Installed without them, the service waits; then, as an Administrator:

```
"C:\Program Files\SYS-PROTECT\Agent\sys-protect-agent.exe" register --server https://backup.example --token abrt_... --thumbprint AB:CD:...
```

`sys-protect-agent status` shows the settings, `sys-protect-agent check` signs up if needed and reports once, `sys-protect-agent run` runs
the agent in the console.

## Building

It needs nothing but Windows itself (WinHTTP, DPAPI, the service control manager), so it builds without vcpkg and
the submodules. Cross built on Linux with MinGW-w64 (the UCRT toolchain of the top-level README) and wixl:

```bash
sudo apt install cmake ninja-build g++-mingw-w64-ucrt64 wixl msitools
cmake -S agent -B build-agent -G Ninja -DCMAKE_TOOLCHAIN_FILE="$PWD/cmake/mingw-w64-x86_64.cmake" -DCMAKE_BUILD_TYPE=Release
cmake --build build-agent        # build-agent/sys-protect-agent.exe and build-agent/sys-protect-agent.msi
```

`-DABR_AGENT_VERSION=26.12.0` sets the version. The backup server offers the MSI for download from
`ALTASTOR_AGENT_MSI_PATH`, or from `tools/sys-protect-agent/sys-protect-agent.msi` of its installation.

The JSON, the protocol, the tar archive and the exclusions are the same on every system and tested on Linux:

```bash
cmake -S agent -B build-agent-linux -G Ninja && cmake --build build-agent-linux && ctest --test-dir build-agent-linux
```

The rest is tested on Windows itself, by `.github/workflows/agent-windows.yml`: `test/windows_network_test.py` plays the
server, makes an account and a share, and has the agent list the share, connect and write a backup there.

## Layout

| File | What |
| --- | --- |
| `src/main.cpp` | the service and the commands |
| `src/agent_loop.cpp` | sign-up and the reports, with retries |
| `src/https.cpp`, `src/websocket.cpp` | WinHTTP, the certificate pin |
| `src/channel.cpp` | the server's way into the network: its requests, the tunnels |
| `src/lan.cpp` | file servers, shares, folders and connections in the network |
| `src/share_writer.cpp` | an archive written to a share |
| `src/server_proof.cpp`, `src/server_follow.cpp` | the server's proof that a new certificate is its own |
| `src/settings.cpp` | the registry settings, the DPAPI-protected identity |
| `src/machine_info.cpp` | MachineGuid, names, Windows version, fixed volumes |
| `src/file_backup.cpp` | a file-backup order: the walk, the reading, the parts |
| `src/base_index.cpp` | what an earlier backup held, and what is gone since, on any system |
| `src/file_restore.cpp` | a restore order: the parts, the files written in place |
| `src/safe_path.cpp` | folders and links that an ordinary user of the machine may have prepared |
| `src/protocol.cpp`, `src/json.cpp` | the messages, on any system |
| `src/tar.cpp`, `src/file_rules.cpp` | the archive's headers and reading, restore paths and the exclusions, on any system |
| `installer/abr-agent.wxs` | the MSI |
| `test/protocol_test.cpp` | tests of the messages, the archive and the exclusions |
| `test/windows_network_test.py` | the network, on Windows |
