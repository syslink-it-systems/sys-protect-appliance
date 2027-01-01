# Linux machines: the backup agent

The inventory source **Linux** backs up files of Linux machines, virtual or physical, through an agent on each machine.
Jobs, backup modes, retention and restores are those of [Windows machines](WindowsAgent.md); this page says what differs.

## What a machine needs

- systemd, and Python 3.6 or later: RHEL, AlmaLinux and Rocky Linux from 8, Debian from 10, Ubuntu from 18.04, SUSE Linux
  Enterprise from 15. Nothing else is installed.
- An outgoing HTTPS connection to the backup server. The agent opens every connection itself.

## Installing

1. In the console, open **Inventory, Linux** and choose **Add Linux machine**. The console makes a registration token and
   shows a command.
2. Run the command as root on the machine. It fetches the agent from the backup server, holds it against the SHA-256 the
   command names, signs the machine up and starts the service `sys-protect-agent`. The machine appears in the inventory.

One command signs up any number of machines until its token expires. Run on a machine that has the agent, it updates it.

`sys-protect-agent status` shows the service, `sys-protect-agent uninstall` removes it, and `journalctl -u
sys-protect-agent` shows what it did. The agent is `/usr/local/lib/sys-protect-agent/sys_protect_agent.py`; its key and the
server it belongs to are in `/etc/sys-protect-agent/agent.json`, which only root can read.

## What is backed up

- The folders of the job, such as `/home` or `/etc`, or `/` for the whole machine, with what lies below them on other local
  file systems. File systems without files of their own (`/proc`, `/sys`, `tmpfs`, a container's `overlay`) are left out,
  and those of other machines (NFS, CIFS) unless the job names a folder in them.
- Files with their time, owner, rights, access control lists, capabilities and SELinux label; folders; symbolic links. A
  file with several hard links is stored, and comes back, as a file for each. Devices, pipes and sockets are left out.
- A changed owner or changed rights make a file a changed one, as its size and time do.
- Exclusions compare case. `*.tmp` is held against every name, `/home/*/.cache` against the whole path, where `*` also
  stands for slashes.
- There is no snapshot: a file that is written during the backup is stored as it was read, and one that became shorter is
  named in the session. **Databases** (MySQL, PostgreSQL) need a dump: let a timer write one into a folder the job backs up,
  before the job starts.

A job has machines of one kind: Windows machines have one of their own, Linux machines and [web servers](WebServers.md) can
share one.

## Restoring

Files go back to their places or below a folder, on the same machine or another Linux machine. Owners are found by name, and
by number where the machine does not have the name. Every file is written beside its place, read back, compared by SHA-256,
and only then moved there.

The agent does not follow a symbolic link on the way to a file unless the link is root's: another user of the machine could
have put it there to have root write elsewhere. Such files are listed as failed; restore them to another folder.

A whole machine is not brought back from this onto empty disks: install Linux, then restore the files. Back up a virtual
machine through its hypervisor to restore it as a whole.
