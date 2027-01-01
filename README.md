# SYS-PROTECT appliance

Everything the SYS-PROTECT backup server is built from. It is based on
[AltaStor Backup & Replication](https://github.com/AltaStor).

| Folder | |
|---|---|
| [`abr-core`](abr-core) | the server, its API and the `abr` command line, the agent for Linux, the package and the documentation |
| [`abr-webui`](abr-webui) | the web console |
| [`abr-disk-tools`](abr-disk-tools) | the programs that back up and restore disks, and the agent for Windows (`agent/`) |
| [`abr-backup-lib`](abr-backup-lib) | the `.abr` backup format and its storage, used by the disk tools |
| [`abr-disk-lib`](abr-disk-lib) | reading and writing disks (VMware, Hyper-V, NBD), used by the disk tools |
| [`vsphere-soap-lib`](vsphere-soap-lib) | VMware's SOAP API, used by `abr-disk-lib` |
| [`librevddk`](librevddk) | the free replacement for VMware's VixDiskLib that comes with the server |
| [`abr-pve-backup`](abr-pve-backup) | the package for the nodes of a Proxmox VE cluster |

```bash
git clone --recurse-submodules https://github.com/syslink-it-systems/sys-protect-appliance.git
```

- Installing and releasing: [abr-core/doc/Installation.md](abr-core/doc/Installation.md)
- Guide for administrators, in German: [abr-core/doc/de](abr-core/doc/de)

Each folder came from a repository of its own, with its history: `git log` shows the commits of all of them, and
`git blame` goes back to where a line was written. Each keeps its license and notices.
