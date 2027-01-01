# Active Directory

The inventory source **Active Directory** lists the computers of a domain and takes those chosen into a file-backup job.
The [backup agent](WindowsAgent.md) reads their files; where it is missing, the server installs it first.

## Connecting a domain

**Inventory, Active Directory, Add domain** asks for the domain's DNS name and an account. An ordinary domain account is
enough: the server reads the computer accounts and writes nothing to the domain. The account's password is stored
encrypted. It is asked for again when the domain, its controller, port, connection, account or device changes.

- **Reached through**: a server in the domain's network connects itself. A server on the internet reaches the domain
  through a Windows machine in that network with agent 1.5.0 or later, which opens the connection for it. Names are then
  resolved on that machine, and no port of the network has to be opened.
- **Domain controller**: empty, the domain's own name leads to one. Give a name or address where that name is not in DNS.
- **Connection**: *Encrypted sign-in* is LDAP on port 389 with an NTLM sign-in that signs and encrypts everything after
  it. *LDAPS* is TLS on port 636; a certificate this server does not trust is shown with its SHA-256 fingerprint and is
  used only after it was confirmed; confirming another one later takes the password again. Neither sends the password in
  clear text. Kerberos is not used, so a domain that forbids NTLM needs LDAPS.
- **Only this OU**: the distinguished name of an organizational unit, to list only the computers in and below it.

The list holds enabled computer accounts, at most 20,000. A computer that has not signed in to the domain for 60 days is
marked. **Scan again** reads the domain anew; the server does not do so by itself.

## Taking computers into the backup

Click the domain, choose the computers and a file-backup job, and choose **Take into the backup**.

- A computer with an agent goes into the job at once. When more than one agent is signed up under its name, none does:
  remove the one that is not this computer from the inventory first, such as that of an earlier installation of Windows.
- On the others the server installs the agent over WinRM (port 5985, else 5986), through the domain's device if it has
  one, four at a time. This needs an account that is an administrator of these computers. It is checked against the domain
  once before anything is installed, is used for this installation only and is not stored. Each computer gets a
  registration token of its own that is valid for one day and is revoked when the installation fails. When the agent has
  signed up, the computer goes into the job.
- Without a job the server only installs the agent.

WinRM is on by default on Windows Server and off on Windows 10 and 11. The server does not turn it on.

### By group policy

**Group policy script** downloads `install-sys-protect-agent.ps1`, for computers without WinRM and for whole OUs:

1. Put it into one folder with the plain `sys-protect-agent.msi` (**Download agent**, Software deployment). The computer
   accounts must be able to read the folder; the group policy's own startup script folder will do.
2. Add it to a group policy under Computer Configuration, Policies, Windows Settings, Scripts, Startup, tab *PowerShell
   Scripts*, and link the policy to the OU.
3. The computers install the agent at their next start and appear in the inventory and in the domain's list. Choose them
   there to take them into a job.

The script does nothing where the agent is installed already. The registration token in it signs up computers for 30 days
and can be read by everyone who can read the folder. Revoke it when the computers are signed up (Inventory, Windows Client /
Server, the key button).

## Limits

- Files and folders are backed up, not whole machines, as with every [agent](WindowsAgent.md).
- New computers of the domain are listed after the next scan, but do not go into a job by themselves.
- Domains are not part of an exported configuration, just as agents are not. Connect them again on a new server.
- A device a domain is reached through cannot be removed from the inventory before the domain is.
- Tested against a Samba 4.19 domain controller and, for the installation, against Windows Server. A Microsoft domain
  controller has not been tested yet.

## API

`/api/v1/directories`, with the permissions `inventory.view`, `inventory.create` (add, take into the backup, script),
`inventory.edit`, `inventory.delete` and `inventory.rescan`. Adding to a job also needs `job.edit`.
