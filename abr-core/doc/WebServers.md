# Web servers: backup over SFTP, FTPS or FTP

The inventory source **Web server** backs up the files of a web space that a hoster runs, or of any server with SFTP or FTP.
Nothing is installed there: the backup server signs in and fetches the files. On a server of your own, where you have root,
the [agent for Linux](LinuxAgent.md) is faster and keeps owners.

## Adding one

**Inventory, Web server, Add web server** asks for the protocol, the host, the account and its password. For SFTP an SSH
private key without a passphrase can take the password's place. Nothing is stored that the server could not sign in to.

| Protocol | Port | |
|---|---|---|
| SFTP | 22 | Over SSH. The first choice |
| FTPS | 21 | FTP with explicit TLS (`AUTH TLS`). Implicit TLS on port 990 is not supported |
| FTP | 21 | Password and files travel unencrypted. For servers that offer nothing else |

- For SFTP the console shows the server's SSH host key, and for FTPS a certificate no public authority vouches for: compare
  the fingerprint with the hoster's and confirm it. When the server later shows another one, it gets no password, the backup
  fails, and the inventory says why. Edit the web server to confirm the new one.
- FTP uses passive mode: the hoster's firewall has to let its passive ports in, as for any FTP client.
- Password and key are stored encrypted with the credential key and are never given out. An edit that leads to another host,
  port or account asks for them again.
- In the cloud edition the web server has to be on the internet: an instance reaches no private network.

## What is backed up

A job names folders of the web space, such as `/httpdocs`, as the account sees them. Files come with their time and, where the
server tells them, their rights; symbolic links are kept. An incremental backup fetches files whose size or time changed. Many
FTP servers give the time of older files by the day alone, so a file is fetched once more some months after it changed.

**Databases are not files of the web space.** For WordPress, Joomla, shops and the like let the site or the hoster write a dump
of the database into a folder the job backs up.

A connection that breaks is made again, and a file goes on where it stopped.

## Restoring

Files go back to their places or below a folder, to the same web server, another one, or a Linux machine. Each is uploaded
under another name, read back, compared by SHA-256 and then renamed. FTP cannot make symbolic links: these are listed as
failed.

## API

| Request | Right | |
|---|---|---|
| `POST /api/v1/websites` | `inventory.create` | Add one: `name`, `protocol`, `host`, `port`, `username`, `password` or `private_key`, `fingerprint`. `409 website_unknown_identity` names the `fingerprint` to confirm |
| `PUT /api/v1/websites/{id}` | `inventory.edit` | Change it |
| `POST /api/v1/websites/{id}/check` | `inventory.test` | Sign in, and note how it went |
| `POST /api/v1/websites/{id}/folders` | `inventory.view` | The folders in `path` |

`GET /api/v1/agents` lists web servers with the machines (`platform` is `web`), `DELETE /api/v1/agents/{id}` removes one, and
file-backup jobs take its ID among `agent_ids`.
