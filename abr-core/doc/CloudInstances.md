# Instances of the cloud edition

In the cloud edition every customer has an instance of this server: its own process, database, key, account and network,
in a container on a machine that holds many of them. A load balancer in front sends each customer's address to the
machine that runs the instance. The appliance is the same server without any of this, and `ABR_EDITION=appliance` is
the default.

An operator makes the instances with `sys-protect-instance`, by hand or through the provider's portal, which is not part
of this repository.

## What is different in an instance

| Setting | Effect |
| --- | --- |
| `ABR_EDITION=cloud` | No Initial Repo and no repositories in folders of the server (`422 not_in_cloud`): backups go to S3 or to an SMB share the server mounts. The HTTPS certificate cannot be changed in the console (`409 certificate_managed_by_provider`). `GET /api/v1/system/version` and `/system/info` say `edition`. |
| `ABR_PUBLIC_URL` | The customer's address, like `https://customer.cloud.example.com`. Agents are installed with it and are told no other. Required. |
| `ABR_TRUSTED_PROXIES` | The load balancers. Only their `X-Forwarded-For` is believed, for the limits on failed sign-ins and the audit log. |
| `ABR_TLS_PUBLIC_CERT_FILE` | The certificate the load balancer presents, without its key. Agents pin it, and the instance signs it for them when it changes. |
| `ABR_PORTAL_PUBLIC_KEY` | The Ed25519 public key of the provider's portal, 32 bytes in base64. Its users then sign in from the portal, and no first administrator is made without `--admin-file`. |

A server that is told another edition than these two, or an instance without its public address, does not start.

**Agents have to know the customer's address, never a machine's.** Give every customer a name such as
`customer.cloud.example.com`, and point it at the load balancer. An instance can then move to another machine without a
change on any agent.

## Prepare a machine

Debian 13 with [Docker Engine](https://docs.docker.com/engine/install/debian/), and a MongoDB that the machine reaches.

```bash
git clone https://github.com/syslink-it-systems/sys-protect-appliance.git
cd sys-protect-appliance
abr-core/packaging/cloud/install-host.sh
wget https://github.com/syslink-it-systems/sys-protect-appliance/releases/latest/download/sys-protect-server_amd64.deb
sys-protect-instance build-image sys-protect-server_amd64.deb sys-protect:VERSION
```

The release has to be one that knows `ABR_EDITION`. An older one ignores it and runs as an appliance.

Two files in `/etc/sys-protect-cloud` hold for all instances:

- `allowed`: what instances may reach in private networks, one `ADDRESS:PORT` a line. The database servers have to be in
  it, and the name servers when they have private addresses.
- `public/public.crt`: the load balancer's certificate, when it ends the HTTPS connections. It has to be there before
  the first instance is made. To renew it, put the new one here first and then into the load balancer.

## Make an instance

Each instance needs a database and an account that can use only that one:

```javascript
db.getSiblingDB("customer1").createUser({
  user: "customer1", pwd: passwordPrompt(), roles: [{ role: "readWrite", db: "customer1" }]
})
```

```bash
sys-protect-instance create customer1 --image sys-protect:VERSION \
  --url https://customer1.cloud.example.com --listen 10.0.0.11:9501 --proxies 10.0.0.5 \
  --mongodb-uri-file -
```

It reads the database's address from the standard input, like `mongodb://customer1:PASSWORD@10.0.0.20:27017/customer1`,
and prints the first administrator's password once. `--listen` is an address of the machine in the provider's network.
Only the load balancer should reach that port.

`sys-protect-instance` without a command lists the others. `remove` deletes nothing: it sets the instance's folders and
settings aside in `/var/lib/sys-protect-cloud/.removed`.
An instance made with the database of an earlier one keeps that one's users and passwords. The passwords it stored for
storage and hypervisors need the earlier instance's key too, from its `data` folder.

## Bring an instance to another machine

An instance is its database and a few files: `data/credentials.key`, `data/catalog-identity.json` and `tls/` in
`/var/lib/sys-protect-cloud/NAME`. With a copy of them and a database that both machines reach,
`sys-protect-instance create NAME --files FOLDER ...` makes the same instance on another machine, also when the first one
is gone. Whoever has the copy and the database can read the customer's passwords, so encrypt it.

**Never run an instance on two machines at once.** Both would run the customer's jobs and write into the same database.

## Sign-in from the provider's portal

With `--portal-key KEY`, `create` makes no first password. The portal opens the console at `/portal-sign-in#ticket=TICKET`,
and the console exchanges the ticket for a session with `POST /api/v1/auth/portal`. A ticket is
`BASE64URL(CLAIMS).BASE64URL(SIGNATURE)`, with an Ed25519 signature over `sys-protect-portal-sign-in:v1`, a line feed and
the claims, a JSON object: `aud` (the instance's `ABR_PUBLIC_URL`), `sub` (the portal's ID of the user), `email`, `name`,
`iat` and `exp` (at most 60 seconds apart) and `jti`. It works once.

The first ticket of a person makes a user here, `portal.` and their e-mail address, as an Administrator without a
password. The console and `GET /users` do not list these users, and nobody in the instance can change, disable or delete
them: who may open a console is decided in the portal. The customer finds their sign-ins and what they did in the audit
log. They do not count as an administrator either, so the customer's own last one can be neither deleted nor demoted.

`--admin-file FILE` makes the customer's first administrator with the instance. The file has two lines, the name and the
hash of the password as the server keeps it (`pbkdf2_sha256$ITERATIONS$SALT$KEY`, salt and key in base64). They become
`ABR_BOOTSTRAP_ADMIN_USER` and `ABR_BOOTSTRAP_ADMIN_PASSWORD_HASH`, which count while the instance has no users.

## What a customer uses, and limits

Every minute an instance writes what it uses into `/var/lib/sys-protect-cloud/NAME/data/provider-usage.json`: the VMs
(`vms`), workstations and servers with the agent (`workstations`, `servers`, and `computers`, the two together) and web
servers (`websites`) its jobs back up, each counted once, the bytes its backups hold
(`storage_bytes`), its jobs, how many of them failed in their last run (`failed`, `failed_jobs`) or ended with warnings
(`warned`), the end of the last run and how many sessions are running (`running`). An instance writes the file itself, so
whoever controls an instance can write other figures into it.

`sys-protect-instance limits NAME --vms 10 --workstations 25 --servers 5 --websites 3 --storage-bytes 2000000000000` sets
the customer's limits, and what is left out has none. `--computers` limits workstations and servers together. They hold at once, without a restart. Over a limit no further machine can be added to a job
(`409 provider_limit_reached`); the backups there are go on. File backups made before 26.12.15 count towards the storage
only from the next run of their machine, and then with the backups made from that release on.

`sys-protect-instance update` restarts a running instance, which ends what runs in it: wait until `running` is 0.

## The load balancer

An example for HAProxy. It has to replace `X-Forwarded-For`, keep `Host`, and let WebSockets stay open, because the
agents keep one open all the time:

```
defaults
    mode http
    timeout connect 5s
    timeout client  10m
    timeout server  10m
    timeout tunnel  1h

frontend https
    bind :443 ssl crt /etc/haproxy/cloud.pem alpn http/1.1
    http-request set-header X-Forwarded-For %[src]
    http-request set-header X-Forwarded-Proto https
    use_backend customer1 if { hdr(host),host_only -i customer1.cloud.example.com }

backend customer1
    server cloud01 10.0.0.11:9501 ssl verify required ca-file /etc/haproxy/instances/customer1.crt verifyhost localhost
```

`customer1.crt` is a copy of the instance's own certificate, `/var/lib/sys-protect-cloud/customer1/tls/server.crt`. It
names `localhost`, so the copy is what tells one instance from another. The instance makes a new one 30 days before the
old one expires after 397 days, and whenever its container gets another address. Copy it again then: until that is done,
HAProxy answers `503` for this customer.

## How instances are kept apart

- **Process:** an account of its own without any capability, a read-only system, and limits for memory, processors and
  processes. File-level restore needs about 1 GB for each open session, so 2 GB is the least that is useful.
- **Database:** an account that reaches only the instance's own database.
- **Network:** a network of its own. Private, link-local and reserved addresses are closed, the machine itself and the
  other instances among them, except what `allowed` names. Public addresses are open, for S3. Instances have no IPv6.
- **Agents:** the ports that lead into a customer's network through an agent are open inside that instance alone.
- **SMB shares:** mounting needs root, so a broker on the machine does it, one for each instance. It takes requests only
  from that instance's account, mounts only below that instance's folder, and connects from inside its network.

All instances share the machine's kernel. Keep the machine's updates current, and run nothing else on it.

## Back up the instances

An instance is its database, `/var/lib/sys-protect-cloud/NAME/data` with the key of the stored passwords, and
`/etc/sys-protect-cloud/instances/NAME`. Keep the key apart from the database: together they open the customer's network
and storage.

## Not tested yet

The units under systemd, a mount of a real SMB share, a Windows agent through a load balancer, and file-level restore
with hardware virtualization.
