# SPDX-License-Identifier: Apache-2.0
#
# The image of one customer's instance in the cloud edition: the server package on Debian 13, without the services it
# has on an appliance. "sys-protect-instance build-image" builds it. See doc/CloudInstances.md.
FROM debian:trixie-slim

# The kernel is for the small VM that file-level restore reads disks in. The settings, with the first password that the
# package makes on installation, must not be in an image, where every instance would share them.
RUN --mount=type=bind,source=sys-protect-server_amd64.deb,target=/srv/sys-protect-server_amd64.deb \
    apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      /srv/sys-protect-server_amd64.deb linux-image-cloud-amd64 qemu-system-x86 \
 && chmod 0644 /boot/vmlinuz-* \
 && apt-get clean \
 && rm /etc/altastor-backup/server.conf \
 && mkdir -p /etc/sys-protect/public /run/sys-protect /run/altastor-backup-mounts \
      /var/log/altastor-backup /var/cache/altastor-backup

WORKDIR /opt/altastor-backup
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 HOME=/var/lib/altastor-backup \
    ABR_EDITION=cloud ALTASTOR_BACKUP_PORT=8443 ABR_HTTP_REDIRECT_PORT= \
    ABR_MOUNTS_BROKER_SOCKET=/run/sys-protect/mounts.sock
# Any account but root; sys-protect-instance gives each instance one of its own.
USER 65534:65534
EXPOSE 8443
STOPSIGNAL SIGTERM
CMD ["/opt/altastor-backup/.venv/bin/python", "-m", "python.srv.backup_server"]
