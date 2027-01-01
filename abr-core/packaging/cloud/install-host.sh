#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Prepares a Debian 13 machine for instances of the cloud edition, from this checkout. Docker has to be there already.

set -euo pipefail
umask 022

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SOURCE="$(cd "${HERE}/../.." && pwd)"
APP=/opt/sys-protect-cloud

[[ "${EUID}" -eq 0 ]] || { echo "Run this as root." >&2; exit 1; }
command -v docker >/dev/null || { echo "Install Docker Engine first: https://docs.docker.com/engine/install/debian/" >&2; exit 1; }

apt-get update
apt-get install -y --no-install-recommends cifs-utils iptables python3 util-linux

install -d -m 0755 "${APP}/python/srv/brokers"
install -m 0755 "${HERE}/sys-protect-instance" "${APP}/sys-protect-instance"
install -m 0644 "${HERE}/Dockerfile" "${APP}/Dockerfile"
# The broker that mounts SMB shares runs as root on this machine, and is all of the server that does.
install -m 0644 -t "${APP}/python/srv" "${SOURCE}/python/srv/__init__.py"
install -m 0644 -t "${APP}/python/srv/brokers" "${SOURCE}"/python/srv/brokers/{__init__,broker_core,mounts_broker}.py
ln -sfn "${APP}/sys-protect-instance" /usr/local/sbin/sys-protect-instance
install -d -m 0700 /etc/sys-protect-cloud
echo "Ready. Next: sys-protect-instance build-image sys-protect-server_amd64.deb sys-protect:VERSION"
