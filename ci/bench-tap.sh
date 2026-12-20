#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2012-2025 Andrei Maltsev
set -euo pipefail

# Only the manual benchmark runs on disposable GitHub-hosted Linux runners.
[[ ${RUNNER_ENVIRONMENT:-} == github-hosted && ${ISCSI_BENCH_FULL:-} == 1 ]]
tap=iscsi-bench0
if [[ $1 == stop ]]; then
    sudo systemctl stop iscsi-bench-dhcp.service || true
    sudo ip tuntap del dev "$tap" mode tap
    exit
fi
sudo modprobe vhost_net
sudo setfacl -m "u:$(id -un):rw" /dev/vhost-net
sudo ip tuntap add dev "$tap" mode tap user "$(id -un)"
sudo ip addr add 192.0.2.1/30 dev "$tap"
sudo ip link set "$tap" up
if [[ $1 == truenas ]]; then
    sudo systemd-run --unit=iscsi-bench-dhcp --collect /usr/sbin/dnsmasq \
        --keep-in-foreground --port=0 --interface="$tap" --bind-interfaces \
        --dhcp-range=192.0.2.2,192.0.2.2,255.255.255.252,5h \
        --dhcp-option=3 --dhcp-option=6 --dhcp-leasefile=/run/iscsi-bench.leases
fi
echo 'ISCSI_BENCH_TAP=1' >> "$GITHUB_ENV"
