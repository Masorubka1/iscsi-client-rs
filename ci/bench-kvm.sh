#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2012-2025 Andrei Maltsev
set -euo pipefail

# Recheck after image setup and before each QEMU launch, including the
# second boot of TrueNAS. Limit device access to this runner account.
[[ ${RUNNER_ENVIRONMENT:-} == github-hosted && ${ISCSI_BENCH_TAP:-} == 1 ]]
sudo udevadm settle
sudo setfacl -m "u:$(id -un):rw" /dev/kvm /dev/vhost-net
python3 - <<'PY'
import os
for device in ("/dev/kvm", "/dev/vhost-net"):
    os.close(os.open(device, os.O_RDWR))
PY
