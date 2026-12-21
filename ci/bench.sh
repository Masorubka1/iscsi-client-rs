#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2012-2025 Andrei Maltsev
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ ${1:-} != --start-ci ]]; then
  cargo bench --locked --bench io --no-run
else
  : "${GITHUB_ENV:?}" "${GITHUB_OUTPUT:?}"
fi
image=$(docker build -q docker/tgt)
cpu_args=()
if [[ -n ${BENCH_CPUS:-} ]]; then cpu_args=(--cpuset-cpus "$BENCH_CPUS"); fi
container=$(docker run "${cpu_args[@]}" --rm -d -p 127.0.0.1::3260 -e TGT_SIZE_MB=128 \
  -e TGT_IQN=iqn.2025-08.example:benchmark -e TGT_BLOCKSIZE=4096 "$image")
trap 'docker stop "$container" >/dev/null || true' EXIT
for attempt in {1..60}; do
  if docker logs "$container" 2>&1 | grep -q 'ready on port'; then
    address=$(docker port "$container" 3260/tcp)
    [[ "$address" == 127.0.0.1:* ]]
    if [[ ${1:-} == --start-ci ]]; then
      echo "ISCSI_BENCH_DISPOSABLE_PORT=${address##*:}" >> "$GITHUB_ENV"
      echo "container=$container" >> "$GITHUB_OUTPUT"
      trap - EXIT
    else
      ISCSI_BENCH_PROFILE=tgt-plain ISCSI_BENCH_DISPOSABLE_PORT="${address##*:}" cargo bench --locked --bench io
    fi
    exit 0
  fi
  sleep 1
done
docker logs "$container"
exit 1
