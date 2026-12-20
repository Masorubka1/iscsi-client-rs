#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2012-2025 Andrei Maltsev
set -euo pipefail

# Never infer a disk from /dev/sd* enumeration. Only use a fresh CI session.
[[ ${RUNNER_ENVIRONMENT:-} == github-hosted && ${ISCSI_BENCH_FULL:-} == 1 ]]
profile=$ISCSI_BENCH_PROFILE
iqn=iqn.2025-08.com.example:disk0
portal=192.0.2.2:3260
lun=1
case "$profile" in
  tgt-plain)
    [[ $ISCSI_BENCH_DISPOSABLE_PORT =~ ^[0-9]+$ ]]
    portal="127.0.0.1:$ISCSI_BENCH_DISPOSABLE_PORT"
    iqn=iqn.2025-08.example:benchmark ;;
  lio-plain|truenas-plain)
    [[ ${ISCSI_BENCH_TAP:-} == 1 ]]
    ip route get 192.0.2.2 | grep -qw iscsi-bench0
    if [[ $profile == truenas-plain ]]; then lun=0; fi ;;
  *) exit 2 ;;
esac
sudo modprobe iscsi_tcp
sudo systemctl start iscsid
node=(sudo iscsiadm -m node -T "$iqn" -p "$portal")
disk="/dev/disk/by-path/ip-$portal-iscsi-$iqn-lun-$lun"
[[ ! -e $disk && ! -L $disk ]]
if "${node[@]}" >/dev/null 2>&1; then exit 1; fi
"${node[@]}" --op new
trap '"${node[@]}" --logout || true; "${node[@]}" --op delete || true' EXIT
"${node[@]}" --login
for attempt in {1..30}; do
    if [[ -b $disk ]]; then break; fi
    sleep 1
done
sudo udevadm settle
[[ -b $disk ]]
dev=$(readlink -f "$disk")
[[ $(lsblk -dnro TYPE "$dev") == disk ]]
[[ $(lsblk -nro NAME "$dev" | wc -l) == 1 ]]
[[ -z $(lsblk -dnro MOUNTPOINT "$dev") ]]
[[ $(readlink -f "/sys/class/block/${dev##*/}/device") == */session*/target*/*:"$lun" ]]
block=$(sudo blockdev --getss "$dev")
[[ $block == 512 || $block == 4096 ]]
[[ $(sudo blockdev --getsize64 "$dev") -ge 67108864 ]]
mkdir -p target
results=$(mktemp)
case "${ISCSI_BENCH_BYTES:-all}" in
  all) sizes=(4096 65536 262144) ;;
  4096|65536|262144) sizes=("$ISCSI_BENCH_BYTES") ;;
  *) exit 2 ;;
esac
runtime=180
for bs in "${sizes[@]}"; do
  for depth in 1 8 32; do
    for op in write read; do
      for trial in 1 2 3; do
        ramp=0
        if [[ $trial == 1 ]]; then ramp=5; fi
        echo "fio $profile $op $bs bytes QD $depth trial $trial/3"
        sudo taskset -c "${BENCH_CPUS:?}" fio --name=baseline --filename="$dev" --allow_file_create=0 \
          --ioengine=libaio --direct=1 --size=64M --time_based --runtime="$runtime" \
          --ramp_time="$ramp" --rw="$op" --bs="$bs" --iodepth="$depth" \
          --percentile_list=50:99 --lat_percentiles=1 --output-format=json |
          jq -er --arg profile "$profile" --arg op "$op" --arg block "$block" \
            --arg bs "$bs" --arg depth "$depth" --arg trial "$trial" --arg runtime "$runtime" '
            .jobs[0] | select(.error == 0) | .[$op] | select(.total_ios > 0) |
            [$profile,$block,("fio_"+$op),$bs,$depth,.total_ios,.iops,
             (.bw_bytes/1048576),(.lat_ns.percentile["50.000000"]/1000),
             (.lat_ns.percentile["99.000000"]/1000),"","","full",$trial,
             (.runtime/1000),$runtime] | @csv' | tee -a "$results"
      done
    done
  done
done
cat "$results" >> target/iscsi-bench.csv
