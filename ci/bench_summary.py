# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2012-2025 Andrei Maltsev

"""Render comparable benchmark samples from downloaded Actions artifacts."""

import csv
import os
from pathlib import Path
from statistics import median

PROFILES = ("tgt-plain", "lio-plain", "lio-crc", "lio-erl1", "truenas-plain")
METRICS = {
    "iops": "IOPS",
    "mib_s": "MiB/s",
    "p50_us": "p50 (µs)",
    "p99_us": "p99 (µs)",
    "cpu_pct": "Process CPU (%)",
    "allocs_per_op": "Allocations per operation",
}


def load(directory):
    groups = {}
    for path in Path(directory).rglob("iscsi-bench.csv"):
        with path.open(newline="") as stream:
            reader = csv.DictReader(stream)
            if "profile" not in (reader.fieldnames or ()):
                continue  # Older TGT runs used a different workload.
            for row in reader:
                key = (row["operation"], int(row["bytes"]), int(row["queue_depth"]), row["profile"])
                trials = groups.setdefault(key, {})
                trial = int(row.get("trial", 1))
                if trial in trials:
                    raise ValueError(f"Duplicate measurement in {path}: {key}")
                trials[trial] = row
    samples = {}
    for key, trials in groups.items():
        first = trials[1]
        full = first.get("mode") == "full"
        if set(trials) != ({1, 2, 3} if full else {1}):
            raise ValueError(f"Incomplete trials: {key}")
        if any(r.get("trial_seconds") != first.get("trial_seconds") or
               r["block_bytes"] != first["block_bytes"] or r.get("mode") != first.get("mode")
               for r in trials.values()):
            raise ValueError(f"Inconsistent trials: {key}")
        row = first.copy()
        for metric in METRICS:
            if first.get(metric):
                row[metric] = median(float(r[metric]) for r in trials.values())
        samples[key] = row
    return samples


def cell(row, base, metric):
    if not row or row.get(metric) in (None, ""):
        return "—"
    value = float(row[metric])
    result = f"{value:,.2f}"
    fields = ("mode", "block_bytes")
    if row.get("mode") == "full":
        fields += ("trial_seconds",)
    else:
        fields += ("operations",)
    if base and base.get(metric) and all(row.get(k) == base.get(k) for k in fields):
        previous = float(base[metric])
        if previous > 0:
            result += f" ({(value / previous - 1) * 100:+.1f}%)"
    return result


def compare_fio(samples):
    pairs = []
    for (op, size, depth, profile), client in sorted(samples.items()):
        if op not in ("read", "write"):
            continue
        fio = samples.get(("fio_" + op, size, depth, profile))
        if not fio or any(client.get(k) != fio.get(k) for k in ("block_bytes", "trial_seconds", "mode")):
            continue
        reference = float(fio["mib_s"])
        if reference <= 0:
            continue
        rate = float(client["mib_s"])
        pairs.append(
            f"| {profile} | {op.upper()} | {size // 1024} | {depth} | {rate:,.2f} | "
            f"{reference:,.2f} | {(rate / reference - 1) * 100:+.1f}% |"
        )
    if pairs:
        print("### Client vs fio on the same runner\n")
        print("| Target | Operation | KiB | QD | Client MiB/s | fio MiB/s | Client vs fio |")
        print("|---|---|---:|---:|---:|---:|---:|")
        print(*pairs, sep="\n", end="\n\n")


def render(current, baseline, link):
    print("## iSCSI benchmark")
    if not current:
        print("No benchmark results available.")
        return
    mode = next(iter(current.values())).get("mode")
    if mode == "full":
        print("Median of 3 × 180 s after 5 s warmup. READ_VERIFIED checks payloads. FIO uses the kernel initiator.")
    else:
        print("Short smoke test. Timing is indicative only.")
    if any(r.get("mode") == mode and (mode != "full" or r.get("trial_seconds") == "180")
           for r in baseline.values()):
        print(f"Changes vs {link}. Only matching workloads are compared.")
    else:
        print("No compatible main baseline available. Showing absolute values.")
    print("Higher IOPS and MiB/s are better. Lower latency is better. — means missing data.\n")
    compare_fio(current)
    cases = sorted({key[:3] for key in current})
    for metric, title in METRICS.items():
        if metric == "iops":
            print(f"### {title}\n")
        else:
            print(f"<details><summary>{title}</summary>\n")
        print("| Operation | KiB | QD | " + " | ".join(PROFILES) + " |")
        print("|---|---:|---:|" + "---:|" * len(PROFILES))
        for op, size, depth in cases:
            values = []
            for profile in PROFILES:
                key = (op, size, depth, profile)
                values.append(cell(current.get(key), baseline.get(key), metric))
            print(f"| {op.upper()} | {size // 1024} | {depth} | " + " | ".join(values) + " |")
        print()
        if metric != "iops":
            print("</details>\n")


if __name__ == "__main__":
    render(load("current"), load("baseline"), os.environ.get("BASE_LINK", "main"))
