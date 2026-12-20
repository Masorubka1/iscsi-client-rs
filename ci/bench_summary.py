# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2012-2025 Andrei Maltsev

"""Render comparable benchmark samples from downloaded Actions artifacts."""

import csv
import os
from pathlib import Path

PROFILES = ("tgt-plain", "lio-plain", "lio-crc", "lio-erl1", "truenas-plain")
METRICS = {"iops": "IOPS", "mib_s": "MiB/s", "p50_us": "p50 (µs)", "p99_us": "p99 (µs)"}


def load(directory):
    samples = {}
    for path in Path(directory).rglob("iscsi-bench.csv"):
        with path.open(newline="") as stream:
            reader = csv.DictReader(stream)
            if "profile" not in (reader.fieldnames or ()):
                continue  # Older TGT runs used a different workload.
            for row in reader:
                key = (row["operation"], int(row["bytes"]), int(row["queue_depth"]), row["profile"])
                if key in samples:
                    raise ValueError(f"Duplicate measurement in {path}: {key}")
                samples[key] = row
    return samples


def cell(row, base, metric):
    if not row:
        return "—"
    value = float(row[metric])
    result = f"{value:,.2f}"
    if base and all(row[k] == base[k] for k in ("block_bytes", "operations")):
        previous = float(base[metric])
        if previous > 0:
            result += f" ({(value / previous - 1) * 100:+.1f}%)"
    return result


def render(current, baseline, link):
    print("## iSCSI benchmark")
    if not current:
        print("No benchmark results available.")
        return
    if baseline:
        print(f"Changes vs {link}. Percentages require matching block size and operation count.")
    else:
        print("No compatible main baseline available. Showing absolute values.")
    print("Higher IOPS and MiB/s are better. Lower latency is better. — means missing data.\n")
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
