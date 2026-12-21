# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2012-2025 Andrei Maltsev

import io
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from bench_summary import cell, compare_fio, load, render


class SummaryTests(unittest.TestCase):
    def test_comparison(self):
        row = dict(block_bytes="512", operations="256", iops="120", p99_us="90")
        base = dict(row, iops="100", p99_us="100")
        self.assertEqual(cell(row, base, "iops"), "120.00 (+20.0%)")
        self.assertEqual(cell(row, base, "p99_us"), "90.00 (-10.0%)")
        for change in (dict(block_bytes="4096"), dict(operations="64"), dict(iops="0")):
            self.assertEqual(cell(row, {**base, **change}, "iops"), "120.00")

    def test_partial_run_with_legacy_baseline(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "iscsi-bench.csv"
            path.write_text("operation,bytes,iops\nread,4096,9\n")
            baseline = load(tmp)
            self.assertFalse(baseline)
            path.write_text(
                "profile,block_bytes,operation,bytes,queue_depth,operations,iops,mib_s,p50_us,p99_us\n"
                "lio-crc,512,read,4096,8,2048,123,0.48,10,90\n"
            )
            output = io.StringIO()
            with redirect_stdout(output):
                render(load(tmp), baseline, "main")
            self.assertIn("| READ | 4 | 8 | — | — | 123.00 | — | — |", output.getvalue())
            self.assertNotRegex(output.getvalue(), r"[(][+-][0-9.]+%[)]")

    def test_timed_samples(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "iscsi-bench.csv"
            path.write_text(
                "profile,block_bytes,operation,bytes,queue_depth,operations,iops,mode,trial,trial_seconds\n"
                "lio-plain,512,read,4096,8,900,30,full,1,180\n"
                "lio-plain,512,read,4096,8,600,20,full,2,180\n"
                "lio-plain,512,read,4096,8,3000,100,full,3,180\n"
            )
            row = load(tmp)["read", 4096, 8, "lio-plain"]
            base = dict(row, operations="750", iops=25)
            self.assertEqual(cell(row, base, "iops"), "30.00 (+20.0%)")
            self.assertEqual(cell(row, dict(base, mode="smoke"), "iops"), "30.00")
            self.assertEqual(cell(row, dict(base, trial_seconds="30"), "iops"), "30.00")
            del base["trial_seconds"]
            self.assertEqual(cell(row, base, "iops"), "30.00")
            path.write_text(path.read_text().rsplit("lio-plain", 1)[0])
            with self.assertRaises(ValueError):
                load(tmp)

    def test_fio_matches_only_equivalent_workloads(self):
        row = dict(block_bytes="512", mode="full", trial_seconds="180", mib_s=80)
        samples = {
            ("read", 4096, 8, "lio-plain"): row,
            ("read_verified", 4096, 8, "lio-plain"): row,
            ("fio_read", 4096, 8, "lio-plain"): dict(row, mib_s=100),
            ("write", 4096, 8, "lio-plain"): row,
            ("fio_write", 4096, 8, "lio-plain"): dict(row, block_bytes="4096"),
        }
        output = io.StringIO()
        with redirect_stdout(output):
            compare_fio(samples)
        self.assertIn("| lio-plain | READ | 4 | 8 | 80.00 | 100.00 | -20.0% |", output.getvalue())
        self.assertEqual(output.getvalue().count("| lio-plain |"), 1)
