# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2012-2025 Andrei Maltsev

"""Seed libFuzzer from the existing wire fixtures."""
from pathlib import Path

root = Path(__file__).resolve().parent
for name in ("login", "pdu"):
    (root / "corpus" / name).mkdir(parents=True, exist_ok=True)
for path in (root.parent / "tests/unit_tests/fixtures").glob("*/*.hex"):
    frame = bytes.fromhex(path.read_text())
    (root / "corpus/pdu" / path.stem).write_bytes(frame)
    if path.parent.name == "login" and len(frame) > 48:
        (root / "corpus/login" / path.stem).write_bytes(frame[48:])
