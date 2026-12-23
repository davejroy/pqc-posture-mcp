#!/usr/bin/env python3
# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Fail if any test is skipped in every CI job that collected it.

    python3 -I scripts/check_skips.py outcomes/*/outcomes.json

Each CI test job runs `pytest --outcome-log=outcomes.json` (see tests/conftest.py),
which writes {nodeid: {"ran": bool, "reason": str}}. A test may skip on one
platform (for example a POSIX-only check on Windows) as long as it runs somewhere
else. A test that is skipped in every log never runs at all, so this script lists
it with its skip reasons and exits 1. Exit 2 means no usable logs were given.
"""

from __future__ import annotations

import json
import sys
from collections import defaultdict
from pathlib import Path


def collect(paths: list[Path]) -> tuple[dict[str, list[bool]], dict[str, set[str]]]:
    """Return per-test run flags (True = ran) and the skip reasons seen."""
    ran: dict[str, list[bool]] = defaultdict(list)
    reasons: dict[str, set[str]] = defaultdict(set)
    for path in paths:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError(f"{path}: expected a JSON object")
        for tid, entry in data.items():
            did_run = bool(entry.get("ran")) if isinstance(entry, dict) else False
            ran[str(tid)].append(did_run)
            if not did_run and isinstance(entry, dict):
                reasons[str(tid)].add(str(entry.get("reason") or "").strip())
    return ran, reasons


def never_ran(ran: dict[str, list[bool]]) -> list[str]:
    return sorted(tid for tid, flags in ran.items() if not any(flags))


def main(argv: list[str]) -> int:
    paths = [Path(a) for a in argv if Path(a).is_file()]
    if not paths:
        print("check_skips: no outcome logs found", file=sys.stderr)
        return 2
    ran, reasons = collect(paths)
    missing = never_ran(ran)
    print(f"check_skips: {len(paths)} logs, {len(ran)} tests, {len(missing)} never ran")
    for tid in missing:
        why = "; ".join(sorted(r for r in reasons[tid] if r)) or "no reason given"
        print(f"  never ran: {tid} ({why})")
    return 1 if missing else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
