#!/usr/bin/env python3
# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Fail if any test is skipped in every CI job that collected it.

    python3 -I scripts/check_skips.py --expect 9 outcomes/*/outcomes.json

Each CI test job runs `pytest --outcome-log=outcomes.json` (see tests/conftest.py),
which writes {nodeid: {"ran": bool, "reason": str}}. A test may skip on one
platform (for example a POSIX-only check on Windows) as long as it runs somewhere
else. A test that is skipped in every log never runs at all, so this script lists
it with its skip reasons and exits 1. Exit 2 means the logs can't be trusted: none were
given, one is missing or unreadable, or there are not exactly --expect of them (a job that
died before writing its log would otherwise shrink the audit without anyone noticing).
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
        if not isinstance(data, dict) or not data:
            raise ValueError(f"{path}: expected a non-empty JSON object")
        for tid, entry in data.items():
            did_run = bool(entry.get("ran")) if isinstance(entry, dict) else False
            ran[str(tid)].append(did_run)
            if not did_run and isinstance(entry, dict):
                reasons[str(tid)].add(str(entry.get("reason") or "").strip())
    return ran, reasons


def never_ran(ran: dict[str, list[bool]]) -> list[str]:
    return sorted(tid for tid, flags in ran.items() if not any(flags))


def main(argv: list[str]) -> int:
    expect: int | None = None
    args = list(argv)
    if args[:1] == ["--expect"]:
        if len(args) < 2 or not args[1].isdigit():
            print("check_skips: --expect needs a whole number", file=sys.stderr)
            return 2
        expect, args = int(args[1]), args[2:]
    paths = [Path(a) for a in args]
    missing_files = [p for p in paths if not p.is_file()]
    if missing_files:
        print(f"check_skips: missing outcome logs: {', '.join(map(str, missing_files))}", file=sys.stderr)
        return 2
    if not paths:
        print("check_skips: no outcome logs found", file=sys.stderr)
        return 2
    if expect is not None and len(paths) != expect:
        print(f"check_skips: expected {expect} outcome logs, got {len(paths)}", file=sys.stderr)
        return 2
    try:
        ran, reasons = collect(paths)
    except (OSError, ValueError) as exc:  # json.JSONDecodeError is a ValueError
        print(f"check_skips: unreadable outcome log: {exc}", file=sys.stderr)
        return 2
    missing = never_ran(ran)
    print(f"check_skips: {len(paths)} logs, {len(ran)} tests, {len(missing)} never ran")
    for tid in missing:
        why = "; ".join(sorted(r for r in reasons[tid] if r)) or "no reason given"
        print(f"  never ran: {tid} ({why})")
    return 1 if missing else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
