#!/usr/bin/env python3
# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Fail if any test is skipped in every CI job that collected it.

    python3 -I scripts/check_skips.py junit-*.xml

Each CI test job writes a JUnit XML report. A test may skip on one platform (for
example a POSIX-only check on Windows) as long as it runs somewhere else. A test
that is skipped in every report never runs at all, so this script lists it with
its skip reasons and exits 1. Exit 2 means no usable reports were given.
"""

from __future__ import annotations

import sys
import xml.etree.ElementTree as ET  # noqa: S405 - parses CI's own JUnit output, not untrusted input
from collections import defaultdict
from pathlib import Path


def _test_id(case: ET.Element) -> str:
    return f"{case.get('classname', '')}::{case.get('name', '')}"


def collect(paths: list[Path]) -> tuple[dict[str, list[bool]], dict[str, set[str]]]:
    """Return per-test run flags (True = ran) and the skip reasons seen."""
    ran: dict[str, list[bool]] = defaultdict(list)
    reasons: dict[str, set[str]] = defaultdict(set)
    for path in paths:
        root = ET.parse(path).getroot()  # noqa: S314 - CI's own JUnit output
        for case in root.iter("testcase"):
            tid = _test_id(case)
            skip = case.find("skipped")
            ran[tid].append(skip is None)
            if skip is not None:
                reasons[tid].add((skip.get("message") or "").strip())
    return ran, reasons


def never_ran(ran: dict[str, list[bool]]) -> list[str]:
    return sorted(tid for tid, flags in ran.items() if not any(flags))


def main(argv: list[str]) -> int:
    paths = [Path(a) for a in argv if Path(a).is_file()]
    if not paths:
        print("check_skips: no JUnit reports found", file=sys.stderr)
        return 2
    ran, reasons = collect(paths)
    missing = never_ran(ran)
    print(f"check_skips: {len(paths)} reports, {len(ran)} tests, {len(missing)} never ran")
    for tid in missing:
        why = "; ".join(sorted(r for r in reasons[tid] if r)) or "no reason given"
        print(f"  never ran: {tid} ({why})")
    return 1 if missing else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
