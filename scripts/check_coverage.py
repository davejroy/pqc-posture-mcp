#!/usr/bin/env python3
# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Enforce separate statement and branch coverage floors from coverage.py JSON."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate coverage key: {key}")
        result[key] = value
    return result


def _count(totals: dict[str, Any], key: str) -> int:
    value = totals.get(key)
    if type(value) is not int or value < 0:
        raise ValueError(f"totals.{key} must be a non-negative integer")
    return value


def coverage_percent(totals: dict[str, Any], covered_key: str, total_key: str) -> tuple[int, int]:
    covered = _count(totals, covered_key)
    total = _count(totals, total_key)
    if total <= 0 or covered > total:
        raise ValueError(f"invalid coverage counts for {covered_key}/{total_key}")
    return covered, total


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    parser.add_argument("--min-lines", type=int, required=True)
    parser.add_argument("--min-branches", type=int, required=True)
    args = parser.parse_args(argv)
    if not 0 <= args.min_lines <= 100 or not 0 <= args.min_branches <= 100:
        print("check_coverage: thresholds must be between 0 and 100", file=sys.stderr)
        return 2
    try:
        report = json.loads(args.report.read_text(encoding="utf-8"), object_pairs_hook=_unique_object)
        if not isinstance(report, dict) or not isinstance(report.get("totals"), dict):
            raise ValueError("expected coverage.py JSON with a totals object")
        totals = report["totals"]
        lines = coverage_percent(totals, "covered_lines", "num_statements")
        branches = coverage_percent(totals, "covered_branches", "num_branches")
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError) as exc:
        print(f"check_coverage: invalid report: {exc}", file=sys.stderr)
        return 2
    print(f"check_coverage: lines {lines[0]}/{lines[1]} ({100 * lines[0] / lines[1]:.2f}%), "
          f"branches {branches[0]}/{branches[1]} ({100 * branches[0] / branches[1]:.2f}%)")
    failures = []
    if lines[0] * 100 < args.min_lines * lines[1]:
        failures.append(f"statement coverage below {args.min_lines}%")
    if branches[0] * 100 < args.min_branches * branches[1]:
        failures.append(f"branch coverage below {args.min_branches}%")
    if failures:
        for failure in failures:
            print(f"check_coverage: FAIL: {failure}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))