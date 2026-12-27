#!/usr/bin/env python3
# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Fail unless every named internal release-readiness job completed successfully."""

from __future__ import annotations

import json
import sys
from typing import Any

EXPECTED_JOBS = {
    "test", "supply-chain", "manifest", "reproducible-build", "live-openssl35",
    "legacy-openssl30", "skip-audit", "docker-build",
}


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Reject duplicate JSON keys instead of silently trusting the last value."""
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print("check_readiness: expected one JSON needs object", file=sys.stderr)
        return 2
    try:
        needs: Any = json.loads(argv[0], object_pairs_hook=_unique_object)
        if not isinstance(needs, dict) or set(needs) != EXPECTED_JOBS:
            actual = sorted(needs) if isinstance(needs, dict) else type(needs).__name__
            raise ValueError(f"required job set mismatch: expected={sorted(EXPECTED_JOBS)}, actual={actual}")
        invalid = [name for name, result in needs.items()
                   if not isinstance(result, dict) or result.get("result") != "success"]
        if invalid:
            raise ValueError(f"required jobs did not succeed: {sorted(invalid)}")
    except (json.JSONDecodeError, ValueError) as exc:
        print(f"check_readiness: FAIL: {exc}", file=sys.stderr)
        return 1
    print(f"check_readiness: all {len(EXPECTED_JOBS)} required jobs succeeded")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
