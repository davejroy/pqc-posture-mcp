#!/usr/bin/env python3
# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Fail closed unless every expected CI job supplies a valid test outcome log."""

from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _read_log(path: Path) -> tuple[str, dict[str, dict[str, Any]]]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_unique_object)
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError) as exc:
        raise ValueError(f"{path}: unreadable outcome log: {exc}") from exc
    if not isinstance(data, dict) or set(data) != {"schema_version", "job_id", "outcomes"}:
        raise ValueError(f"{path}: expected schema_version, job_id and outcomes")
    if type(data["schema_version"]) is not int or data["schema_version"] != 1:
        raise ValueError(f"{path}: unsupported outcome schema version")
    job_id = data["job_id"]
    if not isinstance(job_id, str) or not job_id.strip():
        raise ValueError(f"{path}: job_id must be a non-empty string")
    outcomes = data["outcomes"]
    if not isinstance(outcomes, dict) or not outcomes:
        raise ValueError(f"{path}: outcomes must be a non-empty object")
    for nodeid, entry in outcomes.items():
        if not isinstance(nodeid, str) or not nodeid.strip():
            raise ValueError(f"{path}: outcome IDs must be non-empty strings")
        if not isinstance(entry, dict) or set(entry) != {"ran", "reason"}:
            raise ValueError(f"{path}: {nodeid}: expected ran and reason fields")
        if type(entry["ran"]) is not bool:
            raise ValueError(f"{path}: {nodeid}: ran must be a JSON boolean")
        if not isinstance(entry["reason"], str):
            raise ValueError(f"{path}: {nodeid}: reason must be a string")
        if entry["ran"] and entry["reason"]:
            raise ValueError(f"{path}: {nodeid}: a ran outcome cannot have a skip reason")
    return job_id, outcomes


def collect(paths: list[Path], expected_jobs: list[str]) -> tuple[dict[str, list[bool]], dict[str, set[str]]]:
    """Validate the complete job set and return per-node execution flags and skip reasons."""
    if not expected_jobs or any(not job.strip() for job in expected_jobs):
        raise ValueError("expected job identities must be non-empty")
    if len(set(expected_jobs)) != len(expected_jobs):
        raise ValueError("expected job identities contain duplicates")
    if len(paths) != len(set(path.resolve() for path in paths)):
        raise ValueError("duplicate outcome log paths")
    logs: dict[str, dict[str, dict[str, Any]]] = {}
    for path in paths:
        job_id, outcomes = _read_log(path)
        if job_id in logs:
            raise ValueError(f"duplicate outcome job identity: {job_id}")
        logs[job_id] = outcomes
    missing = sorted(set(expected_jobs) - set(logs))
    unexpected = sorted(set(logs) - set(expected_jobs))
    if missing or unexpected:
        raise ValueError(f"job identity mismatch: missing={missing}, unexpected={unexpected}")
    ran: dict[str, list[bool]] = defaultdict(list)
    reasons: dict[str, set[str]] = defaultdict(set)
    for outcomes in logs.values():
        for nodeid, entry in outcomes.items():
            did_run = entry["ran"]
            ran[nodeid].append(did_run)
            if not did_run:
                reasons[nodeid].add(entry["reason"].strip())
    return ran, reasons


def never_ran(ran: dict[str, list[bool]]) -> list[str]:
    executed_nodes = {
        nodeid for nodeid, flags in ran.items()
        if "::" in nodeid and any(flags)
    }
    missing = []
    for nodeid, flags in ran.items():
        if any(flags):
            continue
        # A module-level collection skip is satisfied by collected test nodes
        # from that module running in another expected job. Individual nodes
        # remain separately audited, so one passing child cannot hide another
        # child that never ran.
        if "::" not in nodeid and any(child.startswith(f"{nodeid}::") for child in executed_nodes):
            continue
        missing.append(nodeid)
    return sorted(missing)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--expect-job", action="append", required=True, dest="expected_jobs")
    parser.add_argument("paths", nargs="*")
    args = parser.parse_args(argv)
    paths = [Path(path) for path in args.paths]
    try:
        ran, reasons = collect(paths, args.expected_jobs)
    except (OSError, ValueError) as exc:
        print(f"check_skips: invalid evidence: {exc}", file=sys.stderr)
        return 2
    missing = never_ran(ran)
    print(f"check_skips: {len(paths)} jobs, {len(ran)} test IDs, {len(missing)} never ran")
    for nodeid in missing:
        why = "; ".join(sorted(reason for reason in reasons[nodeid] if reason)) or "no reason given"
        print(f"  never ran: {nodeid} ({why})")
    return 1 if missing else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
