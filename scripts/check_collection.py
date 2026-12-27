#!/usr/bin/env python3
# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Validate exact test collection inventory and run-bound job manifests.

This control is intentionally not wired into hosted CI until a trusted,
reviewed inventory exists for every supported platform/capability job.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

_SHA1 = re.compile(r"^[0-9a-f]{40}$")
_SHA512 = re.compile(r"^[0-9a-f]{128}$")


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _load_json(path: Path, label: str) -> tuple[bytes, Any]:
    try:
        raw = path.read_bytes()
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)
        return raw, value
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError) as exc:
        raise ValueError(f"{label} {path}: malformed or unreadable JSON: {exc}") from exc


def _exact_keys(value: Any, keys: set[str], label: str) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != keys:
        actual = sorted(value) if isinstance(value, dict) else type(value).__name__
        raise ValueError(f"{label}: expected keys {sorted(keys)}, got {actual}")
    return value


def _string_list(value: Any, label: str, *, allow_empty: bool = True) -> list[str]:
    if not isinstance(value, list) or (not allow_empty and not value):
        raise ValueError(f"{label}: expected {'non-empty ' if not allow_empty else ''}array of strings")
    if any(not isinstance(item, str) or not item.strip() for item in value):
        raise ValueError(f"{label}: entries must be non-empty strings")
    if len(value) != len(set(value)):
        raise ValueError(f"{label}: duplicate entries")
    return value


def _sha(value: Any, label: str) -> str:
    if not isinstance(value, str) or not _SHA1.fullmatch(value):
        raise ValueError(f"{label}: expected a lowercase 40-character commit SHA")
    return value


def _load_inventory(path: Path) -> tuple[dict[str, Any], str]:
    raw, inventory = _load_json(path, "inventory")
    inventory = _exact_keys(inventory, {"schema_version", "expected_test_ids", "jobs"}, "inventory")
    if type(inventory["schema_version"]) is not int or inventory["schema_version"] != 1:
        raise ValueError("inventory: unsupported schema_version")
    expected_ids = set(_string_list(inventory["expected_test_ids"], "inventory.expected_test_ids", allow_empty=False))
    jobs = inventory["jobs"]
    if not isinstance(jobs, dict) or not jobs:
        raise ValueError("inventory.jobs: expected non-empty object")

    collected_union: set[str] = set()
    for job_id, job in jobs.items():
        if not isinstance(job_id, str) or not job_id.strip():
            raise ValueError("inventory.jobs: job identities must be non-empty strings")
        job = _exact_keys(job, {"collected_test_ids", "excluded_test_ids", "module_skip_ids"}, f"inventory job {job_id}")
        collected = set(_string_list(job["collected_test_ids"], f"{job_id}.collected_test_ids"))
        excluded = job["excluded_test_ids"]
        if not isinstance(excluded, dict):
            raise ValueError(f"{job_id}.excluded_test_ids: expected object of test ID to reason")
        for nodeid, reason in excluded.items():
            if not isinstance(nodeid, str) or not nodeid.strip() or not isinstance(reason, str) or not reason.strip():
                raise ValueError(f"{job_id}.excluded_test_ids: IDs and reasons must be non-empty strings")
        excluded_ids = set(excluded)
        if collected & excluded_ids:
            raise ValueError(f"{job_id}: a test ID cannot be both collected and excluded")
        if collected | excluded_ids != expected_ids:
            raise ValueError(f"{job_id}: collected and explicitly excluded IDs must partition the inventory")
        collected_union.update(collected)

        module_skips = _string_list(job["module_skip_ids"], f"{job_id}.module_skip_ids")
        for module_id in module_skips:
            if "::" in module_id:
                raise ValueError(f"{job_id}.module_skip_ids: expected module paths, got {module_id}")
            children = {nodeid for nodeid in expected_ids if nodeid.startswith(f"{module_id}::")}
            if not children or not children <= excluded_ids:
                raise ValueError(f"{job_id}: module skip {module_id} must exclude all inventoried child tests")

    if collected_union != expected_ids:
        absent = sorted(expected_ids - collected_union)
        raise ValueError(f"inventory: tests absent from every expected job: {absent}")
    return inventory, hashlib.sha512(raw).hexdigest()


def _manifest_path(spec: str) -> tuple[str, Path]:
    if "=" not in spec:
        raise ValueError(f"manifest argument must be JOB_ID=PATH: {spec}")
    job_id, path = spec.split("=", 1)
    if not job_id.strip() or not path.strip():
        raise ValueError("manifest argument requires non-empty job ID and path")
    return job_id, Path(path)


def validate(
    inventory_path: Path,
    manifest_specs: list[str],
    *,
    run_id: str,
    run_attempt: int,
    workflow_ref: str,
    event_sha: str,
    head_sha: str,
) -> tuple[int, int]:
    inventory, inventory_sha = _load_inventory(inventory_path)
    expected_jobs = set(inventory["jobs"])
    if not run_id.strip() or not workflow_ref.strip():
        raise ValueError("run_id and workflow_ref must be non-empty")
    if type(run_attempt) is not int or run_attempt < 1:
        raise ValueError("run_attempt must be a positive integer")
    event_sha = _sha(event_sha, "event_sha")
    head_sha = _sha(head_sha, "head_sha")

    assigned: dict[str, Path] = {}
    used_paths: set[Path] = set()
    for spec in manifest_specs:
        job_id, path = _manifest_path(spec)
        resolved = path.resolve()
        if job_id in assigned:
            raise ValueError(f"duplicate manifest job identity: {job_id}")
        if resolved in used_paths:
            raise ValueError(f"duplicate manifest path: {path}")
        assigned[job_id] = path
        used_paths.add(resolved)
    missing = sorted(expected_jobs - set(assigned))
    unexpected = sorted(set(assigned) - expected_jobs)
    if missing or unexpected:
        raise ValueError(f"manifest job set mismatch: missing={missing}, unexpected={unexpected}")

    ran_by_test: dict[str, bool] = {nodeid: False for nodeid in inventory["expected_test_ids"]}
    for expected_job, path in assigned.items():
        _, manifest = _load_json(path, "manifest")
        manifest = _exact_keys(manifest, {
            "schema_version", "run_id", "run_attempt", "workflow_ref", "event_sha", "head_sha",
            "job_id", "inventory_sha512", "collected_test_ids", "module_skip_ids",
            "deselected_test_ids", "outcomes",
        }, f"manifest {path}")
        if type(manifest["schema_version"]) is not int or manifest["schema_version"] != 1:
            raise ValueError(f"manifest {path}: unsupported schema_version")
        if type(manifest["run_attempt"]) is not int or manifest["run_attempt"] < 1:
            raise ValueError(f"manifest {path}: run_attempt must be a positive integer")
        if manifest["job_id"] != expected_job:
            raise ValueError(f"manifest {path}: spoofed job_id {manifest['job_id']!r}, expected {expected_job!r}")
        identity = {
            "run_id": run_id,
            "run_attempt": run_attempt,
            "workflow_ref": workflow_ref,
            "event_sha": event_sha,
            "head_sha": head_sha,
            "inventory_sha512": inventory_sha,
        }
        for field, expected_value in identity.items():
            if manifest[field] != expected_value:
                raise ValueError(f"manifest {path}: stale or mismatched {field}")

        job_inventory = inventory["jobs"][expected_job]
        collected = _string_list(manifest["collected_test_ids"], f"{path}.collected_test_ids")
        if set(collected) != set(job_inventory["collected_test_ids"]):
            raise ValueError(f"manifest {path}: collected test IDs do not match the reviewed inventory")
        module_skips = _string_list(manifest["module_skip_ids"], f"{path}.module_skip_ids")
        if set(module_skips) != set(job_inventory["module_skip_ids"]):
            raise ValueError(f"manifest {path}: module skip IDs do not match the reviewed inventory")
        deselected = _string_list(manifest["deselected_test_ids"], f"{path}.deselected_test_ids")
        if deselected:
            raise ValueError(f"manifest {path}: unauthorized test deselection: {sorted(deselected)}")

        expected_outcomes = set(collected) | set(module_skips)
        outcomes = manifest["outcomes"]
        if not isinstance(outcomes, dict) or set(outcomes) != expected_outcomes:
            actual = sorted(outcomes) if isinstance(outcomes, dict) else type(outcomes).__name__
            raise ValueError(f"manifest {path}: outcome IDs mismatch, expected={sorted(expected_outcomes)}, actual={actual}")
        for nodeid, outcome in outcomes.items():
            outcome = _exact_keys(outcome, {"ran", "reason"}, f"{path}:{nodeid}")
            if type(outcome["ran"]) is not bool or not isinstance(outcome["reason"], str):
                raise ValueError(f"manifest {path}:{nodeid}: ran must be boolean and reason must be a string")
            if outcome["ran"] and outcome["reason"]:
                raise ValueError(f"manifest {path}:{nodeid}: executed outcome cannot include a reason")
            if not outcome["ran"] and not outcome["reason"].strip():
                raise ValueError(f"manifest {path}:{nodeid}: non-executed outcome requires a reason")
            if nodeid in module_skips and outcome["ran"]:
                raise ValueError(f"manifest {path}:{nodeid}: module placeholder cannot be marked executed")
            if nodeid in ran_by_test and outcome["ran"]:
                ran_by_test[nodeid] = True

    never_ran = sorted(nodeid for nodeid, did_run in ran_by_test.items() if not did_run)
    if never_ran:
        raise ValueError(f"inventory tests never ran in any expected job: {never_ran}")
    return len(ran_by_test), len(expected_jobs)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory", required=True, type=Path)
    parser.add_argument("--manifest", action="append", required=True, help="expected-job=manifest.json")
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--run-attempt", required=True, type=int)
    parser.add_argument("--workflow-ref", required=True)
    parser.add_argument("--event-sha", required=True)
    parser.add_argument("--head-sha", required=True)
    args = parser.parse_args(argv)
    try:
        test_count, job_count = validate(
            args.inventory, args.manifest, run_id=args.run_id, run_attempt=args.run_attempt,
            workflow_ref=args.workflow_ref, event_sha=args.event_sha, head_sha=args.head_sha,
        )
    except (OSError, ValueError) as exc:
        print(f"check_collection: FAIL: {exc}", file=sys.stderr)
        return 1
    print(f"check_collection: {test_count} inventoried tests ran across {job_count} exact jobs for run {args.run_id}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
