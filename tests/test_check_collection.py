# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Fail-closed inventory checks for exact collection and run-bound evidence."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

_SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "check_collection.py"
_SPEC = importlib.util.spec_from_file_location("check_collection", _SCRIPT)
assert _SPEC and _SPEC.loader
check_collection = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(check_collection)

_EVENT_SHA = "a" * 40
_HEAD_SHA = "b" * 40
_WORKFLOW = "davejroy/pqc-posture-mcp/.github/workflows/ci.yml@refs/pull/88/merge"
_RUN = {"run_id": "51232205679", "run_attempt": 2, "workflow_ref": _WORKFLOW,
        "event_sha": _EVENT_SHA, "head_sha": _HEAD_SHA}


def _inventory():
    basic = "tests/test_core.py::test_basic"
    param_a = "tests/test_core.py::test_parameterized[case-a]"
    param_b = "tests/test_core.py::test_parameterized[case-b]"
    optional = "tests/test_optional.py::test_needs_optional_provider"
    return {
        "schema_version": 1,
        "expected_test_ids": [basic, param_a, param_b, optional],
        "jobs": {
            "ubuntu-py314": {
                "collected_test_ids": [basic, param_a, param_b],
                "excluded_test_ids": {optional: "module import skipped without provider"},
                "module_skip_ids": ["tests/test_optional.py"],
            },
            "windows-py314": {
                "collected_test_ids": [basic, param_a, optional],
                "excluded_test_ids": {param_b: "capability unavailable on this platform"},
                "module_skip_ids": [],
            },
        },
    }


def _write_json(path: Path, value) -> Path:
    path.write_text(json.dumps(value, indent=2, sort_keys=True), encoding="utf-8")
    return path


def _evidence(tmp_path: Path, inventory=None):
    tmp_path.mkdir(parents=True, exist_ok=True)
    inventory = inventory or _inventory()
    inventory_path = _write_json(tmp_path / "inventory.json", inventory)
    inventory_sha = hashlib.sha512(inventory_path.read_bytes()).hexdigest()
    manifests = {}
    for job_id, job in inventory["jobs"].items():
        outcomes = {nodeid: {"ran": True, "reason": ""} for nodeid in job["collected_test_ids"]}
        outcomes.update({nodeid: {"ran": False, "reason": "module skipped during collection"}
                         for nodeid in job["module_skip_ids"]})
        manifest = {
            "schema_version": 1,
            **_RUN,
            "job_id": job_id,
            "inventory_sha512": inventory_sha,
            "collected_test_ids": job["collected_test_ids"],
            "module_skip_ids": job["module_skip_ids"],
            "deselected_test_ids": [],
            "outcomes": outcomes,
        }
        manifests[job_id] = _write_json(tmp_path / f"{job_id}.json", manifest)
    specs = [f"{job_id}={path}" for job_id, path in manifests.items()]
    return inventory_path, manifests, specs


def _validate(inventory, specs):
    return check_collection.validate(
        inventory, specs, run_id=_RUN["run_id"], run_attempt=_RUN["run_attempt"],
        workflow_ref=_WORKFLOW, event_sha=_EVENT_SHA, head_sha=_HEAD_SHA,
    )


def test_exact_inventory_matrix_parameter_ids_and_module_placeholder_pass(tmp_path):
    inventory, _, specs = _evidence(tmp_path)
    assert _validate(inventory, specs) == (4, 2)


def test_inventory_test_omitted_from_every_job_fails(tmp_path):
    inventory = _inventory()
    missing = "tests/test_new.py::test_never_collected"
    inventory["expected_test_ids"].append(missing)
    for job in inventory["jobs"].values():
        job["excluded_test_ids"][missing] = "silently omitted"
    inventory_path = _write_json(tmp_path / "inventory.json", inventory)
    with pytest.raises(ValueError, match="absent from every expected job"):
        check_collection._load_inventory(inventory_path)


def test_unapproved_deselection_fails_closed(tmp_path):
    inventory, manifests, specs = _evidence(tmp_path)
    data = json.loads(manifests["ubuntu-py314"].read_text(encoding="utf-8"))
    data["deselected_test_ids"] = ["tests/test_core.py::test_basic"]
    _write_json(manifests["ubuntu-py314"], data)
    with pytest.raises(ValueError, match="unauthorized test deselection"):
        _validate(inventory, specs)


def test_test_id_skipped_in_every_job_fails(tmp_path):
    inventory, manifests, specs = _evidence(tmp_path)
    target = "tests/test_core.py::test_basic"
    for path in manifests.values():
        data = json.loads(path.read_text(encoding="utf-8"))
        data["outcomes"][target] = {"ran": False, "reason": "synthetic skip"}
        _write_json(path, data)
    with pytest.raises(ValueError, match="tests never ran"):
        _validate(inventory, specs)


@pytest.mark.parametrize("field,value", [
    ("run_id", "old-run"), ("run_attempt", 1), ("workflow_ref", "other/workflow"),
    ("event_sha", "c" * 40), ("head_sha", "d" * 40),
])
def test_stale_or_replayed_run_identity_fails(tmp_path, field, value):
    inventory, manifests, specs = _evidence(tmp_path)
    path = manifests["windows-py314"]
    data = json.loads(path.read_text(encoding="utf-8"))
    data[field] = value
    _write_json(path, data)
    with pytest.raises(ValueError, match="stale or mismatched"):
        _validate(inventory, specs)


def test_spoofed_job_id_fails(tmp_path):
    inventory, manifests, specs = _evidence(tmp_path)
    path = manifests["ubuntu-py314"]
    data = json.loads(path.read_text(encoding="utf-8"))
    data["job_id"] = "windows-py314"
    _write_json(path, data)
    with pytest.raises(ValueError, match="spoofed job_id"):
        _validate(inventory, specs)


def test_missing_duplicate_or_replayed_evidence_fails(tmp_path):
    inventory, manifests, specs = _evidence(tmp_path)
    with pytest.raises(ValueError, match="job set mismatch"):
        _validate(inventory, specs[:-1])
    unexpected_manifest = tmp_path / "unexpected-job.json"
    shutil.copy(manifests["ubuntu-py314"], unexpected_manifest)
    with pytest.raises(ValueError, match="job set mismatch"):
        _validate(inventory, [*specs, f"unexpected-job={unexpected_manifest}"])
    with pytest.raises(ValueError, match="duplicate manifest job identity"):
        _validate(inventory, [*specs, specs[0]])
    duplicate_path = f"windows-py314={manifests['ubuntu-py314']}"
    with pytest.raises(ValueError, match="duplicate manifest path"):
        _validate(inventory, [specs[0], duplicate_path])


def test_duplicate_collected_id_and_mismatched_collection_fail(tmp_path):
    inventory, manifests, specs = _evidence(tmp_path)
    path = manifests["ubuntu-py314"]
    data = json.loads(path.read_text(encoding="utf-8"))
    data["collected_test_ids"].append(data["collected_test_ids"][0])
    _write_json(path, data)
    with pytest.raises(ValueError, match="duplicate entries"):
        _validate(inventory, specs)

    inventory, manifests, specs = _evidence(tmp_path / "other")
    path = manifests["ubuntu-py314"]
    data = json.loads(path.read_text(encoding="utf-8"))
    data["collected_test_ids"].pop()
    _write_json(path, data)
    with pytest.raises(ValueError, match="do not match the reviewed inventory"):
        _validate(inventory, specs)


def test_inventory_digest_and_duplicate_json_keys_fail(tmp_path):
    inventory, manifests, specs = _evidence(tmp_path)
    path = manifests["ubuntu-py314"]
    raw = path.read_text(encoding="utf-8").replace('"job_id": "ubuntu-py314",',
                                                        '"job_id": "ubuntu-py314",\n  "job_id": "ubuntu-py314",')
    path.write_text(raw, encoding="utf-8")
    with pytest.raises(ValueError, match="duplicate JSON key"):
        _validate(inventory, specs)


def test_syntactically_malformed_manifest_fails(tmp_path):
    inventory, manifests, specs = _evidence(tmp_path)
    path = manifests["ubuntu-py314"]
    path.write_text("{not json", encoding="utf-8")
    with pytest.raises(ValueError, match="malformed or unreadable JSON"):
        _validate(inventory, specs)


def test_boolean_run_attempt_is_not_accepted_as_integer(tmp_path):
    inventory, manifests, specs = _evidence(tmp_path)
    path = manifests["ubuntu-py314"]
    data = json.loads(path.read_text(encoding="utf-8"))
    data["run_attempt"] = True
    _write_json(path, data)
    with pytest.raises(ValueError, match="run_attempt must be a positive integer"):
        _validate(inventory, specs)


def test_manifest_cannot_be_replayed_with_different_inventory_digest(tmp_path):
    inventory, manifests, specs = _evidence(tmp_path)
    inventory_path = tmp_path / "inventory.json"
    inventory_path.write_text(inventory_path.read_text(encoding="utf-8") + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="inventory_sha512"):
        _validate(inventory_path, specs)


def test_pytest_emits_run_bound_manifest_and_records_deselection(tmp_path):
    shutil.copy(Path(__file__).parents[0] / "conftest.py", tmp_path / "conftest.py")
    (tmp_path / "test_demo.py").write_text(
        "def test_chosen():\n    assert True\n\ndef test_ignored():\n    assert True\n",
        encoding="utf-8",
    )
    manifest_path = tmp_path / "collection.json"
    args = [
        sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-c", os.devnull,
        f"--rootdir={tmp_path}", "--outcome-job-id=linux-py314",
        f"--collection-manifest={manifest_path}", f"--collection-run-id={_RUN['run_id']}",
        f"--collection-run-attempt={_RUN['run_attempt']}", f"--collection-workflow-ref={_WORKFLOW}",
        f"--collection-event-sha={_EVENT_SHA}", f"--collection-head-sha={_HEAD_SHA}",
        f"--collection-inventory-sha512={'e' * 128}", "-k", "chosen", str(tmp_path / "test_demo.py"),
    ]
    result = subprocess.run(args, cwd=tmp_path, capture_output=True, text=True, timeout=120, check=False)
    assert result.returncode == 0, result.stdout + result.stderr
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["run_id"] == _RUN["run_id"]
    assert manifest["run_attempt"] == _RUN["run_attempt"]
    assert manifest["workflow_ref"] == _WORKFLOW
    assert manifest["event_sha"] == _EVENT_SHA
    assert manifest["head_sha"] == _HEAD_SHA
    assert manifest["collected_test_ids"] == ["test_demo.py::test_chosen"]
    assert manifest["deselected_test_ids"] == ["test_demo.py::test_ignored"]


def test_collection_manifest_requires_run_metadata(tmp_path):
    shutil.copy(Path(__file__).parents[0] / "conftest.py", tmp_path / "conftest.py")
    (tmp_path / "test_demo.py").write_text("def test_ok():\n    assert True\n", encoding="utf-8")
    manifest_path = tmp_path / "collection.json"
    result = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-c", os.devnull,
         f"--rootdir={tmp_path}", f"--collection-manifest={manifest_path}", str(tmp_path / "test_demo.py")],
        cwd=tmp_path, capture_output=True, text=True, timeout=120, check=False,
    )
    assert result.returncode != 0
    assert "missing collection metadata" in result.stderr
    assert not manifest_path.exists()
