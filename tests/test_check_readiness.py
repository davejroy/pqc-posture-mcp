# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""The aggregate release gate rejects missing, skipped or failed inputs."""

import importlib.util
import json
from pathlib import Path

import pytest

_spec = importlib.util.spec_from_file_location(
    "check_readiness", Path(__file__).resolve().parents[1] / "scripts" / "check_readiness.py")
assert _spec and _spec.loader
check_readiness = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(check_readiness)


def _needs(result="success"):
    return {name: {"result": result} for name in check_readiness.EXPECTED_JOBS}


def test_all_required_jobs_succeed(tmp_path):
    assert check_readiness.main([json.dumps(_needs())]) == 0


@pytest.mark.parametrize("result", ["failure", "cancelled", "skipped", "unknown"])
def test_failed_or_incomplete_job_fails_gate(result, capsys):
    needs = _needs()
    needs["supply-chain"]["result"] = result
    assert check_readiness.main([json.dumps(needs)]) == 1
    assert "supply-chain" in capsys.readouterr().err


def test_missing_or_extra_required_jobs_fails_gate(capsys):
    needs = _needs()
    needs.pop("skip-audit")
    assert check_readiness.main([json.dumps(needs)]) == 1
    assert "required job set mismatch" in capsys.readouterr().err


def test_duplicate_json_job_key_fails_closed(capsys):
    needs = json.dumps(_needs())
    duplicate = needs[:-1] + ',"supply-chain":{"result":"success"}}'
    assert check_readiness.main([duplicate]) == 1
    assert "duplicate JSON key" in capsys.readouterr().err


def test_malformed_json_fails_closed(capsys):
    assert check_readiness.main(['{"test":']) == 1
    assert "FAIL" in capsys.readouterr().err


def test_ci_aggregate_dependencies_match_checker_contract():
    import yaml
    workflow = yaml.safe_load((Path(__file__).resolve().parents[1] / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
    assert set(workflow["jobs"]["release-readiness"]["needs"]) == check_readiness.EXPECTED_JOBS
