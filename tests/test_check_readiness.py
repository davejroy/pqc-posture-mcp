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
    return {name: {"result": result, "outputs": {}} for name in check_readiness.EXPECTED_JOBS}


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


@pytest.mark.parametrize("bad", [
    {"result": "success"}, {"result": "success", "outputs": None},
    {"result": "success", "outputs": {"id": 1}},
    {"result": "success", "outputs": {}, "unexpected": True},
    {"result": True, "outputs": {}},
])
def test_malformed_dependency_fails(bad):
    needs = _needs()
    needs["test"] = bad
    assert check_readiness.main([json.dumps(needs)]) == 1


def test_substituted_dependency_fails():
    needs = _needs()
    needs["other"] = needs.pop("manifest")
    assert check_readiness.main([json.dumps(needs)]) == 1


def test_delivery_and_scan_steps_do_not_ignore_errors():
    import yaml

    root = Path(__file__).resolve().parents[1]
    workflows = root / ".github/workflows"
    ci = yaml.safe_load((workflows / "ci.yml").read_text(encoding="utf-8"))
    steps = ci["jobs"]["test"]["steps"]
    upload, = [s for s in steps if s.get("uses", "").startswith("codecov/codecov-action@")]
    gate, = [s for s in steps if "check_coverage.py" in s.get("run", "")]
    assert steps.index(upload) > steps.index(gate)
    internal = "github.event_name == 'workflow_dispatch' && startsWith(github.ref, 'refs/heads/codex/internal-ci-')"
    assert upload["if"] == f"({gate['if']}) && !({internal})"
    assert "github.ref" not in gate["if"] and "github.event_name" not in gate["if"]
    assert upload["with"]["fail_ci_if_error"] is True
    assert not upload.get("continue-on-error")
    oss = yaml.safe_load((workflows / "oss-security-scan.yml").read_text(encoding="utf-8"))
    assert set(oss["jobs"]) == {"trivy", "semgrep", "zizmor", "gitleaks", "codeql"}
    for job in oss["jobs"].values():
        assert not job.get("continue-on-error")
        assert all(not step.get("continue-on-error") for step in job["steps"])
        if job is oss["jobs"]["codeql"]:
            assert set(job["strategy"]["matrix"]["language"]) == {"python", "actions"}
            checkout, init, analyze = job["steps"]
            assert checkout["with"]["persist-credentials"] is False
            assert init["uses"].startswith("github/codeql-action/init@")
            assert init["with"]["languages"] == "${{ matrix.language }}"
            assert init["with"]["queries"] == "security-extended"
            assert analyze["uses"].startswith("github/codeql-action/analyze@")
            assert analyze["with"]["wait-for-processing"] is True
            assert all("if" not in s for s in job["steps"])
            continue
        sarif, = [s for s in job["steps"] if "/upload-sarif@" in s.get("uses", "")]
        assert "success() ||" in sarif["if"]
    action = yaml.safe_load((root / "action.yml").read_text(encoding="utf-8"))
    scan, = [s["run"] for s in action["runs"]["steps"] if "pqc-scan " in s.get("run", "")]
    assert 'RC=$?' in scan and 'exit "$' + '{RC}"' in scan
    assert 'if [ ! -s "$report" ]' in scan
