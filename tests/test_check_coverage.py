# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Separate statement and branch coverage gates fail closed."""

import importlib.util
import json
from pathlib import Path

import pytest

_spec = importlib.util.spec_from_file_location(
    "check_coverage", Path(__file__).resolve().parents[1] / "scripts" / "check_coverage.py")
assert _spec and _spec.loader
check_coverage = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(check_coverage)


def _report(path: Path, *, covered_lines=95, lines=100, covered_branches=89, branches=100):
    path.write_text(json.dumps({"totals": {
        "covered_lines": covered_lines, "num_statements": lines,
        "covered_branches": covered_branches, "num_branches": branches,
    }}), encoding="utf-8")
    return path


def test_line_and_branch_floors_are_checked_independently(tmp_path, capsys):
    report = _report(tmp_path / "coverage.json")
    assert check_coverage.main([str(report), "--min-lines", "90", "--min-branches", "90"]) == 1
    out = capsys.readouterr().err
    assert "branch coverage below 90%" in out
    assert "statement coverage below" not in out
    report = _report(tmp_path / "coverage.json", covered_lines=89, covered_branches=95)
    assert check_coverage.main([str(report), "--min-lines", "90", "--min-branches", "90"]) == 1
    out = capsys.readouterr().err
    assert "statement coverage below 90%" in out
    assert "branch coverage below" not in out


def test_malformed_or_missing_coverage_report_fails_closed(tmp_path, capsys):
    missing = tmp_path / "missing.json"
    assert check_coverage.main([str(missing), "--min-lines", "90", "--min-branches", "90"]) == 2
    assert "invalid report" in capsys.readouterr().err
    bad = tmp_path / "bad.json"
    bad.write_text('{"totals":{"covered_lines":true}}', encoding="utf-8")
    assert check_coverage.main([str(bad), "--min-lines", "90", "--min-branches", "90"]) == 2
    assert "invalid report" in capsys.readouterr().err


def test_coverage_at_both_floors_passes(tmp_path):
    report = _report(tmp_path / "coverage.json", covered_lines=90, covered_branches=90)
    assert check_coverage.main([str(report), "--min-lines", "90", "--min-branches", "90"]) == 0


@pytest.mark.parametrize("line_floor,branch_floor", [("-1", "90"), ("90", "101")])
def test_invalid_thresholds_fail_closed(tmp_path, line_floor, branch_floor, capsys):
    report = _report(tmp_path / "coverage.json")
    assert check_coverage.main([str(report), "--min-lines", line_floor, "--min-branches", branch_floor]) == 2
    assert "thresholds must be" in capsys.readouterr().err

def test_ci_coverage_producer_and_gate_share_three_platforms():
    import yaml

    root = Path(__file__).resolve().parents[1]
    steps = yaml.safe_load((root / ".github/workflows/ci.yml").read_text(encoding="utf-8"))["jobs"]["test"]["steps"]
    report, = [step for step in steps if "--cov-report=json:coverage.json" in step.get("run", "")]
    gate, = [step for step in steps if "scripts/check_coverage.py" in step.get("run", "")]
    assert steps.index(report) < steps.index(gate)
    assert gate["if"] == report["if"] == (
        "(matrix.os == 'ubuntu-latest' && matrix.python == '3.13') || "
        "(matrix.os != 'ubuntu-latest' && matrix.python == '3.14')"
    )
    assert "coverage.json --min-lines 90 --min-branches 90" in gate["run"]
    assert not gate.get("continue-on-error")


def test_all_production_modules_are_type_checked():
    import tomllib

    root = Path(__file__).resolve().parents[1]
    config = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))["tool"]["mypy"]
    assert config["check_untyped_defs"] is True
    assert set(config["files"]) == {p.relative_to(root).as_posix() for p in (root / "src").rglob("*.py")}


def test_duplicate_coverage_counts_cannot_overwrite_a_failure(tmp_path):
    report = tmp_path / "coverage.json"
    report.write_text('{"totals":{"covered_lines":0,"covered_lines":100,"num_statements":100,'
                      '"covered_branches":100,"num_branches":100}}', encoding="utf-8")
    assert check_coverage.main([str(report), "--min-lines", "90", "--min-branches", "90"]) == 2
