# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""scripts/check_skips.py validates exact CI job evidence and test execution outcomes."""

import importlib.util
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

_spec = importlib.util.spec_from_file_location(
    "check_skips", Path(__file__).resolve().parents[1] / "scripts" / "check_skips.py")
assert _spec and _spec.loader
check_skips = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(check_skips)


def _report(path: Path, job_id: str, cases: list[tuple[str, str | None]]) -> Path:
    outcomes = {
        f"tests/test_x.py::{name}": {"ran": reason is None, "reason": reason or ""}
        for name, reason in cases
    }
    path.write_text(json.dumps({"schema_version": 1, "job_id": job_id, "outcomes": outcomes}), encoding="utf-8")
    return path


def _audit(*paths: Path, jobs: list[str]) -> int:
    return check_skips.main([argument for job in jobs for argument in ("--expect-job", job)] + [str(path) for path in paths])


def test_a_test_skipped_on_one_platform_but_run_on_another_passes(tmp_path):
    linux = _report(tmp_path / "linux.json", "linux", [("test_posix", None), ("test_all", None)])
    win = _report(tmp_path / "win.json", "windows", [("test_posix", "POSIX only"), ("test_all", None)])
    assert _audit(linux, win, jobs=["linux", "windows"]) == 0


def test_a_test_skipped_everywhere_fails_and_is_named(tmp_path, capsys):
    a = _report(tmp_path / "a.json", "a", [("test_old_openssl", "need OpenSSL 3.0"), ("test_ok", None)])
    b = _report(tmp_path / "b.json", "b", [("test_old_openssl", "need OpenSSL 3.0 CLI")])
    assert _audit(a, b, jobs=["a", "b"]) == 1
    out = capsys.readouterr().out
    assert "never ran: tests/test_x.py::test_old_openssl" in out
    assert "need OpenSSL 3.0; need OpenSSL 3.0 CLI" in out
    assert "test_ok" not in out.split("never ran", 1)[1]


def test_missing_or_unexpected_job_identity_fails_closed(tmp_path, capsys):
    a = _report(tmp_path / "a.json", "a", [("test_ok", None)])
    assert _audit(a, jobs=["a", "b"]) == 2
    assert "missing=['b']" in capsys.readouterr().err
    assert _audit(a, jobs=["other"]) == 2
    assert "unexpected=['a']" in capsys.readouterr().err


def test_duplicate_paths_and_duplicate_job_identities_fail_closed(tmp_path, capsys):
    a = _report(tmp_path / "a.json", "a", [("test_ok", None)])
    assert _audit(a, a, jobs=["a", "b"]) == 2
    assert "duplicate outcome log paths" in capsys.readouterr().err
    b = _report(tmp_path / "b.json", "a", [("test_ok", None)])
    assert _audit(a, b, jobs=["a", "b"]) == 2
    assert "duplicate outcome job identity" in capsys.readouterr().err


@pytest.mark.parametrize("body", ["", "{", "[]", "{}", "not json", '{"schema_version":1,"schema_version":1,"job_id":"a","outcomes":{"t":{"ran":true,"reason":""}}}', '{"schema_version":1,"job_id":"a","outcomes":{"t":{"ran":"false","reason":""}}}'])
def test_malformed_or_non_boolean_outcomes_fail_closed(tmp_path, body, capsys):
    bad = tmp_path / "bad.json"
    bad.write_text(body, encoding="utf-8")
    assert _audit(bad, jobs=["a"]) == 2
    assert "invalid evidence" in capsys.readouterr().err


def test_exact_ci_outcome_identities_match_declared_matrix_and_uploaders():
    import yaml
    workflow_path = Path(__file__).resolve().parents[1] / ".github/workflows/ci.yml"
    workflow = yaml.safe_load(workflow_path.read_text(encoding="utf-8"))
    jobs = workflow["jobs"]
    matrix = jobs["test"]["strategy"]["matrix"]
    expected = {
        f"test-{os_name}-{python_version}"
        for os_name in matrix["os"]
        for python_version in matrix["python"]
        if {"os": os_name, "python": python_version} not in matrix.get("exclude", [])
    }
    uploaders = set()
    for job in jobs.values():
        identity = next(((step.get("env") or {}).get("OUTCOME_JOB_ID") for step in job.get("steps", [])
                         if (step.get("env") or {}).get("OUTCOME_JOB_ID")), None)
        if any(str((step.get("with") or {}).get("name", "")).startswith("outcomes-") for step in job.get("steps", [])):
            producers = [s for s in job["steps"] if "--outcome-log" in s.get("run", "")]
            assert len(producers) == 1
            producer = producers[0]
            assert producer["env"]["OUTCOME_JOB_ID"] == identity
            assert '--outcome-log="$OUTCOME_LOG" --outcome-job-id="$OUTCOME_JOB_ID"' in producer["run"]
            if identity == "test-${{ matrix.os }}-${{ matrix.python }}":
                uploaders.update(f"test-{os_name}-{python_version}" for os_name in matrix["os"]
                                 for python_version in matrix["python"]
                                 if {"os": os_name, "python": python_version} not in matrix.get("exclude", []))
            else:
                assert identity
                uploaders.add(identity)
    expected.update({"live-openssl35", "legacy-openssl30"})
    assert uploaders == expected
    audit_run = next(step["run"] for step in jobs["skip-audit"]["steps"] if "check_skips" in str(step.get("run", "")))
    audit_tokens = audit_run.split()
    declared = {audit_tokens[index + 1] for index, token in enumerate(audit_tokens[:-1]) if token == "--expect-job"}
    assert declared == expected


@pytest.mark.parametrize("flags,expected", [([True], []), ([False], ["t"]), ([False, True], []), ([False, False], ["t"])])
def test_never_ran(flags, expected):
    assert check_skips.never_ran({"t": flags}) == expected


def _run_outcome_log(root: Path, job_id: str, gone_import: str) -> Path:
    root.mkdir()
    shutil.copy(Path(__file__).parent / "conftest.py", root / "conftest.py")
    (root / "test_runs.py").write_text("def test_ok():\n    assert True\n", encoding="utf-8")
    (root / "test_gone.py").write_text(
        f"import pytest\npytest.importorskip({gone_import!r})\ndef test_never():\n    assert True\n",
        encoding="utf-8")
    log = root / "outcomes.json"
    res = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-c", os.devnull,
         f"--rootdir={root}", f"--outcome-log={log}", f"--outcome-job-id={job_id}", str(root)],
        cwd=root, capture_output=True, text=True, timeout=120, check=False,
    )
    assert res.returncode == 0, res.stdout + res.stderr
    return log


def test_conftest_records_call_execution_and_xfail_run_false(tmp_path):
    shutil.copy(Path(__file__).parent / "conftest.py", tmp_path / "conftest.py")
    (tmp_path / "test_demo.py").write_text("""
import pytest
def test_runs():
    assert True
@pytest.mark.skipif(True, reason="never here")
def test_marked():
    pass
def test_body_skip():
    pytest.skip("skipped in body")
@pytest.mark.xfail(reason="known bug", strict=True)
def test_xfail_runs():
    assert False
@pytest.mark.xfail(reason="not executed", run=False)
def test_xfail_no_run():
    raise AssertionError("run=False body executed")
""", encoding="utf-8")
    log = tmp_path / "outcomes.json"
    res = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-c", os.devnull,
         f"--rootdir={tmp_path}", f"--outcome-log={log}", "--outcome-job-id=xfail-fixture", str(tmp_path / "test_demo.py")],
        cwd=tmp_path, capture_output=True, text=True, timeout=120, check=False,
    )
    assert res.returncode == 0, res.stdout + res.stderr
    data = json.loads(log.read_text(encoding="utf-8"))
    assert data["job_id"] == "xfail-fixture"
    outcomes = data["outcomes"]
    assert outcomes["test_demo.py::test_runs"] == {"ran": True, "reason": ""}
    assert outcomes["test_demo.py::test_marked"]["ran"] is False
    assert outcomes["test_demo.py::test_body_skip"]["ran"] is False
    assert outcomes["test_demo.py::test_xfail_runs"] == {"ran": True, "reason": ""}
    assert outcomes["test_demo.py::test_xfail_no_run"]["ran"] is False
    assert "test_demo.py" not in outcomes
    assert check_skips.collect([log], ["xfail-fixture"])[0]["test_demo.py::test_xfail_no_run"] == [False]


def test_module_level_skip_may_run_on_another_job(tmp_path):
    skipped_log = _run_outcome_log(tmp_path / "job_without", "job-without", "no_such_module_pqc")
    data = json.loads(skipped_log.read_text(encoding="utf-8"))
    assert data["outcomes"]["test_gone.py"]["ran"] is False
    assert "no_such_module_pqc" in data["outcomes"]["test_gone.py"]["reason"]
    assert check_skips.main(["--expect-job", "job-without", str(skipped_log)]) == 1
    ran_log = _run_outcome_log(tmp_path / "job_with", "job-with", "json")
    ran = json.loads(ran_log.read_text(encoding="utf-8"))
    assert "test_gone.py" not in ran["outcomes"]
    assert ran["outcomes"]["test_gone.py::test_never"] == {"ran": True, "reason": ""}
    assert check_skips.main(["--expect-job", "job-without", "--expect-job", "job-with", str(skipped_log), str(ran_log)]) == 0
