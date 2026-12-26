# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""scripts/check_skips.py flags only tests that are skipped in every CI report."""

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


def _report(path: Path, cases: list[tuple[str, str | None]]) -> Path:
    data = {f"tests/test_x.py::{name}": {"ran": why is None, "reason": why or ""} for name, why in cases}
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def test_a_test_skipped_on_one_platform_but_run_on_another_passes(tmp_path):
    linux = _report(tmp_path / "linux.json", [("test_posix", None), ("test_all", None)])
    win = _report(tmp_path / "win.json", [("test_posix", "POSIX only"), ("test_all", None)])
    assert check_skips.main([str(linux), str(win)]) == 0


def test_a_test_skipped_everywhere_fails_and_is_named(tmp_path, capsys):
    a = _report(tmp_path / "a.json", [("test_old_openssl", "need OpenSSL 3.0"), ("test_ok", None)])
    b = _report(tmp_path / "b.json", [("test_old_openssl", "need OpenSSL 3.0 CLI")])
    assert check_skips.main([str(a), str(b)]) == 1
    out = capsys.readouterr().out
    assert "never ran: tests/test_x.py::test_old_openssl" in out
    assert "need OpenSSL 3.0; need OpenSSL 3.0 CLI" in out
    assert "test_ok" not in out.split("never ran", 1)[1]


def test_no_reports_is_an_error(tmp_path):
    assert check_skips.main([str(tmp_path / "missing.json")]) == 2
    assert check_skips.main([]) == 2


def test_a_missing_report_among_good_ones_is_an_error(tmp_path):
    a = _report(tmp_path / "a.json", [("test_ok", None)])
    assert check_skips.main([str(a), str(tmp_path / "gone.json")]) == 2


@pytest.mark.parametrize("body", ["", "{", "[]", "{}", "not json"])
def test_a_malformed_report_is_exit_2_not_a_traceback(tmp_path, body, capsys):
    a = _report(tmp_path / "a.json", [("test_ok", None)])
    bad = tmp_path / "bad.json"
    bad.write_text(body, encoding="utf-8")
    assert check_skips.main([str(a), str(bad)]) == 2
    assert "unreadable outcome log" in capsys.readouterr().err


def test_the_expected_number_of_reports_is_enforced(tmp_path):
    a = _report(tmp_path / "a.json", [("test_ok", None)])
    b = _report(tmp_path / "b.json", [("test_ok", None)])
    assert check_skips.main(["--expect", "2", str(a), str(b)]) == 0
    # A job that died before uploading its log leaves one fewer: refuse to audit a subset.
    assert check_skips.main(["--expect", "3", str(a), str(b)]) == 2
    assert check_skips.main(["--expect", "x", str(a)]) == 2


def test_ci_expect_count_matches_the_jobs_that_upload_logs():
    import yaml
    wf = yaml.safe_load((Path(__file__).resolve().parents[1] / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
    jobs = wf["jobs"]
    m = jobs["test"]["strategy"]["matrix"]
    combos = len(m["os"]) * len(m["python"]) - len(m.get("exclude", []))
    uploaders = sum(1 for name, j in jobs.items() if name != "test" for st in j.get("steps", [])
                    if str(st.get("with", {}).get("name", "")).startswith("outcomes-"))
    audit = next(st["run"] for st in jobs["skip-audit"]["steps"] if "check_skips" in str(st.get("run", "")))
    assert f"--expect {combos + uploaders} " in audit


@pytest.mark.parametrize("flags,expected", [([True], []), ([False], ["t"]), ([False, True], []), ([False, False], ["t"])])
def test_never_ran(flags, expected):
    assert check_skips.never_ran({"t": flags}) == expected


def test_conftest_outcome_log_records_ran_and_skipped(tmp_path):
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
def test_xfail():
    assert False
""", encoding="utf-8")
    log = tmp_path / "outcomes.json"
    res = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-c", os.devnull,
         f"--rootdir={tmp_path}", f"--outcome-log={log}", str(tmp_path / "test_demo.py")],
        cwd=tmp_path, capture_output=True, text=True, timeout=120, check=False,
    )
    assert res.returncode == 0, res.stdout + res.stderr
    assert "1 passed, 2 skipped, 1 xfailed" in res.stdout
    data = json.loads(log.read_text(encoding="utf-8"))
    assert data["test_demo.py::test_runs"] == {"ran": True, "reason": ""}
    assert data["test_demo.py::test_marked"] == {"ran": False, "reason": "never here"}
    assert data["test_demo.py::test_body_skip"] == {"ran": False, "reason": "skipped in body"}
    # An xfail ran its body, so it counts as run.
    assert data["test_demo.py::test_xfail"] == {"ran": True, "reason": ""}
    assert check_skips.main([str(log)]) == 1


def _run_outcome_log(root: Path, gone_import: str) -> Path:
    root.mkdir()
    shutil.copy(Path(__file__).parent / "conftest.py", root / "conftest.py")
    (root / "test_runs.py").write_text("def test_ok():\n    assert True\n", encoding="utf-8")
    (root / "test_gone.py").write_text(
        f"import pytest\npytest.importorskip({gone_import!r})\ndef test_never():\n    pass\n",
        encoding="utf-8")
    log = root / "outcomes.json"
    res = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-c", os.devnull,
         f"--rootdir={root}", f"--outcome-log={log}", str(root)],
        cwd=root, capture_output=True, text=True, timeout=120, check=False,
    )
    assert res.returncode == 0, res.stdout + res.stderr
    return log


def test_conftest_outcome_log_records_module_level_skips(tmp_path):
    skipped_log = _run_outcome_log(tmp_path / "job_without", "no_such_module_pqc")
    data = json.loads(skipped_log.read_text(encoding="utf-8"))
    assert data["test_gone.py"]["ran"] is False
    assert "no_such_module_pqc" in data["test_gone.py"]["reason"]
    assert data["test_runs.py"] == {"ran": True, "reason": ""}
    # Skipped in the only job: the audit fails.
    assert check_skips.main([str(skipped_log)]) == 1
    # The same module runs in another job, so the audit passes. Both logs come from conftest.
    ran_log = _run_outcome_log(tmp_path / "job_with", "json")
    ran = json.loads(ran_log.read_text(encoding="utf-8"))
    assert ran["test_gone.py"] == {"ran": True, "reason": ""}
    assert ran["test_gone.py::test_never"] == {"ran": True, "reason": ""}
    assert check_skips.main([str(skipped_log), str(ran_log)]) == 0
