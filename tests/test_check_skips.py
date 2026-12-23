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
""", encoding="utf-8")
    log = tmp_path / "outcomes.json"
    res = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-c", os.devnull,
         f"--rootdir={tmp_path}", f"--outcome-log={log}", str(tmp_path / "test_demo.py")],
        cwd=tmp_path, capture_output=True, text=True, timeout=120, check=False,
    )
    assert res.returncode == 0, res.stdout + res.stderr
    assert "1 passed, 2 skipped" in res.stdout
    data = json.loads(log.read_text(encoding="utf-8"))
    assert data["test_demo.py::test_runs"] == {"ran": True, "reason": ""}
    assert data["test_demo.py::test_marked"] == {"ran": False, "reason": "never here"}
    assert data["test_demo.py::test_body_skip"] == {"ran": False, "reason": "skipped in body"}
    assert check_skips.main([str(log)]) == 1
