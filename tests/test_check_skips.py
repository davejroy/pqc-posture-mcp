# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""scripts/check_skips.py flags only tests that are skipped in every CI report."""

import importlib.util
from pathlib import Path

import pytest

_spec = importlib.util.spec_from_file_location(
    "check_skips", Path(__file__).resolve().parents[1] / "scripts" / "check_skips.py")
assert _spec and _spec.loader
check_skips = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(check_skips)


def _report(path: Path, cases: list[tuple[str, str | None]]) -> Path:
    body = "".join(
        f'<testcase classname="tests.test_x" name="{name}">'
        + (f'<skipped message="{why}"/>' if why else "")
        + "</testcase>"
        for name, why in cases
    )
    path.write_text(f'<testsuites><testsuite name="pytest">{body}</testsuite></testsuites>')
    return path


def test_a_test_skipped_on_one_platform_but_run_on_another_passes(tmp_path):
    linux = _report(tmp_path / "linux.xml", [("test_posix", None), ("test_all", None)])
    win = _report(tmp_path / "win.xml", [("test_posix", "POSIX only"), ("test_all", None)])
    assert check_skips.main([str(linux), str(win)]) == 0


def test_a_test_skipped_everywhere_fails_and_is_named(tmp_path, capsys):
    a = _report(tmp_path / "a.xml", [("test_old_openssl", "need OpenSSL 3.0"), ("test_ok", None)])
    b = _report(tmp_path / "b.xml", [("test_old_openssl", "need OpenSSL 3.0 CLI")])
    assert check_skips.main([str(a), str(b)]) == 1
    out = capsys.readouterr().out
    assert "never ran: tests.test_x::test_old_openssl" in out
    assert "need OpenSSL 3.0; need OpenSSL 3.0 CLI" in out
    assert "test_ok" not in out.split("never ran", 1)[1]


def test_no_reports_is_an_error(tmp_path):
    assert check_skips.main([str(tmp_path / "missing.xml")]) == 2


@pytest.mark.parametrize("flags,expected", [([True], []), ([False], ["t"]), ([False, True], []), ([False, False], ["t"])])
def test_never_ran(flags, expected):
    assert check_skips.never_ran({"t": flags}) == expected
