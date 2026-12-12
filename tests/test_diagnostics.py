# Copyright 2026 Tyrvant Technologies LLC / The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Tests for standardized PQC-E### error codes, pqc-setup doctor --json, and pqc_health_check."""

from __future__ import annotations

import json
import re

import pytest
from fastmcp import Client

from pqc_mcp_common.errors import (
    ERROR_CATALOG,
    FAIL_REASON_TO_CODE,
    catalog_as_dicts,
    error_code_for_fail_reason,
    error_spec,
    format_error,
)
from pqc_posture_mcp import gap
from pqc_posture_mcp.server import create_server
from pqc_setup import cli


def test_error_catalog_shape_and_fail_reason_coverage():
    assert len(ERROR_CATALOG) >= 15
    for code, spec in ERROR_CATALOG.items():
        assert re.fullmatch(r"PQC-E[1-5]\d\d", code)
        assert spec.code == code
        assert spec.title and spec.hint and spec.docs_anchor == code.lower()
    for reason in gap.FAIL_TITLES:
        code = error_code_for_fail_reason(reason)
        assert code in ERROR_CATALOG
        assert FAIL_REASON_TO_CODE[reason] == code
    assert error_spec("PQC-E999").code == "PQC-E599"
    assert "[PQC-E401]" in format_error("PQC-E401", "OpenSSL 3.0")
    assert len(catalog_as_dicts()) == len(ERROR_CATALOG)


def test_gap_classify_fail_and_summary_include_error_codes():
    diag = gap.classify_fail(["authorized_to_scan must be true"])
    assert diag["fail_reason"] == "not_authorized"
    assert diag["error_code"] == "PQC-E201"

    built = gap.build_gap({"host": "192.0.2.10", "port": 443, "protocol": "tls", "grade": "FAIL",
                           "errors": ["Connection refused"]})
    assert built["fail_reason"] == "refused"
    assert built["error_code"] == "PQC-E301"

    summ = gap.gap_summary([{"host": "192.0.2.10", "port": 443, "protocol": "tls", "grade": "FAIL",
                             "errors": ["timed out"]}])
    assert summ["fail_breakdown"]["timeout_or_filtered"]["error_code"] == "PQC-E302"


def test_doctor_json_emits_structured_report(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("PQC_DATA_DIR", str(tmp_path / "cbom"))
    monkeypatch.delenv("PQC_ALLOWED_TARGETS", raising=False)
    rc = cli.main(["doctor", "--json"])
    out = capsys.readouterr().out
    assert rc == 0
    data = json.loads(out)
    assert data["ok"] is True
    assert data["error_codes_doc"] == "docs/ERROR-CODES.md"
    ids = {c["id"]: c for c in data["checks"]}
    assert {"python", "server_posture", "server_skills", "server_all",
            "skills_manifest", "openssl_mlkem", "data_dir", "allowlist"} <= set(ids)
    assert ids["data_dir"]["status"] == "ok"
    assert ids["allowlist"]["status"] == "ok"
    assert "default-private-only" in ids["allowlist"]["detail"]


def test_doctor_warns_pqc_e401_without_failing(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("PQC_DATA_DIR", str(tmp_path / "cbom"))
    monkeypatch.setattr("pqc_posture_mcp.tls_handshake.pq_handshake_possible", lambda: False)
    rc = cli.main(["doctor", "--json"])
    data = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert data["ok"] is True
    assert data["warnings"] >= 1
    ossl = next(c for c in data["checks"] if c["id"] == "openssl_mlkem")
    assert ossl["status"] == "warn"
    assert ossl["error_code"] == "PQC-E401"
    assert "hint" in ossl


def test_doctor_flags_invalid_allowlist_as_pqc_e202(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("PQC_DATA_DIR", str(tmp_path / "cbom"))
    monkeypatch.setenv("PQC_ALLOWED_TARGETS", "not valid target!!!")
    rc = cli.main(["doctor", "--json"])
    data = json.loads(capsys.readouterr().out)
    assert rc == 1
    assert data["ok"] is False
    al = next(c for c in data["checks"] if c["id"] == "allowlist")
    assert al["status"] == "fail"
    assert al["error_code"] == "PQC-E202"


@pytest.mark.asyncio
async def test_pqc_health_check_mcp_tool(tmp_path, monkeypatch):
    monkeypatch.setenv("PQC_DATA_DIR", str(tmp_path / "cbom"))
    monkeypatch.delenv("PQC_ALLOWED_TARGETS", raising=False)
    monkeypatch.setattr("pqc_posture_mcp.tls_handshake.pq_handshake_possible", lambda: False)
    async with Client(create_server()) as c:
        res = await c.call_tool("pqc_health_check", {})
    data = res.data
    assert data["status"] == "degraded"
    assert data["pq_tls_handshake_ready"] is False
    assert data["data_dir_ok"] is True
    assert data["allowlist_mode"] == "default-private-only"
    assert data["error_codes_doc"] == "docs/ERROR-CODES.md"
    assert "integrity" in data
    ossl = next(ch for ch in data["checks"] if ch["id"] == "openssl_mlkem")
    assert ossl["error_code"] == "PQC-E401"


@pytest.mark.asyncio
async def test_posture_tools_have_full_tdqs_parameter_descriptions():
    """Enforce Glama TDQS Grade A standard: 100% parameter description coverage on all posture tools."""
    async with Client(create_server()) as c:
        tools = await c.list_tools()
    missing: list[str] = []
    for t in tools:
        desc = (t.description or "").strip()
        if len(desc) < 40:
            missing.append(f"{t.name}: docstring too terse ({len(desc)} chars)")
        props = (getattr(t, "input_schema", None) or getattr(t, "inputSchema", None) or {}).get("properties") or {}
        for pname, pschema in props.items():
            if not (pschema.get("description") or "").strip():
                missing.append(f"{t.name}.{pname}: missing Field(description=...)")
    assert not missing, "TDQS quality regressions detected:\n" + "\n".join(missing)
