# Copyright 2026 Tyrvant Technologies LLC / The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Final-push unit tests for drift, cmvp, remediate, cnsa_score, sbom_bridge, fw_verify, and remote MCP."""

from __future__ import annotations

import json
import urllib.request
from unittest.mock import patch

import pytest
from fastmcp import Client

from pqc_posture_mcp import cmvp, cnsa_score, drift, fw_verify, remediate, sbom_bridge
from pqc_remote_mcp.server import create_server as create_remote


def test_drift_all_branches():
    with pytest.raises(ValueError, match="unknown min_grade"):
        drift.evaluate_drift_stream([], min_grade="BOGUS")
    with pytest.raises(ValueError, match="p0 must be"):
        drift.evaluate_drift_stream([], p0=0.9)
    with pytest.raises(ValueError, match="alpha must be"):
        drift.evaluate_drift_stream([], alpha=0.9)

    # Normal, watch, alarm
    norm = drift.evaluate_drift_stream([{"grade": "S"} for _ in range(5)])
    assert norm["status"] == "normal"

    watch = drift.evaluate_drift_stream([{"grade": "S"}, {"grade": "C"}], alpha=0.01)
    assert watch["status"] in ("watch", "alarm")

    hist = [
        {"target": "192.0.2.1:443", "grade": "C", "at": "2026-12-01T00:00:00Z"},
        {"target": "192.0.2.1:443", "grade": "C", "at": "2026-12-01T00:01:00Z"},
        {"target": "192.0.2.1:443", "grade": "C", "at": "2026-12-01T00:02:00Z"},
        {"target": "192.0.2.1:443", "grade": "C", "at": "2026-12-01T00:03:00Z"},
        {"target": "192.0.2.2:443", "grade": "C", "at": "2026-12-01T00:00:00Z"},
        {"target": "192.0.2.2:443", "grade": "S", "at": "2026-12-01T00:01:00Z"},
        {"host": "192.0.2.3", "port": 443, "grade": "S"},
    ]
    grouped = drift.evaluate_history_by_target(hist)
    assert grouped["targets_evaluated"] == 3
    assert "192.0.2.1:443" in grouped["alarm_targets"]
    assert "192.0.2.2:443" in grouped["watch_targets"]


def test_cmvp_live_redirects_and_historical(monkeypatch: pytest.MonkeyPatch):
    assert len(cmvp.register()) >= 4
    with pytest.raises(cmvp.CmvpError, match="1 to 99999"):
        cmvp.check_certificate(0)
    with pytest.raises(cmvp.CmvpError, match="unknown algorithm"):
        cmvp.check_certificate(5586, needed=["RSA"])

    # Redirect handler refuses non-csrc.nist.gov
    handler = cmvp._PinnedRedirectHandler()
    req = urllib.request.Request("https://csrc.nist.gov/x")
    with pytest.raises(cmvp.CmvpError, match="refused redirect"):
        handler.redirect_request(req, None, 302, "Found", {}, "https://evil.example/x")

    # Live lookup disabled
    monkeypatch.delenv("PQC_ENABLE_CMVP_LOOKUP", raising=False)
    with pytest.raises(cmvp.CmvpError, match="live lookup is off"):
        cmvp.check_certificate(9999, live=True)

    # Live lookup enabled: OSError, FIPS 140-2, Historical FIPS 140-3, unparsed warning
    monkeypatch.setenv("PQC_ENABLE_CMVP_LOOKUP", "1")
    with patch.object(cmvp, "_fetch", side_effect=OSError("timeout")):
        with pytest.raises(cmvp.CmvpError, match="could not read"):
            cmvp.check_certificate(9999, live=True)

    html_140_2 = "<html><body>Module Name: LegacyMod Standard: FIPS 140-2 Status: Historical</body></html>"
    with patch.object(cmvp, "_fetch", return_value=html_140_2):
        r1 = cmvp.check_certificate(9998, live=True)
        assert r1["verdict"] == "COVERS_NONE"
        assert r1["fips_transition_status"] == "HISTORICAL_FIPS_140_2"

    html_hist_3 = "<html><body>Module Name: Old3Mod Standard: FIPS 140-3 Status: Historical Approved Algorithms: ML-KEM</body></html>"
    with patch.object(cmvp, "_fetch", return_value=html_hist_3):
        r2 = cmvp.check_certificate(9997, live=True)
        assert r2["verdict"] == "PARTIAL"
        assert r2["fips_transition_status"] == "HISTORICAL_FIPS_140_3"

    with patch.object(cmvp, "_fetch", return_value="<html>empty</html>"):
        r3 = cmvp.check_certificate(9996, live=True)
        assert "warning" in r3


def test_remediate_all_kinds_and_cnsa_score():
    samples = {
        "openssl": "MinProtocol = TLSv1.2\nGroups = X25519:P-256\n",
        "traefik": "tls:\n  options:\n    default:\n      minVersion: VersionTLS12\n",
        "nginx": "ssl_protocols TLSv1.2;\nssl_ecdh_curve secp384r1;\n",
        "postgres": "ssl_min_protocol_version = 'TLSv1.2'\n",
        "sshd": "KexAlgorithms curve25519-sha256\n",
        "swanctl": "proposals = aes256-sha384-ecp384\n",
        "dockerfile": "FROM ubuntu:22.04\nRUN curl -k https://example.com\n",
        "terraform": 'resource "aws_lb" "x" {\n  ssl_policy = "ELBSecurityPolicy-2016-08"\n}\n',
        "python": "import hashlib\nhashlib.md5(b'x')\n",
    }
    for kind, text in samples.items():
        res = remediate.generate_fix(kind, text, profile="S")
        assert isinstance(res, dict) and "changes" in res

    # cnsa_score with mixed findings, secrets, and stored CBOM
    findings = [
        {"category": "weak", "severity": "high", "rule": "weak-md5", "algorithm": "MD5", "context": "code"},
        {"category": "quantum-vulnerable", "severity": "high", "rule": "py-rsa", "algorithm": "RSA", "context": "code"},
        {"category": "cnsa-gap", "severity": "medium", "rule": "cfg-tls-12-floor", "algorithm": "TLS 1.2", "context": "config"},
        {"category": "agility", "severity": "low", "rule": "agility-hardcoded", "algorithm": "RSA", "context": "code"},
        {"category": "pqc-ready", "severity": "info", "rule": "pqc-mlkem", "algorithm": "ML-KEM", "context": "config"},
    ]
    sc = cnsa_score.score_posture(
        findings=findings,
        secrets_found=[{"file": "a.py", "line": 1, "kind": "token"}],
        profile="T",
        cbom_assets=[{"name": "gw", "grade": "C"}, {"name": "gw2", "grade": "S"}],
    )
    assert 0 <= sc["score"] <= 100
    assert sc["grade"] in ("A+", "A", "B", "C", "D", "F")
    assert "<svg" in cnsa_score.render_badge_svg(sc)


def test_sbom_bridge_spdx_and_fw_verify_edge_cases():
    spdx = json.dumps({
        "spdxVersion": "SPDX-2.3",
        "packages": [
            {"name": "openssl", "versionInfo": "3.0.13-0ubuntu3.18"},
            {"name": "openssh-server", "versionInfo": "1:9.6p1-3ubuntu13"},
            {"name": "libcurl", "versionInfo": "8.5.0"},
        ],
    })
    res = sbom_bridge.analyze_sbom(spdx, profile="S")
    assert res["blockers"]

    with pytest.raises(sbom_bridge.SbomError):
        sbom_bridge.analyze_sbom("{invalid json")
    with pytest.raises(sbom_bridge.SbomError):
        sbom_bridge.analyze_sbom(json.dumps({"unknown": True}))

    # fw_verify with shadowing + leak + IPv6 + port ranges
    rules = [
        {"id": "r1", "action": "allow", "src": "192.0.2.0/24", "dst": "198.51.100.0/24", "proto": "tcp", "port": "443"},
        {"id": "r2", "action": "deny", "src": "192.0.2.10/32", "dst": "198.51.100.10/32", "proto": "tcp", "port": "443"},
        {"id": "r3", "action": "allow", "src": "0.0.0.0/0", "dst": "198.51.100.0/24", "proto": "udp", "port": "500-4500"},
        {"id": "r4", "action": "deny", "src": "0.0.0.0/0", "dst": "0.0.0.0/0", "proto": "any", "port": "any"},
    ]
    fw = fw_verify.verify_firewall_rules(
        rules,
        authorized_flows=[{"src": "192.0.2.0/24", "dst": "198.51.100.0/24", "proto": "tcp", "port": "443"}],
    )
    assert "r2" in fw["shadowed_rule_ids"]
    assert fw["has_explicit_default_deny"] is True


async def test_remote_stateless_mcp_tools():
    srv = create_remote()
    async with Client(srv) as c:
        tools = await c.list_tools()
        assert len(tools) == 14
        r_lint = (await c.call_tool("pqc_lint_configuration", {"kind": "openssl", "text": "MinProtocol = TLSv1.2\n"})).data
        assert isinstance(r_lint, dict)
        r_rem = (await c.call_tool("pqc_generate_remediation", {"kind": "nginx", "text": "ssl_protocols TLSv1.2;"})).data
        assert isinstance(r_rem, dict)
        r_comp = (await c.call_tool("pqc_verify_compliance", {"check": "cmvp", "query": "#5586"})).data
        assert r_comp["certificate"] == 5586
        r_comp2 = (await c.call_tool("pqc_verify_compliance", {"check": "profile", "profile": "S"})).data
        assert isinstance(r_comp2, dict)
        r_comp3 = (await c.call_tool("pqc_verify_compliance", {"check": "facts_search", "query": "CNSA"})).data
        assert isinstance(r_comp3, dict)
        r_comp4 = (await c.call_tool("pqc_verify_compliance", {"check": "exceptions"})).data
        assert isinstance(r_comp4, dict)
        r_comp5 = (await c.call_tool("pqc_verify_compliance", {"check": "facts_freshness"})).data
        assert isinstance(r_comp5, dict)
        r_score = (await c.call_tool("pqc_score_readiness", {"findings": [], "export_format": "badge"})).data
        assert isinstance(r_score, dict)
        r_audit = (await c.call_tool("pqc_audit_codebase", {"files": [{"path": "a.py", "content": "import hashlib\nhashlib.md5(b'x')\n"}]})).data
        assert isinstance(r_audit, dict)
