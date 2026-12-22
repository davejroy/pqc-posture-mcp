# Copyright 2026 Tyrvant Technologies LLC / The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Security, schema, annotation, and functional tests for pqc-remote-mcp."""

from __future__ import annotations

import pytest
from fastmcp import Client
from starlette.testclient import TestClient

from pqc_mcp_common.runner import build_auth
from pqc_remote_mcp import __version__
from pqc_remote_mcp.server import create_server

FORBIDDEN_TOOLS = {
    "pqc_probe_network",
    "pqc_write_cbom",
    "pqc_acknowledge_backslide",
    "pqc_check_health",
    "pqc_probe_tls",
    "pqc_probe_ssh",
    "pqc_probe_ike",
    "pqc_probe_tls_versions",
    "pqc_probe_many",
    "pqc_probe_history",
    "pqc_cbom_add_asset",
    "pqc_cbom_record_probe",
    "pqc_cbom_list",
    "pqc_cbom_export",
    "pqc_cbom_remove_asset",
    "pqc_cbom_ack_backslide",
    "pqc_evidence_pack",
    "pqc_local_checks",
    "pqc_health_check",
    "list_resources",
    "read_resource",
    "list_prompts",
    "get_prompt",
}


async def test_remote_tool_surface_is_strictly_readonly_and_fully_annotated():
    mcp = create_server()
    tools = await mcp.list_tools()
    names = {t.name for t in tools}

    # Exact v2.0.0 surface: 10 offline posture/auditor/math + 4 pqc_skills_* = 14
    assert len(tools) == 14, f"Expected 14 tools, got {len(tools)}: {sorted(names)}"
    assert names.isdisjoint(FORBIDDEN_TOOLS), f"Forbidden tools exposed: {names & FORBIDDEN_TOOLS}"

    for tool in tools:
        assert len(tool.name) <= 64, f"Tool name exceeds 64 chars: {tool.name}"
        assert tool.description and len(tool.description.strip()) >= 20, f"Weak docstring: {tool.name}"

        ann = tool.annotations
        assert ann is not None, f"Missing annotations on {tool.name}"
        assert ann.read_only_hint is True, f"{tool.name} not readOnly"
        assert ann.destructive_hint is False, f"{tool.name} destructive"
        assert ann.open_world_hint is False, f"{tool.name} openWorld"
        assert ann.title, f"Missing title annotation on {tool.name}"

        # 100% parameter top-level description coverage (TDQS Grade A)
        schema = tool.parameters or {}
        props = schema.get("properties", {})
        for pname, pspec in props.items():
            assert pspec.get("description"), f"Parameter '{pname}' on '{tool.name}' lacks top-level description"


async def test_remote_tools_execute_statelessly():
    mcp = create_server()
    async with Client(mcp) as client:
        # 1. Firewall formal verification
        fw = await client.call_tool(
            "pqc_verify_zero_trust",
            {
                "mode": "firewall",
                "rules": [
                    {"id": "r1", "action": "allow", "src": "192.0.2.0/24", "dst": "198.51.100.0/24", "proto": "tcp", "port": 443},
                    {"id": "r2", "action": "deny", "src": "192.0.2.5/32", "dst": "198.51.100.0/24", "proto": "tcp", "port": 443},
                ],
            },
        )
        assert "r2" in fw.data["shadowed_rule_ids"], "Expected r2 to be flagged as shadowed by r1"

        # 2. Migration planner (inline assets)
        plan = await client.call_tool(
            "pqc_analyze_posture",
            {
                "mode": "migration",
                "assets": [
                    {"id": "pki-root", "grade": "C", "effort_hours": 40, "migration_years": 2, "shelf_life_years": 15, "impact": 100},
                    {"id": "edge-tls", "grade": "H768", "effort_hours": 20, "migration_years": 1, "shelf_life_years": 7, "impact": 60, "depends_on": ["pki-root"]},
                ],
                "budget_hours": 80,
            },
        )
        assert plan.data["schedule"], "Expected at least one scheduled asset"

        # 3. Config lint (offline)
        linted = await client.call_tool(
            "pqc_lint_configuration",
            {"kind": "sshd", "text": "KexAlgorithms mlkem768x25519-sha256\n", "profile": "T"},
        )
        assert "grade" in linted.data

        # 4. Offline CMVP lookup
        cmvp_res = await client.call_tool("pqc_verify_compliance", {"check": "cmvp", "query": "5586"})
        assert cmvp_res.data["certificate"] == 5586

        # 5. Inline code scan
        scan = await client.call_tool(
            "pqc_audit_codebase",
            {"files": [{"path": "app.py", "content": "from cryptography.hazmat.primitives.asymmetric import rsa\n"}]},
        )
        assert scan.data["files_scanned"] == 1

        # 6. CBOM diversity (inline)
        div = await client.call_tool(
            "pqc_analyze_posture",
            {"mode": "diversity", "assets": [{"name": "edge", "algorithms": ["ML-KEM-1024", "ML-DSA-87"]}]},
        )
        assert "post_quantum" in div.data

        # 7. Gap report (inline)
        rep = await client.call_tool(
            "pqc_generate_report",
            {"results": [{"host": "edge.example", "port": 443, "protocol": "tls", "grade": "C"}]},
        )
        assert "# " in rep.data["markdown"]

        # 8. Skills search
        srch = await client.call_tool("pqc_skills_search", {"query": "ML-KEM-1024", "limit": 3})
        assert srch.data["count"] >= 1


async def test_remote_inspect_certs_refuses_private_key():
    mcp = create_server()
    fake_key = "-----BEGIN " + "PRIVATE KEY-----\nMIIBVQIBADANBgkqhkiG9w0BAQEFAASCAT8wggE7AgEAAkEA\n-----END " + "PRIVATE KEY-----"
    async with Client(mcp) as client:
        with pytest.raises(Exception, match="(?i)private key"):
            await client.call_tool("pqc_inspect_certificates", {"pem": fake_key})


def test_public_readonly_auth_fail_closed_invariants(monkeypatch):
    monkeypatch.delenv("MCP_TOKENS_FILE", raising=False)
    monkeypatch.delenv("MCP_ALLOW_NO_AUTH", raising=False)
    monkeypatch.delenv("MCP_PUBLIC_READONLY", raising=False)

    # Even pqc-remote-mcp fails closed on 0.0.0.0 without explicit MCP_PUBLIC_READONLY=1
    with pytest.raises(SystemExit):
        build_auth("http", "0.0.0.0", "pqc:read", allow_public_readonly=True)

    # With MCP_PUBLIC_READONLY=1, ONLY allow_public_readonly=True permits public unauthenticated HTTP
    monkeypatch.setenv("MCP_PUBLIC_READONLY", "1")
    assert build_auth("http", "0.0.0.0", "pqc:read", allow_public_readonly=True) is None

    # Default servers (pqc-posture-mcp / pqc-all-mcp / pqc-skills-mcp) STILL fail closed
    with pytest.raises(SystemExit):
        build_auth("http", "0.0.0.0", "pqc:read", allow_public_readonly=False)
    with pytest.raises(SystemExit):
        build_auth("http", "0.0.0.0", "pqc:read")


def test_healthz_endpoint():
    mcp = create_server()
    app = mcp.http_app(path="/pqc/mcp", stateless_http=True)
    with TestClient(app) as tc:
        resp = tc.get("/healthz")
        assert resp.status_code == 200
        body = resp.json()
        assert body["status"] == "ok"
        assert body["server"] == "pqc-remote-mcp"
        assert body["version"] == __version__
        assert body["mode"] == "public-readonly"
