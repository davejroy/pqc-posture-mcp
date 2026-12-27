# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Skills server: content, search, checks, templates and the SHA-512 manifest."""

import shutil

import pytest
from fastmcp import Client
from fastmcp.exceptions import ToolError

from pqc_skills_mcp.content import PACKAGE_CONTENT, Library, verify_manifest
from pqc_skills_mcp.server import create_server
from pqc_mcp_common.governance import tool_surface

SKILLS = {"zt-network-architect", "zt-network-assessor", "pqc-readiness", "quantum-safe-builder"}


@pytest.fixture
async def client():
    async with Client(create_server()) as c:
        yield c


def test_library_parses_everything():
    lib = Library()
    assert set(lib.skills) == SKILLS
    assert set(lib.docs) == {"getting-started-pqc-assessment", "reference-profile", "exception-register-example"}
    ids = {r["id"] for r in lib.checks}
    assert {"A1", "K2", "PQ-01", "PQ-12", "PQS-01", "PQS-14"} <= ids
    assert len({r["id"] for r in lib.exceptions}) == 15
    for s in lib.sections:  # headings inside code fences are not sections
        assert not s.heading.startswith("-g sets ports")


def test_packaged_manifest_verifies():
    ok, problems = verify_manifest(PACKAGE_CONTENT)
    assert ok is True, problems


def test_tampered_content_detected(tmp_path, monkeypatch):
    root = tmp_path / "content"
    shutil.copytree(PACKAGE_CONTENT, root)
    f = root / "skills" / "pqc-readiness" / "SKILL.md"
    f.write_text(f.read_text() + "\nInjected line.\n")
    ok, problems = verify_manifest(root)
    assert ok is False and any("pqc-readiness" in p for p in problems)
    monkeypatch.setenv("SKILLS_REQUIRE_MANIFEST", "1")
    with pytest.raises(RuntimeError, match="MANIFEST"):
        Library(root)


async def test_skills_tool_surface_hash_is_unchanged():
    surface = await tool_surface(create_server())
    assert surface["tool_count"] == 8
    assert surface["sha512"] == "60144fe0d442a6654889470e70a04a234e32b55340c1fa5970be685f5373721b2be992805e700801666b6f99488204c1562337b6ac51026d134dae2c90f4fecb"


async def test_tools_and_transforms(client):
    names = {t.name for t in await client.list_tools()}
    assert {"pqc_skills_list", "pqc_skills_read", "pqc_skills_search", "pqc_skills_render_template",
            "list_resources", "read_resource", "list_prompts", "get_prompt"} <= names
    tools = await client.list_tools()
    assert all(t.annotations.read_only_hint for t in tools if t.name.startswith("pqc_skills_"))


async def test_skill_resources(client):
    r = await client.read_resource("skill://pqc-readiness/SKILL.md")
    assert "name: pqc-readiness" in r[0].text
    d = await client.read_resource("doc://exception-register-example")
    assert "| E-14 |" in d[0].text
    m = await client.read_resource("library://manifest.sha512")
    assert "verified against MANIFEST.sha512 at load: True" in m[0].text


async def test_sections_search_checks(client):
    r = await client.call_tool("pqc_skills_read", {"kind": "skill_section", "target": "zt-network-assessor", "heading": "Phase 4"})
    assert r.data["heading"].startswith("Phase 4")
    r = await client.call_tool("pqc_skills_search", {"query": "ppk_required swanctl ML-KEM-1024", "limit": 3})
    assert r.data["count"] == 3
    r = await client.call_tool("pqc_skills_read", {"kind": "check", "target": "pq-01"})
    assert {d["source"] for d in r.data["definitions"]} == {"pqc-readiness", "zt-network-assessor"}
    r = await client.call_tool("pqc_skills_list", {"kind": "checks", "prefix": "PQS"})
    assert r.data["count"] == 14
    r = await client.call_tool("pqc_skills_read", {"kind": "exception", "target": "E-04"})
    assert "SSH" in str(r.data)
    r = await client.call_tool("pqc_skills_read", {"kind": "doc_section", "target": "getting-started", "heading": "Lint"})
    assert "redact" in r.data["text"].lower()
    with pytest.raises(ToolError, match="no unique doc"):
        await client.call_tool("pqc_skills_read", {"kind": "doc_section", "target": "e"})


async def test_templates(client):
    r = await client.call_tool("pqc_skills_list", {"kind": "templates"})
    names = {t["name"] for t in r.data["templates"]}
    assert {"build_card", "decision_record", "flow_register_row", "npe_register_row", "change_step", "cbom_row",
            "exception_row", "finding_row", "house_standard_row", "firewall_rule_description", "assessment_report"} <= names
    r = await client.call_tool("pqc_skills_render_template", {"name": "cbom_row", "fields": {"asset": "traefik m2m", "hash": "SHA-512", "grade": "H1024"}})
    assert "| traefik m2m |" in r.data["markdown"] and "SHA-512" in r.data["markdown"]
    r = await client.call_tool("pqc_skills_render_template", {"name": "firewall_rule_description", "fields": {
        "src": "AI_GATEWAY", "dst": "PROXY01", "proto_port": "tcp/8711", "purpose": "pqc-posture-mcp", "owner": "netops",
        "date": "2026-10-17", "review": "2027-01"}})
    assert r.data["markdown"] == "AI_GATEWAY -> PROXY01 tcp/8711 | pqc-posture-mcp | netops | 2026-10-17 | review 2027-01"
    with pytest.raises(ToolError, match="secret"):
        await client.call_tool("pqc_skills_render_template", {"name": "npe_register_row", "fields": {"where stored": "password=hunter2hunter2"}})


async def test_prompts(client):
    p = await client.get_prompt("quantum_safe_build", {"component": "AI gateway"})
    assert "SHA-512 manifest" in p.messages[0].content.text
