# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Every tool name we tell a model (or a reader) to call must be a tool the v2 servers register.

v2.0.0 renamed the v1 catalogue to `pqc_<verb>_<noun>`. Stale v1 names in served
INSTRUCTIONS, prompts, skills content or the docs make a model call tools that do not
exist. This test lists the registered tools of all four servers and scans:

* the INSTRUCTIONS constants and prompt bodies of every server (bare identifiers);
* skills content and the plugin copy (bare identifiers: they are served text);
* AGENTS.md, README.md, SECURITY.md and the docs (backticked identifiers).

Historical files (CHANGELOG, v1.x release notes) are allowed to name v1 tools.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from fastmcp import Client

from pqc_all_mcp import server as all_server
from pqc_posture_mcp import server as posture_server
from pqc_remote_mcp import server as remote_server
from pqc_skills_mcp import server as skills_server

ROOT = Path(__file__).resolve().parent.parent
TOOLISH = re.compile(r"\b(?:pqc|zt|skills)_[a-z0-9_]*[a-z0-9]\b|\b(?:pqc|zt|skills)_[a-z0-9_]+_(?=\*)")
BACKTICK = re.compile(r"`([^`\n]+)`")

# Opt-in tool that is only registered with PQC_ENABLE_ACK_BACKSLIDE=1 / the ack scope.
OPT_IN_TOOLS = {"pqc_acknowledge_backslide"}

# Identifiers that look tool-like but are not tool names: packages, modules, prompt names,
# scripts, fields and resource ids.
NOT_TOOLS = {
    "pqc_posture_mcp", "pqc_skills_mcp", "pqc_all_mcp", "pqc_remote_mcp", "pqc_mcp_common",
    "pqc_setup", "pqc_mcp", "pqc_sign", "pqc_readiness", "pqc_assess_endpoint",
    "pqc_assessment_report", "pqc_review_build", "zt_design", "zt_assess", "zt_graph", "zt_pqc",
    "zt_statuses", "zt_touchpoints", "pqc_grade", "pqc_level", "pqc_ready", "pqc_ready_count",
    "skills_manifest", "pqc_posture", "pqc_skills",
}

# Historical documents that intentionally record v1 names.
HISTORICAL = {"CHANGELOG.md"}
HISTORICAL_GLOBS = ("docs/RELEASE-NOTES-v1.*.md",)
# Owned by the math-foundations doc; tracked separately and excluded until it is migrated.
PENDING = {"docs/MATHEMATICAL-FOUNDATIONS.md"}


async def _registered() -> set[str]:
    names: set[str] = set()
    for mod in (posture_server, all_server, skills_server, remote_server):
        async with Client(mod.create_server()) as c:
            names |= {t.name for t in await c.list_tools()}
    return names


@pytest.fixture(scope="module")
def registered() -> set[str]:
    import asyncio

    return asyncio.run(_registered()) | OPT_IN_TOOLS


@pytest.fixture(autouse=True)
def _data_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("PQC_DATA_DIR", str(tmp_path / "data"))


def _bad(names: set[str], registered: set[str]) -> set[str]:
    out = set()
    for n in names:
        if n in NOT_TOOLS or n in registered:
            continue
        if n.endswith("_") and any(r.startswith(n) for r in registered):
            continue  # a prefix such as `pqc_skills_*`
        out.add(n)
    return out


def _bare(text: str) -> set[str]:
    return {m.group(0) for m in TOOLISH.finditer(text)}


def _backticked(text: str) -> set[str]:
    found: set[str] = set()
    for m in BACKTICK.finditer(text):
        tok = m.group(1).strip()
        head = re.split(r"[\s(=,]", tok, maxsplit=1)[0]
        if re.fullmatch(r"(?:pqc|zt|skills)_[a-z0-9_]+", head):
            found.add(head)
    return found


def _doc_files() -> list[Path]:
    files = [ROOT / n for n in ("AGENTS.md", "README.md", "SECURITY.md", "ARCHITECTURE.md", "DEPLOY.md",
                                "PRIVACY.md", "ROADMAP.md", "GOVERNANCE.md")]
    files += sorted((ROOT / "docs").rglob("*.md"))
    historical = {p for g in HISTORICAL_GLOBS for p in ROOT.glob(g)}
    return [p for p in files if p.exists() and p.name not in HISTORICAL and p not in historical
            and p.relative_to(ROOT).as_posix() not in PENDING]


def _served_files() -> list[Path]:
    content = ROOT / "src/pqc_skills_mcp/content"
    plugin = ROOT / "plugin"
    return sorted([*content.rglob("*.md"), *plugin.rglob("*.md")])


def test_registered_surface_is_v2(registered):
    assert {"pqc_probe_network", "pqc_skills_read", "pqc_verify_zero_trust", "pqc_analyze_posture"} <= registered
    assert not any(n.startswith(("zt_", "skills_")) for n in registered)


@pytest.mark.parametrize("mod", [posture_server, all_server, skills_server, remote_server],
                         ids=["posture", "all", "skills", "remote"])
def test_instructions_name_only_registered_tools(mod, registered):
    bad = _bad(_bare(mod.INSTRUCTIONS), registered)
    assert not bad, f"{mod.__name__}.INSTRUCTIONS names unregistered tools: {sorted(bad)}"


async def test_served_prompts_name_only_registered_tools(registered):
    hits: dict[str, set[str]] = {}
    for mod in (posture_server, skills_server):
        async with Client(mod.create_server()) as c:
            for p in await c.list_prompts():
                args = {a.name: "x" for a in (p.arguments or []) if a.required}
                res = await c.get_prompt(p.name, args)
                text = "\n".join(getattr(m.content, "text", "") for m in res.messages)
                bad = _bad(_bare(text), registered)
                if bad:
                    hits[p.name] = bad
    assert not hits, f"prompts name unregistered tools: {hits}"


def test_skills_content_and_plugin_name_only_registered_tools(registered):
    hits = {}
    for path in _served_files():
        bad = _bad(_bare(path.read_text(encoding="utf-8")), registered)
        if bad:
            hits[path.relative_to(ROOT).as_posix()] = sorted(bad)
    assert not hits, f"served skills/docs name unregistered tools: {hits}"


def test_docs_name_only_registered_tools(registered):
    hits = {}
    for path in _doc_files():
        bad = _bad(_backticked(path.read_text(encoding="utf-8")), registered)
        if bad:
            hits[path.relative_to(ROOT).as_posix()] = sorted(bad)
    assert not hits, f"docs name unregistered tools (map v1 names via the CHANGELOG v1->v2 table): {hits}"


def test_no_dead_hosted_endpoint_advertised():
    import json

    server = json.loads((ROOT / "server.json").read_text(encoding="utf-8"))
    assert "remotes" not in server, "no hosted remote is live; do not advertise one in server.json"
    for path in [ROOT / "README.md", ROOT / "PRIVACY.md", *_doc_files()]:
        assert "mcp.tyrvant.com/pqc/mcp" not in path.read_text(encoding="utf-8"), path
