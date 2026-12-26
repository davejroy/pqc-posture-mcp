# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Every v2 argument passed straight to a v1 handler must not accept what that handler rejects.

The v2 tools in tools_v2.py forward their arguments by keyword to the v1 handlers, which validate
again. When a v2 schema allows an enum value or a length that the v1 handler refuses, a call that
looks valid fails with "invalid arguments" (pqc_score_readiness failed on every default call that
way). This test reads each v2 tool's source, finds `handlers["<v1>"](..., kw=param)` forwards of
a v2 parameter unchanged, and compares the two published JSON schemas.
"""

from __future__ import annotations

import ast
import asyncio
import inspect
import textwrap
from pathlib import Path

import pytest
from fastmcp import Client

from pqc_posture_mcp import server, tools_v2

SRC = Path(inspect.getfile(tools_v2)).read_text(encoding="utf-8")


def _forwards() -> list[tuple[str, str, str, str]]:
    """(v2 tool, v2 param, v1 handler, v1 param) for every argument forwarded unchanged."""
    out = []
    for node in ast.walk(ast.parse(textwrap.dedent(SRC))):
        if not isinstance(node, ast.AsyncFunctionDef) or not node.name.startswith("pqc_"):
            continue
        params = {a.arg for a in node.args.args + node.args.kwonlyargs}
        for call in ast.walk(node):
            if not (isinstance(call, ast.Call) and call.args and isinstance(call.args[0], ast.Subscript)):
                continue
            sub = call.args[0]
            if not (isinstance(sub.value, ast.Name) and sub.value.id == "handlers"
                    and isinstance(sub.slice, ast.Constant)):
                continue
            for kw in call.keywords:
                if kw.arg and isinstance(kw.value, ast.Name) and kw.value.id in params:
                    out.append((node.name, kw.value.id, sub.slice.value, kw.arg))
    return out


def _schemas(surface: str) -> dict[str, dict]:
    """Published input schemas, with the opt-in human acknowledgement tool switched on."""
    async def run():
        async with Client(server.create_server(surface=surface)) as c:
            return {t.name: t.input_schema for t in await c.list_tools()}
    mp = pytest.MonkeyPatch()
    mp.setenv("PQC_ENABLE_ACK_BACKSLIDE", "1")
    try:
        return asyncio.run(run())
    finally:
        mp.undo()


# One v2 argument feeds several v1 handlers by `check`, so it can't carry one handler's enum. A bad
# value still fails cleanly: the v1 handler's error lists the valid pillars.
SHARED_ARGS = {("pqc_verify_compliance", "query", "pqc_zt_touchpoints", "pillar")}


def _leaf(prop: dict) -> dict:
    """Unwrap Optional (anyOf with null) to the constrained schema."""
    for alt in prop.get("anyOf", []):
        if alt.get("type") != "null":
            return alt
    return prop


FORWARDS = _forwards()
V2 = _schemas("v2")
V1 = _schemas("v1")


def test_the_scan_finds_forwarded_arguments():
    assert len(FORWARDS) > 40
    assert ("pqc_score_readiness", "system_name", "pqc_cnsa_score", "system_name") in FORWARDS


@pytest.mark.parametrize(("tool", "param", "handler", "hparam"), FORWARDS)
def test_v2_never_allows_what_the_v1_handler_rejects(tool, param, handler, hparam):
    if (tool, param, handler, hparam) in SHARED_ARGS:
        return
    v2 = _leaf(V2[tool]["properties"][param])
    v1_props = V1[handler]["properties"]
    if hparam not in v1_props:
        pytest.fail(f"{tool}.{param} is passed to {handler}({hparam}=...), which has no such argument")
    v1 = _leaf(v1_props[hparam])
    if "enum" in v2 and "enum" in v1:
        extra = set(v2["enum"]) - set(v1["enum"])
        assert not extra, f"{tool}.{param} allows {sorted(extra)} but {handler}.{hparam} rejects them"
    if "enum" in v1 and "enum" not in v2:
        pytest.fail(f"{tool}.{param} takes any string but {handler}.{hparam} accepts only {v1['enum']}")
    if v1.get("maxLength") is not None:
        assert v2.get("maxLength") is not None and v2["maxLength"] <= v1["maxLength"], (
            f"{tool}.{param} maxLength {v2.get('maxLength')} > {handler}.{hparam} maxLength {v1['maxLength']}")
    if v1.get("maxItems") is not None:
        assert v2.get("maxItems") is not None and v2["maxItems"] <= v1["maxItems"], (
            f"{tool}.{param} maxItems {v2.get('maxItems')} > {handler}.{hparam} maxItems {v1['maxItems']}")


def _call(tool: str, args: dict):
    async def run():
        async with Client(server.create_server()) as c:
            return await c.call_tool(tool, args)
    return asyncio.run(run())


def test_score_readiness_works_with_default_arguments(tmp_path, monkeypatch):
    # 2.1.0 forwarded the default export_format="summary" to v1, which rejects it, so every call
    # that left export_format at its default failed with "invalid arguments".
    monkeypatch.setenv("PQC_DATA_DIR", str(tmp_path))
    res = _call("pqc_score_readiness", {})
    assert res.data["grade"] == "N/A"
    assert res.data["badge_svg"].startswith("<svg")


def test_write_cbom_accepts_a_long_but_valid_asset_name(tmp_path, monkeypatch):
    monkeypatch.setenv("PQC_DATA_DIR", str(tmp_path))
    res = _call("pqc_write_cbom", {"action": "add_asset", "name": "n" * 120, "asset_type": "protocol",
                                   "location": "edge.example.com:443"})
    assert res.data["name"] == "n" * 120
