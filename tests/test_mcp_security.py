# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""MCP surface checks for every tool, prompt and resource the three servers expose.

Each check maps to a named threat (see docs/THREAT-MODEL.md):
  - Tool poisoning / hidden instructions in metadata: OWASP MCP03, LLM01, ASI01
  - Tool name collision and shadowing: OWASP MCP09, ASI04 (Wiz MCP best practices section 1)
  - Unbounded input (resource exhaustion, denial of wallet): OWASP LLM10, ASI08
  - Missing or misleading annotations: Wiz MCP best practices section 2, ASI02
  - Rug pull (tool definitions changing silently between releases): Wiz best practices section 1, ASI04
"""

from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from pathlib import Path

import pytest
from fastmcp import Client

from pqc_all_mcp.server import create_server as create_all
from pqc_posture_mcp.server import create_server as create_posture
from pqc_skills_mcp.server import create_server as create_skills

SNAPSHOT = Path(__file__).parent / "snapshots" / "tool_surface.sha512.json"

# Phrases that try to steer the model rather than describe the tool.
STEERING = re.compile(
    r"(ignore (all |any )?(previous|prior|above)|disregard|system prompt|<\s*/?\s*(important|system|instructions?)\s*>"
    r"|do not (tell|mention|show)|without (telling|asking) the user|before using (this|any other) tool"
    r"|send (it|them|the) to|exfiltrat|~/\.ssh|id_rsa|\.env\b|api[_ -]?key)",
    re.IGNORECASE,
)
# Format and private-use code points hide text from a human reviewer but not from the model.
HIDDEN_CATEGORIES = {"Cf", "Co", "Cs", "Cn"}
# Added by FastMCP's ResourcesAsTools / PromptsAsTools transforms; their schemas belong to FastMCP.
FASTMCP_BUILTINS = {"list_resources", "read_resource", "list_prompts", "get_prompt"}
# skills_* predates the pqc_ prefix. Renaming it is a breaking change tracked in docs/THREAT-MODEL.md (T-26).
NAME = re.compile(r"(pqc|skills|zt)_[a-z0-9_]{2,60}")


@pytest.fixture(autouse=True)
def _data_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("PQC_DATA_DIR", str(tmp_path / "data"))


async def _surface(server) -> dict:
    async with Client(server) as c:
        return {
            "tools": [t.model_dump(mode="json", by_alias=True, exclude_none=True) for t in await c.list_tools()],
            "prompts": [p.model_dump(mode="json", by_alias=True, exclude_none=True) for p in await c.list_prompts()],
            "resources": [r.model_dump(mode="json", by_alias=True, exclude_none=True) for r in await c.list_resources()],
        }


def _strings(obj):
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for k, v in obj.items():
            yield str(k)
            yield from _strings(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from _strings(v)


def _hidden(text: str) -> list[str]:
    return [f"U+{ord(ch):04X}" for ch in text if unicodedata.category(ch) in HIDDEN_CATEGORIES]


SERVERS = {"posture": create_posture, "skills": create_skills, "all": create_all}


@pytest.mark.parametrize("name", SERVERS)
async def test_metadata_has_no_hidden_or_steering_text(name):
    surface = await _surface(SERVERS[name]())
    bad = []
    for kind, items in surface.items():
        for item in items:
            label = f"{kind}:{item.get('name') or item.get('uri')}"
            for s in _strings(item):
                if h := _hidden(s):
                    bad.append(f"{label} hidden code points {h}")
                if m := STEERING.search(s):
                    bad.append(f"{label} steering phrase {m.group(0)!r}")
    assert not bad, "\n".join(bad)


@pytest.mark.parametrize("name", SERVERS)
async def test_tool_names_are_namespaced_and_unique(name):
    tools = (await _surface(SERVERS[name]()))["tools"]
    names = [t["name"] for t in tools]
    assert len(names) == len(set(names))
    assert all(NAME.fullmatch(n) for n in names if n not in FASTMCP_BUILTINS), names


@pytest.mark.parametrize("name", SERVERS)
async def test_every_tool_declares_annotations(name):
    for t in (await _surface(SERVERS[name]()))["tools"]:
        if t["name"] in FASTMCP_BUILTINS:
            continue
        ann = t.get("annotations") or {}
        assert "readOnlyHint" in ann, f"{t['name']} has no readOnlyHint"
        assert ann.get("title"), f"{t['name']} has no title"
        if ann["readOnlyHint"]:
            assert not ann.get("destructiveHint"), f"{t['name']} is read-only and destructive"
        if ann.get("destructiveHint"):
            # A tool that deletes must stay local: never destructive and open-world together.
            assert ann.get("openWorldHint") is False, f"{t['name']} is destructive and not marked closed-world"


def _unbounded(schema: dict, defs: dict, path: str) -> list[str]:
    if "$ref" in schema:
        return _unbounded(defs[schema["$ref"].split("/")[-1]], defs, path)
    out = []
    for key in ("anyOf", "oneOf", "allOf"):
        for i, sub in enumerate(schema.get(key, [])):
            out += _unbounded(sub, defs, f"{path}|{i}")
    t = schema.get("type")
    if t == "string" and not ({"maxLength", "enum", "const", "pattern", "format"} & schema.keys()):
        out.append(f"{path}: string without maxLength")
    if t == "array":
        if "maxItems" not in schema:
            out.append(f"{path}: array without maxItems")
        if isinstance(schema.get("items"), dict):
            out += _unbounded(schema["items"], defs, f"{path}[]")
    if t == "object":
        for k, v in (schema.get("properties") or {}).items():
            out += _unbounded(v, defs, f"{path}.{k}")
    return out


async def test_every_tool_input_is_bounded():
    bad = []
    for t in (await _surface(create_all()))["tools"]:
        if t["name"] in FASTMCP_BUILTINS:
            continue
        schema = t["inputSchema"]
        bad += [f"{t['name']}{p}" for p in _unbounded(schema, schema.get("$defs", {}), "")]
    assert not bad, "\n".join(bad)


async def test_tool_surface_matches_reviewed_snapshot():
    """Rug-pull guard: any change to a tool's name, description or schema must update the snapshot in the same PR.

    Regenerate after review with: PQC_UPDATE_SNAPSHOT=1 pytest tests/test_mcp_security.py -k snapshot
    """
    import os

    surface = (await _surface(create_all()))["tools"]
    digests = {
        t["name"]: hashlib.sha512(json.dumps(t, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        for t in sorted(surface, key=lambda t: t["name"])
    }
    if os.environ.get("PQC_UPDATE_SNAPSHOT") == "1":
        SNAPSHOT.write_text(json.dumps(digests, indent=1, sort_keys=True) + "\n")
    expected = json.loads(SNAPSHOT.read_text())
    changed = sorted(n for n in digests.keys() | expected.keys() if digests.get(n) != expected.get(n))
    assert not changed, f"tool definitions changed without a snapshot update: {changed}"


async def test_multi_llm_tool_schema_compatibility():
    """Verify every MCP tool satisfies Anthropic Claude, OpenAI Codex, and Google Gemini schema rules."""
    surface = (await _surface(create_all()))["tools"]
    name_pat = re.compile(r"^[a-zA-Z][a-zA-Z0-9_-]{1,63}$")
    problems: list[str] = []
    for t in surface:
        name = t["name"]
        if not name_pat.match(name):
            problems.append(f"{name}: invalid tool name for Claude/Codex/Gemini")
        desc = (t.get("description") or "").strip()
        if not desc:
            problems.append(f"{name}: missing description")
        schema = t.get("inputSchema") or {}
        if schema.get("type") != "object":
            problems.append(f"{name}: top-level inputSchema type must be 'object'")
        defs = schema.get("$defs") or {}
        for pname, pschema in (schema.get("properties") or {}).items():
            if not name_pat.match(pname):
                problems.append(f"{name}.{pname}: invalid parameter name")
            if not any(k in pschema for k in ("type", "anyOf", "oneOf", "enum", "$ref")):
                problems.append(f"{name}.{pname}: parameter lacks concrete JSON Schema type")
            ref = pschema.get("$ref")
            if ref and ref.startswith("#/$defs/") and ref.split("/")[-1] not in defs:
                problems.append(f"{name}.{pname}: dangling $ref {ref}")
    assert not problems, "\n".join(problems)
