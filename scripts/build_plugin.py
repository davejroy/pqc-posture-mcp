#!/usr/bin/env python3
# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Generate the Claude Code plugin folder (plugin/) and the marketplace file from the single source of truth.

    python3 scripts/build_plugin.py [--check]

The four skills are copied from src/pqc_skills_mcp/content/skills so there is one copy to edit.
--check exits 1 if plugin/ is out of date (used in CI and the tests).
"""

from __future__ import annotations

import argparse
import filecmp
import json
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC_SKILLS = ROOT / "src/pqc_skills_mcp/content/skills"
PLUGIN = ROOT / "plugin"


def version() -> str:
    for line in (ROOT / "pyproject.toml").read_text().splitlines():
        if line.startswith("version"):
            return line.split("=")[1].strip().strip('"')
    raise SystemExit("no version")


def files(v: str) -> dict[str, str]:
    plugin_json = {
        "name": "pqc-toolkit",
        "version": v,
        "description": "Free open-source Post-Quantum Cryptography (CNSA 2.0) and Zero-Trust MCP toolkit by David J. Roy (daveroythecyberguy) at Tyrvant Technologies LLC.",
        "author": {"name": "David J. Roy (daveroythecyberguy) - Tyrvant Technologies LLC", "url": "https://tyrvant.com"},
        "homepage": "https://tyrvant.com",
        "repository": "https://github.com/davejroy/pqc-posture-mcp",
        "license": "Apache-2.0",
        "keywords": ["post-quantum", "pqc", "cnsa-2.0", "zero-trust", "cbom", "mcp", "tyrvant"],
    }
    mcp = {"mcpServers": {"pqc-toolkit": {
        "command": "uvx",
        "args": ["--from", f"pqc-posture-mcp=={v}", "pqc-all-mcp"],
    }}}
    market = {
        "name": "pqc-toolkit-marketplace",
        "owner": {"name": "Tyrvant Technologies LLC (daveroythecyberguy)", "url": "https://tyrvant.com"},
        "description": "Post-Quantum Cryptography (CNSA 2.0) and Zero-Trust assessment skills and MCP tools by Tyrvant Technologies LLC.",
        "plugins": [{
            "name": "pqc-toolkit",
            "source": "./plugin",
            "description": "PQC readiness (CNSA 2.0) and Zero-Trust architecture skills plus verified MCP probes, formal math solvers, linting, and CBOM.",
            "version": v,
        }],
    }
    return {
        "plugin/.claude-plugin/plugin.json": json.dumps(plugin_json, indent=2) + "\n",
        "plugin/.mcp.json": json.dumps(mcp, indent=2) + "\n",
        ".claude-plugin/marketplace.json": json.dumps(market, indent=2) + "\n",
    }


def build() -> None:
    icon_path = PLUGIN / ".claude-plugin" / "icon.png"
    icon_bytes = icon_path.read_bytes() if icon_path.exists() else None
    if PLUGIN.exists():
        shutil.rmtree(PLUGIN)
    for rel, text in files(version()).items():
        p = ROOT / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    if icon_bytes is not None:
        icon_path.write_bytes(icon_bytes)
    shutil.copytree(SRC_SKILLS, PLUGIN / "skills")


def check() -> list[str]:
    bad = []
    for rel, text in files(version()).items():
        p = ROOT / rel
        if not p.exists() or p.read_text(encoding="utf-8") != text:
            bad.append(rel)
    for src in SRC_SKILLS.rglob("*"):
        if src.is_file():
            dst = PLUGIN / "skills" / src.relative_to(SRC_SKILLS)
            if not dst.exists() or not filecmp.cmp(src, dst, shallow=False):
                bad.append(str(dst.relative_to(ROOT)))
    return bad


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    a = ap.parse_args()
    if a.check:
        problems = check()
        for p in problems:
            print("out of date:", p)
        sys.exit(1 if problems else 0)
    build()
    print("plugin/ and .claude-plugin/marketplace.json written")
