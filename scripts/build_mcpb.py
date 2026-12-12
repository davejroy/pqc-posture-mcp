#!/usr/bin/env python3
# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Build the Claude Desktop extension bundles (.mcpb), one per flavor.

    python3 scripts/build_mcpb.py [--out dist] [--flavor posture|skills|all] [--no-pack]

Each bundle is a zip holding manifest.json plus the project source. Claude Desktop
runs it with `uv` (server.type "uv"), so the user needs no Python. Needs the MCPB CLI:
    npm install -g @anthropic-ai/mcpb
The tool list in each manifest is read from the live server, so it cannot drift.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

VERSION = None  # read from pyproject below

FLAVORS = {
    "posture": {
        "script": "pqc-posture-mcp", "entry": "src/pqc_posture_mcp/server.py",
        "display": "PQC Posture Checks",
        "short": "Grade TLS and SSH servers you own for post-quantum key exchange, lint configs, build a CBOM.",
        "long": ("Checks whether your servers offer post-quantum (ML-KEM) key exchange. Read-only probes of TLS and SSH "
                 "endpoints on private networks, config linting, a dated register of PQC facts, and a CycloneDX "
                 "cryptography bill of materials. Only test systems you own or may test."),
    },
    "skills": {
        "script": "pqc-skills-mcp", "entry": "src/pqc_skills_mcp/server.py",
        "display": "PQC Assessment Skills",
        "short": "Zero trust and post-quantum assessment skills, checks, templates and reference docs. No network probes.",
        "long": ("Four assessment skills (zero trust architect, zero trust assessor, PQC readiness, quantum-safe builder), "
                 "79 checks, reference docs, an exception register and fill-in templates. It never touches your network."),
    },
    "all": {
        "script": "pqc-all-mcp", "entry": "src/pqc_all_mcp/server.py",
        "display": "PQC Toolkit (everything)",
        "short": "Posture probes plus the assessment skills, docs and templates, in one install.",
        "long": ("Everything in one extension: TLS and SSH post-quantum probes, config linting, CBOM, and the zero trust "
                 "and PQC assessment skills, checks, docs and templates."),
    },
}

COPY = ["src", "pyproject.toml", "README.md", "LICENSE", "NOTICE", "MANIFEST.sha512"]
SKIP = shutil.ignore_patterns("__pycache__", "*.pyc", ".pytest_cache")


def project_version() -> str:
    for line in (ROOT / "pyproject.toml").read_text().splitlines():
        if line.startswith("version"):
            return line.split("=")[1].strip().strip('"')
    raise SystemExit("version not found in pyproject.toml")


async def live_tools(flavor: str) -> list[dict]:
    from fastmcp import Client
    if flavor == "posture":
        from pqc_posture_mcp.server import create_server
    elif flavor == "skills":
        from pqc_skills_mcp.server import create_server
    else:
        from pqc_all_mcp.server import create_server
    async with Client(create_server()) as c:
        out = []
        for t in sorted(await c.list_tools(), key=lambda t: t.name):
            desc = " ".join((t.description or "").split())
            out.append({"name": t.name, "description": (desc[:140] + "...") if len(desc) > 140 else desc})
        return out


def manifest(flavor: str, version: str) -> dict:
    f = FLAVORS[flavor]
    name = {"posture": "pqc-posture-mcp", "skills": "pqc-skills-mcp", "all": "pqc-toolkit-mcp"}[flavor]
    return {
        "manifest_version": "0.4",
        "name": name,
        "display_name": f["display"],
        "version": version,
        "description": f["short"],
        "long_description": f["long"],
        "author": {"name": "David J. Roy (daveroythecyberguy) - Tyrvant Technologies LLC", "url": "https://tyrvant.com"},
        "repository": {"type": "git", "url": "https://github.com/davejroy/pqc-posture-mcp"},
        "homepage": "https://tyrvant.com",
        "documentation": "https://github.com/davejroy/pqc-posture-mcp#readme",
        "support": "https://github.com/davejroy/pqc-posture-mcp/issues",
        "license": "Apache-2.0",
        "keywords": ["post-quantum", "pqc", "ml-kem", "cbom", "zero-trust"],
        "server": {
            "type": "uv",
            "entry_point": f["entry"],
            "mcp_config": {
                "command": "uv",
                "args": ["run", "--directory", "${__dirname}", f["script"]],
            },
        },
        "user_config": {
            "allowed_targets": {
                "type": "string",
                "title": "Extra addresses you own (optional)",
                "description": ("Leave empty to test only private home and office addresses (10.x, 172.16-31.x, 192.168.x). "
                                "To test more, list addresses or names you own, separated by commas. "
                                "Example: 203.0.113.10,vpn.example.com"),
                "required": False,
                "default": "",
            }
        } if flavor != "skills" else {},
        "compatibility": {"platforms": ["darwin", "win32"]},
        "privacy_policies": [],
    }


def stage(flavor: str, dest: Path, version: str, tools: list[dict]) -> None:
    for item in COPY:
        src = ROOT / item
        if src.is_dir():
            shutil.copytree(src, dest / item, ignore=SKIP)
        else:
            shutil.copy2(src, dest / item)
    m = manifest(flavor, version)
    if flavor != "skills":  # the skills-only server never probes, so it has no targets setting
        m["server"]["mcp_config"]["env"] = {"PQC_ALLOWED_TARGETS": "${user_config.allowed_targets}"}
    m["tools"] = tools
    (dest / "manifest.json").write_text(json.dumps(m, indent=2) + "\n", encoding="utf-8")
    (dest / ".mcpbignore").write_text("__pycache__/\n*.pyc\n.venv/\n", encoding="utf-8")


def _validate_manifest_minimal(m: dict) -> None:
    for key in ("manifest_version", "name", "display_name", "version", "description", "server"):
        if not m.get(key):
            raise SystemExit(f"invalid manifest.json: missing required field {key!r}")


def _pack_zip_deterministic(src_dir: Path, target: Path) -> None:
    files = sorted(p for p in src_dir.rglob("*") if p.is_file())
    with zipfile.ZipFile(target, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for p in files:
            rel = p.relative_to(src_dir).as_posix()
            zi = zipfile.ZipInfo(rel, date_time=(2026, 1, 1, 0, 0, 0))
            zi.compress_type = zipfile.ZIP_DEFLATED
            zf.writestr(zi, p.read_bytes())


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="dist")
    ap.add_argument("--flavor", choices=list(FLAVORS))
    ap.add_argument("--no-pack", action="store_true", help="stage and validate only")
    ap.add_argument("--python-pack", action="store_true", help="pack deterministic zip in pure Python (no npm CLI)")
    ap.add_argument("--keep", help="keep the staging folders under this path")
    a = ap.parse_args()
    version = project_version()
    out = Path(a.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    use_cli = not a.python_pack and bool(shutil.which("mcpb"))
    if not a.no_pack and not a.python_pack and not use_cli:
        raise SystemExit("mcpb CLI not found: npm install -g @anthropic-ai/mcpb (or pass --python-pack)")
    for flavor in ([a.flavor] if a.flavor else list(FLAVORS)):
        tools = asyncio.run(live_tools(flavor))
        with tempfile.TemporaryDirectory() as td:
            dest = Path(a.keep) / flavor if a.keep else Path(td) / flavor
            if a.keep and dest.exists():
                shutil.rmtree(dest)
            dest.mkdir(parents=True)
            stage(flavor, dest, version, tools)
            _validate_manifest_minimal(json.loads((dest / "manifest.json").read_text(encoding="utf-8")))
            if use_cli:
                subprocess.run(["mcpb", "validate", str(dest / "manifest.json")], check=True)
            if not a.no_pack:
                target = out / f"pqc-{flavor}-{version}.mcpb"
                if use_cli:
                    subprocess.run(["mcpb", "pack", str(dest), str(target)], check=True)
                else:
                    _pack_zip_deterministic(dest, target)
                print(f"built {target.name}: {len(tools)} tools")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
