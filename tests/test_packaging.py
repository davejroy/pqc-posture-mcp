# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Packaging stays consistent: versions agree, the plugin copy is current, installers stamp correctly."""

import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _version():
    return re.search(r'^version = "(.+)"', (ROOT / "pyproject.toml").read_text(), re.M).group(1)


def test_versions_agree():
    v = _version()
    import pqc_all_mcp
    import pqc_posture_mcp
    import pqc_remote_mcp
    import pqc_setup
    import pqc_skills_mcp
    assert {m.__version__ for m in (pqc_all_mcp, pqc_posture_mcp, pqc_remote_mcp, pqc_setup, pqc_skills_mcp)} == {v}
    assert json.loads((ROOT / "server.json").read_text())["version"] == v
    assert json.loads((ROOT / "server.json").read_text())["packages"][0]["version"] == v
    gem = json.loads((ROOT / "gemini-extension.json").read_text())
    assert gem["version"] == v and f"pqc-posture-mcp=={v}" in gem["mcpServers"]["pqc-toolkit"]["args"]


def test_plugin_copy_in_sync():
    r = subprocess.run([sys.executable, str(ROOT / "scripts/build_plugin.py"), "--check"], check=False, capture_output=True, text=True)
    assert r.returncode == 0, r.stdout


def test_registry_name_line_in_readme():
    name = json.loads((ROOT / "server.json").read_text())["name"]
    assert f"mcp-name: {name}" in (ROOT / "README.md").read_text()


def test_installers_stamp(tmp_path):
    subprocess.run([sys.executable, str(ROOT / "scripts/build_installers.py"), "--out", str(tmp_path)], check=True,
                   capture_output=True)
    v = _version()
    for fl in ("all", "posture", "skills"):
        sh = (tmp_path / f"install-{fl}.sh").read_text()
        ps = (tmp_path / f"install-{fl}.ps1").read_text()
        assert f'FLAVOR="{fl}"' in sh and f'VERSION="{v}"' in sh
        assert f"$Flavor = '{fl}'" in ps and f"$Version = '{v}'" in ps
        assert 'attestation verify "$TMP/$WHEEL" --repo "$REPO" --signer-workflow "$REPO/.github/workflows/release.yml" --source-ref "refs/tags/v$VERSION"' in sh
        assert 'attestation verify $wheelPath --repo $Repo --signer-workflow "$Repo/.github/workflows/release.yml" --source-ref "refs/tags/v$Version"' in ps
        assert '--require-attestation' in sh and '-RequireAttestation' in ps
        assert "@FLAVOR@" not in sh + ps and "@VERSION@" not in sh + ps
        assert b"\r\n" in (tmp_path / f"install-{fl}.ps1").read_bytes()
        assert b"\r" not in (tmp_path / f"install-{fl}.sh").read_bytes()
