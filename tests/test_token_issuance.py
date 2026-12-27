# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""File safety during token rotation, using a deterministic synthetic value."""

import hashlib
import json
import os
import runpy
import sys
from pathlib import Path

import pytest


def issue(monkeypatch, registry, output):
    script = Path(__file__).resolve().parents[1] / "scripts/gen_token.py"
    monkeypatch.setattr("secrets.token_urlsafe", lambda _: "synthetic-value")
    monkeypatch.setattr(sys, "argv", [str(script), "--client-id", "demo", "--scopes", "pqc:read",
                                     "--replace", "--tokens-file", str(registry), "--out", str(output)])
    return runpy.run_path(str(script))["main"]()


def test_private_output_and_hash_only_registry(tmp_path, monkeypatch, capsys):
    registry, output = tmp_path / "registry", tmp_path / "output"
    assert issue(monkeypatch, registry, output) == 0
    assert output.read_text().strip() == "synthetic-value"
    assert json.loads(registry.read_text())["tokens"][0]["sha512"] == hashlib.sha512(b"synthetic-value").hexdigest()
    streams = capsys.readouterr()
    assert "synthetic-value" not in registry.read_text() + streams.out + streams.err
    if os.name == "posix":
        assert all(p.stat().st_mode & 0o077 == 0 for p in (registry, output))


@pytest.mark.parametrize("case", ["existing", "same", "commit-error", "link"])
def test_failed_rotation_preserves_registry(tmp_path, monkeypatch, case):
    registry, output = tmp_path / "registry", tmp_path / "output"
    before = '{"tokens":[{"client_id":"demo"}]}'
    registry.write_text(before)
    if case == "existing":
        output.write_text("unchanged")
    elif case == "same":
        output = registry
    elif case == "link":
        if os.name != "posix":
            pytest.skip("POSIX symlink fixture")
        output.symlink_to(tmp_path / "missing")
    else:
        def refuse(*args):
            raise OSError("commit failed")
        monkeypatch.setattr(os, "replace", refuse)
    with pytest.raises(SystemExit) as err:
        issue(monkeypatch, registry, output)
    assert err.value.code == 2
    assert registry.read_text() == before
    assert not list(tmp_path.glob(".tokens-*"))
    if case == "existing":
        assert output.read_text() == "unchanged"
    elif case == "link":
        assert output.is_symlink() and not output.exists()
    elif case == "commit-error":
        assert not output.exists()
