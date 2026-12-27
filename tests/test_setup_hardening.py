# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""pqc-setup hardening: TOML array-of-tables, inline tables, symlinked configs, client CLI failures."""

import json
import os
import subprocess
import sys
import tomllib

import pytest

from pqc_setup import cli


def test_codex_keeps_array_of_tables_after_managed_block(tmp_path):
    p = tmp_path / "config.toml"
    p.write_text('model = "x"\n[mcp_servers."pqc-all"]\ncommand = "old"\n\n[[profiles]]\nname = "keepme"\n'
                 '[[profiles]]\nname = "two"\n')
    _, new, changes = cli.update_codex_toml(p, "all")
    data = tomllib.loads(new)
    assert [x["name"] for x in data["profiles"]] == ["keepme", "two"]
    assert data["model"] == "x"
    assert data["mcp_servers"]["pqc-all"]["command"] == sys.executable
    assert "update  pqc-all" in changes


def test_codex_uninstall_keeps_array_of_tables(tmp_path):
    p = tmp_path / "config.toml"
    p.write_text('[mcp_servers."pqc-all"]\ncommand = "old"\n[mcp_servers."pqc-all".env]\nA = "1"\n'
                 '[[profiles]]\nname = "keepme"\n')
    _, new, changes = cli.update_codex_toml(p, None)
    assert tomllib.loads(new) == {"profiles": [{"name": "keepme"}]}
    assert changes == ["remove  pqc-all"]


@pytest.mark.parametrize("text", [
    '[mcp_servers]\n"pqc-all" = { command = "old" }\n',
    'mcp_servers = { "pqc-all" = { command = "old" } }\n',
    'mcp_servers = { other = { command = "x" } }\n',
    'mcp_servers."pqc-all".command = "old"\n',
])
def test_codex_inline_tables_give_clear_error_not_traceback(tmp_path, text, capsys):
    p = tmp_path / "config.toml"
    p.write_text(text)
    with pytest.raises(cli.SetupError):
        cli.update_codex_toml(p, "all")
    rc = cli.main(["install", "--client", "codex", "--config-path", str(p)])
    assert rc == 2 and p.read_text() == text
    assert "Nothing was changed" in capsys.readouterr().err


def test_codex_header_lookalike_in_multiline_string_fails_closed(tmp_path):
    p = tmp_path / "config.toml"
    text = 'notes = """\n[mcp_servers."pqc-all"]\nkeep this text\n"""\n'
    p.write_text(text)
    with pytest.raises(cli.SetupError):
        cli.update_codex_toml(p, "all")


@pytest.mark.skipif(os.name == "nt", reason="symlinks need privileges on Windows")
def test_atomic_write_follows_symlink_and_keeps_mode(tmp_path):
    assert tmp_path.stat().st_mode & 0o077 == 0
    real = tmp_path / "dotfiles" / "claude.json"
    real.parent.mkdir()
    real.write_text("{}")
    os.chmod(real, 0o640)
    link = tmp_path / "claude.json"
    link.symlink_to(real)
    backup = cli._atomic_write(link, '{"a": 1}\n')
    assert link.is_symlink() and json.loads(real.read_text()) == {"a": 1}
    assert backup is not None and backup.parent == real.parent
    assert oct(real.stat().st_mode & 0o777) == oct(0o640)


def test_run_never_raises(monkeypatch):
    res = cli._run(["definitely-not-a-real-program-pqc", "x"])
    assert res.returncode == 127 and "not found" in res.stderr

    def boom(*a, **k):
        raise subprocess.TimeoutExpired(cmd="claude", timeout=60)

    monkeypatch.setattr(cli.subprocess, "run", boom)
    res = cli._run(["claude", "mcp", "add"])
    assert res.returncode == 124 and "timed out" in res.stderr


def test_run_uses_which_resolution(monkeypatch):
    seen = {}
    monkeypatch.setattr(cli.shutil, "which", lambda name: r"C:\tools\claude.cmd")

    def fake(argv, **k):
        seen["argv"] = argv
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(cli.subprocess, "run", fake)
    cli._run(["claude", "mcp", "list"])
    assert seen["argv"][0] == r"C:\tools\claude.cmd"


def _fake_claude(monkeypatch, script):
    calls = []

    def fake_run(cmd):
        calls.append(cmd)
        return script(cmd, calls)

    monkeypatch.setattr(cli, "_run", fake_run)
    return calls


def test_claude_code_add_first_no_removal_when_new(monkeypatch):
    calls = _fake_claude(monkeypatch, lambda cmd, c: subprocess.CompletedProcess(cmd, 0, "", ""))
    ok, _ = cli._claude_code_replace("pqc-all", ["claude", "mcp", "add", "--scope", "user", "pqc-all"])
    assert ok and len(calls) == 1


def test_claude_code_failed_replace_restores_previous(monkeypatch):
    monkeypatch.setattr(cli, "_claude_user_entry", lambda name: {"command": "old", "args": []})

    def script(cmd, calls):
        if cmd[2] == "add" and len(calls) == 1:
            return subprocess.CompletedProcess(cmd, 1, "", "MCP server pqc-all already exists in user config")
        if cmd[2] == "add":
            return subprocess.CompletedProcess(cmd, 1, "", "boom")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    calls = _fake_claude(monkeypatch, script)
    ok, msg = cli._claude_code_replace("pqc-all", ["claude", "mcp", "add", "--scope", "user", "pqc-all"])
    assert not ok and "restored" in msg
    assert [c[2] for c in calls] == ["add", "remove", "add", "add-json"]
    assert json.loads(calls[-1][-1]) == {"command": "old", "args": []}


def test_claude_code_other_failure_never_removes(monkeypatch):
    calls = _fake_claude(monkeypatch, lambda cmd, c: subprocess.CompletedProcess(cmd, 1, "", "auth error"))
    ok, msg = cli._claude_code_replace("pqc-all", ["claude", "mcp", "add", "--scope", "user", "pqc-all"])
    assert not ok and "auth error" in msg and [c[2] for c in calls] == ["add"]


def test_help_text_uses_v2_tool_names():
    text = " ".join(cli.FLAVOR_BLURB.values())
    assert "zt_*" not in text and "skills_* tools" not in text.replace("pqc_skills_*", "")
    assert "8 ZT/PQC math solvers" in text and "7 " not in text
