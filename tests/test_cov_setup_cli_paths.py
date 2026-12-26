# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""pqc-setup: behaviour of every install / uninstall / status / doctor path and the module entry points.

Every test runs against a throwaway home directory (HOME, USERPROFILE, APPDATA, LOCALAPPDATA and
XDG_* all point into tmp_path), with client CLI detection (shutil.which) and the client CLI runner
(cli._run) replaced by fakes. No test reads or writes a real client config or starts a real program.
"""

from __future__ import annotations

import json
import runpy
import subprocess
import sys
import tomllib
import warnings
from pathlib import Path
from types import SimpleNamespace

import pytest

from pqc_setup import cli

FIPS_OFF = {"fips_active": False, "os_kernel_fips": False, "python_openssl": False,
            "openssl_cli_detail": "inactive"}
FIPS_ON = {"fips_active": True, "os_kernel_fips": True, "python_openssl": True,
           "openssl_cli_detail": "fips provider active"}


# ----------------------------------------------------------------- fixtures & helpers

@pytest.fixture
def env(tmp_path, monkeypatch):
    """Isolated home, fake PATH lookups and a recording fake for every client CLI call."""
    home = tmp_path / "home"
    home.mkdir()
    for var in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(var, str(home))
    monkeypatch.setenv("APPDATA", str(tmp_path / "appdata"))
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "localappdata"))
    for var, sub in (("XDG_CONFIG_HOME", ".config"), ("XDG_DATA_HOME", ".local/share"),
                     ("XDG_STATE_HOME", ".local/state"), ("XDG_CACHE_HOME", ".cache")):
        monkeypatch.setenv(var, str(home / sub))
    for var in ("CODEX_HOME", "PQC_FIPS_MODE", "PQC_FIPS_STRICT", "PQC_ALLOWED_TARGETS", "PQC_DEFAULT_ALLOWED"):
        monkeypatch.delenv(var, raising=False)

    state = SimpleNamespace(home=home, tools={}, calls=[], respond=None)
    monkeypatch.setattr(cli.shutil, "which", lambda name, *a, **k: state.tools.get(name))
    monkeypatch.setattr(cli, "is_wsl", lambda: False)

    def fake_run(cmd):
        state.calls.append(cmd)
        if state.respond is not None:
            return state.respond(cmd)
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(cli, "_run", fake_run)
    return state


def run(args, capsys):
    rc = cli.main(args)
    captured = capsys.readouterr()
    return rc, captured.out, captured.err


def desktop_path() -> Path:
    """Platform-appropriate Claude Desktop config path inside the isolated home."""
    return cli.desktop_config_candidates()[0]


def backups(path: Path) -> list[Path]:
    return sorted(path.parent.glob(f"{path.name}.bak-*"))


def write_json(path: Path, data) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


# ----------------------------------------------------------------- locating clients

def test_windows_candidates_skip_missing_appdata_and_list_store_installs_sorted(tmp_path):
    local = tmp_path / "local"
    found = []
    for pkg in ("Claude_zz9", "Claude_aa1"):
        p = local / "Packages" / pkg / "LocalCache" / "Roaming" / "Claude" / "claude_desktop_config.json"
        p.parent.mkdir(parents=True)
        p.write_text("{}")
        found.append(p)
    (local / "Packages" / "NotClaude_x").mkdir()

    out = cli.desktop_config_candidates("Windows", {"LOCALAPPDATA": str(local)}, tmp_path)

    assert out == sorted(found)
    assert cli.desktop_config_candidates("Windows", {}, tmp_path) == []


def test_find_desktop_config_prefers_existing_file_then_existing_folder_then_none(tmp_path):
    no_folder = tmp_path / "missing" / "c.json"
    folder_only = tmp_path / "folder" / "c.json"
    folder_only.parent.mkdir()
    has_file = tmp_path / "file" / "c.json"
    has_file.parent.mkdir()
    has_file.write_text("{}")

    assert cli.find_desktop_config([no_folder, folder_only, has_file]) == has_file
    assert cli.find_desktop_config([no_folder, folder_only]) == folder_only
    assert cli.find_desktop_config([no_folder]) is None


def test_codex_config_path_honours_codex_home_then_falls_back_to_home(tmp_path):
    assert cli.codex_config_path(tmp_path, {"CODEX_HOME": str(tmp_path / "cx")}) == tmp_path / "cx" / "config.toml"
    assert cli.codex_config_path(tmp_path, {}) == tmp_path / ".codex" / "config.toml"


def test_gemini_and_cursor_configs_live_under_home(tmp_path):
    assert cli.gemini_config_path(tmp_path) == tmp_path / ".gemini" / "settings.json"
    assert cli.cursor_config_path(tmp_path) == tmp_path / ".cursor" / "mcp.json"


@pytest.mark.parametrize(("proc_version", "expected"), [
    ("Linux version 6.6.36-microsoft-standard-WSL2 (gcc)", True),
    ("Linux version 6.8.0-45-generic (gcc)", False),
    (OSError("no /proc here"), False),
])
def test_is_wsl_detects_microsoft_kernel_and_treats_unreadable_proc_as_not_wsl(monkeypatch, proc_version, expected):
    def read_text():
        if isinstance(proc_version, Exception):
            raise proc_version
        return proc_version

    seen = []

    def fake_path(p):
        seen.append(str(p))
        return SimpleNamespace(read_text=read_text)

    monkeypatch.setattr(cli, "Path", fake_path)
    assert cli.is_wsl() is expected
    assert seen == ["/proc/version"]


# ----------------------------------------------------------------- JSON config editing

def test_load_config_treats_whitespace_only_file_as_empty_config(tmp_path):
    p = tmp_path / "c.json"
    p.write_text("  \n\t\n")
    assert cli.load_config(p) == {}


def test_install_refuses_json_that_is_not_an_object_and_leaves_it_untouched(env, tmp_path, capsys):
    p = tmp_path / "c.json"
    p.write_text("[1, 2]")
    rc, _, err = run(["install", "--client", "desktop", "--config-path", str(p)], capsys)
    assert rc == 2 and "does not hold a JSON object" in err and "Nothing was changed" in err
    assert p.read_text() == "[1, 2]" and backups(p) == []


def test_build_config_rejects_unknown_flavor():
    with pytest.raises(cli.SetupError, match="Unknown flavor 'gold'"):
        cli.build_config({}, "gold")


def test_install_refuses_config_whose_mcpServers_is_not_an_object(env, tmp_path, capsys):
    p = write_json(tmp_path / "c.json", {"mcpServers": ["pqc-all"]})
    before = p.read_text()
    rc, _, err = run(["install", "--client", "cursor", "--config-path", str(p)], capsys)
    assert rc == 2 and "mcpServers entry that is not an object" in err
    assert p.read_text() == before and backups(p) == []


@pytest.mark.parametrize("cfg", [{"theme": "dark"}, {"mcpServers": "not-a-table"}])
def test_remove_config_without_server_table_changes_nothing(cfg):
    new, changes = cli.remove_config(cfg)
    assert new == cfg and changes == []


def test_atomic_write_failure_removes_temp_file_and_keeps_original(tmp_path, monkeypatch):
    p = tmp_path / "c.json"
    p.write_text('{"old": true}\n')

    def fail_replace(src, dst):
        raise OSError("disk full")

    monkeypatch.setattr(cli.os, "replace", fail_replace)
    with pytest.raises(OSError, match="disk full"):
        cli._atomic_write(p, '{"new": true}\n')
    assert p.read_text() == '{"old": true}\n'
    assert list(tmp_path.glob(".pqc-setup-*.tmp")) == []
    assert [b.read_text() for b in backups(p)] == ['{"old": true}\n']


def test_atomic_write_reraises_original_error_when_temp_cleanup_also_fails(tmp_path, monkeypatch):
    p = tmp_path / "c.json"

    def fail_replace(src, dst):
        raise OSError("disk full")

    def fail_unlink(path):
        raise OSError("file locked")

    monkeypatch.setattr(cli.os, "replace", fail_replace)
    monkeypatch.setattr(cli.os, "unlink", fail_unlink)
    with pytest.raises(OSError, match="disk full"):
        cli._atomic_write(p, "{}\n")
    assert not p.exists()


# ----------------------------------------------------------------- Codex TOML editing

def test_codex_header_lookalike_that_closes_a_string_fails_closed(env, tmp_path, capsys):
    # The "[other] # ..." line both closes the multi-line string and looks like a table header, so
    # stripping the managed-looking block would drop string content: pqc-setup must refuse.
    p = tmp_path / "config.toml"
    text = 'notes = """\n[mcp_servers."pqc-all"]\n[other] # """\n'
    p.write_text(text)
    assert tomllib.loads(text)["notes"] == '[mcp_servers."pqc-all"]\n[other] # '

    with pytest.raises(cli.SetupError, match="would also change other settings"):
        cli.update_codex_toml(p, "all")
    rc, _, err = run(["install", "--client", "codex", "--config-path", str(p)], capsys)
    assert rc == 2 and "Nothing was changed" in err
    assert p.read_text() == text and backups(p) == []


def test_codex_whitespace_only_file_gets_a_fresh_block(tmp_path):
    p = tmp_path / "config.toml"
    p.write_text("\n   \n")
    old, new, changes = cli.update_codex_toml(p, "posture")
    assert old == "\n   \n"
    assert new == cli.codex_toml_block("posture")
    assert changes == ["add     pqc-posture"]


def test_codex_post_merge_guard_refuses_when_block_would_land_inside_an_array_table(tmp_path, monkeypatch):
    # Defence in depth: even if the pre-strip check let an [[mcp_servers]] array through, the
    # second guard must notice the new block merging into the array element and refuse.
    monkeypatch.setattr(cli, "_verify_codex_strip", lambda path, old_data, base: None)
    p = tmp_path / "config.toml"
    p.write_text('[[mcp_servers]]\nname = "x"\n')
    with pytest.raises(cli.SetupError, match="unexpected change to other settings"):
        cli.update_codex_toml(p, "all")
    assert p.read_text() == '[[mcp_servers]]\nname = "x"\n'


@pytest.mark.parametrize("command", ["install", "uninstall"])
def test_codex_array_of_tables_mcp_servers_is_refused_with_clear_message(env, tmp_path, capsys, command):
    p = tmp_path / "config.toml"
    p.write_text('[[mcp_servers]]\nname = "x"\n')
    rc, _, err = run([command, "--client", "codex", "--config-path", str(p)], capsys)
    assert rc == 2 and "Nothing was changed" in err
    assert p.read_text() == '[[mcp_servers]]\nname = "x"\n'


def test_codex_reinstall_reports_keep_and_writes_nothing(env, capsys):
    p = env.home / ".codex" / "config.toml"
    rc, out, _ = run(["install", "--client", "codex", "--flavor", "skills"], capsys)
    assert rc == 0 and "add     pqc-skills" in out and "Done. Start a new Codex session" in out
    assert "Backup saved" not in out and backups(p) == []
    first = p.read_text()
    assert tomllib.loads(first)["mcp_servers"]["pqc-skills"]["args"] == ["-m", "pqc_skills_mcp.server"]

    rc, out, _ = run(["install", "--client", "codex", "--flavor", "skills"], capsys)
    assert rc == 0 and "keep    pqc-skills (already set up)" in out and "No change needed." in out
    assert p.read_text() == first and backups(p) == []


def test_codex_dry_run_lists_changes_but_writes_nothing(env, tmp_path, capsys):
    p = tmp_path / "config.toml"
    p.write_text('model = "m"\n')
    rc, out, _ = run(["install", "--client", "codex", "--config-path", str(p), "--dry-run"], capsys)
    assert rc == 0 and "add     pqc-all" in out and "(dry run: nothing was written)" in out
    assert "Next:" not in out
    assert p.read_text() == 'model = "m"\n' and backups(p) == []


# ----------------------------------------------------------------- client CLI runner

def test_run_reports_os_error_as_exit_126_without_raising(monkeypatch):
    monkeypatch.setattr(cli.shutil, "which", lambda name, *a, **k: None)

    def denied(*a, **k):
        raise PermissionError("permission denied")

    monkeypatch.setattr(cli.subprocess, "run", denied)
    res = cli._run(["claude", "mcp", "list"])
    assert res.returncode == 126 and "could not run 'claude'" in res.stderr and "permission denied" in res.stderr


@pytest.mark.parametrize(("content", "expected"), [
    (None, None),
    ("{ not json", None),
    ("[1, 2]", None),
    ('{"mcpServers": null}', None),
    ('{"mcpServers": {"pqc-all": "just-a-string"}}', None),
    ('{"mcpServers": {"pqc-all": {"command": "old", "args": []}}}', {"command": "old", "args": []}),
])
def test_claude_user_entry_returns_only_a_valid_entry_snapshot(tmp_path, content, expected):
    if content is not None:
        (tmp_path / ".claude.json").write_text(content)
    assert cli._claude_user_entry("pqc-all", tmp_path) == expected


def test_claude_user_entry_defaults_to_the_user_home(env):
    write_json(env.home / ".claude.json", {"mcpServers": {"pqc-skills": {"command": "c"}}})
    assert cli._claude_user_entry("pqc-skills") == {"command": "c"}


ADD = ["claude", "mcp", "add", "--scope", "user", "pqc-all"]


def _script(env, steps):
    """Answer successive client CLI calls with (returncode, stderr) pairs."""
    queue = list(steps)

    def respond(cmd):
        rc, err = queue.pop(0)
        return subprocess.CompletedProcess(cmd, rc, "", err)

    env.respond = respond


def test_claude_code_replace_updates_an_existing_entry(env):
    _script(env, [(1, "MCP server pqc-all already exists"), (0, ""), (0, "")])
    assert cli._claude_code_replace("pqc-all", ADD) == (True, "Updated.")
    assert [c[2] for c in env.calls] == ["add", "remove", "add"]


def test_claude_code_replace_stops_when_old_entry_cannot_be_removed(env):
    _script(env, [(1, "already exists"), (1, "permission denied")])
    ok, msg = cli._claude_code_replace("pqc-all", ADD)
    assert not ok and msg == "could not replace the existing entry: permission denied"
    assert [c[2] for c in env.calls] == ["add", "remove"]


def test_claude_code_replace_with_silent_failure_reports_exit_code(env):
    _script(env, [(3, "")])
    assert cli._claude_code_replace("pqc-all", ADD) == (False, "exit code 3")


@pytest.mark.parametrize(("snapshot", "expected_calls"), [
    (None, ["add", "remove", "add"]),
    ({"command": "old"}, ["add", "remove", "add", "add-json"]),
])
def test_claude_code_replace_says_when_previous_entry_could_not_be_restored(env, monkeypatch, snapshot,
                                                                           expected_calls):
    monkeypatch.setattr(cli, "_claude_user_entry", lambda name: snapshot)
    _script(env, [(1, "already exists"), (0, ""), (1, "bad args"), (1, "restore failed")])
    ok, msg = cli._claude_code_replace("pqc-all", ADD)
    assert not ok and msg.startswith("bad args") and "could not be restored" in msg
    assert [c[2] for c in env.calls] == expected_calls


# ----------------------------------------------------------------- install

@pytest.mark.parametrize(("want", "detected", "expected"), [
    ("auto", {}, ["print"]),
    ("auto", {"desktop_cfg": Path("c.json"), "have_code": True, "have_codex": True, "have_gemini": True,
              "have_cursor": True}, ["desktop", "code", "codex", "gemini", "cursor"]),
    ("auto", {"have_gemini": True}, ["gemini"]),
    ("codex", {}, ["codex"]),
])
def test_pick_clients_auto_selects_detected_clients_and_explicit_choice_wins(want, detected, expected):
    args = {"desktop_cfg": None, "have_code": False, **detected}
    assert cli._pick_clients(want, **args) == expected


def test_install_auto_sets_up_every_detected_client(env, capsys):
    desk = desktop_path()
    desk.parent.mkdir(parents=True)
    (env.home / ".cursor").mkdir()
    env.tools.update({"claude": "/fake/bin/claude", "codex": "/fake/bin/codex", "gemini": "/fake/bin/gemini"})

    rc, out, _ = run(["install"], capsys)

    assert rc == 0
    for path in (desk, env.home / ".gemini" / "settings.json", env.home / ".cursor" / "mcp.json"):
        assert json.loads(path.read_text())["mcpServers"]["pqc-all"]["args"] == ["-m", "pqc_all_mcp.server"]
    codex = tomllib.loads((env.home / ".codex" / "config.toml").read_text())
    assert codex["mcp_servers"]["pqc-all"]["command"] == sys.executable
    assert env.calls == [
        ["claude", "mcp", "add", "--scope", "user", "pqc-all", "--", sys.executable, "-m", "pqc_all_mcp.server"],
        ["claude", "mcp", "remove", "--scope", "user", "pqc-posture"],
        ["claude", "mcp", "remove", "--scope", "user", "pqc-skills"],
    ]
    assert "Added. Start a new Claude Code session" in out and "Next: ask your AI assistant" in out


def test_install_auto_with_nothing_detected_prints_configs_and_writes_nothing(env, capsys):
    rc, out, _ = run(["install", "--flavor", "posture"], capsys)
    assert rc == 0 and "=== JSON" in out and "pqc_posture_mcp.server" in out
    assert list(env.home.iterdir()) == [] and env.calls == []


@pytest.mark.parametrize(("tools", "expect_print"), [({}, True), ({"claude": "/fake/bin/claude"}, False)])
def test_install_on_wsl_skips_claude_desktop(env, monkeypatch, capsys, tools, expect_print):
    monkeypatch.setattr(cli, "is_wsl", lambda: True)
    desk = desktop_path()
    desk.parent.mkdir(parents=True)
    env.tools.update(tools)

    rc, out, _ = run(["install"], capsys)

    assert rc == 0 and "this looks like WSL" in out and "install.ps1" in out
    assert not desk.exists()
    assert ("=== JSON" in out) is expect_print
    assert bool(env.calls) is not expect_print


def test_install_desktop_without_settings_folder_fails_with_guidance(env, capsys):
    rc, out, _ = run(["install", "--client", "desktop"], capsys)
    assert rc == 1 and "its settings folder was not found" in out and "Next:" not in out
    assert not desktop_path().exists()


def test_install_claude_code_without_cli_prints_the_commands_and_fails(env, capsys):
    rc, out, _ = run(["install", "--client", "code", "--flavor", "skills"], capsys)
    assert rc == 1 and "the 'claude' command was not found" in out
    assert "claude mcp add --scope user pqc-skills -- " in out
    assert env.calls == []


def test_install_claude_code_dry_run_runs_nothing(env, capsys):
    env.tools["claude"] = "/fake/bin/claude"
    rc, out, _ = run(["install", "--client", "code", "--dry-run"], capsys)
    assert rc == 0 and "Claude Code: claude mcp add --scope user pqc-all" in out
    assert env.calls == [] and "Next:" not in out


def test_install_claude_code_removes_other_flavors_only_after_the_new_one_is_added(env, capsys):
    env.tools["claude"] = "/fake/bin/claude"
    rc, out, _ = run(["install", "--client", "code", "--flavor", "posture", "--targets", "lab.example.com"], capsys)
    assert rc == 0
    assert env.calls[0][:6] == ["claude", "mcp", "add", "--scope", "user", "pqc-posture"]
    assert "PQC_ALLOWED_TARGETS=lab.example.com" in env.calls[0]
    assert env.calls[1:] == [["claude", "mcp", "remove", "--scope", "user", "pqc-all"],
                             ["claude", "mcp", "remove", "--scope", "user", "pqc-skills"]]
    assert "Extra test targets allowed: lab.example.com" in out


def test_install_claude_code_failure_keeps_other_flavors_and_returns_1(env, capsys):
    env.tools["claude"] = "/fake/bin/claude"
    env.respond = lambda cmd: subprocess.CompletedProcess(cmd, 1, "", "auth error")
    rc, out, _ = run(["install", "--client", "code"], capsys)
    assert rc == 1 and "Failed: auth error" in out and "Next:" not in out
    assert [c[2] for c in env.calls] == ["add"]


# ----------------------------------------------------------------- uninstall

def test_uninstall_dry_run_lists_removals_without_writing(env, tmp_path, capsys):
    p = write_json(tmp_path / "c.json", {"mcpServers": {"pqc-all": {"command": "x"}, "other": {}}})
    before = p.read_text()
    rc, out, _ = run(["uninstall", "--client", "desktop", "--config-path", str(p), "--dry-run"], capsys)
    assert rc == 0 and "remove  pqc-all" in out and "Done." not in out
    assert p.read_text() == before and backups(p) == []


def test_uninstall_with_nothing_of_ours_says_so_and_writes_nothing(env, tmp_path, capsys):
    p = write_json(tmp_path / "c.json", {"mcpServers": {"other": {"command": "x"}}})
    before = p.read_text()
    rc, out, _ = run(["uninstall", "--client", "desktop", "--config-path", str(p)], capsys)
    assert rc == 0 and "nothing of ours was in it" in out
    assert p.read_text() == before and backups(p) == []


def test_uninstall_does_not_claim_a_backup_when_config_vanished_mid_run(env, tmp_path, monkeypatch, capsys):
    p = write_json(tmp_path / "c.json", {"mcpServers": {"pqc-skills": {"command": "x"}, "other": {"command": "o"}}})
    real_load = cli.load_config

    def load_then_vanish(path):
        data = real_load(path)
        path.unlink()  # another program removes the file between our read and our write
        return data

    monkeypatch.setattr(cli, "load_config", load_then_vanish)
    rc, out, _ = run(["uninstall", "--client", "desktop", "--config-path", str(p)], capsys)
    assert rc == 0 and "Done." in out and "Backup saved" not in out
    assert json.loads(p.read_text()) == {"mcpServers": {"other": {"command": "o"}}}


def test_uninstall_auto_removes_ours_from_every_client_and_keeps_the_rest(env, capsys):
    ours_and_other = {"mcpServers": {"pqc-all": {"command": "x"}, "other": {"command": "o"}}}
    desk = write_json(desktop_path(), ours_and_other)
    gem = write_json(env.home / ".gemini" / "settings.json", ours_and_other)
    cur = write_json(env.home / ".cursor" / "mcp.json", ours_and_other)
    cx = env.home / ".codex" / "config.toml"
    cx.parent.mkdir()
    cx.write_text('[mcp_servers.other]\ncommand = "o"\n\n[mcp_servers."pqc-all"]\ncommand = "x"\n')
    env.tools["claude"] = "/fake/bin/claude"
    env.respond = lambda cmd: subprocess.CompletedProcess(cmd, 0 if cmd[-1] == "pqc-all" else 1, "", "")

    rc, out, _ = run(["uninstall"], capsys)

    assert rc == 0
    for path in (desk, gem, cur):
        assert json.loads(path.read_text()) == {"mcpServers": {"other": {"command": "o"}}}
        assert len(backups(path)) == 1
    assert tomllib.loads(cx.read_text()) == {"mcp_servers": {"other": {"command": "o"}}}
    assert len(backups(cx)) == 1
    assert env.calls == [["claude", "mcp", "remove", "--scope", "user", n]
                         for n in ("pqc-all", "pqc-posture", "pqc-skills")]
    assert out.count("Claude Code: removed") == 1 and "Claude Code: removed pqc-all" in out
    assert "Restart Gemini CLI / Antigravity." in out and "Reload Cursor MCP servers." in out
    assert "uv tool uninstall pqc-posture-mcp" in out


def test_uninstall_claude_code_dry_run_runs_nothing(env, capsys):
    env.tools["claude"] = "/fake/bin/claude"
    rc, _, _ = run(["uninstall", "--client", "code", "--dry-run"], capsys)
    assert rc == 0 and env.calls == []


@pytest.mark.parametrize(("text", "flags", "expect"), [
    ('[mcp_servers.other]\ncommand = "o"\n', [], "nothing of ours was in it"),
    ('[mcp_servers."pqc-all"]\ncommand = "x"\n', ["--dry-run"], "remove  pqc-all"),
])
def test_uninstall_codex_without_ours_or_in_dry_run_writes_nothing(env, tmp_path, capsys, text, flags, expect):
    p = tmp_path / "config.toml"
    p.write_text(text)
    rc, out, _ = run(["uninstall", "--client", "codex", "--config-path", str(p), *flags], capsys)
    assert rc == 0 and expect in out
    assert p.read_text() == text and backups(p) == []


def test_uninstall_codex_does_not_claim_a_backup_when_config_vanished_mid_run(env, tmp_path, monkeypatch, capsys):
    p = tmp_path / "config.toml"
    p.write_text('model = "m"\n\n[mcp_servers."pqc-all"]\ncommand = "x"\n')
    real_update = cli.update_codex_toml

    def update_then_vanish(path, flavor, *a, **k):
        result = real_update(path, flavor, *a, **k)
        path.unlink()
        return result

    monkeypatch.setattr(cli, "update_codex_toml", update_then_vanish)
    rc, out, _ = run(["uninstall", "--client", "codex", "--config-path", str(p)], capsys)
    assert rc == 0 and "remove  pqc-all" in out and "Backup saved" not in out
    assert tomllib.loads(p.read_text()) == {"model": "m"}


# ----------------------------------------------------------------- status

@pytest.fixture
def fips_off(monkeypatch):
    from pqc_mcp_common import fips
    monkeypatch.setattr(fips, "fips_status", lambda: dict(FIPS_OFF))


def test_status_lists_our_servers_per_client(env, fips_off, capsys):
    write_json(desktop_path(), {"mcpServers": {"pqc-all": {}, "other": {}}})
    cx = env.home / ".codex" / "config.toml"
    cx.parent.mkdir()
    cx.write_text('[mcp_servers.other]\ncommand = "o"\n')
    write_json(env.home / ".gemini" / "settings.json", {"mcpServers": {"pqc-posture": {}}})
    write_json(env.home / ".cursor" / "mcp.json", {"mcpServers": {"pqc-skills": {}, "pqc-all": {}}})
    env.tools["claude"] = "/fake/bin/claude"

    rc, out, _ = run(["status"], capsys)

    assert rc == 0
    assert f"pqc-setup {cli.__version__}, Python" in out
    assert f"Claude Desktop ({desktop_path()}): pqc-all" in out
    assert "Claude Code: 'claude' found, run: claude mcp list" in out
    assert f"OpenAI Codex CLI ({cx}): not set up" in out
    assert "Gemini CLI / Antigravity (" in out and "): pqc-posture" in out
    assert "Cursor (" in out and "): pqc-all, pqc-skills" in out
    assert "FIPS 140-3 posture: active=False (os=False, openssl=False)" in out
    assert env.calls == []


def test_status_with_nothing_installed(env, fips_off, capsys):
    rc, out, _ = run(["status"], capsys)
    assert rc == 0
    assert "Claude Desktop: settings folder not found" in out
    assert "Claude Code: 'claude' not found" in out
    assert "OpenAI Codex CLI: not detected" in out
    assert "Gemini CLI / Antigravity: not detected" in out
    assert "Cursor" not in out
    assert list(env.home.iterdir()) == []


def test_status_with_clients_present_but_no_configs_yet(env, fips_off, capsys):
    desktop_path().parent.mkdir(parents=True)
    env.tools.update({"codex": "/fake/bin/codex", "gemini": "/fake/bin/gemini"})
    rc, out, _ = run(["status"], capsys)
    assert rc == 0
    assert f"Claude Desktop: no config yet at {desktop_path()}" in out
    assert f"OpenAI Codex CLI: no config yet at {env.home / '.codex' / 'config.toml'}" in out
    assert f"Gemini CLI / Antigravity: no config yet at {env.home / '.gemini' / 'settings.json'}" in out


def test_status_stops_with_1_on_invalid_desktop_config(env, fips_off, tmp_path, capsys):
    p = tmp_path / "c.json"
    p.write_text("{ nope")
    rc, out, _ = run(["status", "--config-path", str(p)], capsys)
    assert rc == 1 and "Claude Desktop:" in out and "not valid JSON" in out
    assert "Claude Code:" not in out and p.read_text() == "{ nope"


def test_status_reports_invalid_codex_gemini_and_cursor_files_without_failing(env, fips_off, tmp_path, capsys):
    p = write_json(tmp_path / "c.json", {"mcpServers": {}})
    cx = env.home / ".codex" / "config.toml"
    cx.parent.mkdir()
    cx.write_text("[broken\n")
    gm = env.home / ".gemini" / "settings.json"
    gm.parent.mkdir()
    gm.write_text("{ bad")
    cu = env.home / ".cursor" / "mcp.json"
    cu.parent.mkdir()
    cu.write_text("[1]")

    rc, out, _ = run(["status", "--config-path", str(p)], capsys)

    assert rc == 0
    assert f"Claude Desktop ({p}): not set up" in out
    assert f"OpenAI Codex CLI ({cx}): invalid TOML" in out
    assert "Gemini CLI / Antigravity: " in out and "is not valid JSON" in out
    assert "Cursor: " in out and "does not hold a JSON object" in out
    assert "FIPS 140-3 posture:" in out
    assert (cx.read_text(), gm.read_text(), cu.read_text()) == ("[broken\n", "{ bad", "[1]")


def test_status_reports_codex_array_of_tables_instead_of_crashing(env, fips_off, capsys):
    cx = env.home / ".codex" / "config.toml"
    cx.parent.mkdir()
    cx.write_text('[[mcp_servers]]\nname = "x"\n')
    rc, out, _ = run(["status"], capsys)
    assert rc == 0 and "OpenAI Codex CLI (" in out and "unexpected format" in out


def test_status_reports_desktop_config_with_non_object_mcpServers_instead_of_crashing(env, fips_off,
                                                                                    tmp_path, capsys):
    p = write_json(tmp_path / "c.json", {"mcpServers": 5})
    rc, out, _ = run(["status", "--config-path", str(p)], capsys)
    assert rc in (0, 1) and "Claude Desktop" in out and "unexpected format" in out


# ----------------------------------------------------------------- doctor

@pytest.fixture
def doctor(env, monkeypatch):
    """Deterministic doctor: every check's dependency replaced by a controllable fake."""
    import pqc_posture_mcp.store as store_mod
    import pqc_posture_mcp.tls_handshake as tls_mod
    import pqc_skills_mcp.content as content_mod
    from pqc_mcp_common import fips

    knobs = SimpleNamespace(count=lambda flavor: (3, 2, 1),
                            manifest={"verified": True, "problems": []},
                            library_error=None, handshake=lambda: True,
                            store_error=None, fips=dict(FIPS_OFF))

    async def fake_count(flavor):
        return knobs.count(flavor)

    class FakeLibrary:
        def __init__(self):
            if knobs.library_error:
                raise knobs.library_error
            self.manifest_status = knobs.manifest

    class FakeStore:
        dir = env.home / "cbom"

        def __init__(self):
            if knobs.store_error:
                raise knobs.store_error

        def list_assets(self):
            return []

    monkeypatch.setattr(cli, "_count", fake_count)
    monkeypatch.setattr(content_mod, "Library", FakeLibrary)
    monkeypatch.setattr(tls_mod, "pq_handshake_possible", lambda: knobs.handshake())
    monkeypatch.setattr(store_mod, "Store", FakeStore)
    monkeypatch.setattr(fips, "fips_status", lambda: knobs.fips)
    return knobs


def test_doctor_with_every_check_ok_prints_plain_all_good(doctor, capsys):
    rc, out, _ = run(["doctor"], capsys)
    assert rc == 0
    assert "live ML-KEM TLS 1.3 handshake capable" in out
    assert "posture: 3 tools, 2 resources, 1 prompts load" in out
    assert out.rstrip().splitlines()[-1] == "All good."
    assert "WARN" not in out and "hint:" not in out


def test_doctor_reports_a_server_that_fails_to_load(doctor, capsys):
    def count(flavor):
        if flavor == "skills":
            raise RuntimeError("boom")
        return (1, 1, 1)

    doctor.count = count
    rc, out, _ = run(["doctor"], capsys)
    assert rc == 1
    assert "FAIL  [PQC-E599] skills: RuntimeError: boom" in out
    assert "      hint: " in out and "Something failed" in out

    rc, out, _ = run(["doctor", "--json"], capsys)
    report = json.loads(out)
    assert rc == 1 and report["ok"] is False
    failed = [c for c in report["checks"] if c["status"] == "fail"]
    assert [c["id"] for c in failed] == ["server_skills"]
    assert failed[0]["error_code"] == "PQC-E599" and failed[0]["docs"].startswith("docs/ERROR-CODES.md#")


def test_doctor_reports_unreadable_skills_library(doctor, capsys):
    doctor.library_error = OSError("content unreadable")
    rc, out, _ = run(["doctor"], capsys)
    assert rc == 1 and "FAIL  [PQC-E102] skills content: content unreadable" in out


def test_doctor_treats_a_crashing_openssl_probe_as_warning_only(doctor, capsys):
    def crash():
        raise ValueError("odd build")

    doctor.handshake = crash
    rc, out, _ = run(["doctor"], capsys)
    assert rc == 0
    assert "WARN  [PQC-E401] OpenSSL ML-KEM probe check failed: ValueError" in out
    assert "All good (1 warning(s)" in out


@pytest.mark.parametrize(("make_error", "expected"), [
    (lambda store: store.StoreError("world-writable"), "CBOM data directory unsafe or unwritable: world-writable"),
    (lambda store: PermissionError("no access"), "CBOM data directory error: PermissionError: no access"),
])
def test_doctor_reports_unusable_cbom_data_directory(doctor, capsys, make_error, expected):
    import pqc_posture_mcp.store as store_mod

    doctor.store_error = make_error(store_mod)
    rc, out, _ = run(["doctor"], capsys)
    assert rc == 1 and f"FAIL  [PQC-E104] {expected}" in out


def test_doctor_shows_extended_probe_scope_when_targets_are_configured(doctor, monkeypatch, capsys):
    monkeypatch.setenv("PQC_ALLOWED_TARGETS", "lab.example.com")
    rc, out, _ = run(["doctor"], capsys)
    assert rc == 0 and "probe scope active (custom-extended:" in out


def test_doctor_fails_with_e202_on_malformed_target_allowlist(doctor, monkeypatch, capsys):
    monkeypatch.setenv("PQC_ALLOWED_TARGETS", "not a host!")
    rc, out, _ = run(["doctor"], capsys)
    assert rc == 1 and "FAIL  [PQC-E202] invalid PQC_ALLOWED_TARGETS configuration:" in out


@pytest.mark.parametrize("how", ["flag", "env"])
def test_doctor_fips_check_fails_with_e402_when_host_is_not_fips(doctor, monkeypatch, capsys, how):
    args = ["doctor"]
    if how == "flag":
        args.append("--fips")
    else:
        monkeypatch.setenv("PQC_FIPS_MODE", "1")
    rc, out, _ = run(args, capsys)
    assert rc == 1 and "FAIL  [PQC-E402] FIPS 140-3 is NOT active on this host" in out


def test_doctor_without_fips_request_skips_the_fips_check(doctor, capsys):
    rc, out, _ = run(["doctor", "--json"], capsys)
    report = json.loads(out)
    assert rc == 0 and report["fips"] is None and "fips" not in [c["id"] for c in report["checks"]]


def test_doctor_flags_python_older_than_3_12(doctor, monkeypatch):
    monkeypatch.setattr(cli, "sys", SimpleNamespace(version_info=(3, 11, 9, "final", 0)))
    monkeypatch.setattr(cli.platform, "python_version", lambda: "3.11.9")
    report = cli.collect_doctor_report()
    python = next(c for c in report["checks"] if c["id"] == "python")
    assert report["ok"] is False
    assert python["status"] == "fail" and python["error_code"] == "PQC-E101"
    assert python["detail"] == "Python 3.11.9 is too old (need 3.12+)"


# ----------------------------------------------------------------- module entry points

def test_python_dash_m_pqc_setup_exits_with_mains_return_code(env, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["pqc-setup", "install", "--client", "print", "--flavor", "skills"])
    with pytest.raises(SystemExit) as ok:
        runpy.run_module("pqc_setup", run_name="__main__")
    assert ok.value.code == 0 and "pqc_skills_mcp.server" in capsys.readouterr().out

    bad = tmp_path / "c.json"
    bad.write_text("{ nope")
    monkeypatch.setattr(sys, "argv", ["pqc-setup", "install", "--client", "desktop", "--config-path", str(bad)])
    with pytest.raises(SystemExit) as stopped:
        runpy.run_module("pqc_setup", run_name="__main__")
    assert stopped.value.code == 2 and "Stopped:" in capsys.readouterr().err
    assert bad.read_text() == "{ nope"


def test_cli_module_run_as_script_exits_with_mains_return_code(env, tmp_path, monkeypatch, capsys):
    bad = tmp_path / "c.json"
    bad.write_text("[]")
    monkeypatch.setattr(sys, "argv", ["pqc-setup", "install", "--client", "cursor", "--config-path", str(bad)])
    with warnings.catch_warnings():
        # runpy warns that pqc_setup.cli is already imported; the fresh copy runs independently.
        warnings.simplefilter("ignore", RuntimeWarning)
        with pytest.raises(SystemExit) as stopped:
            runpy.run_module("pqc_setup.cli", run_name="__main__")
    assert stopped.value.code == 2 and "does not hold a JSON object" in capsys.readouterr().err
    assert bad.read_text() == "[]"
