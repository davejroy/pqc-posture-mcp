# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""pqc-setup: it must never damage a user's Claude config."""

import json
from pathlib import Path

import pytest

from pqc_setup import cli


def run(args, capsys):
    rc = cli.main(args)
    out = capsys.readouterr()
    return rc, out.out, out.err


@pytest.fixture
def cfg(tmp_path):
    p = tmp_path / "Claude" / "claude_desktop_config.json"
    p.parent.mkdir()
    p.write_text(json.dumps({"theme": "dark", "mcpServers": {"other": {"command": "x", "args": ["1"]}}}))
    return p


def test_install_keeps_other_servers_and_backs_up(cfg, capsys):
    rc, out, _ = run(["install", "--client", "desktop", "--config-path", str(cfg)], capsys)
    assert rc == 0
    data = json.loads(cfg.read_text())
    assert data["theme"] == "dark" and data["mcpServers"]["other"] == {"command": "x", "args": ["1"]}
    assert data["mcpServers"]["pqc-all"]["args"] == ["-m", "pqc_all_mcp.server"]
    assert len(list(cfg.parent.glob("*.bak-*"))) == 1
    assert "Fully quit" in out


def test_idempotent_no_second_backup(cfg, capsys):
    run(["install", "--client", "desktop", "--config-path", str(cfg)], capsys)
    before = cfg.read_text()
    rc, out, _ = run(["install", "--client", "desktop", "--config-path", str(cfg)], capsys)
    assert rc == 0 and cfg.read_text() == before and "No change needed" in out
    assert len(list(cfg.parent.glob("*.bak-*"))) == 1


def test_dry_run_writes_nothing(cfg, capsys):
    before = cfg.read_text()
    rc, out, _ = run(["install", "--client", "desktop", "--config-path", str(cfg), "--dry-run"], capsys)
    assert rc == 0 and cfg.read_text() == before and "dry run" in out
    assert not list(cfg.parent.glob("*.bak-*"))


def test_invalid_json_refused(cfg, capsys):
    cfg.write_text("{ not json")
    rc, _, err = run(["install", "--client", "desktop", "--config-path", str(cfg)], capsys)
    assert rc == 2 and "not valid JSON" in err and cfg.read_text() == "{ not json"


def test_flavor_switch_removes_old_entry(cfg, capsys):
    run(["install", "--client", "desktop", "--config-path", str(cfg), "--flavor", "all"], capsys)
    run(["install", "--client", "desktop", "--config-path", str(cfg), "--flavor", "skills"], capsys)
    servers = json.loads(cfg.read_text())["mcpServers"]
    assert "pqc-skills" in servers and "pqc-all" not in servers and "other" in servers


def test_targets_become_env(cfg, capsys):
    run(["install", "--client", "desktop", "--config-path", str(cfg), "--flavor", "posture",
         "--targets", "lab.example.com"], capsys)
    assert json.loads(cfg.read_text())["mcpServers"]["pqc-posture"]["env"] == {"PQC_ALLOWED_TARGETS": "lab.example.com"}


def test_new_config_created_when_folder_exists(tmp_path, capsys):
    p = tmp_path / "Claude" / "claude_desktop_config.json"
    p.parent.mkdir()
    rc, _, _ = run(["install", "--client", "desktop", "--config-path", str(p)], capsys)
    assert rc == 0 and "pqc-all" in json.loads(p.read_text())["mcpServers"]
    assert not list(p.parent.glob("*.bak-*"))


def test_uninstall_only_removes_ours(cfg, capsys):
    run(["install", "--client", "desktop", "--config-path", str(cfg)], capsys)
    rc, _, _ = run(["uninstall", "--client", "desktop", "--config-path", str(cfg)], capsys)
    servers = json.loads(cfg.read_text())["mcpServers"]
    assert rc == 0 and servers == {"other": {"command": "x", "args": ["1"]}}


def test_print_mode_touches_nothing(cfg, capsys):
    before = cfg.read_text()
    rc, out, _ = run(["install", "--client", "print", "--config-path", str(cfg)], capsys)
    assert rc == 0 and cfg.read_text() == before and '"mcpServers"' in out and "claude mcp add" in out


def test_claude_code_commands_shape():
    cmds = cli.claude_code_commands("all", "198.51.100.0/24")
    assert cmds == [["claude", "mcp", "add", "--scope", "user", "pqc-all", "-e", "PQC_ALLOWED_TARGETS=198.51.100.0/24",
                     "--", cli.sys.executable, "-m", "pqc_all_mcp.server"]]


def test_config_path_candidates():
    home = Path("/h")
    assert cli.desktop_config_candidates("Darwin", {}, home)[0] == home / "Library/Application Support/Claude/claude_desktop_config.json"
    assert cli.desktop_config_candidates("Linux", {}, home)[0] == home / ".config/Claude/claude_desktop_config.json"
    w = cli.desktop_config_candidates("Windows", {"APPDATA": "C:/Users/u/AppData/Roaming"}, home)
    assert w[0].name == "claude_desktop_config.json" and "Claude" in str(w[0])


def test_doctor_passes(capsys):
    rc, out, _ = run(["doctor"], capsys)
    assert rc == 0 and "All good" in out


def test_doctor_detects_tampered_content(tmp_path, monkeypatch, capsys):
    import shutil

    import pqc_skills_mcp.content as content
    root = tmp_path / "content"
    shutil.copytree(content.content_dir(), root)
    (root / "docs" / "getting-started-pqc-assessment.md").write_text("tampered\n")
    monkeypatch.setenv("SKILLS_CONTENT_DIR", str(root))
    rc, out, _ = run(["doctor"], capsys)
    assert rc == 1 and "manifest" in out


def test_codex_install_preserves_existing_toml_and_uninstalls(tmp_path, capsys):
    import tomllib

    toml_path = tmp_path / ".codex" / "config.toml"
    toml_path.parent.mkdir()
    toml_path.write_text('model = "gpt-5-codex"\n\n[mcp_servers.other]\ncommand = "other-mcp"\n', encoding="utf-8")

    rc, out, _ = run(["install", "--client", "codex", "--config-path", str(toml_path),
                      "--targets", "lab.example.com", "--fips"], capsys)
    assert rc == 0 and "OpenAI Codex CLI" in out
    parsed = tomllib.loads(toml_path.read_text(encoding="utf-8"))
    assert parsed["model"] == "gpt-5-codex"
    assert parsed["mcp_servers"]["other"]["command"] == "other-mcp"
    assert parsed["mcp_servers"]["pqc-all"]["args"] == ["-m", "pqc_all_mcp.server"]
    assert parsed["mcp_servers"]["pqc-all"]["env"]["PQC_ALLOWED_TARGETS"] == "lab.example.com"
    assert parsed["mcp_servers"]["pqc-all"]["env"]["PQC_FIPS_MODE"] == "1"
    assert len(list(toml_path.parent.glob("*.bak-*"))) == 1

    # Switch flavor removes pqc-all and installs pqc-skills
    rc2, _, _ = run(["install", "--client", "codex", "--config-path", str(toml_path), "--flavor", "skills"], capsys)
    assert rc2 == 0
    parsed2 = tomllib.loads(toml_path.read_text(encoding="utf-8"))
    assert "pqc-skills" in parsed2["mcp_servers"] and "pqc-all" not in parsed2["mcp_servers"]
    assert "other" in parsed2["mcp_servers"]

    # Uninstall leaves other server and settings untouched
    rc3, _, _ = run(["uninstall", "--client", "codex", "--config-path", str(toml_path)], capsys)
    assert rc3 == 0
    parsed3 = tomllib.loads(toml_path.read_text(encoding="utf-8"))
    assert parsed3["model"] == "gpt-5-codex" and list(parsed3["mcp_servers"]) == ["other"]


def test_codex_invalid_toml_refused(tmp_path, capsys):
    toml_path = tmp_path / "config.toml"
    toml_path.write_text("[broken\n", encoding="utf-8")
    rc, _, err = run(["install", "--client", "codex", "--config-path", str(toml_path)], capsys)
    assert rc == 2 and "not valid TOML" in err and toml_path.read_text(encoding="utf-8") == "[broken\n"


def test_gemini_and_cursor_install_with_fips_strict(tmp_path, capsys):
    gm = tmp_path / ".gemini" / "settings.json"
    gm.parent.mkdir()
    gm.write_text(json.dumps({"theme": "navy", "mcpServers": {"keep": {"command": "k"}}}))
    rc, _, _ = run(["install", "--client", "gemini", "--config-path", str(gm),
                    "--fips-strict", "--openssl-conf", "/etc/ssl/fips.cnf"], capsys)
    assert rc == 0
    data = json.loads(gm.read_text())
    assert data["theme"] == "navy" and "keep" in data["mcpServers"]
    env = data["mcpServers"]["pqc-all"]["env"]
    assert env["PQC_FIPS_MODE"] == "1" and env["PQC_FIPS_STRICT"] == "1" and env["OPENSSL_CONF"] == "/etc/ssl/fips.cnf"

    cu = tmp_path / ".cursor" / "mcp.json"
    cu.parent.mkdir()
    rc2, _, _ = run(["install", "--client", "cursor", "--config-path", str(cu), "--flavor", "posture"], capsys)
    assert rc2 == 0 and "pqc-posture" in json.loads(cu.read_text())["mcpServers"]


def test_print_mode_covers_all_three_llm_clients(capsys):
    rc, out, _ = run(["install", "--client", "print", "--fips"], capsys)
    assert rc == 0
    assert "claude mcp add" in out
    assert "codex mcp add" in out
    assert "gemini mcp add" in out
    assert "PQC_FIPS_MODE" in out


def test_fips_strict_fails_closed_when_host_not_fips(monkeypatch):
    from pqc_mcp_common import fips

    monkeypatch.setenv("PQC_FIPS_MODE", "1")
    monkeypatch.setenv("PQC_FIPS_STRICT", "1")
    monkeypatch.setattr(fips, "_linux_kernel_fips", lambda: False)
    monkeypatch.setattr(fips, "_windows_fips_policy", lambda: False)
    monkeypatch.setattr(fips, "_cryptography_fips", lambda: False)
    monkeypatch.setattr(fips, "_openssl_fips_provider", lambda: (False, "inactive"))
    with pytest.raises(SystemExit, match="PQC_FIPS_STRICT=1 refused startup"):
        fips.enforce_fips_mode()


def test_fips_doctor_passes_when_fips_active(monkeypatch, capsys):
    from pqc_mcp_common import fips

    monkeypatch.setattr(fips, "_linux_kernel_fips", lambda: True)
    monkeypatch.setattr(fips, "_windows_fips_policy", lambda: True)
    monkeypatch.setattr(fips, "_openssl_fips_provider", lambda: (True, "fips provider active"))
    rc, out, _ = run(["doctor", "--fips"], capsys)
    assert rc == 0 and "FIPS 140-3 posture active" in out


def test_unfilled_placeholder_is_ignored():
    from pqc_posture_mcp.scope import load_scope
    assert load_scope("${user_config.allowed_targets}") == load_scope("")
