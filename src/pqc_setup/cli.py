# Copyright 2026 Tyrvant Technologies LLC / The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""pqc-setup: connect, inspect, and verify PQC + Zero-Trust MCP servers across AI clients.

Supports Claude Desktop, Claude Code, OpenAI Codex CLI, Google Gemini CLI / Antigravity,
and Cursor, with optional FIPS 140-3 environment configuration and host diagnostics.

    pqc-setup install                          (auto-detects installed clients)
    pqc-setup install --client codex           (OpenAI Codex CLI: ~/.codex/config.toml)
    pqc-setup install --client gemini          (Google Gemini CLI / Antigravity: ~/.gemini/settings.json)
    pqc-setup install --client code            (Claude Code: claude mcp add)
    pqc-setup install --client desktop         (Claude Desktop: claude_desktop_config.json)
    pqc-setup install --client cursor          (Cursor: ~/.cursor/mcp.json)
    pqc-setup install --client print           (print copy-paste configs for all clients)
    pqc-setup install --flavor posture --fips  (probes/math only + FIPS 140-3 mode env)
    pqc-setup status | doctor [--fips] | uninstall

Safety guarantees on every config file touched:
  * parses existing JSON/TOML first and refuses to touch invalid files;
  * leaves every other MCP server and setting intact;
  * writes a timestamped .bak-* backup before modifying an existing file;
  * replaces files atomically via os.replace; never reads or writes secrets.
"""

from __future__ import annotations

import argparse
import asyncio
import copy
import datetime as dt
import glob
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

from pqc_setup import __version__

FLAVORS: dict[str, dict[str, str]] = {
    "posture": {"pqc-posture": "pqc_posture_mcp.server"},
    "skills": {"pqc-skills": "pqc_skills_mcp.server"},
    "all": {"pqc-all": "pqc_all_mcp.server"},
}
MANAGED = {name for entries in FLAVORS.values() for name in entries}
FLAVOR_BLURB = {
    "posture": "probes, CBOM, compliance & 7 ZT/PQC math solvers (pqc_* / zt_* tools)",
    "skills": "offline assessment skills, docs & templates only (skills_* tools, zero network)",
    "all": "everything: probes, CBOM, compliance, 7 ZT/PQC math solvers & skills",
}
ALL_CLIENTS = ("auto", "desktop", "code", "codex", "gemini", "cursor", "print")


class SetupError(Exception):
    """A problem the user can act on. The message is shown as-is."""


# ----------------------------------------------------------------- locating clients

def desktop_config_candidates(system: str | None = None, env: dict | None = None,
                              home: Path | None = None) -> list[Path]:
    system = system or platform.system()
    env = os.environ if env is None else env
    home = home or Path.home()
    if system == "Darwin":
        return [home / "Library/Application Support/Claude/claude_desktop_config.json"]
    if system == "Windows":
        out: list[Path] = []
        if env.get("APPDATA"):
            out.append(Path(env["APPDATA"]) / "Claude" / "claude_desktop_config.json")
        if env.get("LOCALAPPDATA"):  # Microsoft Store style installs keep a redirected copy
            pattern = str(Path(env["LOCALAPPDATA"]) / "Packages" / "Claude_*" / "LocalCache" / "Roaming" / "Claude"
                          / "claude_desktop_config.json")
            out.extend(Path(p) for p in sorted(glob.glob(pattern)))
        return out
    return [home / ".config/Claude/claude_desktop_config.json"]


def find_desktop_config(candidates: list[Path] | None = None) -> Path | None:
    """First existing config file, else first candidate whose folder exists, else None."""
    cands = desktop_config_candidates() if candidates is None else candidates
    for p in cands:
        if p.is_file():
            return p
    for p in cands:
        if p.parent.is_dir():
            return p
    return None


def codex_config_path(home: Path | None = None, env: dict | None = None) -> Path:
    env = os.environ if env is None else env
    if env.get("CODEX_HOME"):
        return Path(env["CODEX_HOME"]) / "config.toml"
    return (home or Path.home()) / ".codex" / "config.toml"


def gemini_config_path(home: Path | None = None) -> Path:
    return (home or Path.home()) / ".gemini" / "settings.json"


def cursor_config_path(home: Path | None = None) -> Path:
    return (home or Path.home()) / ".cursor" / "mcp.json"


def is_wsl() -> bool:
    try:
        return "microsoft" in Path("/proc/version").read_text().lower()
    except OSError:
        return False


# ----------------------------------------------------------------- JSON config editing

def load_config(path: Path) -> dict:
    if not path.exists():
        return {}
    text = path.read_text(encoding="utf-8")
    if not text.strip():
        return {}
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise SetupError(
            f"{path} is not valid JSON ({exc.msg}, line {exc.lineno}). Nothing was changed. "
            "Fix or move that file, or re-run with --client print to get the lines to paste yourself."
        ) from None
    if not isinstance(data, dict):
        raise SetupError(f"{path} does not hold a JSON object. Nothing was changed.")
    return data


def _build_env(targets: str | None = None, *, fips: bool = False,
               fips_strict: bool = False, openssl_conf: str | None = None) -> dict[str, str]:
    env: dict[str, str] = {}
    if targets:
        env["PQC_ALLOWED_TARGETS"] = targets
    if fips or fips_strict:
        env["PQC_FIPS_MODE"] = "1"
    if fips_strict:
        env["PQC_FIPS_STRICT"] = "1"
    if openssl_conf:
        env["OPENSSL_CONF"] = openssl_conf
    return env


def server_entry(module: str, targets: str | None = None, *, fips: bool = False,
                 fips_strict: bool = False, openssl_conf: str | None = None) -> dict:
    entry: dict = {"command": sys.executable, "args": ["-m", module]}
    env = _build_env(targets, fips=fips, fips_strict=fips_strict, openssl_conf=openssl_conf)
    if env:
        entry["env"] = env
    return entry


def build_config(cfg: dict, flavor: str, targets: str | None = None, *, fips: bool = False,
                 fips_strict: bool = False, openssl_conf: str | None = None) -> tuple[dict, list[str]]:
    """Return (new_config, human-readable list of changes). Does not touch the disk."""
    if flavor not in FLAVORS:
        raise SetupError(f"Unknown flavor {flavor!r}. Choose posture, skills or all.")
    new = copy.deepcopy(cfg)
    servers = new.setdefault("mcpServers", {})
    if not isinstance(servers, dict):
        raise SetupError("The config has an mcpServers entry that is not an object. Nothing was changed.")
    changes: list[str] = []
    for name in sorted(MANAGED - set(FLAVORS[flavor])):
        if name in servers:
            del servers[name]
            changes.append(f"remove  {name} (replaced by the '{flavor}' choice)")
    for name, module in FLAVORS[flavor].items():
        entry = server_entry(module, targets, fips=fips, fips_strict=fips_strict, openssl_conf=openssl_conf)
        verb = "update " if name in servers else "add    "
        if servers.get(name) == entry:
            changes.append(f"keep    {name} (already set up)")
        else:
            servers[name] = entry
            changes.append(f"{verb} {name}")
    return new, changes


def remove_config(cfg: dict) -> tuple[dict, list[str]]:
    new = copy.deepcopy(cfg)
    servers = new.get("mcpServers")
    changes: list[str] = []
    if isinstance(servers, dict):
        for name in sorted(MANAGED):
            if name in servers:
                del servers[name]
                changes.append(f"remove  {name}")
    return new, changes


def _atomic_write(path: Path, text: str) -> Path | None:
    """Back up existing file, then replace atomically. Returns backup path or None."""
    backup = None
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
        backup = path.with_name(f"{path.name}.bak-{stamp}")
        shutil.copy2(path, backup)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".pqc-setup-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return backup


def write_config(path: Path, cfg: dict) -> Path | None:
    """Back up, then replace JSON config atomically. Returns the backup path (or None for a new file)."""
    return _atomic_write(path, json.dumps(cfg, indent=2) + "\n")


# ----------------------------------------------------------------- Codex TOML config editing

def _toml_str(s: str) -> str:
    return json.dumps(s)


def _strip_codex_managed_sections(text: str) -> tuple[str, list[str]]:
    """Remove any [mcp_servers.<managed>] or [mcp_servers.<managed>.env] blocks, keeping all else."""
    removed: list[str] = []
    out_lines: list[str] = []
    skip = False
    header_re = re.compile(r"^\s*\[([^\]]+)\]\s*(?:#.*)?$")
    for line in text.splitlines(keepends=True):
        m = header_re.match(line)
        if m:
            sec = m.group(1).strip()
            parts = [p.strip().strip('"').strip("'") for p in sec.split(".")]
            if len(parts) >= 2 and parts[0] == "mcp_servers" and parts[1] in MANAGED:
                skip = True
                if parts[1] not in removed:
                    removed.append(parts[1])
                continue
            skip = False
        if not skip:
            out_lines.append(line)
    cleaned = "".join(out_lines).rstrip()
    return (cleaned + "\n") if cleaned else "", removed


def codex_toml_block(flavor: str, targets: str | None = None, *, fips: bool = False,
                     fips_strict: bool = False, openssl_conf: str | None = None) -> str:
    env = _build_env(targets, fips=fips, fips_strict=fips_strict, openssl_conf=openssl_conf)
    blocks: list[str] = []
    for name, module in FLAVORS[flavor].items():
        lines = [
            f'[mcp_servers."{name}"]',
            f"command = {_toml_str(sys.executable)}",
            f'args = ["-m", {_toml_str(module)}]',
        ]
        if env:
            pairs = ", ".join(f"{k} = {_toml_str(v)}" for k, v in env.items())
            lines.append(f"env = {{ {pairs} }}")
        blocks.append("\n".join(lines))
    return "\n\n".join(blocks) + "\n"


def update_codex_toml(path: Path, flavor: str | None, targets: str | None = None, *,
                      fips: bool = False, fips_strict: bool = False,
                      openssl_conf: str | None = None) -> tuple[str, str, list[str]]:
    """Return (old_text, new_text, changes). flavor=None removes managed entries."""
    old_text = path.read_text(encoding="utf-8") if path.exists() else ""
    if old_text.strip():
        try:
            tomllib.loads(old_text)
        except tomllib.TOMLDecodeError as exc:
            raise SetupError(
                f"{path} is not valid TOML ({exc}). Nothing was changed. "
                "Fix that file or run with --client print."
            ) from None
    base, removed = _strip_codex_managed_sections(old_text)
    changes: list[str] = []
    if flavor is None:
        for name in sorted(removed):
            changes.append(f"remove  {name}")
        return old_text, base, changes
    block = codex_toml_block(flavor, targets, fips=fips, fips_strict=fips_strict, openssl_conf=openssl_conf)
    new_text = (base + "\n" + block) if base else block
    # Verify our generated TOML is valid before returning
    tomllib.loads(new_text)
    for name in sorted(set(removed) - set(FLAVORS[flavor])):
        changes.append(f"remove  {name} (replaced by '{flavor}')")
    for name in FLAVORS[flavor]:
        if new_text == old_text:
            changes.append(f"keep    {name} (already set up)")
        elif name in removed:
            changes.append(f"update  {name}")
        else:
            changes.append(f"add     {name}")
    return old_text, new_text, changes


# ----------------------------------------------------------------- CLI command builders & snippets

def snippet(flavor: str, targets: str | None = None, *, fips: bool = False,
            fips_strict: bool = False, openssl_conf: str | None = None) -> str:
    servers = {
        name: server_entry(module, targets, fips=fips, fips_strict=fips_strict, openssl_conf=openssl_conf)
        for name, module in FLAVORS[flavor].items()
    }
    return json.dumps({"mcpServers": servers}, indent=2)


def claude_code_commands(flavor: str, targets: str | None = None, *, fips: bool = False,
                         fips_strict: bool = False, openssl_conf: str | None = None) -> list[list[str]]:
    env = _build_env(targets, fips=fips, fips_strict=fips_strict, openssl_conf=openssl_conf)
    cmds = []
    for name, module in FLAVORS[flavor].items():
        # name first: `-e` takes several values and would swallow a name placed after it
        cmd = ["claude", "mcp", "add", "--scope", "user", name]
        for k, v in env.items():
            cmd += ["-e", f"{k}={v}"]
        cmd += ["--", sys.executable, "-m", module]
        cmds.append(cmd)
    return cmds


def codex_commands(flavor: str, targets: str | None = None, *, fips: bool = False,
                   fips_strict: bool = False, openssl_conf: str | None = None) -> list[list[str]]:
    env = _build_env(targets, fips=fips, fips_strict=fips_strict, openssl_conf=openssl_conf)
    cmds = []
    for name, module in FLAVORS[flavor].items():
        cmd = ["codex", "mcp", "add", name]
        for k, v in env.items():
            cmd += ["--env", f"{k}={v}"]
        cmd += ["--", sys.executable, "-m", module]
        cmds.append(cmd)
    return cmds


def gemini_commands(flavor: str, targets: str | None = None, *, fips: bool = False,
                    fips_strict: bool = False, openssl_conf: str | None = None) -> list[list[str]]:
    env = _build_env(targets, fips=fips, fips_strict=fips_strict, openssl_conf=openssl_conf)
    cmds = []
    for name, module in FLAVORS[flavor].items():
        cmd = ["gemini", "mcp", "add", "--scope", "user"]
        for k, v in env.items():
            cmd += ["-e", f"{k}={v}"]
        cmd += [name, sys.executable, "-m", module]
        cmds.append(cmd)
    return cmds


def _run(cmd: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, check=False, capture_output=True, text=True, timeout=60)  # noqa: S603  (argv list, no shell)


# ----------------------------------------------------------------- commands

def _say(msg: str = "") -> None:
    print(msg)


def _pick_clients(want: str, desktop_cfg: Path | None, have_code: bool,
                  have_codex: bool = False, have_gemini: bool = False,
                  have_cursor: bool = False) -> list[str]:
    if want == "auto":
        out = []
        if desktop_cfg is not None:
            out.append("desktop")
        if have_code:
            out.append("code")
        if have_codex:
            out.append("codex")
        if have_gemini:
            out.append("gemini")
        if have_cursor:
            out.append("cursor")
        return out or ["print"]
    return [want]


def _install_json_client(label: str, path: Path, flavor: str, targets: str | None, *,
                         fips: bool, fips_strict: bool, openssl_conf: str | None,
                         dry_run: bool, restart_hint: str) -> int:
    cfg = load_config(path)
    new, changes = build_config(
        cfg, flavor, targets, fips=fips, fips_strict=fips_strict, openssl_conf=openssl_conf,
    )
    _say(f"{label} config: {path}")
    for c in changes:
        _say(f"  {c}")
    if dry_run:
        _say("  (dry run: nothing was written)")
        return 0
    if new == cfg:
        _say("  No change needed.")
        return 0
    backup = write_config(path, new)
    if backup:
        _say(f"  Backup saved: {backup}")
    _say(f"  Done. {restart_hint}")
    return 0


def cmd_install(a: argparse.Namespace) -> int:
    targets = (a.targets or "").strip() or None
    fips = bool(getattr(a, "fips", False))
    fips_strict = bool(getattr(a, "fips_strict", False))
    openssl_conf = (getattr(a, "openssl_conf", None) or "").strip() or None

    desktop_path = Path(a.config_path) if (a.config_path and a.client in ("auto", "desktop")) else find_desktop_config()
    codex_path = Path(a.config_path) if (a.config_path and a.client == "codex") else codex_config_path()
    gemini_path = Path(a.config_path) if (a.config_path and a.client == "gemini") else gemini_config_path()
    cursor_path = Path(a.config_path) if (a.config_path and a.client == "cursor") else cursor_config_path()

    have_code = shutil.which("claude") is not None
    have_codex = shutil.which("codex") is not None or codex_path.exists()
    have_gemini = shutil.which("gemini") is not None or gemini_path.exists()
    have_cursor = cursor_path.parent.is_dir()

    clients = _pick_clients(a.client, desktop_path, have_code, have_codex, have_gemini, have_cursor)
    _say(f"Setting up: {a.flavor} ({FLAVOR_BLURB[a.flavor]})")
    if targets:
        _say(f"Extra test targets allowed: {targets}")
    if fips or fips_strict:
        _say(f"FIPS 140-3 mode enabled (PQC_FIPS_MODE=1{', PQC_FIPS_STRICT=1' if fips_strict else ''})")
    if is_wsl() and "desktop" in clients and not a.config_path:
        _say("Note: this looks like WSL. Claude Desktop on Windows cannot run a Linux Python path. "
             "Run the Windows installer (install.ps1) in PowerShell for Claude Desktop.")
        clients = [c for c in clients if c != "desktop"] or ["print"]
    rc = 0
    for client in clients:
        if client == "desktop":
            if desktop_path is None:
                _say("Claude Desktop: its settings folder was not found. Open Claude Desktop once, then run this again, "
                     "or use --client print to get the lines to paste.")
                rc = 1
                continue
            rc |= _install_json_client(
                "Claude Desktop", desktop_path, a.flavor, targets,
                fips=fips, fips_strict=fips_strict, openssl_conf=openssl_conf,
                dry_run=a.dry_run,
                restart_hint="Fully quit and reopen Claude Desktop (not just close the window).",
            )
        elif client == "code":
            cmds = claude_code_commands(a.flavor, targets, fips=fips, fips_strict=fips_strict, openssl_conf=openssl_conf)
            if not have_code:
                _say("Claude Code: the 'claude' command was not found. Run these once Claude Code is installed:")
                for cmd in cmds:
                    _say("  " + " ".join(_quote(x) for x in cmd))
                rc = 1
                continue
            for stale in sorted(MANAGED - set(FLAVORS[a.flavor])):
                if not a.dry_run:
                    _run(["claude", "mcp", "remove", "--scope", "user", stale])
            for cmd in cmds:
                _say("Claude Code: " + " ".join(_quote(x) for x in cmd))
                if a.dry_run:
                    continue
                _run(["claude", "mcp", "remove", "--scope", "user", cmd[5]])
                res = _run(cmd)
                if res.returncode != 0:
                    _say(f"  Failed: {(res.stderr or res.stdout).strip()[:300]}")
                    rc = 1
                else:
                    _say("  Added. Start a new Claude Code session to use it.")
        elif client == "codex":
            old_text, new_text, changes = update_codex_toml(
                codex_path, a.flavor, targets, fips=fips, fips_strict=fips_strict, openssl_conf=openssl_conf,
            )
            _say(f"OpenAI Codex CLI config: {codex_path}")
            for c in changes:
                _say(f"  {c}")
            if a.dry_run:
                _say("  (dry run: nothing was written)")
                continue
            if new_text == old_text:
                _say("  No change needed.")
                continue
            backup = _atomic_write(codex_path, new_text)
            if backup:
                _say(f"  Backup saved: {backup}")
            _say("  Done. Start a new Codex session to use it.")
        elif client == "gemini":
            rc |= _install_json_client(
                "Gemini CLI / Antigravity", gemini_path, a.flavor, targets,
                fips=fips, fips_strict=fips_strict, openssl_conf=openssl_conf,
                dry_run=a.dry_run,
                restart_hint="Start a new Gemini CLI / Antigravity session to use it.",
            )
        elif client == "cursor":
            rc |= _install_json_client(
                "Cursor", cursor_path, a.flavor, targets,
                fips=fips, fips_strict=fips_strict, openssl_conf=openssl_conf,
                dry_run=a.dry_run,
                restart_hint="Reload Cursor MCP servers to use it.",
            )
        else:  # print
            _say("=== JSON (Claude Desktop / Gemini CLI / Antigravity / Cursor / VS Code) ===")
            _say(snippet(a.flavor, targets, fips=fips, fips_strict=fips_strict, openssl_conf=openssl_conf))
            _say("\n=== Claude Code ===")
            for cmd in claude_code_commands(a.flavor, targets, fips=fips, fips_strict=fips_strict, openssl_conf=openssl_conf):
                _say("  " + " ".join(_quote(x) for x in cmd))
            _say("\n=== OpenAI Codex CLI (~/.codex/config.toml) ===")
            _say(codex_toml_block(a.flavor, targets, fips=fips, fips_strict=fips_strict, openssl_conf=openssl_conf).rstrip())
            _say("Or via Codex CLI:")
            for cmd in codex_commands(a.flavor, targets, fips=fips, fips_strict=fips_strict, openssl_conf=openssl_conf):
                _say("  " + " ".join(_quote(x) for x in cmd))
            _say("\n=== Google Gemini CLI ===")
            for cmd in gemini_commands(a.flavor, targets, fips=fips, fips_strict=fips_strict, openssl_conf=openssl_conf):
                _say("  " + " ".join(_quote(x) for x in cmd))
    if not a.dry_run and rc == 0:
        _say()
        _say('Next: ask your AI assistant: "Read the getting-started doc from the PQC tools."')
        if fips or fips_strict:
            _say("Verify host FIPS 140-3 readiness: pqc-setup doctor --fips")
    return rc


def _uninstall_json_client(label: str, path: Path, dry_run: bool, restart_hint: str) -> None:
    cfg = load_config(path)
    new, changes = remove_config(cfg)
    _say(f"{label} config: {path}")
    for c in changes or ["  nothing of ours was in it"]:
        _say(f"  {c}")
    if changes and not dry_run:
        backup = write_config(path, new)
        if backup:
            _say(f"  Backup saved: {backup}")
        _say(f"  Done. {restart_hint}")


def cmd_uninstall(a: argparse.Namespace) -> int:
    desktop_path = Path(a.config_path) if (a.config_path and a.client in ("auto", "desktop")) else find_desktop_config()
    codex_path = Path(a.config_path) if (a.config_path and a.client == "codex") else codex_config_path()
    gemini_path = Path(a.config_path) if (a.config_path and a.client == "gemini") else gemini_config_path()
    cursor_path = Path(a.config_path) if (a.config_path and a.client == "cursor") else cursor_config_path()

    if desktop_path and desktop_path.is_file() and a.client in ("auto", "desktop"):
        _uninstall_json_client("Claude Desktop", desktop_path, a.dry_run, "Fully quit and reopen Claude Desktop.")
    if shutil.which("claude") and a.client in ("auto", "code") and not a.dry_run:
        for name in sorted(MANAGED):
            res = _run(["claude", "mcp", "remove", "--scope", "user", name])
            if res.returncode == 0:
                _say(f"Claude Code: removed {name}")
    if codex_path.is_file() and a.client in ("auto", "codex"):
        old_text, new_text, changes = update_codex_toml(codex_path, None)
        _say(f"OpenAI Codex CLI config: {codex_path}")
        for c in changes or ["  nothing of ours was in it"]:
            _say(f"  {c}")
        if changes and not a.dry_run and new_text != old_text:
            backup = _atomic_write(codex_path, new_text)
            if backup:
                _say(f"  Backup saved: {backup}")
    if gemini_path.is_file() and a.client in ("auto", "gemini"):
        _uninstall_json_client("Gemini CLI / Antigravity", gemini_path, a.dry_run, "Restart Gemini CLI / Antigravity.")
    if cursor_path.is_file() and a.client in ("auto", "cursor"):
        _uninstall_json_client("Cursor", cursor_path, a.dry_run, "Reload Cursor MCP servers.")
    _say("To remove the program itself: uv tool uninstall pqc-posture-mcp")
    return 0


def cmd_status(a: argparse.Namespace) -> int:
    desktop_path = Path(a.config_path) if a.config_path else find_desktop_config()
    _say(f"pqc-setup {__version__}, Python {platform.python_version()} at {sys.executable}")
    if desktop_path is None:
        _say("Claude Desktop: settings folder not found")
    elif not desktop_path.exists():
        _say(f"Claude Desktop: no config yet at {desktop_path}")
    else:
        try:
            servers = load_config(desktop_path).get("mcpServers", {})
        except SetupError as exc:
            _say(f"Claude Desktop: {exc}")
            return 1
        ours = sorted(n for n in servers if n in MANAGED)
        _say(f"Claude Desktop ({desktop_path}): " + (", ".join(ours) if ours else "not set up"))
    _say("Claude Code: " + ("'claude' found, run: claude mcp list" if shutil.which("claude") else "'claude' not found"))

    cx = codex_config_path()
    if cx.is_file():
        try:
            data = tomllib.loads(cx.read_text(encoding="utf-8"))
            ours = sorted(n for n in (data.get("mcp_servers") or {}) if n in MANAGED)
            _say(f"OpenAI Codex CLI ({cx}): " + (", ".join(ours) if ours else "not set up"))
        except tomllib.TOMLDecodeError as exc:
            _say(f"OpenAI Codex CLI ({cx}): invalid TOML ({exc})")
    else:
        _say("OpenAI Codex CLI: " + (f"no config yet at {cx}" if shutil.which("codex") else "not detected"))

    gm = gemini_config_path()
    if gm.is_file():
        try:
            ours = sorted(n for n in load_config(gm).get("mcpServers", {}) if n in MANAGED)
            _say(f"Gemini CLI / Antigravity ({gm}): " + (", ".join(ours) if ours else "not set up"))
        except SetupError as exc:
            _say(f"Gemini CLI / Antigravity: {exc}")
    else:
        _say("Gemini CLI / Antigravity: " + (f"no config yet at {gm}" if shutil.which("gemini") else "not detected"))

    cu = cursor_config_path()
    if cu.is_file():
        try:
            ours = sorted(n for n in load_config(cu).get("mcpServers", {}) if n in MANAGED)
            _say(f"Cursor ({cu}): " + (", ".join(ours) if ours else "not set up"))
        except SetupError as exc:
            _say(f"Cursor: {exc}")

    from pqc_mcp_common.fips import fips_status
    fst = fips_status()
    _say(f"FIPS 140-3 posture: active={fst['fips_active']} (os={fst['os_kernel_fips']}, openssl={fst['python_openssl']})")
    return 0


async def _count(flavor: str) -> tuple[int, int, int]:
    from fastmcp import Client
    if flavor == "posture":
        from pqc_posture_mcp.server import create_server
    elif flavor == "skills":
        from pqc_skills_mcp.server import create_server
    else:
        from pqc_all_mcp.server import create_server
    async with Client(create_server()) as c:
        return len(await c.list_tools()), len(await c.list_resources()), len(await c.list_prompts())


def cmd_doctor(a: argparse.Namespace) -> int:
    ok = True
    if sys.version_info < (3, 12):  # noqa: UP036
        _say(f"FAIL  Python {platform.python_version()} is too old (need 3.12+)")
        ok = False
    else:
        _say(f"ok    Python {platform.python_version()}")
    for flavor in ("posture", "skills", "all"):
        try:
            t, r, p = asyncio.run(_count(flavor))
            _say(f"ok    {flavor}: {t} tools, {r} resources, {p} prompts load")
        except Exception as exc:  # noqa: BLE001
            _say(f"FAIL  {flavor}: {type(exc).__name__}: {str(exc)[:200]}")
            ok = False
    try:
        from pqc_skills_mcp.content import Library
        status = Library().manifest_status
        if status["verified"] is True:
            _say("ok    skills content files match their SHA-512 manifest")
        else:
            _say(f"FAIL  skills content does not match its manifest: {status['problems'][:3]}")
            ok = False
    except Exception as exc:  # noqa: BLE001
        _say(f"FAIL  skills content: {str(exc)[:200]}")
        ok = False

    check_fips = bool(getattr(a, "fips", False)) or os.environ.get("PQC_FIPS_MODE") == "1"
    if check_fips:
        from pqc_mcp_common.fips import fips_status
        fst = fips_status()
        _say(f"info  Python OpenSSL: {fst['python_openssl']}")
        _say(f"info  OS kernel/policy FIPS: {fst['os_kernel_fips']}")
        _say(f"info  OpenSSL CLI FIPS provider: {fst['openssl_cli_fips_provider']} ({fst['openssl_cli_detail']})")
        if fst["fips_active"]:
            _say("ok    FIPS 140-3 posture active on this host")
        else:
            _say("FAIL  FIPS 140-3 is NOT active on this host (see docs/FIPS-140-3-INSTALL.md)")
            ok = False

    _say("All good." if ok else "Something failed. Send this output when you ask for help.")
    return 0 if ok else 1


def _quote(s: str) -> str:
    return f'"{s}"' if (" " in s or not s) else s


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="pqc-setup", description=__doc__.split("\n\n")[0])
    p.add_argument("--version", action="version", version=f"pqc-setup {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    def common(sp: argparse.ArgumentParser) -> None:
        sp.add_argument(
            "--client", choices=list(ALL_CLIENTS), default="auto",
            help="auto = every detected client (Claude Desktop, Claude Code, Codex, Gemini, Cursor)",
        )
        sp.add_argument("--config-path", help="override the target client config file path")
        sp.add_argument("--dry-run", action="store_true", help="show what would change, change nothing")

    i = sub.add_parser("install", help="connect the PQC + Zero-Trust MCP servers to your AI client")
    common(i)
    i.add_argument("--flavor", choices=list(FLAVORS), default="all", help="all (default), posture or skills")
    i.add_argument("--targets", help="extra addresses you own that may be tested, comma separated "
                   "(for example 203.0.113.0/24,lab.example.com)")
    i.add_argument("--fips", action="store_true", help="set PQC_FIPS_MODE=1 in the client MCP server env")
    i.add_argument("--fips-strict", action="store_true",
                   help="set PQC_FIPS_MODE=1 and PQC_FIPS_STRICT=1 (fail closed on non-FIPS hosts)")
    i.add_argument("--openssl-conf", help="optional OPENSSL_CONF path pointing to a FIPS-enabled openssl.cnf")
    i.set_defaults(fn=cmd_install)

    u = sub.add_parser("uninstall", help="remove our entries from AI client configs")
    common(u)
    u.set_defaults(fn=cmd_uninstall)

    s = sub.add_parser("status", help="show what is set up across clients and FIPS posture")
    s.add_argument("--config-path")
    s.set_defaults(fn=cmd_status)

    d = sub.add_parser("doctor", help="self-test the install (add --fips to validate host FIPS 140-3)")
    d.add_argument("--fips", action="store_true", help="require active OS / OpenSSL FIPS 140-3 posture")
    d.set_defaults(fn=cmd_doctor)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.fn(args)
    except SetupError as exc:
        print(f"Stopped: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
