# Copyright 2026 Tyrvant Technologies LLC / The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Deterministic public-repository privacy, secret, and branding hygiene gate.

Runs on every PR across Ubuntu, Windows, and macOS to prevent accidental leaks of
private keys, live API tokens, personal emails, unapproved designations, or
non-documentation CGNAT/private network inventories into tracked files.
"""

from __future__ import annotations

import ipaddress
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

TEXT_SUFFIXES = {
    ".py", ".md", ".txt", ".json", ".toml", ".yml", ".yaml", ".sh", ".ps1",
    ".cfg", ".ini", ".conf", ".svg", ".html", ".xml", ".env",
}
SKIP_DIRS = {".git", ".venv", "__pycache__", ".pytest_cache", "dist", "build", ".mypy_cache", ".ruff_cache"}

# Allowed public & RFC 2606 documentation email domains plus OpenSSH algorithm suffixes.
ALLOWED_EMAIL_DOMAINS = {
    "tyrvant.com",
    "example.com",
    "example.org",
    "example.net",
    "example.internal",
    "openssh.com",
    "libssh.org",
    "users.noreply.github.com",
}

LIVE_TOKEN_PATTERNS = (
    ("github-pat", re.compile(r"\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{30,}\b")),
    ("github-fine-pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{30,}\b")),
    ("pypi-token", re.compile(r"\bpypi-[A-Za-z0-9_-]{40,}\b")),
    ("hf-token", re.compile(r"\bhf_[A-Za-z0-9]{20,}\b")),
    ("aws-access-key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("openai-key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}\b")),
)

PRIVATE_KEY_HEADER = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
EMAIL_RE = re.compile(r"(?<![A-Za-z0-9._%+-])([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})(?![A-Za-z0-9._%+-])")
UNAPPROVED_DESIGNATION = re.compile(r"\b(?:SDVOSB|Service-Disabled\s+Veteran)\b", re.IGNORECASE)
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

# Synthetic redaction tests that intentionally embed dummy private-key headers.
SYNTHETIC_PEM_FILES = {
    "tests/test_gap_closure.py",
    "tests/test_governance.py",
    "tests/test_privacy_hygiene.py",
}

# Explicit documentation-only CGNAT CIDR/metadata constants (never real hosts).
ALLOWED_DOC_CGNAT = {"100.64.0.0", "100.100.100.200"}


def _iter_repo_text_files() -> list[tuple[str, Path]]:
    out: list[tuple[str, Path]] = []
    for p in ROOT.rglob("*"):
        if not p.is_file():
            continue
        if any(part in SKIP_DIRS for part in p.parts):
            continue
        if p.suffix.lower() not in TEXT_SUFFIXES and p.name not in {"Dockerfile", "LICENSE", "NOTICE"}:
            continue
        rel = p.relative_to(ROOT).as_posix()
        out.append((rel, p))
    return sorted(out)


def test_no_live_tokens_or_unexpected_private_keys():
    synthetic_aws = "AKIA" + "ABCDEFGHIJKLMNOP"
    hits: list[str] = []
    for rel, path in _iter_repo_text_files():
        text = path.read_text(encoding="utf-8", errors="ignore")
        check_text = text.replace(synthetic_aws, "") if rel == "tests/test_governance.py" else text
        for label, pat in LIVE_TOKEN_PATTERNS:
            if pat.search(check_text):
                hits.append(f"{rel}: matched {label}")
        if rel not in SYNTHETIC_PEM_FILES and PRIVATE_KEY_HEADER.search(text):
            hits.append(f"{rel}: unexpected PRIVATE KEY PEM header")
    assert not hits, "Secret/key leak detected:\n" + "\n".join(hits)


def test_only_approved_public_or_documentation_emails():
    hits: list[str] = []
    for rel, path in _iter_repo_text_files():
        if rel == "uv.lock" or rel.endswith(".sha512.json"):
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        for match in EMAIL_RE.finditer(text):
            addr = match.group(1).lower()
            domain = addr.split("@", 1)[1]
            # Ignore package/action/SSH-cipher identifiers like foo@v1 or aes256-gcm@openssh.com
            if domain in ALLOWED_EMAIL_DOMAINS:
                continue
            if domain.endswith(".example") or domain.endswith(".internal"):
                continue
            # Ignore version-like false positives such as pkg@1.2.3
            if all(part.isdigit() for part in domain.split(".")):
                continue
            hits.append(f"{rel}: unapproved email address '{addr}'")
    assert not hits, "Unapproved email addresses found in public repo:\n" + "\n".join(hits)


def test_no_unapproved_certifications_claimed():
    hits: list[str] = []
    for rel, path in _iter_repo_text_files():
        if rel in {"tests/test_privacy_hygiene.py", ".agents/rules/tyrvant-security-and-privacy.md"}:
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        if UNAPPROVED_DESIGNATION.search(text):
            hits.append(f"{rel}: unapproved designation match")
    assert not hits, "Unapproved business designation found:\n" + "\n".join(hits)


def test_docs_do_not_contain_live_cgnat_host_ips():
    cgnat = ipaddress.ip_network("100.64.0.0/10")
    hits: list[str] = []
    for rel, path in _iter_repo_text_files():
        if not (rel.startswith("docs/") or rel == "README.md"):
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        for m in IPV4_RE.finditer(text):
            raw = m.group(0)
            if raw in ALLOWED_DOC_CGNAT:
                continue
            try:
                ip = ipaddress.ip_address(raw)
            except ValueError:
                continue
            if ip in cgnat:
                hits.append(f"{rel}: CGNAT IP literal '{raw}' (use RFC 5737 192.0.2.0/24 instead)")
    assert not hits, "Potential Tailscale/CGNAT IP leak in docs:\n" + "\n".join(hits)
