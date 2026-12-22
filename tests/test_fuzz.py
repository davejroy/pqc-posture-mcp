# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Property-based fuzzing of the code that takes untrusted input from an LLM.

Threats covered (docs/THREAT-MODEL.md): SSRF and probing of systems the user does not own (T-11),
DNS rebinding (T-12), cloud metadata theft (T-13), parser crashes on hostile config text (T-15).
CI runs the default profile; set HYPOTHESIS_PROFILE=deep for the weekly deep-fuzz job (oss-security-scan.yml).
"""

from __future__ import annotations

import ipaddress
import os
import socket

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from pqc_posture_mcp import codescan, lint
from pqc_posture_mcp.scope import (
    ALWAYS_DENIED, DEFAULT_ALLOWED, ScopeError, _collapse_embedded_ipv4, is_denied, load_scope, resolve_target,
)

settings.register_profile("ci", max_examples=300, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
settings.register_profile("deep", max_examples=20_000, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
settings.load_profile(os.environ.get("HYPOTHESIS_PROFILE", "ci"))

ALLOWED = [ipaddress.ip_network(c) for c in DEFAULT_ALLOWED]
DENIED = tuple(ipaddress.ip_network(c) for c in ALWAYS_DENIED)
ips = st.one_of(st.ip_addresses(v=4), st.ip_addresses(v=6))


def _allowed(ip) -> bool:
    if is_denied(ip, DENIED):
        return False
    collapsed = _collapse_embedded_ipv4(ip)
    return (
        any(ip.version == n.version and ip in n for n in ALLOWED)
        or any(collapsed.version == n.version and collapsed in n for n in ALLOWED)
    )


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    monkeypatch.delenv("PQC_ALLOWED_TARGETS", raising=False)
    monkeypatch.delenv("PQC_DEFAULT_ALLOWED", raising=False)


@given(ip=ips)
def test_ip_literal_is_allowed_only_inside_the_allowlist(ip):
    scope = load_scope("")
    text = str(ip)
    if _allowed(ip):
        addr, _ = resolve_target(text, scope)
        assert ipaddress.ip_address(addr) == _collapse_embedded_ipv4(ip)
    else:
        with pytest.raises(ScopeError):
            resolve_target(text, scope)


@given(answer=st.lists(ips, min_size=1, max_size=6), name=st.from_regex(r"[a-z]{1,12}\.example\.test", fullmatch=True))
def test_hostname_with_any_disallowed_answer_is_refused(monkeypatch, answer, name):
    """Unlisted hostnames are always refused; allowlisted hostnames fail if any answer is denied."""
    fake = [(socket.AF_INET6 if a.version == 6 else socket.AF_INET, socket.SOCK_STREAM, 6, "", (str(a), 0)) for a in answer]
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: fake)
    # 1. Hostname not on allowlist is ALWAYS refused, even if DNS returns private IPs.
    with pytest.raises(ScopeError, match="hostname allowlist"):
        resolve_target(name, load_scope(""))
    # 2. Explicitly allowlisted hostname is still refused if ANY answer is in ALWAYS_DENIED.
    scope = load_scope(name)
    if any(is_denied(a, DENIED) for a in answer):
        with pytest.raises(ScopeError):
            resolve_target(name, scope)
    else:
        addr, addrs = resolve_target(name, scope)
        assert addr in addrs  # the probe connects to a checked address, never re-resolves


@given(text=st.text(max_size=300))
def test_resolve_target_rejects_garbage_without_crashing(monkeypatch, text):
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: (_ for _ in ()).throw(socket.gaierror(-2, "no")))
    try:
        resolve_target(text, load_scope(""))
    except ScopeError:
        pass


@given(kind=st.sampled_from(["openssl", "traefik", "postgres", "sshd", "swanctl", "wireguard"]),
       text=st.text(max_size=4000), profile=st.sampled_from(["S", "T"]),
       role=st.sampled_from(["m2m", "ui", "site", "roadwarrior"]))
def test_lint_never_crashes_on_hostile_config(kind, text, profile, role):
    out = lint.lint_config(kind, text, profile=profile, role=role)
    assert isinstance(out, dict) and "grade" in out


@given(
    filename=st.sampled_from([
        "app.py", "svc.go", "web.ts", "cfg.yaml", "data.json", "cfg.toml",
        "main.tf", "Dockerfile", "nginx.conf", ".env.example", "cert.pem",
        "doc.md", "nb.ipynb", "pyproject.toml",
    ]),
    text=st.text(max_size=3000),
    profile=st.sampled_from(["S", "T"]),
)
def test_codescan_never_crashes_on_hostile_multi_format_input(filename, text, profile):
    res = codescan.scan_files([{"path": filename, "content": text}], profile=profile)
    summ = codescan.summarize(res)
    assert isinstance(summ, dict) and "verdict" in summ
