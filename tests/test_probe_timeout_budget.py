# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Subprocess timeouts in the handshake and certificate probes never exceed the time left."""

import subprocess
import sys

import pytest

from pqc_posture_mcp import certs, tls_handshake

# Budgets inside (0, 0.2) s and (0, 0.5) s, where the old fixed floors gave the child more time
# than the caller had left.
SMALL = [0.01, 0.05, 0.1, 0.19]


class _Left:
    """A deadline that always has exactly ``left`` seconds remaining."""

    def __init__(self, left: float) -> None:
        self.left = left

    def remaining(self) -> float:
        return self.left


def _capture(monkeypatch, module):
    seen: list[dict] = []

    def fake_run(cmd, *a, **kw):
        seen.append({"cmd": list(cmd), "timeout": kw.get("timeout")})
        raise subprocess.TimeoutExpired(cmd, kw.get("timeout") or 0)

    monkeypatch.setattr(module.subprocess, "run", fake_run)
    return seen


@pytest.mark.parametrize("left", SMALL)
def test_capability_timeout_is_the_time_left(left):
    assert tls_handshake._capability_timeout(_Left(left)) == left


def test_capability_timeout_still_caps_at_the_probe_limit():
    assert tls_handshake._capability_timeout(_Left(60.0)) == tls_handshake._CAPABILITY_TIMEOUT
    assert tls_handshake._capability_timeout(None) == tls_handshake._CAPABILITY_TIMEOUT


@pytest.mark.parametrize("left", SMALL)
def test_capability_probe_subprocess_gets_the_time_left(monkeypatch, left):
    tls_handshake.clear_capability_cache()
    seen = _capture(monkeypatch, tls_handshake)
    assert tls_handshake._openssl35_python(_Left(left)) is None
    tls_handshake.clear_capability_cache()
    assert seen, "expected at least one capability probe"
    assert all(s["timeout"] <= left for s in seen), seen


@pytest.mark.parametrize("left", SMALL)
def test_helper_handshake_gets_the_time_left(monkeypatch, left):
    monkeypatch.setattr(tls_handshake, "_openssl35_python", lambda _d=None: sys.executable)
    seen = _capture(monkeypatch, tls_handshake)
    ev = tls_handshake.handshake_helper_python("192.0.2.1", 443, "MLKEM1024", sni=None,
                                               starttls=None, deadline=_Left(left))
    assert ev.detail == "timeout"
    assert seen and all(s["timeout"] <= left for s in seen), seen
    # The helper's own socket timeout (argv[5]) is bounded by the same budget.
    assert all(float(s["cmd"][7]) <= left for s in seen), seen


@pytest.mark.parametrize("left", SMALL)
def test_openssl_cli_handshake_gets_the_time_left(monkeypatch, left):
    monkeypatch.setattr(tls_handshake, "_openssl_cli_supports", lambda _g: True)
    seen = _capture(monkeypatch, tls_handshake)
    ev = tls_handshake.handshake_openssl_cli("192.0.2.1", 443, "MLKEM1024", sni=None,
                                             starttls=None, deadline=_Left(left))
    assert ev.detail == "timeout"
    assert seen and all(s["timeout"] <= left for s in seen), seen


@pytest.mark.parametrize("left", [*SMALL, 0.3, 0.49])
def test_certificate_sclient_fallback_gets_the_time_left(monkeypatch, left):
    monkeypatch.setattr(tls_handshake, "_openssl_version_ok", lambda: True)
    seen = _capture(monkeypatch, certs)
    with pytest.raises(certs.CertError, match="timed out"):
        certs.fetch_chain_sclient("192.0.2.1", 443, None, left)
    assert seen and all(s["timeout"] <= left for s in seen), seen


def test_certificate_sclient_with_no_time_left_does_not_start_a_process(monkeypatch):
    monkeypatch.setattr(tls_handshake, "_openssl_version_ok", lambda: True)
    seen = _capture(monkeypatch, certs)
    with pytest.raises(certs.CertError, match="timed out"):
        certs.fetch_chain_sclient("192.0.2.1", 443, None, 0.0)
    assert seen == []
