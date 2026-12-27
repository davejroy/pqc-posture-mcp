# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Probe tests: live OpenSSL 3.5 / Go TLS servers and a fake SSH server."""

import pytest

import pqc_posture_mcp.tls_probe as tls_probe
from pqc_posture_mcp.ssh_probe import SshProbeError, grade_kex, probe_ssh
from pqc_posture_mcp.tls_probe import (
    GROUPS,
    build_client_hello,
    parse_server_response,
    probe_tls,
)


def test_client_hello_lists_only_one_group_and_empty_key_share():
    hello = build_client_hello(GROUPS["MLKEM1024"], "pqc-test.local")
    assert hello[0] == 0x16 and hello[5] == 0x01  # handshake record, ClientHello
    assert b"\x00\x0a\x00\x04\x00\x02\x02\x02" in hello  # supported_groups = [0x0202]
    assert b"\x00\x33\x00\x02\x00\x00" in hello  # key_share with zero entries
    assert b"\x00\x2b\x00\x03\x02\x03\x04" in hello  # supported_versions = TLS 1.3 only


def test_alert_is_not_accepted():
    ok, detail, group, _ = parse_server_response(21, bytes([2, 40]))
    assert not ok and detail == "alert:handshake_failure" and group is None


@pytest.mark.parametrize("label,expected,must_accept", [
    ("S", "S", {"MLKEM1024", "SecP384r1MLKEM1024"}),
    ("H1024", "H1024", {"SecP384r1MLKEM1024"}),
    ("H768", "H768", {"X25519MLKEM768", "x25519"}),
    ("C", "C", {"x25519", "secp384r1"}),
])
def test_tls_grades_against_openssl35(tls_servers, label, expected, must_accept):
    r = probe_tls("127.0.0.1", tls_servers[label], sni="pqc-test.local", timeout=3)
    assert r.grade == expected
    assert must_accept <= set(r.accepted_groups)
    assert r.tls13
    assert r.aes256_gcm_sha384 is True


def test_tls_strict_server_rejects_classical(tls_servers):
    r = probe_tls("127.0.0.1", tls_servers["S"], timeout=3)
    assert "x25519" in r.rejected_groups and "secp256r1" in r.rejected_groups


def test_tls_go_crypto_tls_is_h1024(go_server):
    # Go 1.26+ language versions enable SecP384r1MLKEM1024 in crypto/tls by default.
    # H1024 requires a completed handshake via OpenSSL 3.5+ / Python 3.15+;
    # without PQ handshake tooling, PQ groups must be reported as untestable.
    from pqc_posture_mcp.tls_handshake import pq_handshake_possible

    r = probe_tls("127.0.0.1", go_server, timeout=3)
    if pq_handshake_possible():
        assert "SecP384r1MLKEM1024" in r.accepted_groups
        assert r.grade == "H1024"
        assert any(
            gr.group == "SecP384r1MLKEM1024" and gr.verification == "handshake_completed"
            for gr in r.results
        )
    else:
        assert any(
            gr.group == "SecP384r1MLKEM1024" and gr.verification == "untestable"
            for gr in r.results
        )
        assert r.tls13 is True


def test_tls_unreachable_is_fail():
    from conftest import free_port
    r = probe_tls("127.0.0.1", free_port(), timeout=5)
    assert r.grade == "FAIL" and r.errors and "cannot connect" in r.errors[0]


def test_tls_one_second_deadline_is_enforced_without_network(monkeypatch):
    requested_timeouts = []

    def report_timeout(host, port, group, *, timeout, **kwargs):
        requested_timeouts.append(timeout)
        return tls_probe.GroupResult(
            group=group, accepted=False, detail="timeout", verification="timeout"
        )

    monkeypatch.setattr(tls_probe, "probe_group", report_timeout)
    r = probe_tls("127.0.0.1", 443, timeout=1, groups=["MLKEM1024"])

    assert requested_timeouts
    assert all(value is not None and 0 < value <= 1 for value in requested_timeouts)
    assert r.grade not in {"S", "H1024", "H768", "P768", "P512"}
    assert not r.accepted_groups
    assert r.results and r.results[0].verification == "timeout"


@pytest.mark.parametrize("kex,grade,adv_grade", [
    # Unverified SSH advertisement never earns a PQ grade (UNVERIFIED = no verdict; advertised_grade keeps the claim).
    (["mlkem1024-sha384", "mlkem768x25519-sha256"], "UNVERIFIED", "S"),
    (["mlkem1024nistp384-sha384"], "UNVERIFIED", "H1024"),
    (["mlkem768x25519-sha256", "curve25519-sha256"], "UNVERIFIED", "H768"),
    (["sntrup761x25519-sha512@openssh.com", "curve25519-sha256"], "UNVERIFIED", "HX"),
    (["curve25519-sha256", "ecdh-sha2-nistp384"], "C", "C"),
])
def test_ssh_grades(fake_ssh, kex, grade, adv_grade):
    r = probe_ssh("127.0.0.1", fake_ssh(kex), timeout=3)
    assert r.grade == grade
    assert r.advertised_grade == adv_grade
    assert r.grade_status == ("upper_bound" if grade == "C" else "unverified")
    assert r.kex_algorithms == kex
    assert r.aes256_gcm


def test_ssh_mldsa_hostkey_detected(fake_ssh):
    r = probe_ssh("127.0.0.1", fake_ssh(["mlkem768x25519-sha256"], hostkeys=["ssh-mldsa44-ed25519", "ssh-ed25519"]), timeout=3)
    assert r.pq_host_keys == ["ssh-mldsa44-ed25519"]
    assert not any("host keys are classical" in n for n in r.notes)


def test_ssh_on_tls_port_errors(tls_servers):
    with pytest.raises(SshProbeError):
        probe_ssh("127.0.0.1", tls_servers["C"], timeout=1)


def test_grade_kex_lists_pq_names():
    grade, pq = grade_kex(["mlkem768x25519-sha256", "sntrup761x25519-sha512"])
    assert grade == "H768" and pq == ["mlkem768x25519-sha256", "sntrup761x25519-sha512"]
