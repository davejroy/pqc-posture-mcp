# Copyright 2026 Tyrvant Technologies LLC / The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Targeted pure-Python unit tests for tls_handshake, ssh_probe, integrity, drift, and cnsa_score."""

from __future__ import annotations


from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from pqc_posture_mcp import cnsa_score, drift, exporters, integrity, ssh_probe, tls_handshake


# --------------------------------------------------------------------------- tls_handshake.py


def test_tls_handshake_group_and_sclient_parsers() -> None:
    assert tls_handshake.sclient_connect_arg("192.0.2.1", 443) == "192.0.2.1:443"
    assert tls_handshake.sclient_connect_arg("2001:db8::1", 443) == "[2001:db8::1]:443"
    assert tls_handshake.sclient_connect_arg("[2001:db8::1]", 443) == "[2001:db8::1]:443"
    assert tls_handshake.sclient_connect_arg("app.example", 8443) == "app.example:8443"

    assert tls_handshake.canonical_group_name("X25519MLKEM768")
    assert tls_handshake.canonical_group_name("SecP384r1MLKEM1024")
    assert tls_handshake.canonical_group_name("MLKEM1024")
    assert tls_handshake.group_names_equivalent("X25519MLKEM768", "x25519mlkem768")
    assert not tls_handshake.group_names_equivalent("MLKEM1024", "X25519")
    assert tls_handshake.group_needs_openssl35("MLKEM1024") is True
    assert tls_handshake.group_needs_openssl35("X25519") is False

    assert isinstance(tls_handshake._openssl_version_ok(), bool)

    transcript_ok = (
        "CONNECTED(00000003)\n"
        "depth=0 CN=edge.example\n"
        "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
        "Server Temp Key: MLKEM1024\n"
        "New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\n"
        "SSL handshake has read 2410 bytes and written 1820 bytes\n"
        "Verify return code: 0 (ok)\n"
    )
    assert tls_handshake._sclient_handshake_completed(transcript_ok, 0) is True
    grp = tls_handshake._sclient_negotiated_group(transcript_ok)
    assert grp and "mlkem1024" in grp.lower()
    assert tls_handshake._sclient_group_ok(grp) is True
    assert tls_handshake._sclient_group_ok("(NONE)") is False

    transcript_fail = (
        "CONNECTED(00000003)\n"
        "SSL alert number 40: handshake failure\n"
        "Cipher is (NONE)\n"
    )
    assert tls_handshake._sclient_handshake_completed(transcript_fail, 1) is False
    assert tls_handshake._sclient_status_text(transcript_ok)


# --------------------------------------------------------------------------- ssh_probe.py


def test_ssh_probe_grading_and_packet_helpers() -> None:
    # Unverified PQ advertisements are not graded; a completed exchange is.
    assert ssh_probe._grade_from_names(["mlkem1024nistp384-sha384"], negotiated=None) == ("UNVERIFIED", "H1024")
    assert ssh_probe._grade_from_names(["mlkem768x25519-sha256", "curve25519-sha256"], negotiated=None)[0] == "UNVERIFIED"
    assert ssh_probe._grade_from_names(["mlkem768x25519-sha256", "curve25519-sha256"],
                                       negotiated="mlkem768x25519-sha256")[0] == "H768"
    assert ssh_probe._grade_from_names(["sntrup761x25519-sha512@openssh.com"],
                                       negotiated="sntrup761x25519-sha512@openssh.com")[0] == "HX"
    assert ssh_probe._grade_from_names(["curve25519-sha256"], negotiated=None)[0] == "C"
    assert ssh_probe._grade_from_names([], negotiated=None)[0] == "C"

    assert ssh_probe._is_kex_ext("ext-info-s") is True
    assert ssh_probe._is_kex_ext("kex-strict-s-v00@openssh.com") is True
    assert ssh_probe._is_kex_ext("mlkem768x25519-sha256") is False

    parsed = ssh_probe._raw_namelist(b"mlkem768x25519-sha256,curve25519-sha256")
    assert parsed == ["mlkem768x25519-sha256", "curve25519-sha256"]
    pkt_res = ssh_probe._ssh_bin_packet(b"\x00\x00\x00\x0c\x04" + b"\x14" + b"\x00" * 10)
    assert isinstance(pkt_res, tuple)


# --------------------------------------------------------------------------- integrity.py


def test_integrity_ed25519_sign_and_verify(tmp_path, monkeypatch) -> None:
    priv = Ed25519PrivateKey.generate()
    pem_priv = priv.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    pem_pub = priv.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    priv_p = tmp_path / "ed25519.key"
    pub_p = tmp_path / "ed25519.pub"
    priv_p.write_bytes(pem_priv)
    pub_p.write_bytes(pem_pub)

    prov = integrity.Ed25519PemKeyProvider(pem_priv)
    payload = {"tool": "pqc_probe_network", "grade": "S", "ts": "2026-12-15T00:00:00Z"}
    cbytes = integrity.canonical_bytes(payload)
    assert isinstance(cbytes, bytes) and b"pqc_probe_network" in cbytes

    signed = integrity.attach_integrity(dict(payload), key_provider=prov)
    assert "signed_at" in signed
    assert integrity.verify_integrity(signed, public_key_pem=pem_pub) is True

    tampered = dict(signed)
    tampered["grade"] = "C"
    assert integrity.verify_integrity(tampered, public_key_pem=pem_pub) is False

    integrity.reset_signing_cache()


# --------------------------------------------------------------------------- drift.py & cnsa_score.py & exporters.py


def test_drift_and_cnsa_score_edge_cases() -> None:
    # Compliant stream should NOT alarm
    ok_stream = [{"grade": "S", "at": f"2026-01-{i:02d}T00:00:00Z"} for i in range(1, 15)]
    res_ok = drift.evaluate_drift_stream(ok_stream, min_grade="H768", alpha=0.01)
    assert res_ok["status"] != "alarm"

    # Mixed findings across all CNSA 2.0 pillars -> HTML, SARIF, OSCAL, SVG badge
    findings = [
        {"file": "a.py", "line": 1, "rule": "py-rsa", "category": "quantum-vulnerable", "algorithm": "RSA-2048", "severity": "high", "advice": "Upgrade to ML-DSA-87", "cwe": "CWE-327"},
        {"file": "a.py", "line": 2, "rule": "weak-md5", "category": "weak", "algorithm": "MD5", "severity": "high", "advice": "Use SHA-384/512", "cwe": "CWE-328"},
        {"file": "b.conf", "line": 3, "rule": "cfg-tls-legacy", "category": "weak", "algorithm": "TLS 1.1", "severity": "high", "advice": "Require TLS 1.3", "cwe": "CWE-326"},
        {"file": "c.conf", "line": 4, "rule": "pqc-mlkem", "category": "pqc-ready", "algorithm": "ML-KEM-1024", "severity": "info", "advice": "Compliant"},
    ]
    sc = cnsa_score.score_posture(findings=findings, secrets_found=[], profile="S")
    assert 0 <= sc["score"] <= 100
    assert sc["grade"] in ("A+", "A", "B", "C", "D", "F")
    svg = cnsa_score.render_badge_svg(sc)
    assert "<svg" in svg and "CNSA 2.0" in svg
    html = exporters.to_html_report(sc, findings, system_name="Coverage Test", secrets_found=[])
    assert "<!DOCTYPE html>" in html and "Coverage Test" in html
    oscal = exporters.to_oscal_assessment_results(sc, findings, system_name="Coverage Test", secrets_found=[])
    assert "assessment-results" in oscal["oscal"]
    sarif = exporters.to_sarif(findings, secrets_found=[])
    assert sarif["version"] == "2.1.0"
