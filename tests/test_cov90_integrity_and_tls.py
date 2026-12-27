# Copyright 2026 Tyrvant Technologies LLC / The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Targeted unit tests for integrity.py and tls_handshake.py (90%+ OpenSSF Gold coverage)."""

from __future__ import annotations

import base64
import datetime
import json
import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa
from cryptography.x509.oid import NameOID

from pqc_posture_mcp import integrity, tls_handshake
from pqc_posture_mcp.deadline import Deadline


def _make_cert_der(kind: str = "rsa2048") -> tuple[bytes, str]:
    subj = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "probe.example.com")])
    now = datetime.datetime.now(datetime.timezone.utc)
    if kind == "rsa2048":
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        alg = hashes.SHA256()
    elif kind == "ec256":
        key = ec.generate_private_key(ec.SECP256R1())
        alg = hashes.SHA256()
    elif kind == "ed25519":
        key = ed25519.Ed25519PrivateKey.generate()
        alg = None
    else:
        key = ed448.Ed448PrivateKey.generate()
        alg = None
    cert = (
        x509.CertificateBuilder()
        .subject_name(subj)
        .issuer_name(subj)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .sign(key, alg)
    )
    return (
        cert.public_bytes(serialization.Encoding.DER),
        cert.public_bytes(serialization.Encoding.PEM).decode("ascii"),
    )


# ---------------------------------------------------------------------------
# integrity.py — Ed25519, ML-DSA-87 (mocked OpenSSL 3.5), Hybrid, verification
# ---------------------------------------------------------------------------


def test_integrity_ed25519_mldsa_and_hybrid(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    # Generate real Ed25519 key pair
    ed_key = ed25519.Ed25519PrivateKey.generate()
    ed_priv = ed_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    ed_pub = ed_key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    ed_path = tmp_path / "ed.pem"
    ed_path.write_bytes(ed_priv)

    # Non-Ed25519 key rejected by Ed25519PemKeyProvider
    rsa_priv = rsa.generate_private_key(65537, 2048).private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    with pytest.raises(ValueError, match="Ed25519"):
        integrity.Ed25519PemKeyProvider(rsa_priv)

    # _openssl_supports_mldsa branches
    with patch("shutil.which", return_value=None):
        assert integrity._openssl_supports_mldsa() is None
    with patch("shutil.which", return_value="/usr/bin/openssl"):
        with patch("subprocess.run", side_effect=subprocess.TimeoutExpired("openssl", 5)):
            assert integrity._openssl_supports_mldsa() is None
        with patch("subprocess.run", return_value=MagicMock(returncode=0, stdout="ML-DSA-87 @ default")):
            assert integrity._openssl_supports_mldsa() == "/usr/bin/openssl"

    # MlDsa87OpenSslKeyProvider error & happy paths
    pq_path = tmp_path / "mldsa.pem"
    pq_path.write_bytes(b"-----BEGIN " + b"PRIVATE KEY-----\nMOCK\n-----END " + b"PRIVATE KEY-----\n")

    with patch.object(integrity, "_openssl_supports_mldsa", return_value=None):
        with pytest.raises(ValueError, match="OpenSSL 3.5"):
            integrity.MlDsa87OpenSslKeyProvider(pq_path)

    with patch.object(integrity, "_openssl_supports_mldsa", return_value="/usr/bin/openssl"):
        with patch("subprocess.run", return_value=MagicMock(returncode=1, stdout="", stderr=b"err")):
            with pytest.raises(ValueError, match="not an ML-DSA-87"):
                integrity.MlDsa87OpenSslKeyProvider(pq_path)

        def _fake_mldsa_run(cmd, **_kw):
            if "-text_pub" in cmd:
                return MagicMock(returncode=0, stdout="ML-DSA-87 Public-Key")
            if "-pubout" in cmd:
                return MagicMock(returncode=0, stdout=b"MOCK_DER_PUB")
            if "-sign" in cmd:
                out_idx = cmd.index("-out") + 1
                Path(cmd[out_idx]).write_bytes(b"MLDSA_SIG_BYTES")
                return MagicMock(returncode=0, stderr=b"")
            if "-verify" in cmd:
                return MagicMock(returncode=0, stderr=b"")
            return MagicMock(returncode=1, stdout=b"", stderr=b"fail")

        with patch("subprocess.run", side_effect=_fake_mldsa_run):
            pq_prov = integrity.MlDsa87OpenSslKeyProvider(pq_path)
            assert pq_prov.algorithm() == "ML-DSA-87"
            assert pq_prov.is_pq() is True
            assert pq_prov.key_id().startswith("ml-dsa-87:")

            # Pure ML-DSA-87 attach + verify
            signed_pq = integrity.attach_integrity({"grade": "S"}, key_provider=pq_prov)
            assert signed_pq["integrity"]["signature"]["pq"] is True
            assert integrity.verify_integrity(signed_pq, pq_public_key_pem=b"PUB") is True

            # Hybrid Ed25519 + ML-DSA-87 via env vars
            monkeypatch.setenv("PQC_RESULT_SIGNING_KEY", str(ed_path))
            monkeypatch.setenv("PQC_RESULT_PQ_SIGNING_KEY", str(pq_path))
            integrity.reset_signing_cache()
            hyb = integrity.configure_signing()
            assert isinstance(hyb, integrity.HybridKeyProvider)
            assert hyb.algorithm() == "Ed25519+ML-DSA-87"
            assert hyb.is_pq() is True
            assert hyb.key_id().startswith("hybrid:")

            signed_hyb = integrity.attach_integrity({"grade": "S"}, key_provider=hyb)
            assert integrity.verify_integrity(signed_hyb, public_key_pem=ed_pub, pq_public_key_pem=b"PUB") is True
            assert integrity.verify_integrity(signed_hyb, public_key_pem=ed_pub) is False

            # Corrupt hybrid JSON envelope
            bad_hyb = json.loads(json.dumps(signed_hyb))
            bad_hyb["integrity"]["signature"]["sig_b64"] = base64.b64encode(b"not-json").decode()
            assert integrity.verify_integrity(bad_hyb, public_key_pem=ed_pub, pq_public_key_pem=b"PUB") is False

            # PQ-only env var path
            monkeypatch.delenv("PQC_RESULT_SIGNING_KEY")
            assert isinstance(integrity.load_key_provider(), integrity.MlDsa87OpenSslKeyProvider)

    # Error paths in _load_single_provider & verify_integrity
    with pytest.raises(ValueError, match="not found"):
        integrity._load_single_provider(tmp_path / "missing.pem")
    not_pem = tmp_path / "not_pem.txt"
    not_pem.write_text("hello", encoding="utf-8")
    with pytest.raises(ValueError, match="not a PEM"):
        integrity._load_single_provider(not_pem)

    # verify_integrity failure paths
    ed_prov = integrity.Ed25519PemKeyProvider(ed_priv)
    signed_ed = integrity.attach_integrity({"ok": True}, key_provider=ed_prov)
    assert integrity.verify_integrity(signed_ed) is True
    assert integrity.verify_integrity(signed_ed, public_key_pem=ed_pub) is True
    assert integrity.verify_integrity(signed_ed, public_key_pem=b"bad pem") is False
    assert integrity.verify_integrity({**signed_ed, "ok": False}, public_key_pem=ed_pub) is False
    no_sig = json.loads(json.dumps(signed_ed))
    no_sig["integrity"].pop("signature")
    assert integrity.verify_integrity(no_sig, public_key_pem=ed_pub) is False
    bad_b64 = json.loads(json.dumps(signed_ed))
    bad_b64["integrity"]["signature"]["sig_b64"] = "!!!not-base64!!!"
    assert integrity.verify_integrity(bad_b64, public_key_pem=ed_pub) is False
    integrity.reset_signing_cache()


# ---------------------------------------------------------------------------
# tls_handshake.py — certs, downgrade notes, s_client parsing & CLI mocks
# ---------------------------------------------------------------------------


def test_tls_handshake_certs_and_helpers():
    assert tls_handshake.canonical_group_name("") == ""
    assert tls_handshake.canonical_group_name("prime256v1") == "secp256r1"
    assert tls_handshake.group_names_equivalent("P-384", "secp384r1") is True
    assert tls_handshake.is_classical_group("P-256") is True
    assert tls_handshake.is_classical_group("MLKEM1024") is False
    import _ssl
    class SslCertificate:
        def public_bytes(self, encoding):
            assert encoding == _ssl.ENCODING_DER
            return b"certificate-der"

    assert tls_handshake._certificate_chain_item_der(b"already-der") == b"already-der"
    assert tls_handshake._certificate_chain_item_der(SslCertificate()) == b"certificate-der"
    assert tls_handshake._certificate_chain_item_der(object()) is None

    # parse_certificate_der across RSA, EC, Ed25519, Ed448, and invalid DER
    der_rsa, pem_rsa = _make_cert_der("rsa2048")
    c_rsa = tls_handshake.parse_certificate_der(der_rsa)
    assert c_rsa["key_type"] == "RSA" and c_rsa["key_size"] == 2048
    notes_rsa = tls_handshake.cert_downgrade_notes([{**c_rsa, "signature_hash": "sha1"}])
    assert any("sha1" in n.lower() for n in notes_rsa)
    assert any("below 3072" in n for n in notes_rsa)

    der_ec, _ = _make_cert_der("ec256")
    c_ec = tls_handshake.parse_certificate_der(der_ec)
    assert c_ec["key_type"] == "EC"
    assert any("P-384" in n for n in tls_handshake.cert_downgrade_notes([c_ec]))

    der_ed25519, _ = _make_cert_der("ed25519")
    assert tls_handshake.parse_certificate_der(der_ed25519)["key_type"] == "Ed25519"
    der_ed448, _ = _make_cert_der("ed448")
    assert tls_handshake.parse_certificate_der(der_ed448)["key_type"] == "Ed448"

    c_bad = tls_handshake.parse_certificate_der(b"not-a-der-cert")
    assert "parse_error" in c_bad
    assert any("unparsed" in n for n in tls_handshake.cert_downgrade_notes([c_bad]))
    assert tls_handshake.cert_downgrade_notes([]) == ["no server certificate captured"]
    assert any("DSA" in n for n in tls_handshake.cert_downgrade_notes([{"key_type": "DSA", "key_size": 2048}]))

    # _cipher_name & _starttls
    assert tls_handshake._cipher_name(None) is None
    assert tls_handshake._cipher_name("TLS_AES_256_GCM_SHA384") == "TLS_AES_256_GCM_SHA384"
    assert tls_handshake._cipher_name("CUSTOM_CIPHER") == "CUSTOM_CIPHER"

    fake_sock = MagicMock()
    fake_sock.recv.return_value = b"S"
    tls_handshake._starttls(fake_sock, "postgres", Deadline.after(5.0))
    fake_sock.recv.return_value = b"N"
    with pytest.raises(OSError, match="refused SSLRequest"):
        tls_handshake._starttls(fake_sock, "postgres", Deadline.after(5.0))

    # _sclient_handshake_completed & _sclient_negotiated_group
    good_out = (
        f"{pem_rsa}\n"
        "New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\n"
        "Negotiated TLS1.3 group: MLKEM1024\n"
        "SSL handshake has read 2400 bytes and written 420 bytes\n"
        "Verify return code: 0 (ok)\n"
    )
    assert tls_handshake._sclient_handshake_completed(good_out, 0) is True
    assert tls_handshake._sclient_handshake_completed(good_out, 1) is False
    assert tls_handshake._sclient_handshake_completed(good_out + "\nSSL alert number 40\n", 0) is False
    assert tls_handshake._sclient_handshake_completed("Cipher is (NONE)\nVerify return code: 0 (ok)\n", 0) is False
    assert tls_handshake._sclient_handshake_completed("Verify return code: 0 (ok)\nSSL handshake has read 10 bytes and written 10 bytes\n", 0) is False
    assert tls_handshake._sclient_negotiated_group("Server Temp Key: ECDH, prime256v1, 256 bits") == "secp256r1"
    assert tls_handshake._sclient_negotiated_group("Group: X25519MLKEM768") == "X25519MLKEM768"

    # handshake_openssl_cli branches (unsupported, timeout, OSError, mismatch, success)
    with patch.object(tls_handshake, "_openssl_cli_supports", return_value=False):
        ev = tls_handshake.handshake_openssl_cli("192.0.2.1", 443, "MLKEM1024", sni=None, starttls=None, deadline=Deadline.after(5.0))
        assert ev.ok is False

    with patch.object(tls_handshake, "_openssl_cli_supports", return_value=True):
        with patch("subprocess.run", side_effect=subprocess.TimeoutExpired("openssl", 1)):
            ev = tls_handshake.handshake_openssl_cli("192.0.2.1", 443, "MLKEM1024", sni="a.example", starttls="postgres", deadline=Deadline.after(5.0), ciphersuites=["TLS_AES_256_GCM_SHA384"])
            assert ev.detail == "timeout"
        with patch("subprocess.run", side_effect=OSError("no exec")):
            ev = tls_handshake.handshake_openssl_cli("192.0.2.1", 443, "MLKEM1024", sni=None, starttls=None, deadline=Deadline.after(5.0))
            assert "s_client failed" in ev.detail
        with patch("subprocess.run", return_value=MagicMock(returncode=0, stdout=good_out.encode(), stderr=b"")):
            ev = tls_handshake.handshake_openssl_cli("192.0.2.1", 443, "MLKEM1024", sni="a.example", starttls=None, deadline=Deadline.after(5.0))
            assert ev.ok is True and ev.finished_verified is True
            assert ev.cipher == "TLS_AES_256_GCM_SHA384"
            assert len(ev.certificates) == 1
        # Mismatched group rejected
        with patch("subprocess.run", return_value=MagicMock(returncode=0, stdout=good_out.encode(), stderr=b"")):
            ev = tls_handshake.handshake_openssl_cli("192.0.2.1", 443, "x25519", sni=None, starttls=None, deadline=Deadline.after(5.0))
            assert ev.ok is False and "group was MLKEM1024" in ev.detail

    # complete_handshake fallback chain
    fail_ev = tls_handshake.HandshakeEvidence(False, "MLKEM1024", "python-ssl", "set_groups unavailable")
    ok_ev = tls_handshake.HandshakeEvidence(True, "MLKEM1024", "openssl-s_client", "ok", finished_verified=True)
    with patch.object(tls_handshake, "handshake_ssl", return_value=fail_ev), \
         patch.object(tls_handshake, "handshake_helper_python", return_value=fail_ev), \
         patch.object(tls_handshake, "handshake_openssl_cli", return_value=ok_ev):
        assert tls_handshake.complete_handshake("192.0.2.1", 443, "MLKEM1024").ok is True
