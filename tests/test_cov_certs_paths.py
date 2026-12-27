# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Branch tests for certs.py: odd certificates, handshake loop, chain fetch, s_client and fallback paths."""

from __future__ import annotations

import datetime as dt
import socket
import ssl
import subprocess
import threading

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import NameOID

from pqc_posture_mcp import certs, tls_handshake

# DER-encoded OIDs, used to rewrite fields the cryptography builder will not produce.
_SHA256_RSA = bytes.fromhex("06092a864886f70d01010b")  # 1.2.840.113549.1.1.11
_SHA1_RSA = bytes.fromhex("06092a864886f70d010105")  # 1.2.840.113549.1.1.5
_EC_PUBKEY = bytes.fromhex("06072a8648ce3d0201")  # 1.2.840.10045.2.1
_UNKNOWN_PUBKEY = bytes.fromhex("06072a8648ce3d0209")  # 1.2.840.10045.2.9 (not assigned)


def _make_cert(key, cn: str = "leaf", days: int = 30, ca: bool = False) -> x509.Certificate:
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = dt.datetime.now(dt.timezone.utc)
    builder = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
               .public_key(key.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=days)))
    if ca:
        builder = builder.add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
    return builder.sign(key, hashes.SHA256())


@pytest.fixture(scope="module")
def ec_der() -> bytes:
    return _make_cert(ec.generate_private_key(ec.SECP256R1())).public_bytes(Encoding.DER)


# ------------------------------------------------------------------ inspect_der / inspect_pem
def test_inspect_der_rejects_non_certificate_bytes():
    with pytest.raises(certs.CertError, match="not a valid X.509 certificate"):
        certs.inspect_der(b"definitely not DER")


def test_inspect_pem_reports_invalid_der_inside_valid_base64():
    pem = "-----BEGIN CERTIFICATE-----\nAAAAAAAA\n-----END CERTIFICATE-----\n"
    with pytest.raises(certs.CertError, match="not a valid X.509 certificate"):
        certs.inspect_pem(pem)


def test_sha1_signature_is_flagged_weak():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    der = _make_cert(key).public_bytes(Encoding.DER)
    assert der.count(_SHA256_RSA) == 2  # TBS and outer signatureAlgorithm
    out = certs.inspect_der(der.replace(_SHA256_RSA, _SHA1_RSA))
    assert out["signature"]["name"] == "sha1WithRSA"
    assert out["signature"]["weak"] is True
    assert out["issues"] == ["sha1WithRSA is a SHA-1 signature: replace now, independent of PQC."]
    assert out["public_key"]["size_bits"] == 2048


def test_unloadable_public_key_keeps_oid_and_has_no_size():
    key = ec.generate_private_key(ec.SECP256R1())
    der = _make_cert(key).public_bytes(Encoding.DER)
    assert der.count(_EC_PUBKEY) == 1
    out = certs.inspect_der(der.replace(_EC_PUBKEY, _UNKNOWN_PUBKEY))
    pk = out["public_key"]
    assert pk["oid"] == "1.2.840.10045.2.9"
    assert pk["name"] == "unknown" and pk["quantum_vulnerable"] is None
    assert "size_bits" not in pk and "curve" not in pk
    assert out["signature"]["name"] == "ecdsa-with-SHA256"


def test_expired_certificate_is_reported(ec_der):
    later = dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=400)
    out = certs.inspect_der(ec_der, today=later)
    assert "Certificate has expired." in out["issues"]
    assert out["days_left"] < 0
    fresh = certs.inspect_der(ec_der)
    assert "Certificate has expired." not in fresh["issues"] and fresh["days_left"] >= 28
    assert fresh["public_key"]["curve"] == "secp256r1" and fresh["public_key"]["size_bits"] == 256


def test_inspect_pem_caps_certificate_count():
    pem = _make_cert(ec.generate_private_key(ec.SECP256R1())).public_bytes(Encoding.PEM).decode()
    with pytest.raises(certs.CertError, match=f"At most {certs.MAX_CERTS} certificates"):
        certs.inspect_pem(pem * (certs.MAX_CERTS + 1))
    assert certs.inspect_pem(pem * certs.MAX_CERTS)["count"] == certs.MAX_CERTS


def test_chain_verdict_empty_chain_fails():
    assert certs.chain_verdict([]) == {"grade": "FAIL", "summary": "No certificates to inspect."}


def test_name_helper_returns_sanitized_rfc4514():
    # certs._name has no caller in src/ (see report); this pins its behaviour while it exists.
    plain = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "host.example")])
    assert certs._name(plain) == "CN=host.example"
    hostile = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "<b>" + "x" * 60)] * 8)
    out = certs._name(hostile)
    assert "<" not in out and ">" not in out and len(out) <= 300


# ------------------------------------------------------------------ _handshake_by
class _StepTLS:
    """Fake non-blocking TLS socket: raises the queued errors, then completes."""

    def __init__(self, steps):
        self.steps = list(steps)
        self.blocking = None
        self.calls = 0

    def setblocking(self, flag):
        self.blocking = flag

    def do_handshake(self):
        self.calls += 1
        if self.steps:
            raise self.steps.pop(0)


def test_handshake_waits_on_read_and_write_then_returns(monkeypatch):
    waits = []

    def fake_select(r, w, x, t):
        waits.append(("read" if r else "write", t))
        return r, w, x

    monkeypatch.setattr(certs.select, "select", fake_select)
    tls = _StepTLS([ssl.SSLWantReadError(), ssl.SSLWantWriteError()])
    assert certs._handshake_by(tls, certs.time.monotonic() + 30) is None
    assert tls.blocking is False and tls.calls == 3
    assert [w[0] for w in waits] == ["read", "write"]
    assert all(0 < w[1] <= 30 for w in waits)


def test_handshake_deadline_already_passed():
    tls = _StepTLS([])
    with pytest.raises(TimeoutError, match="deadline exceeded"):
        certs._handshake_by(tls, certs.time.monotonic() - 1)
    assert tls.calls == 0


# ------------------------------------------------------------------ fetch_chain (fakes)
class _RawSock:
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class _FakeTLS:
    def __init__(self, leaf=None):
        self._leaf = leaf

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def setblocking(self, flag):
        pass

    def do_handshake(self):
        return None

    def getpeercert(self, binary_form=False):
        assert binary_form is True
        return self._leaf


class _FakeTLSWithChain(_FakeTLS):
    def __init__(self, chain, leaf=None):
        super().__init__(leaf)
        self._chain = chain

    def get_unverified_chain(self):
        return self._chain


def _patch_connection(monkeypatch, tls, seen=None):
    def fake_connect(addr, timeout):
        if seen is not None:
            seen["addr"], seen["timeout"] = addr, timeout
        return _RawSock()

    def fake_wrap(self, raw, server_hostname=None, do_handshake_on_connect=True):
        if seen is not None:
            seen["sni"], seen["auto"] = server_hostname, do_handshake_on_connect
            seen["min"], seen["verify"], seen["host"] = self.minimum_version, self.verify_mode, self.check_hostname
        return tls

    monkeypatch.setattr(certs.socket, "create_connection", fake_connect)
    monkeypatch.setattr(ssl.SSLContext, "wrap_socket", fake_wrap)


def test_fetch_chain_uses_unverified_chain_and_caps_it(monkeypatch):
    seen = {}
    ders = [bytes([i]) * 4 for i in range(certs.MAX_CERTS + 2)]
    _patch_connection(monkeypatch, _FakeTLSWithChain(ders), seen)
    out = certs.fetch_chain("192.0.2.10", 8443, "svc.example", 4.0)
    assert out == ders[:certs.MAX_CERTS]
    assert seen == {"addr": ("192.0.2.10", 8443), "timeout": 4.0, "sni": "svc.example", "auto": False,
                    "min": ssl.TLSVersion.TLSv1_3, "verify": ssl.CERT_NONE, "host": False}


def test_fetch_chain_falls_back_to_peer_leaf_without_chain_api(monkeypatch):
    _patch_connection(monkeypatch, _FakeTLS(leaf=b"LEAF"))
    assert certs.fetch_chain("192.0.2.10", 443, None, 2.0) == [b"LEAF"]


def test_fetch_chain_falls_back_to_peer_leaf_when_chain_is_empty(monkeypatch):
    _patch_connection(monkeypatch, _FakeTLSWithChain(None, leaf=b"LEAF"))
    assert certs.fetch_chain("192.0.2.10", 443, None, 2.0) == [b"LEAF"]


def test_fetch_chain_no_certificate_at_all(monkeypatch):
    _patch_connection(monkeypatch, _FakeTLSWithChain([], leaf=None))
    with pytest.raises(certs.CertError, match="The server sent no certificate"):
        certs.fetch_chain("192.0.2.10", 443, None, 2.0)


def test_fetch_chain_wraps_connect_errors(monkeypatch):
    def refuse(addr, timeout):
        raise ConnectionRefusedError("refused")

    monkeypatch.setattr(certs.socket, "create_connection", refuse)
    with pytest.raises(certs.CertError, match="TLS handshake failed: ConnectionRefusedError: refused") as ei:
        certs.fetch_chain("192.0.2.10", 443, None, 2.0)
    assert isinstance(ei.value.__cause__, ConnectionRefusedError)
    assert "paste the PEM chain" in str(ei.value)


# ------------------------------------------------------------------ fetch_chain (real loopback TLS 1.3)
def test_fetch_chain_real_tls13_loopback(tmp_path):
    key = ec.generate_private_key(ec.SECP256R1())
    cert = _make_cert(key, cn="loopback.test")
    from cryptography.hazmat.primitives.serialization import NoEncryption, PrivateFormat
    crt, kf = tmp_path / "c.pem", tmp_path / "k.pem"
    crt.write_bytes(cert.public_bytes(Encoding.PEM))
    kf.write_bytes(key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
    sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    sctx.minimum_version = ssl.TLSVersion.TLSv1_3
    sctx.load_cert_chain(str(crt), str(kf))
    srv = socket.create_server(("127.0.0.1", 0))
    srv.settimeout(10)
    port = srv.getsockname()[1]

    def serve():
        try:
            conn, _ = srv.accept()
            conn.settimeout(10)
            with sctx.wrap_socket(conn, server_side=True) as tls:
                tls.recv(1)  # wait for the client to close
        except OSError:
            pass

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    try:
        chain = certs.fetch_chain("127.0.0.1", port, "loopback.test", 10.0)
    finally:
        t.join(10)
        srv.close()
    assert chain[0] == cert.public_bytes(Encoding.DER)
    assert certs.inspect_der(chain[0])["public_key"]["curve"] == "secp256r1"


# ------------------------------------------------------------------ fetch_chain_sclient
def _pem_text(*ders: bytes) -> str:
    return "".join(x509.load_der_x509_certificate(d).public_bytes(Encoding.PEM).decode() for d in ders)


def test_sclient_needs_openssl35(monkeypatch):
    monkeypatch.setattr(tls_handshake, "_openssl_version_ok", lambda: False)

    def never(*a, **k):
        raise AssertionError("s_client must not run")

    monkeypatch.setattr(certs.subprocess, "run", never)
    with pytest.raises(certs.CertError, match="no OpenSSL 3.5"):
        certs.fetch_chain_sclient("192.0.2.10", 443, None, 2.0)


def test_sclient_parses_chain_and_skips_bad_blocks(monkeypatch, ec_der):
    other = _make_cert(ec.generate_private_key(ec.SECP384R1()), cn="root", ca=True).public_bytes(Encoding.DER)
    bad = "-----BEGIN CERTIFICATE-----\nAAAAA\n-----END CERTIFICATE-----\n"  # 5 chars: not decodable base64
    stdout = ("CONNECTED(00000003)\n" + _pem_text(ec_der) + bad + _pem_text(other) + "---\n").encode()
    seen = {}

    def fake_run(cmd, input, capture_output, timeout, check):
        seen.update(cmd=cmd, input=input, timeout=timeout, check=check)
        return subprocess.CompletedProcess(cmd, 0, stdout=stdout, stderr=b"")

    monkeypatch.setattr(tls_handshake, "_openssl_version_ok", lambda: True)
    monkeypatch.setattr(certs.subprocess, "run", fake_run)
    out = certs.fetch_chain_sclient("2001:db8::1", 8443, "svc.example", 2.0)
    assert out == [ec_der, other]
    assert seen["cmd"][:4] == ["openssl", "s_client", "-connect", "[2001:db8::1]:8443"]
    assert seen["cmd"][seen["cmd"].index("-groups") + 1] == certs.PQ_GROUP_LIST
    assert seen["cmd"][-2:] == ["-servername", "svc.example"]
    assert "-tls1_3" in seen["cmd"] and "-showcerts" in seen["cmd"]
    assert seen["input"] == b"Q\n" and seen["timeout"] == 2.0 and seen["check"] is False


def test_sclient_without_sni_and_without_output(monkeypatch):
    seen = {}

    def fake_run(cmd, **kw):
        seen["cmd"] = cmd
        return subprocess.CompletedProcess(cmd, 1, stdout=None, stderr=b"handshake failure")

    monkeypatch.setattr(tls_handshake, "_openssl_version_ok", lambda: True)
    monkeypatch.setattr(certs.subprocess, "run", fake_run)
    with pytest.raises(certs.CertError, match="received no certificate"):
        certs.fetch_chain_sclient("192.0.2.10", 443, None, 3.0)
    assert "-servername" not in seen["cmd"]
    assert "192.0.2.10:443" in seen["cmd"]


def test_sclient_timeout_and_launch_failure(monkeypatch):
    monkeypatch.setattr(tls_handshake, "_openssl_version_ok", lambda: True)

    def slow(cmd, **kw):
        raise subprocess.TimeoutExpired(cmd, kw["timeout"])

    monkeypatch.setattr(certs.subprocess, "run", slow)
    with pytest.raises(certs.CertError, match="timed out") as ei:
        certs.fetch_chain_sclient("192.0.2.10", 443, None, 1.0)
    assert isinstance(ei.value.__cause__, subprocess.TimeoutExpired)

    def missing(cmd, **kw):
        raise FileNotFoundError("openssl")

    monkeypatch.setattr(certs.subprocess, "run", missing)
    with pytest.raises(certs.CertError, match="s_client failed: FileNotFoundError"):
        certs.fetch_chain_sclient("192.0.2.10", 443, None, 1.0)


# ------------------------------------------------------------------ inspect_endpoint
def test_inspect_endpoint_python_ssl_path(monkeypatch, ec_der):
    monkeypatch.setattr(certs, "fetch_chain", lambda a, p, s, t: [ec_der])

    def never(*a):
        raise AssertionError("fallback must not run")

    monkeypatch.setattr(certs, "fetch_chain_sclient", never)
    out = certs.inspect_endpoint("192.0.2.10", 443, None, 5.0)
    assert out["source"] == "tls" and out["fetch_method"] == "python-ssl"
    assert out["count"] == 1 and out["verification"] == certs.CLAIMED_BASIS
    assert out["peer_authentication"] == "not_performed"
    assert out["verdict"]["grade"] == "CLASSICAL"


@pytest.mark.parametrize("message", ["TLS handshake failed: TimeoutError: timed out",
                                     "TLS handshake failed: TimeoutError: TLS handshake deadline exceeded"])
def test_inspect_endpoint_does_not_retry_after_timeout(monkeypatch, message):
    first = certs.CertError(message)

    def fail(*a):
        raise first

    def never(*a):
        raise AssertionError("fallback must not run after a timeout")

    monkeypatch.setattr(certs, "fetch_chain", fail)
    monkeypatch.setattr(certs, "fetch_chain_sclient", never)
    with pytest.raises(certs.CertError) as ei:
        certs.inspect_endpoint("192.0.2.10", 443, None, 30.0)
    assert ei.value is first


def test_inspect_endpoint_does_not_retry_without_time_left(monkeypatch):
    first = certs.CertError("TLS handshake failed: SSLError: no shared group")

    def fail(*a):
        raise first

    def never(*a):
        raise AssertionError("no time left for the fallback")

    monkeypatch.setattr(certs, "fetch_chain", fail)
    monkeypatch.setattr(certs, "fetch_chain_sclient", never)
    with pytest.raises(certs.CertError) as ei:
        certs.inspect_endpoint("192.0.2.10", 443, None, 0.1)
    assert ei.value is first


def test_inspect_endpoint_falls_back_to_sclient(monkeypatch, ec_der):
    seen = {}

    def fail(*a):
        raise certs.CertError("TLS handshake failed: SSLError: no shared group")

    def sclient(addr, port, sni, left):
        seen.update(addr=addr, port=port, sni=sni, left=left)
        return [ec_der]

    monkeypatch.setattr(certs, "fetch_chain", fail)
    monkeypatch.setattr(certs, "fetch_chain_sclient", sclient)
    out = certs.inspect_endpoint("192.0.2.10", 8443, "svc.example", 30.0)
    assert out["fetch_method"] == "openssl-s_client" and out["count"] == 1
    assert out["peer_authentication"] == "not_performed"
    assert out["verification"] == certs.CLAIMED_BASIS
    assert (seen["addr"], seen["port"], seen["sni"]) == ("192.0.2.10", 8443, "svc.example")
    assert 0.3 <= seen["left"] <= 30.0


def test_inspect_endpoint_keeps_first_error_when_fallback_fails(monkeypatch):
    first = certs.CertError("TLS handshake failed: SSLError: no shared group")

    def fail(*a):
        raise first

    def sclient_fail(*a):
        raise certs.CertError("no OpenSSL 3.5+ CLI on PATH for a post-quantum handshake")

    monkeypatch.setattr(certs, "fetch_chain", fail)
    monkeypatch.setattr(certs, "fetch_chain_sclient", sclient_fail)
    with pytest.raises(certs.CertError) as ei:
        certs.inspect_endpoint("192.0.2.10", 443, None, 30.0)
    assert ei.value is first
    assert ei.value.__cause__ is None and ei.value.__suppress_context__ is True
