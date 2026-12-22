# Copyright 2026 Tyrvant Technologies LLC / The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""OpenSSF Gold 90%+ coverage push: scope, tls_handshake, tls_probe, and server helpers/resources."""

from __future__ import annotations

import datetime
import json
import ssl
import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from fastmcp import Client

from pqc_posture_mcp import scope, server, tls_handshake, tls_probe
from pqc_posture_mcp.deadline import Deadline


# ---------------------------------------------------------------------------
# scope.py (lines 653-926): parse_location, check_location_syntax, expand_locations
# ---------------------------------------------------------------------------


def test_scope_location_syntax_and_expansion():
    assert scope._looks_like_ip_text("host 192.0.2.1") is True
    assert scope._looks_like_ip_text("bad 999.999.999.999") is True
    assert scope._looks_like_ip_text("plain label") is False

    # parse_location: //url, scheme prefix, [ipv6], [ipv6]:port, bad [ipv6]:badport, bare ip:port, host:port, spaces
    assert scope.parse_location("//gw.example/path") == ("gw.example", None)
    assert scope.parse_location("tcp/192.0.2.1:443") == ("192.0.2.1", 443)
    assert scope.parse_location("[2001:db8::1]") == ("2001:db8::1", None)
    assert scope.parse_location("[2001:db8::1]:8443/v1") == ("2001:db8::1", 8443)
    assert scope.parse_location("[2001:db8::1]extra") is None
    assert scope.parse_location("[unclosed") is None
    with pytest.raises(scope.ScopeError, match="invalid port"):
        scope.parse_location("[2001:db8::1]:99999", strict=True)
    assert scope.parse_location("[2001:db8::1]:99999", strict=False) is None
    with pytest.raises(scope.ScopeError, match="invalid port"):
        scope.parse_location("192.0.2.1:99999", strict=True)
    assert scope.parse_location("2001:db8:0:0:0:0:0:1:443") == ("2001:db8:0:0:0:0:0:1", 443)
    assert scope.parse_location("2001:db8::1") == ("2001:db8::1", None)
    assert scope.parse_location("edge.example") == ("edge.example", None)
    assert scope.parse_location("edge.example 443") == ("edge.example", 443)
    assert scope.parse_location("edge.example:8443 notes") == ("edge.example", 8443)
    assert scope.parse_location("192.0.2.1 443") == ("192.0.2.1", None)
    with pytest.raises(scope.ScopeError, match="more than one IP"):
        scope.parse_location("192.0.2.1 and 192.0.2.2", strict=True)
    assert scope.parse_location("192.0.2.1 and 192.0.2.2", strict=False) == ("192.0.2.1", None)
    assert scope.parse_endpoint("edge.example") is None

    # check_location_syntax branches
    scope.check_location_syntax("")
    scope.check_location_syntax("[2001:db8::1]:443")
    with pytest.raises(scope.ScopeError, match="invalid port"):
        scope.check_location_syntax("[2001:db8::1]:99999")
    with pytest.raises(scope.ScopeError, match="invalid location"):
        scope.check_location_syntax("http://[::1")
    with pytest.raises(scope.ScopeError, match="invalid port"):
        scope.check_location_syntax("192.0.2.1 99999")
    with pytest.raises(scope.ScopeError, match="invalid port"):
        scope.check_location_syntax("gw.example:99999")
    with pytest.raises(scope.ScopeError, match="invalid port"):
        scope.check_location_syntax("2001:db8:0:0:0:0:0:1:99999")
    scope.check_location_syntax("2001:db8:0:0:0:0:0:1:443")

    # canonical_location, locations_from_probe, expand_locations, check_batch
    assert scope.canonical_location(None) is None
    assert scope.canonical_location("192.0.2.1") == "192.0.2.1"
    assert scope.canonical_location("192.0.2.1:443") == "192.0.2.1:443"
    assert scope.canonical_location("GW.EXAMPLE:443") == "gw.example:443"
    assert scope.canonical_location("!!!unparsed!!!") == "!!!unparsed!!!"

    pinned, locs = scope.locations_from_probe("192.0.2.1", ["192.0.2.2", "not-an-ip"], 443)
    assert pinned == "192.0.2.1:443"
    assert "192.0.2.2:443" in locs

    expanded = scope.expand_locations("192.0.2.1:443", ["unlisted.example:443", "label-only", ""])
    assert "192.0.2.1:443" in expanded
    assert "unlisted.example:443" in expanded
    assert "label-only" in expanded

    with patch.object(scope, "resolve_target", return_value=("192.0.2.9", ["192.0.2.9", "192.0.2.10"])):
        exp2 = scope.expand_locations("allowed.example:443")
        assert "192.0.2.9:443" in exp2 and "192.0.2.10:443" in exp2

    with pytest.raises(scope.ScopeError, match="must be a list"):
        scope.check_batch("not-a-list")  # type: ignore[arg-type]
    with pytest.raises(scope.ScopeError, match="at most"):
        scope.check_batch([{}] * (scope.MAX_TARGETS + 1))


# ---------------------------------------------------------------------------
# tls_handshake.py (lines 223-293, 364-459): handshake_ssl, helper_python, versions
# ---------------------------------------------------------------------------


def _self_signed_der() -> bytes:
    key = rsa.generate_private_key(65537, 2048)
    subj = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "tls.example")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subj)
        .issuer_name(subj)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("san.example")]), critical=False)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.DER)


def test_tls_handshake_ssl_and_helper_python_mocked():
    der = _self_signed_der()

    # Fake SSLContext supporting set_groups & wrap_socket
    fake_ssock = MagicMock()
    fake_ssock.cipher.return_value = ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)
    fake_ssock.get_unverified_chain.return_value = [der]
    fake_ssock.getpeercert.return_value = der

    fake_ctx = MagicMock()
    fake_ctx.wrap_socket.return_value = fake_ssock
    fake_sock = MagicMock()

    with patch("ssl.SSLContext", return_value=fake_ctx), \
         patch.object(tls_handshake, "_connect", return_value=fake_sock):
        ev = tls_handshake.handshake_ssl("192.0.2.1", 443, "MLKEM1024", sni="tls.example", starttls=None, deadline=Deadline.after(5.0))
        assert ev.ok is True and ev.finished_verified is True and ev.cipher == "TLS_AES_256_GCM_SHA384"

        # Timeout, SSLError, OSError paths
        fake_ssock.do_handshake.side_effect = TimeoutError("slow")
        assert tls_handshake.handshake_ssl("192.0.2.1", 443, "MLKEM1024", sni=None, starttls=None, deadline=Deadline.after(5.0)).detail == "timeout"

        fake_ssock.do_handshake.side_effect = ssl.SSLError("alert")
        assert "handshake failed" in tls_handshake.handshake_ssl("192.0.2.1", 443, "MLKEM1024", sni=None, starttls=None, deadline=Deadline.after(5.0)).detail

        fake_ssock.do_handshake.side_effect = OSError("refused")
        assert "connect failed" in tls_handshake.handshake_ssl("192.0.2.1", 443, "MLKEM1024", sni=None, starttls=None, deadline=Deadline.after(5.0)).detail

        # set_groups rejects all aliases
        fake_ctx.set_groups.side_effect = ssl.SSLError("unsupported")
        assert "cannot offer" in tls_handshake.handshake_ssl("192.0.2.1", 443, "MLKEM1024", sni=None, starttls=None, deadline=Deadline.after(5.0)).detail

    # handshake_helper_python: missing python, timeout, OSError, bad JSON, ok=False, ok=True
    with patch.object(tls_handshake, "_openssl35_python", return_value=None):
        assert tls_handshake.handshake_helper_python("192.0.2.1", 443, "MLKEM1024", sni=None, starttls=None, deadline=Deadline.after(5.0)).ok is False

    with patch.object(tls_handshake, "_openssl35_python", return_value="/usr/bin/python3"):
        with patch("subprocess.run", side_effect=subprocess.TimeoutExpired("py", 1)):
            assert tls_handshake.handshake_helper_python("192.0.2.1", 443, "MLKEM1024", sni=None, starttls=None, deadline=Deadline.after(5.0)).detail == "timeout"
        with patch("subprocess.run", side_effect=OSError("no exec")):
            assert "helper failed" in tls_handshake.handshake_helper_python("192.0.2.1", 443, "MLKEM1024", sni=None, starttls=None, deadline=Deadline.after(5.0)).detail
        with patch("subprocess.run", return_value=MagicMock(returncode=0, stdout=b"not-json")):
            assert "invalid JSON" in tls_handshake.handshake_helper_python("192.0.2.1", 443, "MLKEM1024", sni=None, starttls=None, deadline=Deadline.after(5.0)).detail
        with patch("subprocess.run", return_value=MagicMock(returncode=0, stdout=json.dumps({"ok": False, "detail": "declined"}).encode())):
            assert tls_handshake.handshake_helper_python("192.0.2.1", 443, "MLKEM1024", sni=None, starttls=None, deadline=Deadline.after(5.0)).detail == "declined"
        ok_payload = json.dumps({"ok": True, "cipher": "TLS_AES_256_GCM_SHA384", "protocol": "TLSv1.3", "certs_hex": [der.hex(), "zzzz"]}).encode()
        with patch("subprocess.run", return_value=MagicMock(returncode=0, stdout=ok_payload)):
            ev = tls_handshake.handshake_helper_python("192.0.2.1", 443, "MLKEM1024", sni="tls.example", starttls=None, deadline=Deadline.after(5.0), ciphersuites=["TLS_AES_256_GCM_SHA384"])
            assert ev.ok is True and len(ev.certificates) == 1

    # _openssl_version & can_restrict_tls13_ciphers
    with patch("shutil.which", return_value="/usr/bin/openssl"), \
         patch("subprocess.run", return_value=MagicMock(stdout="OpenSSL 3.5.1 2026")):
        assert tls_handshake._openssl_version() == (3, 5, 1)
    with patch("shutil.which", return_value=None):
        assert tls_handshake._openssl_version() is None
    assert isinstance(tls_handshake.can_restrict_tls13_ciphers(), bool)


# ---------------------------------------------------------------------------
# tls_probe.py (lines 368-530): SNI discovery, AES-256 helper, probe_tls
# ---------------------------------------------------------------------------


def test_tls_probe_sni_discovery_and_timeout_fastfail():
    assert tls_probe._clean_sni_candidate("API.Example. ") == "api.example"
    assert tls_probe._clean_sni_candidate("*.example") is None
    assert tls_probe._clean_sni_candidate("localhost") is None
    assert tls_probe._clean_sni_candidate("192.0.2.1") is None
    assert tls_probe._clean_sni_candidate("1.2.0.192.in-addr.arpa") is None
    assert tls_probe._clean_sni_candidate("bad_label!.example") is None

    # _aes256_from_restricted & aes256_cipher_suites
    assert tls_probe._aes256_from_restricted(tls_probe.GroupResult("MLKEM1024", True, "ok", cipher_suite="TLS_AES_256_GCM_SHA384", verification="handshake_completed")) is True
    assert tls_probe._aes256_from_restricted(tls_probe.GroupResult("MLKEM1024", False, "no", verification="handshake_completed")) is False
    assert tls_probe._aes256_from_restricted(tls_probe.GroupResult("MLKEM1024", False, "t", verification="timeout")) == "unknown"
    assert tls_probe._aes256_from_restricted(tls_probe.GroupResult("MLKEM1024", False, "set_ciphersuites missing", verification="rejected")) == "unknown"
    assert tls_probe.aes256_cipher_suites(True) == ["TLS_AES_256_GCM_SHA384"]
    assert tls_probe.aes256_cipher_suites("unknown") == []

    # _ptr_hostnames & _cert_hostnames_without_sni & _discover_sni_candidates
    assert tls_probe._ptr_hostnames("not-an-ip", 1.0) == []
    assert tls_probe._ptr_hostnames("127.0.0.1", 1.0) == []
    with patch("socket.gethostbyaddr", return_value=("gw.example", ["alt.example"], ["192.0.2.1"])):
        ptrs = tls_probe._ptr_hostnames("192.0.2.1", 1.0)
        assert ("gw.example", "reverse-dns") in ptrs

    der = _self_signed_der()
    fake_tls = MagicMock()
    fake_tls.__enter__.return_value.getpeercert.return_value = der
    fake_ctx = MagicMock()
    fake_ctx.wrap_socket.return_value = fake_tls
    fake_raw = MagicMock()
    with patch("socket.create_connection", return_value=fake_raw), \
         patch("ssl.SSLContext", return_value=fake_ctx):
        cnames = tls_probe._cert_hostnames_without_sni("192.0.2.1", 443, 1.0)
        assert ("san.example", "cert-san") in cnames
        assert ("tls.example", "cert-cn") in cnames

    with patch.object(tls_probe, "_ptr_hostnames", return_value=[("a.example", "reverse-dns"), ("b.example", "reverse-dns")]):
        assert len(tls_probe._discover_sni_candidates("192.0.2.1", 443, 1.0)) == 2

    # probe_tls fail-fast on 2 consecutive timeouts & ProbeError
    timeout_gr = tls_probe.GroupResult("MLKEM1024", False, "timeout", verification="timeout")
    with patch.object(tls_probe, "probe_group", return_value=timeout_gr):
        res = tls_probe.probe_tls("192.0.2.1", 443, groups=["MLKEM1024", "MLKEM768", "x25519"], timeout=1.0, _allow_sni_discovery=False)
        assert any("aborted remaining groups" in e for e in res.errors)
    with patch.object(tls_probe, "probe_group", side_effect=RuntimeError("boom")):
        res2 = tls_probe.probe_tls("192.0.2.1", 443, groups=["MLKEM1024"], timeout=1.0, _allow_sni_discovery=False)
        assert res2.results[0].verification == "rejected"


# ---------------------------------------------------------------------------
# server.py (lines 271-381, 882-1040): identity helpers, local_checks, resources
# ---------------------------------------------------------------------------


async def test_server_identity_helpers_local_checks_and_resources(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    assert server._ack_actor() == "local-stdio"
    assert server._ident_key("192.0.2.1:443") == ("ip", "192.0.2.1")
    assert server._ident_key("gw.example:443") == ("host", "gw.example")
    assert server._ident_key("!!!")[0] == "raw"
    assert server._ip_keys("192.0.2.1 and 192.0.2.2") == {"192.0.2.1", "192.0.2.2"}
    assert server._endpoint_overlay("192.0.2.1") == {"resolved_locations": ["192.0.2.1"]}
    assert server._endpoint_overlay("gw.example") == {"probe_host": "gw.example"}

    with pytest.raises(scope.ScopeError, match="disagree"):
        server._add_asset_identity(None, "192.0.2.1:443", "192.0.2.2:443")
    with pytest.raises(scope.ScopeError, match="does not match"):
        server._add_asset_identity("192.0.2.1:443", "192.0.2.2:443", None)
    with pytest.raises(scope.ScopeError, match="hostname does not match"):
        server._add_asset_identity("a.example:443", None, "b.example")

    # _run_local missing, timeout, ok
    with patch("shutil.which", return_value=None):
        assert server._run_local(["nonexistent"])[0] == 127
    with patch("shutil.which", return_value="/usr/bin/true"):
        with patch("subprocess.run", side_effect=subprocess.TimeoutExpired("true", 1)):
            assert server._run_local(["true"])[0] == 124
        with patch("subprocess.run", return_value=MagicMock(returncode=0, stdout="ok", stderr="")):
            assert server._run_local(["true"]) == (0, "ok")

    # Server with PQC_ENABLE_LOCAL_CHECKS=1 + v1 surface + resources + health check degraded/error
    monkeypatch.setenv("PQC_DATA_DIR", str(tmp_path / "cbom"))
    monkeypatch.setenv("PQC_ENABLE_LOCAL_CHECKS", "1")
    monkeypatch.setenv("PQC_FIPS_MODE", "1")
    srv = server.create_server(surface="v1")
    async with Client(srv) as c:
        def _fake_local(argv, timeout=5.0):
            if argv[0] == "wg":
                return 0, "wg0\tpeer1\t(none)\nwg0\tpeer2\tabcdef\n"
            return 0, "OpenSSL 3.5.1 ML-KEM-1024 mlkem768x25519-sha256 ML_KEM_1024"

        with patch.object(server, "_run_local", side_effect=_fake_local):
            lc = (await c.call_tool("pqc_local_checks", {})).data
            assert lc["wireguard_psk"]["wg0"] == {"with_psk": 1, "without_psk": 1}

        hc = (await c.call_tool("pqc_health_check", {})).data
        assert hc["status"] in ("ok", "degraded", "error")

        # Read all MCP resources
        for uri in ("pqc://standard/S", "pqc://facts", "pqc://exceptions", "pqc://watchlist", "pqc://grades", "pqc://report-template"):
            res = await c.read_resource(uri)
            assert res
