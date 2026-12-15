# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Certificate-downgrade and classical-fallback backslides (same-grade posture)."""

from __future__ import annotations

import ipaddress
import json
import shutil
import subprocess
from contextlib import contextmanager
from pathlib import Path

import pytest
from fastmcp import Client

from conftest import _openssl35_cli, _wait_port, free_port
from pqc_posture_mcp.cert_strength import (
    CERT_STRENGTH_TABLE, cert_strength, cert_strength_from_chain, groups_are_pq_only,
)
from pqc_posture_mcp.server import create_server
from pqc_posture_mcp.tls_handshake import parse_certificate_der

RANK = {name: i for i, name in enumerate(CERT_STRENGTH_TABLE)}


def _probe(location, grade, **extra):
    row = {
        "name": extra.pop("name", "edge"),
        "asset_type": "protocol",
        "location": location,
        "protocol": extra.pop("protocol", "tls"),
        "grade": grade,
        "source": "probe",
    }
    row.update(extra)
    return row


def test_cert_strength_table_orders_p384_above_rsa2048_and_p256():
    assert RANK["p-384"] > RANK["rsa-2048"]
    assert RANK["p-384"] > RANK["p-256"]
    assert RANK["mldsa-87"] > RANK["p-521"]
    p384, _ = cert_strength({"key_type": "EC", "key_curve": "secp384r1", "key_size": 384})
    rsa, _ = cert_strength({"key_type": "RSA", "key_size": 2048})
    p256, _ = cert_strength({"key_type": "EC", "key_curve": "prime256v1", "key_size": 256})
    assert p384 == RANK["p-384"]
    assert rsa == RANK["rsa-2048"]
    assert p256 == RANK["p-256"]
    assert p384 > rsa > p256 or p384 > p256


def test_unparsed_and_empty_chain_are_unknown():
    rank, label, compact = cert_strength_from_chain([])
    assert rank is None and label == "unparsed"
    rank, label = cert_strength({"parse_error": "ValueError"})
    assert rank is None and label == "unparsed"
    rank, label = cert_strength({"key_type": "MysteryKey"})
    assert rank is None


def test_groups_are_pq_only():
    assert groups_are_pq_only(["MLKEM1024"]) is True
    assert groups_are_pq_only(["MLKEM1024", "x25519"]) is False
    assert groups_are_pq_only(["secp384r1"]) is False
    assert groups_are_pq_only([]) is None


def test_store_flags_p384_to_rsa2048_same_grade(store):
    first = store.upsert_asset(_probe(
        "192.0.2.1:5000", "S",
        accepted_groups=["MLKEM1024"], cert_rank=RANK["p-384"], cert_label="p-384",
    ))
    assert not first.get("backslide")
    dropped = store.upsert_asset(_probe(
        "192.0.2.1:5000", "S",
        accepted_groups=["MLKEM1024"], cert_rank=RANK["rsa-2048"], cert_label="rsa-2048",
    ))
    assert dropped["backslide"] is True
    assert "certificate" in (dropped.get("notes") or "").lower()
    hist = store.high_water()
    assert hist[0]["best_cert_label"] == "p-384"


def test_store_flags_p384_to_p256_same_grade(store):
    store.upsert_asset(_probe(
        "192.0.2.1:443", "S",
        accepted_groups=["MLKEM1024"], cert_rank=RANK["p-384"], cert_label="p-384",
    ))
    dropped = store.upsert_asset(_probe(
        "192.0.2.1:443", "S",
        accepted_groups=["MLKEM1024"], cert_rank=RANK["p-256"], cert_label="p-256",
    ))
    assert dropped["backslide"] is True
    assert "p-256" in (dropped.get("notes") or "")


def test_unparsed_after_known_cert_is_fail_safe(store):
    store.upsert_asset(_probe(
        "10.0.0.1:443", "S",
        accepted_groups=["MLKEM1024"], cert_rank=RANK["p-384"], cert_label="p-384",
    ))
    dropped = store.upsert_asset(_probe(
        "10.0.0.1:443", "S",
        accepted_groups=["MLKEM1024"], cert_rank=None, cert_label="unparsed",
        cert_downgrade_notes=["leaf certificate unparsed (ValueError)"],
    ))
    assert dropped["backslide"] is True
    assert "unparsed" in (dropped.get("notes") or "").lower() or "certificate" in (dropped.get("notes") or "").lower()


def test_first_unparsed_cert_is_not_a_backslide(store):
    first = store.upsert_asset(_probe(
        "10.0.0.2:443", "S",
        accepted_groups=["MLKEM1024"], cert_rank=None, cert_label="unparsed",
    ))
    assert not first.get("backslide")


def test_pq_only_then_classical_fallback_is_flagged(store):
    first = store.upsert_asset(_probe(
        "192.0.2.1:8443", "S",
        accepted_groups=["MLKEM1024"], cert_rank=RANK["p-384"], cert_label="p-384",
    ))
    assert not first.get("backslide")
    dropped = store.upsert_asset(_probe(
        "192.0.2.1:8443", "S",
        accepted_groups=["MLKEM1024", "x25519"], cert_rank=RANK["p-384"], cert_label="p-384",
    ))
    assert dropped["backslide"] is True
    assert "fallback" in (dropped.get("notes") or "").lower()


def test_hostname_vs_ip_still_flags_cert_drop(store):
    store.upsert_asset(_probe(
        "10.1.0.1:443", "S",
        accepted_groups=["MLKEM1024"], cert_rank=RANK["p-384"], cert_label="p-384",
        resolved_locations=["10.1.0.1:443"], probe_host="proxy01.test",
    ))
    dropped = store.upsert_asset(_probe(
        "proxy01.test:443", "S",
        accepted_groups=["MLKEM1024"], cert_rank=RANK["rsa-2048"], cert_label="rsa-2048",
        probe_host="proxy01.test",
    ))
    assert dropped["backslide"] is True


def test_address_override_cannot_dodge_fallback(store):
    store.upsert_asset(_probe(
        "192.0.2.1:5000", "S",
        accepted_groups=["MLKEM1024"], cert_rank=RANK["p-384"], cert_label="p-384",
    ))
    store.upsert_asset(_probe(
        "192.0.2.1:5000", "S",
        accepted_groups=["MLKEM1024", "x25519"], cert_rank=RANK["p-384"], cert_label="p-384",
    ))
    manual = store.upsert_asset({
        "name": "label", "asset_type": "protocol", "location": "web",
        "grade": "C", "source": "manual",
        "resolved_locations": ["192.0.2.1:5000"],
    })
    assert manual["backslide"] is True


def _write_cert(d: Path, key, hash_alg, curve_or_rsa: str) -> tuple[str, str]:
    import datetime as dt

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.x509.oid import NameOID

    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "pqc-test.local")])
    now = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([
            x509.DNSName("pqc-test.local"),
            x509.DNSName("localhost"),
            x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
        ]), False)
        .sign(key, hash_alg)
    )
    cert_path = d / f"{curve_or_rsa}-cert.pem"
    key_path = d / f"{curve_or_rsa}-key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption(),
    ))
    der = cert.public_bytes(serialization.Encoding.DER)
    parsed = parse_certificate_der(der)
    rank, label = cert_strength(parsed)
    assert label == curve_or_rsa or rank == RANK.get(curve_or_rsa), (label, parsed)
    return str(cert_path), str(key_path)


@pytest.fixture(scope="module")
def posture_certs(tmp_path_factory):
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, rsa

    d = tmp_path_factory.mktemp("posture-certs")
    p384 = _write_cert(d, ec.generate_private_key(ec.SECP384R1()), hashes.SHA384(), "p-384")
    p256 = _write_cert(d, ec.generate_private_key(ec.SECP256R1()), hashes.SHA256(), "p-256")
    rsa2048 = _write_cert(
        d, rsa.generate_private_key(public_exponent=65537, key_size=2048), hashes.SHA256(), "rsa-2048",
    )
    return {"p-384": p384, "p-256": p256, "rsa-2048": rsa2048}


def _openssl_bin() -> str | None:
    return _openssl35_cli() or shutil.which("openssl")


@contextmanager
def _s_server(cert_key: tuple[str, str], groups: str, port: int | None = None):
    openssl = _openssl_bin()
    if not openssl:
        pytest.skip("openssl CLI not installed")
    cert, key = cert_key
    port = port or free_port()
    proc = subprocess.Popen(
        [openssl, "s_server", "-accept", f"127.0.0.1:{port}", "-cert", cert, "-key", key,
         "-tls1_3", "-groups", groups, "-quiet", "-naccept", "50"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL,
    )
    try:
        assert _wait_port(port), "s_server did not start"
        yield port
    finally:
        proc.kill()
        proc.wait(timeout=5)


async def _record(client, host, port, name="edge"):
    return await client.call_tool("pqc_write_cbom", {
        "action": "record_probe",
        "host": host, "port": port, "protocol": "tls",
        "authorized_to_scan": True, "name": name, "timeout_s": 4,
    })


async def test_e2e_p384_to_rsa2048_in_history_and_cbom(store, posture_certs):
    async with Client(create_server(store=store)) as client:
        port = free_port()
        with _s_server(posture_certs["p-384"], "secp384r1", port=port):
            first = await _record(client, "127.0.0.1", port)
        assert first.data["asset"].get("cert_label") == "p-384"
        assert not first.data["asset"].get("backslide")
        with _s_server(posture_certs["rsa-2048"], "secp384r1", port=port):
            second = await _record(client, "127.0.0.1", port)
        asset = second.data["asset"]
        assert asset.get("backslide") is True
        assert "certificate" in (asset.get("notes") or "").lower()
        hist = (await client.call_tool("pqc_read_cbom", {"action": "history", "target": f"127.0.0.1:{port}"})).data
        assert hist["count"] >= 2
        labels = [i.get("cert_label") for i in hist["items"]]
        assert "p-384" in labels and "rsa-2048" in labels
        assert any(i.get("leaf_cert") for i in hist["items"])
        exp = await client.call_tool("pqc_read_cbom", {"action": "export"})
        blob = json.dumps(exp.data)
        assert "pqc:backslide" in blob
        assert "pqc:cert-label" in blob or "rsa-2048" in blob


async def test_e2e_p384_to_p256(store, posture_certs):
    async with Client(create_server(store=store)) as client:
        port = free_port()
        with _s_server(posture_certs["p-384"], "secp384r1", port=port):
            first = await _record(client, "127.0.0.1", port, name="p256-edge")
        assert not first.data["asset"].get("backslide")
        with _s_server(posture_certs["p-256"], "secp384r1", port=port):
            second = await _record(client, "127.0.0.1", port, name="p256-edge")
        assert second.data["asset"].get("backslide") is True
        assert "p-256" in (second.data["asset"].get("notes") or "")


async def test_e2e_pq_only_to_pq_plus_classical(store, posture_certs):
    if not _openssl35_cli():
        pytest.skip("PQ groups untestable: need OpenSSL 3.5+ CLI")
    async with Client(create_server(store=store)) as client:
        port = free_port()
        with _s_server(posture_certs["p-384"], "MLKEM1024", port=port):
            first = await _record(client, "127.0.0.1", port, name="pq-edge")
        assert first.data["asset"].get("pq_only") is True
        assert not first.data["asset"].get("backslide")
        with _s_server(posture_certs["p-384"], "MLKEM1024:x25519", port=port):
            second = await _record(client, "127.0.0.1", port, name="pq-edge")
        assert second.data["asset"].get("backslide") is True
        assert "fallback" in (second.data["asset"].get("notes") or "").lower()
        hist = (await client.call_tool("pqc_read_cbom", {"action": "history", "target": f"127.0.0.1:{port}"})).data
        assert any("fallback" in " ".join(i.get("notes") or []) for i in hist["items"]) or any(
            i.get("pq_only") is False for i in hist["items"]
        )


async def test_e2e_localhost_vs_ip_cannot_dodge_cert_drop(store, posture_certs):
    async with Client(create_server(store=store)) as client:
        port = free_port()
        with _s_server(posture_certs["p-384"], "secp384r1", port=port):
            first = await _record(client, "127.0.0.1", port, name="dodge-edge")
        assert not first.data["asset"].get("backslide")
        with _s_server(posture_certs["rsa-2048"], "secp384r1", port=port):
            second = await _record(client, "localhost", port, name="dodge-edge")
        assert second.data["asset"].get("backslide") is True
        loc = first.data["asset"]["location"]
        manual = await client.call_tool("pqc_write_cbom", {
            "action": "add_asset",
            "name": "override-web", "asset_type": "protocol",
            "location": "web", "address": loc,
            "protocol": "tls", "grade": "S",
        })
        assert manual.data.get("backslide") is True, (manual.data, store.high_water())
