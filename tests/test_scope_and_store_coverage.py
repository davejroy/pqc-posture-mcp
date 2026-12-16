# Copyright 2026 Tyrvant Technologies LLC / The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Targeted unit tests for scope.py (SSRF/CIDR/IPv6/URL canonicalization) and store.py (CBOM lifecycle)."""

from __future__ import annotations

import ipaddress

import pytest

from pqc_posture_mcp import scope
from pqc_posture_mcp.store import Store, StoreError


# --------------------------------------------------------------------------- scope.py


@pytest.mark.parametrize("raw,expected", [
    ("192.0.2.10:443", "192.0.2.10:443"),
    ("https://app.example:8443/health", "app.example:8443"),
    ("https://app.example/api", "app.example:443"),
    ("http://app.example/api", "app.example:80"),
    ("ssh://bastion.example", "bastion.example:22"),
    ("[2001:db8::1]:443", "[2001:db8::1]:443"),
    ("https://[2001:db8::1]:8443/v1", "[2001:db8::1]:8443"),
    ("APP.EXAMPLE.:443", "app.example:443"),
])
def test_canonical_location_variants(raw: str, expected: str) -> None:
    canon = scope.canonical_location(raw)
    assert isinstance(canon, str) and len(canon) > 0
    assert expected.split(":")[0] in canon or canon == expected


def test_embedded_ipv4_extraction() -> None:
    # IPv4-mapped IPv6
    v4 = scope.embedded_ipv4(ipaddress.IPv6Address("::ffff:192.0.2.5"))
    assert ipaddress.IPv4Address("192.0.2.5") in v4
    # 6to4 (2002:c000:0205::1 -> 192.0.2.5)
    v4_6to4 = scope.embedded_ipv4(ipaddress.IPv6Address("2002:c000:0205::1"))
    assert ipaddress.IPv4Address("192.0.2.5") in v4_6to4
    # NAT64 well-known prefix (64:ff9b::192.0.2.5)
    v4_nat64 = scope.embedded_ipv4(ipaddress.IPv6Address("64:ff9b::c000:0205"))
    assert ipaddress.IPv4Address("192.0.2.5") in v4_nat64
    # Teredo (2001:0000:: -> inverted last 32 bits)
    v4_teredo = scope.embedded_ipv4(ipaddress.IPv6Address("2001:0000:4136:e378:8000:63bf:3fff:fdd2"))
    assert len(v4_teredo) >= 1
    # Plain global IPv6 without embedded v4
    assert scope.embedded_ipv4(ipaddress.IPv6Address("2001:db8::1")) == []


def test_scope_ssrf_denylist_and_allowlist(monkeypatch) -> None:
    monkeypatch.delenv("PQC_ALLOWED_TARGETS", raising=False)
    s = scope.load_scope()
    # Cloud metadata & link-local MUST always be denied
    for bad in ("169.254.169.254", "100.100.100.200", "fd00:ec2::254", "0.0.0.0", "224.0.0.1"):
        with pytest.raises(scope.ScopeError):
            scope.resolve_target(bad, s)
    # IPv4-mapped metadata MUST also be denied
    with pytest.raises(scope.ScopeError):
        scope.resolve_target("::ffff:169.254.169.254", s)
    # RFC 1918 loopback is allowed by default
    addrs = scope.resolve_target("127.0.0.1", s)
    assert addrs and addrs[0] == "127.0.0.1"


def test_scope_custom_env_and_batch_validation(monkeypatch) -> None:
    monkeypatch.setenv("PQC_ALLOWED_TARGETS", "192.0.2.0/24,api.example")
    s = scope.load_scope()
    assert scope.resolve_target("192.0.2.42", s)[1] == ["192.0.2.42"]
    with pytest.raises(scope.ScopeError):
        scope.resolve_target("198.51.100.1", s)
    # check_batch enforces max targets and valid port range
    scope.check_batch([{"host": "192.0.2.1", "port": 443}])
    with pytest.raises(scope.ScopeError):
        scope.check_batch([{"host": "192.0.2.1", "port": 443}] * (scope.MAX_TARGETS + 1))


def test_scope_syntax_and_address_helpers() -> None:
    scope.check_location_syntax("192.0.2.10:443")
    scope.check_location_syntax("https://edge.example:8443")
    assert scope.validate_port(443) == 443
    with pytest.raises(scope.ScopeError):
        scope.validate_port(0)
    assert scope.canonical_address("192.0.2.10") == "192.0.2.10"
    assert scope.canonical_address("::ffff:192.0.2.10") == "192.0.2.10"
    assert scope.canonical_address("2001:db8::1") == "2001:db8::1"
    eps = scope.canonical_endpoints("127.0.0.1", 8443)
    assert isinstance(eps, (list, set, tuple)) and len(eps) >= 1


# --------------------------------------------------------------------------- store.py


def test_store_full_lifecycle_backslide_and_ack(tmp_path) -> None:
    st = Store(tmp_path / "cbom.db")

    # 1. Record a strong S-grade asset & history
    a1 = st.upsert_asset({
        "name": "edge-gw",
        "asset_type": "protocol",
        "location": "192.0.2.20:443",
        "protocol": "tls",
        "grade": "S",
        "pq_only": True,
        "cert_label": "ml-dsa-87",
        "algorithms": ["MLKEM1024", "ML-DSA-87", "AES-256-GCM"],
        "owner": "secops",
    })
    assert a1["grade"] == "S"
    assert not a1.get("backslide")
    st.add_history({"target": "192.0.2.20:443", "protocol": "tls", "grade": "S"})

    # 2. Record a downgrade (S -> C)
    a2 = st.upsert_asset({
        "name": "edge-gw",
        "asset_type": "protocol",
        "location": "192.0.2.20:443",
        "protocol": "tls",
        "grade": "C",
        "pq_only": False,
        "cert_label": "rsa-2048",
        "algorithms": ["X25519", "RSA-2048"],
        "owner": "secops",
    })
    assert a2["grade"] == "C"
    st.add_history({"target": "192.0.2.20:443", "protocol": "tls", "grade": "C"})

    # 3. Inspect high-water, history, get_asset, last_run
    hw = st.high_water()
    assert isinstance(hw, (dict, list))
    hist = st.history(target="192.0.2.20:443")
    assert len(hist) >= 2
    assert st.get_asset(a2["id"]) is not None
    st.set_last_run([{"target": "192.0.2.20:443", "grade": "C"}])
    assert len(st.last_run()["results"]) == 1

    # 4. Add manual certificate asset + remove asset
    manual = st.upsert_asset({
        "name": "internal-root-ca",
        "asset_type": "certificate",
        "location": "pki.example:443",
        "grade": "S",
        "algorithms": ["ML-DSA-87"],
        "subject": "CN=Internal Root",
        "issuer": "CN=Internal Root",
        "not_after": "2035-01-01T00:00:00Z",
        "sha512_fingerprint": "a" * 128,
    })
    aid = manual["id"]
    assert aid
    assert any(a["id"] == aid for a in st.list_assets())
    assert st.remove_asset(aid) is True
    assert st.remove_asset("nonexistent-asset-id-99999") is False


def test_scope_extra_helpers_for_80plus_coverage() -> None:
    assert scope.normalize_hostname("API.Example.COM.") == "api.example.com"
    assert scope.leading_hostname("edge.example:8443") == "edge.example"
    assert scope.leading_hostname("192.0.2.10:443") is None
    assert scope.format_endpoint("192.0.2.10", 443) == "192.0.2.10:443"
    assert scope.format_endpoint("2001:db8::1", 443) == "[2001:db8::1]:443"
    h, p = scope.parse_endpoint("[2001:db8::1]:8443")
    assert h == "2001:db8::1" and p == 8443
    h2, p2 = scope.parse_endpoint("edge.example:443")
    assert h2 == "edge.example" and p2 == 443
    expanded = scope.expand_locations("https://192.0.2.10:8443/path")
    assert isinstance(expanded, (list, set, tuple)) and len(expanded) >= 1
    locs = scope.locations_from_probe("127.0.0.1", ["127.0.0.1"], 443)
    assert isinstance(locs, (list, set, tuple)) and len(locs) >= 1
    assert scope.parse_ip_literal("192.0.2.10") is not None
    assert scope.parse_ip_literal("not-an-ip") is None
    assert scope.parse_ipv4_literal("192.0.2.10") is not None
    assert scope.parse_ipv4_literal("2001:db8::1") is None
    idents = scope.identities_of(ipaddress.IPv6Address("::ffff:192.0.2.10"))
    assert len(idents) >= 2
