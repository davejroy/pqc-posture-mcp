# Copyright 2026 Tyrvant Technologies LLC / The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Targeted unit tests for store.py and scope.py edge cases (90%+ OpenSSF Gold coverage)."""

from __future__ import annotations

import errno
import ipaddress
import os
import socket
from pathlib import Path
from unittest.mock import patch

import pytest

from pqc_posture_mcp import scope, store


# ---------------------------------------------------------------------------
# scope.py — IP parsing, embedded IPv6/IPv4, canonicalization, location folding
# ---------------------------------------------------------------------------


def test_scope_parse_ipv4_and_ip_literals():
    # Hex, octal, decimal dword, 2-part, 3-part, 4-part, out-of-range
    assert str(scope.parse_ipv4_literal("0xc0000201")) == "192.0.2.1"
    assert str(scope.parse_ipv4_literal("030000001001")) == "192.0.2.1"
    assert str(scope.parse_ipv4_literal("3221225985")) == "192.0.2.1"
    assert str(scope.parse_ipv4_literal("192.513")) == "192.0.2.1"
    assert str(scope.parse_ipv4_literal("192.0.513")) == "192.0.2.1"
    assert str(scope.parse_ipv4_literal("0xc0.0x00.002.1")) == "192.0.2.1"
    assert scope.parse_ipv4_literal("192.99999999") is None
    assert scope.parse_ipv4_literal("192.0.99999") is None
    assert scope.parse_ipv4_literal("256.0.2.1") is None
    assert scope.parse_ipv4_literal("1.2.3.4.5") is None
    assert scope.parse_ipv4_literal("abc.def") is None
    assert scope.parse_ipv4_literal("0x1ffffffff") is None

    # parse_ip_literal with zones, empty, brackets, IPv6
    assert scope.parse_ip_literal("") is None
    assert str(scope.parse_ip_literal("[192.0.2.1]")) == "192.0.2.1"
    assert str(scope.parse_ip_literal("192.0.2.1%eth0")) == "192.0.2.1"
    assert scope.parse_ip_literal("fe80::1%bad:zone") is None
    assert scope.parse_ip_literal("fe80::1%bad/zone") is None
    assert scope.parse_ip_literal("fe80::1%") is None
    assert scope.parse_ip_literal("notanip%eth0") is None
    assert str(scope.parse_ip_literal("fe80::1%eth0")) == "fe80::1"
    assert scope.parse_ip_literal("not.an.ip.example") is None


def test_scope_embedded_ipv4_and_canonical_address():
    # IPv4-mapped, IPv4-compatible, SIIT, 6to4, NAT64 /96, NAT64 /48, ISATAP, Teredo
    cases = [
        ("::ffff:192.0.2.1", "192.0.2.1"),
        ("::192.0.2.1", "192.0.2.1"),
        ("::ffff:0:192.0.2.1", "192.0.2.1"),
        ("64:ff9b::192.0.2.1", "192.0.2.1"),
        ("64:ff9b:1::192.0.2.1", "192.0.2.1"),
    ]
    for raw, expected in cases:
        ip6 = ipaddress.IPv6Address(raw)
        emb = scope.embedded_ipv4(ip6)
        assert ipaddress.IPv4Address(expected) in emb
        assert scope.canonical_address(raw) == expected

    # 6to4 (2002:c000:0201::1 -> 192.0.2.1)
    assert ipaddress.IPv4Address("192.0.2.1") in scope.embedded_ipv4(ipaddress.IPv6Address("2002:c000:0201::1"))
    # ISATAP (fe80::5efe:192.0.2.1)
    assert ipaddress.IPv4Address("192.0.2.1") in scope.embedded_ipv4(ipaddress.IPv6Address("fe80::5efe:192.0.2.1"))
    # Teredo (2001:0000:: inverted last 4 bytes -> 192.0.2.1 => ~192=63=0x3f, ~0=0xff, ~2=0xfd, ~1=0xfe)
    teredo = ipaddress.IPv6Address("2001:0000:4136:e378:8000:63bf:3fff:fdfe")
    assert ipaddress.IPv4Address("192.0.2.1") in scope.embedded_ipv4(teredo)
    # NAT64 64:ff9b:1::/48 with encoded v4 in bytes 6..7 and 9..10
    nat64_48 = ipaddress.IPv6Address("64:ff9b:1:c000:2:100::")
    assert len(scope.embedded_ipv4(nat64_48)) >= 1
    assert scope._collapse_embedded_ipv4(nat64_48) != nat64_48

    # Link-local preserves zone
    assert scope.canonical_address("fe80::1%eth0") == "fe80::1%eth0"
    with pytest.raises(scope.ScopeError):
        scope.canonical_address("not-an-ip.example")

    assert scope.format_endpoint("2001:db8::1", 443) == "[2001:db8::1]:443"
    assert scope.format_endpoint("192.0.2.1", 443) == "192.0.2.1:443"
    with pytest.raises(scope.ScopeError):
        scope.validate_port(0)
    with pytest.raises(scope.ScopeError):
        scope.validate_port(True)  # type: ignore[arg-type]


def test_scope_load_and_resolve_target_errors():
    sc = scope.load_scope("192.0.2.0/24,api.example.com,${UNSET_VAR}")
    assert sc.hostnames == frozenset({"localhost", "api.example.com"})
    with pytest.raises(scope.ScopeError):
        scope.load_scope("bad host with spaces!")

    # Malformed hosts
    for bad in ("", "https://192.0.2.1", "192.0.2.1/24", "a b", "a" * 254, "bad..host!!"):
        with pytest.raises(scope.ScopeError):
            scope.resolve_target(bad, sc)

    # Denied literal (metadata) & out-of-scope public literal
    with pytest.raises(scope.ScopeError, match="never probed"):
        scope.resolve_target("169.254.169.254", sc)
    with pytest.raises(scope.ScopeError, match="outside the probe allowlist"):
        scope.resolve_target("198.51.100.1", sc)

    # Allowed literal collapses hex form
    pinned, all_addrs = scope.resolve_target("0xc000020a", sc)
    assert pinned == "192.0.2.10"
    assert all_addrs == ["192.0.2.10"]

    # Unlisted hostname rejected
    with pytest.raises(scope.ScopeError, match="not on the probe hostname allowlist"):
        scope.resolve_target("unlisted.example.com", sc)

    # DNS resolution error, empty DNS, denied DNS, and valid allowlisted DNS
    with patch("socket.getaddrinfo", side_effect=socket.gaierror(8, "nxdomain")):
        with pytest.raises(scope.ScopeError, match="cannot resolve"):
            scope.resolve_target("api.example.com", sc)
    with patch("socket.getaddrinfo", return_value=[]):
        with pytest.raises(scope.ScopeError, match="no addresses"):
            scope.resolve_target("api.example.com", sc)
    with patch(
        "socket.getaddrinfo",
        return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 0))],
    ):
        with pytest.raises(scope.ScopeError, match="never probed"):
            scope.resolve_target("api.example.com", sc)
    with patch(
        "socket.getaddrinfo",
        return_value=[
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("198.51.100.5", 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.5", 0)),
        ],
    ):
        pinned, all_addrs = scope.resolve_target("api.example.com", sc)
        assert pinned == "192.0.2.5"
        assert "198.51.100.5" in all_addrs


def test_scope_location_parsing_and_embedded_ips():
    # Fold dots, percent-encoding, control chars, non-ASCII spaces
    folded = scope._fold_location("192%2e0。2\u200b．1%3a443\u00a0")
    assert folded == "192.0.2.1:443"

    # Bad ports & valid port suffixes (: # ,)
    assert scope._port_after("192.0.2.1:443", 9, strict=True) == (443, 13)
    assert scope._port_after("192.0.2.1#8443", 9, strict=True) == (8443, 14)
    assert scope._port_after("192.0.2.1,22", 9, strict=True) == (22, 12)
    assert scope._port_after("192.0.2.1:99999", 9, strict=False)[0] is None
    with pytest.raises(scope.ScopeError):
        scope._port_after("192.0.2.1:99999", 9, strict=True)
    assert scope._port_after("192.0.2.1:443.0", 9, strict=False) == (None, 9)
    with pytest.raises(scope.ScopeError):
        scope._port_after("192.0.2.1:443.0", 9, strict=True)

    # IPv6 bracket spans, unclosed brackets, padding, zones
    assert len(scope._find_v6_spans("[[[no close")) == 0
    assert len(scope._find_v6_spans("[2001:db8::1   ]:443")) == 1
    assert len(scope._find_v6_spans("host fe80::1%eth0 end")) == 1

    # leading_hostname & iter_embedded_ips & _single_embedded
    assert scope.leading_hostname("") is None
    assert scope.leading_hostname("192.0.2.1:443") is None
    assert scope.leading_hostname("label extra words") is None
    assert scope.leading_hostname("gw.example.com:8443/health") == "gw.example.com"
    assert scope.leading_hostname("tcp/gw.example.com:443") == "gw.example.com"

    ips = scope.iter_embedded_ips("primary 192.0.2.1:443 backup 0xc0000202:8443 and 3221225987")
    assert len(ips) >= 2
    assert scope.iter_embedded_ips("") == []
    with pytest.raises(scope.ScopeError):
        scope._single_embedded("192.0.2.1 and 192.0.2.2", strict=True)
    assert scope._single_embedded("192.0.2.1 and 192.0.2.2", strict=False) == ("192.0.2.1", None)

    # URL location with userinfo & default ports
    assert scope._parse_url_location("https://user@gw.example/path", strict=False) == ("gw.example", 443)
    assert scope._parse_url_location("ssh://gw.example.com", strict=False) == ("gw.example.com", 22)
    assert scope._parse_url_location("http://[::1", strict=False) is None


# ---------------------------------------------------------------------------
# store.py — identity, high-water merging, acks, legacy migration, error guards
# ---------------------------------------------------------------------------


def test_store_identity_and_group_merge_helpers():
    # _ips_of, _has_bare_ip, _address_keys
    assert store._ips_of(["", "192.0.2.1:443", "not-an-ip"]) == {"192.0.2.1"}
    assert store._has_bare_ip(["", "192.0.2.1"]) is True
    assert store._has_bare_ip(["192.0.2.1:443"]) is False
    keys = store._address_keys(["", "127.0.0.1:443", "192.0.2.5", "gw.example.com:443"], for_index=True)
    assert "loopback:443" in keys
    assert "loopback:*" in keys
    assert "ip:192.0.2.5" in keys

    # _hw_match by bare IP overlap
    grp = store._empty_group("tls")
    grp["addresses"] = ["192.0.2.10"]
    assert store._hw_match(grp, ["192.0.2.10:443"], []) is True

    # _union_acks dedup by id, ignores non-dicts, assigns id
    acks = store._union_acks(
        ["bad", {"id": "a1", "reason": "r1"}, {"reason": "r2"}],
        [{"id": "a1", "reason": "dup"}, {"id": "a3", "reason": "r3"}],
    )
    assert len(acks) == 3

    # _merge_group & _merge_cert_hw
    dst = store._empty_group("tls")
    dst["best_grade"] = "H768"
    dst["best_at"] = "2026-01-01T00:00:00Z"
    dst["best_cert_rank"] = 1
    src = store._empty_group("tls")
    src["best_grade"] = "S"
    src["best_at"] = "2026-02-01T00:00:00Z"
    src["last_probe_grade"] = "H1024"
    src["last_probe_at"] = "2026-03-01T00:00:00Z"
    src["best_cert_rank"] = 3
    src["best_cert_label"] = "ML-DSA-87"
    src["saw_pq_only"] = True
    src["addresses"] = ["192.0.2.1:443"]
    src["hostnames"] = ["gw.example.com"]
    src["acks"] = [{"id": "k1", "reason": "approved"}]
    store._merge_group(dst, src)
    assert dst["best_grade"] == "S"
    assert dst["best_cert_rank"] == 3
    assert dst["best_cert_label"] == "ML-DSA-87"
    assert dst["saw_pq_only"] is True
    assert dst["last_probe_grade"] == "H1024"

    # _as_hw_groups legacy dict migration + list cleanup
    legacy = {
        "tls|192.0.2.20:443": {"best_grade": "H1024", "best_at": "2026-01-01", "acks": []},
        "|bad": {"best_grade": "C"},
        "ssh|bad": "not-a-dict",
    }
    migrated = store._as_hw_groups(legacy)
    assert len(migrated) == 1
    assert migrated[0]["protocol"] == "tls"
    assert migrated[0]["best_grade"] == "H1024"
    cleaned = store._as_hw_groups(["ignore-me", {"protocol": "ssh", "best_grade": "H768"}])
    assert len(cleaned) == 1


def test_store_open_error_and_path_guards(tmp_path: Path):
    for err, needle in [
        (OSError(errno.ELOOP, "loop"), "symlink"),
        (OSError(errno.EISDIR, "isdir"), "regular file"),
        (OSError(errno.ENOTDIR, "notdir"), "not a directory"),
        (OSError(errno.EACCES, "denied"), "not writable"),
        (OSError(errno.EIO, "io"), "could not be opened"),
    ]:
        with pytest.raises(store.StoreError, match=needle):
            store._raise_open_error(err, "store file")

    # Passing a file as store directory fails cleanly
    blocker = tmp_path / "not_a_dir"
    blocker.write_text("x", encoding="utf-8")
    with pytest.raises(store.StoreError):
        store.Store(blocker)
    with pytest.raises(store.StoreError):
        store.Store(blocker / "child")

    # _tighten_dir_mode rejects non-directory
    with pytest.raises(store.StoreError, match="must be a directory"):
        store._tighten_dir_mode(str(blocker))

    # _uncollapsed_parts handles relative paths
    root, parts = store._uncollapsed_parts(os.path.join("rel_sub", "child"))
    assert root and "child" in parts


def test_store_lifecycle_ack_backslide_and_history(tmp_path: Path):
    st = store.Store(tmp_path / "cbom")

    # Probe asset at H1024, then downgrade to C -> triggers backslide
    a1 = st.upsert_asset({
        "name": "edge-gw",
        "location": "192.0.2.50:443",
        "protocol": "tls",
        "source": "probe",
        "grade": "H1024",
        "cert_rank": 2,
        "cert_label": "ML-DSA-65",
    })
    assert a1["grade"] == "H1024"
    assert st.get_asset(a1["id"]) is not None

    # Manual row cannot overwrite a probe-sourced asset of same name+location
    with pytest.raises(ValueError, match="cannot overwrite a probe-sourced"):
        st.upsert_asset({
            "name": "edge-gw",
            "location": "192.0.2.50:443",
            "protocol": "tls",
            "source": "manual",
            "grade": "S",
        })

    # Probe downgrade to C flags backslide
    a2 = st.upsert_asset({
        "name": "edge-gw",
        "location": "192.0.2.50:443",
        "protocol": "tls",
        "source": "probe",
        "grade": "C",
    })
    assert a2.get("backslide") is True
    assert a2.get("previous_grade") == "H1024"

    # ack_backslide validation errors
    with pytest.raises(ValueError, match="known grade"):
        st.ack_backslide("192.0.2.50:443", "tls", "BOGUS", actor="dave", reason="maintenance")
    with pytest.raises(ValueError, match="reason is required"):
        st.ack_backslide("192.0.2.50:443", "tls", "C", actor="dave", reason="no")
    with pytest.raises(ValueError, match="current probed grade"):
        st.ack_backslide("192.0.2.50:443", "tls", "H768", actor="dave", reason="wrong grade")
    with pytest.raises(ValueError, match="no probe-confirmed drop"):
        st.ack_backslide("192.0.2.99:443", "tls", "C", actor="dave", reason="missing host")

    # Valid ack_backslide attaches audit trail without clearing backslide
    ack_res = st.ack_backslide("192.0.2.50:443", "tls", "C", actor="dave", reason="planned rollback window")
    assert ack_res["grade"] == "C"
    assert len(ack_res["acks"]) == 1
    listed = st.list_assets()
    assert listed[0].get("backslide") is True
    assert len(listed[0].get("backslide_acks", [])) == 1

    # High-water group merge when a second endpoint joins via shared hostname
    st.upsert_asset({
        "name": "edge-gw-2",
        "location": "192.0.2.51:443",
        "protocol": "tls",
        "source": "probe",
        "grade": "H768",
    })
    st.upsert_asset({
        "name": "edge-gw-merged",
        "location": "192.0.2.50:443",
        "resolved_locations": ["192.0.2.51:443"],
        "protocol": "tls",
        "source": "probe",
        "grade": "S",
    })
    assert any(g.get("best_grade") == "S" for g in st.high_water())

    # Remove asset (nonexistent returns False, existing returns True, high-water remains)
    assert st.remove_asset("does-not-exist") is False
    assert st.remove_asset(a2["id"]) is True
    assert len(st.high_water()) >= 1

    # History & last_run
    st.add_history({"target": "192.0.2.50:443", "grade": "S", "integrity": "stale", "nonce": "x"})
    st.add_history({"target": "192.0.2.51:443", "grade": "C"})
    assert len(st.history(limit=10)) == 2
    assert len(st.history(limit=10, target="192.0.2.50:443")) == 1
    st.set_last_run([{"target": "192.0.2.50:443", "grade": "S"}])
    lr = st.last_run()
    assert lr is not None and len(lr["results"]) == 1
