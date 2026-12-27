# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Behavior tests for the remaining untested paths in scope, untrusted, cbom,
fw_verify, scan_cli, tools_math, the remote server and the skills server.

Each test checks a decision or an output (allowed/denied scope, error text,
returned fields, exit codes, written files). No network: DNS is faked with
monkeypatch and files live under tmp_path.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import runpy
import shutil
import socket
import sys
from pathlib import Path

import pytest
from fastmcp import Client, FastMCP
from fastmcp.exceptions import ToolError

from pqc_posture_mcp import cbom, cnsa_score, codescan, lint, scan_cli, scope, standards, tools_math, untrusted
from pqc_posture_mcp import fw_verify as fw
from pqc_remote_mcp import server as remote_server
from pqc_skills_mcp import server as skills_server
from pqc_skills_mcp import templates as skill_templates
from pqc_skills_mcp.content import PACKAGE_CONTENT, Library

# ---------------------------------------------------------------------------
# scope.py: IPv4 literal parsing
# ---------------------------------------------------------------------------


def test_single_part_decimal_with_leading_zero_and_non_octal_digit_is_a_dword():
    # `09` is neither octal nor a plain decimal dword; inet_aton-style fallback reads 9.
    assert scope.parse_ipv4_literal("09") == ipaddress.IPv4Address("0.0.0.9")


def test_single_part_decimal_over_32_bits_is_not_an_ipv4():
    assert scope.parse_ipv4_literal("099999999999") is None


def test_very_long_digit_run_is_not_an_ip_and_does_not_raise():
    blob = "1" * 5000
    assert scope.parse_ipv4_literal(blob) is None
    assert scope.iter_embedded_ips(blob) == []
    assert scope.parse_location(blob, strict=False) is None


# ---------------------------------------------------------------------------
# scope.py: embedded IPv4, deny list, resolve_target
# ---------------------------------------------------------------------------


def test_embedded_ipv4_reports_one_address_when_two_encodings_agree():
    # RFC 8215 64:ff9b:1::/48 carries the IPv4 twice (bits 48-87 and the last 32 bits).
    ip = ipaddress.IPv6Address("64:ff9b:1:c000:2:100:c000:201")
    assert scope.embedded_ipv4(ip) == [ipaddress.IPv4Address("192.0.2.1")]


def test_ipv4_is_denied_when_only_its_mapped_form_is_on_the_deny_list():
    denied = (ipaddress.ip_network("::ffff:192.0.2.1/128"),)
    assert scope.is_denied(ipaddress.IPv4Address("192.0.2.1"), denied) is True
    assert scope.is_denied(ipaddress.IPv4Address("192.0.2.2"), denied) is False


def test_resolve_target_rejects_malformed_resolver_address(monkeypatch):
    monkeypatch.setattr(
        scope.socket,
        "getaddrinfo",
        lambda name, port, type=0: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (123, 0))],
    )
    with pytest.raises(scope.ScopeError, match="resolver returned an invalid address"):
        scope.resolve_target("edge.example.com", scope.load_scope("edge.example.com"))


def test_resolve_target_lists_a_mapped_and_plain_answer_once(monkeypatch):
    def fake_getaddrinfo(name, port, type=0):  # noqa: A002 - mirrors socket.getaddrinfo
        assert name == "edge.example.com"
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", 0)),
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::ffff:10.0.0.5", 0, 0, 0)),
        ]

    monkeypatch.setattr(scope.socket, "getaddrinfo", fake_getaddrinfo)
    sc = scope.load_scope("edge.example.com")
    pinned, addrs = scope.resolve_target("edge.example.com", sc)
    assert pinned == "10.0.0.5"
    assert addrs == ["10.0.0.5"]


def test_canonical_address_keeps_loopback_ipv6_as_ipv6():
    # ::1 sits in the IPv4-compatible range but is not collapsed to 0.0.0.1.
    assert scope.canonical_address("::1") == "::1"
    assert scope.canonical_address("[::1]") == "::1"


def test_canonical_address_keeps_rfc8215_prefix_with_no_embedded_ipv4():
    # 64:ff9b:1::1 embeds 0.0.0.1 in both positions, which is not a real IPv4.
    assert scope.canonical_address("64:ff9b:1::1") == "64:ff9b:1::1"


# ---------------------------------------------------------------------------
# scope.py: URL-style and odd locations
# ---------------------------------------------------------------------------


def test_url_with_out_of_range_port_is_rejected_on_write_and_ignored_on_read():
    with pytest.raises(scope.ScopeError, match="invalid port '99999'"):
        scope.parse_location("https://edge.example.com:99999", strict=True)
    assert scope.parse_location("https://edge.example.com:99999", strict=False) is None


def test_url_userinfo_is_dropped_before_the_port_check():
    with pytest.raises(scope.ScopeError, match="invalid port '99999'"):
        scope.parse_location("https://user@example.com:99999", strict=True)


def test_url_with_no_host_has_no_identity_and_fails_syntax_check():
    assert scope.parse_location("https://") is None
    with pytest.raises(scope.ScopeError, match="invalid location"):
        scope.check_location_syntax("https://")


def test_scheme_relative_location_that_is_not_a_url_still_finds_the_ip():
    # `//[::1` is a broken URL (no `]`), so the plain-text scan takes over.
    assert scope.parse_location("//[::1") == ("::1", None)
    assert scope.parse_location("//") is None


def test_space_separator_characters_outside_ascii_are_dropped():
    # U+1680 OGHAM SPACE MARK is a Zs character that NFKC leaves alone.
    assert scope.parse_location("192.0.2.1\u1680") == ("192.0.2.1", None)


def test_empty_and_unclosed_brackets_before_an_ip_are_skipped():
    assert scope.iter_embedded_ips("[[x] 192.0.2.1") == [("192.0.2.1", None)]
    assert scope.iter_embedded_ips("[] 192.0.2.1") == [("192.0.2.1", None)]
    assert scope.iter_embedded_ips("[ 192.0.2.1") == [("192.0.2.1", None)]


def test_nested_brackets_do_not_create_a_bracketed_ipv6_identity():
    assert scope.parse_location("[[2001:db8::1]]:443") is None
    assert scope.iter_embedded_ips("[[2001:db8::1]]:443") == [("[2001:db8::1", None)]


def test_ipv6_in_prose_is_the_identity():
    assert scope.parse_location("host 2001:db8::1 port") == ("2001:db8::1", None)
    assert scope.iter_embedded_ips("a [2001:db8::1]:443 b") == [("2001:db8::1", 443)]


def test_ipv6_with_empty_zone_suffix_keeps_the_address():
    assert scope.parse_location("fe80::1% x") == ("fe80::1", None)
    assert scope.parse_location("fe80::1%eth0 x") == ("fe80::1%eth0", None)


def test_overlong_hex_colon_run_is_not_an_ipv6():
    assert scope.iter_embedded_ips("label " + "abcd:" * 12 + " x") == []


def test_scheme_prefix_followed_by_double_slash_is_skipped_for_the_host_token():
    assert scope.iter_embedded_ips("tcp///192.0.2.1 x") == [("192.0.2.1", None)]
    assert scope.leading_hostname("tcp///Host.Example.com") == "host.example.com"


def test_leading_token_shaped_like_an_invalid_dotted_quad_is_not_a_hostname():
    assert scope.leading_hostname("1.2.3.999") is None


def test_mapped_ipv6_in_prose_is_one_ip_not_two():
    assert scope.iter_embedded_ips("label ::ffff:192.0.2.1 x") == [("::ffff:192.0.2.1", None)]


def test_hex_dword_first_token_takes_a_hash_port():
    assert scope.iter_embedded_ips("0xc0000201#443 label") == [("0xc0000201", 443)]


def test_hex_dword_first_token_takes_a_colon_port():
    assert scope.iter_embedded_ips("0xc0000201:443 label") == [("0xc0000201", 443)]


def test_same_ip_twice_keeps_the_port_from_the_later_mention():
    assert scope.iter_embedded_ips("192.0.2.1 and 192.0.2.1:443") == [("192.0.2.1", 443)]


def test_same_ip_twice_keeps_the_first_port_when_the_later_mention_has_none():
    assert scope.iter_embedded_ips("192.0.2.1:443 and 192.0.2.1") == [("192.0.2.1", 443)]


def test_small_numeric_token_next_to_an_ip_is_not_a_second_ip():
    assert scope.parse_location("192.0.2.1 x 0x10", strict=True) == ("192.0.2.1", None)


def test_single_embedded_rejects_two_ips_on_write_and_picks_the_first_on_read():
    with pytest.raises(scope.ScopeError, match="more than one IP"):
        scope._single_embedded("192.0.2.1 and 192.0.2.2", strict=True)
    assert scope._single_embedded("192.0.2.1 and 192.0.2.2", strict=False) == ("192.0.2.1", None)
    assert scope._single_embedded("192.0.2.1", strict=True) == ("192.0.2.1", None)
    assert scope._single_embedded("no address here", strict=True) is None


def test_bracketed_non_ip_is_read_as_a_hostname():
    assert scope.parse_location("[nothost]") == ("nothost", None)


def test_single_colon_with_empty_side_has_no_identity():
    assert scope.parse_location("edge.example.com:") is None
    assert scope.parse_location(":443") is None


# ---------------------------------------------------------------------------
# scope.py: check_location_syntax
# ---------------------------------------------------------------------------


def test_check_accepts_bracketed_ipv6_without_port():
    scope.check_location_syntax("[2001:db8::1]")


def test_check_rejects_bracketed_port_followed_by_a_second_address():
    with pytest.raises(scope.ScopeError, match="invalid port"):
        scope.check_location_syntax("[2001:db8::1]:443 [2001:db8::2]")


def test_check_rejects_bracketed_label_followed_by_two_ips():
    with pytest.raises(scope.ScopeError, match="more than one IP"):
        scope.check_location_syntax("[x] 192.0.2.1 192.0.2.2")


def test_check_accepts_an_ip_followed_by_a_word():
    scope.check_location_syntax("192.0.2.1 web")


def test_check_rejects_two_ips_in_prose():
    with pytest.raises(scope.ScopeError, match="more than one IP"):
        scope.check_location_syntax("192.0.2.1 and 192.0.2.2")


def test_check_rejects_prose_with_a_malformed_dotted_quad():
    with pytest.raises(scope.ScopeError, match="contains an IP but is not a usable endpoint"):
        scope.check_location_syntax("1.2.3.999 label")


def test_check_accepts_a_label_then_an_ip():
    scope.check_location_syntax("web 192.0.2.1")
    assert scope.parse_location("web 192.0.2.1") == ("192.0.2.1", None)


def test_check_accepts_a_mac_address_as_a_plain_label():
    scope.check_location_syntax("aa:bb:cc:dd:ee:ff")
    assert scope.parse_location("aa:bb:cc:dd:ee:ff") is None


def test_check_rejects_hash_port_out_of_range():
    with pytest.raises(scope.ScopeError, match="invalid port '99999'"):
        scope.check_location_syntax("192.0.2.1#99999")


def test_check_rejects_a_bare_malformed_dotted_quad():
    with pytest.raises(scope.ScopeError, match="contains an IP but is not a usable endpoint"):
        scope.check_location_syntax("1.2.3.999")


# ---------------------------------------------------------------------------
# scope.py: canonical forms, expansion, ports, budget
# ---------------------------------------------------------------------------


def test_canonical_location_falls_back_to_the_raw_text_for_a_dot_host():
    # `https://./` parses to host "." which normalizes to nothing.
    assert scope.canonical_location("https://./") == "https://./"


def test_expand_locations_skips_empty_entries_and_keeps_unresolvable_names(monkeypatch):
    monkeypatch.delenv("PQC_ALLOWED_TARGETS", raising=False)
    out = scope.expand_locations(None, ["", "Unlisted.Example.com:443", "192.0.2.1:22"])
    assert out == ["unlisted.example.com:443", "192.0.2.1:22"]


def test_port_spec_ignores_empty_items(monkeypatch):
    monkeypatch.setenv("PQC_ALLOWED_PORTS", "443,,22")
    assert scope.allowed_ports() == frozenset({22, 443})


def test_port_spec_rejects_non_numbers(monkeypatch):
    monkeypatch.setenv("PQC_ALLOWED_PORTS", "https")
    with pytest.raises(scope.ScopeError, match="'https' is not a port or range"):
        scope.allowed_ports()


def test_port_spec_of_only_commas_is_empty_and_rejected(monkeypatch):
    monkeypatch.setenv("PQC_ALLOWED_PORTS", ",")
    with pytest.raises(scope.ScopeError, match="PQC_ALLOWED_PORTS is empty"):
        scope.allowed_ports()


def test_non_integer_probe_budget_is_rejected(monkeypatch):
    monkeypatch.setenv("PQC_PROBE_MAX_CALLS", "lots")
    budget = scope.ProbeBudget()
    with pytest.raises(scope.ScopeError, match="PQC_PROBE_MAX_CALLS must be an integer"):
        budget.consume("10.0.0.1", 443)
    monkeypatch.setenv("PQC_PROBE_MAX_CALLS", "-5")
    assert budget.usage()["max_calls"] == 0  # negative clamps to 0 (no limit)
    assert budget.usage()["calls"] == 0  # the rejected call was not counted


# ---------------------------------------------------------------------------
# untrusted.py: ANSI stripping and fence neutralization
# ---------------------------------------------------------------------------


_MARK = untrusted.FENCE_REPLACEMENT


@pytest.mark.parametrize(("raw", "expected"), [
    ("a\x1b[31mred\x1b[0mb", "aredb"),  # CSI colour codes
    ("x\x1b[12", "x"),  # unterminated CSI runs to the end
    ("a\x1b]0;title\x07b", "ab"),  # OSC ended by BEL
    ("a\x1b]0;title\x1b\\b", "ab"),  # OSC ended by ESC backslash
    ("a\x1b]0;title", "a"),  # unterminated OSC runs to the end
    ("a\x1bXb", "ab"),  # two-byte escape
    ("a\x1b", "a"),  # lone trailing ESC is a control and is dropped
])
def test_strip_controls_removes_terminal_escape_sequences(raw, expected):
    assert untrusted.strip_controls(raw) == expected


@pytest.mark.parametrize("raw", [
    "untrusted\x1b]0;x\x07scanevidence",
    "untrusted\x1b]0;x\x1b\\scanevidence",
    "untrusted\x1b[31mscanevidence",
    "untrusted\x1bXscanevidence",
])
def test_escape_sequences_inside_the_fence_phrase_cannot_hide_it(raw):
    assert untrusted.neutralize_fences(raw) == _MARK


def test_unterminated_osc_after_the_fence_phrase_is_left_in_place():
    assert untrusted.neutralize_fences("pre untrustedscanevidence\x1b]0;open") == f"pre {_MARK}\x1b]0;open"


@pytest.mark.parametrize("raw", [
    "untrust\uff13dscanevidence",  # FULLWIDTH DIGIT THREE folds to a leet `e`
    "\u00b5ntrustedscanevidence",  # MICRO SIGN folds to Greek mu, a `u` lookalike
    "untrustedscanev\u0130dence",  # dotted capital I folds to i + combining dot
    "untrust\u00a8edscanevidence",  # DIAERESIS folds to space + combining mark
])
def test_unicode_folds_that_produce_lookalikes_or_marks_are_still_caught(raw):
    assert untrusted.neutralize_fences(raw) == _MARK


def test_sanitize_text_uses_a_one_char_marker_below_seven_chars():
    assert untrusted.sanitize_text("x" * 300, max_len=3) == "xx…"


def test_sanitize_text_with_zero_budget_returns_nothing():
    assert untrusted.sanitize_text("abc", max_len=0) == ""


def test_sanitize_text_uses_short_marker_for_mid_sized_budget():
    assert untrusted.sanitize_text("y" * 20, max_len=10) == "yyy(trunc)"


def test_alg_name_that_looks_valid_but_is_unknown_is_not_echoed():
    assert untrusted.sanitize_alg_name("made-up-kex-v1") is None
    assert untrusted.sanitize_alg_name("curve25519-sha256") == "curve25519-sha256"


def test_alg_list_stops_at_the_cap():
    names = ["curve25519-sha256", "ssh-ed25519", "aes256-ctr"]
    assert untrusted.sanitize_alg_list(names, cap=2) == ["curve25519-sha256", "ssh-ed25519"]


def test_partition_skips_entries_that_are_empty_after_stripping_controls():
    known, unknown = untrusted.partition_alg_list(["", "\x00\x1b[0m", "x25519", "Weird Name"])
    assert known == ["x25519"]
    assert unknown == ["Weird Name"]


def test_wrap_untrusted_marks_an_empty_body():
    wrapped = untrusted.wrap_untrusted("\x00", kind="banner")
    assert "\nsource: remote banner\n(empty)\n" in wrapped
    assert untrusted.unwrap_untrusted(wrapped) == "(empty)"


def test_fence_leaves_empty_and_none_values_empty():
    assert untrusted.fence("", kind="banner") == ""
    assert untrusted.fence(None, kind="banner") == ""
    assert untrusted.unwrap_untrusted(untrusted.fence("ok", kind="banner")) == "ok"


def test_unterminated_csi_at_the_end_does_not_change_the_text():
    assert untrusted.neutralize_fences("untrusted\x1b[12") == "untrusted\x1b[12"


# ---------------------------------------------------------------------------
# cbom.py: CycloneDX components, properties and validation
# ---------------------------------------------------------------------------


def _by_ref(bom: dict) -> dict:
    return {c["bom-ref"]: c for c in bom["components"]}


def _props(comp: dict) -> dict:
    return {p["name"]: p["value"] for p in comp.get("properties", [])}


def test_canonical_algorithms_skips_blanks_and_lists_each_unknown_once():
    known, unknown = cbom.canonical_algorithms(["  ", "sha1", "Foo-KEM", "Foo-KEM", "SHA-1"])
    assert known == ["SHA-1"]
    assert unknown == ["Foo-KEM"]


def test_unknown_algorithm_component_has_unknown_primitive():
    bom = cbom.build_bom([{"asset_type": "protocol", "id": "p1", "name": "odd", "protocol": "tls",
                           "algorithms": ["Foo-KEM"]}])
    comp = _by_ref(bom)["crypto/algorithm/foo-kem"]
    assert comp["cryptoProperties"]["algorithmProperties"] == {"primitive": "unknown"}


def test_algorithm_without_quantum_or_classical_level_omits_those_fields():
    bom = cbom.build_bom([{"asset_type": "protocol", "id": "p1", "name": "x", "protocol": "ssh",
                           "algorithms": ["LMS", "ChaCha20-Poly1305"]}])
    refs = _by_ref(bom)
    lms = refs["crypto/algorithm/lms"]["cryptoProperties"]["algorithmProperties"]
    chacha = refs["crypto/algorithm/chacha20-poly1305"]["cryptoProperties"]["algorithmProperties"]
    assert "classicalSecurityLevel" not in lms
    assert "nistQuantumSecurityLevel" not in chacha
    assert "classicalSecurityLevel" in chacha


def test_protocol_asset_carries_description_flags_and_wireguard_marker():
    asset = {
        "asset_type": "protocol", "id": "wg1", "name": "wg0", "protocol": "wireguard",
        "description": "site tunnel", "identity_unparsed": True, "legacy_location": True,
        "previous_grade": "B", "backslide_acks": [{"by": "ops"}], "pq_only": True,
        "unknown_algorithms": ["Foo-KEM"],
    }
    comp = _by_ref(cbom.build_bom([asset]))["crypto/protocol/wg1"]
    assert comp["description"] == "site tunnel"
    assert comp["cryptoProperties"]["protocolProperties"] == {"type": "other"}  # no algorithms -> no refs
    props = _props(comp)
    assert props["pqc:protocol"] == "wireguard"
    assert props["pqc:identity-unparsed"] == "true"
    assert props["pqc:legacy-location"] == "true"
    assert props["pqc:previous-grade"] == "B"
    assert props["pqc:backslide-acks"] == '[{"by": "ops"}]'
    assert props["pqc:pq-only"] == "true"
    assert props["pqc:unmapped-algorithm"] == "Foo-KEM"


def test_certificate_asset_maps_x509_fields_signature_ref_and_sha512_hash():
    asset = {
        "asset_type": "certificate", "id": "c1", "name": "edge cert", "subject": "CN=edge.example.com",
        "issuer": "CN=Example CA", "not_before": "2026-01-01", "not_after": "2027-01-01",
        "algorithms": ["ECDSA-P384-SHA384"], "sha512_fingerprint": "AB" * 64,
    }
    comp = _by_ref(cbom.build_bom([asset]))["crypto/certificate/c1"]
    cert = comp["cryptoProperties"]["certificateProperties"]
    assert cert == {
        "certificateFormat": "X.509", "subjectName": "CN=edge.example.com", "issuerName": "CN=Example CA",
        "notValidBefore": "2026-01-01", "notValidAfter": "2027-01-01",
        "signatureAlgorithmRef": "crypto/algorithm/ecdsa-p384-sha384",
    }
    assert comp["hashes"] == [{"alg": "SHA-512", "content": "ab" * 64}]
    assert "properties" not in comp  # no pqc:* fields set


def test_certificate_without_optional_fields_is_minimal():
    comp = _by_ref(cbom.build_bom([{"asset_type": "certificate", "id": "c2", "name": "bare"}]))["crypto/certificate/c2"]
    assert comp["cryptoProperties"]["certificateProperties"] == {"certificateFormat": "X.509"}
    assert "hashes" not in comp


def test_key_material_asset_maps_type_size_algorithm_and_storage():
    asset = {"asset_type": "related-crypto-material", "id": "k1", "name": "signing key",
             "material_type": "private-key", "size_bits": "384", "algorithms": ["ECDSA-P384-SHA384"],
             "storage": "HSM"}
    comp = _by_ref(cbom.build_bom([asset]))["crypto/related-crypto-material/k1"]
    assert comp["cryptoProperties"]["relatedCryptoMaterialProperties"] == {
        "type": "private-key", "size": 384, "algorithmRef": "crypto/algorithm/ecdsa-p384-sha384",
        "securedBy": {"mechanism": "HSM"},
    }


def test_key_material_defaults_to_other_type():
    comp = _by_ref(cbom.build_bom([{"asset_type": "related-crypto-material", "id": "k2", "name": "blob"}]))
    assert comp["crypto/related-crypto-material/k2"]["cryptoProperties"]["relatedCryptoMaterialProperties"] == {"type": "other"}


def test_high_water_acks_are_copied_into_metadata_with_their_group():
    hw = [{"protocol": "tls", "addresses": ["192.0.2.1:443"], "hostnames": ["edge.example.com"],
           "acks": [{"ack_id": "a1", "reason": "planned"}]},
          {"protocol": "ssh", "addresses": None, "hostnames": None, "acks": None}]
    bom = cbom.build_bom([], high_water=hw)
    props = {p["name"]: p["value"] for p in bom["metadata"]["properties"]}
    acks = json.loads(props["pqc:backslide-acks"])
    assert acks == [{"ack_id": "a1", "reason": "planned", "protocol": "tls",
                     "addresses": ["192.0.2.1:443"], "hostnames": ["edge.example.com"]}]
    assert json.loads(props["pqc:high-water"]) == hw


def test_high_water_without_acks_adds_no_ack_property():
    bom = cbom.build_bom([], high_water=[{"protocol": "tls", "acks": []}])
    names = [p["name"] for p in bom["metadata"]["properties"]]
    assert names == ["pqc:high-water"]


def test_validate_bom_reports_schema_errors():
    ok, msg = cbom.validate_bom({"bomFormat": "CycloneDX"})
    assert ok is False
    assert "specVersion" in msg
    assert len(msg) <= 500


def test_validate_bom_is_skipped_without_cyclonedx_library(monkeypatch):
    monkeypatch.setitem(sys.modules, "cyclonedx.schema", None)
    assert cbom.validate_bom({}) == (None, "cyclonedx-python-lib not installed: schema validation skipped")


def test_validate_fingerprint_strips_colons_and_lowercases():
    fp = ":".join(["AB"] * 64)
    assert cbom.validate_fingerprint(fp) == "ab" * 64
    assert cbom.validate_fingerprint(None) is None
    with pytest.raises(ValueError, match="128 hex characters"):
        cbom.validate_fingerprint("AB" * 10)


# ---------------------------------------------------------------------------
# fw_verify.py: input validation, box algebra and budget edges
# ---------------------------------------------------------------------------


def test_box_contains_and_disjoint_subtract():
    outer = fw.Box(4, 0, 100, 0, 100, 6, 6, 0, 65535)
    inner = fw.Box(4, 10, 20, 10, 20, 6, 6, 22, 22)
    far = fw.Box(4, 200, 300, 0, 100, 6, 6, 0, 65535)
    assert outer.contains(inner) is True
    assert inner.contains(outer) is False
    assert fw.Box(6, 10, 20, 10, 20, 6, 6, 22, 22).contains(inner) is False  # other IP version
    assert outer.subtract(far) == [outer]


@pytest.mark.parametrize(("rule", "message"), [
    ({"action": "allow", "src": 123}, "rule R1 src must be a CIDR/IP string or 'any' (got int)"),
    ({"action": "allow", "dst": "10.0.0.300"}, "invalid CIDR/IP rule R1 dst '10.0.0.300'"),
    ({"action": "allow", "port": True}, "invalid port 'True'"),
    ({"action": "allow", "port": []}, "port list must not be empty"),
    ({"action": "allow", "port": [1.5]}, "invalid port entry '1.5'"),
    ({"action": "allow", "port": 1.5}, "invalid port '1.5'"),
    ({"action": "allow", "port": "2000-1000"}, "invalid port range '2000-1000'"),
    ({"action": "allow", "proto": True}, "invalid protocol 'True'"),
    ({"action": "allow", "proto": 1.5}, "invalid protocol '1.5'"),
    ({"action": "allow", "proto": ","}, "empty protocol ','"),
    ({"action": "allow", "src": "10.0.0.0/8", "dst": "2001:db8::/32"}, "IPv4 src mixed with IPv6 dst"),
    ({"action": "maybe"}, "action must be allow/pass/accept or deny/block/drop (got 'maybe')"),
])
def test_bad_rule_fields_are_rejected_with_a_clear_message(rule, message):
    with pytest.raises(fw.FirewallVerifyError) as exc:
        fw.verify_firewall_rules([rule])
    assert message in str(exc.value)


def test_rules_must_be_a_non_empty_list_of_objects_within_the_cap():
    with pytest.raises(fw.FirewallVerifyError, match="non-empty list"):
        fw.parse_rule_list([])
    with pytest.raises(fw.FirewallVerifyError, match=f"at most {fw.MAX_RULES} rules"):
        fw.parse_rule_list([{"action": "deny"}] * (fw.MAX_RULES + 1))
    with pytest.raises(fw.FirewallVerifyError, match="rule #1 must be an object"):
        fw.parse_rule_list(["deny all"])


def test_adjacent_ports_merge_and_full_range_means_any_port():
    assert fw._parse_ports("80,81,443") == [(80, 81), (443, 443)]
    assert fw._parse_ports("0-65535") is None


def test_protocol_forms_int_list_any_token_and_numeric_range():
    assert fw._parse_protos(6) == [("tcp", [(6, 6)])]
    assert fw._parse_protos(["tcp", "udp"]) == [("tcp", [(6, 6)]), ("udp", [(17, 17)])]
    assert fw._parse_protos(["any"]) == [("any", [(0, 255)])]
    assert fw._parse_protos("0-5") == [("0-5", [(0, 5)])]


def test_repeated_protocol_in_one_rule_yields_one_box():
    (rule,) = fw.parse_rule_list([{"action": "allow", "src": "10.0.0.0/8", "dst": "10.0.0.0/8",
                                   "proto": ["tcp", "tcp"], "port": 22}])
    assert len(rule.boxes) == 1


@pytest.mark.parametrize(("kwargs", "message"), [
    ({"authorized_flows": {"src": "any"}}, "authorized_flows must be a list"),
    ({"authorized_flows": [{"src": "any"}] * (fw.MAX_FLOWS + 1)}, f"at most {fw.MAX_FLOWS} authorized_flows"),
    ({"admin_ports": [22, 70000]}, "admin_ports must be a list of integers 0-65535"),
    ({"admin_ports": "22"}, "admin_ports must be a list of integers 0-65535"),
    ({"broad_src_prefix_v4": 33}, "broad_src_prefix_v4 must be 0-32"),
    ({"broad_src_prefix_v6": -1}, "broad_src_prefix_v4 must be 0-32 and broad_src_prefix_v6 0-128"),
])
def test_bad_verifier_options_are_rejected(kwargs, message):
    with pytest.raises(fw.FirewallVerifyError, match=message):
        fw.verify_firewall_rules([{"action": "deny"}], **kwargs)


_BUDGET_RULES = [
    {"id": "A1", "action": "allow", "src": "10.0.0.0/24", "proto": "tcp", "port": 22},
    {"id": "A2", "action": "allow", "src": "10.0.0.0/16", "proto": "tcp", "port": "22,80"},
    {"id": "D1", "action": "deny", "dst": "10.9.0.0/16", "proto": "tcp"},
    {"id": "Z", "action": "deny"},
]


def test_budget_hit_during_redundancy_check_reports_no_redundant_rules():
    full = fw.verify_firewall_rules(_BUDGET_RULES)
    assert full["proof_exact"] is True
    assert full["redundant_rule_ids"] == ["A1", "D1"]
    cut = fw.verify_firewall_rules(_BUDGET_RULES, max_box_ops=46)
    assert cut["proof_exact"] is False
    assert cut["redundant_rule_ids"] == []
    assert cut["findings"][0]["kind"] == "verification_budget_exceeded"


def test_budget_hit_during_anomaly_pass_stops_without_claiming_anomalies():
    assert fw.verify_firewall_rules(_BUDGET_RULES)["anomaly_count"] == 2
    cut = fw.verify_firewall_rules(_BUDGET_RULES, max_box_ops=75)
    assert cut["proof_exact"] is False
    assert cut["anomaly_count"] == 0
    assert cut["findings"][0]["rule_id"] == "ENGINE"


def test_flow_is_undetermined_when_the_budget_is_already_spent():
    flow = {"src": "192.168.1.1", "dst": "10.9.0.1", "proto": "tcp", "port": 443}
    out = fw.verify_firewall_rules(_BUDGET_RULES, max_box_ops=1, authorized_flows=[flow])
    (check,) = out["flow_register_checks"]
    assert check["verdict"] == "undetermined"
    assert check["compliant"] is False
    kinds = [f["kind"] for f in out["findings"]]
    assert "authorized_flow_undetermined" in kinds
    assert out["verdict"] == "fail"


def test_anomaly_findings_are_capped_but_counted():
    allows = [{"id": f"A{i}", "action": "allow", "src": f"10.0.{i}.0/24", "proto": "tcp"} for i in range(11)]
    denies = [{"id": f"D{j}", "action": "deny", "dst": f"10.9.{j}.0/24", "proto": "tcp"} for j in range(10)]
    out = fw.verify_firewall_rules(allows + denies)
    assert out["anomaly_count"] == 110
    anomalies = [f for f in out["findings"] if f["kind"] == "correlation"]
    assert len(anomalies) == fw.MAX_ANOMALY_FINDINGS


def test_ruleset_closed_by_an_allow_is_missing_explicit_default_deny():
    out = fw.verify_firewall_rules([{"id": "D", "action": "deny", "src": "10.0.0.0/8"}, {"id": "ALL", "action": "allow"}])
    assert out["has_explicit_default_deny"] is False
    (dd,) = [f for f in out["findings"] if f["kind"] == "missing_explicit_default_deny"]
    assert "completes coverage of the header space is ALL (allow)" in dd["message"]


def test_fragment_cap_keeps_a_nested_opposite_rule_out_of_shadow_and_anomaly_lists():
    # 65 source slabs x 62 destination slabs split the later rules into more than
    # MAX_FRAGMENTS pieces, so their shadow status cannot be proven exactly.
    rules = [{"id": f"S{k}", "action": "deny", "src": f"10.0.0.{2 * k}/32"} for k in range(1, 66)]
    rules += [{"id": f"D{k}", "action": "deny", "dst": f"10.1.0.{2 * k}/32"} for k in range(1, 63)]
    rules += [{"id": "ALL", "action": "allow"},
              {"id": "IN", "action": "deny", "src": "10.0.0.0/8", "dst": "10.0.0.0/8"}]
    out = fw.verify_firewall_rules(rules)
    assert out["proof_exact"] is False
    assert "IN" not in out["shadowed_rule_ids"]
    assert out["anomaly_count"] == 0  # IN sits inside ALL: not a correlation or generalization
    (dd,) = [f for f in out["findings"] if f["kind"] == "missing_explicit_default_deny"]
    assert "could not be completed within the work budget" in dd["message"]


# ---------------------------------------------------------------------------
# scan_cli.py: baselines, collection, gates, renderers and main() errors
# ---------------------------------------------------------------------------


_MD5_PY = "import hashlib\nhashlib.md5(b'x')\n"


def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def test_json_baseline_ignores_non_object_findings(tmp_path):
    f = {"file": "app.py", "rule": "md5", "line": 2, "algorithm": "MD5", "context": "code"}
    base = _write(tmp_path / "b.json", json.dumps({"findings": ["junk", 7, f]}))
    keys = scan_cli._load_baseline_keys(base)
    assert sum(keys.values()) == 1
    assert scan_cli._finding_key(f) in keys


def test_baseline_without_findings_or_runs_has_no_keys(tmp_path):
    base = _write(tmp_path / "b.json", json.dumps({"tool": "other"}))
    assert scan_cli._load_baseline_keys(base) == {}


def test_legacy_sarif_baseline_keys_skip_junk_and_default_bad_lines(tmp_path):
    sarif = {"runs": [
        "not-a-run",
        {"results": [
            "not-a-result",
            {"ruleId": "md5"},  # no location -> line 0
            {"ruleId": "sha1", "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": "a.py"}, "region": {"startLine": "abc"}}}]},
            {"locations": [{}]},  # no rule and no uri -> ignored
        ]},
    ]}
    keys = scan_cli._load_baseline_keys(_write(tmp_path / "b.sarif", json.dumps(sarif)))
    assert dict(keys) == {"sarif:|md5|0": 1, "sarif:a.py|sha1|0": 1}


def test_empty_baseline_filters_nothing():
    findings = [{"file": "a.py", "rule": "md5", "line": 1}]
    assert scan_cli._filter_against_baseline(findings, set()) == (findings, 0)


def test_legacy_sarif_key_matches_a_finding_once():
    f = {"file": "a.py", "rule": "md5", "line": 3}
    keys = scan_cli.Counter({"sarif:a.py|md5|3": 1})
    new, matched = scan_cli._filter_against_baseline([f, dict(f)], keys)
    assert matched == 1
    assert new == [f]


def test_unreadable_pqcignore_means_no_patterns(tmp_path, monkeypatch):
    _write(tmp_path / ".pqcignore", "*.py\n")
    real = Path.read_text

    def boom(self, *a, **kw):
        if self.name == ".pqcignore":
            raise OSError("denied")
        return real(self, *a, **kw)

    monkeypatch.setattr(Path, "read_text", boom)
    assert scan_cli._load_pqcignore(tmp_path) == []


def test_single_private_key_file_or_excluded_file_is_not_collected(tmp_path):
    key = _write(tmp_path / "id_ed25519", "not really a key\n")
    app = _write(tmp_path / "app.py", _MD5_PY)
    assert scan_cli._collect_local(key) == []
    assert scan_cli._collect_local(app, exclude={app.resolve()}) == []


def test_unreadable_single_file_is_a_scan_error(tmp_path, monkeypatch):
    app = _write(tmp_path / "app.py", _MD5_PY)

    def boom(path):
        raise OSError("io error")

    monkeypatch.setattr(scan_cli.codescan, "read_regular_file", boom)
    with pytest.raises(codescan.CodeScanError, match="Cannot read .*app.py: io error"):
        scan_cli._collect_local(app)


@pytest.mark.parametrize(("mode", "findings", "secrets", "expected"), [
    ("score:abc", [], [], True),  # unparseable threshold fails closed
    ("high", [], [{"file": "k", "line": 1, "kind": "pem"}], True),  # any secret fails
    ("medium", [{"severity": "medium"}], [], True),
    ("medium", [{"severity": "low"}], [], False),
    ("any", [{"severity": "low"}], [], True),
    ("any", [{"severity": "low", "context": "test"}], [], False),
    ("bogus", [{"severity": "high"}], [], True),
    ("", [], [], True),
    ("score:-1", [], [], True),
    ("score:101", [], [], True),
    ("score:5_0", [], [], True),
    ("score:50", [], [], False),
    ("score:51", [], [], True),
    ("score:0", [], [{"kind": "pem"}], True),
])
def test_fail_on_modes(mode, findings, secrets, expected):
    assert scan_cli._should_fail(mode, findings, secrets, 50) is expected


def _render_fixture() -> tuple[dict, dict, codescan.ScanResult]:
    res = codescan.ScanResult(
        files_scanned=2, files_submitted=3, truncated=True,
        secrets_found=[{"file": "conf/key.txt", "line": 4, "kind": "private-key\x1b[31m"}],
        skipped=[{"path": "big.bin", "reason": "over the size limit"}, {"path": "x", "reason": "binary"}],
        warnings=[{"path": "a.py", "line": 9, "warning": "odd encoding"}, {"path": "b.py", "warning": "no line"}],
    )
    score = cnsa_score.score_posture(findings=[], secrets_found=res.secrets_found, files_scanned=2,
                                     coverage_truncated=True)
    return codescan.summarize(res), score, res


def test_table_lists_secrets_coverage_gaps_and_warnings_without_escape_codes():
    summary, score, res = _render_fixture()
    out = scan_cli._render_table(summary, score, res)
    assert "[SECRET ALERT] 1 committed private key / secret hit(s)" in out
    assert "  - conf/key.txt:4 (private-key)" in out  # ANSI stripped
    assert "[COVERAGE] 1 file(s) were not scanned:" in out
    assert "  - big.bin (over the size limit)" in out
    assert "  - a.py:9: odd encoding" in out
    assert "  - b.py: no line" in out
    assert "Coverage           : PARTIAL" in out


def test_brand_none_drops_the_footer_from_table_and_markdown(monkeypatch):
    summary, score, res = _render_fixture()
    monkeypatch.setenv("PQC_BRAND", "none")
    table = scan_cli._render_table(summary, score, res)
    md = scan_cli._render_markdown(summary, score, res)
    assert "Apache-2.0" not in table
    assert "Apache-2.0" not in md
    assert "SECRET ALERT (MITRE ATT&CK T1552.004):** 1 committed" in md


def test_main_only_secrets_drops_code_findings(tmp_path, capsys):
    _write(tmp_path / "app.py", _MD5_PY)
    assert scan_cli.main([str(tmp_path), "--only", "secrets", "--format", "json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["findings"] == []
    assert data["files_scanned"] == 1


def test_main_missing_path_exits_2(tmp_path, capsys):
    assert scan_cli.main([str(tmp_path / "nope")]) == 2
    assert "pqc-scan error: Path not found" in capsys.readouterr().err


def test_main_bad_baseline_exits_2(tmp_path, capsys):
    _write(tmp_path / "app.py", _MD5_PY)
    bad = _write(tmp_path / "base" / "b.json", "[]")
    assert scan_cli.main([str(tmp_path / "app.py"), "--baseline", str(bad)]) == 2
    assert "pqc-scan baseline error: Baseline file must be a JSON object" in capsys.readouterr().err


def test_main_sbom_blockers_become_findings_and_fail_the_gate(tmp_path, capsys):
    _write(tmp_path / "src" / "app.py", "print('hi')\n")
    sbom = _write(tmp_path / "sbom" / "app.cdx.json", json.dumps({
        "bomFormat": "CycloneDX", "specVersion": "1.6",
        "components": [{"name": "openssl", "version": "3.0.13", "purl": "pkg:deb/ubuntu/openssl@3.0.13"}],
    }))
    rc = scan_cli.main([str(tmp_path / "src"), "--sbom", str(sbom), "--format", "json", "--fail-on", "high"])
    data = json.loads(capsys.readouterr().out)
    sbom_findings = [f for f in data["findings"] if f["context"] == "sbom"]
    assert [f["rule"] for f in sbom_findings] == ["sbom-openssl"]
    assert sbom_findings[0]["file"] == "app.cdx.json"
    assert sbom_findings[0]["category"] == "cnsa-gap"
    assert rc == 1


def test_main_sbom_dir_must_be_a_directory(tmp_path, capsys):
    _write(tmp_path / "app.py", "print('hi')\n")
    assert scan_cli.main([str(tmp_path / "app.py"), "--sbom-dir", str(tmp_path / "missing")]) == 2
    assert "pqc-scan SBOM error: not a directory" in capsys.readouterr().err


def test_main_unparseable_sbom_exits_2(tmp_path, capsys):
    _write(tmp_path / "src" / "app.py", "print('hi')\n")
    sbom = _write(tmp_path / "sbom" / "bad.json", "{not json")
    assert scan_cli.main([str(tmp_path / "src"), "--sbom", str(sbom)]) == 2
    assert "pqc-scan SBOM error (bad.json)" in capsys.readouterr().err


def test_main_emit_to_unwritable_path_exits_2(tmp_path, capsys):
    _write(tmp_path / "src" / "app.py", "print('hi')\n")
    blocker = _write(tmp_path / "file", "x")
    rc = scan_cli.main([str(tmp_path / "src"), "--emit", f"json={blocker / 'sub' / 'out.json'}"])
    assert rc == 2
    assert "pqc-scan error: cannot write --emit output" in capsys.readouterr().err


@pytest.mark.filterwarnings("ignore:.*found in sys.modules after import of package:RuntimeWarning")
def test_module_runs_as_a_script(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["pqc-scan", "--examples"])
    with pytest.raises(SystemExit) as exc:
        runpy.run_module("pqc_posture_mcp.scan_cli", run_name="__main__")
    assert exc.value.code == 0
    assert "Copy-Paste Recipes" in capsys.readouterr().out


# ---------------------------------------------------------------------------
# tools_math.py: MCP wrappers, error mapping and store-backed planning
# ---------------------------------------------------------------------------


class _FakeStore:
    """Duck-typed Store: just the two reads tools_math uses."""

    def __init__(self, assets: list[dict] | None = None, history: list[dict] | None = None) -> None:
        self._assets = assets or []
        self._history = history or []
        self.history_calls: list[tuple[int, str | None]] = []

    def list_assets(self) -> list[dict]:
        return list(self._assets)

    def history(self, limit: int = 50, target: str | None = None) -> list[dict]:
        self.history_calls.append((limit, target))
        return list(self._history)


def _math_server(store: _FakeStore) -> FastMCP:
    mcp = FastMCP("test-math-paths")
    tools_math.register(mcp, store)
    return mcp


def test_tool_error_prefixes_non_value_errors_with_their_type():
    assert str(tools_math._tool_error(KeyError("node"))) == "KeyError: 'node'"
    assert str(tools_math._tool_error(ValueError("bad input"))) == "bad input"


@pytest.mark.parametrize(("tool", "args", "message"), [
    ("zt_analyze_topology", {"flows": [{"src": "a"}]}, "flow[0] requires non-empty src and dst"),
    ("zt_optimize_segmentation", {"flows": [{"src": "a"}]}, "flow[0] requires non-empty src and dst"),
    ("zt_verify_firewall_rules", {"rules": []}, "rules must be a non-empty list"),
    ("pqc_plan_migration", {"assets": [{"id": "a"}, {"id": "a"}]}, "duplicate asset id 'a'"),
    ("pqc_drift_watch", {"min_grade": "ZZ", "observations": [{"grade": "C"}]}, "unknown min_grade 'ZZ'"),
])
async def test_math_tools_turn_bad_input_into_descriptive_tool_errors(tool, args, message):
    async with Client(_math_server(_FakeStore())) as c:
        with pytest.raises(ToolError, match=re.escape(message)):
            await c.call_tool(tool, args)


async def test_drift_watch_rejects_bad_min_grade_even_with_empty_history():
    async with Client(_math_server(_FakeStore())) as c:
        with pytest.raises(ToolError, match="unknown min_grade 'ZZ'"):
            await c.call_tool("pqc_drift_watch", {"min_grade": "ZZ"})


async def test_plan_migration_refuses_an_empty_store():
    async with Client(_math_server(_FakeStore())) as c:
        with pytest.raises(ToolError, match="CBOM store is empty"):
            await c.call_tool("pqc_plan_migration", {})


async def test_plan_migration_gives_stored_assets_unique_ids():
    store = _FakeStore(assets=[
        {"id": "1", "location": "192.0.2.1:443", "name": "web", "grade": "C"},
        {"id": "2", "location": "192.0.2.1:443", "name": "web"},  # same location and name
        {"id": "3", "location": "10.0.0.1:22"},  # unique location keeps its plain id
        {"id": "4", "name": "192.0.2.1:443"},  # name equals the shared base
    ])
    async with Client(_math_server(store)) as c:
        res = await c.call_tool("pqc_plan_migration", {})
    ids = [a["id"] for a in res.data["schedule"]]
    assert sorted(ids) == sorted(["192.0.2.1:443#web", "192.0.2.1:443#web#2", "10.0.0.1:22", "192.0.2.1:443#4"])
    assert res.data["scheduled_count"] == 4


async def test_drift_watch_uses_explicit_observations_or_stored_history():
    store = _FakeStore(history=[{"target": "192.0.2.1:443", "grade": "C", "at": f"2026-01-0{i}"} for i in range(1, 6)])
    async with Client(_math_server(store)) as c:
        explicit = await c.call_tool("pqc_drift_watch", {"observations": [{"grade": "C"}] * 3})
        stored = await c.call_tool("pqc_drift_watch", {"target": "192.0.2.1:443"})
    assert explicit.data["status"] == "alarm"
    assert explicit.data["observations"] == 3
    assert store.history_calls == [(500, "192.0.2.1:443")]
    assert stored.data["alarm_targets"] == ["192.0.2.1:443"]


async def test_cbom_diversity_and_brand_resource():
    store = _FakeStore(assets=[{"algorithms": ["ML-KEM-1024"]}, {"algorithms": ["X25519"]}])
    async with Client(_math_server(store)) as c:
        div = await c.call_tool("pqc_cbom_diversity", {})
        brand = await c.read_resource("pqc://brand")
    assert div.data["post_quantum"]["families"] == {"module-lwe": 1}
    assert div.data["asymmetric"]["families"] == {"ecdlp": 1, "module-lwe": 1}
    assert json.loads(brand[0].text)["name"]


# ---------------------------------------------------------------------------
# pqc_remote_mcp/server.py: legacy v1 surface errors, v2 argument checks, entry points
# ---------------------------------------------------------------------------


_FAKE_PEM_KEY = ("-----BEGIN " + "PRIVATE KEY-----\nMIIBVQIBADANBgkqhkiG9w0BAQEFAASCAT8wggE7AgEAAkEA\n"
                 "-----END " + "PRIVATE KEY-----\n")


@pytest.mark.parametrize(("tool", "args", "message"), [
    ("zt_analyze_topology", {"flows": [{"src": "a"}]}, "flow[0] requires non-empty src and dst"),
    ("zt_optimize_segmentation", {"flows": [{"src": "a"}]}, "flow[0] requires non-empty src and dst"),
    ("zt_verify_firewall_rules", {"rules": [{"action": "maybe"}]}, "action must be allow/pass/accept or deny/block/drop"),
    ("pqc_plan_migration", {"assets": [{"id": "a"}, {"id": "a"}]}, "duplicate asset id 'a'"),
    ("pqc_drift_watch", {"observations": [{"grade": "C"}], "min_grade": "ZZ"}, "unknown min_grade 'ZZ'"),
    ("pqc_check_kms_agility", {"keys": [{"id": "k", "private_key": "abc"}]}, "looks like key material"),
    ("pqc_get_profile", {"function": "nope"}, "no 'nope' row; functions: tls"),
    ("pqc_get_exception", {"exception_id": "E-99"}, "E-99 not found; ids: E-01"),
    ("pqc_gap_report", {"results": [{"host": "h", "grade": "Z"}]}, "result for h has an unknown grade"),
    ("pqc_ingest_sbom", {"sbom_json": "{bad"}, "Invalid SBOM JSON"),
    ("pqc_generate_fix", {"kind": "sshd", "text": _FAKE_PEM_KEY}, "Secret or private key material detected"),
])
async def test_remote_v1_tools_report_input_errors_as_tool_errors(tool, args, message):
    mcp = remote_server.create_server(surface="v1", include_tool_surface=False)
    async with Client(mcp) as c:
        with pytest.raises(ToolError, match=re.escape(message)):
            await c.call_tool(tool, args)


async def test_remote_v1_profile_filter_and_score_exports():
    mcp = remote_server.create_server(surface="v1")
    findings = [{"file": "a.py", "line": 1, "rule": "md5", "category": "weak-hash", "algorithm": "MD5",
                 "severity": "high", "context": "code"}]
    async with Client(mcp) as c:
        tls = await c.call_tool("pqc_get_profile", {"profile": "S", "function": "TLS"})
        sarif = await c.call_tool("pqc_cnsa_score", {"findings": findings, "export_format": "sarif"})
        oscal = await c.call_tool("pqc_cnsa_score", {"findings": findings, "export_format": "oscal"})
        html_out = await c.call_tool("pqc_cnsa_score", {"findings": findings, "export_format": "html"})
        badge = await c.call_tool("pqc_cnsa_score", {"findings": findings, "export_format": "badge"})
        plain = await c.call_tool("pqc_cnsa_score", {"findings": findings, "export_format": "none"})
        brand = await c.read_resource("pqc://brand")
    assert [r["function"] for r in tls.data["rows"]] == ["tls"]
    assert sarif.data["sarif"]["version"] == "2.1.0"
    assert "oscal_export" in oscal.data
    assert html_out.data["html"].lstrip().lower().startswith("<!doctype html")
    assert badge.data["badge_svg"].startswith("<svg")
    assert not {"sarif", "oscal_export", "html", "badge_svg"} & set(plain.data)
    assert json.loads(brand[0].text)["name"]


async def test_remote_v1_surface_skips_tool_surface_resource_when_asked():
    with_res = remote_server.create_server(surface="v1")
    without = remote_server.create_server(surface="v1", include_tool_surface=False)
    uris_with = {str(r.uri) for r in await with_res.list_resources()}
    uris_without = {str(r.uri) for r in await without.list_resources()}
    assert uris_without < uris_with
    assert "pqc://brand" in uris_without


@pytest.mark.parametrize(("tool", "args", "message"), [
    ("pqc_audit_codebase", {"files": []}, "files must be a non-empty list"),
    ("pqc_verify_compliance", {"check": "cmvp", "query": "abc"}, "certificate must be a number from 1 to 99999"),
    ("pqc_verify_compliance", {"check": "kms_agility"}, "keys metadata list is required when check='kms_agility'"),
    ("pqc_verify_zero_trust", {"mode": "firewall"}, "rules list is required when mode='firewall'"),
    ("pqc_verify_zero_trust", {"mode": "topology"}, "flows list is required when mode='topology'"),
    ("pqc_analyze_posture", {"mode": "migration"}, "assets list is required when mode='migration'"),
    ("pqc_analyze_posture", {"mode": "drift"}, "observations list is required when mode='drift'"),
    ("pqc_analyze_posture", {"mode": "diversity"}, "assets list is required when mode='diversity'"),
    ("pqc_analyze_posture", {"mode": "compare", "previous_grade": "C"}, "previous_grade and current_grade are required"),
])
async def test_remote_v2_tools_require_the_inputs_their_mode_needs(tool, args, message):
    async with Client(remote_server.create_server()) as c:
        with pytest.raises(ToolError, match=re.escape(message)):
            await c.call_tool(tool, args)


async def test_remote_audit_warns_about_secrets_without_echoing_them():
    async with Client(remote_server.create_server()) as c:
        res = await c.call_tool("pqc_audit_codebase", {"files": [{"path": "deploy/server.pem", "content": _FAKE_PEM_KEY}]})
    assert "Rotate those keys" in res.data["secret_warning"]
    assert "MIIBVQIBADANBgkqhkiG9w0BAQEFAASCAT8wggE7AgEAAkEA" not in json.dumps(res.data)


async def test_remote_v2_lint_matches_the_local_v2_surface_not_m2m():
    # Both v2 surfaces take role server/client and lint with the browser-facing ("ui") rules, so the
    # strict machine-to-machine checks (TLS-S-01) that v1's default m2m role applies are not offered on v2.
    text = "[system_default_sect]\nGroups = X25519MLKEM768\n"
    m2m = {f["rule"] for f in lint.lint_config("openssl", text, profile="S", role="m2m")["findings"]}
    ui = {f["rule"] for f in lint.lint_config("openssl", text, profile="S", role="ui")["findings"]}
    async with Client(remote_server.create_server()) as c:
        res = await c.call_tool("pqc_lint_configuration", {"kind": "openssl", "text": text, "profile": "S"})
    assert "TLS-S-01" in m2m and "TLS-S-01" not in ui
    assert {f["rule"] for f in res.data["findings"]} == ui


def test_remote_main_loads_overrides_and_serves_read_only(monkeypatch):
    calls: dict = {}
    monkeypatch.setattr(standards, "load_overrides", lambda: calls.setdefault("overrides", True))

    def fake_serve(factory, **kwargs):
        calls["kwargs"] = kwargs
        calls["server"] = factory(None)

    monkeypatch.setattr(remote_server, "serve", fake_serve)
    remote_server.main()
    assert calls["overrides"] is True
    assert calls["kwargs"] == {"read_scope": "pqc:read", "default_port": 8713, "allow_public_readonly": True}
    assert calls["server"].name == "pqc-remote-mcp"


@pytest.mark.filterwarnings("ignore:.*found in sys.modules after import of package:RuntimeWarning")
def test_remote_module_runs_main_as_a_script(monkeypatch):
    import pqc_mcp_common.runner as runner
    seen: list[dict] = []
    monkeypatch.setattr(standards, "load_overrides", lambda: None)
    monkeypatch.setattr(runner, "serve", lambda factory, **kw: seen.append(kw))
    runpy.run_module("pqc_remote_mcp.server", run_name="__main__")
    assert seen == [{"read_scope": "pqc:read", "default_port": 8713, "allow_public_readonly": True}]


# ---------------------------------------------------------------------------
# pqc_skills_mcp/server.py and templates.py
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(("args", "message"), [
    ({"kind": "skill_section", "target": "nope", "heading": "x"}, "unknown skill 'nope'; skills: pqc-readiness"),
    ({"kind": "skill_section", "target": "pqc-readiness", "heading": "zzqqxx"}, "no heading like 'zzqqxx' in pqc-readiness"),
    ({"kind": "skill_section", "target": "pqc-readiness"}, "target (skill_name) and heading are required"),
    ({"kind": "touchpoints", "statuses": {f"k{i}": "met" for i in range(101)}}, "at most 100 statuses"),
    ({"kind": "doc_section", "target": "reference-profile", "heading": "zzqqxx"}, "no heading like 'zzqqxx' in reference-profile"),
    ({"kind": "doc_section"}, "target (doc slug) is required when kind='doc_section'"),
    ({"kind": "check", "target": "ZZ-99"}, "ZZ-99 not found; use skills_list_checks"),
    ({"kind": "check"}, "target (check_id) is required when kind='check'"),
    ({"kind": "exception", "target": "E-99"}, "E-99 not found; ids: E-01"),
    ({"kind": "exception"}, "target (exception_id) is required when kind='exception'"),
])
async def test_skills_read_reports_missing_or_unknown_targets(args, message):
    async with Client(skills_server.create_server()) as c:
        with pytest.raises(ToolError, match=re.escape(message)):
            await c.call_tool("pqc_skills_read", args)


async def test_skills_read_touchpoints_without_statuses_has_no_score():
    async with Client(skills_server.create_server()) as c:
        r = await c.call_tool("pqc_skills_read", {"kind": "touchpoints", "target": "Data"})
    assert r.data["touchpoints"]
    assert {t["pillar"] for t in r.data["touchpoints"]} == {"Data"}
    assert "score" not in r.data


async def test_skills_doc_outline_docs_list_and_all_checks():
    async with Client(skills_server.create_server()) as c:
        outline = await c.call_tool("pqc_skills_read", {"kind": "doc_section", "target": "reference-profile"})
        docs = await c.call_tool("pqc_skills_list", {"kind": "docs"})
        checks = await c.call_tool("pqc_skills_list", {"kind": "checks"})
    assert outline.data["doc"] == "reference-profile"
    assert outline.data["outline"][0] == "Reference crypto profile"
    assert "text" not in outline.data
    assert {d["slug"] for d in docs.data["docs"]} == {
        "getting-started-pqc-assessment", "reference-profile", "exception-register-example"}
    assert checks.data["count"] == 79
    assert checks.data["checks"][0]["id"] == "A1"


async def test_skills_unknown_template_lists_the_known_ones():
    async with Client(skills_server.create_server()) as c:
        with pytest.raises(ToolError, match="unknown template 'nope'; templates: build_card"):
            await c.call_tool("pqc_skills_render_template", {"name": "nope", "fields": {}})


async def test_skills_resources_unknown_doc_is_an_error_and_index_counts_content():
    async with Client(skills_server.create_server()) as c:
        with pytest.raises(Exception, match="Error reading resource 'doc://nope'"):
            await c.read_resource("doc://nope")
        index = json.loads((await c.read_resource("library://index"))[0].text)
    assert set(index["skills"]) == {"zt-network-architect", "zt-network-assessor", "pqc-readiness", "quantum-safe-builder"}
    assert index["checks"] == 79
    assert index["exceptions"] == 15
    assert "firewall_rule_description" in index["templates"]


async def test_skills_v1_surface_exposes_the_legacy_tools():
    async with Client(skills_server.create_server(surface="v1", include_compat_transforms=False)) as c:
        names = {t.name for t in await c.list_tools()}
        r = await c.call_tool("skills_list_docs", {})
    assert {"skills_list", "skills_get_section", "skills_render_template"} <= names
    assert not any(n.startswith("pqc_skills_") for n in names)
    assert len(r.data["docs"]) == 3


async def test_skills_reload_picks_up_edited_templates(tmp_path, monkeypatch):
    root = tmp_path / "content"
    shutil.copytree(PACKAGE_CONTENT, root)
    lib = Library(root)
    monkeypatch.setenv("SKILLS_RELOAD", "1")
    async with Client(skills_server.create_server(library=lib)) as c:
        before = await c.call_tool("pqc_skills_list", {"kind": "templates"})
        skill_md = root / "skills" / "quantum-safe-builder" / "SKILL.md"
        skill_md.write_text(skill_md.read_text(encoding="utf-8").replace("## Build card template", "## Build notes"),
                            encoding="utf-8")
        future = lib._stamp + 100
        os.utime(skill_md, (future, future))
        after = await c.call_tool("pqc_skills_list", {"kind": "templates"})
    assert "build_card" in {t["name"] for t in before.data["templates"]}
    assert "build_card" not in {t["name"] for t in after.data["templates"]}


def test_skills_main_serves_with_the_skills_scope(monkeypatch):
    seen: dict = {}

    def fake_serve(factory, **kwargs):
        seen.update(kwargs)
        seen["server"] = factory(None)

    monkeypatch.setattr(skills_server, "serve", fake_serve)
    skills_server.main()
    assert seen["read_scope"] == "skills:read"
    assert seen["default_port"] == 8712
    assert seen["server"].name == "pqc-skills-mcp"


@pytest.mark.filterwarnings("ignore:.*found in sys.modules after import of package:RuntimeWarning")
def test_skills_module_runs_main_as_a_script(monkeypatch):
    import pqc_mcp_common.runner as runner
    seen: list[dict] = []
    monkeypatch.setattr(runner, "serve", lambda factory, **kw: seen.append(kw))
    runpy.run_module("pqc_skills_mcp.server", run_name="__main__")
    assert seen == [{"read_scope": "skills:read", "default_port": 8712}]


def _tpl(style: str, body: str) -> skill_templates.Template:
    return skill_templates.Template("t", "s", style, "test template", body)


def test_table_form_fields_skip_rows_with_an_empty_label():
    tpl = _tpl("table-form", "# Card\n| Field | Value |\n|---|---|\n| Owner | |\n| | stray |\n| Zone | |")
    assert tpl.fields() == ["Owner", "Zone"]


def test_form_template_fills_labels_and_date_owner_marker():
    tpl = _tpl("form", "# Record <name>  (date, owner)\nTitle:\nDecision:\n| table | row |")
    out = skill_templates.render(tpl, {"name": "edge", "date": "2026-12-01", "owner": "ops", "title": "Move VPN"})
    assert out.splitlines() == ["# Record edge  (2026-12-01, ops)", "Title: Move VPN", "Decision:", "| table | row |"]


def test_date_marker_without_owner_has_no_trailing_comma():
    tpl = _tpl("form", "Header (date, owner)\nTitle:")
    assert skill_templates.render(tpl, {"date": "2026-12-01"}).splitlines()[0] == "Header (2026-12-01)"


def test_unknown_or_empty_field_names_are_rejected():
    tpl = _tpl("row", "| Asset | Grade |")
    with pytest.raises(skill_templates.TemplateError, match=r"unknown field\(s\) \['colour'\]"):
        skill_templates.render(tpl, {"colour": "red"})
    with pytest.raises(skill_templates.TemplateError, match=r"unknown field\(s\) \['--'\]"):
        skill_templates.render(tpl, {"--": "x"})


def test_firewall_description_needs_exactly_its_fields():
    tpl = _tpl("inline", skill_templates.FIREWALL_DESC)
    full = dict.fromkeys(skill_templates.FIREWALL_FIELDS, "x")
    with pytest.raises(skill_templates.TemplateError, match=r"missing field\(s\) \['review'\]"):
        skill_templates.render(tpl, {k: v for k, v in full.items() if k != "review"})
    with pytest.raises(skill_templates.TemplateError, match=r"unknown field\(s\) \['extra'\]"):
        skill_templates.render(tpl, {**full, "extra": "y"})


def test_templates_whose_skill_is_missing_are_not_loaded():
    class _EmptyLibrary:
        skills: dict = {}

        def code_block_after(self, doc, locator):
            raise AssertionError("no skill document, no lookup")

    assert list(skill_templates.load_templates(_EmptyLibrary())) == ["firewall_rule_description"]
