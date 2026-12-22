# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Pure ML-KEM grades (P768, P512) and strict HelloRetryRequest evidence."""

import pytest

from pqc_posture_mcp import cert_strength, gap, migration_planner, standards, zt_graph
from pqc_posture_mcp.lint import GRADE_RANK, lint_config
from pqc_posture_mcp.tls_probe import GROUPS, HRR_RANDOM, grade_from, parse_server_response


def _hello(*, hrr=True, group="X25519MLKEM768", extra=b"", drop_last=False, version=b"\x03\x04"):
    exts = b"\x00\x2b\x00\x02" + version
    if group is not None:
        exts += b"\x00\x33\x00\x02" + GROUPS[group].to_bytes(2, "big")
    exts += extra
    random = HRR_RANDOM if hrr else b"\x01" * 32
    body = b"\x03\x03" + random + b"\x00" + b"\x13\x02" + b"\x00" + len(exts).to_bytes(2, "big") + exts
    msg = b"\x02" + len(body).to_bytes(3, "big") + body
    return msg[:-1] if drop_last else msg


# --------------------------------------------------------------------- HRR evidence
def test_well_formed_hrr_is_evidence():
    ok, detail, group, cipher = parse_server_response(22, _hello())
    assert ok and detail == "hello_retry_request"
    assert group == GROUPS["X25519MLKEM768"] and cipher == 0x1302


def test_plain_server_hello_is_not_evidence_for_empty_key_share():
    ok, detail, group, _ = parse_server_response(22, _hello(hrr=False))
    assert not ok and detail == "server_hello_without_hello_retry_request" and group is None


def test_hrr_without_selected_group_is_not_evidence():
    ok, detail, group, _ = parse_server_response(22, _hello(group=None))
    assert not ok and detail == "hello_retry_request_without_selected_group" and group is None


@pytest.mark.parametrize("payload,expected", [
    (_hello(drop_last=True), "malformed handshake length"),
    (_hello(extra=b"\x00\x2b\x00\x02\x03\x04"), "malformed ServerHello: duplicate extension"),
    (_hello(extra=b"\x00\x33\x00\x00"), "malformed ServerHello: duplicate extension"),
])
def test_malformed_hrr_is_rejected(payload, expected):
    ok, detail, group, _ = parse_server_response(22, payload)
    assert not ok and detail == expected and group is None


def test_extension_length_must_match_body():
    msg = bytearray(_hello())
    # Body layout: version(2) random(32) sid_len(1) cipher(2) comp(1) ext_len(2).
    ext_len_at = 4 + 2 + 32 + 1 + 2 + 1
    msg[ext_len_at + 1] += 1
    ok, detail, _, _ = parse_server_response(22, bytes(msg))
    assert not ok and detail == "malformed extensions length"


def test_tls12_answer_is_not_evidence():
    ok, detail, _, _ = parse_server_response(22, _hello(version=b"\x03\x03"))
    assert not ok and detail == "server did not negotiate TLS 1.3"


# --------------------------------------------------------------------- grades
def test_pure_mlkem_groups_are_not_graded_as_hybrid():
    assert grade_from(["X25519MLKEM768"]) == "H768"
    assert grade_from(["MLKEM768"]) == "P768"
    assert grade_from(["MLKEM512"]) == "P512"


def test_grade_scale_order_is_consistent():
    order = list(standards.GRADE_LEGEND)
    assert order == ["S", "H1024", "H768", "P768", "HX", "P512", "CPSK", "C", "FAIL", "UNVERIFIED"]
    assert sorted(GRADE_RANK, key=GRADE_RANK.get) == order
    for g in order:
        assert g in standards.GRADE_MEANING
        assert g in migration_planner.HNDL_EXPOSURE


@pytest.mark.parametrize("grade", ["P768", "P512"])
def test_pure_grades_have_math_engine_weights(grade):
    assert grade in cert_strength._KEM_AXIS and grade in cert_strength._HEDGE_AXIS
    assert cert_strength._HEDGE_AXIS[grade] == cert_strength._HEDGE_AXIS["S"]  # no classical hedge
    assert grade in cert_strength._KEM_WIRE_BYTES
    assert grade in zt_graph.PQC_LEVEL


@pytest.mark.parametrize("grade", ["P768", "P512"])
@pytest.mark.parametrize("service", ["tls", "postgres"])
def test_pure_grades_have_a_next_step_toward_hybrid(service, grade):
    nl = standards.NEXT_LEVEL[(service, grade)]
    assert nl["next_grade"] in ("H768", "H1024") and nl["fix_steps"]
    for step in nl["fix_steps"]:
        assert step["fact"] in {f["id"] for f in standards.FACTS}


@pytest.mark.parametrize("grade", ["P768", "P512"])
def test_pure_grades_do_not_meet_transition_tls_profile(grade):
    assert gap.meets("T", "tls", grade) is False
    assert gap.meets("T", "tls", "H768") is True


# --------------------------------------------------------------------- lint
@pytest.mark.parametrize("groups,expected", [
    ("MLKEM768", "P768"),
    ("MLKEM512", "P512"),
    ("X25519MLKEM768:MLKEM768", "H768"),
])
def test_lint_grades_pure_mlkem(groups, expected):
    out = lint_config("openssl", f"MinProtocol = TLSv1.3\nGroups = {groups}\n", profile="T")
    assert out["grade"] == expected


def test_gap_summary_flags_pure_mlkem_below_profile():
    rows = [gap.with_gap({"host": "10.0.0.5", "port": 443, "service": "tls", "grade": "P768",
                          "accepted_groups": ["MLKEM768"], "errors": []})]
    summ = gap.gap_summary(rows)
    assert any(n["grade"] == "P768" for n in summ["needs_attention"])
    assert any(o["rule"].startswith("Pure ML-KEM") for o in summ["fix_order"])
    assert "pure ML-KEM" in gap._bottom_line(rows, "T")
