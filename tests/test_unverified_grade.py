# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""D-41: an advertised-but-unverified post-quantum key exchange is graded UNVERIFIED (not FAIL).

UNVERIFIED keeps grade_status "unverified", is displayed as its own grade, and is ranked, scored and
gated exactly like FAIL (level 0, never meets a profile): fail-closed everywhere.
"""

from __future__ import annotations

import pytest

from pqc_posture_mcp import cert_strength, cnsa_score, drift, gap, lint, migration_planner, ssh_probe, tls_probe, zt_graph
from pqc_posture_mcp import standards as st
from pqc_posture_mcp.store import _better_grade, _grade_worse


# --------------------------------------------------------------------------- emission
@pytest.mark.parametrize("kex,adv", [
    (["mlkem768x25519-sha256", "curve25519-sha256"], "H768"),
    (["sntrup761x25519-sha512@openssh.com"], "HX"),
    (["mlkem1024nistp384-sha384"], "H1024"),
])
def test_ssh_advertised_pq_without_negotiation_is_unverified(kex, adv):
    grade, advertised = ssh_probe._grade_from_names(kex, negotiated=None)
    assert grade == "UNVERIFIED" and advertised == adv
    assert ssh_probe.grade_status_for(kex, negotiated=None) == "unverified"


def test_ssh_verified_grades_are_unchanged():
    # Classical-only advertisement stays C (upper bound); a negotiated KEX earns its real grade.
    assert ssh_probe._grade_from_names(["curve25519-sha256"], negotiated=None) == ("C", "C")
    assert ssh_probe._grade_from_names(["mlkem768x25519-sha256"], negotiated="mlkem768x25519-sha256")[0] == "H768"


def _fake_group(classical_ok: bool):
    def fake_probe_group(host, port, group, **kwargs):
        from pqc_posture_mcp.tls_probe import GroupResult, group_needs_openssl35
        if group_needs_openssl35(group):
            return GroupResult(group, False, "PQ groups untestable", verification="untestable", advertised=True)
        if classical_ok:
            return GroupResult(group, True, "ok", "TLS_AES_256_GCM_SHA384",
                               advertised=True, verification="handshake_completed", evidence={})
        return GroupResult(group, False, "alert: handshake_failure", verification="rejected")
    return fake_probe_group


def test_tls_untestable_pq_is_unverified(monkeypatch):
    monkeypatch.setattr(tls_probe, "probe_group", _fake_group(True))
    out = tls_probe.probe_tls("127.0.0.1", 443, groups=["X25519MLKEM768", "x25519"], timeout=1)
    assert out.grade == "UNVERIFIED"
    assert out.grade_status == "unverified" and out.classical_grade == "C" and out.pq_testable is False


def test_tls_verified_fail_stays_fail():
    from conftest import free_port
    r = tls_probe.probe_tls("127.0.0.1", free_port(), timeout=1)
    assert r.grade == "FAIL" and r.grade_status == "verified"


# --------------------------------------------------------------------------- ranking (fail-closed)
def test_rank_maps_treat_unverified_like_fail():
    assert lint.GRADE_RANK["UNVERIFIED"] == lint.GRADE_RANK["FAIL"] == max(lint.GRADE_RANK.values())
    assert ssh_probe.GRADE_RANK["UNVERIFIED"] == ssh_probe.GRADE_RANK["FAIL"]
    assert zt_graph.PQC_LEVEL["UNVERIFIED"] == zt_graph.PQC_LEVEL["FAIL"] == 0
    assert cert_strength._KEM_AXIS["UNVERIFIED"] == 0 and cert_strength._HEDGE_AXIS["UNVERIFIED"] == 0
    assert migration_planner.HNDL_EXPOSURE["UNVERIFIED"] == migration_planner.HNDL_EXPOSURE["FAIL"]
    assert st.NO_VERDICT_GRADES == {"FAIL", "UNVERIFIED"}
    # Displayed separately: its own legend entry, last on the scale.
    assert list(st.GRADE_LEGEND)[-1] == "UNVERIFIED" and "UNVERIFIED" in st.GRADE_MEANING
    assert st.GRADE_LEGEND["UNVERIFIED"]["level"] != st.GRADE_LEGEND["FAIL"]["level"]


def test_store_never_treats_unverified_as_better():
    assert _grade_worse("UNVERIFIED", "H768")
    assert _better_grade("UNVERIFIED", "C") == "C"


def test_posture_vector_is_level_zero():
    v = cert_strength.posture_from_probe("UNVERIFIED", cert_label="p-384", aes256=True)
    f = cert_strength.posture_from_probe("FAIL", cert_label="p-384", aes256=True)
    assert v.kem_level == f.kem_level == 0 and v.classical_hedge == f.classical_hedge == 0


def test_weakest_link_is_level_zero():
    flows = [{"src": "a", "dst": "b", "pqc_grade": "H1024"}, {"src": "b", "dst": "c", "pqc_grade": "UNVERIFIED"}]
    out = zt_graph.analyze_topology(flows, untrusted_sources=["a"], sensitive_targets=["c"])
    path = next(p for p in out["reachable_attack_paths"] if p["target"] == "c")
    assert path["weakest_pqc_grade"] == zt_graph.PQC_FROM_LEVEL[0]


# --------------------------------------------------------------------------- gates and scoring
def test_gap_never_meets_and_has_its_own_reason():
    g = gap.build_gap({"grade": "UNVERIFIED", "protocol": "ssh", "errors": ["post-quantum key exchange advertised"]})
    assert g["meets_profile_S"] is None and g["meets_profile_T"] is None
    assert g["fail_reason"] == "pq_unverified" and g["error_code"] == "PQC-E401"
    assert "not verified" in g["gap_to_T"]
    summ = gap.gap_summary([{"host": "h", "port": 22, "protocol": "ssh", "grade": "UNVERIFIED", "errors": []}])
    assert summ["fail_breakdown"]["pq_unverified"]["count"] == 1
    assert any("UNVERIFIED" in o["rule"] for o in summ["fix_order"])
    assert not any("Fix first" in o["action"] for o in summ["fix_order"])


def test_report_shows_unverified_separately():
    rs = [{"host": "h1", "port": 443, "protocol": "tls", "grade": "UNVERIFIED", "errors": []},
          {"host": "h2", "port": 443, "protocol": "tls", "grade": "H768", "accepted_groups": ["X25519MLKEM768"]}]
    md = gap.render_report(rs, profile="T", run_at="2026-12-17")["markdown"]
    assert "**UNVERIFIED**" in md and "1 UNVERIFIED" in md
    assert "1 of 2 meet profile T" in md


def test_drift_gate_counts_unverified_as_non_compliant():
    obs = [{"grade": "UNVERIFIED"}] * 3
    res = drift.evaluate_drift_stream(obs, min_grade="C")
    fails = drift.evaluate_drift_stream([{"grade": "FAIL"}] * 3, min_grade="C")
    assert res["probe_error_count"] == fails["probe_error_count"] == 3
    assert res["max_e_wealth"] == fails["max_e_wealth"] == 1.0


def test_cnsa_score_deducts_like_fail():
    u = cnsa_score.score_posture(cbom_assets=[{"name": "x", "grade": "UNVERIFIED"}])
    f = cnsa_score.score_posture(cbom_assets=[{"name": "x", "grade": "FAIL"}])
    clean = cnsa_score.score_posture(cbom_assets=[{"name": "x", "grade": "S"}])
    assert u["score"] == f["score"] < clean["score"]
