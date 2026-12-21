# Copyright 2026 Tyrvant Technologies LLC / The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Adversarial PhD red-team regression tests challenging every mathematical & security claim.

Each test encodes a concrete adversarial counterexample (Kerckhoffs-principle attacks,
formal-verification soundness traps, semiring cycle poisoning, knapsack counterexamples,
and supermartingale vs CUSUM distinctions) and proves the implementation handles it exactly.
"""

from __future__ import annotations

import json
import secrets
from pathlib import Path

from pqc_mcp_common import audit, http_guard
from pqc_posture_mcp import drift, fw_verify, migration_planner, zt_graph


def test_drift_distinguishes_true_supermartingale_from_page_edetector():
    """Red-team Finding #1: A resetting CUSUM is NOT a supermartingale; Ville's p-value must
    come from the non-resetting e-process, and Page's e-detector must restart BEFORE multiplying."""
    # Compliant stream: Page e-detector must decay below 1.0 on compliant observations (never pinned at 1.0)
    clean = [{"grade": "S"} for _ in range(5)]
    res_clean = drift.evaluate_drift_stream(clean, min_grade="H768", p0=0.02, alpha=0.01)
    assert res_clean["current_e_wealth"] < 1.0
    assert res_clean["e_process_current"] < res_clean["current_e_wealth"]
    assert res_clean["anytime_valid_p_value"] == 1.0

    # Long clean prefix (80 compliant) followed by a sudden 4-probe outage:
    # Page e-detector catches the change-point immediately; non-resetting e-process stays conservative.
    stream = [{"grade": "S"} for _ in range(80)] + [{"grade": "C"} for _ in range(4)]
    res = drift.evaluate_drift_stream(stream, min_grade="H768", p0=0.02, alpha=0.01)
    assert res["status"] == "alarm"
    assert res["max_e_wealth"] >= 100.0
    assert res["e_process_max"] < res["max_e_wealth"]
    # Anytime-valid p-value is strictly bounded by 1 / e_process_max (not the resetting CUSUM)
    assert res["anytime_valid_p_value"] == round(min(1.0, 1.0 / max(1.0, res["e_process_max"])), 6)


def test_firewall_verifier_catches_partial_deny_split_allow_and_fake_default_deny():
    """Red-team Finding #2: Catch partial-subnet denies inside an authorized flow, accept
    multi-rule allow unions, and reject port-restricted fake default-deny rules."""
    # 2A: Narrow DENY inside a broader ALLOW must report partial_deny (NOT compliant!)
    rules_partial = [
        {"id": "R1", "action": "deny", "src": "10.0.0.5/32", "dst": "10.1.0.0/24", "proto": "tcp", "port": "443"},
        {"id": "R2", "action": "allow", "src": "10.0.0.0/24", "dst": "10.1.0.0/24", "proto": "tcp", "port": "443"},
        {"id": "R3", "action": "deny", "src": "any", "dst": "any", "proto": "tcp", "port": "80"},  # FAKE default-deny!
    ]
    res = fw_verify.verify_firewall_rules(
        rules_partial,
        authorized_flows=[{"src": "10.0.0.0/24", "dst": "10.1.0.0/24", "proto": "tcp", "port": "443"}],
    )
    assert res["proof_exact"] is True
    assert res["has_explicit_default_deny"] is False  # R3 only denied tcp/80!
    assert res["flow_register_checks"][0]["verdict"] == "partial_deny"
    assert res["flow_register_checks"][0]["compliant"] is False

    # 2B: Two adjacent /25 allows covering a /24 authorized flow must verify as compliant!
    rules_union = [
        {"id": "U1", "action": "allow", "src": "10.0.0.0/25", "dst": "10.1.0.0/24", "proto": "tcp", "port": "443"},
        {"id": "U2", "action": "allow", "src": "10.0.0.128/25", "dst": "10.1.0.0/24", "proto": "tcp", "port": "443"},
        {"id": "U3", "action": "deny", "src": "any", "dst": "any", "proto": "any", "port": "any"},
    ]
    res2 = fw_verify.verify_firewall_rules(
        rules_union,
        authorized_flows=[{"src": "10.0.0.0/24", "dst": "10.1.0.0/24", "proto": "tcp", "port": "443"}],
    )
    assert res2["has_explicit_default_deny"] is True
    assert res2["flow_register_checks"][0]["verdict"] == "allow"
    assert res2["flow_register_checks"][0]["compliant"] is True


def test_zt_graph_immune_to_side_cycle_poisoning_and_pep_tiebreak_sign():
    """Red-team Finding #3: weakest-link exposure uses documented walk semantics (a side-cycle that
    returns to the route IS reported, flagged as a walk), dead ends that cannot reach the target are
    not, and minimum-cardinality PEP placement must strictly prefer cutting weaker PQC edges."""
    # 3A: Side-cycle A --(C)--> B --(S)--> A: the best honest path stays S, while the conservative
    # walk-semantics weakest link reports the C edge and marks the witness as a walk.
    nodes = [
        {"id": "src", "zone": "user"},
        {"id": "A", "zone": "app"},
        {"id": "B", "zone": "side"},
        {"id": "tgt", "zone": "database", "target_pqc": "S"},
    ]
    flows = [
        {"src": "src", "dst": "A", "pqc_grade": "S", "aal": "AAL3"},
        {"src": "A", "dst": "tgt", "pqc_grade": "S", "aal": "AAL3"},
        {"src": "A", "dst": "B", "pqc_grade": "C", "aal": "AAL1"},
        {"src": "B", "dst": "A", "pqc_grade": "S", "aal": "AAL3"},
    ]
    res = zt_graph.analyze_topology(flows, nodes=nodes, untrusted_sources=["src"], sensitive_targets=["tgt"])
    path = res["reachable_attack_paths"][0]
    assert path["weakest_pqc_grade"] == "C"
    assert path["best_path_pqc_grade"] == "S"
    assert [v["rule"] for v in res["violations"]] == ["ZT-PQC-01"]
    assert res["violations"][0]["weakest_path_is_walk"] is True
    # A true dead end (B cannot reach tgt) never poisons the verdict.
    dead_end = [f for f in flows if not (f["src"] == "B" and f["dst"] == "A")]
    res_dead = zt_graph.analyze_topology(dead_end, nodes=nodes, untrusted_sources=["src"], sensitive_targets=["tgt"])
    assert res_dead["reachable_attack_paths"][0]["weakest_pqc_grade"] == "S"
    assert res_dead["violation_count"] == 0

    # 3B: Two sequential edges src --(S)--> mid --(C)--> tgt: both have cardinality 1;
    # min-cut MUST pick the weak (C) edge mid -> tgt, NOT the already-strong (S) edge!
    seg = zt_graph.optimize_segmentation(
        [
            {"src": "src", "dst": "mid", "pqc_grade": "S", "aal": "AAL3"},
            {"src": "mid", "dst": "tgt", "pqc_grade": "C", "aal": "AAL1"},
        ],
        untrusted_sources=["src"],
        sensitive_targets=["tgt"],
    )
    assert seg["minimum_pep_cut_count"] == 1
    assert seg["optimal_pep_placements"][0]["src"] == "mid"
    assert seg["optimal_pep_placements"][0]["dst"] == "tgt"


def test_migration_planner_defeats_adversarial_knapsack_counterexample():
    """Red-team Finding #4: Khuller-Moss-Naor safeguard beats pure density greedy when a tiny
    high-density asset would otherwise crowd out a massive high-impact upgrade."""
    assets = [
        {"id": "tiny-decoy", "grade": "C", "effort_hours": 1.0, "impact": 2.0, "shelf_life_years": 10.0},
        {"id": "crown-pki", "grade": "C", "effort_hours": 100.0, "impact": 199.0, "shelf_life_years": 10.0},
    ]
    plan = migration_planner.plan_migration(assets, budget_hours=100.0)
    assert plan["selection_strategy"] == "best_single_closure"
    assert [s["id"] for s in plan["schedule"]] == ["crown-pki"]
    assert plan["risk_retired_percent"] > 95.0


def test_http_guard_cms_is_keyed_per_instance_and_hashes_all_auth_headers():
    """Red-team Finding #5: Two CMS instances must hash to different buckets (per-process CSPRNG
    key defeats open-source collision DoS), and dual Authorization headers cannot split buckets."""
    cms1 = http_guard._CountMinSketch()
    cms2 = http_guard._CountMinSketch()
    assert cms1._indices("ip:203.0.113.5") != cms2._indices("ip:203.0.113.5")

    scope_one = {"headers": [(b"authorization", b"Bearer a")], "client": ("127.0.0.1", 1)}
    scope_two = {"headers": [(b"authorization", b"Bearer a"), (b"authorization", b"Bearer b")], "client": ("127.0.0.1", 1)}
    assert http_guard.throttle_key(scope_one) != http_guard.throttle_key(scope_two)

    # Spray e-detector decays below 1.0 on healthy 200 responses
    det = http_guard._SprayEDetector()
    assert det.update("ip:10.0.0.1", failed=False) < 1.0


def test_audit_hmac_keyed_chain_defeats_full_chain_recomputation(tmp_path: Path):
    """Red-team Finding #6: Even if an attacker rewrites an entire local audit log with valid
    SHA-512 links from seq=1, keyed HMAC-SHA512 verification detects the forgery."""
    log_path = tmp_path / "audit.jsonl"
    key = secrets.token_bytes(32)
    mw = audit.AuditMiddleware(path=str(log_path), hmac_key=key)
    mw._write({"event": "tool_call", "tool": "pqc_probe_tls", "outcome": "ok"}, 20)
    mw._write({"event": "tool_call", "tool": "pqc_cbom_export", "outcome": "ok"}, 20)

    ok, count, _ = audit.verify_audit_chain(log_path, hmac_key=key)
    assert ok is True and count == 2

    # Attacker rewrites the entire file from scratch with a valid unkeyed SHA-512 chain
    forged = {"event": "tool_call", "tool": "benign", "outcome": "ok", "seq": 1, "prev_sha512": audit.GENESIS_SHA512}
    forged["entry_sha512"] = audit._entry_digest(forged)
    forged["entry_hmac_sha512"] = "0" * 128
    log_path.write_text(json.dumps(forged, sort_keys=True, separators=(",", ":")) + "\n", encoding="utf-8")

    # Unkeyed check would pass, but keyed HMAC-SHA512 check catches the full-file forgery!
    ok_forged, _, detail = audit.verify_audit_chain(log_path, hmac_key=key)
    assert ok_forged is False and "entry_hmac_sha512 mismatch" in detail
