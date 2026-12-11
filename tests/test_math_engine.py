# Copyright 2026 Tyrvant Technologies LLC / The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Comprehensive tests for Phase 2 & Phase 3 mathematical engines, enterprise security, and MCP tools."""

from __future__ import annotations

import json
import time
from pathlib import Path

import pytest
from fastmcp import Client

from pqc_mcp_common.audit import AuditMiddleware, verify_audit_chain
from pqc_mcp_common.brand import COLORS, DEFAULT_BRAND, brand_metadata
from pqc_mcp_common.http_guard import HttpGuardMiddleware, _CountMinSketch, _GcraStore, _SprayEDetector
from pqc_posture_mcp import cbom, cert_strength, cmvp, drift, fw_verify, migration_planner, scheduler, zt_graph
from pqc_posture_mcp.server import create_server as create_posture
from pqc_posture_mcp.store import Store
from pqc_skills_mcp.server import create_server as create_skills


# ---------------------------------------------------------------------------
# Phase 2: Scheduler, GCRA/CMS/E-detector, Product Lattice, CBOM Diversity, Audit Chain
# ---------------------------------------------------------------------------

def test_gittins_scheduler_prioritizes_fast_hosts_and_preserves_order():
    targets = [
        {"host": "192.0.2.10", "port": 443, "protocol": "tls"},
        {"host": "192.0.2.11", "port": 22, "protocol": "ssh"},
        {"host": "192.0.2.12", "port": 443, "protocol": "tls"},
    ]
    history = [
        {"target": "192.0.2.10:443", "elapsed_ms": 3500, "grade": "FAIL"},
        {"target": "192.0.2.11:22", "elapsed_ms": 40, "grade": "H768"},
        {"target": "192.0.2.12:443", "elapsed_ms": 120, "grade": "H1024"},
    ]
    plan = scheduler.plan_probe_order(targets, history=history, timeout_s=4.0)
    # Fast SSH host (index 1) schedules first; slow failing TLS host (index 0) schedules last
    assert plan[0].index == 1
    assert plan[-1].index == 0

    results, telem = scheduler.run_scheduled_batch(
        targets,
        lambda t: {"host": t["host"], "grade": "H1024", "errors": []},
        history=history,
    )
    assert [r["host"] for r in results] == ["192.0.2.10", "192.0.2.11", "192.0.2.12"]
    assert telem["scheduler"] == "learning-augmented-gittins-srpt"
    assert telem["scheduled_order"][0] == 1


def test_aimd_governor_backs_off_on_timeouts():
    gov = scheduler.AimdConcurrencyGovernor(initial=4, minimum=1, maximum=8)
    gov.acquire("10.0.0.0/24")
    gov.release("10.0.0.0/24", timed_out=True)
    assert gov.limit_for("10.0.0.0/24") == 2
    gov.acquire("10.0.0.0/24")
    gov.release("10.0.0.0/24", timed_out=False)
    gov.acquire("10.0.0.0/24")
    gov.release("10.0.0.0/24", timed_out=False)
    assert gov.limit_for("10.0.0.0/24") == 3


def test_gcra_and_cms_and_spray_edetector():
    now = time.monotonic()
    gcra = _GcraStore(limit=3, window_s=10.0, max_keys=16)
    assert not gcra.is_limited("k1", now)
    assert not gcra.record("k1", now)
    assert not gcra.record("k1", now)
    assert gcra.record("k1", now)      # 3rd failure hits limit=3
    assert gcra.is_limited("k1", now)  # 4th request is blocked (429)
    assert not gcra.is_limited("k1", now + 11.0)

    cms = _CountMinSketch(width=128, depth=4)
    for _ in range(5):
        cms.add("ip:10.0.0.1", now)
    assert cms.estimate("ip:10.0.0.1", now) >= 5

    ed = _SprayEDetector(p0=0.05, alpha=0.01)
    assert not ed.alarmed("ip:bad")
    for _ in range(10):
        ed.update("ip:bad", failed=True)
    assert ed.alarmed("ip:bad")


async def test_http_guard_adds_owasp_security_headers():
    sent: list[dict] = []

    async def dummy_app(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    mw = HttpGuardMiddleware(dummy_app)

    async def send(msg):
        sent.append(msg)

    await mw({"type": "http", "query_string": b"", "headers": [], "client": ("127.0.0.1", 12345)}, None, send)
    start_hdrs = {k.lower(): v for k, v in sent[0]["headers"]}
    assert start_hdrs[b"x-content-type-options"] == b"nosniff"
    assert start_hdrs[b"x-frame-options"] == b"DENY"
    assert start_hdrs[b"cache-control"] == b"no-store"


def test_product_lattice_catches_slh_dsa_cnsa2_regression():
    v_mldsa = cert_strength.posture_from_probe("S", cert_label="mldsa-87", aes256=True)
    v_slh = cert_strength.posture_from_probe("S", cert_label="slh-dsa", aes256=True)
    cmp = cert_strength.compare_posture(v_mldsa, v_slh)
    assert cmp["relation"] == "strict_regression"
    assert "cnsa2_compliant" in cmp["regressed_axes"]

    # Hybrid H1024 -> pure S is a Pareto trade-off (drops classical_hedge, gains cnsa2_compliant)
    v_h1024 = cert_strength.posture_from_probe("H1024", cert_label="mldsa-87", aes256=True)
    cmp2 = cert_strength.compare_posture(v_h1024, v_mldsa)
    assert cmp2["relation"] == "pareto_tradeoff"
    assert "cnsa2_compliant" in cmp2["improved_axes"]
    assert "classical_hedge" in cmp2["regressed_axes"]


def test_cbom_combiner_dependencies_and_assumption_diversity():
    assets = [
        {"id": "a1", "name": "Edge TLS", "asset_type": "protocol", "protocol": "tls",
         "algorithms": ["SecP384r1MLKEM1024"], "grade": "H1024"},
        {"id": "a2", "name": "Core TLS", "asset_type": "protocol", "protocol": "tls",
         "algorithms": ["ML-KEM-1024"], "grade": "S"},
    ]
    bom = cbom.build_bom(assets, "tyrvant-test")
    ok, detail = cbom.validate_bom(bom)
    assert ok is not False, detail
    deps = {d["ref"]: d["dependsOn"] for d in bom.get("dependencies", [])}
    assert "crypto/algorithm/secp384r1mlkem1024" in deps
    assert "crypto/algorithm/ml-kem-1024" in deps["crypto/algorithm/secp384r1mlkem1024"]
    assert "crypto/algorithm/ecdh-p384" in deps["crypto/algorithm/secp384r1mlkem1024"]

    div = cbom.assumption_diversity(assets)
    assert div["post_quantum"]["families"]["module-lwe"] == 2
    assert div["post_quantum"]["hhi"] == 1.0
    assert div["warnings"]  # warns of single PQ assumption family


def test_merkle_hash_chained_audit_log_detects_tampering(tmp_path: Path):
    log_file = tmp_path / "audit.jsonl"
    mw = AuditMiddleware(path=str(log_file))
    mw._write({"ts": "2026-12-11T00:00:00Z", "event": "tool_call", "tool": "pqc_probe_tls", "outcome": "ok"}, 20)
    mw._write({"ts": "2026-12-11T00:00:01Z", "event": "tool_call", "tool": "pqc_cbom_export", "outcome": "ok"}, 20)
    ok, count, _ = verify_audit_chain(log_file)
    assert ok and count == 2

    # Tamper with entry 1 and verify chain breaks
    lines = log_file.read_text(encoding="utf-8").splitlines()
    rec0 = json.loads(lines[0])
    rec0["tool"] = "pqc_tampered"
    lines[0] = json.dumps(rec0)
    log_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
    ok2, _, detail2 = verify_audit_chain(log_file)
    assert not ok2 and "tampered" in detail2


def test_cmvp_redirect_pinning_blocks_offsite_redirects():
    handler = cmvp._PinnedRedirectHandler()
    with pytest.raises(cmvp.CmvpError, match="refused redirect"):
        handler.redirect_request(None, None, 302, "Found", {}, "https://evil.example/fake")


def test_tyrvant_brand_and_palette():
    meta = brand_metadata()
    assert meta["name"] == DEFAULT_BRAND == "Tyrvant Technologies"
    assert COLORS["navy"] == "#0B1F3A"
    assert COLORS["gold"] == "#C9A227"


# ---------------------------------------------------------------------------
# Phase 3: Zero-Trust Topology, Gomory-Hu Min-Cut, Firewall Verifier, Mosca Planner, Drift
# ---------------------------------------------------------------------------

def test_zt_topology_semiring_catches_control_plane_and_aal_weakest_link():
    nodes = [
        {"id": "internet", "zone": "internet", "role": "external"},
        {"id": "proxy", "zone": "dmz", "role": "workload"},
        {"id": "jump", "zone": "servers", "role": "workload"},
        {"id": "fw-admin", "zone": "management", "role": "admin", "target_aal": "AAL3", "target_pqc": "H1024"},
    ]
    flows = [
        {"src": "internet", "dst": "proxy", "pqc_grade": "H768", "aal": "AAL2", "sensitivity": 5},
        {"src": "proxy", "dst": "jump", "pqc_grade": "C", "aal": "AAL1", "sensitivity": 8},
        {"src": "jump", "dst": "fw-admin", "pqc_grade": "S", "aal": "AAL3", "sensitivity": 10},
    ]
    res = zt_graph.analyze_topology(flows, nodes=nodes)
    assert res["reachable_attack_paths"]
    path0 = res["reachable_attack_paths"][0]
    assert path0["weakest_pqc_grade"] == "C"
    assert path0["weakest_aal"] == "AAL1"
    rules = {v["rule"] for v in res["violations"]}
    assert {"ZT-CTRL-01", "ZT-AAL-01", "ZT-PQC-01"} <= rules


def test_zt_gomory_hu_and_optimal_pep_min_cut():
    nodes = [
        {"id": "internet", "zone": "internet"},
        {"id": "edge-gw", "zone": "dmz"},
        {"id": "app-1", "zone": "servers"},
        {"id": "app-2", "zone": "servers"},
        {"id": "db-core", "zone": "crown-jewel"},
    ]
    flows = [
        {"src": "internet", "dst": "edge-gw", "pqc_grade": "H768", "aal": "AAL2", "sensitivity": 10},
        {"src": "edge-gw", "dst": "app-1", "pqc_grade": "C", "aal": "AAL1", "sensitivity": 5},
        {"src": "edge-gw", "dst": "app-2", "pqc_grade": "C", "aal": "AAL1", "sensitivity": 5},
        {"src": "app-1", "dst": "db-core", "pqc_grade": "H1024", "aal": "AAL2", "sensitivity": 9},
        {"src": "app-2", "dst": "db-core", "pqc_grade": "H1024", "aal": "AAL2", "sensitivity": 9},
    ]
    res = zt_graph.optimize_segmentation(flows, nodes=nodes, untrusted_sources=["internet"], sensitive_targets=["db-core"])
    assert len(res["gomory_hu_tree"]) == len(nodes) - 1
    # Single chokepoint edge internet -> edge-gw cuts all paths with 1 PEP!
    assert res["minimum_pep_cut_count"] == 1
    assert res["optimal_pep_placements"][0]["src"] == "internet"
    assert res["optimal_pep_placements"][0]["dst"] == "edge-gw"


def test_firewall_verifier_proves_shadowed_contradiction_and_any_any():
    rules = [
        {"id": "R1", "action": "allow", "src": "10.0.0.0/16", "dst": "10.1.0.0/16", "proto": "tcp", "port": "443"},
        {"id": "R2", "action": "deny", "src": "10.0.1.5/32", "dst": "10.1.2.10/32", "proto": "tcp", "port": "443"},
        {"id": "R3", "action": "allow", "src": "any", "dst": "any", "proto": "tcp", "port": "any"},
        {"id": "R4", "action": "deny", "src": "any", "dst": "any", "proto": "any", "port": "any"},
    ]
    res = fw_verify.verify_firewall_rules(
        rules,
        authorized_flows=[{"src": "10.0.1.5/32", "dst": "10.1.2.10/32", "proto": "tcp", "port": "443"}],
    )
    assert res["verdict"] == "fail"
    assert "R2" in res["shadowed_rule_ids"]
    kinds = {f["kind"] for f in res["findings"]}
    assert "shadowed_contradiction" in kinds
    assert "any_any_allow" in kinds


def test_migration_planner_respects_dag_budget_and_submodular_coverage():
    assets = [
        {"id": "openssl-35", "grade": "C", "effort_hours": 4, "impact": 2, "shelf_life_years": 5},
        {"id": "traefik-edge", "grade": "C", "effort_hours": 6, "impact": 15, "shelf_life_years": 10,
         "depends_on": ["openssl-35"], "covers": ["svc-a", "svc-b", "svc-c"]},
        {"id": "legacy-app", "grade": "C", "effort_hours": 20, "impact": 5, "shelf_life_years": 2},
        {"id": "openssh-core", "grade": "H768", "effort_hours": 8, "impact": 10, "blocked": True},
    ]
    plan = migration_planner.plan_migration(assets, budget_hours=12.0)
    ids = [s["id"] for s in plan["schedule"]]
    assert ids == ["openssl-35", "traefik-edge"]
    assert plan["total_effort_hours"] == 10.0
    assert any(d["id"] == "openssh-core" and d["reason"] == "ecosystem_blocked" for d in plan["deferred"])


def test_drift_edetector_catches_partial_fleet_vip_downgrade():
    # Simulate 30 probes behind an 6-node VIP where 1 node quietly downgraded to classical C (5/30 = 16.7%)
    stream = [{"grade": "H1024", "at": f"2026-12-11T00:{i:02d}:00Z"} for i in range(30)]
    for bad_idx in (3, 9, 15, 21, 27):
        stream[bad_idx]["grade"] = "C"
    res = drift.evaluate_drift_stream(stream, min_grade="H768", p0=0.02, alpha=0.01)
    assert res["status"] == "alarm"
    assert res["max_e_wealth"] >= 100.0
    assert res["anytime_valid_p_value"] <= 0.01

    # Purely compliant stream stays normal
    clean = [{"grade": "H1024"} for _ in range(30)]
    res_ok = drift.evaluate_drift_stream(clean, min_grade="H768", p0=0.02, alpha=0.01)
    assert res_ok["status"] == "normal"


async def test_all_new_math_mcp_tools_and_graph_skills_search(tmp_path: Path):
    srv = create_posture(store=Store(tmp_path / "store"))
    async with Client(srv) as c:
        names = {t.name for t in await c.list_tools()}
        expected = {
            "zt_analyze_topology", "zt_optimize_segmentation", "zt_verify_firewall_rules",
            "pqc_plan_migration", "pqc_drift_watch", "pqc_cbom_diversity", "pqc_compare_posture",
            "pqc_probe_ike", "pqc_inspect_certs", "pqc_cmvp_lookup", "pqc_evidence_pack",
        }
        assert expected <= names
        r = await c.call_tool("pqc_compare_posture", {
            "previous_grade": "S", "current_grade": "S",
            "previous_cert": "mldsa-87", "current_cert": "slh-dsa",
        })
        assert r.data["relation"] == "strict_regression"
        assert r.data["mtu_budget_current"]["exceeds_1500_mtu_client_hello"] is True

    skills = create_skills()
    async with Client(skills) as sc:
        r = await sc.call_tool("skills_search", {"query": "egress firewall agent SC-7"})
        assert r.data["retrieval"] == "bm25+ppr+rrf"
        assert r.data["count"] > 0
        assert "graph_links" in r.data["results"][0]


def test_sp800_227_combiner_ig_ds_cmvp_transition_and_mtu_budget():
    from pqc_posture_mcp import cmvp, codescan, standards

    # 1. MTU budget flags >1500 B ClientHello and >TCP IW10 server flight for ML-KEM-1024 + ML-DSA-87
    mtu = cert_strength.estimate_mtu_budget("H1024", "mldsa-87", chain_depth=2)
    assert mtu["exceeds_1500_mtu_client_hello"] is True
    assert mtu["exceeds_tcp_iw10_server_flight"] is True
    assert len(mtu["warnings"]) >= 2

    # 2. SP 800-227 naive combiner & X25519MLKEM768 IG D.S caveat detected in source scan
    scan = codescan.scan_files([{
        "path": "app/kex.py",
        "content": (
            "GROUP = 'X25519MLKEM768'\n"
            "key = hkdf(mlkem_ss + ecdh_ss)\n"
        ),
    }])
    rule_ids = {f["rule"] for f in scan.findings}
    assert "pqc-naive-combiner" in rule_ids
    assert "pqc-x25519-fips-caveat" in rule_ids

    # 3. CMVP check surfaces Active FIPS 140-3 transition note and facts register carries SP 800-227 / IG D.S
    c = cmvp.check_certificate(5586)
    assert c["fips_transition_status"] == "ACTIVE_FIPS_140_3"
    fact_ids = {f["id"] for f in standards.FACTS}
    assert {"nist-sp800-227", "fips140-3-ig-ds", "fips140-2-historical-2026"} <= fact_ids
