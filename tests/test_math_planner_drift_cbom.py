# Copyright 2026 Tyrvant Technologies LLC / The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Regression and property tests: CNSA lattice axis, CBOM diversity, migration planner, drift."""

from __future__ import annotations

import itertools
import random
import time

import pytest

from pqc_posture_mcp import cbom, cert_strength as cs, drift, migration_planner as mp


# --- CNSA 2.0 posture axis (fail closed) -----------------------------------------------------

@pytest.mark.parametrize("label", ["md5-or-sha1", "unparsed", "unknown", "p384-typo", "rsa-1024", "slh-dsa", "mldsa-65"])
def test_cnsa_strict_requires_identified_mldsa87(label: str) -> None:
    assert cs.posture_from_probe("S", cert_label=label, aes256=True).cnsa2_compliant < 2


def test_cnsa_strict_requires_aes256_true() -> None:
    assert cs.posture_from_probe("S", cert_label="mldsa-87", aes256=True).cnsa2_compliant == 2
    assert cs.posture_from_probe("S", cert_label="mldsa-87", aes256=False).cnsa2_compliant < 2
    assert cs.posture_from_probe("S", cert_label="mldsa-87", aes256=None).cnsa2_compliant < 2
    prev = cs.posture_from_probe("S", cert_label="mldsa-87", aes256=True)
    cur = cs.posture_from_probe("S", cert_label="md5-or-sha1", aes256=True)
    assert cs.compare_posture(prev, cur)["relation"] == "strict_regression"


# --- CBOM assumption diversity -----------------------------------------------------------------

def test_sntrup_hybrid_keeps_pq_family() -> None:
    d = cbom.assumption_diversity([{"algorithms": ["sntrup761x25519-sha512"]}])
    assert d["post_quantum"]["families"] == {"ntru-prime": 1}
    assert d["asymmetric"]["families"] == {"ecdlp": 1, "ntru-prime": 1}


def test_lowercase_and_unlisted_pq_names_classified() -> None:
    d = cbom.assumption_diversity([{"algorithms": ["ml-kem-768", "HQC-256", "SLH-DSA-SHAKE-256s", "ML-KEM-1024"]}])
    assert d["post_quantum"]["families"] == {"code-based": 1, "hash-based": 1, "module-lwe": 2}
    assert d["post_quantum"]["hhi"] < cbom.HHI_MONOCULTURE_THRESHOLD
    assert not d["warnings"]
    mono = cbom.assumption_diversity([{"algorithms": ["ML-KEM-1024", "X25519MLKEM768"]}])
    assert mono["post_quantum"]["hhi"] == 1.0 and mono["warnings"]
    assert cbom.assumption_diversity([{"algorithms": ["Classic-McEliece-6688128", "weird-alg"]}])["unclassified_algorithms"] == ["weird-alg"]


# --- Migration planner -------------------------------------------------------------------------

@pytest.mark.parametrize("assets", [
    [{"id": "a"}, {"id": "a"}],
    [{"id": "a", "depends_on": ["ghost"]}],
    [{"id": "a", "impact": "inf"}],
    [{"id": "a", "impact": float("nan")}],
    [{"id": "a", "migration_years": 1e300}],
    [{"id": "a", "shelf_life_years": -3}],
    [{"id": "a", "depends_on": ["b"]}, {"id": "b", "depends_on": ["a"]}],
    [{"id": "a", "depends_on": "b"}],
])
def test_planner_rejects_bad_inputs(assets: list) -> None:
    with pytest.raises(mp.PlannerError):
        mp.plan_migration(assets, current_year=2026)


def test_planner_value_alias_and_mosca_symmetry_and_current_year() -> None:
    p = mp.plan_migration([{"id": "a", "value": 50}], current_year=2026)
    assert p["total_hndl_risk"] == pytest.approx(1.0 * mp.mosca_probability(1, 7) * 50, abs=1e-3)
    assert mp.mosca_probability(2, 5) == mp.mosca_probability(5, 2)
    # Later planning year (no CRQC yet) raises the conditional hazard for an increasing-hazard Weibull
    assert mp.mosca_probability(1, 7, years_since_origin=4) > mp.mosca_probability(1, 7)
    later = mp.plan_migration([{"id": "a"}], current_year=2030)
    assert later["total_hndl_risk"] > mp.plan_migration([{"id": "a"}], current_year=2026)["total_hndl_risk"]


def test_planner_chain_of_500_is_fast() -> None:
    chain = [{"id": f"c{i}", "grade": "C", "effort_hours": 1 + i % 3, "depends_on": [f"c{i - 1}"] if i else []} for i in range(500)]
    t0 = time.monotonic()
    plan = mp.plan_migration(chain, budget_hours=400, current_year=2026)
    assert time.monotonic() - t0 < 10
    ids = [s["id"] for s in plan["schedule"]]
    assert ids == [f"c{i}" for i in range(len(ids))]  # precedence respected


def _brute_optimum(assets: list[dict], budget: float) -> float:
    plan0 = mp.plan_migration(assets, budget_hours=None, current_year=2026)
    risk = {}
    # flow risks: own risk per asset id plus default downstream risk for covered ids
    default_down = round(mp.mosca_probability(1.0, 7.0) * 5.0, 4)
    for a in assets:
        exp = mp.HNDL_EXPOSURE.get(a["grade"], 0.5)
        risk[a["id"]] = round(exp * mp.mosca_probability(a["migration_years"], a["shelf_life_years"]) * a["impact"], 4)
    for a in assets:
        for c in a["covers"]:
            risk.setdefault(c, default_down)
    assert plan0["total_hndl_risk"] == pytest.approx(sum(risk.values()), abs=1e-3)
    best = 0.0
    ok = [a for a in assets if not a["blocked"]]
    for k in range(len(ok) + 1):
        for combo in itertools.combinations(ok, k):
            ids = {a["id"] for a in combo}
            if any(d not in ids for a in combo for d in a["depends_on"]):
                continue
            if sum(a["effort_hours"] for a in combo) > budget + 1e-9:
                continue
            cov = set()
            for a in combo:
                cov |= {a["id"], *a["covers"]}
            best = max(best, sum(risk[f] for f in cov))
    return best


def test_planner_small_instances_are_optimal_bruteforce() -> None:
    rng = random.Random(9)  # noqa: S311 - deterministic test fixture RNG
    for _ in range(40):
        n = rng.randint(2, 8)
        assets = []
        for i in range(n):
            deps = [f"a{j}" for j in rng.sample(range(i), min(i, rng.randint(0, 2)))] if i else []
            assets.append({"id": f"a{i}", "grade": rng.choice(["C", "HX", "H768", "S"]), "effort_hours": rng.choice([1, 3, 8, 20]),
                           "impact": rng.choice([1, 10, 50]), "shelf_life_years": rng.choice([2, 7, 15]),
                           "migration_years": rng.choice([0.5, 1, 4]), "depends_on": deps,
                           "covers": [f"f{rng.randrange(6)}" for _ in range(rng.randint(0, 2))], "blocked": rng.random() < 0.1})
        budget = rng.choice([5, 12, 30])
        plan = mp.plan_migration(assets, budget_hours=budget, current_year=2026)
        assert plan["optimality"].startswith("exact_optimum")
        assert plan["total_effort_hours"] <= budget + 1e-9
        assert plan["retired_hndl_risk"] == pytest.approx(_brute_optimum(assets, budget), abs=2e-3)


# --- Drift -------------------------------------------------------------------------------------

def test_drift_probe_errors_are_not_downgrades() -> None:
    res = drift.evaluate_drift_stream([{}, {"grade": "FAIL"}, {"grade": "S", "error": "timeout"}, {"grade": "BOGUS"}] * 5)
    assert res["status"] == "normal"
    assert res["non_compliant_count"] == 0
    assert res["probe_error_count"] == 15 and res["unrecognized_grade_count"] == 5
    assert res["max_e_wealth"] == 1.0


def test_drift_parameter_bounds_and_timestamp_key() -> None:
    for kw in ({"alpha": 0.3}, {"alpha": float("nan")}, {"p0": 0.0005}, {"min_grade": "FAIL"}):
        with pytest.raises(ValueError):
            drift.evaluate_drift_stream([{"grade": "S"}], **kw)
    assert drift.evaluate_drift_stream([{"grade": "S"}], min_grade="h768")["min_grade"] == "H768"
    r = drift.evaluate_drift_stream([{"grade": "C", "timestamp": "2026-01-01"}] * 5)
    assert r["status"] == "alarm" and r["first_alarm_at"] == "2026-01-01"
    assert "not a per-run false-alarm probability" in r["alpha_semantics"].lower()


async def test_plan_migration_from_store_disambiguates_shared_location(tmp_path):
    from fastmcp import Client, FastMCP
    from pqc_posture_mcp.store import Store
    from pqc_posture_mcp.tools_math import register

    st = Store(tmp_path / "cbom.db")
    st.upsert_asset({"name": "TLS-1.3", "location": "192.0.2.10:443", "algorithm": "x25519", "grade": "C"})
    st.upsert_asset({"name": "X509-Leaf", "location": "192.0.2.10:443", "algorithm": "RSA-2048", "grade": "C"})
    mcp = FastMCP("test-math")
    register(mcp, st)
    async with Client(mcp) as c:
        res = await c.call_tool("pqc_plan_migration", {"budget_hours": 24.0})
    data = res.data if hasattr(res, "data") else res
    assert data["scheduled_count"] == 2
    assert len({a["id"] for a in data["schedule"]}) == 2
