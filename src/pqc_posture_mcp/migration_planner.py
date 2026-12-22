# Copyright 2026 Tyrvant Technologies LLC / The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Stochastic Mosca HNDL Risk & Budgeted, Dependency-Ordered PQC Migration Planner.

Mathematical foundations:
1. **Stochastic Mosca's Inequality (X + Y > Z):**
   Mosca's notation: X = how long the data must stay confidential (shelf-life), Y = how long the
   migration takes, Z = time until a cryptographically relevant quantum computer (CRQC). With Z
   random, Z ~ Weibull(k, lambda) measured from the model origin year 2026 (default calibrated to
   GRI 2025 + Gidney 2025 <1M qubits + Google Quantum AI Mar 2026 <500k qubits, giving ~38%
   cumulative CRQC probability by 2036). Evaluated in ``current_year`` (offset o = current_year -
   2026 >= 0) and conditioned on no CRQC having arrived yet:
       P(HNDL_i) = P(Z < o + X_i + Y_i | Z > o) = 1 - exp(-[((o + X_i + Y_i)/lambda)^k - (o/lambda)^k])
   Expected HNDL exposure for an asset carrying impact W_i under PQC grade g_i:
       Risk_i = exposure_factor(g_i) * P(HNDL_i) * W_i
2. **Budgeted coverage with precedence (heuristic):**
   Upgrading a shared terminator/gateway protects every downstream flow it covers, so retired risk
   F(S) = sum_{f covered by S} Risk_f is monotone submodular (weighted coverage). Under an hour
   budget B and a prerequisite DAG, the planner runs cost-benefit greedy over dependency closures
   (with a small deadline-urgency multiplier) and keeps the better of that and the best single
   feasible closure. Guarantee: for plain budgeted coverage without precedence or urgency this
   max(greedy, best-single) rule is the Khuller-Moss-Naor variant with ratio (1 - 1/sqrt(e))
   ~ 0.39; with precedence constraints and the urgency weighting there is NO approximation
   guarantee - it is a deterministic heuristic. For instances with at most EXACT_ENUMERATION_MAX
   eligible assets the planner also enumerates every precedence-closed subset and returns a
   provably optimal (risk-retired) selection.

Pure Python, deterministic, zero external dependencies.

Scholarly References (see docs/MATHEMATICAL-FOUNDATIONS.md Sec. 4):
  - Mosca (2018), IEEE Security & Privacy 16(5):38-41, DOI:10.1109/msp.2018.3761723
  - Khuller, Moss & Naor (1999), Inf. Process. Lett. 70(1):39-45, DOI:10.1016/S0020-0190(99)00031-9
  - Sviridenko (2004), Oper. Res. Lett. 32(1):41-43, DOI:10.1016/S0167-6377(03)00062-2
  - Gidney (2025), arXiv:2505.15917; Babbush, Gidney et al. (2026), arXiv:2603.28846.
"""

from __future__ import annotations

import datetime
import math
from typing import Any

# Residual HNDL exposure factor by current PQC grade (0.0 = fully protected, 1.0 = fully exposed)
HNDL_EXPOSURE: dict[str, float] = {
    "S": 0.0,
    "H1024": 0.0,
    "H768": 0.05,    # NIST Cat 3 (safe against HNDL; small CNSA 2.0 policy gap)
    "P768": 0.05,    # pure ML-KEM-768: NIST Cat 3 PQ, no classical hedge
    "HX": 0.15,      # non-NIST PQ (sntrup761)
    "P512": 0.10,    # pure ML-KEM-512: NIST Cat 1, below the transition baseline
    "CPSK": 0.25,    # depends on out-of-band PSK secrecy
    "C": 1.0,        # classical only: 100% HNDL exposed
    "FAIL": 0.65,    # unknown/ungraded risk weight
    "UNVERIFIED": 0.65,  # PQ advertised but not confirmed: scored like FAIL (fail-closed)
}

# Default CRQC arrival Weibull(k=2.4, scale=13.5 yrs from WEIBULL_ORIGIN_YEAR):
# P(Z <= 10 yrs) = 1 - exp(-(10/13.5)^2.4) = 38.5% (center of GRI 2025 28-49% range)
DEFAULT_WEIBULL_K = 2.4
DEFAULT_WEIBULL_SCALE_YRS = 13.5
WEIBULL_ORIGIN_YEAR = 2026

MAX_ITEMS = 500
MAX_COVERS_PER_ASSET = 1000
MAX_TOTAL_COVERS = 50_000
MAX_DEPS_PER_ASSET = 200
EXACT_ENUMERATION_MAX = 15
MAX_YEARS = 100.0
MAX_EFFORT_HOURS = 1_000_000.0
MAX_IMPACT = 1_000_000.0
_RISK_SCALE = 10_000  # risks are rounded to 1e-4 and summed as exact integers


class PlannerError(ValueError):
    pass


def _num(value: Any, what: str, *, lo: float, hi: float) -> float:
    if isinstance(value, bool):
        raise PlannerError(f"{what} must be a number (got {value!r})")
    try:
        x = float(value)
    except (TypeError, ValueError) as exc:
        raise PlannerError(f"{what} must be a number (got {value!r})") from exc
    if not math.isfinite(x):
        raise PlannerError(f"{what} must be finite (got {value!r})")
    if not lo <= x <= hi:
        raise PlannerError(f"{what} must be between {lo:g} and {hi:g} (got {value!r})")
    return x


def mosca_probability(
    migration_years: float,
    shelf_life_years: float,
    *,
    weibull_k: float = DEFAULT_WEIBULL_K,
    weibull_scale_years: float = DEFAULT_WEIBULL_SCALE_YRS,
    years_since_origin: float = 0.0,
) -> float:
    """P(Z < o + X + Y | Z > o) under a Weibull CRQC arrival model (o = years since the model origin).

    X (shelf-life) and Y (migration time) enter only through their sum, so argument order does not
    change the value.
    """
    horizon = max(0.0, float(migration_years) + float(shelf_life_years))
    if horizon <= 0.0:
        return 0.0
    scale = max(float(weibull_scale_years), 0.5)
    o = max(0.0, float(years_since_origin))
    hazard = ((o + horizon) / scale) ** weibull_k - (o / scale) ** weibull_k
    return round(1.0 - math.exp(-hazard), 4)


def _topo_order(ids: list[str], deps_map: dict[str, list[str]]) -> list[str]:
    """Kahn topological order (prerequisites first); raises PlannerError on a cycle."""
    indeg = {a: len(deps_map[a]) for a in ids}
    children: dict[str, list[str]] = {a: [] for a in ids}
    for a in ids:
        for d in deps_map[a]:
            children[d].append(a)
    ready = [a for a in ids if indeg[a] == 0]
    order: list[str] = []
    while ready:
        u = ready.pop(0)
        order.append(u)
        for c in children[u]:
            indeg[c] -= 1
            if indeg[c] == 0:
                ready.append(c)
    if len(order) != len(ids):
        stuck = sorted(a for a in ids if indeg[a] > 0)
        raise PlannerError(f"dependency cycle involving '{stuck[0]}'")
    return order


def _dependency_closure(
    item_id: str,
    deps_map: dict[str, list[str]],
    selected: set[str],
) -> list[str]:
    """Topological order (DFS post-order) of unselected prerequisites + item_id itself."""
    order: list[str] = []
    visited: set[str] = set()
    stack: list[tuple[str, int]] = [(item_id, 0)]
    on_stack: set[str] = {item_id}
    if item_id in selected:
        return []
    while stack:
        u, i = stack[-1]
        deps = deps_map.get(u, [])
        if i < len(deps):
            stack[-1] = (u, i + 1)
            p = deps[i]
            if p in selected or p in visited or p not in deps_map:
                continue
            if p in on_stack:
                raise PlannerError(f"dependency cycle involving '{p}'")
            stack.append((p, 0))
            on_stack.add(p)
        else:
            stack.pop()
            on_stack.discard(u)
            visited.add(u)
            order.append(u)
    return order


def plan_migration(
    assets: list[dict[str, Any]],
    *,
    budget_hours: float | None = None,
    weibull_k: float = DEFAULT_WEIBULL_K,
    weibull_scale_years: float = DEFAULT_WEIBULL_SCALE_YRS,
    deadline_year: int = 2030,
    current_year: int | None = None,
) -> dict[str, Any]:
    """Compute a budget-aware, dependency-ordered PQC migration plan (heuristic; exact for small n).

    Each asset dict supports:
      - ``id`` (str): unique identifier (or ``host:port`` / ``name``); duplicates are rejected
      - ``grade`` (str): S | H1024 | H768 | P768 | HX | P512 | CPSK | C | FAIL | UNVERIFIED
      - ``effort_hours`` (float, default 8.0): engineering hours to upgrade (0.5 .. 1e6)
      - ``migration_years`` (float, default 1.0): Mosca Y, time to migrate (0 .. 100)
      - ``shelf_life_years`` (float, default 7.0): Mosca X, confidentiality lifetime (0 .. 100)
      - ``impact`` / ``value`` (float, default 10.0): business / sensitivity weight (0.1 .. 1e6)
      - ``covers`` (list[str], optional): downstream flow/asset IDs protected when this asset upgrades
      - ``depends_on`` (list[str], optional): prerequisite asset IDs (must exist) that upgrade first
      - ``blocked`` (bool, optional): True if ecosystem-blocked (e.g. OpenSSH H768)
    """
    if not isinstance(assets, list) or not assets:
        raise PlannerError("assets must be a non-empty list")
    if len(assets) > MAX_ITEMS:
        raise PlannerError(f"at most {MAX_ITEMS} assets per migration plan")
    weibull_k = _num(weibull_k, "weibull_k", lo=0.1, hi=20.0)
    weibull_scale_years = _num(weibull_scale_years, "weibull_scale_years", lo=0.5, hi=1000.0)
    if current_year is None:
        current_year = datetime.date.today().year
    current_year = int(_num(current_year, "current_year", lo=2000, hi=2200))
    deadline_year = int(_num(deadline_year, "deadline_year", lo=2000, hi=2200))
    if budget_hours is not None:
        budget_hours = _num(budget_hours, "budget_hours", lo=0.0, hi=1e9)
    offset = max(0.0, float(current_year - WEIBULL_ORIGIN_YEAR))

    items: dict[str, dict[str, Any]] = {}
    deps_map: dict[str, list[str]] = {}
    flow_risk: dict[str, float] = {}
    covers_map: dict[str, set[str]] = {}
    total_covers = 0

    for i, raw in enumerate(assets):
        if not isinstance(raw, dict):
            raise PlannerError(f"assets[{i}] must be an object")
        aid = str(raw.get("id") or raw.get("name") or raw.get("host") or f"asset-{i+1}")[:120]
        if aid in items:
            raise PlannerError(f"duplicate asset id '{aid}' (assets[{i}]); asset ids must be unique")
        grade = str(raw.get("grade") or "C").upper()
        effort = max(0.5, _num(raw.get("effort_hours", 8.0), f"assets[{i}].effort_hours", lo=0.0, hi=MAX_EFFORT_HOURS))
        x_yrs = _num(raw.get("migration_years", 1.0), f"assets[{i}].migration_years", lo=0.0, hi=MAX_YEARS)
        y_yrs = _num(raw.get("shelf_life_years", 7.0), f"assets[{i}].shelf_life_years", lo=0.0, hi=MAX_YEARS)
        impact_raw = raw.get("impact", raw.get("value", 10.0))
        impact = max(0.1, _num(impact_raw, f"assets[{i}].impact", lo=0.0, hi=MAX_IMPACT))
        blocked = bool(raw.get("blocked", False))
        p_hndl = mosca_probability(x_yrs, y_yrs, weibull_k=weibull_k, weibull_scale_years=weibull_scale_years,
                                   years_since_origin=offset)
        exposure = HNDL_EXPOSURE.get(grade, 0.5)
        own_risk = round(exposure * p_hndl * impact, 4)
        slack_yrs = round((deadline_year - current_year) - x_yrs, 2)

        items[aid] = {
            "id": aid,
            "grade": grade,
            "effort_hours": effort,
            "migration_years": x_yrs,
            "shelf_life_years": y_yrs,
            "impact": impact,
            "mosca_probability": p_hndl,
            "own_risk": own_risk,
            "deadline_slack_years": slack_yrs,
            "blocked": blocked,
        }
        raw_deps = raw.get("depends_on") or []
        raw_cov = raw.get("covers") or []
        if not isinstance(raw_deps, (list, tuple)) or not isinstance(raw_cov, (list, tuple)):
            raise PlannerError(f"assets[{i}].depends_on and .covers must be lists of ids")
        if len(raw_deps) > MAX_DEPS_PER_ASSET or len(raw_cov) > MAX_COVERS_PER_ASSET:
            raise PlannerError(f"assets[{i}]: at most {MAX_DEPS_PER_ASSET} depends_on and {MAX_COVERS_PER_ASSET} covers entries")
        total_covers += len(raw_cov)
        if total_covers > MAX_TOTAL_COVERS:
            raise PlannerError(f"at most {MAX_TOTAL_COVERS} covers entries per plan")
        deps_map[aid] = list(dict.fromkeys(str(d)[:120] for d in raw_deps))
        covers_map[aid] = {aid} | {str(c)[:120] for c in raw_cov}
        flow_risk[aid] = own_risk

    for aid, deps in deps_map.items():
        unknown = [d for d in deps if d not in items]
        if unknown:
            raise PlannerError(f"asset '{aid}' depends_on unknown asset id(s): {', '.join(unknown[:10])}")
        if aid in deps:
            raise PlannerError(f"dependency cycle involving '{aid}'")
    topo = _topo_order(list(items), deps_map)

    # Any covered downstream ID not explicitly listed gets a default flow risk of 5.0 * P(HNDL | X+Y=8)
    default_down = round(mosca_probability(1.0, 7.0, weibull_k=weibull_k, weibull_scale_years=weibull_scale_years,
                                           years_since_origin=offset) * 5.0, 4)
    for cov in covers_map.values():
        for f in cov:
            flow_risk.setdefault(f, default_down)
    risk_int = {f: int(round(r * _RISK_SCALE)) for f, r in flow_risk.items()}

    total_risk = round(sum(risk_int.values()) / _RISK_SCALE, 4)
    max_budget = float(budget_hours) if budget_hours is not None else math.inf

    # Ancestor closures as bitsets (index in topological order), computed once: O(n^2 / wordsize).
    pos = {a: k for k, a in enumerate(topo)}
    anc: dict[str, int] = {}
    for a in topo:
        m = 1 << pos[a]
        for d in deps_map[a]:
            m |= anc[d]
        anc[a] = m
    blocked_mask = 0
    for a, it in items.items():
        if it["blocked"]:
            blocked_mask |= 1 << pos[a]

    def _members(mask: int) -> list[str]:
        return [topo[k] for k in range(len(topo)) if mask >> k & 1]

    candidates = [aid for aid, it in items.items() if not it["blocked"] and (it["own_risk"] > 0 or len(covers_map[aid]) > 1)]
    feasible = [a for a in candidates if not anc[a] & blocked_mask]
    closure_flows: dict[str, set[str]] = {}
    for a in feasible:
        fl: set[str] = set()
        for c in _members(anc[a]):
            fl |= covers_map[c]
        closure_flows[a] = fl

    def _build_schedule(order_ids: list[str]) -> tuple[list[dict[str, Any]], set[str], set[str], float, float]:
        sel: set[str] = set()
        cov_f: set[str] = set()
        sched: list[dict[str, Any]] = []
        hours = 0.0
        for cid in order_ids:
            if cid in sel:
                continue
            it = items[cid]
            new_f = covers_map[cid] - cov_f
            step_gain = round(sum(risk_int[f] for f in new_f) / _RISK_SCALE, 4)
            sel.add(cid)
            cov_f |= covers_map[cid]
            hours += it["effort_hours"]
            sched.append({
                "step": len(sched) + 1,
                "id": cid,
                "grade": it["grade"],
                "effort_hours": it["effort_hours"],
                "cumulative_hours": round(hours, 2),
                "marginal_risk_retired": step_gain,
                "risk_per_hour": round(step_gain / it["effort_hours"], 4),
                "mosca_probability": it["mosca_probability"],
                "deadline_slack_years": it["deadline_slack_years"],
                "flows_protected": sorted(new_f),
                "depends_on": deps_map[cid],
            })
        return sched, sel, cov_f, hours, round(sum(risk_int[f] for f in cov_f) / _RISK_SCALE, 4)

    # 1. Cost-benefit greedy over dependency closures with incrementally maintained bundle cost,
    #    marginal gain and urgency counters: O(n^2 + n * covers) instead of recomputing closures.
    desc: dict[str, list[str]] = {a: [] for a in items}
    for a in feasible:
        for c in _members(anc[a]):
            desc[c].append(a)
    cost = {a: sum(items[c]["effort_hours"] for c in _members(anc[a])) for a in feasible}
    late0 = {a: sum(1 for c in _members(anc[a]) if items[c]["deadline_slack_years"] <= 0) for a in feasible}
    late1 = {a: sum(1 for c in _members(anc[a]) if items[c]["deadline_slack_years"] <= 1.0) for a in feasible}
    gain = {a: sum(risk_int[f] for f in closure_flows[a]) for a in feasible}
    who_covers: dict[str, list[str]] = {}
    for a in feasible:
        for f in closure_flows[a]:
            who_covers.setdefault(f, []).append(a)

    selected: set[str] = set()
    covered_flows: set[str] = set()
    spent_hours = 0.0
    greedy_order: list[str] = []
    while True:
        best: tuple[float, str] | None = None
        for aid in feasible:
            if aid in selected:
                continue
            if spent_hours + cost[aid] > max_budget + 1e-9 or gain[aid] <= 0:
                continue
            urgency = 1.25 if late0[aid] else (1.1 if late1[aid] else 1.0)
            ratio = (gain[aid] / _RISK_SCALE * urgency) / max(cost[aid], 0.5)
            if best is None or ratio > best[0]:
                best = (ratio, aid)
        if best is None:
            break
        bundle = _dependency_closure(best[1], deps_map, selected)
        for cid in bundle:
            selected.add(cid)
            greedy_order.append(cid)
            it = items[cid]
            spent_hours += it["effort_hours"]
            for d in desc[cid]:
                cost[d] -= it["effort_hours"]
                if it["deadline_slack_years"] <= 0:
                    late0[d] -= 1
                if it["deadline_slack_years"] <= 1.0:
                    late1[d] -= 1
            for f in covers_map[cid] - covered_flows:
                covered_flows.add(f)
                for a in who_covers.get(f, ()):
                    gain[a] -= risk_int[f]

    schedule, selected, covered_flows, spent_hours, retired_risk = _build_schedule(greedy_order)

    # 2. Best single feasible dependency closure within budget (Khuller-Moss-Naor safeguard against a
    # tiny high-density item crowding out a large high-impact upgrade).
    best_single: tuple[int, list[str]] | None = None
    for aid in feasible:
        full_cost = sum(items[c]["effort_hours"] for c in _members(anc[aid]))
        if full_cost > max_budget + 1e-9:
            continue
        g = sum(risk_int[f] for f in closure_flows[aid])
        if best_single is None or g > best_single[0]:
            best_single = (g, _dependency_closure(aid, deps_map, set()))

    chosen_strategy = "density_greedy"
    if best_single is not None and best_single[0] / _RISK_SCALE > retired_risk + 1e-9:
        schedule, selected, covered_flows, spent_hours, retired_risk = _build_schedule(best_single[1])
        chosen_strategy = "best_single_closure"

    # 3. Exact optimum for small instances: enumerate precedence-closed subsets of non-blocked items.
    optimality = "heuristic_no_guarantee"
    eligible = [a for a in topo if not anc[a] & blocked_mask]
    if len(eligible) <= EXACT_ENUMERATION_MAX:
        best_exact: tuple[int, float, list[str]] | None = None
        epos = {a: k for k, a in enumerate(eligible)}
        dep_bits = {a: sum(1 << epos[d] for d in deps_map[a]) for a in eligible}
        for mask in range(1 << len(eligible)):
            members = [a for a in eligible if mask >> epos[a] & 1]
            if any(dep_bits[a] & ~mask for a in members):
                continue
            hrs = sum(items[a]["effort_hours"] for a in members)
            if hrs > max_budget + 1e-9:
                continue
            fl = set()
            for a in members:
                fl |= covers_map[a]
            g = sum(risk_int[f] for f in fl)
            if best_exact is None or g > best_exact[0] or (g == best_exact[0] and hrs < best_exact[1]):
                best_exact = (g, hrs, members)
        if best_exact is not None and best_exact[0] / _RISK_SCALE > retired_risk + 1e-9:
            best_members = set(best_exact[2])
            schedule, selected, covered_flows, spent_hours, retired_risk = _build_schedule(
                [a for a in topo if a in best_members])
            chosen_strategy = "exact_enumeration"
            optimality = "exact_optimum (heuristic result was suboptimal)"
        else:
            optimality = "exact_optimum (verified by enumeration)"

    pct_retired = round(100.0 * retired_risk / total_risk, 1) if total_risk > 0 else 100.0
    deferred = [
        {"id": aid, "grade": items[aid]["grade"], "reason": "ecosystem_blocked" if items[aid]["blocked"] else (
            "blocked_prerequisite" if anc[aid] & blocked_mask else "budget_or_zero_gain"),
         "own_risk": items[aid]["own_risk"], "effort_hours": items[aid]["effort_hours"]}
        for aid in items if aid not in selected and (items[aid]["own_risk"] > 0 or items[aid]["blocked"])
    ]
    return {
        "total_hndl_risk": total_risk,
        "retired_hndl_risk": retired_risk,
        "risk_retired_percent": pct_retired,
        "total_effort_hours": round(spent_hours, 2),
        "budget_hours": budget_hours,
        "deadline_year": deadline_year,
        "current_year": current_year,
        "selection_strategy": chosen_strategy,
        "optimality": optimality,
        "scheduled_count": len(schedule),
        "schedule": schedule,
        "deferred": deferred,
        "math_methods": [
            f"Stochastic Mosca P(Z < o + X + Y | Z > o), Weibull(k={weibull_k}, scale={weibull_scale_years}y, origin "
            f"{WEIBULL_ORIGIN_YEAR}, o={offset:g}y)",
            "Cost-benefit greedy over dependency closures + best single closure (heuristic; Khuller-Moss-Naor "
            "(1-1/sqrt(e)) bound applies only without precedence/urgency)",
            f"Exhaustive enumeration of precedence-closed subsets when <= {EXACT_ENUMERATION_MAX} eligible assets",
        ],
    }
