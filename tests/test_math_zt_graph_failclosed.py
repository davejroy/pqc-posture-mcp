# Copyright 2026 Tyrvant Technologies LLC / The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Fail-closed input handling and property tests for the Zero-Trust graph engine."""

from __future__ import annotations

import itertools
import random
import time

import pytest

from pqc_posture_mcp import zt_graph as z

NODES = [{"id": "internet", "zone": "internet"}, {"id": "mgmt", "zone": "management"}]
FLOW = [{"src": "internet", "dst": "mgmt", "pqc_grade": "C", "aal": "AAL1"}]


@pytest.mark.parametrize("kw", [
    {"untrusted_sources": ["Internet"]},
    {"sensitive_targets": ["MGMT"]},
    {"untrusted_sources": []},
    {"sensitive_targets": []},
])
def test_unknown_or_empty_endpoint_lists_fail_closed(kw: dict) -> None:
    with pytest.raises(z.TopologyError):
        z.analyze_topology(FLOW, nodes=NODES, **kw)
    with pytest.raises(z.TopologyError):
        z.optimize_segmentation(FLOW, nodes=NODES, **kw)


@pytest.mark.parametrize("flow", [
    {"src": "internet", "dst": "mgmt", "sensitivity": "nan"},
    {"src": "internet", "dst": "mgmt", "sensitivity": "inf"},
    {"src": "internet", "dst": "mgmt", "sensitivity": -1},
    {"src": "internet", "dst": "mgmt", "sensitivity": "extreme"},
    {"src": "internet", "dst": "mgmt", "compromise_prob": "nan"},
    {"src": "internet", "dst": "mgmt", "compromise_prob": 1.5},
    {"src": "internet", "dst": "mgmt", "port": "https"},
    {"src": "internet", "dst": "mgmt", "port": 70000},
])
def test_bad_numbers_raise_topology_error(flow: dict) -> None:
    with pytest.raises(z.TopologyError):
        z.optimize_segmentation([flow], nodes=NODES)


def test_labels_and_port_forms_accepted() -> None:
    flows = [
        {"src": "internet", "dst": "mgmt", "sensitivity": "high", "port": "443/tcp"},
        {"src": "internet", "dst": "mgmt", "sensitivity": "critical", "port": "80,443"},
        {"src": "internet", "dst": "mgmt", "sensitivity": "low", "port": "8000-8100"},
    ]
    res = z.optimize_segmentation(flows, nodes=NODES)
    assert res["isolated"] is False
    assert res["gomory_hu_tree"][0]["min_cut_capacity"] == pytest.approx(6 + 10 + 1)
    with pytest.raises(z.TopologyError):
        z.analyze_topology(FLOW, nodes=[{"zone": "x"}])


def test_parallel_low_sensitivity_edges_are_not_isolated() -> None:
    par = [{"src": "internet", "dst": "mgmt", "sensitivity": 0.001} for _ in range(1100)]
    res = z.optimize_segmentation(par, nodes=NODES)
    assert res["isolated"] is False
    assert res["minimum_pep_cut_count"] == 1100


def test_source_autodetection_consistent_for_agents_zone() -> None:
    nodes = [{"id": "bot", "zone": "agents"}, {"id": "db", "zone": "database"}]
    flows = [{"src": "x", "dst": "bot"}, {"src": "bot", "dst": "db"}]
    a = z.analyze_topology(flows, nodes=nodes)
    s = z.optimize_segmentation(flows, nodes=nodes)
    assert a["sources_analyzed"] == s["sources"] == ["bot"]
    assert a["endpoint_selection"]["sources"] == "auto_zone_role"


def test_source_equal_target_rejected_for_segmentation() -> None:
    with pytest.raises(z.TopologyError):
        z.optimize_segmentation(FLOW, nodes=NODES, untrusted_sources=["mgmt"], sensitive_targets=["mgmt"])


def _reach(adj: dict[str, set[str]], s: str) -> set[str]:
    seen, stack = {s}, [s]
    while stack:
        u = stack.pop()
        for v in adj.get(u, ()):
            if v not in seen:
                seen.add(v)
                stack.append(v)
    return seen


def test_walk_weakest_link_matches_bruteforce_and_bounds_simple_paths() -> None:
    rng = random.Random(7)  # noqa: S311 - deterministic test fixture RNG
    grades = ["C", "HX", "H768", "S"]
    for _ in range(150):
        names = [f"n{i}" for i in range(rng.randint(3, 6))]
        flows = []
        for _ in range(rng.randint(3, 10)):
            a, b = rng.sample(names, 2)
            flows.append({"src": a, "dst": b, "pqc_grade": rng.choice(grades)})
        s, t = flows[0]["src"], flows[-1]["dst"]
        if s == t:
            continue
        res = z.analyze_topology(flows, untrusted_sources=[s], sensitive_targets=[t])
        adj: dict[str, set[str]] = {}
        for f in flows:
            adj.setdefault(f["src"], set()).add(f["dst"])
        if t not in _reach(adj, s):
            assert res["reachable_attack_paths"] == []
            continue
        lvl = z.PQC_LEVEL
        walk = min(lvl[f["pqc_grade"]] for f in flows if f["src"] in _reach(adj, s) and t in _reach(adj, f["dst"]))
        # brute-force simple paths
        simple = 99
        stack = [(s, [s], 99)]
        while stack:
            u, path, m = stack.pop()
            for f in flows:
                if f["src"] == u and f["dst"] not in path:
                    mm = min(m, lvl[f["pqc_grade"]])
                    if f["dst"] == t:
                        simple = min(simple, mm)
                    else:
                        stack.append((f["dst"], path + [f["dst"]], mm))
        got = z.PQC_LEVEL[res["reachable_attack_paths"][0]["weakest_pqc_grade"]]
        assert got == walk
        assert got <= simple  # conservative: never reports a stronger floor than any simple path


def test_pep_cut_is_minimum_cardinality_bruteforce() -> None:
    rng = random.Random(11)  # noqa: S311 - deterministic test fixture RNG
    for _ in range(60):
        names = [f"n{i}" for i in range(5)]
        flows = []
        for _ in range(rng.randint(3, 8)):
            a, b = rng.sample(names, 2)
            flows.append({"src": a, "dst": b, "pqc_grade": rng.choice(["C", "S"])})
        src, tgt = flows[0]["src"], flows[-1]["dst"]
        if src == tgt:
            continue
        res = z.optimize_segmentation(flows, untrusted_sources=[src], sensitive_targets=[tgt])
        best = None
        for k in range(len(flows) + 1):
            for cut in itertools.combinations(range(len(flows)), k):
                adj: dict[str, set[str]] = {}
                for i, f in enumerate(flows):
                    if i not in cut:
                        adj.setdefault(f["src"], set()).add(f["dst"])
                if tgt not in _reach(adj, src):
                    best = k
                    break
            if best is not None:
                break
        assert res["minimum_pep_cut_count"] == best
        assert res["isolated"] == (best == 0)


def test_large_topology_is_bounded() -> None:
    rng = random.Random(3)  # noqa: S311 - deterministic test fixture RNG
    fl = [{"src": f"n{rng.randrange(500)}", "dst": f"n{rng.randrange(500)}", "sensitivity": rng.random() * 10 + 0.1}
          for _ in range(5000)]
    fl = [f for f in fl if f["src"] != f["dst"]]
    t0 = time.monotonic()
    res = z.analyze_topology(fl, untrusted_sources=[f"n{i}" for i in range(100)],
                             sensitive_targets=[f"n{i}" for i in range(400, 500)])
    assert time.monotonic() - t0 < 20
    assert len(res["violations"]) <= z.MAX_VIOLATIONS_RETURNED
    assert res["violation_count"] == len(res["violations"]) + res["violations_truncated"]
