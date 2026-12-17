# Copyright 2026 Tyrvant Technologies LLC / The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Zero-Trust & Post-Quantum Topology Graph Engine (Semiring Routing & Gomory-Hu Min-Cut).

Mathematical foundations:
1. **Semiring Algebraic Path Analysis** (inspired by universal-optimality / frontier-reduced
   shortest-path frameworks):
   - **Bottleneck (Widest-Trust) Semiring (max, min):** Computes exact end-to-end weakest-link
     PQC grade and NIST SP 800-63B-4 AAL ceiling across all multi-hop paths from untrusted or
     user zones to sensitive resources.
   - **Tropical (min, +) Semiring:** With edge compromise weights w(e) = -ln(p_e), computes
     maximum-probability lateral-movement attack paths from untrusted zones (Internet, IoT,
     AI-agent sandboxes) to crown jewels and control-plane management nodes (SP 800-207
     Sec. 3.4.1 req. 5).
2. **Gomory-Hu All-Pairs Minimum-Cut Tree & Optimal PEP Placement:**
   - Uses Dinic's max-flow + Gusfield's Gomory-Hu tree construction to compute exact minimum-cut
     blast-radius boundaries between EVERY pair of trust zones in one compact tree.
   - Solves minimum-weight edge-cut PEP/PQC-terminator placement: identifies the smallest set
     of chokepoint edges where deploying PQC TLS/IPsec terminators or PEPs intercepts 100% of
     paths between untrusted/user sources and sensitive destinations (OMB M-26-15 ZTPQ-NW-2).

Pure Python, deterministic, zero external dependencies.

Scholarly References (see docs/MATHEMATICAL-FOUNDATIONS.md Sec. 1-2):
  - Dijkstra (1959), Numerische Mathematik 1:269-271, DOI:10.1007/BF01386390
  - Gomory & Hu (1961), J. SIAM 9(4):551-570, DOI:10.1137/0109047
  - Gusfield (1990), SIAM J. Comput. 19(1):143-155, DOI:10.1137/0219009
  - Dinic (1970), Soviet Math. Dokl. 11:1277-1280; NIST SP 800-207 (DOI:10.6028/NIST.SP.800-207).
"""

from __future__ import annotations

import heapq
import math
from collections import deque
from dataclasses import dataclass
from typing import Any

# Ordered trust scales (higher = stronger)
PQC_LEVEL: dict[str, int] = {
    "FAIL": 0, "UNVERIFIED": 0, "NONE": 0, "PLAINTEXT": 0, "C": 1, "CPSK": 2, "HX": 3, "H768": 4, "H1024": 5, "S": 6,
}
PQC_FROM_LEVEL: dict[int, str] = {0: "NONE/FAIL/UNVERIFIED", 1: "C", 2: "CPSK", 3: "HX", 4: "H768", 5: "H1024", 6: "S"}

AAL_LEVEL: dict[str, int] = {"NONE": 0, "AAL0": 0, "AAL1": 1, "AAL2": 2, "AAL3": 3}
AAL_FROM_LEVEL: dict[int, str] = {0: "NONE", 1: "AAL1", 2: "AAL2", 3: "AAL3"}

# Default lateral compromise probabilities by PQC + AAL hygiene when caller omits explicit p_comp
_DEFAULT_COMP_PROB = {0: 0.85, 1: 0.50, 2: 0.30, 3: 0.22, 4: 0.14, 5: 0.08, 6: 0.05}

MAX_NODES = 500
MAX_EDGES = 5000


class TopologyError(ValueError):
    pass


@dataclass(frozen=True)
class FlowEdge:
    src: str
    dst: str
    pqc_grade: str
    pqc_level: int
    aal: str
    aal_level: int
    sensitivity: float      # business/HNDL exposure weight >= 1.0
    comp_prob: float        # lateral compromise probability in (0, 1]
    protocol: str = "tls"
    port: int | None = None
    pep: str | None = None


def _parse_graph(nodes: list[dict[str, Any]] | None, flows: list[dict[str, Any]]) -> tuple[dict[str, dict[str, Any]], list[FlowEdge]]:
    if not isinstance(flows, list) or not flows:
        raise TopologyError("flows must be a non-empty list of {src, dst, ...} objects")
    if len(flows) > MAX_EDGES:
        raise TopologyError(f"at most {MAX_EDGES} flows per analysis")
    node_meta: dict[str, dict[str, Any]] = {}
    for n in nodes or []:
        if not isinstance(n, dict) or not n.get("id"):
            continue
        nid = str(n["id"]).strip()[:120]
        node_meta[nid] = {
            "id": nid,
            "zone": str(n.get("zone") or "default").strip().lower()[:60],
            "role": str(n.get("role") or "workload").strip().lower()[:40],
            "target_aal": str(n.get("target_aal") or "").upper() or None,
            "target_pqc": str(n.get("target_pqc") or "").upper() or None,
        }
    edges: list[FlowEdge] = []
    for i, f in enumerate(flows):
        if not isinstance(f, dict):
            raise TopologyError(f"flow[{i}] must be an object")
        src = str(f.get("src") or f.get("source") or "").strip()[:120]
        dst = str(f.get("dst") or f.get("destination") or "").strip()[:120]
        if not src or not dst:
            raise TopologyError(f"flow[{i}] requires non-empty src and dst")
        node_meta.setdefault(src, {"id": src, "zone": "default", "role": "workload", "target_aal": None, "target_pqc": None})
        node_meta.setdefault(dst, {"id": dst, "zone": "default", "role": "workload", "target_aal": None, "target_pqc": None})
        g = str(f.get("pqc_grade") or f.get("grade") or "C").strip().upper()
        p_lvl = PQC_LEVEL.get(g, 1)
        aal = str(f.get("aal") or f.get("required_aal") or "AAL1").strip().upper()
        a_lvl = AAL_LEVEL.get(aal, 1)
        sens = float(f.get("sensitivity", 1.0))
        if sens <= 0:
            sens = 1.0
        raw_p = f.get("compromise_prob")
        if raw_p is not None:
            cp = max(1e-6, min(1.0, float(raw_p)))
        else:
            # Combine PQC + AAL weakness into an intuitive lateral-compromise prior
            base = _DEFAULT_COMP_PROB.get(p_lvl, 0.5)
            aal_mult = {0: 1.4, 1: 1.15, 2: 0.75, 3: 0.45}.get(a_lvl, 1.0)
            cp = max(0.01, min(0.99, base * aal_mult))
        edges.append(FlowEdge(
            src=src, dst=dst, pqc_grade=g, pqc_level=p_lvl,
            aal=aal, aal_level=a_lvl, sensitivity=sens, comp_prob=cp,
            protocol=str(f.get("protocol") or "tls")[:24],
            port=int(f["port"]) if f.get("port") is not None else None,
            pep=str(f["pep"])[:80] if f.get("pep") else None,
        ))
    if len(node_meta) > MAX_NODES:
        raise TopologyError(f"at most {MAX_NODES} distinct nodes per analysis")
    return node_meta, edges


def _tropical_shortest_paths(adj: dict[str, list[FlowEdge]], source: str) -> tuple[dict[str, float], dict[str, tuple[str, FlowEdge]]]:
    """Tropical (min, +) Dijkstra with weights w(e) = -ln(p_comp(e)).

    Minimizing sum(-ln(p_e)) is mathematically identical to maximizing product(p_e),
    finding the highest-probability lateral-movement attack path.
    """
    dist: dict[str, float] = {source: 0.0}
    parent: dict[str, tuple[str, FlowEdge]] = {}
    pq: list[tuple[float, str]] = [(0.0, source)]
    while pq:
        d, u = heapq.heappop(pq)
        if d > dist.get(u, math.inf) + 1e-12:
            continue
        for e in adj.get(u, ()):
            w = -math.log(max(e.comp_prob, 1e-9))
            nd = d + w
            if nd + 1e-12 < dist.get(e.dst, math.inf):
                dist[e.dst] = nd
                parent[e.dst] = (u, e)
                heapq.heappush(pq, (nd, e.dst))
    return dist, parent


def _widest_trust_paths(adj: dict[str, list[FlowEdge]], source: str, attr: str) -> tuple[dict[str, int], dict[str, tuple[str, FlowEdge]]]:
    """Bottleneck widest-path (max, min) semiring: best end-to-end PQC/AAL ceiling
    an honest flow can achieve from ``source`` to ``v`` (exact even in cyclic graphs)."""
    best: dict[str, int] = {source: 99}
    parent: dict[str, tuple[str, FlowEdge]] = {}
    pq: list[tuple[int, str]] = [(-99, source)]
    while pq:
        neg_cur, u = heapq.heappop(pq)
        cur = -neg_cur
        if cur < best.get(u, -1):
            continue
        for e in adj.get(u, ()):
            cand = min(cur, getattr(e, attr))
            if cand > best.get(e.dst, -1):
                best[e.dst] = cand
                parent[e.dst] = (u, e)
                heapq.heappush(pq, (-cand, e.dst))
    best.pop(source, None)
    return best, parent


def _weakest_reachable_link(
    adj: dict[str, list[FlowEdge]],
    rev_adj: dict[str, list[FlowEdge]],
    edges: list[FlowEdge],
    source: str,
    target: str,
    attr: str,
) -> tuple[int, list[dict[str, Any]]]:
    """Cycle-safe weakest-link exposure along any valid source -> target route.

    Finds the minimum-level edge e = (u, v) such that:
      - u is reachable from source via a simple path not prematurely hitting target, and
      - target is reachable from v via a simple path not looping back through source.
    Avoids false poisoning from dead-end side-cycles that do not lie on a source->target path.
    """
    # Forward BFS from source (stopping at target)
    fwd_par: dict[str, tuple[str, FlowEdge]] = {}
    fwd_seen: set[str] = {source}
    q: deque[str] = deque([source])
    while q:
        u = q.popleft()
        if u == target:
            continue
        for e in adj.get(u, ()):
            if e.dst not in fwd_seen:
                fwd_seen.add(e.dst)
                fwd_par[e.dst] = (u, e)
                q.append(e.dst)

    # Reverse BFS from target (stopping at source)
    rev_par: dict[str, tuple[str, FlowEdge]] = {}
    rev_seen: set[str] = {target}
    rq: deque[str] = deque([target])
    while rq:
        v = rq.popleft()
        if v == source:
            continue
        for e in rev_adj.get(v, ()):
            if e.src not in rev_seen:
                rev_seen.add(e.src)
                rev_par[e.src] = (v, e)
                rq.append(e.src)

    weakest_val = 99
    weakest_edge: FlowEdge | None = None
    weakest_suffix_par: dict[str, tuple[str, FlowEdge]] = {}
    for e in edges:
        if e.src in fwd_seen and e.dst in rev_seen:
            if e.src == target or e.dst == source:
                continue
            val = getattr(e, attr)
            if val < weakest_val:
                # Build simple prefix source -> ... -> e.src
                prefix_nodes: set[str] = {source, e.src}
                cur = e.src
                while cur != source and cur in fwd_par:
                    prev_u = fwd_par[cur][0]
                    if prev_u in prefix_nodes and prev_u != source:
                        break
                    prefix_nodes.add(prev_u)
                    cur = prev_u
                if e.dst in prefix_nodes:
                    continue
                # Verify a vertex-disjoint simple suffix e.dst -> ... -> target avoiding prefix_nodes
                suf_par: dict[str, tuple[str, FlowEdge]] = {}
                suf_seen: set[str] = set(prefix_nodes) | {e.dst}
                sq: deque[str] = deque([e.dst])
                found_tgt = e.dst == target
                while sq and not found_tgt:
                    u = sq.popleft()
                    for se in adj.get(u, ()):
                        if se.dst in suf_seen:
                            continue
                        suf_seen.add(se.dst)
                        suf_par[se.dst] = (u, se)
                        if se.dst == target:
                            found_tgt = True
                            break
                        sq.append(se.dst)
                if not found_tgt:
                    continue
                weakest_val = val
                weakest_edge = e
                weakest_suffix_par = suf_par

    if weakest_edge is None:
        return 0, []
    # Reconstruct simple path: source -> weakest_edge.src + [weakest_edge] + weakest_edge.dst -> target
    hops = _reconstruct(fwd_par, source, weakest_edge.src)
    hops.append({
        "src": weakest_edge.src, "dst": weakest_edge.dst, "protocol": weakest_edge.protocol,
        "port": weakest_edge.port, "pqc_grade": weakest_edge.pqc_grade, "aal": weakest_edge.aal,
    })
    if weakest_edge.dst != target:
        hops.extend(_reconstruct(weakest_suffix_par, weakest_edge.dst, target))
    return weakest_val, hops


def _reconstruct(parent: dict[str, tuple[str, FlowEdge]], source: str, target: str) -> list[dict[str, Any]]:
    path: list[dict[str, Any]] = []
    cur = target
    seen: set[str] = {target}
    while cur != source and cur in parent:
        prev, e = parent[cur]
        path.append({
            "src": e.src, "dst": e.dst, "protocol": e.protocol,
            "port": e.port, "pqc_grade": e.pqc_grade, "aal": e.aal,
        })
        if prev in seen:
            break
        seen.add(prev)
        cur = prev
    path.reverse()
    return path


def analyze_topology(
    flows: list[dict[str, Any]],
    *,
    nodes: list[dict[str, Any]] | None = None,
    untrusted_sources: list[str] | None = None,
    sensitive_targets: list[str] | None = None,
) -> dict[str, Any]:
    """Run Semiring Weakest-Link & Tropical Attack-Path analysis on a Zero-Trust Flow Register."""
    node_meta, edges = _parse_graph(nodes, flows)
    adj: dict[str, list[FlowEdge]] = {}
    rev_adj: dict[str, list[FlowEdge]] = {}
    for e in edges:
        adj.setdefault(e.src, []).append(e)
        rev_adj.setdefault(e.dst, []).append(e)

    # Auto-detect untrusted sources & sensitive targets from node zones/roles if not passed
    if untrusted_sources:
        sources = [s for s in untrusted_sources if s in node_meta]
    else:
        sources = [
            nid for nid, m in node_meta.items()
            if m["zone"] in ("internet", "untrusted", "dmz", "iot", "wifi", "user", "ai-agent", "agents")
            or m["role"] in ("untrusted", "external", "internet", "agent", "iot")
        ] or [edges[0].src]

    if sensitive_targets:
        targets = [t for t in sensitive_targets if t in node_meta]
    else:
        targets = [
            nid for nid, m in node_meta.items()
            if m["zone"] in ("management", "control-plane", "crown-jewel", "regulated", "cui", "database", "core")
            or m["role"] in ("admin", "management", "database", "crown-jewel", "idp", "hsm", "kms")
        ] or [edges[-1].dst]

    attack_paths: list[dict[str, Any]] = []
    violations: list[dict[str, Any]] = []

    for src in sources:
        dist, t_par = _tropical_shortest_paths(adj, src)
        best_pqc, _ = _widest_trust_paths(adj, src, "pqc_level")
        best_aal, _ = _widest_trust_paths(adj, src, "aal_level")

        for tgt in targets:
            if tgt == src or tgt not in dist:
                continue
            prob = math.exp(-dist[tgt])
            hops = _reconstruct(t_par, src, tgt)
            wp, wp_path = _weakest_reachable_link(adj, rev_adj, edges, src, tgt, "pqc_level")
            wa, wa_path = _weakest_reachable_link(adj, rev_adj, edges, src, tgt, "aal_level")
            bp = best_pqc.get(tgt, wp)
            ba = best_aal.get(tgt, wa)
            entry = {
                "source": src,
                "target": tgt,
                "compromise_probability": round(prob, 4),
                "tropical_cost": round(dist[tgt], 4),
                "hops": len(hops),
                "weakest_pqc_grade": PQC_FROM_LEVEL.get(wp, "C"),
                "best_path_pqc_grade": PQC_FROM_LEVEL.get(bp, "C"),
                "weakest_aal": AAL_FROM_LEVEL.get(wa, "AAL1"),
                "best_path_aal": AAL_FROM_LEVEL.get(ba, "AAL1"),
                "path": hops,
            }
            attack_paths.append(entry)

            tmeta = node_meta[tgt]
            # SP 800-207 Sec. 3.4.1 req. 5: Control plane unreachable from untrusted zones
            if tmeta["zone"] in ("management", "control-plane") or tmeta["role"] in ("admin", "management"):
                if node_meta[src]["zone"] in ("internet", "untrusted", "iot", "wifi", "ai-agent"):
                    violations.append({
                        "rule": "ZT-CTRL-01",
                        "severity": "critical",
                        "standard": "NIST SP 800-207 Sec. 3.4.1 req. 5; SP 800-53 SC-7(29)",
                        "message": f"Control-plane target '{tgt}' is reachable from untrusted source '{src}' in {len(hops)} hop(s).",
                        "path": hops,
                    })
                if wa < AAL_LEVEL["AAL3"]:
                    violations.append({
                        "rule": "ZT-AAL-01",
                        "severity": "high",
                        "standard": "NIST SP 800-63B-4 AAL3; IA-2",
                        "message": f"Admin/management target '{tgt}' has weakest-link AAL exposure {AAL_FROM_LEVEL[wa]} (requires AAL3).",
                        "weakest_path": wa_path,
                    })
            if tmeta.get("target_aal") and wa < AAL_LEVEL.get(tmeta["target_aal"], 0):
                violations.append({
                    "rule": "ZT-AAL-02",
                    "severity": "high",
                    "standard": "NIST SP 800-63B-4",
                    "message": f"Target '{tgt}' requires {tmeta['target_aal']} but path from '{src}' exposes {AAL_FROM_LEVEL[wa]}.",
                    "weakest_path": wa_path,
                })
            want_pqc = PQC_LEVEL.get(tmeta["target_pqc"] or "H768", 4)
            if wp < want_pqc:
                violations.append({
                    "rule": "ZT-PQC-01",
                    "severity": "high" if wp <= 1 else "medium",
                    "standard": "OMB M-26-15 App. A Sec. 7; NSA CNSA 2.0",
                    "message": f"Path '{src}' -> '{tgt}' has weakest-link PQC grade {PQC_FROM_LEVEL[wp]} (below {PQC_FROM_LEVEL[want_pqc]}).",
                    "weakest_path": wp_path,
                })

    attack_paths.sort(key=lambda x: (-x["compromise_probability"], x["hops"]))
    return {
        "nodes": len(node_meta),
        "flows": len(edges),
        "sources_analyzed": sources,
        "targets_analyzed": targets,
        "reachable_attack_paths": attack_paths[:25],
        "violation_count": len(violations),
        "violations": violations,
        "math_methods": [
            "Tropical (min, +) semiring shortest attack-path routing (w = -ln p)",
            "Bottleneck (min) semiring weakest-link PQC & SP 800-63B-4 AAL propagation",
        ],
    }


# ---------------------------------------------------------------------------
# Dinic's Max-Flow & Gomory-Hu All-Pairs Min-Cut Tree + Optimal PEP Placement
# ---------------------------------------------------------------------------

def _dinic_max_flow(n: int, cap_edges: list[tuple[int, int, float]], s: int, t: int, *, directed: bool = True) -> tuple[float, set[int]]:
    """Dinic's max-flow returning (max_flow_value, source_side_cut_set)."""
    graph: list[list[list[Any]]] = [[] for _ in range(n)]

    def add_edge(u: int, v: int, c: float) -> None:
        fwd = [v, c, len(graph[v])]
        rev = [u, 0.0 if directed else c, len(graph[u])]
        graph[u].append(fwd)
        graph[v].append(rev)

    for u, v, c in cap_edges:
        if u != v and c > 0:
            add_edge(u, v, c)

    flow = 0.0
    eps = 1e-9

    while True:
        level = [-1] * n
        level[s] = 0
        q: deque[int] = deque([s])
        while q:
            u = q.popleft()
            for v, c, _ in graph[u]:
                if c > eps and level[v] < 0:
                    level[v] = level[u] + 1
                    q.append(v)
        if level[t] < 0:
            break
        it = [0] * n

        def dfs(u: int, pushed: float) -> float:
            if u == t:
                return pushed
            while it[u] < len(graph[u]):
                edge = graph[u][it[u]]
                v, c, rev_idx = edge
                if c > eps and level[v] == level[u] + 1:
                    tr = dfs(v, min(pushed, c))
                    if tr > eps:
                        edge[1] -= tr
                        graph[v][rev_idx][1] += tr
                        return tr
                it[u] += 1
            return 0.0

        while True:
            pushed = dfs(s, math.inf)
            if pushed <= eps:
                break
            flow += pushed

    # Source side of min-cut = vertices reachable from s in residual graph
    visited: set[int] = {s}
    q = deque([s])
    while q:
        u = q.popleft()
        for v, c, _ in graph[u]:
            if c > eps and v not in visited:
                visited.add(v)
                q.append(v)
    return flow, visited


def optimize_segmentation(
    flows: list[dict[str, Any]],
    *,
    nodes: list[dict[str, Any]] | None = None,
    untrusted_sources: list[str] | None = None,
    sensitive_targets: list[str] | None = None,
) -> dict[str, Any]:
    """Compute Gomory-Hu all-pairs min-cut tree and optimal PEP / PQC-terminator placement."""
    node_meta, edges = _parse_graph(nodes, flows)
    idx_list = sorted(node_meta)
    idx_of = {nid: i for i, nid in enumerate(idx_list)}
    n = len(idx_list)

    # 1. Undirected sensitivity-weighted graph for Gomory-Hu all-pairs min-cut tree (Gusfield)
    undir_caps: list[tuple[int, int, float]] = [(idx_of[e.src], idx_of[e.dst], e.sensitivity) for e in edges]
    parent = [0] * n
    gh_edges: list[dict[str, Any]] = []
    if n >= 2:
        for i in range(1, n):
            cut_val, s_side = _dinic_max_flow(n, undir_caps, i, parent[i], directed=False)
            for j in range(i + 1, n):
                if j in s_side and parent[j] == parent[i]:
                    parent[j] = i
            gh_edges.append({
                "u": idx_list[i],
                "v": idx_list[parent[i]],
                "min_cut_capacity": round(cut_val, 3),
            })

    # 2. Directed multi-source / multi-sink min-cut for optimal PEP / PQC-terminator placement
    if untrusted_sources:
        sources = [s for s in untrusted_sources if s in idx_of]
    else:
        sources = [
            nid for nid, m in node_meta.items()
            if m["zone"] in ("internet", "untrusted", "dmz", "iot", "wifi", "user", "ai-agent")
            or m["role"] in ("untrusted", "external", "internet", "agent", "iot")
        ] or [edges[0].src]

    if sensitive_targets:
        targets = [t for t in sensitive_targets if t in idx_of]
    else:
        targets = [
            nid for nid, m in node_meta.items()
            if m["zone"] in ("management", "control-plane", "crown-jewel", "regulated", "cui", "database", "core")
            or m["role"] in ("admin", "management", "database", "crown-jewel", "idp", "hsm", "kms")
        ] or [edges[-1].dst]

    targets = [t for t in targets if t not in set(sources)]
    super_s, super_t = n, n + 1
    dir_caps: list[tuple[int, int, float]] = []
    inf_cap = sum(e.sensitivity for e in edges) + 1000.0
    for s in sources:
        dir_caps.append((super_s, idx_of[s], inf_cap))
    for t in targets:
        dir_caps.append((idx_of[t], super_t, inf_cap))
    # Weight each edge by 1.0 + e.pqc_level * eps where sum(6 * eps) < 1.0:
    # guarantees exact minimum PEP cardinality for ANY graph size AND strictly prefers
    # cutting weaker PQC links first (lower pqc_level => lower cut weight).
    tie_eps = 1.0 / (max(1, len(edges)) * 10.0)
    for e in edges:
        weight = 1.0 + e.pqc_level * tie_eps
        dir_caps.append((idx_of[e.src], idx_of[e.dst], weight))

    cut_val, s_side = _dinic_max_flow(n + 2, dir_caps, super_s, super_t, directed=True) if targets else (0.0, set())
    pep_cut_edges: list[dict[str, Any]] = []
    for e in edges:
        if idx_of[e.src] in s_side and idx_of[e.dst] not in s_side:
            pep_cut_edges.append({
                "src": e.src,
                "dst": e.dst,
                "protocol": e.protocol,
                "port": e.port,
                "current_pqc_grade": e.pqc_grade,
                "current_aal": e.aal,
                "sensitivity": e.sensitivity,
                "recommendation": (
                    f"Place/enforce PQC TLS/IPsec terminator & Zero-Trust PEP on {e.src} -> {e.dst} "
                    f"(currently {e.pqc_grade}/{e.aal})."
                ),
            })

    gh_edges.sort(key=lambda x: x["min_cut_capacity"])
    return {
        "nodes": n,
        "flows": len(edges),
        "sources": sources,
        "targets": targets,
        "gomory_hu_tree": gh_edges,
        "minimum_pep_cut_count": len(pep_cut_edges),
        "optimal_pep_placements": pep_cut_edges,
        "total_cut_weight": round(cut_val, 3),
        "isolated": len(pep_cut_edges) == 0,
        "math_methods": [
            "Gusfield / Gomory-Hu all-pairs minimum-cut tree over sensitivity-weighted flows",
            "Max-Flow Min-Cut Theorem (Dinic) for minimum-cardinality PEP & PQC-terminator placement",
        ],
    }
