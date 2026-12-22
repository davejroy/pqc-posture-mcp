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
import re
from collections import deque
from dataclasses import dataclass
from typing import Any

# Ordered trust scales (higher = stronger)
PQC_LEVEL: dict[str, int] = {
    "FAIL": 0, "UNVERIFIED": 0, "NONE": 0, "PLAINTEXT": 0, "C": 1, "CPSK": 2, "HX": 3, "P512": 3, "H768": 4, "P768": 4, "H1024": 5, "S": 6,
}
PQC_FROM_LEVEL: dict[int, str] = {0: "NONE/FAIL/UNVERIFIED", 1: "C", 2: "CPSK", 3: "HX", 4: "H768", 5: "H1024", 6: "S"}

AAL_LEVEL: dict[str, int] = {"NONE": 0, "AAL0": 0, "AAL1": 1, "AAL2": 2, "AAL3": 3}
AAL_FROM_LEVEL: dict[int, str] = {0: "NONE", 1: "AAL1", 2: "AAL2", 3: "AAL3"}

# Default lateral compromise probabilities by PQC + AAL hygiene when caller omits explicit p_comp
_DEFAULT_COMP_PROB = {0: 0.85, 1: 0.50, 2: 0.30, 3: 0.22, 4: 0.14, 5: 0.08, 6: 0.05}

MAX_NODES = 500
MAX_EDGES = 5000
MAX_VIOLATIONS_RETURNED = 200

# Sensitivity labels accepted in place of a positive number (documented in the tool descriptions).
SENSITIVITY_LABELS: dict[str, float] = {"low": 1.0, "medium": 3.0, "moderate": 3.0, "high": 6.0, "critical": 10.0}

# Zone / role vocabularies shared by every auto-detection path (analyze_topology and optimize_segmentation).
UNTRUSTED_ZONES = frozenset({"internet", "untrusted", "dmz", "iot", "wifi", "guest", "user", "ai-agent", "agents"})
UNTRUSTED_ROLES = frozenset({"untrusted", "external", "internet", "agent", "iot"})
# Zones whose reachability to the control plane is a ZT-CTRL-01 violation (user/DMZ zones excluded).
HOSTILE_ZONES = frozenset({"internet", "untrusted", "iot", "wifi", "guest", "ai-agent", "agents"})
SENSITIVE_ZONES = frozenset({"management", "control-plane", "crown-jewel", "regulated", "cui", "database", "core"})
SENSITIVE_ROLES = frozenset({"admin", "management", "database", "crown-jewel", "idp", "hsm", "kms"})


class TopologyError(ValueError):
    pass


def _finite(value: Any, what: str) -> float:
    if isinstance(value, bool):
        raise TopologyError(f"{what} must be a number (got {value!r})")
    try:
        x = float(value)
    except (TypeError, ValueError) as exc:
        raise TopologyError(f"{what} must be a number (got {value!r})") from exc
    if not math.isfinite(x):
        raise TopologyError(f"{what} must be finite (got {value!r})")
    return x


def _parse_sensitivity(value: Any, i: int) -> float:
    if value is None:
        return 1.0
    if isinstance(value, str) and value.strip().lower() in SENSITIVITY_LABELS:
        return SENSITIVITY_LABELS[value.strip().lower()]
    try:
        x = _finite(value, f"flow[{i}].sensitivity")
    except TopologyError as exc:
        raise TopologyError(
            f"{exc}; use a positive number or one of {', '.join(f'{k}={v:g}' for k, v in SENSITIVITY_LABELS.items())}"
        ) from None
    if x <= 0:
        raise TopologyError(f"flow[{i}].sensitivity must be > 0 (got {value!r})")
    return x


def _parse_port(value: Any, i: int) -> int | str | None:
    """Ports are descriptive metadata here: accept 443, '443', '443/tcp', '80,443' or '8000-8100'."""
    if value is None or value == "":
        return None
    if isinstance(value, bool):
        raise TopologyError(f"flow[{i}].port must be a port number or port list string (got {value!r})")
    if isinstance(value, int):
        if not 0 <= value <= 65535:
            raise TopologyError(f"flow[{i}].port {value} out of range 0-65535")
        return value
    raw = str(value).strip().lower()
    m = re.fullmatch(r"(\d{1,5})(?:/(tcp|udp|sctp))?", raw)
    if m:
        n = int(m.group(1))
        if n > 65535:
            raise TopologyError(f"flow[{i}].port {n} out of range 0-65535")
        return n
    if re.fullmatch(r"\d{1,5}(?:\s*[-:]\s*\d{1,5})?(?:\s*,\s*\d{1,5}(?:\s*[-:]\s*\d{1,5})?)*", raw) and all(
        int(x) <= 65535 for x in re.findall(r"\d+", raw)
    ):
        return raw[:60]
    raise TopologyError(f"flow[{i}].port {value!r} is not a port, port list or range (e.g. 443, '443/tcp', '80,443')")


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
    port: int | str | None = None
    pep: str | None = None


def _parse_graph(nodes: list[dict[str, Any]] | None, flows: list[dict[str, Any]]) -> tuple[dict[str, dict[str, Any]], list[FlowEdge]]:
    if not isinstance(flows, list) or not flows:
        raise TopologyError("flows must be a non-empty list of {src, dst, ...} objects")
    if len(flows) > MAX_EDGES:
        raise TopologyError(f"at most {MAX_EDGES} flows per analysis")
    node_meta: dict[str, dict[str, Any]] = {}
    if nodes is not None and not isinstance(nodes, list):
        raise TopologyError("nodes must be a list of {id, zone, role} objects")
    for j, n in enumerate(nodes or []):
        if not isinstance(n, dict) or not str(n.get("id") or "").strip():
            raise TopologyError(f"nodes[{j}] must be an object with a non-empty 'id'")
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
        sens = _parse_sensitivity(f.get("sensitivity"), i)
        raw_p = f.get("compromise_prob")
        if raw_p is not None:
            cp = _finite(raw_p, f"flow[{i}].compromise_prob")
            if not 0.0 < cp <= 1.0:
                raise TopologyError(f"flow[{i}].compromise_prob must be in (0, 1] (got {raw_p!r})")
            cp = max(1e-6, cp)
        else:
            # Combine PQC + AAL weakness into an intuitive lateral-compromise prior
            base = _DEFAULT_COMP_PROB.get(p_lvl, 0.5)
            aal_mult = {0: 1.4, 1: 1.15, 2: 0.75, 3: 0.45}.get(a_lvl, 1.0)
            cp = max(0.01, min(0.99, base * aal_mult))
        edges.append(FlowEdge(
            src=src, dst=dst, pqc_grade=g, pqc_level=p_lvl,
            aal=aal, aal_level=a_lvl, sensitivity=sens, comp_prob=cp,
            protocol=str(f.get("protocol") or "tls")[:24],
            port=_parse_port(f.get("port"), i),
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


def _hop(e: FlowEdge) -> dict[str, Any]:
    return {"src": e.src, "dst": e.dst, "protocol": e.protocol, "port": e.port, "pqc_grade": e.pqc_grade, "aal": e.aal}


def _bfs_tree(adj: dict[str, list[FlowEdge]], start: str, *, reverse: bool = False) -> dict[str, FlowEdge | None]:
    """BFS reachability tree. Forward: node -> edge used to reach it from ``start``.
    Reverse: node -> first edge of a shortest route from that node to ``start``."""
    tree: dict[str, FlowEdge | None] = {start: None}
    q: deque[str] = deque([start])
    while q:
        u = q.popleft()
        for e in adj.get(u, ()):
            nxt = e.src if reverse else e.dst
            if nxt not in tree:
                tree[nxt] = e
                q.append(nxt)
    return tree


def _weakest_by_head(edges: list[FlowEdge], fwd: dict[str, FlowEdge | None], attr: str) -> dict[str, FlowEdge]:
    """For every node v: the weakest edge (u, v) whose tail u is reachable from the source."""
    best: dict[str, FlowEdge] = {}
    for e in edges:
        if e.src in fwd:
            cur = best.get(e.dst)
            if cur is None or getattr(e, attr) < getattr(cur, attr):
                best[e.dst] = e
    return best


def _walk_weakest_link(
    source: str,
    target: str,
    fwd: dict[str, FlowEdge | None],
    rev: dict[str, FlowEdge | None],
    by_head: dict[str, FlowEdge],
    attr: str,
) -> tuple[int, list[dict[str, Any]], bool]:
    """Weakest link over all source -> target WALKS (exact and conservative).

    An edge (u, v) is exposed iff u is reachable from ``source`` and ``target`` is reachable from v.
    Deciding whether an edge lies on some *simple* s-t path is NP-hard in directed graphs, so the
    engine uses walk semantics: it never misses an edge an attacker can traverse en route to the
    target, and may include edges that only lie on routes revisiting a node (e.g. side-cycles).
    Returns (level, witness_hops, witness_is_walk).
    """
    weakest: FlowEdge | None = None
    for v in rev:
        e = by_head.get(v)
        if e is not None and (weakest is None or getattr(e, attr) < getattr(weakest, attr)):
            weakest = e
    if weakest is None:
        return 0, [], False
    prefix: list[FlowEdge] = []
    cur = weakest.src
    while cur != source:
        pe = fwd[cur]
        if pe is None:
            break
        prefix.append(pe)
        cur = pe.src
    prefix.reverse()
    suffix: list[FlowEdge] = []
    cur = weakest.dst
    while cur != target:
        se = rev[cur]
        if se is None:
            break
        suffix.append(se)
        cur = se.dst
    walk = prefix + [weakest] + suffix
    nodes = [source] + [e.dst for e in walk]
    return getattr(weakest, attr), [_hop(e) for e in walk], len(set(nodes)) != len(nodes)


def _reconstruct(parent: dict[str, tuple[str, FlowEdge]], source: str, target: str) -> list[dict[str, Any]]:
    path: list[dict[str, Any]] = []
    cur = target
    seen: set[str] = {target}
    while cur != source and cur in parent:
        prev, e = parent[cur]
        path.append(_hop(e))
        if prev in seen:
            break
        seen.add(prev)
        cur = prev
    path.reverse()
    return path


def _select_endpoints(
    node_meta: dict[str, dict[str, Any]],
    edges: list[FlowEdge],
    untrusted_sources: list[str] | None,
    sensitive_targets: list[str] | None,
) -> tuple[list[str], list[str], dict[str, str]]:
    """Resolve source/target node lists. Explicit lists fail closed: unknown or empty -> TopologyError."""
    how: dict[str, str] = {}

    def _explicit(ids: list[str], what: str) -> list[str]:
        if not isinstance(ids, list) or not ids:
            raise TopologyError(f"{what} was given but is empty; omit it to auto-detect from node zones/roles")
        clean = [str(x).strip() for x in ids]
        unknown = [x for x in clean if x not in node_meta]
        if unknown:
            raise TopologyError(
                f"{what} contains node id(s) not present in flows/nodes: {', '.join(sorted(set(unknown))[:20])} "
                "(ids are case-sensitive)"
            )
        return list(dict.fromkeys(clean))

    if untrusted_sources is not None:
        sources = _explicit(untrusted_sources, "untrusted_sources")
        how["sources"] = "explicit"
    else:
        sources = [nid for nid, m in node_meta.items() if m["zone"] in UNTRUSTED_ZONES or m["role"] in UNTRUSTED_ROLES]
        how["sources"] = "auto_zone_role"
        if not sources:
            sources = [edges[0].src]
            how["sources"] = "fallback_first_flow_src"
    if sensitive_targets is not None:
        targets = _explicit(sensitive_targets, "sensitive_targets")
        how["targets"] = "explicit"
    else:
        targets = [nid for nid, m in node_meta.items() if m["zone"] in SENSITIVE_ZONES or m["role"] in SENSITIVE_ROLES]
        how["targets"] = "auto_zone_role"
        if not targets:
            targets = [edges[-1].dst]
            how["targets"] = "fallback_last_flow_dst"
    return sources, targets, how


def analyze_topology(
    flows: list[dict[str, Any]],
    *,
    nodes: list[dict[str, Any]] | None = None,
    untrusted_sources: list[str] | None = None,
    sensitive_targets: list[str] | None = None,
) -> dict[str, Any]:
    """Run bottleneck weakest-link and tropical attack-path analysis on a Zero-Trust Flow Register."""
    node_meta, edges = _parse_graph(nodes, flows)
    adj: dict[str, list[FlowEdge]] = {}
    rev_adj: dict[str, list[FlowEdge]] = {}
    for e in edges:
        adj.setdefault(e.src, []).append(e)
        rev_adj.setdefault(e.dst, []).append(e)

    sources, targets, how = _select_endpoints(node_meta, edges, untrusted_sources, sensitive_targets)

    attack_paths: list[dict[str, Any]] = []
    violations: list[dict[str, Any]] = []
    rev_trees = {t: _bfs_tree(rev_adj, t, reverse=True) for t in targets}

    def _add(v: dict[str, Any]) -> None:
        violations.append(v)

    for src in sources:
        dist, t_par = _tropical_shortest_paths(adj, src)
        best_pqc, _ = _widest_trust_paths(adj, src, "pqc_level")
        best_aal, _ = _widest_trust_paths(adj, src, "aal_level")
        fwd = _bfs_tree(adj, src)
        head_pqc = _weakest_by_head(edges, fwd, "pqc_level")
        head_aal = _weakest_by_head(edges, fwd, "aal_level")

        for tgt in targets:
            if tgt == src or tgt not in dist:
                continue
            prob = math.exp(-dist[tgt])
            hops = _reconstruct(t_par, src, tgt)
            wp, wp_path, wp_walk = _walk_weakest_link(src, tgt, fwd, rev_trees[tgt], head_pqc, "pqc_level")
            wa, wa_path, wa_walk = _walk_weakest_link(src, tgt, fwd, rev_trees[tgt], head_aal, "aal_level")
            bp = best_pqc.get(tgt, wp)
            ba = best_aal.get(tgt, wa)
            attack_paths.append({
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
            })

            tmeta = node_meta[tgt]
            # SP 800-207 Sec. 3.4.1 req. 5: Control plane unreachable from untrusted zones
            if tmeta["zone"] in ("management", "control-plane") or tmeta["role"] in ("admin", "management"):
                if node_meta[src]["zone"] in HOSTILE_ZONES:
                    _add({
                        "rule": "ZT-CTRL-01",
                        "severity": "critical",
                        "standard": "NIST SP 800-207 Sec. 3.4.1 req. 5; SP 800-53 SC-7(29)",
                        "message": f"Control-plane target '{tgt}' is reachable from untrusted source '{src}' in {len(hops)} hop(s).",
                        "path": hops,
                    })
                if wa < AAL_LEVEL["AAL3"]:
                    _add({
                        "rule": "ZT-AAL-01",
                        "severity": "high",
                        "standard": "NIST SP 800-63B-4 AAL3; IA-2",
                        "message": f"Admin/management target '{tgt}' has weakest-link AAL exposure {AAL_FROM_LEVEL[wa]} (requires AAL3).",
                        "weakest_path": wa_path,
                        "weakest_path_is_walk": wa_walk,
                    })
            if tmeta.get("target_aal") and wa < AAL_LEVEL.get(tmeta["target_aal"], 0):
                _add({
                    "rule": "ZT-AAL-02",
                    "severity": "high",
                    "standard": "NIST SP 800-63B-4",
                    "message": f"Target '{tgt}' requires {tmeta['target_aal']} but path from '{src}' exposes {AAL_FROM_LEVEL[wa]}.",
                    "weakest_path": wa_path,
                    "weakest_path_is_walk": wa_walk,
                })
            want_pqc = PQC_LEVEL.get(tmeta["target_pqc"] or "H768", 4)
            if wp < want_pqc:
                _add({
                    "rule": "ZT-PQC-01",
                    "severity": "high" if wp <= 1 else "medium",
                    "standard": "OMB M-26-15 App. A Sec. 7; NSA CNSA 2.0",
                    "message": f"Path '{src}' -> '{tgt}' has weakest-link PQC grade {PQC_FROM_LEVEL[wp]} (below {PQC_FROM_LEVEL[want_pqc]}).",
                    "weakest_path": wp_path,
                    "weakest_path_is_walk": wp_walk,
                })

    attack_paths.sort(key=lambda x: (-x["compromise_probability"], x["hops"]))
    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    violations.sort(key=lambda v: sev_rank.get(v["severity"], 9))
    return {
        "nodes": len(node_meta),
        "flows": len(edges),
        "sources_analyzed": sources,
        "targets_analyzed": targets,
        "endpoint_selection": how,
        "reachable_attack_path_count": len(attack_paths),
        "reachable_attack_paths": attack_paths[:25],
        "violation_count": len(violations),
        "violations": violations[:MAX_VIOLATIONS_RETURNED],
        "violations_truncated": max(0, len(violations) - MAX_VIOLATIONS_RETURNED),
        "weakest_link_semantics": "walk (edge tail reachable from source, target reachable from edge head; conservative)",
        "math_methods": [
            "Tropical (min, +) semiring shortest attack-path routing (w = -ln p)",
            "Bottleneck (max, min) widest path for the best achievable PQC/AAL floor",
            "Walk-reachability weakest-link exposure (exact for walks, conservative for simple paths)",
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
    sources, targets, how = _select_endpoints(node_meta, edges, untrusted_sources, sensitive_targets)
    overlap = sorted(set(sources) & set(targets))
    targets = [t for t in targets if t not in set(sources)]
    if not targets:
        raise TopologyError(
            "no sensitive target remains after removing nodes that are also sources "
            f"({', '.join(overlap[:20])}); a node cannot be both an untrusted source and a protected target"
        )
    super_s, super_t = n, n + 1
    dir_caps: list[tuple[int, int, float]] = []
    # Weight each edge by 1.0 + e.pqc_level * eps where sum(6 * eps) < 1.0:
    # guarantees exact minimum PEP cardinality for ANY graph size AND strictly prefers
    # cutting weaker PQC links first (lower pqc_level => lower cut weight).
    tie_eps = 1.0 / (max(1, len(edges)) * 10.0)
    edge_caps = [(idx_of[e.src], idx_of[e.dst], 1.0 + e.pqc_level * tie_eps) for e in edges]
    # Super-source/sink arcs must never be the cheaper cut: capacity strictly above the total
    # weight of all real edges (an "infinite" capacity for this instance).
    inf_cap = sum(c for _, _, c in edge_caps) + 1.0
    for s in sources:
        dir_caps.append((super_s, idx_of[s], inf_cap))
    for t in targets:
        dir_caps.append((idx_of[t], super_t, inf_cap))
    dir_caps.extend(edge_caps)

    adj: dict[str, list[FlowEdge]] = {}
    for e in edges:
        adj.setdefault(e.src, []).append(e)
    reach: set[str] = set()
    for src in sources:
        reach |= set(_bfs_tree(adj, src))
    reachable_targets = [t for t in targets if t in reach]
    cut_val, s_side = _dinic_max_flow(n + 2, dir_caps, super_s, super_t, directed=True)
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
        "endpoint_selection": how,
        "reachable_targets": reachable_targets,
        "isolated": not reachable_targets,
        "math_methods": [
            "Gusfield / Gomory-Hu all-pairs minimum-cut tree over sensitivity-weighted flows",
            "Max-Flow Min-Cut Theorem (Dinic) for minimum-cardinality PEP & PQC-terminator placement",
        ],
    }
