# Copyright 2026 Tyrvant Technologies LLC / The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Kubernetes NetworkPolicy (networking.k8s.io/v1) evaluator for declared workloads.

Computes which TCP/UDP/SCTP ports one declared workload can open to another, following the documented rules:
a pod is isolated in a direction once any policy selects it for that direction, allow rules are a union, and a
connection needs both the source's egress and the destination's ingress to allow it.

What it does not model: ``ipBlock`` matches against pod addresses (plugin dependent), hostNetwork pods, node
traffic, protocols other than TCP/UDP/SCTP, and vendor policy types. A named port that the workload does not
define makes the answer undetermined, never allowed or denied.

Pure Python. No network access and no cluster access: it reads policy text only.

Reference: https://kubernetes.io/docs/concepts/services-networking/network-policies/
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import Any

PROTOS = ("TCP", "UDP", "SCTP")
PORT_MAX = 65535
MAX_POLICIES = 500
NS_NAME_LABEL = "kubernetes.io/metadata.name"

Intervals = list[tuple[int, int]]
PortSpace = dict[str, Intervals]


class NetworkPolicyError(ValueError):
    pass


@dataclass(frozen=True)
class Pod:
    """One declared workload as NetworkPolicy sees it."""
    namespace: str
    labels: dict[str, str]
    namespace_labels: dict[str, str]
    ports: dict[str, int] = field(default_factory=dict)  # container port name -> number


def full_space() -> PortSpace:
    return {p: [(0, PORT_MAX)] for p in PROTOS}


def _merge(iv: Intervals) -> Intervals:
    out: Intervals = []
    for lo, hi in sorted(iv):
        if out and lo <= out[-1][1] + 1:
            out[-1] = (out[-1][0], max(out[-1][1], hi))
        else:
            out.append((lo, hi))
    return out


def intersect(a: PortSpace, b: PortSpace) -> PortSpace:
    out: PortSpace = {}
    for p in PROTOS:
        iv = [(max(x[0], y[0]), min(x[1], y[1])) for x in a.get(p, []) for y in b.get(p, [])
              if max(x[0], y[0]) <= min(x[1], y[1])]
        if iv:
            out[p] = _merge(iv)
    return out


def subtract(a: PortSpace, b: PortSpace) -> PortSpace:
    out: PortSpace = {}
    for p, spans in a.items():
        rest = list(spans)
        for lo, hi in b.get(p, []):
            nxt: Intervals = []
            for x, y in rest:
                if hi < x or lo > y:
                    nxt.append((x, y))
                    continue
                if x < lo:
                    nxt.append((x, lo - 1))
                if y > hi:
                    nxt.append((hi + 1, y))
            rest = nxt
        if rest:
            out[p] = _merge(rest)
    return out


def describe(space: PortSpace, limit: int = 4) -> str:
    """'TCP 443, TCP 8000-8100, UDP all ports' (bounded)."""
    parts = []
    for p in PROTOS:
        for lo, hi in space.get(p, []):
            parts.append(f"{p} all ports" if (lo, hi) == (0, PORT_MAX) else f"{p} {lo}" if lo == hi else f"{p} {lo}-{hi}")
    extra = f" and {len(parts) - limit} more" if len(parts) > limit else ""
    return ", ".join(parts[:limit]) + extra


def _dict(value: Any, what: str) -> dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise NetworkPolicyError(f"{what} must be a mapping")
    return value


def _list(value: Any, what: str) -> list[Any]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise NetworkPolicyError(f"{what} must be a list")
    return value


def selector_matches(selector: Any, labels: dict[str, str], what: str) -> bool:
    """Kubernetes LabelSelector semantics. An empty selector matches everything."""
    sel = _dict(selector, what)
    unknown = set(sel) - {"matchLabels", "matchExpressions"}
    if unknown:
        raise NetworkPolicyError(f"{what} has {len(unknown)} unsupported key(s); use matchLabels or matchExpressions")
    for k, v in _dict(sel.get("matchLabels"), f"{what}.matchLabels").items():
        if labels.get(str(k)) != str(v):
            return False
    for expr in _list(sel.get("matchExpressions"), f"{what}.matchExpressions"):
        e = _dict(expr, f"{what}.matchExpressions entry")
        key, op = str(e.get("key") or ""), e.get("operator")
        vals = {str(x) for x in _list(e.get("values"), f"{what}.values")}
        if op == "In":
            ok = key in labels and labels[key] in vals
        elif op == "NotIn":
            ok = key not in labels or labels[key] not in vals
        elif op == "Exists":
            ok = key in labels
        elif op == "DoesNotExist":
            ok = key not in labels
        else:
            raise NetworkPolicyError(f"{what} uses an unknown operator")
        if not ok:
            return False
    return True


@dataclass(frozen=True)
class Policy:
    index: int
    namespace: str
    pod_selector: dict[str, Any]
    types: frozenset[str]
    ingress: tuple[dict[str, Any], ...]
    egress: tuple[dict[str, Any], ...]


def parse_policies(docs: list[Any]) -> tuple[list[Policy], int]:
    """Return (policies, number of skipped objects that are not networking.k8s.io/v1 NetworkPolicy)."""
    if not isinstance(docs, list):
        raise NetworkPolicyError("network policies must be a list of Kubernetes objects")
    flat: list[Any] = []
    for d in docs:
        if isinstance(d, dict) and str(d.get("kind") or "").endswith("List"):
            flat.extend(_list(d.get("items"), "List.items"))
        elif d is not None:
            flat.append(d)
    if len(flat) > MAX_POLICIES:
        raise NetworkPolicyError(f"at most {MAX_POLICIES} policy objects per review")
    out: list[Policy] = []
    skipped = 0
    for i, d in enumerate(flat, 1):
        obj = _dict(d, f"policy {i}")
        if obj.get("kind") != "NetworkPolicy" or obj.get("apiVersion") != "networking.k8s.io/v1":
            skipped += 1
            continue
        meta, spec = _dict(obj.get("metadata"), f"policy {i} metadata"), _dict(obj.get("spec"), f"policy {i} spec")
        raw_types = spec.get("policyTypes")
        if raw_types is None:
            types = {"Ingress"} | ({"Egress"} if spec.get("egress") else set())
        else:
            types = {str(t) for t in _list(raw_types, f"policy {i} policyTypes")}
            if not types <= {"Ingress", "Egress"}:
                raise NetworkPolicyError(f"policy {i} policyTypes must be Ingress and/or Egress")
        out.append(Policy(
            index=i, namespace=str(meta.get("namespace") or "default"),
            pod_selector=_dict(spec.get("podSelector"), f"policy {i} podSelector"), types=frozenset(types),
            ingress=tuple(_dict(r, f"policy {i} ingress rule") for r in _list(spec.get("ingress"), f"policy {i} ingress")),
            egress=tuple(_dict(r, f"policy {i} egress rule") for r in _list(spec.get("egress"), f"policy {i} egress")),
        ))
    return out, skipped


def selecting(policies: list[Policy], pod: Pod, direction: str) -> list[Policy]:
    return [p for p in policies if direction in p.types and p.namespace == pod.namespace
            and selector_matches(p.pod_selector, pod.labels, f"policy {p.index} podSelector")]


def _peer_matches(peer: dict[str, Any], policy: Policy, other: Pod) -> bool:
    what = f"policy {policy.index} peer"
    if "ipBlock" in peer:
        if "podSelector" in peer or "namespaceSelector" in peer:
            raise NetworkPolicyError(f"{what}: ipBlock cannot be combined with selectors")
        return False  # pod addresses are ephemeral; broad blocks are reported by broad_ip_blocks()
    if "namespaceSelector" not in peer and "podSelector" not in peer:
        raise NetworkPolicyError(f"{what} needs podSelector, namespaceSelector or ipBlock")
    if "namespaceSelector" in peer:
        if not selector_matches(peer["namespaceSelector"], other.namespace_labels, f"{what} namespaceSelector"):
            return False
    elif other.namespace != policy.namespace:
        return False
    return selector_matches(peer.get("podSelector"), other.labels, f"{what} podSelector")


def _rule_ports(rule: dict[str, Any], policy: Policy, dst: Pod) -> tuple[PortSpace, bool]:
    """(port space of the rule, undetermined). Named ports resolve against the destination pod."""
    ports = _list(rule.get("ports"), f"policy {policy.index} ports")
    if not ports:
        return full_space(), False
    out: PortSpace = {}
    undetermined = False
    for raw in ports:
        p = _dict(raw, f"policy {policy.index} port")
        proto = str(p.get("protocol") or "TCP").upper()
        if proto not in PROTOS:
            raise NetworkPolicyError(f"policy {policy.index} uses an unsupported protocol")
        port, end = p.get("port"), p.get("endPort")
        if port is None:
            if end is not None:
                raise NetworkPolicyError(f"policy {policy.index}: endPort needs port")
            span = (0, PORT_MAX)
        elif isinstance(port, int) and not isinstance(port, bool):
            hi = port if end is None else end
            if isinstance(hi, bool) or not isinstance(hi, int) or not 0 < port <= hi <= PORT_MAX:
                raise NetworkPolicyError(f"policy {policy.index}: port range is not valid")
            span = (port, hi)
        else:
            if end is not None:
                raise NetworkPolicyError(f"policy {policy.index}: endPort needs a numeric port")
            number = dst.ports.get(str(port))
            if number is None:
                undetermined = True
                continue
            span = (number, number)
        out.setdefault(proto, []).append(span)
    return {k: _merge(v) for k, v in out.items()}, undetermined


def allowed(policies: list[Policy], src: Pod, dst: Pod) -> tuple[PortSpace, bool, bool, bool]:
    """(allowed ports src -> dst, undetermined, src egress isolated, dst ingress isolated)."""
    sides: list[PortSpace] = []
    undetermined = False
    isolated: list[bool] = []
    for direction, pod, other in (("Egress", src, dst), ("Ingress", dst, src)):
        chosen = selecting(policies, pod, direction)
        isolated.append(bool(chosen))
        if not chosen:
            sides.append(full_space())
            continue
        space: PortSpace = {}
        for pol in chosen:
            for rule in pol.egress if direction == "Egress" else pol.ingress:
                key = "to" if direction == "Egress" else "from"
                peers = [_dict(x, f"policy {pol.index} peer") for x in _list(rule.get(key), f"policy {pol.index} {key}")]
                if peers and not any(_peer_matches(x, pol, other) for x in peers):
                    continue
                ports, unk = _rule_ports(rule, pol, dst)
                undetermined = undetermined or unk
                for proto, iv in ports.items():
                    space[proto] = _merge(space.get(proto, []) + iv)
        sides.append(space)
    return intersect(sides[0], sides[1]), undetermined, isolated[0], isolated[1]


def broad_ip_blocks(policies: list[Policy], v4_prefix: int = 8, v6_prefix: int = 32) -> list[tuple[int, str]]:
    """(policy index, direction) for every ipBlock at least as wide as the given prefix."""
    hits: list[tuple[int, str]] = []
    for pol in policies:
        for direction, rules, key in (("Ingress", pol.ingress, "from"), ("Egress", pol.egress, "to")):
            if direction not in pol.types:
                continue
            for rule in rules:
                for peer in _list(rule.get(key), f"policy {pol.index} {key}"):
                    block = _dict(peer, f"policy {pol.index} peer").get("ipBlock")
                    if block is None:
                        continue
                    try:
                        net = ipaddress.ip_network(str(_dict(block, "ipBlock").get("cidr")), strict=False)
                    except ValueError as exc:
                        raise NetworkPolicyError(f"policy {pol.index}: ipBlock.cidr is not valid") from exc
                    if net.prefixlen <= (v4_prefix if net.version == 4 else v6_prefix):
                        hits.append((pol.index, direction))
    return sorted(set(hits))
