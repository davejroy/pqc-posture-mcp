# Copyright 2026 Tyrvant Technologies LLC / The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Kubernetes NetworkPolicy (networking.k8s.io/v1) evaluator for declared workloads.

Computes which TCP/UDP/SCTP ports one declared workload can open to another, following the documented rules:
a pod is isolated in a direction once any policy selects it for that direction, allow rules are a union, and a
connection needs both the source's egress and the destination's ingress to allow it.

An ``ipBlock`` that covers a pod's address is plugin dependent: some plugins match pods by identity only, and
address rewriting can happen before or after the policy is applied. ``Evaluator.allowed`` therefore answers twice,
without such a block and with it counted as a match, so the caller can ask when the two differ.

What it does not model: hostNetwork pods, node traffic, protocols other than TCP/UDP/SCTP, and vendor policy
types. A named port opens nothing on a pod that has no port of that name. When a pod's ports are not stated, the
answer is undetermined, never allowed or denied.

Pure Python. No network access and no cluster access: it reads policy text only.

Reference: https://kubernetes.io/docs/concepts/services-networking/network-policies/
"""

from __future__ import annotations

import bisect
import ipaddress
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

PROTOS = ("TCP", "UDP", "SCTP")
PORT_MAX = 65535
MAX_POLICIES = 500
MAX_WORK = 5_000_000  # selector, peer and port entries multiplied by the workloads they are tested against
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
    ports: dict[str, int] | None = field(default_factory=dict)  # container port name -> number; None = not stated
    address: str | None = None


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
        x, y = _merge(a.get(p, [])), _merge(b.get(p, []))
        i = j = 0
        iv: Intervals = []
        while i < len(x) and j < len(y):
            lo, hi = max(x[i][0], y[j][0]), min(x[i][1], y[j][1])
            if lo <= hi:
                iv.append((lo, hi))
            if x[i][1] < y[j][1]:
                i += 1
            else:
                j += 1
        if iv:
            out[p] = _merge(iv)
    return out


def subtract(a: PortSpace, b: PortSpace) -> PortSpace:
    out: PortSpace = {}
    for p, spans in a.items():
        holes = _merge(b.get(p, []))
        rest: Intervals = []
        j = 0
        for lo, hi in _merge(spans):
            while j < len(holes) and holes[j][1] < lo:
                j += 1
            k = j
            while k < len(holes) and holes[k][0] <= hi:
                if holes[k][0] > lo:
                    rest.append((lo, holes[k][0] - 1))
                lo = holes[k][1] + 1
                k += 1
            if lo <= hi:
                rest.append((lo, hi))
        if rest:
            out[p] = rest
    return out


def union(spaces: list[PortSpace]) -> PortSpace:
    out: PortSpace = {}
    for space in spaces:
        for p, iv in space.items():
            out.setdefault(p, []).extend(iv)
    return {p: _merge(iv) for p, iv in out.items()}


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


def _known(obj: dict[str, Any], allowed: set[str], what: str) -> dict[str, Any]:
    """Refuse unknown keys. A misspelled 'from' would otherwise read as 'from anywhere'."""
    extra = len(set(obj) - allowed)
    if extra:
        raise NetworkPolicyError(f"{what} has {extra} unknown key(s); allowed: {', '.join(sorted(allowed))}")
    return obj


def label_text(value: Any, what: str) -> str:
    if isinstance(value, (bool, float)) or not isinstance(value, (str, int)):
        raise NetworkPolicyError(f'{what} label values must be text; quote values such as "true" or "1.10"')
    return str(value)


def selector_matches(selector: Any, labels: dict[str, str], what: str) -> bool:
    """Kubernetes LabelSelector semantics. An empty selector matches everything."""
    sel = _dict(selector, what)
    unknown = set(sel) - {"matchLabels", "matchExpressions"}
    if unknown:
        raise NetworkPolicyError(f"{what} has {len(unknown)} unsupported key(s); use matchLabels or matchExpressions")
    for k, v in _dict(sel.get("matchLabels"), f"{what}.matchLabels").items():
        if labels.get(str(k)) != label_text(v, what):
            return False
    for expr in _list(sel.get("matchExpressions"), f"{what}.matchExpressions"):
        e = _known(_dict(expr, f"{what}.matchExpressions entry"), {"key", "operator", "values"}, f"{what}.matchExpressions entry")
        key, op = str(e.get("key") or ""), e.get("operator")
        vals = {label_text(x, what) for x in _list(e.get("values"), f"{what}.values")}
        if bool(vals) != (op in ("In", "NotIn")) and op in ("In", "NotIn", "Exists", "DoesNotExist"):
            raise NetworkPolicyError(f"{what}: In and NotIn need values, Exists and DoesNotExist take none")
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
    names: set[tuple[str, str]] = set()
    for i, d in enumerate(flat, 1):
        obj = _dict(d, f"policy {i}")
        if obj.get("kind") != "NetworkPolicy" or obj.get("apiVersion") != "networking.k8s.io/v1":
            skipped += 1
            continue
        _known(obj, {"apiVersion", "kind", "metadata", "spec", "status"}, f"policy {i}")
        if obj.get("spec") is None:
            raise NetworkPolicyError(f"policy {i} has no spec")
        meta, spec = _dict(obj.get("metadata"), f"policy {i} metadata"), _dict(obj.get("spec"), f"policy {i} spec")
        _known(spec, {"podSelector", "policyTypes", "ingress", "egress"}, f"policy {i} spec")
        ns = str(meta.get("namespace") or "default")
        if meta.get("name") is not None:
            if (ns, str(meta["name"])) in names:
                raise NetworkPolicyError(f"policy {i} repeats an earlier name in the same namespace; a cluster keeps only one of them")
            names.add((ns, str(meta["name"])))
        raw_types = spec.get("policyTypes")
        if raw_types is None or raw_types == []:  # the API server fills in an empty list the same way
            types = {"Ingress"} | ({"Egress"} if spec.get("egress") else set())
        else:
            types = {str(t) for t in _list(raw_types, f"policy {i} policyTypes")}
            if not types <= {"Ingress", "Egress"}:
                raise NetworkPolicyError(f"policy {i} policyTypes must be Ingress and/or Egress")
        out.append(Policy(
            index=i, namespace=ns,
            pod_selector=_dict(spec.get("podSelector"), f"policy {i} podSelector"), types=frozenset(types),
            ingress=tuple(_known(_dict(r, f"policy {i} ingress rule"), {"from", "ports"}, f"policy {i} ingress rule") for r in _list(spec.get("ingress"), f"policy {i} ingress")),
            egress=tuple(_known(_dict(r, f"policy {i} egress rule"), {"to", "ports"}, f"policy {i} egress rule") for r in _list(spec.get("egress"), f"policy {i} egress")),
        ))
    return out, skipped


def selecting(policies: list[Policy], pod: Pod, direction: str) -> list[Policy]:
    return [p for p in policies if direction in p.types and p.namespace == pod.namespace
            and selector_matches(p.pod_selector, pod.labels, f"policy {p.index} podSelector")]


def _size(value: Any) -> int:
    n, stack = 0, [value]
    while stack:
        cur = stack.pop()
        n += 1
        if isinstance(cur, dict):
            stack.extend(cur.values())
        elif isinstance(cur, list):
            stack.extend(cur)
    return n


Net = ipaddress.IPv4Network | ipaddress.IPv6Network
INTERNET: tuple[Net, ...] = (ipaddress.ip_network("0.0.0.0/0"),)
# Never on the public internet. A policy may leave these out and still allow a flow to or from the internet.
NOT_PUBLIC: tuple[ipaddress.IPv4Network, ...] = tuple(ipaddress.IPv4Network(x) for x in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24",
    "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
    "224.0.0.0/3"))


# Global unicast, and the well-known prefix that IPv6-only hosts use to reach IPv4 addresses.
PUBLIC_V6: tuple[ipaddress.IPv6Network, ...] = (ipaddress.IPv6Network("2000::/3"), ipaddress.IPv6Network("64:ff9b::/96"))


def is_private(net: Net) -> bool:
    return isinstance(net, ipaddress.IPv4Network) and any(net.subnet_of(x) for x in NOT_PUBLIC)


def _net(value: Any, what: str) -> Net:
    try:
        return ipaddress.ip_network(str(value), strict=False)
    except ValueError as exc:
        raise NetworkPolicyError(f"{what} is not valid") from exc


def _block(peer: dict[str, Any], what: str) -> tuple[Net, list[Net]]:
    if peer.get("podSelector") is not None or peer.get("namespaceSelector") is not None:
        raise NetworkPolicyError(f"{what}: ipBlock cannot be combined with selectors")
    block = _known(_dict(peer["ipBlock"], f"{what} ipBlock"), {"cidr", "except"}, f"{what} ipBlock")
    holes = [_net(x, f"{what} ipBlock.except") for x in _list(block.get("except"), f"{what} ipBlock.except")]
    if len(holes) > 1:  # joined, so two halves of a network leave out the whole of it
        v4 = ipaddress.collapse_addresses(h for h in holes if isinstance(h, ipaddress.IPv4Network))
        v6 = ipaddress.collapse_addresses(h for h in holes if isinstance(h, ipaddress.IPv6Network))
        holes = [*v4, *v6]
    return _net(block.get("cidr"), f"{what} ipBlock.cidr"), holes


Span = tuple[int, int, int]  # IP version, first address, last address


def span(net: Net) -> Span:
    return net.version, int(net.network_address), int(net.broadcast_address)


def _left(cidr: Net, holes: list[Net]) -> tuple[Span, ...]:
    """What an ipBlock still allows once its ``except`` entries are taken out, in order."""
    version, at, end = span(cidr)
    out: list[Span] = []
    for _, lo, hi in sorted(span(h) for h in holes if h.version == version):
        if lo > at:
            out.append((version, at, min(lo - 1, end)))
        at = max(at, hi + 1)
        if at > end:
            return tuple(out)
    return (*out, (version, at, end))


def _size_of(spans: tuple[Span, ...]) -> int:
    return sum(hi - lo + 1 for _, lo, hi in spans)


def _anyone(cidr: Net, left: tuple[Span, ...]) -> bool:
    """A block over every address, unless its ``except`` entries leave half of them or less."""
    return cidr.prefixlen == 0 and 2 * _size_of(left) > cidr.num_addresses


def touches(spans: tuple[Span, ...], net: Net) -> bool:
    """Does any address of ``net`` fall inside the ordered spans of one IP version?"""
    version, lo, hi = span(net)
    i = bisect.bisect_right(spans, (version, hi, 1 << 128)) - 1
    return i >= 0 and spans[i][0] == version and spans[i][2] >= lo


def is_public(one: Span) -> bool:
    """Does the span hold any address of the public internet?"""
    return any(touches((one,), x) for x in PUBLIC_V6) if one[0] == 6 else not inside((one,), NOT_PUBLIC)


def inside(spans: tuple[Span, ...], nets: Iterable[Net]) -> bool:
    """Is every address of the spans covered by ``nets`` taken together?"""
    cover: list[Span] = []
    for version, lo, hi in sorted(map(span, nets)):
        if cover and cover[-1][0] == version and lo <= cover[-1][2] + 1:
            cover[-1] = (version, cover[-1][1], max(hi, cover[-1][2]))
        else:
            cover.append((version, lo, hi))
    for version, lo, hi in spans:
        i = bisect.bisect_right(cover, (version, lo, 1 << 128)) - 1
        if i < 0 or cover[i][0] != version or cover[i][2] < hi:
            return False
    return True


def _covers(cidr: Net, holes: list[Net], left: tuple[Span, ...], net: Net) -> str:
    """all, some or none of ``net`` falls inside an ipBlock that still allows ``left``.

    For INTERNET, ``except`` may name private ranges and small public ones, such as a list of bad addresses.
    """
    if (net,) == INTERNET:
        if not any(is_public(x) for x in left):
            return "none"
        # An IPv6-only block leaves the IPv4 internet out.
        return "some" if cidr.version == 6 or cidr.prefixlen or any(h.prefixlen <= 8 and not is_private(h) for h in holes) else "all"
    if not touches(left, net):
        return "none"
    version, lo, hi = span(net)
    return "all" if any(v == version and a <= lo and hi <= b for v, a, b in left) else "some"


def _peer(raw: Any, policy: Policy) -> dict[str, Any]:
    what = f"policy {policy.index} peer"
    peer = _known(_dict(raw, what), {"podSelector", "namespaceSelector", "ipBlock"}, what)
    # A null selector is an absent one. An empty selector matches everything.
    if all(v is None for v in peer.values()):
        raise NetworkPolicyError(f"{what} needs podSelector, namespaceSelector or ipBlock")
    return peer


def _peer_matches(peer: dict[str, Any], policy: Policy, other: Pod) -> bool:
    """Do the selectors of a peer pick this pod?"""
    what = f"policy {policy.index} peer"
    if peer.get("namespaceSelector") is not None:
        if not selector_matches(peer["namespaceSelector"], other.namespace_labels, f"{what} namespaceSelector"):
            return False
    elif other.namespace != policy.namespace:
        return False
    return selector_matches(peer.get("podSelector"), other.labels, f"{what} podSelector")


def rule_ports(rule: dict[str, Any], policy: Policy, dst: Pod | None) -> tuple[PortSpace, bool]:
    """(port space of the rule, undetermined). Named ports resolve against the destination pod, if it is one."""
    ports = _list(rule.get("ports"), f"policy {policy.index} ports")
    if not ports:
        return full_space(), False
    out: PortSpace = {}
    undetermined = False
    for raw in ports:
        p = _known(_dict(raw, f"policy {policy.index} port"), {"protocol", "port", "endPort"}, f"policy {policy.index} port")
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
            span = (0 if (port, hi) == (1, PORT_MAX) else port, hi)  # nothing listens on port 0
        else:
            if end is not None:
                raise NetworkPolicyError(f"policy {policy.index}: endPort needs a numeric port")
            known = dst.ports if dst else None
            if known is not None and str(port) not in known:
                continue  # the pod has no port of that name, so the rule does not open one
            number = known[str(port)] if known is not None else None
            if number is None:
                undetermined = True
                continue
            span = (number, number)
        out.setdefault(proto, []).append(span)
    return {k: _merge(v) for k, v in out.items()}, undetermined


def _way(pol: Policy, direction: str) -> list[tuple[dict[str, Any], list[dict[str, Any]]]]:
    """(rule, peers) for one direction. No peers means the rule matches every source or destination."""
    key = "to" if direction == "Egress" else "from"
    return [(rule, [_peer(x, pol) for x in _list(rule.get(key), f"policy {pol.index} {key}")])
            for rule in (pol.egress if direction == "Egress" else pol.ingress)]


@dataclass
class _Rule:
    policy: Policy
    rule: dict[str, Any]
    peers: list[dict[str, Any]]
    weight: int
    matches: dict[int, tuple[bool, bool]] = field(default_factory=dict)  # pod -> (match, match with ipBlock counted)
    spaces: dict[int, tuple[PortSpace, bool]] = field(default_factory=dict)  # destination pod -> ports
    covers: dict[Net, str] = field(default_factory=dict)  # outside network -> all, some or none
    blocks: list[tuple[Net, list[Net], tuple[Span, ...]]] | None = None  # each ipBlock and what it still allows

    def ip_blocks(self) -> list[tuple[Net, list[Net], tuple[Span, ...]]]:
        if self.blocks is None:  # read once, because an except list can be long
            found = [_block(x, f"policy {self.policy.index} peer") for x in self.peers if x.get("ipBlock") is not None]
            self.blocks = [(cidr, holes, _left(cidr, holes)) for cidr, holes in found]
        return self.blocks

    def reach(self, net: Net) -> str:
        """How much of an outside network this rule's ipBlocks cover."""
        hit = self.covers.get(net)
        if hit is None:
            seen = {_covers(cidr, holes, left, net) for cidr, holes, left in self.ip_blocks()}
            hit = self.covers[net] = "all" if "all" in seen else "some" if "some" in seen else "none"
        return hit

    def everyone(self) -> bool:
        return not self.peers or any(_anyone(cidr, left) for cidr, _, left in self.ip_blocks())


class Evaluator:
    """Answers for one policy set. Every selector and rule is tested against a workload once, then remembered."""

    def __init__(self, policies: list[Policy], pods: list[Pod], others: int = 0) -> None:
        """``others`` is the number of declared peers that are not pods. Raises when the work would take too long."""
        self.policies = policies
        self._pods = pods  # keeps the objects alive, because the caches are keyed by identity
        n = max(1, len(pods) + others)
        if sum(_size(p.pod_selector) for p in policies) * n > MAX_WORK or sum(
                _size(r) for p in policies for r in (*p.ingress, *p.egress)) * n > MAX_WORK:
            raise NetworkPolicyError(_TOO_MUCH)
        rules = {(p.index, d): [_Rule(p, r, peers, 1 + _size(r.get("ports"))) for r, peers in _way(p, d)]
                 for p in policies for d in p.types}
        self._outside: dict[tuple[int, str, tuple[Net, ...] | None, bool], tuple[PortSpace, PortSpace, bool]] = {}
        self._chosen: dict[tuple[int, str], list[_Rule] | None] = {}
        work = 0
        for pod in pods:
            for d in ("Ingress", "Egress"):
                sel = selecting(policies, pod, d)
                found = [r for p in sel for r in rules[(p.index, d)]] if sel else None
                self._chosen[(id(pod), d)] = found
                work += n * sum(r.weight for r in found or [])
                if work > MAX_WORK:
                    raise NetworkPolicyError(_TOO_MUCH)

    def isolated(self, pod: Pod, direction: str) -> bool:
        return self._chosen[(id(pod), direction)] is not None

    def _ports(self, r: _Rule, dst: Pod | None) -> tuple[PortSpace, bool]:
        hit = r.spaces.get(id(dst))
        if hit is None:
            hit = r.spaces[id(dst)] = rule_ports(r.rule, r.policy, dst)
        return hit

    def allowed(self, src: Pod, dst: Pod) -> tuple[PortSpace, PortSpace, bool]:
        """(allowed ports src -> dst, the same with ipBlock counted as a match, undetermined)."""
        sides: list[tuple[PortSpace, PortSpace]] = []
        gaps: list[bool] = []
        for direction, pod, other in (("Egress", src, dst), ("Ingress", dst, src)):
            chosen = self._chosen[(id(pod), direction)]
            if chosen is None:
                sides.append((full_space(), full_space()))
                gaps.append(False)
                continue
            gap = False
            strict: list[PortSpace] = []
            loose: list[PortSpace] = []
            for r in chosen:
                match = r.matches.get(id(other))
                if match is None:
                    here = _net(other.address, "address") if other.address else None
                    by_address = any(here is not None and touches(left, here) for _, _, left in r.ip_blocks())
                    sure = not r.peers or any(_peer_matches(x, r.policy, other) for x in r.peers if x.get("ipBlock") is None)
                    match = r.matches[id(other)] = (sure, sure or by_address)
                if not match[1]:
                    continue
                ports, unk = self._ports(r, dst)
                gap = gap or unk
                loose.append(ports)
                if match[0]:
                    strict.append(ports)
            low = union(strict)
            sides.append((low, low if len(strict) == len(loose) else union(loose)))
            gaps.append(gap)
        # A named port nobody can resolve does not matter when the other side blocks the pair anyway.
        undetermined = any(gaps[i] and (gaps[1 - i] or sides[1 - i][1]) for i in (0, 1))
        return intersect(sides[0][0], sides[1][0]), intersect(sides[0][1], sides[1][1]), undetermined

    def outside(self, pod: Pod, direction: str, nets: tuple[Net, ...] | None,
                *, openings: bool = False) -> tuple[PortSpace, PortSpace, bool]:
        """Ports ``pod`` may use with a peer outside the cluster: (certainly, possibly, undetermined).

        ``nets`` holds the peer's addresses, INTERNET for anywhere, or None when they are not known. ``openings``
        asks what the rules open on purpose: a pod no policy selects gives nothing (it is reported as not isolated),
        and neither does an ingress rule that is open to everyone (``wide_openings`` reports those once).
        """
        key = (id(pod), direction, nets, openings)
        if key not in self._outside:
            self._outside[key] = self._find_outside(pod, direction, nets, openings)
        return self._outside[key]

    def _find_outside(self, pod: Pod, direction: str, nets: tuple[Net, ...] | None, openings: bool) -> tuple[PortSpace, PortSpace, bool]:
        chosen = self._chosen[(id(pod), direction)]
        if chosen is None:
            return ({}, {}, False) if openings else (full_space(), full_space(), False)
        sure: list[list[PortSpace]] = [[] for _ in nets or (None,)]
        maybe: list[PortSpace] = []
        undetermined = False
        for r in chosen:
            if openings and direction == "Ingress" and r.everyone():
                continue
            blocks = any(x.get("ipBlock") is not None for x in r.peers)
            found = ["all"] * len(sure) if not r.peers else [r.reach(n) for n in nets] if nets else ["some" if blocks else "none"]
            if set(found) == {"none"}:
                continue
            ports, unk = self._ports(r, pod if direction == "Ingress" else None)
            undetermined = undetermined or unk
            maybe.append(ports)
            for i, f in enumerate(found):
                if f == "all":
                    sure[i].append(ports)
        certain = union(sure[0])
        for part in sure[1:]:  # every address of the peer has to be covered, by one rule or by several
            certain = intersect(certain, union(part))
        return certain, union(maybe), undetermined


_TOO_MUCH = "too many rules for this many workloads in one review; split the design by namespace"


def has_ip_blocks(policies: list[Policy]) -> bool:
    return any(x.get("ipBlock") is not None for p in policies for d in p.types for _, peers in _way(p, d) for x in peers)


def namespace_label_keys(policies: list[Policy]) -> set[str]:
    """Labels that a policy uses to pick namespaces, apart from the one every namespace has."""
    keys: set[str] = set()
    for p in policies:
        for d in p.types:
            for _, peers in _way(p, d):
                for x in peers:
                    sel = _dict(x.get("namespaceSelector"), "namespaceSelector")
                    keys |= {str(k) for k in _dict(sel.get("matchLabels"), "matchLabels")}
                    keys |= {str(e.get("key")) for e in _list(sel.get("matchExpressions"), "matchExpressions") if isinstance(e, dict)}
    return keys - {NS_NAME_LABEL}


@dataclass(frozen=True)
class Opening:
    """One rule that opens more than named peers. ``blocks`` is empty for a rule open to everyone or to every pod.

    It holds what one ipBlock allows after its ``except`` entries, in order and without overlaps.
    """
    policy: Policy
    direction: str
    rule: dict[str, Any]
    kind: str  # everyone, pods, wide or block
    blocks: tuple[Span, ...] = ()


def openings(policies: list[Policy], v4_prefix: int = 15, v6_prefix: int = 47) -> list[Opening]:
    """Rules open to everyone, to every pod of the cluster, or to an ipBlock. ``wide`` marks a block with at least that many addresses."""
    out: list[Opening] = []
    for pol in policies:
        for direction in sorted(pol.types, reverse=True):
            for rule, peers in _way(pol, direction):
                found = [_block(x, f"policy {pol.index} peer") for x in peers if x.get("ipBlock") is not None]
                blocks = [(cidr, _left(cidr, holes)) for cidr, holes in found]
                if not peers or any(_anyone(*b) for b in blocks):
                    out.append(Opening(pol, direction, rule, "everyone"))
                    continue
                if any(x.get("namespaceSelector") is not None and not any(_dict(x["namespaceSelector"], "namespaceSelector").values())
                       and not any(_dict(x.get("podSelector"), "podSelector").values()) for x in peers):
                    out.append(Opening(pol, direction, rule, "pods"))
                for cidr, left in blocks:
                    wide = _size_of(left) >= 1 << (32 - v4_prefix if cidr.version == 4 else 128 - v6_prefix)
                    if left:
                        out.append(Opening(pol, direction, rule, "wide" if wide else "block", left))
    return out
