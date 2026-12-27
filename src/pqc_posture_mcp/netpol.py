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
answer is undetermined, never allowed or denied. The same goes for labels: a selector that needs a label nobody
stated matches "maybe", and ``Evaluator`` then gives a lower and an upper bound.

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
Names = dict[str, frozenset[str]]  # protocol -> port names whose number is not stated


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
    labels_stated: bool = True
    namespace_labels_stated: bool = True


def all_of(answers: Iterable[bool | None]) -> bool | None:
    """True, False, or None when an unknown answer decides it."""
    seen = set(answers)
    return False if False in seen else None if None in seen else True


def any_of(answers: Iterable[bool | None]) -> bool | None:
    seen = set(answers)
    return True if True in seen else None if None in seen else False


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


def _join(parts: Iterable[Names]) -> Names:
    out: Names = {}
    for part in parts:
        for proto, names in part.items():
            out[proto] = out.get(proto, frozenset()) | names
    return out


def fits(space: PortSpace, known: PortSpace, names: Names) -> bool:
    """Could ``known`` cover ``space`` once the names are resolved? Each name is one port of its own protocol."""
    return all(sum(hi - lo + 1 for lo, hi in rest) <= len(names.get(p, ())) for p, rest in subtract(space, known).items())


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


def selector_matches(selector: Any, labels: dict[str, str], what: str, stated: bool = True) -> bool | None:
    """Kubernetes LabelSelector semantics. An empty selector matches everything.

    With ``stated`` false, ``labels`` may be incomplete, and None means that a missing label decides the answer.
    """
    sel = _dict(selector, what)
    unknown = set(sel) - {"matchLabels", "matchExpressions"}
    if unknown:
        raise NetworkPolicyError(f"{what} has {len(unknown)} unsupported key(s); use matchLabels or matchExpressions")
    found: list[bool | None] = []

    def decide(key: str, answer: bool) -> None:
        found.append(answer if stated or key in labels else None)
    for k, v in _dict(sel.get("matchLabels"), f"{what}.matchLabels").items():
        decide(str(k), labels.get(str(k)) == label_text(v, what))
    for expr in _list(sel.get("matchExpressions"), f"{what}.matchExpressions"):
        e = _known(_dict(expr, f"{what}.matchExpressions entry"), {"key", "operator", "values"}, f"{what}.matchExpressions entry")
        key, op = str(e.get("key") or ""), e.get("operator")
        vals = {label_text(x, what) for x in _list(e.get("values"), f"{what}.values")}
        if bool(vals) != (op in ("In", "NotIn")) and op in ("In", "NotIn", "Exists", "DoesNotExist"):
            raise NetworkPolicyError(f"{what}: In and NotIn need values, Exists and DoesNotExist take none")
        if op == "In":
            decide(key, key in labels and labels[key] in vals)
        elif op == "NotIn":
            decide(key, key not in labels or labels[key] not in vals)
        elif op == "Exists":
            decide(key, key in labels)
        elif op == "DoesNotExist":
            decide(key, key not in labels)
        else:
            raise NetworkPolicyError(f"{what} uses an unknown operator")
    return all_of(found)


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


def selects(policy: Policy, pod: Pod, direction: str) -> bool | None:
    """Does the policy apply to this pod in this direction? None when its labels are not stated and decide it."""
    if direction not in policy.types or policy.namespace != pod.namespace:
        return False
    return selector_matches(policy.pod_selector, pod.labels, f"policy {policy.index} podSelector", pod.labels_stated)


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


def _public_v4() -> list[Net]:
    """What is left of the IPv4 addresses without NOT_PUBLIC."""
    out: list[Net] = []
    at = 0
    for x in sorted(NOT_PUBLIC):
        if int(x.network_address) > at:
            out += ipaddress.summarize_address_range(ipaddress.IPv4Address(at), x.network_address - 1)
        at = max(at, int(x.broadcast_address) + 1)
    return out  # the last entry of NOT_PUBLIC ends at 255.255.255.255


PUBLIC: tuple[Net, ...] = (*_public_v4(), *PUBLIC_V6)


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


def _peer_matches(peer: dict[str, Any], policy: Policy, other: Pod) -> bool | None:
    """Do the selectors of a peer pick this pod? None when a label that nobody stated decides it."""
    what = f"policy {policy.index} peer"
    if peer.get("namespaceSelector") is not None:
        home = selector_matches(peer["namespaceSelector"], other.namespace_labels, f"{what} namespaceSelector", other.namespace_labels_stated)
    else:
        home = other.namespace == policy.namespace
    return all_of((home, selector_matches(peer.get("podSelector"), other.labels, f"{what} podSelector", other.labels_stated)))


def rule_ports(rule: dict[str, Any], policy: Policy, dst: Pod | None) -> tuple[PortSpace, Names]:
    """(port space of the rule, port names without a known number). Named ports resolve against the destination pod, if it is one."""
    ports = _list(rule.get("ports"), f"policy {policy.index} ports")
    if not ports:
        return full_space(), {}
    out: PortSpace = {}
    names: Names = {}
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
                names[proto] = names.get(proto, frozenset()) | {str(port)}
                continue
            span = (number, number)
        out.setdefault(proto, []).append(span)
    return {k: _merge(v) for k, v in out.items()}, names


def _way(pol: Policy, direction: str) -> list[tuple[dict[str, Any], list[dict[str, Any]]]]:
    """(rule, peers) for one direction. No peers means the rule matches every source or destination."""
    key = "to" if direction == "Egress" else "from"
    return [(rule, [_peer(x, pol) for x in _list(rule.get(key), f"policy {pol.index} {key}")])
            for rule in (pol.egress if direction == "Egress" else pol.ingress)]


def _check(pol: Policy) -> None:
    """Refuse what a cluster would refuse, also in a policy or rule that no declared pod meets."""
    nobody = Pod(namespace="", labels={}, namespace_labels={})
    selector_matches(pol.pod_selector, {}, f"policy {pol.index} podSelector")
    for direction in ("Ingress", "Egress"):
        for rule, peers in _way(pol, direction):
            rule_ports(rule, pol, None)
            for peer in peers:
                if peer.get("ipBlock") is not None:
                    _block(peer, f"policy {pol.index} peer")
                else:
                    _peer_matches(peer, pol, nobody)


@dataclass
class _Rule:
    policy: Policy
    rule: dict[str, Any]
    peers: list[dict[str, Any]]
    weight: int
    matches: dict[int, tuple[bool, bool]] = field(default_factory=dict)  # pod -> (surely matches, possibly matches)
    spaces: dict[int, tuple[PortSpace, Names]] = field(default_factory=dict)  # destination pod -> ports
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
        for p in policies:
            _check(p)
        rules = {(p.index, d): [_Rule(p, r, peers, 1 + _size(r.get("ports"))) for r, peers in _way(p, d)]
                 for p in policies for d in p.types}
        self._outside: dict[tuple[int, str, tuple[Net, ...] | None, bool], tuple[PortSpace, PortSpace, Names]] = {}
        # For each pod and direction, the policies that select it: (surely or perhaps, its rules).
        self._chosen: dict[tuple[int, str], list[tuple[bool, list[_Rule]]]] = {}
        self.selecting: set[int] = set()  # the policies that select a pod, or may
        work = 0
        for pod in pods:
            for d in ("Ingress", "Egress"):
                picks = [(p.index, says) for p in policies if (says := selects(p, pod, d)) is not False]
                found = [(says is True, rules[(i, d)]) for i, says in picks]
                self._chosen[(id(pod), d)] = found
                self.selecting.update(i for i, _ in picks)
                work += n * sum(r.weight for _, group in found for r in group)
                if work > MAX_WORK:
                    raise NetworkPolicyError(_TOO_MUCH)

    def isolated(self, pod: Pod, direction: str) -> bool | None:
        """None when only policies that perhaps select the pod could isolate it."""
        return any_of(True if sure else None for sure, _ in self._chosen[(id(pod), direction)])

    def _ports(self, r: _Rule, dst: Pod | None) -> tuple[PortSpace, Names]:
        hit = r.spaces.get(id(dst))
        if hit is None:
            hit = r.spaces[id(dst)] = rule_ports(r.rule, r.policy, dst)
        return hit

    def _match(self, r: _Rule, other: Pod) -> tuple[bool, bool]:
        """(surely matches, possibly matches). An ipBlock never matches a pod for sure."""
        hit = r.matches.get(id(other))
        if hit is None:
            here = _net(other.address, "address") if other.address else None
            by_address = any(here is None or touches(left, here) for _, _, left in r.ip_blocks())
            says = True if not r.peers else any_of(_peer_matches(x, r.policy, other) for x in r.peers if x.get("ipBlock") is None)
            hit = r.matches[id(other)] = (says is True, says is not False or by_address)
        return hit

    def _sides(self, src: Pod, dst: Pod) -> list[tuple[PortSpace, PortSpace, Names]]:
        """For the source's egress and the destination's ingress: ports surely open, ports perhaps open, unresolved names."""
        sides: list[tuple[PortSpace, PortSpace, Names]] = []
        for direction, pod, other in (("Egress", src, dst), ("Ingress", dst, src)):
            low: list[tuple[bool, PortSpace]] = []
            high: list[PortSpace] = []
            names: list[Names] = []
            for sure, rules in self._chosen[(id(pod), direction)]:
                strict: list[PortSpace] = []
                for r in rules:
                    surely, perhaps = self._match(r, other)
                    if not perhaps:
                        continue
                    ports, unknown = self._ports(r, dst)
                    names.append(unknown)
                    high.append(ports)
                    if surely:
                        strict.append(ports)
                low.append((sure, union(strict)))
            sides.append(_bounds(low, high, names))
        return sides

    def anyone(self, pod: Pod, direction: str) -> tuple[PortSpace, Names]:
        """The most this pod may use with any peer at all: (ports, unresolved port names)."""
        groups = self._chosen[(id(pod), direction)]
        found = [self._ports(r, pod if direction == "Ingress" else None) for _, rules in groups for r in rules]
        _, high, names = _bounds([(sure, {}) for sure, _ in groups], [x for x, _ in found], [x for _, x in found])
        return high, names

    def allowed(self, src: Pod, dst: Pod) -> tuple[PortSpace, PortSpace, bool]:
        """(ports surely open src -> dst, ports perhaps open, undetermined port names).

        The first two differ when an ipBlock covers a pod, or when a label or address that decides it is not stated.
        """
        a, b = self._sides(src, dst)
        # A named port nobody can resolve does not matter when the other side blocks that protocol anyway.
        undetermined = any(p in y[1] or p in y[2] for x, y in ((a, b), (b, a)) for p in x[2])
        return intersect(a[0], b[0]), intersect(a[1], b[1]), undetermined

    def could_allow(self, src: Pod, dst: Pod, space: PortSpace) -> bool:
        """Is there any answer to what is not stated under which src may use all of ``space`` on dst?"""
        return all(fits(space, high, names) for _, high, names in self._sides(src, dst))

    def outside(self, pod: Pod, direction: str, nets: tuple[Net, ...] | None,
                *, openings: bool = False) -> tuple[PortSpace, PortSpace, Names]:
        """Ports ``pod`` may use with a peer outside the cluster: (certainly, possibly, unresolved port names).

        ``nets`` holds the peer's addresses, INTERNET for anywhere, or None when they are not known. ``openings``
        asks what the rules open on purpose: a pod no policy selects gives nothing (it is reported as not isolated),
        and neither does an ingress rule that is open to everyone (``wide_openings`` reports those once).
        """
        key = (id(pod), direction, nets, openings)
        if key not in self._outside:
            self._outside[key] = self._find_outside(pod, direction, nets, openings)
        return self._outside[key]

    def _find_outside(self, pod: Pod, direction: str, nets: tuple[Net, ...] | None, openings: bool) -> tuple[PortSpace, PortSpace, Names]:
        low: list[tuple[bool, list[list[PortSpace]]]] = []
        high: list[PortSpace] = []
        names: list[Names] = []
        for sure, rules in self._chosen[(id(pod), direction)]:
            if openings and not sure:
                continue
            covered: list[list[PortSpace]] = [[] for _ in nets or (None,)]
            for r in rules:
                if openings and direction == "Ingress" and r.everyone():
                    continue
                blocks = any(x.get("ipBlock") is not None for x in r.peers)
                found = ["all"] * len(covered) if not r.peers else [r.reach(n) for n in nets] if nets else ["some" if blocks else "none"]
                if set(found) == {"none"}:
                    continue
                ports, unknown = self._ports(r, pod if direction == "Ingress" else None)
                names.append(unknown)
                high.append(ports)
                for i, f in enumerate(found):
                    if f == "all":
                        covered[i].append(ports)
            low.append((sure, covered))
        if openings:
            return {}, union(high), _join(names)
        # Every address of the peer has to be covered, by one rule or by several, and by policies that surely apply.
        parts = [_bounds([(sure, union(c[i])) for sure, c in low], high, names) for i in range(len(nets or (None,)))]
        certain = parts[0][0]
        for part in parts[1:]:
            certain = intersect(certain, part[0])
        return certain, parts[0][1], parts[0][2]


def _bounds(low: list[tuple[bool, PortSpace]], high: list[PortSpace], names: list[Names]) -> tuple[PortSpace, PortSpace, Names]:
    """(least, most, unresolved names) one side allows. ``low`` holds (surely selects, ports) for each policy.

    A pod that no policy surely selects may not be isolated at all, so the most is everything. The least is what
    remains if the worst of the policies that perhaps select it does.
    """
    if any(sure for sure, _ in low):
        return union([x for sure, x in low if sure]), union(high), _join(names)
    least = full_space()
    for _, ports in low:
        least = intersect(least, ports)
    return least, full_space(), {}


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
