# Copyright 2026 Tyrvant Technologies LLC / The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Kubernetes NetworkPolicy evaluation: documented semantics, input errors, and a brute-force cross-check."""

from __future__ import annotations

import ipaddress
import random
from typing import Any

import pytest

from pqc_posture_mcp import netpol as n

NS = n.NS_NAME_LABEL


def pod(ns: str, ports: dict[str, int] | None = None, **labels: str) -> n.Pod:
    return n.Pod(ns, labels, {NS: ns}, ports or {})


def policy(ns: str = "shop", selector: dict | None = None, types: list[str] | None = None, **spec: Any) -> dict:
    body: dict[str, Any] = {"podSelector": selector or {}, **spec}
    if types is not None:
        body["policyTypes"] = types
    return {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "metadata": {"namespace": ns}, "spec": body}


def ask(docs: list[dict], src: n.Pod, dst: n.Pod) -> tuple[n.PortSpace, bool, bool, bool]:
    ev = n.Evaluator(n.parse_policies(docs)[0], [src, dst])
    got, loose, undetermined = ev.allowed(src, dst)
    assert n.subtract(got, loose) == {}
    return got, undetermined, ev.isolated(src, "Egress"), ev.isolated(dst, "Ingress")


WEB, API = pod("shop", app="web"), pod("shop", app="api", ports={"http": 8080})
DENY = policy(types=["Ingress", "Egress"])


def test_no_policy_allows_everything_and_default_deny_allows_nothing() -> None:
    assert ask([], WEB, API) == (n.full_space(), False, False, False)
    assert ask([DENY], WEB, API) == ({}, False, True, True)


def test_both_sides_must_allow() -> None:
    egress = policy(selector={"matchLabels": {"app": "web"}}, types=["Egress"],
                    egress=[{"to": [{"podSelector": {"matchLabels": {"app": "api"}}}], "ports": [{"port": 8080}]}])
    ingress = policy(selector={"matchLabels": {"app": "api"}}, types=["Ingress"],
                     ingress=[{"from": [{"podSelector": {"matchLabels": {"app": "web"}}}], "ports": [{"port": 8080}]}])
    assert ask([DENY, egress], WEB, API)[0] == {}
    assert ask([DENY, ingress], WEB, API)[0] == {}
    assert ask([DENY, egress, ingress], WEB, API)[0] == {"TCP": [(8080, 8080)]}


def test_policy_types_default() -> None:
    parsed, _ = n.parse_policies([policy(), policy(egress=[{}]), policy(egress=[])])
    assert [sorted(p.types) for p in parsed] == [["Ingress"], ["Egress", "Ingress"], ["Ingress"]]


def test_combined_selectors_are_and_separate_entries_are_or() -> None:
    other_api, other_web = pod("lab", app="api"), pod("lab", app="web")
    both = policy(types=["Ingress"], ingress=[{"from": [
        {"namespaceSelector": {"matchLabels": {NS: "lab"}}, "podSelector": {"matchLabels": {"app": "web"}}}]}])
    either = policy(types=["Ingress"], ingress=[{"from": [
        {"namespaceSelector": {"matchLabels": {NS: "lab"}}}, {"podSelector": {"matchLabels": {"app": "web"}}}]}])
    assert ask([both], other_web, API)[0] and not ask([both], other_api, API)[0] and not ask([both], WEB, API)[0]
    assert ask([either], other_api, API)[0] and ask([either], WEB, API)[0]


def test_pod_selector_alone_stays_in_the_namespace() -> None:
    doc = policy(types=["Ingress"], ingress=[{"from": [{"podSelector": {}}]}])
    assert ask([doc], WEB, API)[0] and not ask([doc], pod("lab", app="web"), API)[0]


@pytest.mark.parametrize(("expr", "labels", "want"), [
    ({"key": "a", "operator": "In", "values": ["1"]}, {"a": "1"}, True),
    ({"key": "a", "operator": "In", "values": ["1"]}, {}, False),
    ({"key": "a", "operator": "NotIn", "values": ["1"]}, {}, True),
    ({"key": "a", "operator": "NotIn", "values": ["1"]}, {"a": "1"}, False),
    ({"key": "a", "operator": "Exists"}, {"a": "1"}, True),
    ({"key": "a", "operator": "DoesNotExist"}, {"a": "1"}, False),
])
def test_match_expressions(expr: dict, labels: dict, want: bool) -> None:
    assert n.selector_matches({"matchExpressions": [expr]}, labels, "x") is want


def test_ports_ranges_names_and_protocols() -> None:
    def ports(*items: dict) -> list[dict]:
        return [policy(types=["Ingress"], ingress=[{"ports": list(items)}])]
    assert ask(ports({"port": 9000, "endPort": 9010}), WEB, API)[0] == {"TCP": [(9000, 9010)]}
    assert ask(ports({"port": "http"}), WEB, API)[0] == {"TCP": [(8080, 8080)]}
    assert ask(ports({"protocol": "UDP"}), WEB, API)[0] == {"UDP": [(0, 65535)]}
    assert ask(ports({"port": "metrics"}), WEB, API)[:2] == ({}, False)  # this pod has no port of that name
    unstated = n.Pod("shop", {"app": "api"}, {NS: "shop"}, None)
    assert ask(ports({"port": "metrics"}), WEB, unstated)[:2] == ({}, True)
    assert ask([DENY, *ports({"port": "metrics"})], WEB, unstated)[1] is False  # the other side blocks the pair anyway


@pytest.mark.parametrize("doc", [
    policy(types=["Ingres"]),
    policy(types=["Ingress"], ingress=[{"ports": [{"port": 90, "endPort": 80}]}]),
    policy(types=["Ingress"], ingress=[{"ports": [{"endPort": 80}]}]),
    policy(types=["Ingress"], ingress=[{"ports": [{"port": "http", "endPort": 80}]}]),
    policy(types=["Ingress"], ingress=[{"ports": [{"port": 70000}]}]),
    policy(types=["Ingress"], ingress=[{"ports": [{"port": 80, "protocol": "ICMP"}]}]),
    policy(types=["Ingress"], ingress=[{"from": [{}]}]),
    policy(types=["Ingress"], ingress=[{"from": [{"ipBlock": {"cidr": "192.0.2.0/24"}, "podSelector": {}}]}]),
    policy(types=["Ingress"], ingress="all"),
    policy(selector={"matchlabels": {"app": "api"}}, types=["Ingress"]),
    policy(selector={"matchExpressions": [{"key": "a", "operator": "Equals"}]}, types=["Ingress"]),
])
def test_bad_policies_raise(doc: dict) -> None:
    with pytest.raises(n.NetworkPolicyError):
        ask([doc], WEB, API)


def test_lists_are_flattened_and_other_kinds_counted() -> None:
    parsed, skipped = n.parse_policies([{"kind": "List", "items": [DENY, {"kind": "Service", "apiVersion": "v1"}]}, None])
    assert len(parsed) == 1 and skipped == 1


def test_openings() -> None:
    def rule(*peers: dict) -> dict:
        return policy(types=["Egress"], egress=[{"to": list(peers)}])

    def block(cidr: str) -> dict:
        return {"ipBlock": {"cidr": cidr}}
    parsed, _ = n.parse_policies([
        rule(block("0.0.0.0/0")), rule(block("192.0.2.0/24")), rule(block("::/0")), rule(block("10.0.0.0/9")),
        policy(types=["Ingress"], ingress=[{}]), rule({"namespaceSelector": {}}), rule({"namespaceSelector": {}, "podSelector": {}}),
        rule({"namespaceSelector": {}, "podSelector": {"matchLabels": {"app": "dns"}}}), rule({"podSelector": {}})])
    assert [(x.policy.index, x.kind) for x in n.openings(parsed)] == [
        (1, "everyone"), (2, "block"), (3, "everyone"), (4, "wide"), (5, "everyone"), (6, "pods"), (7, "pods")]
    bad, _ = n.parse_policies([rule(block("somewhere"))])
    with pytest.raises(n.NetworkPolicyError):
        n.openings(bad)


@pytest.mark.parametrize("change", [
    {"sepc": {}}, {"Spec": {}}, {"spec": None},
])
def test_misspelled_policy_objects_are_refused(change: dict) -> None:
    with pytest.raises(n.NetworkPolicyError):
        n.parse_policies([{**DENY, **change}])


@pytest.mark.parametrize("expr", [
    {"key": "a", "operator": "NotIn", "value": ["x"]}, {"key": "a", "operator": "NotIn"}, {"key": "a", "operator": "In", "values": []},
    {"key": "a", "operator": "Exists", "values": ["x"]},
])
def test_match_expressions_need_the_right_values(expr: dict) -> None:
    with pytest.raises(n.NetworkPolicyError):
        n.selector_matches({"matchExpressions": [expr]}, {}, "x")


def test_empty_policy_types_mean_the_same_as_none() -> None:
    parsed, _ = n.parse_policies([policy(types=[]), policy(types=[], egress=[{}])])
    assert [sorted(p.types) for p in parsed] == [["Ingress"], ["Egress", "Ingress"]]


def test_null_namespace_selector_is_absent_not_everywhere() -> None:
    doc = policy(types=["Ingress"], ingress=[{"from": [{"namespaceSelector": None, "podSelector": {}}]}])
    assert ask([doc], WEB, API)[0] and not ask([doc], pod("lab", app="web"), API)[0]


@pytest.mark.parametrize("doc", [
    policy(types=["Ingress"], ingress=[{"form": [{"podSelector": {}}]}]),
    policy(types=["Ingress"], ingres=[{}]),
    policy(types=["Ingress"], ingress=[{"from": [{"podselector": {}}]}]),
    policy(types=["Ingress"], ingress=[{"ports": [{"prot": "TCP"}]}]),
    policy(types=["Ingress"], ingress=[{"from": [{"ipBlock": {"cidr": "192.0.2.0/24", "exept": []}}]}]),
    policy(types=["Ingress"], ingress=[{"from": [{"podSelector": None}]}]),
    policy(selector={"matchLabels": {"app": True}}, types=["Ingress"]),
    policy(selector={"matchExpressions": [{"key": "app", "operator": "In", "values": [1.1]}]}, types=["Ingress"]),
])
def test_typos_are_refused_instead_of_widening_the_rule(doc: dict) -> None:
    with pytest.raises(n.NetworkPolicyError):
        ask([doc], WEB, API)


def test_two_policies_with_one_name_are_refused() -> None:
    named = {**DENY, "metadata": {"namespace": "shop", "name": "x"}}
    n.parse_policies([named, {**named, "metadata": {"namespace": "lab", "name": "x"}}])
    with pytest.raises(n.NetworkPolicyError, match="repeats"):
        n.parse_policies([named, named])


def test_ip_block_against_a_pod_is_only_a_possible_match() -> None:
    def rule(**block: Any) -> list[dict]:
        return [policy(types=["Ingress"], ingress=[{"from": [{"ipBlock": block}]}])]
    src = n.Pod("shop", {}, {NS: "shop"}, {}, "10.1.0.5/32")
    def both(docs: list[dict]) -> tuple[n.PortSpace, n.PortSpace]:
        return n.Evaluator(n.parse_policies(docs)[0], [src, API]).allowed(src, API)[:2]
    assert both(rule(cidr="10.0.0.0/9")) == ({}, n.full_space())
    assert both(rule(cidr="10.0.0.0/9", **{"except": ["10.1.0.0/16"]})) == ({}, {})


@pytest.mark.parametrize(("block", "nets", "want"), [
    ({"cidr": "0.0.0.0/0"}, n.INTERNET, "all"),
    ({"cidr": "0.0.0.0/0", "except": ["10.0.0.0/8", "192.168.0.0/16"]}, n.INTERNET, "all"),
    ({"cidr": "0.0.0.0/0", "except": ["8.8.8.0/24", "224.0.0.0/4"]}, n.INTERNET, "all"),
    ({"cidr": "0.0.0.0/0", "except": ["8.0.0.0/7"]}, n.INTERNET, "some"),
    ({"cidr": "8.0.0.0/7"}, n.INTERNET, "some"), ({"cidr": "10.0.0.0/8"}, n.INTERNET, "none"),
    ({"cidr": "::/0"}, n.INTERNET, "some"), ({"cidr": "2600::/16"}, n.INTERNET, "some"), ({"cidr": "64:ff9b::/96"}, n.INTERNET, "some"),
    ({"cidr": "fc00::/7"}, n.INTERNET, "none"), ({"cidr": "fe80::/10"}, n.INTERNET, "none"),
    ({"cidr": "::/0", "except": ["2000::/3", "64:ff9b::/96"]}, n.INTERNET, "none"),
    ({"cidr": "0.0.0.0/0", "except": ["0.0.0.0/5", "8.0.0.0/7", "11.0.0.0/8", "12.0.0.0/6", "16.0.0.0/4", "32.0.0.0/3",
                                      "64.0.0.0/2", "128.0.0.0/1"]}, n.INTERNET, "none"),
    ({"cidr": "192.0.2.0/24"}, ("192.0.2.7/32",), "all"), ({"cidr": "192.0.2.0/25"}, ("192.0.2.0/24",), "some"),
    ({"cidr": "192.0.2.0/24", "except": ["192.0.2.0/28"]}, ("192.0.2.7/32",), "none"),
    ({"cidr": "192.0.2.0/24"}, ("192.0.2.7/32", "198.51.100.1/32"), "some"),
])
def test_outside_peers(block: dict, nets: Any, want: str) -> None:
    parsed, _ = n.parse_policies([policy(types=["Ingress"], ingress=[{"from": [{"ipBlock": block}], "ports": [{"port": 443}]}])])
    nets = nets if nets is n.INTERNET else tuple(n.ipaddress.ip_network(x) for x in nets)
    sure, maybe, _ = n.Evaluator(parsed, [API]).outside(API, "Ingress", nets)
    assert (bool(sure), bool(maybe)) == {"all": (True, True), "some": (False, True), "none": (False, False)}[want]


def test_two_rules_can_cover_one_peer_together() -> None:
    def rule(cidr: str, port: int) -> dict:
        return {"from": [{"ipBlock": {"cidr": cidr}}], "ports": [{"port": port}]}
    nets = tuple(n.ipaddress.ip_network(x) for x in ("192.0.2.0/24", "198.51.100.0/24"))
    parsed, _ = n.parse_policies([policy(types=["Ingress"], ingress=[
        rule("192.0.2.0/24", 443), rule("198.51.100.0/24", 443), rule("192.0.2.0/24", 80)])])
    sure, maybe, _ = n.Evaluator(parsed, [API]).outside(API, "Ingress", nets)
    assert sure == {"TCP": [(443, 443)]} and maybe == {"TCP": [(80, 80), (443, 443)]}


def test_work_limit() -> None:
    parsed, _ = n.parse_policies([policy(types=["Ingress"], ingress=[{}] * 4000)])
    n.Evaluator(parsed, [pod("shop", copy=str(i)) for i in range(5)])
    with pytest.raises(n.NetworkPolicyError, match="too many rules"):
        n.Evaluator(parsed, [pod("shop", copy=str(i)) for i in range(40)])


def test_interval_algebra_matches_sets() -> None:
    rng = random.Random(3)  # noqa: S311 - test data, not cryptography
    def some() -> list[tuple[int, int]]:
        return [(lo, lo + rng.randint(0, 6)) for lo in (rng.randint(0, 40) for _ in range(rng.randint(0, 6)))]
    def flat(space: n.PortSpace) -> set[int]:
        return {x for lo, hi in space.get("TCP", []) for x in range(lo, hi + 1)}
    for _ in range(3000):
        a, b = {"TCP": some()}, {"TCP": some()}
        assert flat(n.subtract(a, b)) == flat(a) - flat(b)
        assert flat(n.intersect(a, b)) == flat(a) & flat(b)
        assert flat(n.union([a, b])) == flat(a) | flat(b)


def test_port_space_arithmetic_and_description() -> None:
    a = {"TCP": [(1, 100)], "UDP": [(0, 65535)]}
    assert n.subtract(a, {"TCP": [(10, 20), (90, 200)]}) == {"TCP": [(1, 9), (21, 89)], "UDP": [(0, 65535)]}
    assert n.intersect(a, {"TCP": [(50, 200)]}) == {"TCP": [(50, 100)]}
    assert n.describe(a) == "TCP 1-100, UDP all ports"
    assert n.describe({"TCP": [(i * 3, i * 3) for i in range(7)]}).endswith("and 3 more")


def _oracle(docs: list[dict], src: n.Pod, dst: n.Pod, port: int) -> bool:
    """A second, deliberately simple reading of the rules: one TCP port at a time, no interval algebra."""
    def side(way: str, me: n.Pod, other: n.Pod) -> bool:
        chosen = [d["spec"] for d in docs if way in d["spec"]["policyTypes"] and d["metadata"]["namespace"] == me.namespace
                  and all(me.labels.get(k) == v for k, v in d["spec"]["podSelector"].get("matchLabels", {}).items())]
        if not chosen:
            return True
        for spec in chosen:
            for rule in spec.get(way.lower(), []):
                peers = rule.get("to" if way == "Egress" else "from")
                hit = not peers or any(
                    other.namespace == p["namespaceSelector"]["matchLabels"][NS]
                    and all(other.labels.get(k) == v for k, v in p["podSelector"]["matchLabels"].items()) for p in peers)
                spans = rule.get("ports")
                if hit and (not spans or any(s["port"] <= port <= s.get("endPort", s["port"]) for s in spans)):
                    return True
        return False
    return side("Egress", src, dst) and side("Ingress", dst, src)


def test_matches_a_brute_force_reading() -> None:
    rng = random.Random(20261226)  # noqa: S311 - test data, not cryptography
    spaces, apps = ["shop", "lab"], ["web", "api", "db"]
    pods = [pod(s, app=a) for s in spaces for a in apps]
    for _ in range(150):
        docs = []
        for _ in range(rng.randint(0, 6)):
            types = rng.choice([["Ingress"], ["Egress"], ["Ingress", "Egress"]])
            rules: dict[str, list] = {}
            for way, key in (("ingress", "from"), ("egress", "to")):
                if way.capitalize() in types:
                    rules[way] = []
                    for _ in range(rng.randint(0, 3)):
                        rule: dict[str, Any] = {}
                        if rng.random() < 0.8:
                            rule[key] = [{"namespaceSelector": {"matchLabels": {NS: rng.choice(spaces)}},
                                          "podSelector": {"matchLabels": {"app": rng.choice(apps)}}}]
                        if rng.random() < 0.8:
                            low = rng.randint(1, 12)
                            rule["ports"] = [{"port": low, "endPort": rng.randint(low, 14)}]
                        rules[way].append(rule)
            sel = {"matchLabels": {"app": rng.choice(apps)}} if rng.random() < 0.6 else {}
            docs.append(policy(rng.choice(spaces), sel, types, **rules))
        parsed, _ = n.parse_policies(docs)
        ev = n.Evaluator(parsed, pods)
        for a in pods:
            for b in pods:
                got = ev.allowed(a, b)[0].get("TCP", [])
                for port in range(0, 16):
                    assert any(lo <= port <= hi for lo, hi in got) == _oracle(docs, a, b, port)


def test_address_block_math_matches_brute_force() -> None:
    rnd = random.Random(7)  # noqa: S311 - repeatable test data, not a secret
    base = int(ipaddress.ip_address("10.3.4.0"))

    def net() -> Any:
        size = rnd.randint(26, 32)
        return ipaddress.ip_network((base + (rnd.randrange(64) >> (32 - size) << (32 - size)), size))

    def hosts(*nets: Any) -> set[int]:
        return {a for x in nets for a in range(int(x.network_address), int(x.broadcast_address) + 1)}

    for _ in range(1500):
        cidr, far, holes = net(), net(), [net() for _ in range(rnd.randint(0, 6))]
        nets = [net() for _ in range(rnd.randint(0, 4))]
        want = hosts(cidr) - hosts(*holes)
        got, joined = n._block({"ipBlock": {"cidr": str(cidr), "except": [str(h) for h in holes]}}, "x")
        left = n._left(got, joined)
        assert {a for _, lo, hi in left for a in range(lo, hi + 1)} == want
        assert n.touches(left, far) == bool(want & hosts(far))
        assert n.inside(left, nets) == (want <= hosts(*nets))
        expected = "all" if hosts(far) <= want else "some" if hosts(far) & want else "none"
        assert n._covers(got, joined, left, far) == expected


@pytest.mark.parametrize(("selector", "want"), [
    ({}, True), ({"matchLabels": {"app": "web"}}, True), ({"matchLabels": {"app": "db"}}, False),
    ({"matchLabels": {"tier": "1"}}, None), ({"matchLabels": {"app": "db", "tier": "1"}}, False),
    ({"matchExpressions": [{"key": "tier", "operator": "DoesNotExist"}]}, None),
    ({"matchExpressions": [{"key": "app", "operator": "NotIn", "values": ["web"]}]}, False)])
def test_selector_on_labels_that_are_not_all_stated(selector: dict, want: bool | None) -> None:
    assert n.selector_matches(selector, {"app": "web"}, "x", stated=False) is want


def test_a_name_is_one_port_of_its_own_protocol() -> None:
    names = {"TCP": frozenset({"http"})}
    assert n.fits({"TCP": [(80, 80)]}, {}, names) and n.fits({"TCP": [(80, 81)]}, {"TCP": [(81, 81)]}, names)
    assert not n.fits({"TCP": [(80, 81)]}, {}, names)
    assert not n.fits({"UDP": [(53, 53)]}, {}, names) and not n.fits({"TCP": [(80, 80)], "UDP": [(53, 53)]}, {}, names)


def test_bounds_hold_for_every_answer_to_what_is_not_stated() -> None:
    """Leave out labels, port numbers or an address, then try the answers: each result lies between the two bounds."""
    rng = random.Random(11)  # noqa: S311 - repeatable test data, not a secret
    apps, teams, places = ("a", "b", "z"), ("x", "y"), ("10.0.0.5", "10.0.0.99", "192.0.2.9")
    outside = (ipaddress.ip_network("192.0.2.0/25"),)

    def peer() -> dict[str, Any]:
        pods = {"podSelector": rng.choice([{}, {"matchLabels": {"app": rng.choice(apps)}}])}
        return rng.choice([
            pods, {"namespaceSelector": {}, **pods}, {"namespaceSelector": {"matchLabels": {"team": rng.choice(teams)}}},
            {"ipBlock": {"cidr": rng.choice(["10.0.0.0/27", "192.0.2.0/24", "0.0.0.0/0"])}}])

    def rule(key: str) -> dict[str, Any]:
        ports = rng.sample([{"port": 80}, {"port": "http"}, {"port": "admin"}, {"port": "dns", "protocol": "UDP"},
                            {"port": 53, "protocol": "UDP"}, {"port": 81, "endPort": 90}], rng.randint(0, 2))
        return {key: [peer() for _ in range(rng.randint(0, 2))], "ports": ports}

    gaps = 0
    for _ in range(400):
        docs = [policy("shop", rng.choice([{}, {"matchLabels": {"app": rng.choice(apps)}}]), ["Ingress", "Egress"],
                       ingress=[rule("from") for _ in range(rng.randint(0, 2))], egress=[rule("to") for _ in range(rng.randint(0, 2))])
                for _ in range(rng.randint(1, 3))]
        parsed = n.parse_policies(docs)[0]
        other = n.Pod("shop", {"app": rng.choice(apps)}, {NS: "shop", "team": "x"}, {"http": 80, "dns": 53}, "10.0.0.6")
        blank = n.Pod("shop", {}, {NS: "shop"}, None, None, labels_stated=False, namespace_labels_stated=False)
        ev = n.Evaluator(parsed, [blank, other])
        for _ in range(12):
            ports = {k: v for k, v in (("http", rng.choice([80, 85])), ("admin", rng.choice([80, 443])), ("dns", 53)) if rng.random() < 0.7}
            team = {NS: "shop", "team": rng.choice(teams)}
            full = n.Pod("shop", {"app": rng.choice(apps)}, team, ports, rng.choice(places))
            now = n.Evaluator(parsed, [full, other])
            for pair, real in (((blank, other), (full, other)), ((other, blank), (other, full))):
                low, high, _ = ev.allowed(*pair)
                least, most, _ = now.allowed(*real)
                assert not n.subtract(low, least) and ev.could_allow(*pair, most)
                gaps += bool(n.subtract(high, low))
            for way in ("Ingress", "Egress"):
                sure, maybe, names = ev.outside(blank, way, outside)
                least, most, _ = now.outside(full, way, outside)
                assert not n.subtract(sure, least) and n.fits(least, maybe, names)
                assert n.fits(now.anyone(full, way)[0], *ev.anyone(blank, way))
                assert ev.isolated(blank, way) in (None, now.isolated(full, way))
    assert gaps > 100
