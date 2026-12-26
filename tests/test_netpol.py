# Copyright 2026 Tyrvant Technologies LLC / The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Kubernetes NetworkPolicy evaluation: documented semantics, input errors, and a brute-force cross-check."""

from __future__ import annotations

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
    return n.allowed(n.parse_policies(docs)[0], src, dst)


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
    space, undetermined, _, _ = ask(ports({"port": "metrics"}), WEB, API)
    assert space == {} and undetermined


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


def test_broad_ip_blocks() -> None:
    def block(cidr: str) -> dict:
        return policy(types=["Egress"], egress=[{"to": [{"ipBlock": {"cidr": cidr}}]}])
    parsed, _ = n.parse_policies([block("0.0.0.0/0"), block("192.0.2.0/24"), block("::/0")])
    assert n.broad_ip_blocks(parsed) == [(1, "Egress"), (3, "Egress")]
    bad, _ = n.parse_policies([block("somewhere")])
    with pytest.raises(n.NetworkPolicyError):
        n.broad_ip_blocks(bad)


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
        for a in pods:
            for b in pods:
                got = n.allowed(parsed, a, b)[0].get("TCP", [])
                for port in range(0, 16):
                    assert any(lo <= port <= hi for lo, hi in got) == _oracle(docs, a, b, port)
