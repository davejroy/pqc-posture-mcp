# Copyright 2026 Tyrvant Technologies LLC / The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Brute-force equivalence and regression tests for the 4D firewall verifier.

The reference model enumerates one representative packet per equivalence class of the header
space (all rule boundaries lie inside the enumerated grid), so agreement on the grid is
agreement on the full IPv4/IPv6 x protocol x port space.
"""

from __future__ import annotations

import ipaddress
import random

import pytest

from pqc_posture_mcp import fw_verify as fw

BASE = int(ipaddress.ip_address("10.0.0.0"))
OUTSIDE = int(ipaddress.ip_address("11.0.0.0"))  # stands for every v4 address no CIDR mentions
V6 = "v6"
TCP, UDP, ICMP, GRE, SCTP = "tcp", "udp", "icmp", "gre", "sctp"
# GRE stands for every other portless protocol, SCTP for every other port-bearing one (DCCP, UDP-Lite)
PORT_REST = 8  # stands for ports 8..65535

ADDRS = [BASE + i for i in range(8)] + [OUTSIDE]
PACKETS = (
    [(4, s, d, p, po) for s in ADDRS for d in ADDRS for p in (TCP, UDP, SCTP) for po in range(9)]
    + [(4, s, d, p, None) for s in ADDRS for d in ADDRS for p in (ICMP, GRE)]
    + [(6, V6, V6, p, po) for p in (TCP, UDP, SCTP) for po in range(9)]
    + [(6, V6, V6, p, None) for p in (ICMP, GRE)]
)


def _rcidr(rng: random.Random) -> str:
    if rng.random() < 0.1:
        return "any"
    p = rng.choice([29, 30, 31, 32])
    a = BASE + rng.randrange(8)
    return str(ipaddress.ip_network(f"{ipaddress.ip_address(a)}/{p}", strict=False))


def _rport(rng: random.Random) -> str:
    if rng.random() < 0.15:
        return "any"
    a = rng.randrange(8)
    b = rng.randrange(a, 8)
    return f"{a}-{b}" if a != b else str(a)


def _addr_match(spec: str, ver: int, addr: object) -> bool:
    if spec == "any":
        return True
    if ver != 4:
        return False
    return ipaddress.ip_address(addr) in ipaddress.ip_network(spec)


def _port_ok(spec: str, po: int | None) -> bool:
    if spec == "any":
        return True
    lo, hi = (map(int, spec.split("-")) if "-" in spec else (int(spec),) * 2)
    return po is not None and lo <= po <= hi and po < PORT_REST


def matches(r: dict, pkt: tuple) -> bool:
    ver, s, d, pr, po = pkt
    if not (_addr_match(r["src"], ver, s) and _addr_match(r["dst"], ver, d)):
        return False
    for tok in r["proto"].split(","):
        if tok == "any":
            if r["port"] == "any" or (pr in (TCP, UDP, SCTP) and _port_ok(r["port"], po)):
                return True
        elif tok in (TCP, UDP):
            if pr == tok and _port_ok(r["port"], po):
                return True
        elif tok == pr:  # portless protocol named explicitly: port ignored
            return True
    return False


def first_match(rules: list[dict], pkt: tuple, skip: int | None = None) -> str | None:
    for i, r in enumerate(rules):
        if i != skip and matches(r, pkt):
            return r["action"]
    return None


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_firewall_verifier_matches_bruteforce(seed: int) -> None:
    rng = random.Random(seed)  # noqa: S311 - deterministic test fixture RNG
    for _ in range(70):
        n = rng.randint(2, 6)
        rules = [
            dict(id=f"R{i}", action=rng.choice(["allow", "deny"]), src=_rcidr(rng), dst=_rcidr(rng),
                 proto=rng.choice(["tcp", "udp", "icmp", "any", "tcp,udp", "tcp,icmp"]), port=_rport(rng))
            for i in range(n)
        ]
        flows = [
            dict(src=_rcidr(rng), dst=_rcidr(rng), proto=rng.choice(["tcp", "udp", "icmp"]), port=_rport(rng))
            for _ in range(rng.randint(0, 2))
        ]
        res = fw.verify_firewall_rules(rules, authorized_flows=flows)
        assert res["proof_exact"] is True

        sets = [[p for p in PACKETS if matches(r, p)] for r in rules]
        # 1. shadowing
        exp_shadow = [r["id"] for j, r in enumerate(rules)
                      if all(any(matches(rules[i], p) for i in range(j)) for p in sets[j])]
        assert res["shadowed_rule_ids"] == exp_shadow, (rules, exp_shadow, res["shadowed_rule_ids"])

        # 2. redundancy: deleting rule i changes no decision and no packet falls to the implicit policy
        exp_red = []
        for i, r in enumerate(rules):
            if r["id"] in exp_shadow:
                continue
            decided = [p for p in sets[i] if first_match(rules[:i], p) is None]
            if decided and all(first_match(rules[i + 1:], p) == r["action"] for p in decided):
                exp_red.append(r["id"])
        assert res["redundant_rule_ids"] == exp_red, (rules, exp_red, res["redundant_rule_ids"])

        # 3. default deny: the rule that completes coverage of the named IP versions is a deny
        versions = {4} | ({6} if any(r["src"] == "any" and r["dst"] == "any" for r in rules) else set())
        domain = [p for p in PACKETS if p[0] in versions]
        closing = None
        for k in range(len(rules)):
            if all(any(matches(rules[i], p) for i in range(k + 1)) for p in domain):
                closing = rules[k]
                break
        assert res["has_explicit_default_deny"] == (closing is not None and closing["action"] == "deny"), rules

        # 4. flow verdicts
        for chk, fl in zip(res["flow_register_checks"], flows, strict=True):
            outs = {first_match(rules, p) for p in PACKETS if matches({**fl, "action": "allow"}, p)}
            assert (outs == {"allow"}) == (chk["verdict"] == "allow"), (rules, fl, outs, chk)

        # 5. unauthorized exposure = allowed packets outside every register entry, attributed per rule
        reg = [{**fl, "action": "allow"} for fl in flows]
        exp_exp = []
        for i, r in enumerate(rules):
            if r["action"] != "allow":
                continue
            if any(first_match(rules[:i], p) is None and not any(matches(f, p) for f in reg) for p in sets[i]):
                exp_exp.append(r["id"])
        assert res["unauthorized_exposure_rule_ids"] == exp_exp, (rules, flows, exp_exp, res["unauthorized_exposure_rule_ids"])


def test_unauthorized_exposure_detected_for_broad_allow() -> None:
    rules = [
        {"id": "A", "action": "allow", "src": "10.0.0.0/8", "dst": "10.0.0.0/8", "proto": "tcp", "port": "any"},
        {"id": "D", "action": "deny", "src": "any", "dst": "any", "proto": "any", "port": "any"},
    ]
    res = fw.verify_firewall_rules(rules, authorized_flows=[{"src": "10.0.0.1", "dst": "10.0.0.2", "proto": "tcp", "port": 443}])
    assert res["verdict"] == "fail"
    assert res["unauthorized_exposure_rule_ids"] == ["A"]
    assert res["flow_register_checks"][0]["verdict"] == "allow"
    # without a register there is nothing to compare against
    assert fw.verify_firewall_rules(rules)["exposure_checked"] is False


def test_dogfood_ruleset_findings() -> None:
    rules = [
        {"id": "R1", "action": "allow", "src": "192.168.1.10", "dst": "192.168.2.20", "proto": "tcp", "port": 443},
        {"id": "R2", "action": "allow", "src": "192.168.1.11", "dst": "192.168.2.21", "proto": "udp", "port": 53},
        {"id": "R3", "action": "allow", "src": "192.168.1.0/24", "dst": "192.168.2.0/24", "proto": "any", "port": "any"},
        {"id": "R6", "action": "allow", "src": "0.0.0.0/0", "dst": "192.168.10.5", "proto": "tcp", "port": 8006},
        {"id": "DD", "action": "deny", "src": "any", "dst": "any", "proto": "any", "port": "any"},
    ]
    res = fw.verify_firewall_rules(rules)
    kinds = {(f["kind"], f["rule_id"]) for f in res["findings"]}
    assert ("admin_plane_exposure", "R6") in kinds
    assert ("broad_any_protocol_allow", "R3") in kinds
    assert res["redundant_rule_ids"] == ["R1", "R2"]
    assert res["verdict"] == "fail"
    assert next(f for f in res["findings"] if f["rule_id"] == "R6")["severity"] == "critical"


def test_admin_ports_configurable_and_mgmt_443() -> None:
    rules = [{"id": "W", "action": "allow", "src": "any", "dst": "10.9.9.9", "proto": "tcp", "port": 443},
             {"id": "DD", "action": "deny"}]
    assert not any(f["kind"] == "admin_plane_exposure" for f in fw.verify_firewall_rules(rules)["findings"])
    res = fw.verify_firewall_rules(rules, mgmt_hosts=["10.9.9.0/24"])
    assert any(f["kind"] == "admin_plane_exposure" and f["ports"] == [443] for f in res["findings"])
    rules2 = [{"id": "S", "action": "allow", "src": "any", "dst": "10.9.9.9", "proto": "tcp", "port": 22}, {"id": "DD", "action": "deny"}]
    assert not any(f["kind"] == "admin_plane_exposure" for f in fw.verify_firewall_rules(rules2, admin_ports=[3389])["findings"])


def test_protocol_parsing_numeric_ipv6_and_errors() -> None:
    # unsupported names are rejected, not silently dropped
    with pytest.raises(fw.FirewallVerifyError):
        fw.verify_firewall_rules([{"action": "allow", "proto": "tcp,bogus"}])
    # numeric protocols and named portless protocols are modelled
    res = fw.verify_firewall_rules([
        {"id": "G", "action": "deny", "dst": "10.0.0.5", "proto": "gre"},
        {"id": "G2", "action": "allow", "dst": "10.0.0.5", "proto": "47"},
        {"id": "DD", "action": "deny"},
    ])
    assert res["shadowed_rule_ids"] == ["G2"]
    # 'any' covers IPv6 too
    res6 = fw.verify_firewall_rules([
        {"id": "A6", "action": "allow", "src": "any", "dst": "2001:db8::/32", "proto": "tcp", "port": 443},
        {"id": "DD", "action": "deny"},
    ], authorized_flows=[{"src": "2001:db8::1", "dst": "2001:db8::2", "proto": "tcp", "port": 443}])
    assert res6["flow_register_checks"][0]["verdict"] == "allow"
    assert res6["has_explicit_default_deny"] is True
    # v4-only deny does not close IPv6 space that rules mention
    res7 = fw.verify_firewall_rules([
        {"id": "A6", "action": "allow", "src": "2001:db8::1", "dst": "2001:db8::2", "proto": "tcp", "port": 22},
        {"id": "D4", "action": "deny", "src": "0.0.0.0/0", "dst": "0.0.0.0/0"},
    ])
    assert res7["has_explicit_default_deny"] is False
    for bad in ({"action": "allow", "src": ""}, {"action": "allow", "port": "22/tcp"}, {"action": "allow", "proto": "300"},
                {"action": "allow", "port": "0x50"}):
        with pytest.raises(fw.FirewallVerifyError):
            fw.verify_firewall_rules([bad])
    with pytest.raises(fw.FirewallVerifyError):
        fw.verify_firewall_rules([{"id": "X", "action": "allow"}, {"id": "X", "action": "deny"}])
    with pytest.raises(fw.FirewallVerifyError):
        fw.verify_firewall_rules([{"action": "deny"}], authorized_flows=["x"])  # type: ignore[list-item]
    # port lists
    res8 = fw.verify_firewall_rules([{"id": "P", "action": "allow", "src": "10.0.0.1", "dst": "10.0.0.2", "proto": "tcp", "port": "80,443"},
                                     {"id": "DD", "action": "deny"}],
                                    authorized_flows=[{"src": "10.0.0.1", "dst": "10.0.0.2", "proto": "tcp", "port": [80, 443]}])
    assert res8["flow_register_checks"][0]["verdict"] == "allow"
    assert res8["unauthorized_exposure_rule_ids"] == []


def test_icmp_is_portless() -> None:
    rules = [{"id": "A", "action": "allow", "proto": "any", "port": 443}, {"id": "I", "action": "allow", "proto": "icmp", "port": 7},
             {"id": "DD", "action": "deny"}]
    res = fw.verify_firewall_rules(rules, authorized_flows=[{"src": "1.1.1.1", "dst": "2.2.2.2", "proto": "icmp", "port": 99}])
    chk = res["flow_register_checks"][0]
    assert chk["verdict"] == "allow" and chk["matched_rule"] == "I"


def test_work_budget_bounds_runtime_and_is_reported() -> None:
    rules = [dict(action="deny", src=f"10.0.{i // 200}.{i % 200}", dst=f"10.1.{i // 200}.{i % 200}", proto="tcp",
                  port=str(1000 + i)) for i in range(450)]
    rules += [dict(action="allow", src="10.0.0.0/8", dst="10.0.0.0/8", proto="tcp", port=f"0-{60000 + k}") for k in range(50)]
    flows = [dict(src="10.0.0.0/8", dst="10.0.0.0/8", proto="tcp", port="any") for _ in range(500)]
    res = fw.verify_firewall_rules(rules, authorized_flows=flows, max_box_ops=200_000)
    assert res["proof_exact"] is False
    assert res["box_operations"] <= 200_000 + 50_000
    assert any(f["kind"] == "verification_budget_exceeded" for f in res["findings"])
    assert res["verdict"] == "fail"
    assert len(res["findings"]) <= fw.MAX_FINDINGS
