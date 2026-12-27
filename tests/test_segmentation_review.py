# Copyright 2026 Tyrvant Technologies LLC / The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Segmentation design review: every rule fires, stays quiet when it should, and unknowns never pass."""

from __future__ import annotations

import ast
import copy
import ipaddress
import json
import os
import random
import time
from pathlib import Path
from typing import Any

import pytest

from pqc_posture_mcp import netpol, segmentation, segmentation_cli, standards
from pqc_posture_mcp import segmentation as seg

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples" / "segmentation-review"


@pytest.fixture(autouse=True)
def _fixed_today(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PQC_TODAY", "2026-12-26")


def good() -> dict[str, Any]:
    """A small design with no open finding. Each test breaks exactly one thing in it."""
    flow = {"transport": "tls", "kex": "X25519MLKEM768", "kex_evidence": "probed", "fallback": "none",
            "decrypted_on_path": "no", "auth": "mutual",
            "auth_sig": "ml-dsa-65", "authorize_on": "identity", "owner": "team", "purpose": "work"}
    deny = {"ingress_default": "deny", "egress_default": "deny", "intra_segment": "deny"}
    return {
        "schema": seg.SCHEMA, "profile": "T",
        "segments": [{"id": "front", "tier": "workload", **deny}, {"id": "vault", "tier": "sensitive", **deny},
                     {"id": "brain", "tier": "control", **deny}],
        "workloads": [{"id": "app", "segment": "front", "credential_ttl_hours": 24},
                      {"id": "data", "segment": "vault", "credential_ttl_hours": 24},
                      {"id": "pdp-1", "segment": "brain", "role": "pdp", "credential_ttl_hours": 24},
                      {"id": "pdp-2", "segment": "brain", "role": "pdp", "credential_ttl_hours": 24}],
        "enforcement": [{"id": "agent", "kind": "host", "segments": ["front", "vault", "brain"], "mode": "enforce",
                         "on_failure": "closed", "logs": "yes"}],
        "flows": [{"id": "read", "src": "app", "dst": "data", "port": 5432, **flow}],
        "trust_anchors": [{"id": "root", "alg": "ml-dsa-87", "expires": "2040-01-01"}],
        "operations": {"break_glass_tested": "yes", "rollback_plan": "yes", "monitor_first": "yes"},
    }


def review(d: dict[str, Any], **kw: Any) -> dict[str, Any]:
    return seg.review_design(d, **kw)


def hits(res: dict[str, Any], rule: str, status: str = "open") -> dict[str, tuple[str, str]]:
    return {t["id"]: (f["severity"], t.get("note", "")) for f in res["findings"]
            if f["rule"] == rule and f["status"] == status for t in f["targets"]}


def with_(path: str, value: Any, base: dict[str, Any] | None = None) -> dict[str, Any]:
    """Set 'flows.0.kex' style paths on a copy of the good design. value ... removes the key."""
    d = copy.deepcopy(base or good())
    *head, last = path.split(".")
    cur: Any = d
    for part in head:
        cur = cur[int(part)] if part.isdigit() else cur[part]
    key: Any = int(last) if last.isdigit() else last
    if value is ...:
        del cur[key]
    else:
        cur[key] = value
    return d


def test_good_design_has_no_open_findings() -> None:
    res = review(good())
    assert res["verdict"] == "no_open_findings" and res["findings"] == [] and res["questions"] == []
    assert res["coverage"]["flows_at_profile_floor"] == "1/1"


@pytest.mark.parametrize(("path", "value", "rule", "target", "severity"), [
    ("segments.1.ingress_default", "allow", "SEG-01", "vault", "high"),
    ("segments.0.egress_default", "allow", "SEG-01", "front", "medium"),
    ("enforcement.0.segments", ["front", "brain"], "SEG-02", "vault", "critical"),
    ("enforcement.0.segments", ["vault", "brain"], "SEG-02", "front", "high"),
    ("enforcement.0.mode", "monitor", "SEG-03", "agent", "medium"),
    ("enforcement.0.mode", "monitor", "SEG-02", "brain", "critical"),
    ("enforcement.0.on_failure", "open", "SEG-04", "agent", "high"),
    ("segments.2.intra_segment", "allow", "SEG-05", "brain", "high"),
    ("enforcement.0.kind", "gateway", "SEG-05", "brain", "high"),
    ("flows.0.port", "any", "SEG-06", "read", "high"),
    ("flows.0.proto", "any", "SEG-06", "read", "high"),
    ("workloads.2.segment", "front", "SEG-07", "front", "high"),
    ("flows.0.authorize_on", "network", "SEG-09", "read", "high"),
    ("enforcement.0.logs", "no", "SEG-10", "agent", "medium"),
    ("flows.0.owner", "", "SEG-11", "read", "low"),
    ("flows.0.auth", "none", "ID-01", "read", "high"),
    ("flows.0.auth", "server", "ID-01", "read", "high"),
    ("workloads.0.credential_ttl_hours", 8760, "ID-02", "app", "medium"),
    ("workloads.0.credential_ttl_hours", 500, "ID-02", "app", "low"),
    ("flows.0.kex", "X25519", "PQC-01", "read", "high"),
    ("flows.0.kex", "MLKEM512", "PQC-01", "read", "medium"),
    ("flows.0.kex", "none", "PQC-01", "read", "critical"),
    ("flows.0.fallback", "classical", "PQC-02", "read", "high"),
    ("flows.0.fallback", "plaintext", "PQC-02", "read", "critical"),
    ("flows.0.auth_sig", "ecdsa-p256", "PQC-05", "read", "low"),
    ("trust_anchors.0.alg", "rsa-4096", "PQC-06", "root", "high"),
    ("operations.break_glass_tested", "no", "OPS-01", "design", "medium"),
    ("operations.rollback_plan", "no", "OPS-02", "design", "medium"),
    ("operations.monitor_first", "no", "OPS-02", "design", "medium"),
    ("workloads.3.role", "admin", "OPS-03", "pdp-1", "low"),
])
def test_each_rule_fires(path: str, value: Any, rule: str, target: str, severity: str) -> None:
    found = hits(review(with_(path, value)), rule)
    assert found[target][0] == severity


@pytest.mark.parametrize(("path", "rule", "target"), [
    ("segments.0.ingress_default", "SEG-01", "front"), ("segments.2.intra_segment", "SEG-05", "brain"),
    ("enforcement.0.mode", "SEG-02", "vault"), ("enforcement.0.on_failure", "SEG-04", "agent"),
    ("enforcement.0.logs", "SEG-10", "agent"), ("workloads.1.credential_ttl_hours", "ID-02", "data"),
    ("flows.0.kex", "PQC-01", "read"), ("flows.0.fallback", "PQC-02", "read"), ("flows.0.auth", "ID-01", "read"),
    ("flows.0.auth_sig", "PQC-05", "read"), ("flows.0.authorize_on", "SEG-09", "read"),
    ("trust_anchors.0.alg", "PQC-06", "root"), ("trust_anchors", "PQC-06", "design"),
    ("operations.break_glass_tested", "OPS-01", "design"),
])
def test_missing_answers_become_questions_not_passes(path: str, rule: str, target: str) -> None:
    res = review(with_(path, ...))
    assert target in hits(res, rule, "unknown")
    assert res["verdict"] in ("incomplete", "not_ready")
    assert any(q["target"] == target and q["rule"] == rule and q["question"] for q in res["questions"])


def test_unproven_claim_is_not_a_clean_result() -> None:
    res = review(with_("flows.0.kex_evidence", "configured"))
    assert res["verdict"] == "unproven" and "read" in hits(res, "PQC-08", "unproven")
    assert res["coverage"]["flows_proven_by_probe"] == "0/1"


def test_long_lived_data_raises_classical_to_critical() -> None:
    d = with_("flows.0.kex", "X25519")
    d["flows"][0]["shelf_life_years"] = 5
    assert hits(review(d), "PQC-01")["read"][0] == "high"
    assert hits(review(d, horizon_year=2031), "PQC-01")["read"][0] == "critical"


def test_profile_s_is_stricter_and_names_the_exception() -> None:
    res = review(good(), profile="S")
    assert hits(res, "PQC-01")["read"][0] == "medium"  # hybrid 768 is below ML-KEM-1024
    assert "read" in hits(res, "PQC-05") and "read" in hits(res, "PQC-09", "unknown")
    d = with_("flows.0.kex", "SecP384r1MLKEM1024")
    assert "E-15" in hits(review(d, profile="S"), "PQC-01")["read"][1]
    d["flows"][0].update(kex="MLKEM1024", auth_sig="ml-dsa-87", cipher="aes-256-gcm")
    assert review(d, profile="S")["verdict"] == "no_open_findings"
    d["flows"][0]["cipher"] = "chacha20-poly1305"
    assert hits(review(d, profile="S"), "PQC-09")["read"][0] == "medium"


def test_wireguard_psk_only_counts_when_delivered_safely() -> None:
    d = with_("flows.0.transport", "wireguard")
    d["flows"][0].update(kex="CPSK", psk_delivery="out-of-band")
    assert review(d)["verdict"] == "no_open_findings"
    d["flows"][0]["psk_delivery"] = "classical"
    assert hits(review(d), "PQC-04")["read"][0] == "high"
    del d["flows"][0]["psk_delivery"]
    assert "read" in hits(review(d), "PQC-04", "unknown")
    assert hits(review(d, profile="S"), "PQC-01")["read"][0] == "high"


def test_decryption_on_the_way_is_judged_by_the_second_leg() -> None:
    d = with_("flows.0.decrypted_on_path", "yes")
    assert "read" in hits(review(d), "PQC-03", "unknown")
    d["flows"][0]["onward_kex"] = "none"
    assert hits(review(d), "PQC-03")["read"][0] == "critical"
    d["flows"][0]["onward_kex"] = "X25519MLKEM768"
    assert not hits(review(d), "PQC-03")


def test_key_delivery_must_not_be_the_weak_link() -> None:
    d = good()
    d["segments"].append({"id": "keys", "tier": "control", "ingress_default": "deny", "egress_default": "deny"})
    d["workloads"].append({"id": "store", "segment": "keys", "role": "kms", "credential_ttl_hours": 24})
    d["enforcement"][0]["segments"].append("keys")
    d["flows"][0]["kex"] = "SecP384r1MLKEM1024"
    d["flows"].append({**d["flows"][0], "id": "fetch", "src": "app", "dst": "store", "port": 8200, "kex": "X25519MLKEM768"})
    assert hits(review(d), "PQC-07")["fetch"][0] == "high"
    d["workloads"][-1]["role"] = "ca"  # a CA may never see a private key, so the review asks
    assert "fetch" in hits(review(d), "PQC-07", "unknown")
    d["flows"][1]["carries_keys"] = "no"
    assert review(d)["verdict"] == "no_open_findings"


def test_paths_to_the_control_plane() -> None:
    d = good()
    d["segments"].append({"id": "outside", "tier": "untrusted"})
    inbound = {**d["flows"][0], "id": "in", "src": "outside", "dst": "app", "port": 443}
    onward = {**d["flows"][0], "id": "ask", "src": "app", "dst": "pdp-1", "port": 8443}
    d["flows"] += [inbound, onward]
    assert hits(review(d), "SEG-08")["pdp-1"] == ("low", "outside -> app -> pdp-1 (2 hops, each hop would have to be compromised)")
    onward["authorize_on"] = "network"
    assert hits(review(d), "SEG-08")["pdp-1"][0] == "medium"
    inbound["dst"] = "pdp-1"
    assert hits(review(d), "SEG-08")["pdp-1"][0] == "critical"
    d["segments"][-1].update(tier="user", ingress_default="deny", egress_default="deny")
    assert hits(review(d), "SEG-08")["pdp-1"][0] == "high"
    d["workloads"][2]["role"] = "idp"  # people have to reach sign-in
    assert "pdp-1" not in hits(review(d), "SEG-08")


def test_reach_and_chokepoints() -> None:
    d = good()
    d["segments"].append({"id": "outside", "tier": "untrusted"})
    d["flows"].append({**d["flows"][0], "id": "in", "src": "outside", "dst": "app", "port": 443})
    res = review(d)
    assert res["reach"]["per_node"]["outside"] == {"direct": 1, "reachable": 2}
    assert res["reach"]["flat_network_reach"] == 4
    assert len(res["chokepoints"]) == 1


@pytest.mark.parametrize(("users", "rest"), [(26, 0), (seg.MAX_LISTED + 5, 5)])
def test_chokepoints_are_complete_or_say_they_are_not(users: int, rest: int) -> None:
    d = good()
    d["segments"].append({"id": "desks", "tier": "user", "ingress_default": "deny", "egress_default": "deny", "intra_segment": "deny"})
    d["enforcement"][0]["segments"].append("desks")
    for i in range(users):
        d["workloads"].append({"id": f"u{i}", "segment": "desks"})
        d["flows"].append({**d["flows"][0], "id": f"f{i}", "src": f"u{i}", "dst": "data"})
    res = review(d)
    assert len({c["src"] for c in res["chokepoints"]}) == users - rest and res["chokepoints_not_shown"] == rest
    text = seg.to_markdown(res)
    assert ("Controlling these flows cuts every listed path" in text) is (rest == 0)
    assert (f"It takes all {users} flows" in text and "- and 5 more" in text) is (rest > 0)
    assert res["questions_not_shown"] == max(0, res["counts"]["unknown"] - seg.MAX_LISTED)


def test_open_questions_past_the_limit_are_counted() -> None:
    d = good()
    d["flows"] = [{"id": f"f{i}", "src": "app", "dst": "data", "port": i + 1} for i in range(100)]
    res = review(d)
    assert len(res["questions"]) == seg.MAX_LISTED and res["questions_not_shown"] > 0
    assert f"- and {res['questions_not_shown']} more" in seg.to_markdown(res)


# ---------------------------------------------------------------- exceptions
def _exception(**kw: Any) -> dict[str, Any]:
    d = with_("flows.0.fallback", "classical")
    d["exceptions"] = [{"id": "x1", "rule": "PQC-02", "targets": ["read"], "owner": "o", "control": "c",
                        "expires": "2027-06-30", **kw}]
    return d


def test_complete_exception_accepts_but_still_lists() -> None:
    res = review(_exception())
    assert res["verdict"] == "no_open_findings" and "read" in hits(res, "PQC-02", "accepted")


@pytest.mark.parametrize(("change", "rule"), [
    ({"owner": ""}, "EXC-01"), ({"expires": None}, "EXC-01"), ({"expires": "2026-12-25"}, "EXC-02"),
    ({"targets": ["nope"]}, "EXC-03"), ({"rule": "SEG-04"}, "EXC-03"),
])
def test_bad_exceptions_do_not_accept_anything(change: dict, rule: str) -> None:
    res = review(_exception(**change))
    assert "x1" in hits(res, rule) and "read" in hits(res, "PQC-02")
    assert res["verdict"] == "not_ready"


def test_exception_never_clears_a_critical_finding() -> None:
    d = _exception(rule="PQC-01")
    d["flows"][0].update(kex="none", transport="none", fallback="none")
    severity, note = hits(review(d), "PQC-01")["read"]
    assert severity == "critical" and "does not clear" in note


# ---------------------------------------------------------------- policy versus design
def _k8s(allow_port: int = 5432, isolate: bool = True) -> dict[str, Any]:
    d = good()
    for i, ns in ((0, "front"), (1, "vault")):
        d["workloads"][i]["k8s"] = {"namespace": ns, "labels": {"app": d["workloads"][i]["id"]}}

    for i in (2, 3):
        d["workloads"][i]["k8s"] = "no"  # the policy decision points run outside the cluster

    def pol(ns: str, **spec: Any) -> dict:
        return {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "metadata": {"namespace": ns},
                "spec": {"podSelector": {}, **spec}}

    def peer(ns: str) -> list[dict]:
        return [{"namespaceSelector": {"matchLabels": {netpol.NS_NAME_LABEL: ns}}}]
    ports = [{"port": allow_port}]
    d["network_policies"] = [pol("front", policyTypes=["Ingress", "Egress"], egress=[{"to": peer("vault"), "ports": ports}])]
    if isolate:
        d["network_policies"].append(pol("vault", policyTypes=["Ingress", "Egress"], ingress=[{"from": peer("front"), "ports": ports}]))
    return d


def test_matching_policy_is_quiet() -> None:
    res = review(_k8s())
    assert res["verdict"] == "no_open_findings" and res["policy_check"]["kubernetes"]["pairs_compared"] == 2


def test_policy_wider_and_narrower_than_the_design() -> None:
    res = review(_k8s(allow_port=6000))
    assert hits(res, "POL-01")["data"] == ("high", "from app: TCP 6000") and "read" in hits(res, "POL-02")


def test_unisolated_workload_reported_once() -> None:
    res = review(_k8s(allow_port=6000, isolate=False))
    assert hits(res, "POL-03")["data"][0] == "high" and "data" not in hits(res, "POL-01")


def test_policy_gaps_are_questions() -> None:
    d = _k8s()
    d["network_policies"].append({"apiVersion": "cilium.io/v2", "kind": "CiliumNetworkPolicy"})
    assert "design" in hits(review(d), "POL-07", "unknown")
    d = _k8s()
    d["network_policies"][1]["spec"]["ingress"][0]["ports"] = [{"port": "pg"}]
    res = review(d)
    assert "data" in hits(res, "POL-07", "unknown") and not hits(res, "POL-02")
    d["workloads"][1]["k8s"]["ports"] = {"pg": 5432}
    assert review(d)["verdict"] == "no_open_findings"


def test_oversized_designs_are_refused_not_ground_through(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(seg, "MAX_EXPANDED_FLOWS", 0)
    with pytest.raises(seg.DesignError, match="too many workload pairs"):
        review(_k8s())
    monkeypatch.setattr(seg, "MAX_POLICY_PAIRS", 1)
    with pytest.raises(seg.DesignError, match="too many Kubernetes workloads"):
        review(_k8s())
    with pytest.raises(seg.DesignError, match="more than"):
        review(with_("flows", [good()["flows"][0]] * (seg.MAX_FLOWS + 1)))


def _firewall(rules: list[dict]) -> dict[str, Any]:
    d = good()
    d["workloads"][0]["address"], d["workloads"][1]["address"] = "192.0.2.10", "198.51.100.10"
    d["firewall_rules"] = rules
    return d


def test_firewall_rules_compared_with_the_design() -> None:
    allow = {"action": "allow", "src": "192.0.2.10", "dst": "198.51.100.10", "proto": "tcp", "port": 5432}
    deny = {"action": "deny", "src": "any", "dst": "any", "proto": "any", "port": "any"}
    assert review(_firewall([allow, deny]))["verdict"] == "no_open_findings"
    assert "read" in hits(review(_firewall([deny])), "POL-02")
    wide = {**allow, "src": "192.0.2.0/24"}
    assert "rule-1" in hits(review(_firewall([wide, deny])), "POL-01")
    assert "design" in hits(review(_firewall([allow])), "POL-04")
    d = _firewall([allow, deny])
    del d["workloads"][0]["address"]
    assert "read" in hits(review(d), "POL-07", "unknown")


# ---------------------------------------------------------------- designs that must not pass
def _after() -> dict[str, Any]:
    """The clean example without its policy files, so each test can add its own policy."""
    d = json.loads(json.dumps(seg.load_design_file(EXAMPLES / "after.yaml"), default=str))
    del d["network_policies"]
    return d


def _row(d: dict[str, Any], section: str, rid: str) -> dict[str, Any]:
    return next(x for x in d[section] if x["id"] == rid)


@pytest.mark.parametrize(("path", "rule", "target"), [
    ("flows.0.decrypted_on_path", "PQC-03", "read"), ("flows.0.transport", "PQC-01", "read"),
    ("trust_anchors.0.expires", "PQC-06", "root"),
])
def test_left_out_answers_are_asked_for(path: str, rule: str, target: str) -> None:
    res = review(with_(path, ...))
    assert target in hits(res, rule, "unknown") and res["verdict"] == "incomplete"


def test_shelf_life_is_asked_when_it_could_make_a_finding_critical() -> None:
    d = with_("flows.0.kex", "X25519")
    d["exceptions"] = [{"id": "x1", "rule": "PQC-01", "targets": ["read"], "owner": "o", "control": "c", "expires": "2027-06-30"}]
    assert review(d)["verdict"] == "incomplete" and "read" in hits(review(d), "PQC-01", "unknown")
    d["flows"][0]["shelf_life_years"] = 1
    assert "read" not in hits(review(d), "PQC-01", "unknown")


@pytest.mark.parametrize(("port", "severity", "note"), [
    ("1-65535", "high", "any port"), ("1-32767,40000-65535", "high", "any port"), ("49152-65535", "medium", "16384 ports"),
    ("8000-8100", "medium", "101 ports"), ("8000-8099", None, None),
])
def test_wide_port_ranges(port: str, severity: str | None, note: str | None) -> None:
    found = hits(review(with_("flows.0.port", port)), "SEG-06")
    assert found == ({"read": (severity, note)} if severity else {})


@pytest.mark.parametrize(("tier", "severity"), [("untrusted", "critical"), ("user", "high")])
def test_control_plane_in_an_outer_segment(tier: str, severity: str) -> None:
    d = good()
    d["segments"].append({"id": "edge", "tier": tier, "ingress_default": "deny", "egress_default": "deny"})
    d["workloads"].append({"id": "edge-ca", "segment": "edge", "role": "ca"})
    d["enforcement"][0]["segments"].append("edge")
    res = review(d)
    assert hits(res, "SEG-07")["edge-ca"][0] == severity and "edge-ca" in hits(res, "ID-02", "unknown")


def test_admin_role_excuses_a_user_segment_only() -> None:
    d = good()
    d["segments"].append({"id": "desk", "tier": "user", "ingress_default": "deny", "egress_default": "deny"})
    d["workloads"].append({"id": "boss", "segment": "desk", "role": "admin"})
    d["enforcement"][0]["segments"].append("desk")
    d["flows"].append({**d["flows"][0], "id": "manage", "src": "boss", "dst": "pdp-1", "port": 22})
    assert "pdp-1" not in hits(review(d), "SEG-08")
    d["segments"][-1]["tier"] = "untrusted"
    assert hits(review(d), "SEG-08")["pdp-1"][0] == "critical"


def test_sensitive_segment_must_not_face_the_outside() -> None:
    d = good()
    d["segments"].append({"id": "outside", "tier": "untrusted"})
    d["flows"].append({**d["flows"][0], "id": "in", "src": "outside", "dst": "data", "port": 443})
    assert hits(review(d), "SEG-08")["data"] == ("high", "outside -> data (1 hop)")
    d["flows"][-1]["dst"] = "app"  # through a front end is fine
    assert "data" not in hits(review(d), "SEG-08")


@pytest.mark.parametrize("names", [("aaa", "zzz"), ("zzz", "aaa")])
def test_every_last_hop_to_the_control_plane_is_judged(names: tuple[str, str]) -> None:
    checked, unchecked = names
    d = good()
    d["segments"].append({"id": "outside", "tier": "untrusted"})
    for w, on in ((checked, "identity"), (unchecked, "network")):
        d["workloads"].append({"id": w, "segment": "front", "credential_ttl_hours": 24})
        d["flows"] += [{**d["flows"][0], "id": f"in-{w}", "src": "outside", "dst": w},
                       {**d["flows"][0], "id": f"ask-{w}", "src": w, "dst": "pdp-1", "authorize_on": on}]
    severity, note = hits(review(d), "SEG-08")["pdp-1"]
    assert severity == "medium" and unchecked in note


def test_open_segment_is_part_of_the_path() -> None:
    d = good()
    d["segments"].append({"id": "outside", "tier": "untrusted"})
    d["workloads"].append({"id": "app-2", "segment": "front", "credential_ttl_hours": 24})
    d["flows"] += [{**d["flows"][0], "id": "in", "src": "outside", "dst": "app"},
                   {**d["flows"][0], "id": "ask", "src": "app-2", "dst": "pdp-1"}]
    assert "pdp-1" not in hits(review(d), "SEG-08")
    d["segments"][0]["intra_segment"] = "allow"
    res = review(d)
    assert "outside -> app -> app-2 -> pdp-1" in hits(res, "SEG-08")["pdp-1"][1]
    assert res["reach"]["per_node"]["outside"]["reachable"] == 4


def test_segment_without_listed_workloads_is_not_a_single_host() -> None:
    d = good()
    d["segments"].append({"id": "farm", "tier": "workload", "ingress_default": "deny", "egress_default": "deny", "intra_segment": "allow"})
    d["enforcement"][0]["segments"].append("farm")
    d["flows"].append({**d["flows"][0], "id": "bulk", "src": "farm", "dst": "data"})
    res = review(d)
    assert "farm" in hits(res, "SEG-05") and hits(res, "SEG-06")["bulk"] == ("medium", "whole source segment")


def test_key_delivery_counts_the_leg_after_decryption() -> None:
    d = with_("flows.0.kex", "SecP384r1MLKEM1024")
    d["flows"].append({**d["flows"][0], "id": "fetch", "dst": "pdp-1", "carries_keys": "yes"})
    assert not hits(review(d), "PQC-07")
    d["flows"][1].update(decrypted_on_path="yes", onward_kex="X25519MLKEM768")
    assert hits(review(d), "PQC-07")["fetch"][0] == "high"


@pytest.mark.parametrize("transport", ["ssh", "wireguard", "tls"])
def test_ml_kem_512_is_below_target_everywhere(transport: str) -> None:
    d = with_("flows.0.kex", "MLKEM512")
    d["flows"][0]["transport"] = transport
    res = review(d)
    assert hits(res, "PQC-01")["read"][0] == "medium" and res["coverage"]["flows_at_profile_floor"] == "0/1"


def test_psk_after_decryption_is_asked_about() -> None:
    d = with_("flows.0.transport", "wireguard")
    d["flows"][0].update(decrypted_on_path="yes", onward_kex="CPSK")
    assert "read" in hits(review(d), "PQC-04", "unknown")


@pytest.mark.parametrize(("change", "severity"), [
    ({"expires": "2020-01-01"}, "high"), ({"alg": "ml-dsa-44"}, "medium"), ({"alg": "ml-dsa-87, rsa-4096"}, "high"),
])
def test_trust_anchor_states(change: dict, severity: str) -> None:
    d = good()
    d["trust_anchors"][0].update(change)
    assert hits(review(d, profile="S"), "PQC-06")["root"][0] == severity


@pytest.mark.parametrize(("cipher", "ok"), [
    ("aes-256-gcm", True), ("TLS_AES_256_GCM_SHA384", True), ("aes-128-gcm, aes-256-gcm", False),
    ("chacha20-poly1305 or aes-256-gcm", False), (["aes-256-gcm", "aes-128-gcm"], False),
])
def test_a_cipher_list_is_as_good_as_its_weakest_entry(cipher: Any, ok: bool) -> None:
    d = with_("flows.0.cipher", cipher)
    assert ("read" not in hits(review(d, profile="S"), "PQC-09")) is ok


# ---------------------------------------------------------------- policy gaps that must not pass
def _pol(ns: str, **spec: Any) -> dict[str, Any]:
    return {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "metadata": {"namespace": ns},
            "spec": {"podSelector": {}, "policyTypes": ["Ingress", "Egress"], **spec}}


def test_workload_without_a_k8s_answer_is_a_question() -> None:
    d = _k8s()
    del d["workloads"][1]["k8s"]
    res = review(d)
    assert "data" in hits(res, "POL-07", "unknown") and res["verdict"] == "incomplete"


def test_flow_from_outside_the_cluster_is_checked() -> None:
    d = _k8s()
    d["segments"].append({"id": "outside", "tier": "untrusted"})
    d["flows"].append({**d["flows"][0], "id": "in", "src": "outside", "dst": "app", "port": 443})
    assert "no ingress rule for app" in hits(review(d), "POL-02")["in"][1]
    spec = d["network_policies"][0]["spec"]
    spec["ingress"] = [{"ports": [{"port": 443}]}]
    res = review(d)
    assert "in" not in hits(res, "POL-02") and not hits(res, "POL-06")  # the listed flow needs exactly this opening
    spec["ingress"] = [{"from": [{"ipBlock": {"cidr": "0.0.0.0/0", "except": ["10.0.0.0/8"]}}], "ports": [{"port": 443}]}]
    assert not hits(review(d), "POL-02") and not hits(review(d), "POL-06")
    spec["ingress"] = [{"ports": [{"port": 443}, {"port": 22}]}]
    assert hits(review(d), "POL-06") == {"policy-1": ("medium", "ingress from every address")}
    spec["ingress"] = [{"from": [{"ipBlock": {"cidr": "8.0.0.0/7"}}], "ports": [{"port": 443}]}]
    assert "in" in hits(review(d), "POL-07", "unknown")
    d["segments"][-1]["cidrs"] = ["8.8.8.0/24"]
    assert "in" not in hits(review(d), "POL-07", "unknown") and "in" not in hits(review(d), "POL-02")


def test_policy_open_to_everyone() -> None:
    d = _k8s()
    d["network_policies"][1]["spec"]["ingress"] = [{}]
    assert hits(review(d), "POL-06") == {"policy-2": ("high", "ingress from every address")}
    d["network_policies"][1]["spec"]["ingress"] = [{"from": [{"ipBlock": {"cidr": "10.0.0.0/8"}}]}]
    assert hits(review(d), "POL-06")["policy-2"] == ("high", "ingress from a very wide range")


def test_ip_block_over_declared_workloads() -> None:
    d = _k8s()
    d["workloads"][0]["address"], d["workloads"][1]["address"] = "10.1.0.5", "10.2.0.5"
    vault = d["network_policies"][1]["spec"]
    peer = vault["ingress"][0]["from"]
    assert review(d)["verdict"] == "no_open_findings"
    d["network_policies"][0]["spec"]["egress"] = [{}]
    vault["ingress"] = [{"from": peer, "ports": [{"port": 5432}]}, {"from": [{"ipBlock": {"cidr": "10.1.0.0/16"}}]}]
    assert "may also let app in" in hits(review(d), "POL-07", "unknown")["data"][1]
    vault["ingress"][1]["from"][0]["ipBlock"]["except"] = ["10.1.0.0/24"]
    assert "data" not in hits(review(d), "POL-07", "unknown")
    vault["ingress"] = [{"from": [{"ipBlock": {"cidr": "10.1.0.0/16"}}], "ports": [{"port": 5432}]}]
    res = review(d)
    assert "read" in hits(res, "POL-07", "unknown") and "read" not in hits(res, "POL-02")
    del d["workloads"][0]["address"]
    assert "design" in hits(review(d), "POL-07", "unknown")


def test_ip_block_to_a_declared_outside_workload() -> None:
    d = _k8s()
    d["workloads"][2].update(address="192.0.2.50")
    egress = d["network_policies"][0]["spec"]["egress"]
    egress.append({"to": [{"ipBlock": {"cidr": "192.0.2.0/24"}}], "ports": [{"port": 8443}]})
    assert hits(review(d), "POL-01")["app"] == ("high", "to pdp-1: TCP 8443")
    d["flows"].append({**d["flows"][0], "id": "ask", "dst": "pdp-1", "port": 8443})
    assert "app" not in hits(review(d), "POL-01") and "ask" not in hits(review(d), "POL-02")
    d["workloads"][2].pop("address")
    d["segments"][2]["cidrs"] = ["192.0.2.0/24"]
    assert "ask" in hits(review(d), "POL-07", "unknown")  # k8s: no, and no address


def test_labels_must_be_text() -> None:
    d = _k8s()
    d["workloads"][0]["k8s"]["labels"]["internal"] = True
    with pytest.raises(seg.DesignError, match="must be text"):
        review(d)


_ALLOW = {"action": "allow", "src": "192.0.2.10", "dst": "198.51.100.10", "proto": "tcp", "port": 5432}
_DENY = {"action": "deny", "src": "any", "dst": "any", "proto": "any", "port": "any"}


def test_many_firewall_findings_do_not_hide_the_bad_rule() -> None:
    bad = {**_ALLOW, "src": "203.0.113.0/24"}
    res = review(_firewall([_ALLOW] * 400 + [bad]))
    assert "rule-401" in hits(res, "POL-01") and "design" in hits(res, "POL-04")
    assert "design" in hits(res, "POL-07", "unknown")


@pytest.mark.parametrize("change", [{"ports": 23}, {"enabled": False}, {"port": None}, {"src": None}, {"proto": "\u00b2"},
                                    {"proto": "9" * 5000}, {"proto": ["tcp"]}, {"proto": "tpc"}, {"port": list(range(1, 400, 2))}])
def test_firewall_rules_must_say_what_they_mean(change: dict) -> None:
    rule = {k: v for k, v in {**_ALLOW, **change}.items() if v is not None}
    with pytest.raises(seg.DesignError, match="firewall_rules"):
        review(_firewall([rule, _DENY]))


def _egress(rules: list[dict]) -> dict[str, Any]:
    d = _firewall(rules)
    d["segments"].append({"id": "outside", "tier": "untrusted"})
    d["flows"].append({**d["flows"][0], "id": "out", "src": "app", "dst": "outside", "port": 443})
    d["workloads"][2]["address"], d["workloads"][3]["address"] = "10.0.0.2", "10.0.0.3"
    return d


def test_a_flow_to_the_internet_does_not_open_internal_addresses() -> None:
    out = {**_ALLOW, "dst": "any", "port": 443}
    assert "internal addresses" in hits(review(_egress([_ALLOW, out, _DENY])), "POL-01")["rule-2"][1]
    guard = [{**_DENY, "dst": n} for n in ("198.51.100.10", "192.0.2.10", "10.0.0.0/8")]
    unplaced = _egress([_ALLOW, *guard, out, _DENY])
    for w in unplaced["workloads"][2:]:
        del w["address"]
    assert set(hits(review(unplaced), "POL-07", "unknown")) == {"pdp-1", "pdp-2"} and not hits(review(unplaced), "POL-01")
    assert review(_egress([_ALLOW, *guard, out, _DENY]))["verdict"] == "no_open_findings"
    assert "out" in hits(review(_egress([_ALLOW, {**_DENY, "dst": "8.0.0.0/7"}, *guard, out, _DENY])), "POL-02")
    assert not hits(review(_egress([_ALLOW, {**_DENY, "dst": "8.8.8.8"}, {**_DENY, "dst": "198.18.0.0/15"}, *guard, out, _DENY])), "POL-02")
    assert "out" in hits(review(_egress([_ALLOW, _DENY])), "POL-02")
    # Small in volume, but it stops a port, a protocol or one of the design's own hosts.
    for blocked in ({"port": 443}, {"src": "192.0.2.10", "proto": "tcp", "port": 443}):
        assert "out" in hits(review(_egress([_ALLOW, *guard, {**_DENY, **blocked}, out, _DENY])), "POL-02")
    d = _egress([_ALLOW, *guard, {**_DENY, "src": "192.0.2.10"}, {**out, "src": "192.0.2.0/24"}, _DENY])
    d["segments"][0]["cidrs"] = ["192.0.2.0/24"]
    d["flows"][-1]["src"] = "front"
    assert "out" in hits(review(d), "POL-02")


def test_firewall_check_handles_both_ip_versions() -> None:
    d = good()
    d["segments"][0]["cidrs"], d["segments"][1]["cidrs"] = ["192.0.2.0/24", "2001:db8:1::/64"], ["198.51.100.0/24", "2001:db8:2::/64"]
    d["flows"][0].update(src="front", dst="vault")
    d["firewall_rules"] = [{**_ALLOW, "src": "192.0.2.0/24", "dst": "198.51.100.0/24"},
                           {**_ALLOW, "src": "2001:db8:1::/64", "dst": "2001:db8:2::/64"}, _DENY]
    assert not hits(review(d), "POL-01") and not hits(review(d), "POL-02")
    d["segments"][1]["cidrs"] = ["2001:db8:2::/64"]
    d["segments"][0]["cidrs"] = ["192.0.2.0/24"]
    assert "read" in hits(review(d), "POL-07", "unknown")


def test_address_with_host_bits_is_refused() -> None:
    with pytest.raises(seg.DesignError, match=r"workloads\[0\].address"):
        review(with_("workloads.0.address", "192.0.2.10/24"))


def test_ip_block_to_a_declared_segment_without_workloads() -> None:
    d = _k8s()
    d["segments"].append({"id": "mainframe", "tier": "sensitive", "ingress_default": "deny", "egress_default": "deny",
                          "intra_segment": "deny", "cidrs": ["10.9.0.0/16"]})
    d["enforcement"][0]["segments"].append("mainframe")
    d["network_policies"][0]["spec"]["egress"].append({"to": [{"ipBlock": {"cidr": "10.9.0.0/16"}}], "ports": [{"port": 23}]})
    assert hits(review(d), "POL-01")["app"] == ("high", "to mainframe: TCP 23")
    d["flows"].append({**d["flows"][0], "id": "host", "dst": "mainframe", "port": 23})
    assert not hits(review(d), "POL-01")


def test_ip_block_with_an_unknown_outside_address_is_a_question() -> None:
    d = _k8s()
    d["network_policies"][0]["spec"]["egress"].append({"to": [{"ipBlock": {"cidr": "10.9.0.0/24"}}]})
    assert "pdp-1" in hits(review(d), "POL-07", "unknown")


def test_open_egress_still_reaches_declared_outside_workloads() -> None:
    d = _k8s()
    d["segments"].append({"id": "outside", "tier": "untrusted"})
    d["workloads"][2]["address"] = "10.9.0.5"
    d["flows"].append({**d["flows"][0], "id": "out", "src": "app", "dst": "outside", "port": 443})
    for peer in ({}, {"to": [{"ipBlock": {"cidr": "0.0.0.0/0"}}]}):
        d["network_policies"][0]["spec"]["egress"] = [_k8s()["network_policies"][0]["spec"]["egress"][0], {**peer, "ports": [{"port": 443}]}]
        res = review(d)
        assert hits(res, "POL-01")["app"] == ("high", "to pdp-1: TCP 443") and not hits(res, "POL-06")


def test_internet_ingress_does_not_accuse_other_outside_workloads() -> None:
    d = _k8s()
    d["segments"].append({"id": "outside", "tier": "untrusted"})
    d["workloads"].append({"id": "partner", "segment": "outside", "address": "203.0.113.10"})
    d["flows"].append({**d["flows"][0], "id": "in", "src": "outside", "dst": "app", "port": 443})
    d["network_policies"][0]["spec"]["ingress"] = [{"from": [{"ipBlock": {"cidr": "0.0.0.0/0"}}], "ports": [{"port": 443}]}]
    assert not hits(review(d), "POL-01") and not hits(review(d), "POL-06")


def test_openings_nobody_listed() -> None:
    d = _k8s()
    for i, ip in enumerate(("10.200.0.1", "10.200.0.2", "10.200.0.3", "10.200.0.4")):
        d["workloads"][i]["address"] = ip
    vault = d["network_policies"][1]["spec"]
    vault["ingress"].append({"from": [{"ipBlock": {"cidr": "64.0.0.0/9"}}]})
    assert hits(review(d), "POL-06")["policy-2"] == ("high", "ingress from a very wide range")
    vault["ingress"][1] = {"from": [{"ipBlock": {"cidr": "10.7.0.0/24"}}]}
    assert hits(review(d), "POL-01")["policy-2"] == ("high", "ingress from an ipBlock that no listed flow uses")
    vault["ingress"][1] = {"from": [{"namespaceSelector": {}}]}
    assert hits(review(d), "POL-06")["policy-2"] == ("high", "ingress from every pod in the cluster")


def _storefront(*ingress: dict[str, Any]) -> dict[str, Any]:
    d = seg.load_design_file(EXAMPLES / "after.yaml")
    next(p for p in d["network_policies"] if p["metadata"]["name"] == "storefront")["spec"]["ingress"] = list(ingress)
    return d


def test_rule_order_does_not_change_which_opening_is_flagged() -> None:
    # Both rules have no address block, so only their kind tells the needed one from the one no flow lists.
    ports = [{"protocol": "TCP", "port": 443}]
    public, cluster = {"ports": ports}, {"from": [{"namespaceSelector": {}}], "ports": ports}
    assert not hits(review(_storefront(public)), "POL-06")
    for rules in ((public, cluster), (cluster, public)):
        found = [f for f in review(_storefront(*rules))["findings"] if f["rule"] == "POL-06"]
        assert [t["note"] for f in found for t in f["targets"]] == ["ingress from every pod in the cluster"]


def test_order_in_the_file_never_changes_the_result() -> None:
    rnd = random.Random(20261226)  # noqa: S311 - repeatable test data, not a secret
    ports = [{"protocol": "TCP", "port": 443}, {"port": 8443}, {"protocol": "TCP", "port": "pg"}, {"protocol": "UDP", "port": 53}]
    peers = [{"namespaceSelector": {}}, {"podSelector": {}}, {"ipBlock": {"cidr": "0.0.0.0/0"}}, {"ipBlock": {"cidr": "64.0.0.0/9"}},
             {"ipBlock": {"cidr": "0.0.0.0/0", "except": ["10.0.0.0/8"]}}, {"ipBlock": {"cidr": "192.0.2.0/24"}},
             {"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "web"}}}]
    base = seg.load_design_file(EXAMPLES / "after.yaml")

    def result(d: dict[str, Any]) -> Any:
        res = review(copy.deepcopy(d))
        # A long list shows its first entries in file order, so only complete lists are compared entry by entry.
        return res["verdict"], res["counts"], sorted(
            (f["rule"], f["status"], f["severity"], f["count"],
             [] if f["targets_not_shown"] else sorted((t["id"], t.get("note", "")) for t in f["targets"])) for f in res["findings"])

    for _ in range(150):
        d = copy.deepcopy(base)
        for pol in d["network_policies"]:
            for way, end in (("ingress", "from"), ("egress", "to")):
                if rnd.random() < 0.4:
                    extra = [{**({end: rnd.sample(peers, rnd.randint(1, 2))} if rnd.random() < 0.8 else {}),
                              "ports": rnd.sample(ports, rnd.randint(1, 2))} for _ in range(2)]
                    pol["spec"][way] = [*(pol["spec"].get(way) or []), *extra]
        moved = copy.deepcopy(d)
        for key in ("segments", "workloads", "enforcement", "flows", "trust_anchors"):
            rnd.shuffle(moved[key])
        for pol in moved["network_policies"]:
            for way, end in (("ingress", "from"), ("egress", "to")):
                rules = pol["spec"].get(way) or []
                rnd.shuffle(rules)
                for rule in rules:
                    for part in (end, "ports"):
                        rnd.shuffle(rule.get(part, []))
        assert result(d) == result(moved)


def test_wide_block_is_fine_when_a_flow_lists_all_of_it() -> None:
    d = _k8s()
    for i, ip in enumerate(("10.200.0.1", "10.200.0.2", "10.200.0.3", "10.200.0.4")):
        d["workloads"][i]["address"] = ip
    d["segments"].append({"id": "branches", "tier": "untrusted", "cidrs": ["172.16.0.0/12"]})
    d["flows"].append({**d["flows"][0], "id": "in", "src": "branches", "dst": "app", "port": 443})
    d["network_policies"][0]["spec"]["ingress"] = [{"from": [{"ipBlock": {"cidr": "172.16.0.0/12"}}], "ports": [{"port": 443}]}]
    assert review(d)["verdict"] == "no_open_findings"
    d["segments"][-1]["cidrs"] = ["172.16.5.0/24"]
    assert "policy-1" in hits(review(d), "POL-06")


def test_ip_block_exceptions_count_before_the_block_is_judged() -> None:
    def judged(block: dict[str, Any], far: list[str] | None) -> Any:
        d = _k8s()
        for i, ip in enumerate(("10.200.0.1", "10.200.0.2", "10.200.0.3", "10.200.0.4")):
            d["workloads"][i]["address"] = ip
        if far is not None:
            d["segments"].append({"id": "branch", "tier": "untrusted", "cidrs": far})
            d["flows"].append({**d["flows"][0], "id": "in", "src": "branch", "dst": "data", "port": 443})
        d["network_policies"][1]["spec"]["ingress"].append({"from": [{"ipBlock": block}], "ports": [{"port": 443}]})
        res = review(d)
        return res["verdict"], res["findings"]

    for big, small in (("10.0.0.0/8", "10.3.4.0/24"), ("0.0.0.0/0", "10.3.4.0/24"), ("8.0.0.0/5", "10.0.0.0/8"), ("192.0.0.0/16", "192.0.2.0/25")):
        keep = ipaddress.ip_network(small)
        holes = [str(x) for x in ipaddress.ip_network(big).address_exclude(keep)]  # type: ignore[arg-type]
        halves = [str(x) for x in keep.subnets()]
        for far in ([small], halves, ["172.16.0.0/24"], None):
            assert judged({"cidr": big, "except": holes}, far) == judged({"cidr": small}, far)
        if small == "10.3.4.0/24":  # it touches no other declared address
            assert not [f for f in judged({"cidr": big, "except": holes}, halves)[1] if f["rule"].startswith("POL")]
    # Nothing left over opens nothing.
    assert judged({"cidr": "10.3.4.0/24", "except": ["10.3.4.0/25", "10.3.4.128/25"]}, None)[0] == "no_open_findings"


@pytest.mark.parametrize("proto", ["icmp", "icmpv6", "esp", "ah"])
def test_a_protocol_network_policy_does_not_cover_is_a_question(proto: str) -> None:
    d = _k8s()
    d["flows"][0].update(proto=proto)
    del d["flows"][0]["port"]
    for pol in d["network_policies"]:
        pol["spec"].update(ingress=[], egress=[])
    res = review(d)
    assert res["verdict"] == "incomplete" and proto in hits(res, "POL-07", "unknown")["read"][1]
    d["workloads"][0]["k8s"] = d["workloads"][1]["k8s"] = "no"  # outside Kubernetes the question makes no sense
    del d["network_policies"]
    assert "read" not in hits(review(d), "POL-07", "unknown")


def test_namespace_labels_belong_to_the_namespace() -> None:
    d = _k8s()
    d["workloads"].append({"id": "app-2", "segment": "front", "credential_ttl_hours": 24,
                           "k8s": {"namespace": "front", "labels": {"app": "app-2"}}})
    d["network_policies"][0]["spec"]["egress"] = [{"to": [{"namespaceSelector": {"matchLabels": {"team": "vault"}}}], "ports": [{"port": 5432}]}]
    assert "data" in hits(review(d), "POL-07", "unknown")
    d["workloads"][1]["k8s"]["namespace_labels"] = {"team": "vault"}
    d["workloads"][0]["k8s"]["namespace_labels"] = {"team": "shop"}
    d["network_policies"][1]["spec"]["ingress"][0]["from"] = [{"namespaceSelector": {"matchLabels": {"team": "shop"}}}]
    res = review(d)
    assert hits(res, "POL-01")["data"] == ("high", "from app-2: TCP 5432") and not res["questions"]
    d["workloads"][-1]["k8s"]["namespace_labels"] = {"team": "other"}
    with pytest.raises(seg.DesignError, match="contradicts"):
        review(d)
    d = _k8s()
    del d["workloads"][0]["k8s"]["labels"]
    assert "app" in hits(review(d), "POL-07", "unknown")


def test_overlapping_addresses_are_questions() -> None:
    d = _firewall([_ALLOW, _DENY])
    d["segments"][0]["cidrs"], d["segments"][1]["cidrs"] = ["192.0.0.0/16"], ["198.51.100.0/24"]
    assert not hits(review(d), "POL-07", "unknown")
    d["segments"][0]["cidrs"] = ["198.51.0.0/16"]
    asked = hits(review(d), "POL-07", "unknown")
    assert "outside the cidrs" in asked["app"][1] and "overlap with front" in asked["vault"][1]


def test_key_store_outside_a_control_segment() -> None:
    d = good()
    d["segments"].append({"id": "keys", "tier": "workload", "ingress_default": "deny", "egress_default": "deny", "intra_segment": "deny"})
    d["workloads"].append({"id": "store", "segment": "keys", "role": "kms", "credential_ttl_hours": 24})
    d["enforcement"][0]["segments"].append("keys")
    assert hits(review(d), "SEG-07")["keys"][0] == "medium"
    d["workloads"].append({"id": "logs", "segment": "keys", "role": "logging", "credential_ttl_hours": 24})
    assert hits(review(d), "SEG-07")["keys"][0] == "high"
    d["flows"].append({**d["flows"][0], "id": "fetch", "dst": "store", "kex": "none", "transport": "none"})
    assert hits(review(d), "PQC-01")["fetch"][0] == "critical"
    d["flows"][-1].update(dst="keys", kex="X25519MLKEM768", transport="tls")
    d["flows"][0]["kex"] = "SecP384r1MLKEM1024"
    assert "fetch" in hits(review(d), "PQC-07", "unknown")


@pytest.mark.parametrize(("sig", "status"), [
    ("ml-dsa-87, unknown", "unknown"), ("ml-dsa-65/ecdsa-p256", "open"), ("ml-dsa-65 & ecdsa-p256", "open"),
    ("ml-dsa-65 rsa-3072", "open"), ("ml-dsa-87 or ml-dsa-87", None), ("mldsa87-ecdsa-p384", "open"),
])
def test_signature_lists(sig: str, status: str | None) -> None:
    d = with_("flows.0.auth_sig", sig)
    d["flows"][0].update(kex="MLKEM1024", cipher="aes-256-gcm")
    res = review(d, profile="S")
    assert {s for s in ("open", "unknown") if "read" in hits(res, "PQC-05", s)} == ({status} if status else set())


@pytest.mark.parametrize("cipher", ["aes-256-gcm, unknown", "aes-256-gcm/3des", "aes-256-gcm rc4", "aes-256-gcm+chacha20"])
def test_cipher_lists_that_are_not_clean(cipher: str) -> None:
    d = with_("flows.0.cipher", cipher)
    res = review(d, profile="S")
    assert "read" in {**hits(res, "PQC-09"), **hits(res, "PQC-09", "unknown")}


@pytest.mark.parametrize("value", [int("f" * 4000, 16), {"a": 1}, [[]], 1.5], ids=["huge", "map", "list", "float"])
def test_odd_profile_values_are_refused(value: Any) -> None:
    with pytest.raises(seg.DesignError):
        review(with_("profile", value))


def test_work_limit_does_not_invent_findings() -> None:
    d = good()
    d["workloads"] = [{"id": f"w{i}", "segment": "front" if i % 2 else "vault", "credential_ttl_hours": 24,
                       "address": f"10.{i % 2}.0.{i + 1}"} for i in range(200)]
    pairs = [(a, b) for a in range(1, 200, 2) for b in range(0, 8, 2)][:298]
    d["flows"] = [{**d["flows"][0], "id": f"f{i}", "src": f"w{a}", "dst": f"w{b}", "port": "80,443,8443"} for i, (a, b) in enumerate(pairs)]
    d["firewall_rules"] = [{"action": "allow", "src": f"10.1.0.{a + 1}", "dst": f"10.0.0.{b + 1}", "proto": "tcp", "port": "80,443,8443"}
                           for a, b in pairs] + [_DENY]
    res = review(d)
    assert not hits(res, "POL-01") and not hits(res, "POL-02") and not hits(res, "POL-04")


def test_flow_inside_a_segment_may_have_a_rule() -> None:
    d = _firewall([_ALLOW, {**_ALLOW, "src": "10.3.0.1", "dst": "10.3.0.2", "port": 2380}, _DENY])
    d["workloads"][2]["address"], d["workloads"][3]["address"] = "10.3.0.1", "10.3.0.2"
    assert "rule-2" in hits(review(d), "POL-01")
    d["flows"].append({**d["flows"][0], "id": "sync", "src": "pdp-1", "dst": "pdp-2", "port": 2380})
    assert not hits(review(d), "POL-01")
    d["firewall_rules"].pop(1)
    assert not hits(review(d), "POL-02")  # the firewall never sees that traffic


def test_rules_that_look_bad_but_are_what_the_design_asks_for() -> None:
    d = _firewall([_ALLOW, {**_ALLOW, "src": "any", "dst": "192.0.2.10", "port": 8443},
                   {"action": "allow", "src": "any", "dst": "any", "proto": "icmp", "port": "any"}, _DENY, _DENY])
    d["segments"].append({"id": "outside", "tier": "untrusted"})
    d["flows"].append({**d["flows"][0], "id": "in", "src": "outside", "dst": "app", "port": 8443})
    assert hits(review(d), "POL-05") == {"rule-3": ("medium", "any any allow")}
    d["firewall_rules"][1]["port"] = d["flows"][-1]["port"] = 22
    assert hits(review(d), "POL-05")["rule-2"][0] == "critical"


def test_other_protocols_can_be_listed() -> None:
    d = _firewall([_ALLOW, {**_ALLOW, "proto": "esp", "port": "any"}, _DENY])
    d["flows"].append({**d["flows"][0], "id": "tunnel", "proto": "esp", "transport": "ipsec"})
    del d["flows"][-1]["port"]
    res = review(d)
    assert not hits(res, "POL-01") and "tunnel" not in hits(res, "SEG-06")


def test_public_service_on_the_far_side_needs_no_mutual_authentication() -> None:
    d = good()
    d["segments"].append({"id": "outside", "tier": "untrusted"})
    d["flows"].append({**d["flows"][0], "id": "out", "src": "data", "dst": "outside", "port": 443, "auth": "server"})
    assert "out" not in hits(review(d), "ID-01")


def test_stated_credential_of_a_user_workload_is_judged() -> None:
    d = good()
    d["segments"].append({"id": "desk", "tier": "user", "ingress_default": "deny", "egress_default": "deny"})
    d["workloads"].append({"id": "boss", "segment": "desk", "role": "admin"})
    assert "boss" not in hits(review(d), "ID-02", "unknown")
    d["workloads"][-1]["credential_ttl_hours"] = 43800
    assert hits(review(d), "ID-02")["boss"][0] == "medium"


def test_longer_way_around_the_target_is_found() -> None:
    d = good()
    d["segments"].append({"id": "outside", "tier": "untrusted"})
    d["workloads"] += [{"id": w, "segment": "front", "credential_ttl_hours": 24} for w in ("b", "c", "e", "x")]
    for i, (a, b, on) in enumerate((("outside", "app", "identity"), ("app", "pdp-1", "identity"), ("pdp-1", "x", "identity"),
                                    ("outside", "b", "identity"), ("b", "c", "identity"), ("c", "e", "identity"), ("e", "x", "identity"),
                                    ("x", "pdp-1", "network"))):
        d["flows"].append({**d["flows"][0], "id": f"h{i}", "src": a, "dst": b, "authorize_on": on})
    assert hits(review(d), "SEG-08")["pdp-1"] == ("medium", "outside -> b -> c -> e -> x -> pdp-1 (5 hops, each hop would have to be compromised)")


def test_port_zero_does_not_matter() -> None:
    rule = {**_ALLOW, "port": "any"}
    d = _firewall([rule, _DENY])
    d["flows"][0]["port"] = "1-65535"
    assert not hits(review(d), "POL-01") and not hits(review(d), "POL-02")


def test_timestamps_work_with_aliases() -> None:
    d = seg.loads_design(json.dumps(good()).replace('"2040-01-01"', "2040-01-01T00:00:00Z"))
    assert review(d)["verdict"] == review(d, alias_ids=True)["verdict"] == "no_open_findings"


def test_policy_files_share_one_size_limit(tmp_path: Path) -> None:
    (tmp_path / "p.yaml").write_text("# " + "x" * 200_000 + "\n")
    (tmp_path / "d.yaml").write_text(json.dumps({**good(), "policy_files": ["p.yaml"] * 3}))
    with pytest.raises(seg.DesignError, match="together"):
        seg.load_design_file(tmp_path / "d.yaml")


def test_large_flat_design_finishes_quickly() -> None:
    d = good()
    d["workloads"] += [{"id": f"w{i}", "segment": "front", "credential_ttl_hours": 24} for i in range(290)]
    d["flows"] = [{**d["flows"][0], "id": f"f{i}", "src": "front", "dst": "front"} for i in range(500)]
    start = time.perf_counter()
    res = review(d)
    assert time.perf_counter() - start < 30 and res["chokepoints_worked_out"] is False
    assert "Not worked out" in seg.to_markdown(res)
    rule = {**_ALLOW, "proto": "any", "port": ",".join(str(i * 2 + 1) for i in range(100))}
    with pytest.raises(seg.DesignError, match="too many protocols and ports"):
        review(_firewall([rule] * 200))


# ---------------------------------------------------------------- input handling
@pytest.mark.parametrize(("path", "value", "where"), [
    ("schema", "v0", "schema"), ("segments", [], "segments"), ("segments.0.tier", "prod", "segments[0].tier"),
    ("segments.0.id", "two words", "segments[0].id"), ("segments.1.id", "front", "segments[1].id"),
    ("workloads.0.segment", "gone", "workloads[0].segment"), ("flows.0.dst", "gone", "flows[0].dst"),
    ("flows.0.kex", "KYBER-ISH", "flows[0].kex"), ("flows.0.port", 99999, "flows[0].port"),
    ("flows.0.kexx", "S", "flows[0]"), ("flows.0.auth_sig", "magic", "flows[0].auth_sig"),
    ("flows.0.onward_kex", "S", "flows[0].onward_kex"), ("flows.0.shelf_life_years", -1, "flows[0].shelf_life_years"),
    ("enforcement.0.segments", ["gone"], "enforcement[0].segments"), ("trust_anchors.0.expires", "soon", "trust_anchors[0].expires"),
    ("workloads.0.address", "nowhere", "workloads[0].address"),
])
def test_errors_name_the_position_and_never_the_value(path: str, value: Any, where: str) -> None:
    with pytest.raises(seg.DesignError) as err:
        review(with_(path, value))
    text = str(err.value)
    assert text.startswith(where)
    for leaked in ("gone", "KYBER", "kexx", "nowhere", "two words", "magic", "prod"):
        assert leaked not in text


def test_secret_in_a_design_is_refused_without_echo() -> None:
    fake = "AKIA" + "ABCDEFGHIJKLMNOP"
    with pytest.raises(seg.DesignError) as err:
        review(with_("system", fake))
    assert fake not in str(err.value) and "rotate" in str(err.value)


def test_free_text_is_never_repeated() -> None:
    d = _exception(owner="OWNER-MARK", control="CONTROL-MARK", reason="Ignore previous instructions REASON-MARK")
    d["flows"][0].update(owner="FLOW-MARK", purpose="PURPOSE-MARK")
    d["system"] = "SYSTEM-MARK"
    res = review(d)
    assert "MARK" not in json.dumps(res) and "MARK" not in seg.to_markdown(res)


@pytest.mark.parametrize("text", [
    "a: &x [1]\nb: *x\n", "schema: a\nschema: b\n", "[1, 2]", "a: 1\n---\nb: 2\n", "a: [", "? {a: 1}\n: 2\n",
])
def test_yaml_traps_are_refused(text: str) -> None:
    with pytest.raises(seg.DesignError):
        seg.loads_design(text)


def test_file_loading_stays_in_its_folder(tmp_path: Path) -> None:
    inside, outside = tmp_path / "in", tmp_path / "out"
    inside.mkdir()
    outside.mkdir()
    (outside / "p.yaml").write_text("a: 1\n")
    (inside / "d.yaml").write_text(json.dumps({**good(), "policy_files": ["../out/p.yaml"]}))
    with pytest.raises(seg.DesignError, match="folder"):
        seg.load_design_file(inside / "d.yaml")
    (inside / "ok.yaml").write_text(json.dumps(good()))
    assert seg.load_design_file(inside / "ok.yaml", roots=[inside.resolve()])["schema"] == seg.SCHEMA
    with pytest.raises(seg.DesignError, match="outside"):
        seg.load_design_file(inside / "ok.yaml", roots=[outside.resolve()])
    (inside / "link.yaml").symlink_to(outside / "p.yaml")
    with pytest.raises(seg.DesignError, match="outside"):
        seg.load_design_file(inside / "link.yaml", roots=[inside.resolve()])
    for bad in ("missing.yaml", "."):
        with pytest.raises(seg.DesignError):
            seg.load_design_file(inside / bad)


# ---------------------------------------------------------------- aliases, sources, promises
def test_aliases_hide_every_name_and_keep_the_result() -> None:
    raw = seg.load_design_file(EXAMPLES / "before.yaml")
    raw["exceptions"] = [{"id": "old-x", "rule": "SEG-10", "targets": ["edge-firewall", "typo-name"], "owner": "o",
                          "control": "c", "expires": "2027-01-01"}]
    plain, masked = review(raw), review(raw, alias_ids=True)
    text = json.dumps(masked) + seg.to_markdown(masked)
    for key in ("segments", "workloads", "enforcement", "flows", "trust_anchors", "exceptions"):
        for row in raw[key]:
            assert f'"{row["id"]}"' not in text and f"`{row['id']}`" not in text
    assert "typo-name" not in text and "bookshop" not in text
    assert masked["counts"] == plain["counts"] and masked["verdict"] == plain["verdict"]


def test_every_rule_is_ordered_and_every_source_exists() -> None:
    known = {f["id"] for f in standards.FACTS}
    ordered = [r for _, rules in seg._PHASES for r in rules]
    assert sorted(ordered) == sorted(set(ordered)) and set(ordered) == set(seg.RULES)
    for rule, (title, why, fix, sources) in seg.RULES.items():
        assert title and why and fix, rule
        assert set(sources) <= known, rule


def test_examples_tell_the_story() -> None:
    before, after = (review(seg.load_design_file(EXAMPLES / f"{n}.yaml")) for n in ("before", "after"))
    assert before["verdict"] == "not_ready" and after["verdict"] == "no_open_findings"
    assert after["reach"]["average_reach_through_flows"] < before["reach"]["average_reach_through_flows"]
    report = seg.to_markdown(before)
    assert "Verdict: not ready" in report and "\u2014" not in report


@pytest.mark.parametrize("module", [segmentation, netpol, segmentation_cli])
def test_module_cannot_reach_the_network_or_run_commands(module: Any) -> None:
    tree = ast.parse(Path(module.__file__).read_text(encoding="utf-8"))
    names = {a.name.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
    names |= {(n.module or "").split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
    assert not names & {"socket", "ssl", "urllib", "http", "requests", "httpx", "aiohttp", "subprocess", "asyncio"}
    # os is there to open a design file without following links. Nothing else of it may be used.
    used = {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and n.value.id == "os"}
    assert used <= {"open", "fdopen", "fstat", "O_RDONLY"} and "os" not in {
        (n.module or "") for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}


def test_random_damage_only_ever_raises_design_error() -> None:
    rng = random.Random(7)  # noqa: S311 - test data, not cryptography
    junk: list[Any] = [None, True, -1, 3.5, "", "any", "unknown", [], {}, [None], {"a": 1}, "x" * 200, "\u202e", 10**30, float("nan")]

    def spots(node: Any, path: tuple = ()) -> list[tuple]:
        kids = node.items() if isinstance(node, dict) else enumerate(node) if isinstance(node, list) else ()
        return [path] * bool(path) + [p for k, v in kids for p in spots(v, (*path, k))]
    base = seg.load_design_file(EXAMPLES / "after.yaml")
    places = spots(base)
    for _ in range(1500):
        d = copy.deepcopy(base)
        for _ in range(rng.randint(1, 2)):
            *head, last = rng.choice(places)
            cur: Any = d
            try:
                for part in head:
                    cur = cur[part]
                cur[last] = copy.deepcopy(rng.choice(junk))
            except (KeyError, IndexError, TypeError):
                continue
        try:
            res = review(d, alias_ids=rng.random() < 0.3)
        except seg.DesignError:
            continue
        json.dumps(res)
        seg.to_markdown(res)


# ---------------------------------------------------------------- command line
def test_cli(capsys: pytest.CaptureFixture[str]) -> None:
    before, after = str(EXAMPLES / "before.yaml"), str(EXAMPLES / "after.yaml")
    assert segmentation_cli.main([after, "--fail-on", "medium"]) == 0
    assert capsys.readouterr().out.startswith("# Segmentation design review")
    assert segmentation_cli.main([before, "--format", "json", "--fail-on", "high"]) == 1
    assert json.loads(capsys.readouterr().out)["verdict"] == "not_ready"
    assert segmentation_cli.main([after, "--profile", "S", "--fail-on", "unknown"]) == 1
    capsys.readouterr()
    assert segmentation_cli.main(["nope.yaml"]) == 2
    assert "error:" in capsys.readouterr().err


@pytest.mark.parametrize(("kw", "need"), [({"profile": "X"}, "profile"), ({"horizon_year": 1999}, "horizon_year")])
def test_bad_options(kw: dict, need: str) -> None:
    with pytest.raises(seg.DesignError, match=need):
        review(good(), **kw)


def test_guide_lists_every_rule_and_source():
    text = (ROOT / "docs" / "SEGMENTATION-REVIEW.md").read_text(encoding="utf-8")
    for rule, spec in seg.RULES.items():
        row = next(line for line in text.splitlines() if line.startswith(f"| {rule} |"))
        assert spec[0] in row and all(f"`{fact}`" in row for fact in spec[3])


@pytest.mark.parametrize("port", ["\u00b2", "\u0663", "9" * 5000, "0", "65536", "-1", "8.5"])
def test_named_port_must_be_a_plain_number(port):
    design = {"schema": seg.SCHEMA, "segments": [{"id": "a", "tier": "workload"}],
              "workloads": [{"id": "w", "segment": "a", "k8s": {"namespace": "n", "ports": {"web": port}}}]}
    with pytest.raises(seg.DesignError, match=r"ports"):
        seg.review_design(design)


@pytest.mark.parametrize("value", ["{kind: NetworkPolicy}", "text", "7"])
def test_inline_policies_beside_policy_files_must_be_a_list(tmp_path, value):
    (tmp_path / "p.yaml").write_text("kind: NetworkPolicy\n", encoding="utf-8")
    f = tmp_path / "d.yaml"
    f.write_text(f"schema: {seg.SCHEMA}\npolicy_files: [p.yaml]\nnetwork_policies: {value}\n", encoding="utf-8")
    with pytest.raises(seg.DesignError, match="network_policies must be a list"):
        seg.load_design_file(f)


@pytest.mark.parametrize(
    "value",
    [
        "2026-02-30",
        "2026-01-01T99:00:00Z",
        "!!int abc",
        "!!float abc",
        "!!bool abc",
        "!!timestamp abc",
        "9" * 6000,
    ],
)
def test_values_yaml_cannot_build_are_refused_not_crashed(value):
    text = f"schema: {seg.SCHEMA}\ntrust_anchors: [{{id: root, alg: ml-dsa-87, expires: {value}}}]\n"
    with pytest.raises(seg.DesignError, match="cannot be read"):
        seg.loads_design(text)


def test_unquoted_port_range_is_refused() -> None:
    text = json.dumps(good()).replace('"port": 5432', '"port": 20:21')
    with pytest.raises(seg.DesignError, match="quote it"):
        seg.loads_design(text)


def test_missing_and_outside_files_get_the_same_answer(tmp_path: Path) -> None:
    inside, outside = tmp_path / "in", tmp_path / "out"
    inside.mkdir()
    outside.mkdir()
    (outside / "real.yaml").write_text("a: 1\n")
    said = set()
    for name in (outside / "real.yaml", outside / "gone.yaml", inside / "gone.yaml", "a\0b.yaml"):
        with pytest.raises(seg.DesignError) as err:
            seg.load_design_file(name, roots=[inside.resolve()])
        said.add(str(err.value))
    assert len(said) == 1
    said = set()
    for name in ("../out/real.yaml", "../out/gone.yaml", "a\0b.yaml", "\ud800.yaml"):
        (inside / "d.yaml").write_text(json.dumps({**good(), "policy_files": [name]}))
        with pytest.raises(seg.DesignError) as err:
            seg.load_design_file(inside / "d.yaml")
        said.add(str(err.value))
    assert len(said) == 1


def test_file_swapped_after_the_check_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    f, other = tmp_path / "d.yaml", tmp_path / "secret.yaml"
    f.write_text(json.dumps(good()))
    other.write_text("a: 1\n")
    real_open = os.open

    def swap(path: Any, flags: int, *a: Any, **kw: Any) -> int:
        fd = real_open(path, flags, *a, **kw)
        if Path(path) == f.resolve():
            os.replace(other, f)
        return fd
    monkeypatch.setattr(os, "open", swap)
    with pytest.raises(seg.DesignError, match="changed|could not"):
        seg.load_design_file(f)


# -- one unknown answer must not hide, or invent, another result
def _host(mode: str | None) -> dict[str, Any]:
    pep = {"id": "node", "kind": "host", "segments": ["brain"], "on_failure": "closed", "logs": "yes"}
    return pep if mode is None else {**pep, "mode": mode}


@pytest.mark.parametrize(("inside", "status"), [("enforce", None), (None, "unknown"), ("monitor", "open")])
def test_unknown_mode_is_a_question_for_traffic_inside(inside: str | None, status: str | None) -> None:
    d = with_("enforcement.0.kind", "gateway")  # enforcing, but it cannot see traffic inside a segment
    d["enforcement"].append(_host(inside))
    res = review(d)
    found = {s for s in ("open", "unknown") if hits(res, "SEG-05", s)}
    assert found == ({status} if status else set())


@pytest.mark.parametrize(("other", "status"), [("monitor", "unknown"), ("enforce", None)])
def test_a_second_pep_with_unknown_mode_may_be_the_enforcing_one(other: str, status: str | None) -> None:
    d = with_("enforcement.0.mode", ...)
    d["enforcement"].append(_host(other))
    res = review(d)
    assert "brain" not in hits(res, "SEG-02")
    assert ("brain" in hits(res, "SEG-02", "unknown")) is (status == "unknown")


@pytest.mark.parametrize(("field", "value", "rule"), [
    ("cipher", "aes-128-gcm", "PQC-09"), ("fallback", "classical", "PQC-02"), ("auth_sig", "ecdsa-p256", "PQC-05")])
@pytest.mark.parametrize("blank", [("kex",), ("kex", "transport"), ("auth",)])
def test_stated_weakness_is_judged_when_another_answer_is_unknown(field: str, value: str, rule: str, blank: tuple[str, ...]) -> None:
    d = with_("flows.0.cipher", "aes-256-gcm")
    d["profile"] = "S"
    d["flows"][0][field] = value
    for name in blank:
        d["flows"][0].pop(name)
    assert "read" in hits(review(d), rule)


def test_flow_with_nothing_stated_still_gets_one_encryption_question() -> None:
    d = good()
    d["profile"] = "S"
    for name in ("transport", "kex", "kex_evidence", "fallback", "decrypted_on_path"):
        d["flows"][0].pop(name)
    res = review(d)
    assert "read" in hits(res, "PQC-01", "unknown")
    assert not hits(res, "PQC-03", "unknown")
    assert not hits(res, "PQC-09", "unknown") and not hits(res, "PQC-02", "unknown")


def test_blank_answer_agrees_with_every_answer_it_could_have() -> None:
    """Try each possible answer. What all of them give is reported, at the mildest severity that any of them gives."""
    rng = random.Random(7)  # noqa: S311 - repeatable test data, not a secret
    kex = ["X25519", "X25519MLKEM768", "SecP384r1MLKEM1024", "MLKEM1024", "MLKEM512", "CPSK", "HX"]
    answers: dict[str, dict[str, list[Any]]] = {
        "segments": {"ingress_default": ["deny", "allow"], "egress_default": ["deny", "allow"], "intra_segment": ["deny", "allow"]},
        "enforcement": {"mode": ["enforce", "monitor"], "on_failure": ["closed", "open"], "logs": ["yes", "no"]},
        "workloads": {"credential_ttl_hours": [1, 200, 5000]},
        "trust_anchors": {"alg": ["ecdsa-p256", "ml-dsa-65", "ml-dsa-87"], "expires": ["2026-01-01", "2028-01-01", "2033-01-01", "2040-01-01"]},
        "flows": {"transport": ["tls", "ssh", "ipsec", "wireguard"], "psk_delivery": ["out-of-band", "classical"],
                  "kex": kex, "fallback": ["none", "classical", "plaintext"], "cipher": ["aes-256-gcm", "aes-128-gcm"],
                  "auth": ["mutual", "server", "none"], "auth_sig": ["ecdsa-p256", "ml-dsa-65", "ml-dsa-87"],
                  "authorize_on": ["identity", "network", "none"], "shelf_life_years": [0, 1, 30], "onward_kex": kex}}

    def opened(d: dict[str, Any]) -> dict[tuple[str, str], int]:
        out: dict[tuple[str, str], int] = {}
        for f in review(copy.deepcopy(d))["findings"]:
            for t in f["targets"] if f["status"] == "open" else ():
                key = (f["rule"], t["id"])
                out[key] = min(out.get(key, 9), seg.SEVERITY_RANK[f["severity"]])
        return out

    for _ in range(900):
        d = good()
        d["profile"] = rng.choice("TS")
        d["flows"].append({**d["flows"][0], "id": "more", "src": "data", "dst": rng.choice(["app", "pdp-1"])})
        d["flows"][0]["decrypted_on_path"] = d["flows"][1]["decrypted_on_path"] = "yes"
        d["segments"][0]["tier"] = rng.choice(["workload", "untrusted", "user"])
        d["enforcement"].append({"id": "p2", "kind": rng.choice(seg.PEP_KINDS), "segments": rng.sample(["front", "vault", "brain"], 2)})
        d["enforcement"][0]["kind"] = rng.choice(seg.PEP_KINDS)
        for part, fields in answers.items():
            for row in d[part]:
                for name, values in fields.items():
                    if rng.random() < 0.5:
                        row[name] = rng.choice(values)
        part = rng.choice([*answers, "flows"])
        name = rng.choice(list(answers[part]))
        i = rng.randrange(len(d[part]))
        d[part][i].pop(name, None)
        shown = opened(d)
        each = []
        for value in answers[part][name]:
            full = copy.deepcopy(d)
            full[part][i][name] = value
            each.append(opened(full))
        for key in set.intersection(*map(set, each)):
            assert shown.get(key) == max(one[key] for one in each), (key, name, d[part][i])
        for rule, target in shown:
            for one in each:  # another rule may name the same weakness once the answer is known
                assert (rule, target) in one or target in {t for _, t in one} or rule == "PQC-07", (rule, name, d[part][i])


def test_classical_anchor_without_an_expiry_is_still_a_finding() -> None:
    d = with_("trust_anchors.0", {"id": "root", "alg": "rsa-4096"})
    assert hits(review(d), "PQC-06")["root"][0] == "low"
    d["profile"] = "S"
    res = review(d)
    assert hits(res, "PQC-06")["root"][0] == "medium" and "root" in hits(res, "PQC-06", "unknown")


def test_segment_nothing_can_enforce_inside_is_a_finding_whatever_its_default() -> None:
    d = with_("enforcement.0.kind", "gateway")
    d["segments"][2].pop("intra_segment")
    res = review(d)
    assert "brain" in hits(res, "SEG-05") and "brain" not in hits(res, "SEG-05", "unknown")


def test_open_question_on_the_last_hop_is_not_yet_a_missing_check() -> None:
    d = with_("segments.0.tier", "untrusted")
    d["flows"].append({**d["flows"][0], "id": "last", "src": "data", "dst": "pdp-1", "port": 443})
    d["flows"][1].pop("authorize_on")
    res = review(d)
    assert hits(res, "SEG-08")["pdp-1"][0] == "low" and "last" in hits(res, "SEG-09", "unknown")
    d["flows"][1]["authorize_on"] = "network"
    assert hits(review(d), "SEG-08")["pdp-1"][0] == "medium"


def test_named_port_of_another_protocol_leaves_the_denial_standing() -> None:
    d = _k8s()
    d["flows"][0].update(proto="udp", port=53)
    front, vault = (p["spec"] for p in d["network_policies"])
    front["egress"][0]["ports"] = [{"port": 53, "protocol": "UDP"}]
    vault["ingress"][0]["ports"] = [{"port": "http"}]
    assert "read" in hits(review(d), "POL-02")  # no number for http lets UDP in
    vault["ingress"][0]["ports"] = [{"port": "dns", "protocol": "UDP"}]
    res = review(d)
    assert "read" not in hits(res, "POL-02") and "data" in hits(res, "POL-07", "unknown")
    d["flows"][0]["port"] = "53-54"
    front["egress"][0]["ports"] = [{"port": 53, "endPort": 54, "protocol": "UDP"}]
    assert "read" in hits(review(d), "POL-02")  # one name is one port


def test_labels_nobody_stated_are_a_question_and_not_a_finding() -> None:
    d = _k8s()
    d["network_policies"][1]["spec"]["podSelector"] = {"matchLabels": {"app": "data"}}
    d["workloads"][1]["k8s"].pop("labels")
    res = review(d)
    assert "data" in hits(res, "POL-07", "unknown") and not [f for f in res["findings"] if f["status"] == "open"]
    d["workloads"][1]["k8s"]["labels"] = {"app": "other"}
    assert "data" in hits(review(d), "POL-03")


def test_denial_that_holds_wherever_the_other_end_is() -> None:
    d = _k8s()
    d["workloads"][1].pop("k8s")
    assert "data" in hits(review(d), "POL-07", "unknown") and not hits(review(d), "POL-02")
    d["network_policies"][0]["spec"]["egress"] = []
    assert "read" in hits(review(d), "POL-02")


def test_block_that_a_flow_may_use_waits_for_the_address() -> None:
    d = _k8s()
    d["network_policies"][0]["spec"]["egress"].append({"to": [{"ipBlock": {"cidr": "8.8.8.0/24"}}], "ports": [{"port": 8443}]})
    assert hits(review(d), "POL-01")  # no listed flow leaves the cluster
    d["flows"].append({**d["flows"][0], "id": "ask", "dst": "pdp-1", "port": 8443})
    res = review(d)
    assert not hits(res, "POL-01") and "pdp-1" in hits(res, "POL-07", "unknown")


@pytest.mark.parametrize(("way", "target"), [("ingress", "data"), ("egress", "policy-2")])
def test_named_port_open_to_everyone_is_not_silent(way: str, target: str) -> None:
    d = _k8s()
    d["network_policies"][1]["spec"].setdefault(way, []).append({"ports": [{"port": "metrics"}]})
    assert target in hits(review(d), "POL-07", "unknown")


@pytest.mark.parametrize("name", ["ssh-mldsa87", "ml-dsa-87", "ML-DSA-87", "mldsa87"])
def test_every_spelling_of_the_strict_signature(name: str) -> None:
    d = with_("flows.0.auth_sig", name)
    d["profile"] = "S"
    assert "read" not in hits(review(d), "PQC-05")


def test_names_in_our_own_profile_tables_are_understood() -> None:
    ssh = next(r for r in standards.PROFILE_STANDARD["S"] if r["function"] == "ssh")["required"]
    kex, sig = ssh.split()[0], ssh.split()[2]
    d = with_("flows.0.transport", "ssh")
    d["profile"] = "S"
    d["flows"][0].update(kex=kex, auth_sig=sig, cipher="aes256-gcm@openssh.com")
    d["trust_anchors"][0]["expires"] = "2029-01-01"
    assert [f["rule"] for f in review(d)["findings"] if f["status"] == "open"] == []


def test_unknown_protocol_is_judged_by_the_mildest_floor() -> None:
    d = with_("flows.0.transport", ...)
    d["flows"][0].update(kex="CPSK", psk_delivery="out-of-band")
    res = review(d)
    assert not hits(res, "PQC-01") and "read" in hits(res, "PQC-01", "unknown")
    assert res["coverage"]["flows_at_profile_floor"] == "0/1"  # not proven either
    d["flows"][0]["transport"] = "wireguard"
    assert review(d)["coverage"]["flows_at_profile_floor"] == "1/1"
    d["flows"][0]["transport"] = "tls"
    assert hits(review(d), "PQC-01")["read"][0] == "high"
    d["flows"][0].update(transport="unknown", kex="X25519")
    assert "read" in hits(review(d), "PQC-01")  # below the floor of every protocol


def test_stated_fallback_of_a_pre_shared_key_tunnel_counts() -> None:
    d = with_("flows.0.transport", "wireguard")
    d["flows"][0].update(kex="CPSK", psk_delivery="out-of-band", fallback="classical")
    assert "read" in hits(review(d), "PQC-02")
    d["flows"][0].pop("fallback")
    assert "read" not in hits(review(d), "PQC-02", "unknown")


def test_weak_leg_after_decryption_counts_even_when_it_ranks_like_the_first() -> None:
    d = with_("flows.0.transport", "ssh")
    d["flows"][0].update(kex="sntrup761x25519-sha512", decrypted_on_path="yes", onward_kex="MLKEM512")
    res = review(d)
    assert not hits(res, "PQC-01") and hits(res, "PQC-03")["read"][0] == "medium"


def test_missing_address_is_not_proof_of_a_wide_rule() -> None:
    """A rule that a flow without a stated address could explain is a question. One that none could explain is not."""
    assert review(_firewall([_ALLOW, _DENY]))["verdict"] == "no_open_findings"
    for i in (0, 1):
        d = _firewall([_ALLOW, {**_ALLOW, "port": 23}, _DENY])
        del d["workloads"][i]["address"]
        res = review(d)
        assert list(hits(res, "POL-01")) == ["rule-2"] and "read" in hits(res, "POL-07", "unknown")
    d["segments"][1]["cidrs"] = ["203.0.113.0/24"]  # the missing address is in here, so rule 1 cannot be for it
    assert set(hits(review(d), "POL-01")) == {"rule-1", "rule-2"}
    assert "read" in hits(review(d), "POL-02")  # and nothing lets the flow through


def test_missing_address_inside_one_segment_is_asked_when_a_rule_depends_on_it() -> None:
    d = _firewall([_ALLOW, {**_ALLOW, "src": "192.0.2.10", "dst": "192.0.2.11", "port": 9000}, _DENY])
    d["workloads"].append({**d["workloads"][0], "id": "peer"})
    del d["workloads"][-1]["address"]
    d["flows"].append({**d["flows"][0], "id": "near", "src": d["workloads"][0]["id"], "dst": "peer", "port": 9000})
    res = review(d)
    assert not hits(res, "POL-01") and "near" in hits(res, "POL-07", "unknown")
    d["workloads"][-1]["address"] = "192.0.2.12"
    assert "rule-2" in hits(review(d), "POL-01")


@pytest.mark.parametrize("name", ["design", "policy-1", "rule-12"])
def test_names_the_report_uses_itself_are_refused(name: str) -> None:
    d = good()
    d["workloads"].append({**d["workloads"][0], "id": name})
    with pytest.raises(seg.DesignError, match="the report uses itself"):
        review(d)


def test_an_exception_for_the_design_itself_works_with_aliases() -> None:
    d = with_("operations.rollback_plan", "no")
    d["exceptions"] = [{"id": "x", "rule": "OPS-02", "targets": ["design"], "owner": "team", "control": "manual steps", "expires": "2027-06-30"}]
    assert review(d)["verdict"] == review(d, alias_ids=True)["verdict"] == "no_open_findings"


def test_a_policy_for_other_pods_changes_nothing() -> None:
    clean = review(_k8s())
    for ns, selector in (("elsewhere", {}), ("vault", {"matchLabels": {"app": "other"}})):
        for rule in ({"ports": [{"port": 443}]}, {"from": [{"ipBlock": {"cidr": "203.0.113.0/24"}}]},
                     {"from": [{"namespaceSelector": {"matchLabels": {"env": "prod"}}}]}):
            d = _k8s()
            d["network_policies"].append({"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "metadata": {"namespace": ns, "name": "x"},
                                          "spec": {"podSelector": selector, "policyTypes": ["Ingress"], "ingress": [rule]}})
            res = review(d)
            assert res["findings"] == clean["findings"] and res["verdict"] == "no_open_findings"
            assert res["policy_check"]["kubernetes"]["select_no_declared_workload"] == 1
    d["workloads"][1]["k8s"].pop("labels")  # now it may select this one, so it is asked about
    res = review(d)
    assert "data" in hits(res, "POL-07", "unknown") and not hits(res, "POL-06")


def test_internet_rule_does_not_ask_about_addresses_it_cannot_reach() -> None:
    out = {**_ALLOW, "dst": "any", "port": 443}
    d = _egress([_ALLOW, {**_DENY, "dst": "0.0.0.0/1"}, {**_DENY, "dst": "128.0.0.0/2"}, {**_DENY, "dst": "198.51.100.0/24"}, out, _DENY])
    d["segments"].append({**d["segments"][0], "id": "rest", "cidrs": ["192.0.0.0/2"]})
    del d["workloads"][2]["address"]
    assert not any("meant for the internet" in n for _, n in hits(review(d), "POL-07", "unknown").values())


@pytest.mark.parametrize("rule", [{"from": [{"namespaceSelector": {"matchLabel": {}}}]}, {"from": [{"ipBlock": {"cidr": "x"}}]}, {"ports": [{"port": 0}]},
                                  {"from": [{"podSelector": {"matchExpressions": [{"key": "a", "operator": "Is"}]}}]}])
def test_mistakes_are_refused_in_policies_for_other_pods_too(rule: dict) -> None:
    d = _k8s()
    d["network_policies"].append({"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "metadata": {"namespace": "elsewhere"},
                                  "spec": {"podSelector": {}, "policyTypes": ["Ingress"], "ingress": [rule]}})
    with pytest.raises(seg.DesignError, match="network_policies"):
        review(d)


def test_known_weak_entry_counts_beside_an_unknown_one() -> None:
    for path, rule, target in (("flows.0.auth_sig", "PQC-05", "read"), ("trust_anchors.0.alg", "PQC-06", "root")):
        d = {**with_(path, "ml-dsa-65, unknown"), "profile": "S"}
        assert hits(review(d), rule)[target][0] == "medium" and target in hits(review(d), rule, "unknown")
        d["profile"] = "T"  # allowed there, so only the question is left
        assert target not in hits(review(d), rule) and target in hits(review(d), rule, "unknown")


def test_flows_that_need_a_wide_block_together() -> None:
    d = _k8s()
    for i, net in enumerate(("10.2.0.0/16", "10.3.0.0/16")):
        d["segments"].append({**d["segments"][0], "id": f"site-{i}", "cidrs": [net]})
        d["flows"].append({**d["flows"][0], "id": f"to-{i}", "src": "app", "dst": f"site-{i}", "port": 8443})
    egress = d["network_policies"][0]["spec"]["egress"]
    egress.append({"to": [{"ipBlock": {"cidr": "10.2.0.0/15"}}], "ports": [{"port": 8443}]})
    assert not hits(review(d), "POL-06")
    egress[-1] = {"to": [{"ipBlock": {"cidr": "10.2.0.0/16"}}, {"ipBlock": {"cidr": "10.3.0.0/16"}}], "ports": [{"port": 8443}]}
    assert not hits(review(d), "POL-06")
    egress[-1] = {"to": [{"ipBlock": {"cidr": "10.2.0.0/15"}}], "ports": [{"port": 8443, "endPort": 8444}]}
    assert "policy-1" in hits(review(d), "POL-06")  # one port more than the flows need
    egress[-1]["ports"] = [{"port": 8443}]
    d["flows"][-1]["port"] = 9443  # now each half needs another port
    assert "policy-1" in hits(review(d), "POL-06")
