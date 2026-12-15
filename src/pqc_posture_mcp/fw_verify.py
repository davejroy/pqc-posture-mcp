# Copyright 2026 Tyrvant Technologies LLC / The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Formal 4D Interval-Algebra Firewall Rule & Zero-Trust Flow Verifier.

Models every firewall rule as a 4-dimensional integer hyper-rectangle:
    (src_ip_interval, dst_ip_interval, protocol_set, port_interval) -> action

Deterministically proves (in pure Python, zero external SMT solver required):
- **Exact shadowed rules:** Rule j is shadowed if every packet matching rule j is
  already matched by earlier rules 1..j-1 (exact hyper-rectangle subtraction!).
- **Redundant / shadowed-same-action vs contradicted rules:** Distinguishes benign
  duplication from silent policy bugs (e.g., a narrow DENY hidden beneath a broad ALLOW).
- **Any-any & insecure egress leaks:** Flags 0.0.0.0/0 -> 0.0.0.0/0 allows and missing
  final default-deny (NIST SP 800-53 SC-7(5), SP 800-41r1, zt-network-assessor B2/B5).
- **Flow Register verification:** Checks whether every authorized flow is allowed and
  identifies unauthorized exposure (ID.AM-03 / AC-4 / check A3).

Scholarly & Standards References (see docs/MATHEMATICAL-FOUNDATIONS.md Sec. 3):
  - Kazemian, Varghese & McKeown (2012), "Header Space Analysis: Static Checking for
    Networks", USENIX NSDI 2012, pp. 113-126.
  - NIST SP 800-53 Rev. 5 (SC-7(5), AC-4), NIST SP 800-41 Rev. 1.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Any

MAX_RULES = 500
ALL_PROTOS = frozenset({"tcp", "udp", "icmp"})


class FirewallVerifyError(ValueError):
    pass


@dataclass(frozen=True)
class Box:
    """4D packet-header hyper-rectangle for IPv4 or IPv6."""
    version: int
    src_lo: int
    src_hi: int
    dst_lo: int
    dst_hi: int
    proto: str         # "tcp" | "udp" | "icmp"
    port_lo: int
    port_hi: int

    def intersects(self, other: Box) -> bool:
        return (
            self.version == other.version
            and self.proto == other.proto
            and self.src_lo <= other.src_hi and other.src_lo <= self.src_hi
            and self.dst_lo <= other.dst_hi and other.dst_lo <= self.dst_hi
            and self.port_lo <= other.port_hi and other.port_lo <= self.port_hi
        )

    def intersect(self, other: Box) -> Box | None:
        """Exact geometric intersection self & other, or None if disjoint."""
        if not self.intersects(other):
            return None
        return Box(
            self.version,
            max(self.src_lo, other.src_lo), min(self.src_hi, other.src_hi),
            max(self.dst_lo, other.dst_lo), min(self.dst_hi, other.dst_hi),
            self.proto,
            max(self.port_lo, other.port_lo), min(self.port_hi, other.port_hi),
        )

    def subtract(self, other: Box) -> list[Box]:
        """Exact geometric difference self \\ other as <= 6 disjoint sub-boxes."""
        if not self.intersects(other):
            return [self]
        rem: list[Box] = []
        # Split along src
        s_lo, s_hi = self.src_lo, self.src_hi
        if s_lo < other.src_lo:
            rem.append(Box(self.version, s_lo, other.src_lo - 1, self.dst_lo, self.dst_hi, self.proto, self.port_lo, self.port_hi))
            s_lo = other.src_lo
        if s_hi > other.src_hi:
            rem.append(Box(self.version, other.src_hi + 1, s_hi, self.dst_lo, self.dst_hi, self.proto, self.port_lo, self.port_hi))
            s_hi = other.src_hi
        # Split along dst
        d_lo, d_hi = self.dst_lo, self.dst_hi
        if d_lo < other.dst_lo:
            rem.append(Box(self.version, s_lo, s_hi, d_lo, other.dst_lo - 1, self.proto, self.port_lo, self.port_hi))
            d_lo = other.dst_lo
        if d_hi > other.dst_hi:
            rem.append(Box(self.version, s_lo, s_hi, other.dst_hi + 1, d_hi, self.proto, self.port_lo, self.port_hi))
            d_hi = other.dst_hi
        # Split along port
        if self.port_lo < other.port_lo:
            rem.append(Box(self.version, s_lo, s_hi, d_lo, d_hi, self.proto, self.port_lo, other.port_lo - 1))
        if self.port_hi > other.port_hi:
            rem.append(Box(self.version, s_lo, s_hi, d_lo, d_hi, self.proto, other.port_hi + 1, self.port_hi))
        return rem


@dataclass(frozen=True)
class ParsedRule:
    rule_id: str
    index: int
    action: str          # "allow" | "deny"
    src_raw: str
    dst_raw: str
    proto_raw: str
    port_raw: str
    boxes: tuple[Box, ...]


def _parse_cidr(text: str) -> tuple[int, int, int]:
    raw = (text or "any").strip().lower()
    if raw in ("any", "*", "0.0.0.0/0", "all"):
        return 4, 0, (1 << 32) - 1
    if raw == "::/0":
        return 6, 0, (1 << 128) - 1
    try:
        net = ipaddress.ip_network(raw, strict=False)
    except ValueError as exc:
        raise FirewallVerifyError(f"invalid CIDR/IP '{text}': {exc}") from exc
    return net.version, int(net.network_address), int(net.broadcast_address)


def _parse_ports(value: Any) -> tuple[int, int]:
    if value is None:
        return 0, 65535
    raw = str(value).strip().lower()
    if raw in ("", "any", "*"):
        return 0, 65535
    if "-" in raw:
        a, b = raw.split("-", 1)
        lo, hi = int(a), int(b)
    elif ":" in raw:
        a, b = raw.split(":", 1)
        lo, hi = int(a), int(b)
    else:
        lo = hi = int(raw)
    if not (0 <= lo <= hi <= 65535):
        raise FirewallVerifyError(f"invalid port range '{value}'")
    return lo, hi


def _parse_protos(value: Any) -> tuple[str, ...]:
    raw = str(value or "any").strip().lower()
    if raw in ("", "any", "*", "all", "ip"):
        return ("tcp", "udp", "icmp")
    parts = [p.strip() for p in re.split(r"[,/|]+", raw) if p.strip()]
    out = tuple(p for p in parts if p in ALL_PROTOS)
    if not out:
        raise FirewallVerifyError(f"unsupported protocol '{value}' (use tcp, udp, icmp, or any)")
    return out


def _normalize_action(value: Any) -> str:
    raw = str(value or "").strip().lower()
    if raw in ("allow", "pass", "accept", "permit"):
        return "allow"
    if raw in ("deny", "block", "drop", "reject"):
        return "deny"
    raise FirewallVerifyError(f"action must be allow/pass/accept or deny/block/drop (got '{value}')")


def parse_rule_list(rules: list[dict[str, Any]]) -> list[ParsedRule]:
    if not isinstance(rules, list) or not rules:
        raise FirewallVerifyError("rules must be a non-empty list")
    if len(rules) > MAX_RULES:
        raise FirewallVerifyError(f"at most {MAX_RULES} rules per verification")
    out: list[ParsedRule] = []
    for i, r in enumerate(rules, 1):
        if not isinstance(r, dict):
            raise FirewallVerifyError(f"rule #{i} must be an object")
        rid = str(r.get("id") or f"R{i}")[:48]
        action = _normalize_action(r.get("action"))
        src_raw = str(r.get("src") or r.get("source") or "any")
        dst_raw = str(r.get("dst") or r.get("destination") or "any")
        proto_raw = str(r.get("proto") or r.get("protocol") or "any")
        port_raw = str(r.get("port") if r.get("port") is not None else "any")
        sv, s_lo, s_hi = _parse_cidr(src_raw)
        dv, d_lo, d_hi = _parse_cidr(dst_raw)
        if sv != dv:
            raise FirewallVerifyError(f"rule {rid}: IPv{sv} src mixed with IPv{dv} dst")
        p_lo, p_hi = _parse_ports(port_raw)
        protos = _parse_protos(proto_raw)
        boxes = tuple(Box(sv, s_lo, s_hi, d_lo, d_hi, pr, p_lo, p_hi) for pr in protos)
        out.append(ParsedRule(rid, i, action, src_raw, dst_raw, proto_raw, port_raw, boxes))
    return out


def _subtract_boxes(boxes: list[Box], cover: list[Box], *, max_fragments: int = 4096) -> tuple[list[Box], bool]:
    """Return (remaining_boxes, truncated). Never silently claims exactness if budget exceeded."""
    rem = list(boxes)
    truncated = False
    for c in cover:
        if not rem:
            break
        nxt: list[Box] = []
        for b in rem:
            nxt.extend(b.subtract(c))
            if len(nxt) > max_fragments:
                truncated = True
                return nxt[:max_fragments], True
        rem = nxt
    return rem, truncated


def _eval_flow(parsed: list[ParsedRule], box: Box, *, max_fragments: int = 4096) -> tuple[str, list[str], bool]:
    """Exact first-match 4D hyper-rectangle evaluation of a flow across ALL rules.

    Distinguishes 100% allowed ('allow'), 100% denied ('deny' / 'implicit_deny'),
    and split flows ('partial_deny' where part of the subnet/port range is blocked
    by an earlier deny rule or left unmatched).
    Returns (verdict, matched_rule_ids, truncated).
    """
    remaining: list[Box] = [box]
    allowed_hits: list[str] = []
    denied_hits: list[str] = []
    truncated = False

    for rule in parsed:
        if not remaining:
            break
        hit_rule = False
        for rb in rule.boxes:
            if any(b.intersects(rb) for b in remaining):
                hit_rule = True
                break
        if not hit_rule:
            continue
        if rule.action == "allow":
            allowed_hits.append(rule.rule_id)
        else:
            denied_hits.append(rule.rule_id)
        remaining, trunc = _subtract_boxes(remaining, list(rule.boxes), max_fragments=max_fragments)
        truncated = truncated or trunc

    matched = allowed_hits + denied_hits
    if denied_hits and allowed_hits:
        return "partial_deny", matched, truncated
    if remaining and allowed_hits:
        return "partial_implicit_deny", matched, truncated
    if allowed_hits and not denied_hits and not remaining:
        return "allow", allowed_hits, truncated
    if denied_hits:
        return "deny", denied_hits, truncated
    return "implicit_deny", [], truncated


def verify_firewall_rules(
    rules: list[dict[str, Any]],
    *,
    authorized_flows: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Formally verify an ordered firewall ruleset via exact 4D interval subtraction."""
    parsed = parse_rule_list(rules)
    seen_boxes: list[tuple[ParsedRule, Box]] = []
    findings: list[dict[str, Any]] = []
    shadowed_ids: list[str] = []
    any_truncated = False

    for rule in parsed:
        # 1. Any-any allow check (B5 / SC-7(5))
        if rule.action == "allow":
            for b in rule.boxes:
                full_ip = (1 << 32) - 1 if b.version == 4 else (1 << 128) - 1
                if b.src_lo == 0 and b.src_hi == full_ip and b.dst_lo == 0 and b.dst_hi == full_ip and b.port_lo == 0 and b.port_hi == 65535:
                    findings.append({
                        "rule_id": rule.rule_id,
                        "check": "B5",
                        "severity": "critical",
                        "kind": "any_any_allow",
                        "message": f"Rule {rule.rule_id} permits ANY -> ANY ({b.proto}:0-65535). Violates Zero Trust least privilege (SC-7(5)).",
                    })
                    break

        # 2. Exact shadowing check: subtract all earlier rule boxes from this rule's boxes
        prior_boxes = [b for _, b in seen_boxes]
        uncovered, trunc = _subtract_boxes(list(rule.boxes), prior_boxes)
        any_truncated = any_truncated or trunc
        if not uncovered and not trunc:
            # Find which earlier rules intersected this rule
            blockers = sorted({
                pr.rule_id for pr, pb in seen_boxes
                if any(rb.intersects(pb) for rb in rule.boxes)
            })
            # Check if any blocker has opposite action (contradiction = silent security bug!)
            contradictory = any(
                pr.action != rule.action
                for pr, pb in seen_boxes
                if any(rb.intersects(pb) for rb in rule.boxes)
            )
            shadowed_ids.append(rule.rule_id)
            findings.append({
                "rule_id": rule.rule_id,
                "check": "B5",
                "severity": "high" if contradictory else "medium",
                "kind": "shadowed_contradiction" if contradictory else "shadowed_redundant",
                "shadowed_by": blockers,
                "message": (
                    f"Rule {rule.rule_id} ({rule.action} {rule.src_raw} -> {rule.dst_raw} {rule.proto_raw}/{rule.port_raw}) "
                    f"is 100% shadowed by earlier rule(s) {', '.join(blockers)}"
                    + (" with OPPOSITE action (dead security control)!" if contradictory else " (redundant).")
                ),
            })

        for b in rule.boxes:
            seen_boxes.append((rule, b))

    # 3. Exact mathematical check for explicit final default-deny across ALL protocols, ports, and IPs (B2 / SC-7(5))
    last = parsed[-1]
    full_protos = {b.proto for b in last.boxes}
    has_explicit_deny = (
        last.action == "deny"
        and full_protos == ALL_PROTOS
        and all(
            b.src_lo == 0
            and b.src_hi == ((1 << 32) - 1 if b.version == 4 else (1 << 128) - 1)
            and b.dst_lo == 0
            and b.dst_hi == ((1 << 32) - 1 if b.version == 4 else (1 << 128) - 1)
            and b.port_lo == 0
            and b.port_hi == 65535
            for b in last.boxes
        )
    )
    if not has_explicit_deny:
        findings.append({
            "rule_id": last.rule_id,
            "check": "B2",
            "severity": "medium",
            "kind": "missing_explicit_default_deny",
            "message": "Ruleset does not end with an explicit logged deny-any-any (all protocols, all ports 0-65535) rule (SP 800-53 SC-7(5), zt-network-assessor B2).",
        })

    # 4. Authorized Flow Register compliance verification via exact 4D subtraction (check A3 / ID.AM-03)
    flow_checks: list[dict[str, Any]] = []
    for i, fl in enumerate(authorized_flows or [], 1):
        sv, s_lo, s_hi = _parse_cidr(str(fl.get("src") or fl.get("source") or "any"))
        dv, d_lo, d_hi = _parse_cidr(str(fl.get("dst") or fl.get("destination") or "any"))
        if sv != dv:
            raise FirewallVerifyError(f"authorized_flows[{i}]: IPv{sv} src mixed with IPv{dv} dst")
        p_lo, p_hi = _parse_ports(fl.get("port"))
        protos = _parse_protos(fl.get("proto") or fl.get("protocol") or "tcp")
        for pr in protos:
            act, matched_ids, trunc = _eval_flow(parsed, Box(sv, s_lo, s_hi, d_lo, d_hi, pr, p_lo, p_hi))
            any_truncated = any_truncated or trunc
            ok = act == "allow"
            flow_checks.append({
                "flow_index": i,
                "src": fl.get("src") or fl.get("source"),
                "dst": fl.get("dst") or fl.get("destination"),
                "proto": pr,
                "port": fl.get("port"),
                "verdict": act,
                "matched_rule": matched_ids[0] if matched_ids else None,
                "matched_rules": matched_ids,
                "compliant": ok,
            })
            if not ok:
                findings.append({
                    "rule_id": matched_ids[0] if matched_ids else "implicit_deny",
                    "check": "A3",
                    "severity": "high" if act.startswith("partial") else "medium",
                    "kind": "authorized_flow_blocked",
                    "message": f"Authorized flow #{i} ({fl.get('src')} -> {fl.get('dst')} {pr}/{fl.get('port')}) is {act} (rules: {', '.join(matched_ids) or 'none'}).",
                })

    if any_truncated:
        findings.append({
            "rule_id": "ENGINE",
            "check": "B5",
            "severity": "high",
            "kind": "verification_budget_exceeded",
            "message": "4D box fragmentation cap reached; proof_exact is false. Split the ruleset into per-zone tables for an exact proof.",
        })

    verdict = "fail" if any(f["severity"] in ("critical", "high") for f in findings) else ("warn" if findings else "pass")
    return {
        "verdict": verdict,
        "proof_exact": not any_truncated,
        "rules_checked": len(parsed),
        "shadowed_rule_ids": shadowed_ids,
        "has_explicit_default_deny": has_explicit_deny,
        "finding_count": len(findings),
        "findings": findings,
        "flow_register_checks": flow_checks,
        "math_method": "Exact 4D packet-header hyper-rectangle subtraction (Header Space / interval algebra)",
    }
