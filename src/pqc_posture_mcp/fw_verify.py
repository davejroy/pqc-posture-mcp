# Copyright 2026 Tyrvant Technologies LLC / The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""4D Interval-Algebra Firewall Rule & Zero-Trust Flow Verifier.

Models every firewall rule as a union of 4-dimensional integer hyper-rectangles over
    (src_ip_interval, dst_ip_interval, ip_protocol_interval [0-255], port_interval [0-65535])
with first-match-wins semantics, and computes exact set differences of those boxes in pure
Python (no SMT solver). What is computed, and how exact it is:

- **Shadowed rules (exact):** rule j is shadowed iff its box is covered by the union of the
  boxes of rules 1..j-1. Distinguishes benign duplication (same action) from contradictions
  (an earlier rule with the opposite action decides part of rule j's space).
- **Redundant rules (exact):** a non-shadowed rule whose effective packet space would receive
  the same explicit action from later rules if it were deleted.
- **Correlation / generalization anomalies:** partially overlapping rules with opposite actions,
  and later broad rules generalizing earlier opposite-action exceptions (Al-Shaer & Hamed).
- **Exposure checks:** any-any allows, broad any-protocol subnet-to-subnet allows, and broad
  sources reaching management/admin-plane ports (configurable port list).
- **Default deny (exact):** the header space is subtracted rule by rule; a ruleset has an explicit
  default deny iff the rule that closes the space is a deny (nothing falls through).
- **Flow Register verification (exact):** every authorized flow is evaluated first-match across
  the whole ruleset, and the effective allowed space minus the register is reported as
  unauthorized exposure.

All box arithmetic runs under a work budget (box-operation counter). When the budget or the
per-subtraction fragment cap is hit, results are over-approximations, ``proof_exact`` is false
and a ``verification_budget_exceeded`` finding is emitted; nothing is silently claimed exact.

Packets of protocols without ports (ICMP, GRE, ESP, ...) are modelled as covering the whole
port axis; a rule with a port restriction therefore only matches port-bearing protocols
(TCP, UDP, SCTP, DCCP, UDP-Lite), and a port given for a portless protocol is ignored.

References (see docs/MATHEMATICAL-FOUNDATIONS.md Sec. 3):
  - Kazemian, Varghese & McKeown (2012), "Header Space Analysis: Static Checking for
    Networks", USENIX NSDI 2012, pp. 113-126.
  - Al-Shaer & Hamed (2004), "Modeling and Management of Firewall Policies", IEEE TNSM 1(1).
  - NIST SP 800-53 Rev. 5 (SC-7(5), AC-4), NIST SP 800-41 Rev. 1.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Any

MAX_RULES = 500
MAX_FLOWS = 500
MAX_FINDINGS = 300
MAX_ANOMALY_FINDINGS = 100
DEFAULT_MAX_BOX_OPS = 3_000_000
MAX_FRAGMENTS = 4096

V4_MAX = (1 << 32) - 1
V6_MAX = (1 << 128) - 1
PROTO_MAX = 255
PORT_MAX = 65535

PROTO_NUMBERS: dict[str, int] = {
    "hopopt": 0, "icmp": 1, "igmp": 2, "ipip": 4, "ipencap": 4, "ipv4": 4, "tcp": 6, "egp": 8,
    "udp": 17, "dccp": 33, "ipv6": 41, "rsvp": 46, "gre": 47, "esp": 50, "ah": 51, "icmpv6": 58,
    "ipv6-icmp": 58, "icmp6": 58, "eigrp": 88, "ospf": 89, "pim": 103, "vrrp": 112, "carp": 112,
    "l2tp": 115, "sctp": 132, "udplite": 136,
}
PROTO_NAMES: dict[int, str] = {6: "tcp", 17: "udp", 1: "icmp", 58: "icmpv6", 47: "gre", 50: "esp",
                               51: "ah", 132: "sctp", 33: "dccp", 136: "udplite"}
PORT_PROTOS: tuple[int, ...] = (6, 17, 33, 132, 136)
_ANY_WORDS = ("", "any", "*", "all", "ip")

# Management / admin-plane ports flagged when reachable from a broad source.
DEFAULT_ADMIN_PORTS: tuple[int, ...] = (22, 3389, 5900, 8006, 8443, 9090, 2375, 2376, 6443, 10250)
# 443 is only treated as admin-plane when the destination intersects caller-supplied mgmt_hosts.
MGMT_HOST_ONLY_PORTS: tuple[int, ...] = (443,)
DEFAULT_BROAD_PREFIX_V4 = 16
DEFAULT_BROAD_PREFIX_V6 = 48


class FirewallVerifyError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class Box:
    """4D packet-header hyper-rectangle for IPv4 or IPv6 (all bounds inclusive)."""
    version: int
    src_lo: int
    src_hi: int
    dst_lo: int
    dst_hi: int
    proto_lo: int
    proto_hi: int
    port_lo: int
    port_hi: int

    def intersects(self, o: Box) -> bool:
        return (
            self.version == o.version
            and self.src_lo <= o.src_hi and o.src_lo <= self.src_hi
            and self.dst_lo <= o.dst_hi and o.dst_lo <= self.dst_hi
            and self.proto_lo <= o.proto_hi and o.proto_lo <= self.proto_hi
            and self.port_lo <= o.port_hi and o.port_lo <= self.port_hi
        )

    def contains(self, o: Box) -> bool:
        return (
            self.version == o.version
            and self.src_lo <= o.src_lo and o.src_hi <= self.src_hi
            and self.dst_lo <= o.dst_lo and o.dst_hi <= self.dst_hi
            and self.proto_lo <= o.proto_lo and o.proto_hi <= self.proto_hi
            and self.port_lo <= o.port_lo and o.port_hi <= self.port_hi
        )

    def subtract(self, o: Box) -> list[Box]:
        """Exact geometric difference self \\ o as at most 8 disjoint sub-boxes (2 per axis)."""
        if not self.intersects(o):
            return [self]
        v = self.version
        rem: list[Box] = []
        s_lo, s_hi = self.src_lo, self.src_hi
        d_lo, d_hi = self.dst_lo, self.dst_hi
        p_lo, p_hi = self.proto_lo, self.proto_hi
        q_lo, q_hi = self.port_lo, self.port_hi
        if s_lo < o.src_lo:
            rem.append(Box(v, s_lo, o.src_lo - 1, d_lo, d_hi, p_lo, p_hi, q_lo, q_hi))
            s_lo = o.src_lo
        if s_hi > o.src_hi:
            rem.append(Box(v, o.src_hi + 1, s_hi, d_lo, d_hi, p_lo, p_hi, q_lo, q_hi))
            s_hi = o.src_hi
        if d_lo < o.dst_lo:
            rem.append(Box(v, s_lo, s_hi, d_lo, o.dst_lo - 1, p_lo, p_hi, q_lo, q_hi))
            d_lo = o.dst_lo
        if d_hi > o.dst_hi:
            rem.append(Box(v, s_lo, s_hi, o.dst_hi + 1, d_hi, p_lo, p_hi, q_lo, q_hi))
            d_hi = o.dst_hi
        if p_lo < o.proto_lo:
            rem.append(Box(v, s_lo, s_hi, d_lo, d_hi, p_lo, o.proto_lo - 1, q_lo, q_hi))
            p_lo = o.proto_lo
        if p_hi > o.proto_hi:
            rem.append(Box(v, s_lo, s_hi, d_lo, d_hi, o.proto_hi + 1, p_hi, q_lo, q_hi))
            p_hi = o.proto_hi
        if q_lo < o.port_lo:
            rem.append(Box(v, s_lo, s_hi, d_lo, d_hi, p_lo, p_hi, q_lo, o.port_lo - 1))
        if q_hi > o.port_hi:
            rem.append(Box(v, s_lo, s_hi, d_lo, d_hi, p_lo, p_hi, o.port_hi + 1, q_hi))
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


class _Budget:
    """Deterministic work budget counted in box operations (intersect tests + subtractions)."""
    __slots__ = ("limit", "ops", "exhausted")

    def __init__(self, limit: int) -> None:
        self.limit = max(1, int(limit))
        self.ops = 0
        self.exhausted = False

    def charge(self, n: int = 1) -> bool:
        self.ops += n
        if self.ops > self.limit:
            self.exhausted = True
        return not self.exhausted


# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------

def _vmax(version: int) -> int:
    return V4_MAX if version == 4 else V6_MAX


def _parse_addr(value: Any, what: str) -> list[tuple[int, int, int]]:
    """Return [(version, lo, hi)]. 'any' means both IPv4 and IPv6."""
    if value is None:
        return [(4, 0, V4_MAX), (6, 0, V6_MAX)]
    if not isinstance(value, str):
        raise FirewallVerifyError(f"{what} must be a CIDR/IP string or 'any' (got {type(value).__name__})")
    raw = value.strip().lower()
    if raw == "":
        raise FirewallVerifyError(f"{what} is an empty string; use 'any' explicitly or give a CIDR/IP")
    if raw in ("any", "*", "all"):
        return [(4, 0, V4_MAX), (6, 0, V6_MAX)]
    try:
        net = ipaddress.ip_network(raw, strict=False)
    except ValueError as exc:
        raise FirewallVerifyError(f"invalid CIDR/IP {what} '{value}': {exc}") from exc
    return [(net.version, int(net.network_address), int(net.broadcast_address))]


def _merge(intervals: list[tuple[int, int]]) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    for lo, hi in sorted(intervals):
        if out and lo <= out[-1][1] + 1:
            out[-1] = (out[-1][0], max(out[-1][1], hi))
        else:
            out.append((lo, hi))
    return out


_PORT_TOKEN = re.compile(r"^(\d{1,5})(?:\s*[-:]\s*(\d{1,5}))?$")


def _parse_ports(value: Any) -> list[tuple[int, int]] | None:
    """Return merged port intervals, or None meaning 'any port'."""
    if value is None:
        return None
    if isinstance(value, bool):
        raise FirewallVerifyError(f"invalid port '{value}'")
    if isinstance(value, int):
        tokens: list[str] = [str(value)]
    elif isinstance(value, (list, tuple)):
        if not value:
            raise FirewallVerifyError("port list must not be empty")
        tokens = []
        for v in value:
            if isinstance(v, bool) or not isinstance(v, (int, str)):
                raise FirewallVerifyError(f"invalid port entry '{v}'")
            tokens.append(str(v))
    elif isinstance(value, str):
        raw = value.strip().lower()
        if raw in ("", "any", "*", "all"):
            return None
        tokens = [t.strip() for t in raw.split(",")]
    else:
        raise FirewallVerifyError(f"invalid port '{value}'")
    out: list[tuple[int, int]] = []
    for tok in tokens:
        m = _PORT_TOKEN.match(tok.strip())
        if not m:
            raise FirewallVerifyError(
                f"invalid port '{value}' (use 443, 1000-2000, 1000:2000, '80,443', a list, or 'any'; "
                "put the protocol in 'proto', not in the port)"
            )
        lo = int(m.group(1))
        hi = int(m.group(2)) if m.group(2) is not None else lo
        if not (0 <= lo <= hi <= PORT_MAX):
            raise FirewallVerifyError(f"invalid port range '{tok}' in '{value}' (0-65535, low <= high)")
        out.append((lo, hi))
    merged = _merge(out)
    if merged == [(0, PORT_MAX)]:
        return None
    return merged


_PROTO_RANGE = re.compile(r"^(\d{1,3})\s*-\s*(\d{1,3})$")


def _parse_protos(value: Any) -> list[tuple[str, list[tuple[int, int]]]]:
    """Return [(label, merged_intervals)] per protocol token ('any' -> 0-255)."""
    if value is None:
        return [("any", [(0, PROTO_MAX)])]
    if isinstance(value, bool):
        raise FirewallVerifyError(f"invalid protocol '{value}'")
    if isinstance(value, int):
        tokens = [str(value)]
    elif isinstance(value, (list, tuple)):
        tokens = [str(v) for v in value]
    elif isinstance(value, str):
        raw = value.strip().lower()
        if raw in _ANY_WORDS:
            return [("any", [(0, PROTO_MAX)])]
        tokens = [p for p in re.split(r"[,/|\s]+", raw) if p]
    else:
        raise FirewallVerifyError(f"invalid protocol '{value}'")
    out: list[tuple[str, list[tuple[int, int]]]] = []
    for tok in tokens:
        t = tok.strip().lower()
        if t in _ANY_WORDS:
            out.append(("any", [(0, PROTO_MAX)]))
            continue
        if t in PROTO_NUMBERS:
            n = PROTO_NUMBERS[t]
            out.append((t, [(n, n)]))
            continue
        if t.isdigit():
            n = int(t)
            if n > PROTO_MAX:
                raise FirewallVerifyError(f"IP protocol number {n} out of range 0-255")
            out.append((PROTO_NAMES.get(n, str(n)), [(n, n)]))
            continue
        m = _PROTO_RANGE.match(t)
        if m and int(m.group(1)) <= int(m.group(2)) <= PROTO_MAX:
            out.append((t, [(int(m.group(1)), int(m.group(2)))]))
            continue
        raise FirewallVerifyError(
            f"unsupported protocol '{tok}' in '{value}' (use a name such as tcp/udp/icmp/icmpv6/gre/esp/ah/sctp, "
            "an IP protocol number 0-255, a range like 0-255, or any)"
        )
    if not out:
        raise FirewallVerifyError(f"empty protocol '{value}'")
    return out


def _proto_port_boxes(
    proto_iv: list[tuple[int, int]], ports: list[tuple[int, int]] | None
) -> list[tuple[int, int, int, int]]:
    """Protocol x port rectangles for ONE protocol token. Ports apply only to port-bearing
    protocols; portless protocols always span the whole port axis. 'any' (or a numeric range) with
    a port restriction means "port-bearing protocols on those ports"; a port given for a token that
    contains no port-bearing protocol (e.g. 'icmp' + port 443) is ignored rather than producing an
    empty rule."""
    if ports is None:
        return [(lo, hi, 0, PORT_MAX) for lo, hi in proto_iv]
    pb = [p for p in PORT_PROTOS if any(lo <= p <= hi for lo, hi in proto_iv)]
    if not pb:
        return [(lo, hi, 0, PORT_MAX) for lo, hi in proto_iv]
    return [(p, p, plo, phi) for p in pb for plo, phi in ports]


def _build_boxes(src: Any, dst: Any, proto_iv: list[tuple[int, int]], ports: list[tuple[int, int]] | None,
                 what: str) -> tuple[Box, ...]:
    srcs = _parse_addr(src, f"{what} src")
    dsts = _parse_addr(dst, f"{what} dst")
    pairs = [(s, d) for s in srcs for d in dsts if s[0] == d[0]]
    if not pairs:
        raise FirewallVerifyError(f"{what}: IPv{srcs[0][0]} src mixed with IPv{dsts[0][0]} dst")
    pp = _proto_port_boxes(proto_iv, ports)
    return tuple(
        Box(s[0], s[1], s[2], d[1], d[2], plo, phi, qlo, qhi)
        for s, d in pairs for (plo, phi, qlo, qhi) in pp
    )


def _field(obj: dict[str, Any], *keys: str) -> Any:
    for k in keys:
        if k in obj:
            return obj[k]
    return None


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
    ids: set[str] = set()
    for i, r in enumerate(rules, 1):
        if not isinstance(r, dict):
            raise FirewallVerifyError(f"rule #{i} must be an object")
        rid = str(r.get("id") or f"R{i}")[:48]
        if rid in ids:
            raise FirewallVerifyError(f"duplicate rule id '{rid}' (rule #{i}); rule ids must be unique")
        ids.add(rid)
        action = _normalize_action(r.get("action"))
        src = _field(r, "src", "source")
        dst = _field(r, "dst", "destination")
        proto = _field(r, "proto", "protocol")
        port = r.get("port")
        ports = _parse_ports(port)
        boxes: list[Box] = []
        for _label, ivs in _parse_protos(proto):
            for b in _build_boxes(src, dst, ivs, ports, f"rule {rid}"):
                if b not in boxes:
                    boxes.append(b)
        out.append(ParsedRule(
            rid, i, action,
            "any" if src is None else str(src), "any" if dst is None else str(dst),
            "any" if proto is None else str(proto), "any" if port is None else str(port),
            tuple(boxes),
        ))
    return out


# ---------------------------------------------------------------------------
# Box-set algebra under a work budget
# ---------------------------------------------------------------------------

def _subtract_boxes(
    boxes: list[Box], cover: list[Box] | tuple[Box, ...], budget: _Budget, *, max_fragments: int = MAX_FRAGMENTS
) -> tuple[list[Box], bool]:
    """Return (remaining, exact). When the budget or fragment cap is hit, ``remaining`` is the last
    complete intermediate result, which is a SUPERSET of the true difference (sound
    over-approximation), and ``exact`` is False."""
    rem = list(boxes)
    for c in cover:
        if not rem:
            break
        if budget.exhausted:
            return rem, False
        nxt: list[Box] = []
        budget.charge(len(rem))
        for b in rem:
            if b.intersects(c):
                nxt.extend(b.subtract(c))
            else:
                nxt.append(b)
        if len(nxt) > max_fragments or budget.exhausted:
            return rem, False
        rem = nxt
    return rem, True


def _any_intersect(a: list[Box] | tuple[Box, ...], b: list[Box] | tuple[Box, ...], budget: _Budget) -> bool:
    budget.charge(len(a) * len(b))
    return any(x.intersects(y) for x in a for y in b)


def _eval_flow(parsed: list[ParsedRule], boxes: tuple[Box, ...], budget: _Budget) -> tuple[str, list[str], bool]:
    """Exact first-match evaluation of a flow's packet space across ALL rules.

    Returns (verdict, matched_rule_ids, exact) with verdict in allow / deny / implicit_deny /
    partial_deny / partial_implicit_deny, or 'undetermined' if the work budget ran out.
    """
    remaining: list[Box] = list(boxes)
    allowed_hits: list[str] = []
    denied_hits: list[str] = []
    for rule in parsed:
        if not remaining:
            break
        if not _any_intersect(remaining, rule.boxes, budget):
            if budget.exhausted:
                return "undetermined", allowed_hits + denied_hits, False
            continue
        (allowed_hits if rule.action == "allow" else denied_hits).append(rule.rule_id)
        remaining, exact = _subtract_boxes(remaining, rule.boxes, budget)
        if not exact:
            return "undetermined", allowed_hits + denied_hits, False

    matched = allowed_hits + denied_hits
    if denied_hits and allowed_hits:
        return "partial_deny", matched, True
    if remaining and allowed_hits:
        return "partial_implicit_deny", matched, True
    if allowed_hits:
        return "allow", allowed_hits, True
    if denied_hits:
        return "deny", denied_hits, True
    return "implicit_deny", [], True


# ---------------------------------------------------------------------------
# Presentation helpers
# ---------------------------------------------------------------------------

def _fmt_addr(version: int, lo: int, hi: int) -> str:
    if lo == 0 and hi == _vmax(version):
        return "any" if version == 4 else "::/0"
    if version == 4:
        a_lo, a_hi = ipaddress.IPv4Address(lo), ipaddress.IPv4Address(hi)
        nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = list(
            ipaddress.summarize_address_range(a_lo, a_hi)
        )
    else:
        a_lo6, a_hi6 = ipaddress.IPv6Address(lo), ipaddress.IPv6Address(hi)
        nets = list(ipaddress.summarize_address_range(a_lo6, a_hi6))
    if len(nets) == 1:
        n = nets[0]
        return str(n.network_address) if n.num_addresses == 1 else str(n)
    cls = ipaddress.IPv4Address if version == 4 else ipaddress.IPv6Address
    return f"{cls(lo)}-{cls(hi)}"


def _fmt_proto(lo: int, hi: int) -> str:
    if lo == 0 and hi == PROTO_MAX:
        return "any"
    if lo == hi:
        return PROTO_NAMES.get(lo, str(lo))
    return f"{lo}-{hi}"


def _fmt_box(b: Box) -> dict[str, str]:
    return {
        "src": _fmt_addr(b.version, b.src_lo, b.src_hi),
        "dst": _fmt_addr(b.version, b.dst_lo, b.dst_hi),
        "proto": _fmt_proto(b.proto_lo, b.proto_hi),
        "port": "any" if (b.port_lo, b.port_hi) == (0, PORT_MAX) else (
            str(b.port_lo) if b.port_lo == b.port_hi else f"{b.port_lo}-{b.port_hi}"),
    }


def _describe(r: ParsedRule) -> str:
    return f"{r.action} {r.src_raw} -> {r.dst_raw} {r.proto_raw}/{r.port_raw}"


def _is_full_addr(b: Box) -> bool:
    m = _vmax(b.version)
    return b.src_lo == 0 and b.src_hi == m and b.dst_lo == 0 and b.dst_hi == m


def _is_catch_all(r: ParsedRule) -> bool:
    """True if the rule matches every address, protocol and port of each IP version it names."""
    return all(
        _is_full_addr(b) and (b.proto_lo, b.proto_hi) == (0, PROTO_MAX) and (b.port_lo, b.port_hi) == (0, PORT_MAX)
        for b in r.boxes
    )


def _src_size(b: Box) -> int:
    return b.src_hi - b.src_lo + 1


def _dst_size(b: Box) -> int:
    return b.dst_hi - b.dst_lo + 1


# ---------------------------------------------------------------------------
# Main verifier
# ---------------------------------------------------------------------------

def _parse_flow(fl: Any, i: int) -> list[tuple[str, tuple[Box, ...], Any]]:
    if not isinstance(fl, dict):
        raise FirewallVerifyError(f"authorized_flows[{i}] must be an object with src/dst/proto/port")
    proto = _field(fl, "proto", "protocol")
    protos = _parse_protos("tcp" if proto is None else proto)
    ports = _parse_ports(fl.get("port"))
    out = []
    for label, ivs in protos:
        boxes = _build_boxes(_field(fl, "src", "source"), _field(fl, "dst", "destination"), ivs, ports,
                             f"authorized_flows[{i}]")
        out.append((label, boxes, fl.get("port")))
    return out


def _admin_hits(
    rule: ParsedRule, eff: list[Box], admin_ports: tuple[int, ...], mgmt: list[tuple[int, int, int]],
    broad_v4: int, broad_v6: int,
) -> tuple[list[int], bool]:
    """Ports in the admin list reachable via the rule's EFFECTIVE space from a broad source."""
    broad_boxes = [
        b for b in rule.boxes
        if _src_size(b) >= (1 << (32 - broad_v4) if b.version == 4 else 1 << (128 - broad_v6))
    ]
    if not broad_boxes:
        return [], False
    full_src = any(b.src_lo == 0 and b.src_hi == _vmax(b.version) for b in broad_boxes)
    hits: set[int] = set()
    for b in eff:
        if not any(bb.intersects(b) for bb in broad_boxes):
            continue
        tcp_udp = any(b.proto_lo <= p <= b.proto_hi for p in (6, 17))
        if not tcp_udp:
            continue
        for p in admin_ports:
            if b.port_lo <= p <= b.port_hi:
                hits.add(p)
        for p in MGMT_HOST_ONLY_PORTS:
            if b.port_lo <= p <= b.port_hi and any(
                v == b.version and lo <= b.dst_hi and b.dst_lo <= hi for v, lo, hi in mgmt
            ):
                hits.add(p)
    return sorted(hits), full_src


def verify_firewall_rules(
    rules: list[dict[str, Any]],
    *,
    authorized_flows: list[dict[str, Any]] | None = None,
    admin_ports: list[int] | tuple[int, ...] | None = None,
    mgmt_hosts: list[str] | None = None,
    broad_src_prefix_v4: int = DEFAULT_BROAD_PREFIX_V4,
    broad_src_prefix_v6: int = DEFAULT_BROAD_PREFIX_V6,
    max_box_ops: int = DEFAULT_MAX_BOX_OPS,
) -> dict[str, Any]:
    """Verify an ordered (first-match) ruleset by exact 4D box subtraction under a work budget."""
    parsed = parse_rule_list(rules)
    if authorized_flows is not None and not isinstance(authorized_flows, list):
        raise FirewallVerifyError("authorized_flows must be a list of {src, dst, proto, port} objects")
    if authorized_flows is not None and len(authorized_flows) > MAX_FLOWS:
        raise FirewallVerifyError(f"at most {MAX_FLOWS} authorized_flows per verification")
    if admin_ports is None:
        adm = DEFAULT_ADMIN_PORTS
    else:
        if not isinstance(admin_ports, (list, tuple)) or any(
            isinstance(p, bool) or not isinstance(p, int) or not 0 <= p <= PORT_MAX for p in admin_ports
        ):
            raise FirewallVerifyError("admin_ports must be a list of integers 0-65535")
        adm = tuple(sorted(set(admin_ports)))
    if not (0 <= broad_src_prefix_v4 <= 32 and 0 <= broad_src_prefix_v6 <= 128):
        raise FirewallVerifyError("broad_src_prefix_v4 must be 0-32 and broad_src_prefix_v6 0-128")
    mgmt: list[tuple[int, int, int]] = []
    for h in mgmt_hosts or []:
        mgmt.extend(x for x in _parse_addr(h, "mgmt_hosts entry"))
    flows_parsed = [_parse_flow(fl, i) for i, fl in enumerate(authorized_flows or [], 1)]

    budget = _Budget(max_box_ops)
    findings: list[dict[str, Any]] = []
    anomaly_findings: list[dict[str, Any]] = []
    anomaly_total = 0
    shadowed_ids: list[str] = []
    redundant_ids: list[str] = []
    any_inexact = False

    # 1. Effective space E_i = B_i \ U_{j<i} B_j, shadowing, any-any and broad-allow checks.
    seen: list[Box] = []
    effective: list[list[Box]] = []
    eff_exact: list[bool] = []
    for rule in parsed:
        uncovered, exact = _subtract_boxes(list(rule.boxes), seen, budget)
        any_inexact = any_inexact or not exact
        effective.append(uncovered)
        eff_exact.append(exact)
        shadowed = exact and not uncovered

        if rule.action == "allow" and not shadowed:
            for b in rule.boxes:
                if _is_full_addr(b) and (b.port_lo, b.port_hi) == (0, PORT_MAX):
                    findings.append({
                        "rule_id": rule.rule_id, "check": "B5", "severity": "critical", "kind": "any_any_allow",
                        "message": f"Rule {rule.rule_id} permits ANY -> ANY ({_fmt_proto(b.proto_lo, b.proto_hi)}, all ports). "
                                   "Violates Zero Trust least privilege (SC-7(5)).",
                    })
                    break
            else:
                broad = [
                    b for b in rule.boxes
                    if (b.proto_lo, b.proto_hi) == (0, PROTO_MAX) and (b.port_lo, b.port_hi) == (0, PORT_MAX)
                    and _src_size(b) > 1 and _dst_size(b) > 1
                ]
                if broad:
                    wide = any(
                        _src_size(b) >= (1 << (32 - broad_src_prefix_v4) if b.version == 4 else 1 << (128 - broad_src_prefix_v6))
                        for b in broad
                    )
                    findings.append({
                        "rule_id": rule.rule_id, "check": "B5", "severity": "high" if wide else "medium",
                        "kind": "broad_any_protocol_allow",
                        "message": f"Rule {rule.rule_id} ({_describe(rule)}) allows every IP protocol and port between "
                                   "networks; restrict it to the specific protocols/ports the Flow Register needs (AC-4, SC-7(5)).",
                    })
            ports, full_src = _admin_hits(rule, uncovered, adm, mgmt, broad_src_prefix_v4, broad_src_prefix_v6)
            if ports:
                findings.append({
                    "rule_id": rule.rule_id, "check": "B5", "severity": "critical" if full_src else "high",
                    "kind": "admin_plane_exposure", "ports": ports,
                    "message": f"Rule {rule.rule_id} ({_describe(rule)}) exposes management/admin-plane port(s) "
                               f"{', '.join(map(str, ports))} to a {'universal' if full_src else 'broad'} source "
                               "(SP 800-207 Sec. 3.4.1; SC-7(29)). Restrict to an admin jump host / management VLAN.",
                })

        if shadowed:
            hit = [pr for pr in parsed[: rule.index - 1] if _any_intersect(pr.boxes, rule.boxes, budget)]
            blockers = sorted({pr.rule_id for pr in hit})
            contradictory = any(pr.action != rule.action for pr in hit)
            shadowed_ids.append(rule.rule_id)
            findings.append({
                "rule_id": rule.rule_id, "check": "B5",
                "severity": "high" if contradictory else "medium",
                "kind": "shadowed_contradiction" if contradictory else "shadowed_redundant",
                "shadowed_by": blockers,
                "message": (
                    f"Rule {rule.rule_id} ({_describe(rule)}) is 100% shadowed by earlier rule(s) {', '.join(blockers)}"
                    + (" with OPPOSITE action (dead security control)!" if contradictory else " (redundant).")
                ),
            })
        seen.extend(rule.boxes)

    # 2. Same-action redundancy: deleting rule i leaves every packet it decides with the same explicit action.
    for i, rule in enumerate(parsed):
        rem = effective[i]
        if not rem or not eff_exact[i] or budget.exhausted:
            continue
        ok = True
        covered_by: list[str] = []
        for rj in parsed[i + 1:]:
            if not _any_intersect(rem, rj.boxes, budget):
                continue
            if rj.action != rule.action:
                ok = False
                break
            covered_by.append(rj.rule_id)
            rem, exact = _subtract_boxes(rem, rj.boxes, budget)
            if not exact:
                ok = False
                break
            if not rem:
                break
        if ok and not rem:
            redundant_ids.append(rule.rule_id)
            # An explicit deny that the final catch-all deny would also apply is harmless (often kept for logging).
            only_catch_all = rule.action == "deny" and all(_is_catch_all(r) for r in parsed if r.rule_id in covered_by)
            findings.append({
                "rule_id": rule.rule_id, "check": "B5", "severity": "info" if only_catch_all else "low",
                "kind": "redundant_rule",
                "covered_by": covered_by,
                "message": f"Rule {rule.rule_id} ({_describe(rule)}) is redundant: every packet it decides gets the same "
                           f"action from later rule(s) {', '.join(covered_by)}. Remove it or narrow the later rule.",
            })

    # 3. Pairwise generalization / correlation anomalies on raw rule boxes (opposite actions).
    shadow_set = set(shadowed_ids)
    for i, ri in enumerate(parsed):
        if ri.rule_id in shadow_set or budget.exhausted:
            continue
        for rj in parsed[i + 1:]:
            if rj.action == ri.action or rj.rule_id in shadow_set:
                continue
            if not _any_intersect(ri.boxes, rj.boxes, budget):
                continue
            rest_i, ex1 = _subtract_boxes(list(ri.boxes), rj.boxes, budget)
            rest_j, ex2 = _subtract_boxes(list(rj.boxes), ri.boxes, budget)
            if not (ex1 and ex2):
                any_inexact = True
                break
            if not rest_i:
                if _is_catch_all(rj):
                    continue  # a catch-all default rule generalizes everything by design
                kind, sev = "generalization", "info"
                msg = (f"Rule {rj.rule_id} ({_describe(rj)}) generalizes earlier opposite-action rule {ri.rule_id} "
                       f"({_describe(ri)}); confirm {ri.rule_id} is an intended exception.")
            elif rest_j:
                kind, sev = "correlation", "low"
                msg = (f"Rules {ri.rule_id} and {rj.rule_id} partially overlap with opposite actions; the overlap is "
                       f"decided by {ri.rule_id} ({ri.action}) only because of rule order.")
            else:
                continue  # rj inside ri: shadow / partial-shadow already handled
            anomaly_total += 1
            if len(anomaly_findings) < MAX_ANOMALY_FINDINGS:
                anomaly_findings.append({
                    "rule_id": rj.rule_id, "related_rule": ri.rule_id, "check": "B5", "severity": sev,
                    "kind": kind, "message": msg,
                })
    findings.extend(anomaly_findings)

    # 4. Default deny by subtraction: subtract each rule from the header space of every IP version the
    #    ruleset mentions; the rule that empties the space must be a deny (nothing falls through).
    versions = sorted({b.version for r in parsed for b in r.boxes})
    space = [Box(v, 0, _vmax(v), 0, _vmax(v), 0, PROTO_MAX, 0, PORT_MAX) for v in versions]
    closing: ParsedRule | None = None
    dd_exact = True
    for rule in parsed:
        space, exact = _subtract_boxes(space, rule.boxes, budget)
        if not exact:
            dd_exact = False
            any_inexact = True
            break
        if not space:
            closing = rule
            break
    has_explicit_deny = closing is not None and closing.action == "deny"
    if not has_explicit_deny:
        if closing is not None:
            why = f"the rule that completes coverage of the header space is {closing.rule_id} ({closing.action})"
        elif dd_exact:
            ex = _fmt_box(space[0])
            why = (f"{len(space)} region(s) fall through to the implicit policy, e.g. "
                   f"IPv{space[0].version} {ex['src']} -> {ex['dst']} {ex['proto']}/{ex['port']}")
        else:
            why = "coverage could not be completed within the work budget"
        findings.append({
            "rule_id": parsed[-1].rule_id, "check": "B2", "severity": "medium",
            "kind": "missing_explicit_default_deny",
            "message": "Ruleset does not end with an explicit deny covering all addresses, protocols and ports "
                       f"({why}) (SP 800-53 SC-7(5), zt-network-assessor B2).",
        })

    # 5. Flow Register: each authorized flow evaluated first-match; then allowed space minus register.
    flow_checks: list[dict[str, Any]] = []
    reg_boxes: list[Box] = []
    for i, entries in enumerate(flows_parsed, 1):
        fl = (authorized_flows or [])[i - 1]
        for label, boxes, port in entries:
            reg_boxes.extend(boxes)
            act, matched_ids, exact = _eval_flow(parsed, boxes, budget)
            any_inexact = any_inexact or not exact
            ok = act == "allow"
            flow_checks.append({
                "flow_index": i,
                "src": _field(fl, "src", "source"),
                "dst": _field(fl, "dst", "destination"),
                "proto": label,
                "port": port,
                "verdict": act,
                "matched_rule": matched_ids[0] if matched_ids else None,
                "matched_rules": matched_ids,
                "compliant": ok,
            })
            if not ok:
                findings.append({
                    "rule_id": matched_ids[0] if matched_ids else "implicit_deny",
                    "check": "A3",
                    "severity": "high" if act.startswith("partial") or act == "undetermined" else "medium",
                    "kind": "authorized_flow_blocked" if act != "undetermined" else "authorized_flow_undetermined",
                    "message": f"Authorized flow #{i} ({_field(fl, 'src', 'source')} -> {_field(fl, 'dst', 'destination')} "
                               f"{label}/{port}) is {act} (rules: {', '.join(matched_ids) or 'none'}).",
                })

    exposure_ids: list[str] = []
    if authorized_flows is not None:
        for i, rule in enumerate(parsed):
            if rule.action != "allow" or not effective[i]:
                continue
            resid, exact = _subtract_boxes(effective[i], reg_boxes, budget)
            exact = exact and eff_exact[i]
            if not resid:
                continue
            any_inexact = any_inexact or not exact
            exposure_ids.append(rule.rule_id)
            findings.append({
                "rule_id": rule.rule_id, "check": "A3",
                "severity": "high" if exact else "medium",
                "kind": "unauthorized_exposure" if exact else "unauthorized_exposure_possible",
                "residual_regions": len(resid),
                "residual_examples": [_fmt_box(b) for b in resid[:3]],
                "exact": exact,
                "message": f"Rule {rule.rule_id} ({_describe(rule)}) permits traffic not covered by any authorized "
                           f"Flow Register entry ({len(resid)} residual region(s){'' if exact else ', over-approximated'}) "
                           "(AC-4, ID.AM-03, check A3).",
            })

    if any_inexact or budget.exhausted:
        findings.insert(0, {
            "rule_id": "ENGINE", "check": "B5", "severity": "high", "kind": "verification_budget_exceeded",
            "message": f"Work budget ({budget.limit} box operations) or the {MAX_FRAGMENTS}-fragment cap was reached; "
                       "proof_exact is false and affected results are over-approximations. Split the ruleset into "
                       "per-zone tables for an exact result.",
        })

    ranked = [f for f in findings if f["severity"] != "info"]
    verdict = "fail" if any(f["severity"] in ("critical", "high") for f in ranked) else ("warn" if ranked else "pass")
    total_findings = len(findings)
    return {
        "verdict": verdict,
        "proof_exact": not (any_inexact or budget.exhausted),
        "rules_checked": len(parsed),
        "shadowed_rule_ids": shadowed_ids,
        "redundant_rule_ids": redundant_ids,
        "unauthorized_exposure_rule_ids": exposure_ids,
        "exposure_checked": authorized_flows is not None,
        "has_explicit_default_deny": has_explicit_deny,
        "finding_count": total_findings,
        "anomaly_count": anomaly_total,
        "findings": findings[:MAX_FINDINGS],
        "findings_truncated": max(0, total_findings - MAX_FINDINGS),
        "flow_register_checks": flow_checks,
        "box_operations": budget.ops,
        "box_operation_budget": budget.limit,
        "math_method": "4D packet-header hyper-rectangle subtraction (src, dst, IP protocol 0-255, port), first-match semantics",
    }
