# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Target allowlist for the network probes.

Default: private and loopback CIDRs (RFC 1918, CGNAT 100.64/10, loopback, IPv6
ULA) plus the hostname `localhost`. Extend with PQC_ALLOWED_TARGETS, a comma
list of CIDRs and/or exact hostnames you own, e.g.

    PQC_ALLOWED_TARGETS=203.0.113.10/32,vpn.example.com

To replace the built-in private ranges instead of extending them, set
PQC_DEFAULT_ALLOWED to a comma list of CIDRs.

Hostnames (anything that is not an IP literal) must be listed exactly in
PQC_ALLOWED_TARGETS or be `localhost`. Resolving an unlisted name to a private
address is not enough. An allowlisted hostname may resolve to a public address;
that is how you name hosts you own that sit outside the default private CIDRs.
Every A/AAAA is still checked against the deny list (metadata, link-local,
multicast, reserved). The probe then pins one address — preferring one that is
also in an allowlisted CIDR, otherwise the first non-denied address — and
connects only to that address (SNI keeps the hostname), so a later DNS answer
cannot switch the target. IPv4-mapped, IPv4-compatible (`::a.b.c.d`),
IPv4-translated (`::ffff:0:a.b.c.d`) and NAT64 (`64:ff9b::/96`,
`64:ff9b:1::/48`) literals collapse to IPv4 for identity and for the connect
address, so the probe speaks IPv4. On an IPv6-only path that IPv4 destination
may be unreachable even when the original literal would have worked; identity
collapse is still required so those spellings cannot dodge high-water.

Link-local (including cloud metadata 169.254.169.254), Alibaba (100.100.100.200),
Azure WireServer (168.63.129.16), AWS IPv6 (fd00:ec2::254) and GCP IPv6
(fd20:ce::254) metadata, multicast, unspecified and broadcast addresses are
always refused — after expanding IPv4-mapped, NAT64, 6to4, Teredo, ISATAP, and
decimal/octal/hex IPv4 forms. Metadata hostnames (metadata.google.internal,
metadata, instance-data, …) are refused even when listed. A literal that
collapses to IPv4 (mapped, compatible, SIIT, NAT64) must have that IPv4 inside
the allowlist too, so allowlisting `64:ff9b::/96` cannot reach public IPv4.

Ports: by default only common crypto-service ports are probed
(DEFAULT_ALLOWED_PORTS: SSH, HTTPS/alt-HTTPS, IKE/NAT-T, PostgreSQL, LDAPS,
IMAPS/POP3S, SMTPS/submission, DNS-over-TLS, Kubernetes API, hypervisor web UI).
Set PQC_ALLOWED_PORTS to a comma list of ports/ranges (`443,8000-8100`) to
replace it, or `*` to allow every port 1-65535 (the pre-2.1.0 behaviour).

Budget: one server process probes at most PQC_PROBE_MAX_TARGETS distinct
host:port endpoints (default 256) and PQC_PROBE_MAX_CALLS probe calls (default
2000). `0` disables a limit. This bounds how much of a network an injected
agent can map through the tool.

Connect errors are reported as one generic "unreachable" category so a
refused port and a filtered port look the same to the caller (no port-scan
oracle). Set PQC_DEBUG_PROBE_ERRORS=1 to see the underlying reason.
"""

from __future__ import annotations

import ipaddress
import os
import re
import socket
import threading
import unicodedata
from dataclasses import dataclass
from urllib.parse import urlparse

DEFAULT_ALLOWED = (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",  # NOSONAR - RFC 1918/6598 SSRF scope defaults
    "127.0.0.0/8", "::1/128", "fc00::/7",
)
DEFAULT_HOSTNAMES = frozenset({"localhost"})
ALWAYS_DENIED = (
    "0.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4",  # NOSONAR - SSRF/link-local/multicast denylist
    "255.255.255.255/32", "::/128", "fe80::/10", "ff00::/8",
    "100.100.100.200/32",  # NOSONAR - Alibaba cloud metadata SSRF denylist
    "168.63.129.16/32",  # NOSONAR - Azure WireServer / metadata SSRF denylist
    "fd00:ec2::254/128",  # AWS IMDS IPv6
    "fd20:ce::254/128",  # GCP metadata IPv6
)
# Cloud metadata names: refused even when an operator lists them in PQC_ALLOWED_TARGETS.
DENIED_HOSTNAMES = frozenset({
    "metadata", "metadata.google.internal", "metadata.goog", "metadata.internal",
    "instance-data", "instance-data.ec2.internal", "metadata.azure.com",
    "metadata.tencentyun.com", "metadata.oraclecloud.com",
})
# Crypto-relevant service ports probed by default (see module docstring).
DEFAULT_ALLOWED_PORTS = (22, 443, 465, 500, 587, 636, 853, 993, 995, 4500, 5432, 6443, 8006, 8443)
DEFAULT_MAX_PROBE_TARGETS = 256
DEFAULT_MAX_PROBE_CALLS = 2000
MAX_TARGETS = 32
_HOSTNAME = re.compile(
    r"^(?=.{1,253}$)([A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9])?)"
    r"(\.[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9])?)*\.?$"
)
_HEX_DWORD = re.compile(r"^0x[0-9a-fA-F]{1,8}$")
_OCT_DWORD = re.compile(r"^0[0-7]{1,11}$")
_DEC_DWORD = re.compile(r"^(?:0|[1-9][0-9]{0,9})$")
_HEX_BYTE = re.compile(r"^0x[0-9a-fA-F]{1,2}$")
_OCT_BYTE = re.compile(r"^0[0-7]{1,3}$")

Net = ipaddress.IPv4Network | ipaddress.IPv6Network
IP = ipaddress.IPv4Address | ipaddress.IPv6Address


class ScopeError(ValueError):
    """The target is outside the allowlist or malformed."""


@dataclass(frozen=True)
class Scope:
    networks: tuple[Net, ...]
    hostnames: frozenset[str]
    denied: tuple[Net, ...]


def load_scope(env: str | None = None) -> Scope:
    raw = os.environ.get("PQC_ALLOWED_TARGETS", "") if env is None else env
    base = [c.strip() for c in os.environ.get("PQC_DEFAULT_ALLOWED", "").split(",") if c.strip()] or list(DEFAULT_ALLOWED)
    nets: list[Net] = [ipaddress.ip_network(c, strict=False) for c in base]
    names: set[str] = set(DEFAULT_HOSTNAMES)
    for item in (x.strip() for x in raw.split(",")):
        if not item or item.startswith("${"):
            continue
        try:
            nets.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            if not _HOSTNAME.match(item):
                raise ScopeError(f"PQC_ALLOWED_TARGETS entry '{item}' is neither a CIDR nor a hostname") from None
            names.add(item.lower().rstrip("."))
    return Scope(tuple(nets), frozenset(names), tuple(ipaddress.ip_network(c) for c in ALWAYS_DENIED))


def validate_port(port: int) -> int:
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ScopeError(f"port {port} is out of range 1-65535")
    return port


def _parse_part(part: str) -> int | None:
    if _HEX_BYTE.match(part):
        return int(part, 16)
    if _OCT_BYTE.match(part):
        return int(part, 8)
    if part.isascii() and part.isdigit():
        # No IPv4 part exceeds 4294967295 (10 digits). Longer runs are not an address, and int() of a
        # run past Python's 4300-digit limit would raise ValueError instead of returning None.
        return int(part, 10) if len(part) <= 10 else None
    return None


def parse_ipv4_literal(host: str) -> ipaddress.IPv4Address | None:
    """Parse dotted, decimal, octal, hex and mixed IPv4 forms (inet_aton style)."""
    text = host.strip().strip("[]")
    if _HEX_DWORD.match(text):
        n = int(text, 16)
        return ipaddress.IPv4Address(n) if n <= 0xFFFFFFFF else None
    if _OCT_DWORD.match(text) and text.startswith("0") and not text.startswith("0x"):
        n = int(text, 8)
        return ipaddress.IPv4Address(n) if n <= 0xFFFFFFFF else None
    if _DEC_DWORD.match(text):
        n = int(text, 10)
        return ipaddress.IPv4Address(n) if n <= 0xFFFFFFFF else None
    parts = text.split(".")
    if not 1 <= len(parts) <= 4:
        return None
    nums = [_parse_part(part) for part in parts]
    vals: list[int] = []
    for number in nums:
        if number is None or number < 0:
            return None
        vals.append(number)
    try:
        if len(vals) == 1:
            n = vals[0]
        elif len(vals) == 2:
            if vals[0] > 0xFF or vals[1] > 0xFFFFFF:
                return None
            n = (vals[0] << 24) | vals[1]
        elif len(vals) == 3:
            if vals[0] > 0xFF or vals[1] > 0xFF or vals[2] > 0xFFFF:
                return None
            n = (vals[0] << 24) | (vals[1] << 16) | vals[2]
        else:
            if any(v > 0xFF for v in vals):
                return None
            n = (vals[0] << 24) | (vals[1] << 16) | (vals[2] << 8) | vals[3]
    except Exception:
        return None
    if n > 0xFFFFFFFF:
        return None
    return ipaddress.IPv4Address(n)


def parse_ip_literal(host: str) -> IP | None:
    text = (host or "").strip().strip("[]")
    if not text:
        return None
    if "%" in text:
        text, zone = text.split("%", 1)
        if not zone or ":" in zone or "/" in zone:
            return None
        v4 = parse_ipv4_literal(text)
        if v4 is not None:
            # IPv4 never takes a zone; ignore a leftover %suffix so it cannot
            # hide as a hostname (`192.0.2.1%25eth0`).
            return v4
        try:
            return ipaddress.ip_address(text)
        except ValueError:
            return None
    v4 = parse_ipv4_literal(text)
    if v4 is not None:
        return v4
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        return None


def embedded_ipv4(ip: ipaddress.IPv6Address) -> list[ipaddress.IPv4Address]:
    """IPv4 addresses encoded inside IPv6 (mapped, 6to4, NAT64, ISATAP, Teredo)."""
    found: list[ipaddress.IPv4Address] = []
    if ip.ipv4_mapped is not None:
        found.append(ip.ipv4_mapped)
    # Deprecated IPv4-compatible ::/96 (e.g. ::a9fe:a9fe). Skip :: and ::1.
    if ip.packed[:12] == b"\x00" * 12:
        compat = ipaddress.IPv4Address(ip.packed[12:])
        if int(compat) not in (0, 1):
            found.append(compat)
    b = ip.packed
    # IPv4-translated SIIT ::ffff:0:0:0/96 (::ffff:0:a.b.c.d)
    if b[:12] == b"\x00" * 8 + b"\xff\xff\x00\x00":
        found.append(ipaddress.IPv4Address(b[12:]))
    if ip.sixtofour is not None:
        found.append(ip.sixtofour)
    if b[:4] == b"\x00\x64\xff\x9b":  # 64:ff9b::/96 well-known NAT64 prefix (and 64:ff9b:*::/32)
        found.append(ipaddress.IPv4Address(b[12:]))
    if b[:6] == b"\x00\x64\xff\x9b\x00\x01":  # RFC 8215 64:ff9b:1::/48
        hi = int.from_bytes(b[6:8], "big")
        lo = int.from_bytes(b[9:11], "big")
        v4 = ipaddress.IPv4Address((hi << 16) | lo)
        if int(v4) not in (0, 1):
            found.append(v4)
    if b[9:12] == b"\x00\x5e\xfe" and b[8] in (0x00, 0x02, 0x01, 0x03):  # ISATAP (u/g bits)
        found.append(ipaddress.IPv4Address(b[12:]))
    if b[:4] == b"\x20\x01\x00\x00":  # Teredo: client IPv4 is last 32 bits inverted
        found.append(ipaddress.IPv4Address(bytes(x ^ 0xFF for x in b[12:16])))
    uniq: list[ipaddress.IPv4Address] = []
    seen: set[str] = set()
    for a in found:
        s = str(a)
        if s not in seen:
            seen.add(s)
            uniq.append(a)
    return uniq


def identities_of(ip: IP) -> list[IP]:
    """The address itself plus any IPv4 it embeds."""
    out: list[IP] = [ip]
    if isinstance(ip, ipaddress.IPv6Address):
        out.extend(embedded_ipv4(ip))
        # also the IPv4-mapped form of an extracted v4, for deny-range matching both ways
    return out


def is_denied(ip: IP, denied: tuple[Net, ...]) -> bool:
    for ident in identities_of(ip):
        if any(ident.version == n.version and ident in n for n in denied):
            return True
        # IPv4 identity vs IPv4-mapped deny of the same address
        if isinstance(ident, ipaddress.IPv4Address):
            mapped = ipaddress.IPv6Address(int(ipaddress.IPv6Address("::ffff:0:0")) + int(ident))  # NOSONAR - RFC 4291 IPv4-mapped prefix
            if any(mapped.version == n.version and mapped in n for n in denied):
                return True
    return False


def _in_allowlist(ip: IP, networks: tuple[Net, ...]) -> bool:
    return any(ip.version == n.version and ip in n for n in networks)


def resolve_target(host: str, scope: Scope | None = None) -> tuple[str, list[str]]:
    """Validate, resolve once, pin the IP. Returns (address_to_connect, all_addresses)."""
    scope = scope or load_scope()
    host = (host or "").strip()
    if not host or "/" in host or " " in host or "://" in host:
        raise ScopeError("give a bare hostname or IP address (no scheme, path or port)")
    if len(host) > 253:
        raise ScopeError("hostname is longer than 253 characters")

    literal = parse_ip_literal(host)
    if literal is not None:
        if is_denied(literal, scope.denied):
            raise ScopeError(f"'{host}' resolves to {literal}, which is never probed (link-local/multicast/reserved)")
        pres = canonical_address(str(literal))
        collapsed = parse_ip_literal(pres) or literal
        # A literal that collapses to IPv4 is connected over IPv4: that IPv4 must be allowlisted
        # itself (allowlisting 64:ff9b::/96 or ::ffff:0:0/96 must not open public IPv4).
        if collapsed != literal:
            allowed = _in_allowlist(collapsed, scope.networks)
        else:
            allowed = _in_allowlist(literal, scope.networks)
        if not allowed:
            raise ScopeError(
                f"'{host}' resolves to {literal}, outside the probe allowlist. Only systems you own may be probed: "
                "add the CIDR or exact hostname to PQC_ALLOWED_TARGETS on the server")
        # Connect with the canonical presentation (never octal/hex/mapped form).
        return pres, [pres]

    if not _HOSTNAME.match(host):
        raise ScopeError(f"'{host}' is not a valid hostname")
    name = host.lower().rstrip(".")
    if name in DENIED_HOSTNAMES or name.startswith("metadata."):
        raise ScopeError(f"'{host}' is a cloud metadata name, which is never probed")
    if name not in scope.hostnames:
        raise ScopeError(
            f"'{host}' is not on the probe hostname allowlist. Add the exact hostname to "
            "PQC_ALLOWED_TARGETS (resolving to a private address is not enough)")
    try:
        infos = socket.getaddrinfo(name, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ScopeError(f"cannot resolve '{host}': {exc.strerror}") from exc
    resolved_addresses: set[str] = set()
    for info in infos:
        sockaddr = info[4]
        if not sockaddr or not isinstance(sockaddr[0], str):
            raise ScopeError(f"'{host}' resolver returned an invalid address")
        resolved_addresses.add(sockaddr[0])
    addrs = sorted(resolved_addresses, key=lambda address: (":" in address, address))
    if not addrs:
        raise ScopeError(f"'{host}' resolved to no addresses")
    candidates: list[IP] = []
    canonical: list[str] = []
    for a in addrs:
        ip = ipaddress.ip_address(a.split("%")[0])
        if is_denied(ip, scope.denied):
            raise ScopeError(
                f"'{host}' resolves to {ip}, which is never probed (link-local/multicast/reserved)")
        pres = canonical_address(str(ip))
        pin_lit = parse_ip_literal(pres) or ip
        candidates.append(pin_lit)
        if pres not in canonical:
            canonical.append(pres)
    pinned = next((ip for ip in candidates if _in_allowlist(ip, scope.networks)), candidates[0])
    return str(pinned), canonical


def _collapse_embedded_ipv4(lit: IP) -> IP:
    """IPv4-mapped / compatible / translated / NAT64 → the embedded IPv4, else `lit`."""
    if not isinstance(lit, ipaddress.IPv6Address):
        return lit
    if lit.ipv4_mapped is not None:
        return lit.ipv4_mapped
    b = lit.packed
    if b[:12] == b"\x00" * 12:
        v4 = ipaddress.IPv4Address(b[12:])
        if int(v4) not in (0, 1):
            return v4
    if b[:12] == b"\x00" * 8 + b"\xff\xff\x00\x00":  # ::ffff:0:a.b.c.d
        return ipaddress.IPv4Address(b[12:])
    if b[:12] == b"\x00\x64\xff\x9b" + b"\x00" * 8:  # 64:ff9b::/96
        return ipaddress.IPv4Address(b[12:])
    if b[:6] == b"\x00\x64\xff\x9b\x00\x01":  # 64:ff9b:1::/48
        last = ipaddress.IPv4Address(b[12:])
        if int(last) not in (0, 1):
            return last
        hi = int.from_bytes(b[6:8], "big")
        lo = int.from_bytes(b[9:11], "big")
        v4 = ipaddress.IPv4Address((hi << 16) | lo)
        if int(v4) not in (0, 1):
            return v4
    return lit


def _zone_of(host: str) -> str | None:
    text = (host or "").strip().strip("[]")
    if "%" not in text:
        return None
    zone = text.split("%", 1)[1]
    return zone or None


def canonical_address(host: str) -> str:
    """Presentation form for endpoint identity: octal/mapped/NAT64 collapse to IPv4.

    Collapsing NAT64 and `::a.b.c.d` means the probe connects over IPv4. That is
    required so those spellings share high-water identity; on an IPv6-only
    network the IPv4 destination may differ from probing the literal family.
    Link-local IPv6 keeps a `%zone` suffix when one was given.
    """
    lit = parse_ip_literal(host)
    if lit is None:
        raise ScopeError(f"not an IP address: {host}")
    collapsed = _collapse_embedded_ipv4(lit)
    pres = str(collapsed)
    zone = _zone_of(host)
    if zone and isinstance(collapsed, ipaddress.IPv6Address) and collapsed.is_link_local:
        return f"{pres}%{zone}"
    return pres


def format_endpoint(ip: str, port: int) -> str:
    """Canonical `ip:port` / `[ipv6]:port` for high-water keys and stored locations."""
    validate_port(port)
    addr = canonical_address(ip)
    return f"[{addr}]:{port}" if ":" in addr else f"{addr}:{port}"


_PORT_STR = re.compile(r"^[1-9][0-9]{0,4}$")
_URL_DEFAULT_PORT = {"https": 443, "http": 80, "ssh": 22, "tls": 443, "ssl": 443}
_SCHEME_PREFIX = re.compile(r"^(?:tcp|udp|tls|ssl|ssh|https?)/", re.IGNORECASE)
_IPV4_DOTTED = re.compile(r"(?<![\d.])((?:\d{1,3}\.){3}\d{1,3})(?![\d.])")
# Port is bound to this IP only: `:port`, `#port`, or `,port` immediately after
# (no space-then-digit, so `, 192.0.2.1` is not port 10).
# Port then `.digit`/`.letter`/`..` is invalid (`:5000.0`, `:5000.a`, `:5000..1`).
# A sentence period (`:5000. end`) is not a port tail and must keep the port.
# `ip,ip` (`192.0.2.1,192.0.2.2`) is two IPs, not a bad port.
_PORT_COLON = re.compile(r"^:([1-9]\d{0,4})(?!(?:\.\d)|\d)")
_PORT_HASH = re.compile(r"^#([1-9]\d{0,4})(?!(?:\.\d)|\d)")
_PORT_COMMA = re.compile(r"^,([1-9]\d{0,4})(?!(?:\.\d)|\d)")
_BAD_PORT_TAIL = re.compile(
    r"^[:#,]([1-9]\d{0,4}(?:\.\d+(?![\d.])|\.\.|\.[A-Za-z]))"
)
# Bare dword in prose (`192.0.2.1 and 3221225986`) is an IP. Hyphen/underscore
# glued numbers are labels (`prod-3221225986`), not a second IP.
_DWORD_TOKEN = re.compile(
    r"(?<![A-Za-z0-9._-])(0x[0-9a-fA-F]{1,8}|0[0-7]{1,11}|[1-9][0-9]{7,9})(?![A-Za-z0-9._-])"
)
_PCT_DOT = re.compile(r"%2[eE]")
_PCT_COLON = re.compile(r"%3[aA]")
_V6_BODY = frozenset("0123456789abcdefABCDEF:.")
_V6_ZONE = re.compile(r"[A-Za-z0-9._~-]+")
_V6_MAX = 45
_V6_BRACKET_MAX = 96
_LOC_DOTS = str.maketrans({
    "。": ".", "．": ".", "｡": ".", "︒": ".",
    "﹒": ".", "⋅": ".", "․": ".", "‥": ".",
    "…": ".", "∙": ".", "·": ".", "･": ".",
    "⋅": ".", "•": ".", "‧": ".", "ꞏ": ".",
    "\u2219": ".", "\u22c5": ".", "\u2024": ".",
    "\u2027": ".", "\uff0e": ".", "\uff61": ".",
    "\u3002": ".", "\ufe52": ".", "\u06d4": ".",
})
def _parse_port_str(port_s: str) -> int | None:
    text = (port_s or "").strip()
    if not _PORT_STR.match(text):
        return None
    port = int(text)
    if not 1 <= port <= 65535:
        return None
    return port


def _parse_url_location(text: str, *, strict: bool) -> tuple[str, int | None] | None:
    try:
        parsed = urlparse(text)
    except ValueError:
        return None
    try:
        host = parsed.hostname
        port = parsed.port
    except ValueError:
        host, port = None, None
    if not host:
        netloc = parsed.netloc or ""
        if "@" in netloc:
            netloc = netloc.rsplit("@", 1)[-1]
        return parse_location(netloc, strict=strict) if netloc else None
    if port is None:
        port = _URL_DEFAULT_PORT.get((parsed.scheme or "").lower())
    return host, port


def _fold_location(text: str) -> str:
    """NFKC, map dot-like chars, decode `%2e`/ `%3a` only (not `%25` → `%zone`)."""
    folded = unicodedata.normalize("NFKC", text or "")
    folded = _PCT_DOT.sub(".", folded)
    folded = _PCT_COLON.sub(":", folded)
    folded = folded.translate(_LOC_DOTS)
    out: list[str] = []
    for ch in folded:
        cat = unicodedata.category(ch)
        if cat in {"Cf", "Mn", "Cc"} and ch not in "\t\n":
            continue
        if cat == "Zs" and ch != " ":
            continue
        out.append(ch)
    return "".join(out).strip()


def _port_after(text: str, end: int, *, strict: bool) -> tuple[int | None, int]:
    rest = text[end:]
    bad = _BAD_PORT_TAIL.match(rest)
    if bad:
        if strict:
            raise ScopeError(f"invalid port '{bad.group(1)}'")
        return None, end
    m = _PORT_COLON.match(rest) or _PORT_HASH.match(rest) or _PORT_COMMA.match(rest)
    if not m:
        return None, end
    port = _parse_port_str(m.group(1))
    if port is None:
        if strict:
            raise ScopeError(f"invalid port '{m.group(1)}'")
        return None, end + m.end()
    return port, end + m.end()


def _find_v6_spans(text: str) -> list[tuple[int, int, str]]:
    """One pass over candidate runs. Each run is capped at 45 chars. O(n).

    A run of `[` sharing one `]` is not rescanned: the close index is cached
    so `[[[…]]]` and a megabyte of `[` plus one `]` stay linear.
    """
    found: list[tuple[int, int, str]] = []
    i = 0
    n = len(text)
    next_close = -1
    close_last = -1
    no_close = False
    while i < n:
        if text[i] == "[":
            if no_close:
                i += 1
                continue
            if next_close < i:
                next_close = text.find("]", i + 1)
                # Last non-space char before `]`, once per `]` so the scan
                # stays O(n). A second IP after the 96-char window is not
                # skipped (padding-only tails still bind the port at `]`).
                close_last = next_close
                while close_last > i + 1 and text[close_last - 1].isspace():
                    close_last -= 1
                if next_close < 0:
                    no_close = True
                    i += 1
                    continue
            close = next_close
            if close > i + 1:
                # Bound the slice so a megabyte of `[` stays O(n). Padding after
                # a short literal (`[2001:db8::1` + 97 spaces + `]:443`) still
                # binds the port at the real `]`.
                inner = text[i + 1:min(close, i + 1 + _V6_BRACKET_MAX)].strip().rstrip(".")
                tail_ok = close_last <= i + 1 + _V6_BRACKET_MAX
                if tail_ok and inner.count(":") >= 2 and parse_ip_literal(inner) is not None:
                    found.append((i, close + 1, inner))
                    i = close + 1
                    next_close = -1
                    continue
            i += 1
            continue
        if text[i] not in _V6_BODY:
            i += 1
            continue
        start = i
        while i < n and i - start < _V6_MAX and text[i] in _V6_BODY:
            i += 1
        cand = text[start:i].rstrip(".")
        end = start + len(cand)
        if i < n and text[i] == "%":
            zm = _V6_ZONE.match(text, i + 1)
            if zm:
                cand = f"{cand}%{zm.group(0)}"
                end = zm.end()
                i = end
        while i < n and text[i] in _V6_BODY:
            i += 1
        if cand.count(":") >= 2 and parse_ip_literal(cand) is not None:
            found.append((start, end, cand))
    return found


def _first_host_span(text: str) -> tuple[str, int, int]:
    """Host token at the start of the location or after scheme//."""
    start = 0
    m = _SCHEME_PREFIX.match(text)
    if m:
        start = m.end()
    if text.startswith("//", start):
        start += 2
    end = len(text)
    for i, ch in enumerate(text[start:], start):
        if ch.isspace() or ch in "/?#":
            end = i
            break
    token = text[start:end].strip("[]").rstrip(".")
    if token.count(":") == 1:
        host, port_s = token.rsplit(":", 1)
        if _parse_port_str(port_s) is not None:
            token = host.strip("[]").rstrip(".")
    return token, start, end


def leading_hostname(location: str | None) -> str | None:
    """Hostname identity when no IP is present. A bare first word is a label, not a host."""
    text = _fold_location(location or "")
    if not text:
        return None
    token, _, end = _first_host_span(text)
    if not token or parse_ip_literal(token) is not None:
        return None
    if _IPV4_DOTTED.fullmatch(token):
        return None
    if not _HOSTNAME.match(token.rstrip(".")):
        return None
    rest = text[end:].strip()
    if rest and "." not in token:
        return None
    return token.lower().rstrip(".")


def _find_embedded_ips(text: str, *, strict: bool) -> list[tuple[str, int | None]]:
    """Distinct (host, port) IPs. Dword/short/hex only as the whole host token."""
    found: list[tuple[int, int, str, int | None]] = []
    occupied: list[tuple[int, int]] = []

    def overlaps(a: int, b: int) -> bool:
        return any(a < e and b > s for s, e in occupied)

    for start, end, host in _find_v6_spans(text):
        port, span_end = _port_after(text, end, strict=strict)
        found.append((start, span_end, host, port))
        occupied.append((start, span_end))

    for m in _IPV4_DOTTED.finditer(text):
        raw = m.group(1)
        if parse_ipv4_literal(raw) is None:
            occupied.append((m.start(), m.end()))
            continue
        if overlaps(m.start(), m.end()):
            continue
        port, span_end = _port_after(text, m.end(), strict=strict)
        found.append((m.start(), span_end, raw, port))
        occupied.append((m.start(), span_end))

    token, t0, t1 = _first_host_span(text)
    if token and not overlaps(t0, t1):
        host = token
        port = None
        raw_span = text[t0:t1]
        if raw_span.count(":") == 1:
            h, p = raw_span.rsplit(":", 1)
            parsed_port = _parse_port_str(p)
            if parsed_port is not None:
                host = h.strip("[]").rstrip(".")
                port = parsed_port
        if parse_ip_literal(host) is not None or parse_ipv4_literal(host) is not None:
            if port is None:
                port, t1 = _port_after(text, t1, strict=strict)
            found.append((t0, t1, host, port))
            occupied.append((t0, t1))

    if found:
        for m in _DWORD_TOKEN.finditer(text):
            raw = m.group(1)
            if overlaps(m.start(), m.end()):
                continue
            lit = parse_ipv4_literal(raw)
            if lit is None or int(lit) < 0x01000000:
                continue
            port, span_end = _port_after(text, m.end(), strict=strict)
            found.append((m.start(), span_end, raw, port))
            occupied.append((m.start(), span_end))

    by_addr: dict[str, tuple[str, int | None]] = {}
    order: list[str] = []
    for _s, _e, host, port in found:
        try:
            key = canonical_address(host)
        except ScopeError:
            key = host
        if key not in by_addr:
            by_addr[key] = (host, port)
            order.append(key)
            continue
        old_host, old_port = by_addr[key]
        if old_port is None and port is not None:
            by_addr[key] = (host, port)
    return [by_addr[k] for k in order]


def iter_embedded_ips(location: str | None) -> list[tuple[str, int | None]]:
    """Every IP in a stored location. Never raises (store read / grouping)."""
    text = _fold_location(location or "")
    if not text:
        return []
    try:
        return _find_embedded_ips(text, strict=False)
    except ScopeError:
        return []


def _single_embedded(text: str, *, strict: bool) -> tuple[str, int | None] | None:
    ips = _find_embedded_ips(text, strict=strict)
    if len(ips) > 1:
        if strict:
            raise ScopeError(
                f"location contains more than one IP; give a single address: '{text}'"
            )
        return ips[0]
    return ips[0] if ips else None


def _looks_like_ip_text(text: str) -> bool:
    """True when a real IP is present. MACs and `dead:beef:cafe` are not IPs."""
    if iter_embedded_ips(text):
        return True
    m = _IPV4_DOTTED.search(text)
    return bool(m and parse_ipv4_literal(m.group(1)) is None)


def parse_location(location: str | None, *, strict: bool = True) -> tuple[str, int | None] | None:
    """Identity from a location string. Surrounding words are a label, never the identity.

    Exactly one IP (v4 or v6, any form) is the identity. Hostname identity is used
    only when no IP is present. More than one distinct IP is rejected on write
    (`strict=True`) and grouped conservatively on read. Version-like dotted quads
    (`nginx 1.25.3.1`) may be treated as IPs. The original location text is the
    display label; this function returns identity only.
    """
    text = _fold_location(location or "")
    if not text:
        return None
    try:
        return _parse_location_inner(text, strict=strict)
    except ScopeError:
        if strict:
            raise
        return None


def _parse_location_inner(text: str, *, strict: bool) -> tuple[str, int | None] | None:
    if "://" in text:
        return _parse_url_location(text, strict=strict)
    if text.startswith("//"):
        parsed = _parse_url_location(text, strict=strict)
        if parsed is not None:
            return parsed
    prefixed = _SCHEME_PREFIX.sub("", text, count=1)
    if prefixed != text:
        return parse_location(prefixed, strict=strict)
    if text.startswith("["):
        close = text.find("]")
        if close < 1:
            return None
        host = text[1:close].rstrip(".")
        rest = text[close + 1:]
        if parse_ip_literal(host) is not None:
            if not rest:
                return host, None
            if not rest.startswith(":"):
                return None
            port = _parse_port_str(rest[1:].split("/", 1)[0].split("?", 1)[0])
            if port is None:
                if strict and rest[1:2].isdigit():
                    raise ScopeError(f"invalid port '{rest[1:].split('/', 1)[0]}'")
                return None
            return host, port
        # Inner is not a single IP (padding plus a second address, etc.).
        # Fall through so `_find_embedded_ips` can reject multi-IP.
    compact = not any(ch.isspace() for ch in text)
    if compact and text.count(":") == 1:
        host, port_s = text.rsplit(":", 1)
        host = host.strip().strip("[]").rstrip(".")
        if host and port_s.strip():
            port = _parse_port_str(port_s)
            if port is None:
                if strict and port_s[:1].isdigit():
                    raise ScopeError(f"invalid port '{port_s}'")
                return None
            lit = parse_ip_literal(host)
            if isinstance(lit, ipaddress.IPv4Address):
                return str(lit), port
            return host, port
    if compact and ":" in text:
        host, _, port_s = text.rpartition(":")
        port = _parse_port_str(port_s)
        if port is not None and host and parse_ip_literal(host) is not None and parse_ip_literal(text) is None:
            return host, port
    if compact:
        host = text.strip("[]").rstrip(".")
        lit = parse_ip_literal(host)
        if lit is not None:
            if isinstance(lit, ipaddress.IPv4Address):
                return str(lit), None
            return host, None
        if _HOSTNAME.match(host) and not _IPV4_DOTTED.fullmatch(host):
            return host.lower(), None
    ips = _find_embedded_ips(text, strict=strict)
    if len(ips) > 1:
        if strict:
            raise ScopeError(
                f"location contains more than one IP; give a single address: '{text}'"
            )
        return ips[0]
    if len(ips) == 1:
        host, port = ips[0]
        lit = parse_ip_literal(host)
        if isinstance(lit, ipaddress.IPv4Address):
            return str(lit), port
        return host, port
    if any(ch.isspace() for ch in text):
        parts = text.split()
        if len(parts) == 2:
            port = _parse_port_str(parts[1])
            host = parts[0].strip("[]").rstrip(".")
            if host and port is not None and parse_ip_literal(host) is not None:
                return host, port
    host_tok = leading_hostname(text)
    if host_tok:
        parts = text.split()
        first = parts[0]
        port = None
        if first.count(":") == 1:
            _h, p = first.rsplit(":", 1)
            if parse_ip_literal(_h.strip("[]")) is None:
                port = _parse_port_str(p)
        if port is None and len(parts) == 2:
            port = _parse_port_str(parts[1])
        return host_tok, port
    return None


def parse_endpoint(location: str) -> tuple[str, int] | None:
    """Split a stored `host:port` or `[ipv6]:port`. None if the string is not an endpoint."""
    parsed = parse_location(location, strict=False)
    if parsed is None or parsed[1] is None:
        return None
    return parsed[0], parsed[1]


def check_location_syntax(location: str | None) -> None:
    """Reject host:port strings whose port is not a decimal 1–65535 (`:p.0`, leading zeros).

    Multi-IP locations are rejected. MAC addresses and incomplete IPv6 lookalikes
    are not treated as IPs.
    """
    text = _fold_location(location or "")
    if not text:
        return
    if text.startswith("["):
        close = text.find("]")
        if close != -1 and close + 1 < len(text) and text[close + 1] == ":":
            port_s = text[close + 2:].split("/", 1)[0].split("?", 1)[0]
            if _parse_port_str(port_s) is None:
                raise ScopeError(f"invalid port '{port_s}'")
        try:
            parse_location(text, strict=True)
        except ScopeError:
            raise
        return
    if "://" in text:
        if parse_location(text, strict=True) is None:
            raise ScopeError(f"invalid location '{text}'")
        return
    if any(ch.isspace() for ch in text):
        parts = text.split()
        if len(parts) == 2 and parse_ip_literal(parts[0].strip("[]")) is not None:
            if parts[1][:1].isdigit() and _parse_port_str(parts[1]) is None:
                raise ScopeError(f"invalid port '{parts[1]}'")
        try:
            parsed = parse_location(text, strict=True)
        except ScopeError:
            raise
        if parsed is None and _looks_like_ip_text(text):
            raise ScopeError(f"location contains an IP but is not a usable endpoint: '{text}'")
        return
    if text.count(":") == 1:
        host, port_s = text.rsplit(":", 1)
        if host.strip() and port_s.strip() and _parse_port_str(port_s) is None:
            raise ScopeError(f"invalid port '{port_s}'")
        return
    if ":" in text:
        host, _, port_s = text.rpartition(":")
        if parse_ip_literal(host) is not None and port_s and parse_ip_literal(text) is None:
            if _parse_port_str(port_s) is None:
                raise ScopeError(f"invalid port '{port_s}'")
            return
    try:
        parsed = parse_location(text, strict=True)
    except ScopeError:
        raise
    if parsed is None and _looks_like_ip_text(text):
        raise ScopeError(f"location contains an IP but is not a usable endpoint: '{text}'")


def canonical_location(location: str | None) -> str | None:
    """Canonical IP:port (mapped/octal collapsed) or lowercase hostname:port. No DNS."""
    if location is None:
        return None
    parsed = parse_location(location)
    if parsed is None:
        return str(location).strip()
    host, port = parsed
    if parse_ip_literal(host) is not None:
        if port is None:
            return canonical_address(host)
        return format_endpoint(host, port)
    hn = normalize_hostname(host)
    if not hn:
        return str(location).strip()
    return f"{hn}:{port}" if port else hn


def canonical_endpoints(host: str, port: int, scope: Scope | None = None) -> tuple[str, list[str]]:
    """Resolved, pinned location plus every A/AAAA as `ip:port`."""
    pinned, addrs = resolve_target((host or "").strip(), scope)
    seen: list[str] = []
    for addr in (pinned, *addrs):
        loc = format_endpoint(addr, port)
        if loc not in seen:
            seen.append(loc)
    return format_endpoint(pinned, port), seen


def normalize_hostname(host: str | None) -> str | None:
    """Lowercase, strip, drop a trailing dot. None when the input is empty or an IP."""
    name = (host or "").strip().lower().rstrip(".")
    if not name or parse_ip_literal(name) is not None:
        return None
    return name


def locations_from_probe(address: str, all_addresses: list[str] | None, port: int) -> tuple[str, list[str]]:
    """Canonical locations from a probe result. Does not resolve DNS."""
    pinned = format_endpoint(address, port)
    locs: list[str] = []
    for addr in (address, *(all_addresses or [])):
        try:
            loc = format_endpoint(str(addr), port)
        except (ValueError, ScopeError):
            continue
        if loc not in locs:
            locs.append(loc)
    if pinned not in locs:
        locs.insert(0, pinned)
    return pinned, locs


def expand_locations(location: str | None, extra: list[str] | None = None) -> list[str]:
    """Canonical endpoint strings for high-water lookup (IP literals + allowed names)."""
    out: list[str] = []
    seen: set[str] = set()

    def add(loc: str) -> None:
        if loc and loc not in seen:
            seen.add(loc)
            out.append(loc)

    for raw in (location, *(extra or [])):
        if not raw:
            continue
        parsed = parse_endpoint(str(raw))
        if parsed is None:
            add(str(raw).strip())
            continue
        name, port = parsed
        lit = parse_ip_literal(name)
        if lit is not None:
            add(format_endpoint(str(lit), port))
            continue
        try:
            pinned, addrs = resolve_target(name)
        except ScopeError:
            add(f"{name.strip().lower().rstrip('.')}:{port}")
            continue
        add(format_endpoint(pinned, port))
        for addr in addrs:
            add(format_endpoint(addr, port))
    return out


def check_batch(targets: list) -> None:
    if not isinstance(targets, list):
        raise ScopeError("targets must be a list")
    if len(targets) > MAX_TARGETS:
        raise ScopeError(f"at most {MAX_TARGETS} targets per call (got {len(targets)})")


# --------------------------------------------------------------------------- port allowlist
def _parse_port_spec(raw: str) -> frozenset[int] | None:
    """`*` -> None (all ports). Otherwise a comma list of ports and lo-hi ranges."""
    text = raw.strip()
    if text == "*":
        return None
    ports: set[int] = set()
    for item in (x.strip() for x in text.split(",")):
        if not item:
            continue
        lo_s, _, hi_s = item.partition("-")
        try:
            lo = int(lo_s)
            hi = int(hi_s) if hi_s else lo
        except ValueError:
            raise ScopeError(f"PQC_ALLOWED_PORTS entry '{item[:20]}' is not a port or range") from None
        if not (1 <= lo <= hi <= 65535):
            raise ScopeError(f"PQC_ALLOWED_PORTS entry '{item[:20]}' is out of range 1-65535")
        ports.update(range(lo, hi + 1))
    if not ports:
        raise ScopeError("PQC_ALLOWED_PORTS is empty; use '*' to allow every port")
    return frozenset(ports)


def allowed_ports() -> frozenset[int] | None:
    """Ports the probes may connect to. None means every port (PQC_ALLOWED_PORTS='*')."""
    raw = os.environ.get("PQC_ALLOWED_PORTS", "")
    if not raw.strip():
        return frozenset(DEFAULT_ALLOWED_PORTS)
    return _parse_port_spec(raw)


def check_probe_port(port: int) -> int:
    """Range check plus the operator's port allowlist."""
    validate_port(port)
    ports = allowed_ports()
    if ports is not None and port not in ports:
        raise ScopeError(
            f"port {port} is outside the probe port allowlist. Probes default to common crypto service "
            "ports; the operator can extend PQC_ALLOWED_PORTS on the server (or set it to '*')")
    return port


# --------------------------------------------------------------------------- probe budget
def _env_limit(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        val = int(raw)
    except ValueError:
        raise ScopeError(f"{name} must be an integer (0 disables the limit)") from None
    return max(0, val)


class ProbeBudget:
    """Per-process cap on distinct probed endpoints and on probe calls (thread-safe)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._targets: set[str] = set()
        self._calls = 0

    def reset(self) -> None:
        with self._lock:
            self._targets.clear()
            self._calls = 0

    def consume(self, address: str, port: int) -> None:
        max_targets = _env_limit("PQC_PROBE_MAX_TARGETS", DEFAULT_MAX_PROBE_TARGETS)
        max_calls = _env_limit("PQC_PROBE_MAX_CALLS", DEFAULT_MAX_PROBE_CALLS)
        key = f"{address}|{port}"
        with self._lock:
            if max_calls and self._calls >= max_calls:
                raise ScopeError(
                    f"probe call budget used up ({max_calls} per server process); "
                    "the operator can raise PQC_PROBE_MAX_CALLS or restart the server")
            if max_targets and key not in self._targets and len(self._targets) >= max_targets:
                raise ScopeError(
                    f"probe target budget used up ({max_targets} distinct endpoints per server process); "
                    "the operator can raise PQC_PROBE_MAX_TARGETS or restart the server")
            self._calls += 1
            self._targets.add(key)

    def usage(self) -> dict:
        with self._lock:
            return {"calls": self._calls, "targets": len(self._targets),
                    "max_calls": _env_limit("PQC_PROBE_MAX_CALLS", DEFAULT_MAX_PROBE_CALLS),
                    "max_targets": _env_limit("PQC_PROBE_MAX_TARGETS", DEFAULT_MAX_PROBE_TARGETS)}


PROBE_BUDGET = ProbeBudget()


def authorize_probe(host: str, port: int, scope: Scope | None = None) -> tuple[str, list[str]]:
    """Every live probe goes through here: port allowlist, host allowlist, then the budget."""
    check_probe_port(port)
    addr, addrs = resolve_target(host, scope)
    PROBE_BUDGET.consume(addr, port)
    return addr, addrs


# --------------------------------------------------------------------------- error collapsing
_CONNECT_ERR = re.compile(
    r"(?i)(cannot connect|connection refused|timed? ?out|timeout|unreachable|no route|"
    r"connection reset|reset by peer|network is down|host is down|no ike answer|"
    r"connect failed|aborted remaining groups)")
UNREACHABLE = "unreachable: no usable answer from the target (connection failed, timed out or filtered)"


def debug_probe_errors() -> bool:
    return os.environ.get("PQC_DEBUG_PROBE_ERRORS") == "1"


def generic_probe_error(message: str) -> str:
    """Collapse refused/timeout/reset/no-route into one category unless PQC_DEBUG_PROBE_ERRORS=1.

    Distinguishing "refused" from "filtered" turns the probe into a port-scan oracle.
    Non-network errors (scope, protocol mismatch) pass through unchanged.
    """
    text = str(message or "")
    if debug_probe_errors() or not _CONNECT_ERR.search(text):
        return text
    return UNREACHABLE
