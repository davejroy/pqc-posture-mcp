# Copyright 2026 Tyrvant Technologies LLC / The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Design review for post-quantum zero trust micro-segmentation.

Input is one vendor-neutral design: segments, workloads, enforcement points, flows, trust anchors and recorded
exceptions, plus (optionally) the Kubernetes NetworkPolicy objects or ordered firewall rules meant to implement it.
Every rule is deterministic, names its source, and gives one of four answers per target:

- ``open``      the design breaks the rule
- ``accepted``  it breaks the rule, and a complete, unexpired exception covers it (critical findings never qualify)
- ``unknown``   the design does not say, so the rule could not be decided (never counted as a pass)
- ``unproven``  the design claims the right answer, but no probe has confirmed it

What this is not: a certification, a proof that the running network matches the design, or a scan. It opens no
sockets, runs no commands, writes no files and keeps nothing. Free text in a design (names of owners, reasons,
controls) is checked for presence and never repeated in the output. Errors name a position such as ``flows[2].dst``
and never repeat the value found there.

Method and sources: docs/SEGMENTATION-REVIEW.md.
"""

from __future__ import annotations

import datetime as _dt
import ipaddress
import json
import os
import re
import stat
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, NoReturn

import yaml

from pqc_mcp_common.secrets import contains_secret
from pqc_posture_mcp import fw_verify, netpol, standards, zt_graph
from pqc_posture_mcp.lint import CLASSICAL_TLS, PQ_TLS_GRADE

SCHEMA = "pqc-segmentation-design/1"
MAX_BYTES = 512_000
MAX_SEGMENTS, MAX_WORKLOADS, MAX_PEPS, MAX_FLOWS, MAX_ANCHORS, MAX_EXCEPTIONS = 100, 300, 100, 500, 50, 200
MAX_POLICY_PAIRS = 40_000
MAX_EXPANDED_FLOWS = 50_000  # workload pairs after whole-segment flows are expanded
MAX_TARGETS_SHOWN = 25
MAX_LISTED = 200  # open questions and chokepoints in one result; the rest is counted
MAX_PORT_RANGES = 100  # per flow or firewall rule
MAX_OPENING_STEPS = 10_000_000  # port boundaries times flows, summed over the wide blocks
MAX_FIREWALL_WORK = 20_000_000  # squared address, protocol and port combinations, summed over the rules
WIDE_PORTS, ANY_PORTS = 100, 32_768  # more ports than this is a wide range; more than this is as good as any port
DEFAULT_HORIZON_YEAR = 2035  # NIST IR 8547 disallows quantum-vulnerable public-key algorithms after 2035

_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,79}")
_PORT = re.compile(r"[0-9]{1,5}")
_PROTO = re.compile(r"[A-Za-z0-9,/| -]{1,60}")
_RULE_KEYS = {"id", "action", "src", "dst", "proto", "port", "description"}
# A rule set may block private ranges and still allow a flow to or from the internet.
_NOT_PUBLIC = tuple(str(n) for n in netpol.NOT_PUBLIC)
_PUBLIC_V6 = "2000::/3"
UNKNOWN = "unknown"

TIERS = ("untrusted", "user", "workload", "sensitive", "control")
ROLES = ("workload", "admin", "pdp", "ca", "kms", "idp", "dns", "logging")
CONTROL_ROLES = frozenset({"pdp", "ca", "kms", "idp"})
KEY_ROLES = frozenset({"ca", "kms"})  # a key store hands out secrets; a CA may, or may only sign a request
REACHABLE_CONTROL_ROLES = frozenset({"idp"})  # sign-in has to be reachable; it still needs an enforcement point
PEP_KINDS = ("host", "node", "sidecar", "hypervisor", "cloud", "gateway", "network")
EAST_WEST_KINDS = frozenset({"host", "node", "sidecar", "hypervisor", "cloud"})
PROTOS = ("tcp", "udp", "sctp", "icmp", "icmpv6", "esp", "ah", "any")
PORTLESS = frozenset({"icmp", "icmpv6", "esp", "ah"})
REMOTE_ADMIN_PORTS = frozenset({22, 3389, 5900})  # never excused by a listed flow
TRANSPORTS = ("tls", "ssh", "ipsec", "wireguard", "none", UNKNOWN)

SSH_KEX_GRADE = {
    "mlkem1024-sha384": "S", "mlkem1024nistp384-sha384": "H1024", "mlkem768x25519-sha256": "H768",
    "mlkem768nistp256-sha256": "H768", "sntrup761x25519-sha512": "HX", "sntrup761x25519-sha512@openssh.com": "HX",
    "curve25519-sha256": "C",
}
SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
STATUS_RANK = {"open": 0, UNKNOWN: 1, "unproven": 2, "accepted": 3}


class DesignError(ValueError):
    """The design cannot be reviewed. Messages carry positions and allowed values, never input values."""


# --------------------------------------------------------------------------- rules
# rule id -> (title, why it matters, how to fix it, sources). A source is a fact id in standards.FACTS.
# No source means the rule is this project's own practice, and the output says so.
RULES: dict[str, tuple[str, str, str, tuple[str, ...]]] = {
    "SEG-01": ("Segment does not deny by default",
               "Anything nobody thought about is allowed, so the flow list is a wish and not a boundary.",
               "Set ingress and egress to deny, then allow the listed flows only.",
               ("nist-sp800-207", "nsa-zig-network")),
    "SEG-02": ("Segment can be reached without an enforcing policy enforcement point",
               "SP 800-207 Sec. 3.4.1 says resources should not be reachable without going through a PEP.",
               "Put a PEP in enforce mode in front of, or on, every workload in the segment.",
               ("nist-sp800-207", "nist-sp800-207a")),
    "SEG-03": ("Enforcement point only watches",
               "Monitor mode finds missed dependencies, but blocks nothing.",
               "Keep monitor mode as a dated stage, clear its findings, then switch to enforce.",
               ("cisa-microsegmentation",)),
    "SEG-04": ("Enforcement point fails open",
               "Stopping the PEP removes the boundary, so an attacker only has to break it.",
               "Fail closed. Where that is not safe, record an exception with a compensating control.",
               ("nist-sp800-207a",)),
    "SEG-05": ("Traffic inside the segment is not controlled",
               "One compromised workload reaches every neighbour. That is a smaller flat network, not micro-segmentation.",
               "Deny inside the segment and enforce at the host, node, sidecar or hypervisor. A gateway cannot see this traffic.",
               ("cisa-microsegmentation", "nist-sp800-207a")),
    "SEG-06": ("Flow is broader than one service",
               "Any-port, any-protocol or whole-segment flows give more access than the task needs.",
               "List the single destination, protocol and port each flow uses.",
               ("nist-sp800-207",)),
    "SEG-07": ("Control-plane service is not in a control segment of its own",
               "The policy engine, certificate authority, key store and sign-in service decide who gets in. SP 800-207 "
               "Sec. 3.4.1 keeps the control plane logically separate from the data plane.",
               "Move control-plane services to their own segment with tier: control.",
               ("nist-sp800-207",)),
    "SEG-08": ("Control plane is on a path from outside, or a sensitive segment faces the internet",
               "Whoever controls the policy engine or the signing key does not need to break the cryptography. A sensitive "
               "segment that answers the outside directly has no layer in front of it.",
               "Remove direct flows and put a front end with its own enforcement point in between. On longer paths, make the last hop check identity in both directions, then cut the "
               "hop that carries the least business value.",
               ("nist-sp800-207",)),
    "SEG-09": ("Access is decided by network location, not identity",
               "Addresses and VLANs can be reused or spoofed, and proxies hide them. SP 800-207A calls for a "
               "cryptographic service identity.",
               "Authorize on a workload identity (for example an X.509 or token identity issued per workload).",
               ("nist-sp800-207a", "nist-sp800-207")),
    "SEG-10": ("Enforcement point does not log its decisions",
               "Without decision logs you cannot tune the policy, prove it works or spot a bypass.",
               "Send allow and deny decisions to a log store outside the segment being protected.",
               ("nist-sp800-207a", "cisa-microsegmentation")),
    "SEG-11": ("Flow has no owner or purpose",
               "Nobody can say whether the flow is still needed, so it never gets removed.",
               "Record an owner and a purpose for each flow.", ()),
    "ID-01": ("Peers do not authenticate each other",
              "The destination cannot tell which workload is calling, so identity-based policy has nothing to check.",
              "Use mutual authentication on every flow between workloads.", ("nist-sp800-207a",)),
    "ID-02": ("Workload credential lives too long",
              "A stolen credential keeps working until it expires, and long lifetimes slow an algorithm change.",
              "Issue short-lived credentials and renew them automatically.", ("nist-sp800-207a",)),
    "PQC-01": ("Key exchange is below the profile floor",
               "Traffic recorded today can be decrypted later once a quantum computer can break the classical exchange.",
               "Move the flow to the group the profile requires. Use pqc_generate_report or pqc_lint_configuration for the setting.",
               ("nist-ir8547", "rfc10024", "omb-m2615")),
    "PQC-02": ("Post-quantum flow may fall back to a weaker exchange",
               "A default that offers post-quantum but also accepts classical is not a guarantee. A peer that never "
               "asks for it stays classical, and nobody notices.",
               "Remove the classical options on both ends, or record which peers still need them.",
               ("omb-m2615",)),
    "PQC-03": ("Traffic is decrypted on the way and continues with weaker protection",
               "The strong first leg does not protect the second one. The flow is only as good as its weakest leg.",
               "Protect the onward leg to the same floor, or move the decryption point onto the destination.",
               ("omb-m2615",)),
    "PQC-04": ("Pre-shared key was not delivered safely, or how is not known",
               "A key sent over a classical channel can be recovered from a recording, and it protects nothing after that.",
               "Deliver a unique 256-bit key per peer out of band or over a post-quantum channel, and rotate it.",
               ("wireguard", "dow-pqc")),
    "PQC-05": ("Peer identity uses a classical signature",
               "This is not exposed to recording today: forging it needs a working quantum computer at that time. "
               "It still has to move before then.",
               "Plan the change to ML-DSA. Check that every verifier, proxy and header limit accepts the larger sizes first.",
               ("nist-ir8547", "nist-fips204-205", "cnsa2-algorithms")),
    "PQC-06": ("Trust anchor is classical, expired or below the profile",
               "A root that outlives the algorithm lets a future attacker mint valid identities for every segment.",
               "Shorten its life or stand up an ML-DSA root beside it (ML-DSA-87 for profile S), and rehearse the switch.",
               ("nist-ir8547", "cnsa2-dates")),
    "PQC-07": ("Channel that delivers keys or secrets is weaker than the traffic they protect",
               "An attacker records the weak key delivery and skips the strong data channel. A certificate request "
               "that keeps the private key on the workload does not have this problem.",
               "Generate keys on the workload and send only a signing request, or move key delivery to the strongest "
               "exchange used anywhere in the design first.",
               ("omb-m2615", "nist-ir8547")),
    "PQC-08": ("Post-quantum claim has not been probed",
               "Configured is not negotiated. Defaults, middleboxes and older peers can change the result.",
               "Probe the flow from an authorized host with pqc_probe_network and set kex_evidence: probed.",
               ("omb-m2615",)),
    "PQC-09": ("Bulk cipher is not AES-256",
               "CNSA 2.0 requires AES-256.",
               "Restrict the cipher list to AES-256-GCM, or record the exception.", ("cnsa2-algorithms",)),
    "POL-01": ("Policy allows traffic the design does not list",
               "The running policy is wider than the reviewed design.",
               "Narrow the policy, or add the flow to the design with an owner and purpose.",
               ("k8s-networkpolicy", "nist-sp800-207")),
    "POL-02": ("Policy blocks a flow the design needs",
               "Turning on enforcement would break this flow.",
               "Fix the policy before enforcement, or drop the flow from the design.", ("cisa-microsegmentation",)),
    "POL-03": ("Workload is not isolated by any NetworkPolicy",
               "Kubernetes allows all traffic to and from a pod until a policy selects it.",
               "Add a default-deny policy for ingress and egress in every namespace.", ("k8s-networkpolicy",)),
    "POL-04": ("Firewall rules have no explicit default deny",
               "What happens to unmatched traffic depends on the product's hidden default.",
               "End the rule set with a logged deny for all addresses, protocols and ports.", ("nsa-zig-network",)),
    "POL-05": ("Firewall rule is dangerously wide or contradicts an earlier rule",
               "Any-any rules, management ports open to wide sources and dead rules hide the real policy.",
               "Review the rule with pqc_verify_zero_trust(mode='firewall').", ("nist-sp800-207",)),
    "POL-06": ("NetworkPolicy opens a very wide address range",
               "A rule without from or to matches every address, an empty namespaceSelector matches every pod, and a wide ipBlock can include addresses inside the "
               "cluster as well as outside it.",
               "List the specific ranges, or send the traffic through an egress gateway.", ("k8s-networkpolicy",)),
    "POL-07": ("Policy could not be compared with the design",
               "A missing address, k8s block or named port leaves the answer open.",
               "Add the missing detail and run the review again.", ("k8s-networkpolicy",)),
    "EXC-01": ("Exception is incomplete",
               "Without an owner, an expiry date and a compensating control it is a permanent gap.",
               "Add owner, expires and control. Until then the finding stays open.", ()),
    "EXC-02": ("Exception has expired", "The risk decision is out of date.",
               "Fix the gap, or renew the exception on purpose.", ()),
    "EXC-03": ("Exception matches no finding", "It is either finished or misspelled, and both need cleaning up.",
               "Remove it, or correct its rule and targets.", ()),
    "OPS-01": ("No tested emergency access path",
               "Fail-closed enforcement can lock out the people who have to repair it.",
               "Document a break-glass path that does not depend on the policy engine, and test it.", ()),
    "OPS-02": ("No rollback or monitor-first stage",
               "CISA advises running policy in a permissive mode first, with a way back.",
               "Add a monitor stage with exit criteria and a tested rollback for each segment.", ("cisa-microsegmentation",)),
    "OPS-03": ("Only one policy decision point",
               "If it stops, every fail-closed enforcement point stops with it.",
               "Run more than one, or cache decisions locally with a short lifetime.", ("nist-sp800-207",)),
}

# Order of work: contain first, then protect keys, then recorded traffic, then prove it, then signatures.
_PHASES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("Contain", ("SEG-08", "SEG-02", "SEG-07", "SEG-01", "SEG-04", "SEG-05", "POL-01", "POL-03", "POL-05", "POL-06")),
    ("Protect keys and the control plane", ("PQC-07", "PQC-04", "ID-01", "SEG-09", "ID-02")),
    ("Stop recordable traffic", ("PQC-01", "PQC-03", "PQC-02", "PQC-09")),
    ("Make it safe to enforce", ("OPS-01", "OPS-02", "POL-02", "POL-04", "SEG-03", "SEG-10", "OPS-03")),
    ("Prove it", ("PQC-08", "POL-07")),
    ("Move signatures and roots", ("PQC-06", "PQC-05")),
    ("Keep it clean", ("SEG-06", "SEG-11", "EXC-01", "EXC-02", "EXC-03")),
)


# --------------------------------------------------------------------------- loading
class _StrictLoader(yaml.SafeLoader):
    """Safe YAML without anchors (expansion bombs) or duplicate keys (silent overrides)."""

    def compose_node(self, parent: Any, index: Any) -> Any:
        if self.check_event(yaml.events.AliasEvent):
            raise DesignError("YAML anchors and aliases are not accepted")
        return super().compose_node(parent, index)

    def construct_mapping(self, node: Any, deep: bool = False) -> Any:
        seen: set[Any] = set()
        for key_node, _ in node.value:
            key = self.construct_object(key_node, deep=True)
            if not isinstance(key, (str, int, float, bool, _dt.date)) and key is not None:
                raise DesignError("mapping keys must be plain values")
            if key in seen:
                raise DesignError(f"duplicate key at line {key_node.start_mark.line + 1}")
            seen.add(key)
        return super().construct_mapping(node, deep)

    def construct_plain_number(self, node: Any) -> Any:
        if ":" in str(node.value):  # YAML 1.1 reads 20:21 as a base-60 number, so a port range would become 1221
            raise DesignError(f"line {node.start_mark.line + 1} has an unquoted value such as 20:21; quote it")
        return self.construct_yaml_int(node) if node.tag.endswith(":int") else self.construct_yaml_float(node)


for _tag in ("int", "float"):
    _StrictLoader.add_constructor(f"tag:yaml.org,2002:{_tag}", _StrictLoader.construct_plain_number)


def _load_yaml_docs(text: str, what: str) -> list[Any]:
    if len(text.encode("utf-8", "ignore")) > MAX_BYTES:
        raise DesignError(f"{what} is larger than {MAX_BYTES} bytes")
    try:
        return list(yaml.load_all(text, Loader=_StrictLoader))  # noqa: S506 - _StrictLoader extends SafeLoader
    except DesignError:
        raise
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        where = f" near line {mark.line + 1}" if mark is not None else ""
        raise DesignError(f"{what} is not valid YAML or JSON{where}") from None
    except RecursionError:
        raise DesignError(f"{what} is nested too deeply") from None
    except (ValueError, KeyError, AttributeError, TypeError, OverflowError):
        # PyYAML's scalar constructors raise these, not YAMLError, for values such as 2026-02-30 or !!int abc.
        raise DesignError(f"{what} has a value that cannot be read (an impossible date, time or number)") from None


def loads_design(text: str) -> dict[str, Any]:
    docs = _load_yaml_docs(text, "design")
    if len(docs) != 1 or not isinstance(docs[0], dict):
        raise DesignError("the design must be one YAML or JSON mapping")
    return docs[0]


def load_design_file(path: str | Path, *, roots: list[Path] | None = None) -> dict[str, Any]:
    """Read a design file and the ``policy_files`` beside it.

    ``roots`` limits where the file may live (used by the MCP server). Policy files must sit in the design file's
    folder or below it. Symlinks that lead outside are refused because the resolved path is what is checked.
    """
    # One message for "missing" and "outside", so the answer does not reveal which files exist elsewhere.
    gone = ("design file not found" if roots is None else
            "design file is missing, or outside the folders the operator allowed (PQC_CODE_SCAN_ROOTS)")
    real = _resolve(path, gone)
    if roots is not None and not any(real.is_relative_to(r) for r in roots):
        raise DesignError(gone)
    raw = loads_design(_read(real, "design file"))
    names = raw.pop("policy_files", None)
    if names is None:
        return raw
    if not isinstance(names, list) or len(names) > 50:
        raise DesignError("policy_files must be a list of up to 50 file names")
    inline = raw.get("network_policies")
    if inline is not None and not isinstance(inline, list):
        raise DesignError("network_policies must be a list")
    docs = list(inline or [])
    total = 0
    for i, name in enumerate(names):
        gone = f"policy_files[{i}] is missing, or outside the design file's folder"
        if not isinstance(name, str):
            raise DesignError(f"policy_files[{i}] must be a file name")
        child = _resolve(real.parent / name, gone)
        if not child.is_relative_to(real.parent):
            raise DesignError(gone)
        text = _read(child, f"policy_files[{i}]")
        total += len(text)
        if total > MAX_BYTES:
            raise DesignError(f"policy_files together are larger than {MAX_BYTES} bytes")
        docs.extend(_load_yaml_docs(text, f"policy_files[{i}]"))
    raw["network_policies"] = docs
    return raw


def _resolve(path: str | Path, gone: str) -> Path:
    try:
        return Path(path).resolve(strict=True)
    except (OSError, RuntimeError, ValueError):  # ValueError: a null byte or a character no file name can hold
        raise DesignError(gone) from None


def _read(p: Path, what: str) -> str:
    """Read a resolved path once, and refuse it when it is no longer the file that was checked."""
    if p.suffix.lower() not in (".yaml", ".yml", ".json"):
        raise DesignError(f"{what} must be a .yaml, .yml or .json file")
    try:
        fd = os.open(p, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0))
    except OSError:
        raise DesignError(f"{what} could not be opened as a file") from None
    try:
        with os.fdopen(fd, "rb") as fh:
            now, then = os.fstat(fh.fileno()), p.stat()
            if not stat.S_ISREG(now.st_mode):
                raise DesignError(f"{what} must be a .yaml, .yml or .json file")
            if (now.st_dev, now.st_ino) != (then.st_dev, then.st_ino) or p.resolve(strict=True) != p:
                raise DesignError(f"{what} changed while it was read")
            data = fh.read(MAX_BYTES + 1)
        if len(data) > MAX_BYTES:
            raise DesignError(f"{what} is larger than {MAX_BYTES} bytes")
        return data.decode("utf-8").replace("\r\n", "\n")
    except (OSError, UnicodeDecodeError):
        raise DesignError(f"{what} could not be read as UTF-8 text") from None


# --------------------------------------------------------------------------- model
@dataclass(frozen=True)
class Segment:
    id: str
    tier: str
    ingress: str
    egress: str
    intra: str
    cidrs: tuple[str, ...]


@dataclass(frozen=True)
class Workload:
    id: str
    segment: str
    role: str
    credential_ttl_hours: float | None
    address: str | None
    pod: netpol.Pod | None
    in_cluster: bool | None  # None = the design does not say


@dataclass(frozen=True)
class Pep:
    id: str
    kind: str
    segments: tuple[str, ...]
    mode: str
    on_failure: str
    logs: str


@dataclass(frozen=True)
class Flow:
    id: str
    src: str
    dst: str
    proto: str
    ports: tuple[tuple[int, int], ...] | None  # None = any port
    transport: str
    grade: str          # a standards grade, PLAINTEXT or unknown
    evidence: str
    fallback: str
    decrypted: str
    onward: str | None  # grade of the leg after decryption; None = not decrypted on the way
    psk_delivery: str
    cipher: str
    auth: str
    auth_sig: str
    authorize_on: str
    shelf_life_years: float | None
    carries_keys: str
    documented: bool


@dataclass(frozen=True)
class Anchor:
    id: str
    alg: str
    expires: _dt.date | None


@dataclass(frozen=True)
class Exemption:
    id: str
    rule: str
    targets: tuple[str, ...]
    complete: bool
    expires: _dt.date | None


@dataclass
class Design:
    segments: dict[str, Segment]
    workloads: dict[str, Workload]
    peps: dict[str, Pep]
    flows: dict[str, Flow]
    anchors: dict[str, Anchor]
    exemptions: list[Exemption]
    operations: dict[str, str]
    policies: list[Any] | None
    firewall_rules: list[Any] | None
    members: dict[str, list[str]] = field(default_factory=dict)


# --------------------------------------------------------------------------- parsing
def _fail(where: str, need: str) -> NoReturn:
    raise DesignError(f"{where} {need}")


def _keys(obj: Any, where: str, allowed: set[str]) -> dict[str, Any]:
    if not isinstance(obj, dict):
        _fail(where, "must be a mapping")
    extra = [k for k in obj if k not in allowed]
    if extra:
        # A misspelled key must not silently disable a check. The key itself is not repeated.
        _fail(where, f"has {len(extra)} unknown key(s); allowed: {', '.join(sorted(allowed))}")
    return obj


def _rows(raw: dict[str, Any], key: str, limit: int) -> list[Any]:
    rows = raw.get(key)
    if rows is None:
        return []
    if not isinstance(rows, list):
        _fail(key, "must be a list")
    if len(rows) > limit:
        _fail(key, f"has more than {limit} entries")
    return rows


def _ident(value: Any, where: str) -> str:
    if isinstance(value, bool) or not isinstance(value, (str, int)) or not _ID.fullmatch(str(value)):
        _fail(where, "must be an id of 1 to 80 letters, digits, or . _ : / - (no spaces)")
    return str(value)


def _choice(value: Any, where: str, allowed: tuple[str, ...], default: str | None = UNKNOWN) -> str:
    if value is None:
        if default is None:
            _fail(where, f"is required; use one of: {', '.join(allowed)}")
        return default
    if isinstance(value, (dict, list, float)) or (isinstance(value, int) and value.bit_length() > 64):
        _fail(where, f"must be one of: {', '.join(allowed)}")
    if isinstance(value, bool):  # YAML 1.1 reads yes/no/on/off as booleans
        value = "yes" if value else "no"
    text = str(value).strip().lower()
    if text not in allowed:
        _fail(where, f"must be one of: {', '.join(allowed)}")
    return text


def _number(value: Any, where: str, low: float, high: float) -> float | None:
    if value is None or (isinstance(value, str) and value.strip().lower() == UNKNOWN):
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not low <= value <= high:
        _fail(where, f"must be a number from {low:g} to {high:g}")
    return float(value)


def _date(value: Any, where: str) -> _dt.date | None:
    if value is None:
        return None
    if isinstance(value, _dt.datetime):
        return value.date()
    if isinstance(value, _dt.date):
        return value
    try:
        return _dt.datetime.fromisoformat(str(value)).date()  # also reads a plain date
    except ValueError:
        _fail(where, "must be a date such as 2027-06-30")


def _grade(value: Any, where: str) -> str:
    """Accept a grade label (S, H1024, H768, ...) or the name of a TLS group or SSH key exchange."""
    if value is None:
        return UNKNOWN
    text = str(value).strip()
    low = text.lower()
    if low == UNKNOWN:
        return UNKNOWN
    if low in ("none", "plaintext"):
        return "PLAINTEXT"
    if text.upper() in standards.GRADE_LEGEND:
        g = text.upper()
        return UNKNOWN if g in standards.NO_VERDICT_GRADES else g
    hit = PQ_TLS_GRADE.get(low) or SSH_KEX_GRADE.get(low) or ("C" if low in CLASSICAL_TLS else None)
    if hit is None:
        _fail(where, "must be a grade (S, H1024, H768, P768, HX, P512, CPSK, C), a TLS group such as X25519MLKEM768, "
                     "an SSH key exchange name, none, or unknown")
    return hit


_LIST = re.compile(r"[,;|/&\[\]\s]+")


def _weakest(value: Any, where: str, classify: Callable[[str], str | None], order: tuple[str, ...], need: str) -> str:
    """Classify each entry of a value such as 'ml-dsa-87, rsa-3072' and return the weakest. An offer is what may be used.

    Hyphens and plus signs join one name, as in a composite signature. Anything else separates entries. With an
    unknown entry, a middling known one is returned as 'pq?': at best that, and the rest is still a question.
    """
    if value is None:
        return UNKNOWN
    parts = [re.sub(r"[^a-z0-9]", "", p) for p in _LIST.split(str(value).lower()) if p not in ("or", "and")]
    kinds = {UNKNOWN if p == UNKNOWN else classify(p) for p in parts if p}
    if not kinds or None in kinds:
        _fail(where, need + "; write one name without spaces, and separate several with commas")
    known = next((k for k in order if k in kinds), UNKNOWN)
    if UNKNOWN not in kinds or known == order[0]:
        return known
    return UNKNOWN if known in (order[-1], UNKNOWN) else f"{known}?"


def _sig(value: Any, where: str) -> str:
    """Classify a signature algorithm: mldsa87, pq, classical, unknown, or 'pq?' for pq and something unknown."""
    def kind(text: str) -> str | None:
        if text in ("mldsa87", "sshmldsa87"):
            return "mldsa87"
        if text.startswith(("mldsa", "slhdsa", "sshmldsa", "lms", "hsslms", "xmss")):
            return "pq"
        if text.startswith(("rsa", "ecdsa", "ed25519", "ed448", "p256", "p384", "p521", "ecp", "es256", "es384", "es512",
                            "rs256", "rs384", "rs512", "ps256", "ps384", "ps512", "sshed25519", "sshrsa", "secp")):
            return "classical"
        return None
    return _weakest(value, where, kind, ("classical", "pq", "mldsa87"),
                    "must name a signature algorithm such as ml-dsa-65, ecdsa-p384 or rsa-3072, or unknown")


def _stated(kind: str) -> str:
    return UNKNOWN if kind.endswith("?") else kind


def _cipher(value: Any, where: str) -> str:
    def kind(text: str) -> str | None:
        if any(x in text for x in ("aes128", "aes192", "chacha20", "3des", "tripledes", "rc4", "camellia", "aria", "null")):
            return "other"
        return "aes256" if "aes256" in text else None
    return _weakest(value, where, kind, ("other", "aes256"),
                    "must name a cipher such as aes-256-gcm, aes-128-gcm or chacha20-poly1305, or unknown")


def _str_map(value: Any, where: str) -> dict[str, str]:
    if value is None:
        return {}
    if not isinstance(value, dict) or len(value) > 100:
        _fail(where, "must be a mapping of up to 100 labels")
    if any(isinstance(v, (bool, float)) or not isinstance(v, (str, int)) for v in value.values()):
        _fail(where, 'values must be text; quote values such as "true" or "1.10"')
    return {str(k): str(v) for k, v in value.items()}


def _unique(ids: dict[str, Any], new: str, where: str) -> None:
    if _POSITION.fullmatch(new):  # the report uses these for the design itself and for policies and rules
        _fail(where, "is a name the report uses itself (design, policy-1, rule-1); choose another id")
    if new in ids:
        _fail(where, "repeats an id that is already used")


def parse_design(raw: Any) -> Design:  # noqa: C901 - one block per section keeps positions readable
    top = _keys(raw, "design", {"schema", "system", "profile", "segments", "workloads", "enforcement", "flows",
                                "trust_anchors", "exceptions", "operations", "network_policies", "firewall_rules"})
    if top.get("schema") != SCHEMA:
        _fail("schema", f"must be {SCHEMA}")
    try:
        dump = json.dumps(raw, default=str)
    except (TypeError, ValueError, RecursionError):
        raise DesignError("the design holds values that are not plain text, numbers, lists or mappings") from None
    if len(dump) > 2 * MAX_BYTES:
        _fail("design", "is too large")
    if any(contains_secret(s) for s in _strings(raw)):
        _fail("design", "holds something that looks like a password, token or private key; remove it and rotate it")

    used: dict[str, Any] = {}
    segments: dict[str, Segment] = {}
    for i, r in enumerate(_rows(top, "segments", MAX_SEGMENTS)):
        w = f"segments[{i}]"
        o = _keys(r, w, {"id", "tier", "ingress_default", "egress_default", "intra_segment", "cidrs"})
        sid = _ident(o.get("id"), f"{w}.id")
        _unique(used, sid, f"{w}.id")
        cidrs = o.get("cidrs") or []
        if not isinstance(cidrs, list) or len(cidrs) > 50:
            _fail(f"{w}.cidrs", "must be a list of up to 50 networks")
        segments[sid] = used[sid] = Segment(
            sid, _choice(o.get("tier"), f"{w}.tier", TIERS, None),
            _choice(o.get("ingress_default"), f"{w}.ingress_default", ("deny", "allow", UNKNOWN)),
            _choice(o.get("egress_default"), f"{w}.egress_default", ("deny", "allow", UNKNOWN)),
            _choice(o.get("intra_segment"), f"{w}.intra_segment", ("deny", "allow", UNKNOWN)),
            tuple(_net(c, f"{w}.cidrs[{j}]") for j, c in enumerate(cidrs)))
    if not segments:
        _fail("segments", "must list at least one segment")

    workloads: dict[str, Workload] = {}
    ns_labels: dict[str, dict[str, str]] = {}
    ns_stated: set[str] = set()
    unlabelled: set[str] = set()
    for i, r in enumerate(_rows(top, "workloads", MAX_WORKLOADS)):
        w = f"workloads[{i}]"
        o = _keys(r, w, {"id", "segment", "role", "credential_ttl_hours", "address", "k8s"})
        wid = _ident(o.get("id"), f"{w}.id")
        _unique(used, wid, f"{w}.id")
        seg = str(o.get("segment"))
        if seg not in segments:
            _fail(f"{w}.segment", "is not a declared segment")
        pod = None
        address = _net(o["address"], f"{w}.address", host=True) if o.get("address") is not None else None
        in_cluster: bool | None = None if address is None else False
        if o.get("k8s") is False or str(o.get("k8s")).lower() == "no":
            in_cluster = False
        elif o.get("k8s") is not None:
            in_cluster = True
            k = _keys(o["k8s"], f"{w}.k8s", {"namespace", "labels", "namespace_labels", "ports"})
            ns = str(k.get("namespace") or "default")
            ports = _str_map(k.get("ports"), f"{w}.k8s.ports")
            if any(not _PORT.fullmatch(v) or not 0 < int(v) <= 65535 for v in ports.values()):
                _fail(f"{w}.k8s.ports", "must map names to port numbers")
            pod = netpol.Pod(ns, _str_map(k.get("labels"), f"{w}.k8s.labels"),
                             {**_str_map(k.get("namespace_labels"), f"{w}.k8s.namespace_labels"), netpol.NS_NAME_LABEL: ns},
                             {n: int(v) for n, v in ports.items()} if k.get("ports") is not None else None, address)
            for name, value in pod.namespace_labels.items():
                if ns_labels.setdefault(ns, {}).setdefault(name, value) != value:
                    _fail(f"{w}.k8s.namespace_labels", "contradicts another workload of the same namespace")
            if k.get("namespace_labels") is not None:
                ns_stated.add(ns)
            if k.get("labels") is None:
                unlabelled.add(wid)
        workloads[wid] = used[wid] = Workload(
            wid, seg, _choice(o.get("role"), f"{w}.role", ROLES, "workload"),
            _number(o.get("credential_ttl_hours"), f"{w}.credential_ttl_hours", 0.01, 200_000),
            address, pod, in_cluster)

    for wid, wl in workloads.items():  # a namespace has one set of labels, whichever workload states them
        if wl.pod is not None:
            workloads[wid] = replace(wl, pod=replace(
                wl.pod, namespace_labels=ns_labels[wl.pod.namespace], labels_stated=wid not in unlabelled,
                namespace_labels_stated=wl.pod.namespace in ns_stated))

    peps: dict[str, Pep] = {}
    for i, r in enumerate(_rows(top, "enforcement", MAX_PEPS)):
        w = f"enforcement[{i}]"
        o = _keys(r, w, {"id", "kind", "segments", "mode", "on_failure", "logs"})
        pid = _ident(o.get("id"), f"{w}.id")
        _unique(used, pid, f"{w}.id")
        segs = o.get("segments")
        if not isinstance(segs, list) or not segs or any(str(s) not in segments for s in segs):
            _fail(f"{w}.segments", "must list declared segments")
        peps[pid] = used[pid] = Pep(
            pid, _choice(o.get("kind"), f"{w}.kind", PEP_KINDS, None), tuple(str(s) for s in segs),
            _choice(o.get("mode"), f"{w}.mode", ("enforce", "monitor", UNKNOWN)),
            _choice(o.get("on_failure"), f"{w}.on_failure", ("closed", "open", UNKNOWN)),
            _choice(o.get("logs"), f"{w}.logs", ("yes", "no", UNKNOWN)))

    flows: dict[str, Flow] = {}
    for i, r in enumerate(_rows(top, "flows", MAX_FLOWS)):
        w = f"flows[{i}]"
        o = _keys(r, w, {"id", "src", "dst", "proto", "port", "transport", "kex", "kex_evidence", "fallback", "cipher",
                         "decrypted_on_path", "onward_kex", "psk_delivery", "auth", "auth_sig", "authorize_on",
                         "shelf_life_years", "carries_keys", "owner", "purpose"})
        fid = _ident(o.get("id"), f"{w}.id")
        _unique(used, fid, f"{w}.id")
        ends = []
        for end in ("src", "dst"):
            e = str(o.get(end))
            if e not in segments and e not in workloads:
                _fail(f"{w}.{end}", "is not a declared segment or workload")
            ends.append(e)
        port = o.get("port")
        spans = _ports(port, f"{w}.port")
        transport = _choice(o.get("transport"), f"{w}.transport", TRANSPORTS)
        grade = _grade(o.get("kex"), f"{w}.kex")
        if transport == "none":
            if grade not in (UNKNOWN, "PLAINTEXT"):
                _fail(f"{w}.kex", "cannot be set when transport is none")
            grade = "PLAINTEXT"
        decrypted = _choice(o.get("decrypted_on_path"), f"{w}.decrypted_on_path", ("yes", "no", UNKNOWN),
                            "no" if transport == "none" else UNKNOWN)
        if decrypted != "yes" and o.get("onward_kex") is not None:
            _fail(f"{w}.onward_kex", "needs decrypted_on_path: yes")
        flows[fid] = used[fid] = Flow(
            fid, ends[0], ends[1], _choice(o.get("proto"), f"{w}.proto", PROTOS, "tcp"),
            tuple(spans) if spans is not None else None, transport, grade,
            _choice(o.get("kex_evidence"), f"{w}.kex_evidence", ("probed", "configured", "declared"), "declared"),
            _choice(o.get("fallback"), f"{w}.fallback", ("none", "classical", "plaintext", UNKNOWN)),
            decrypted, None if decrypted != "yes" else _grade(o.get("onward_kex"), f"{w}.onward_kex"),
            _choice(o.get("psk_delivery"), f"{w}.psk_delivery", ("out-of-band", "post-quantum", "classical", UNKNOWN)),
            _cipher(o.get("cipher"), f"{w}.cipher"),
            _choice(o.get("auth"), f"{w}.auth", ("mutual", "server", "none", UNKNOWN)),
            _sig(o.get("auth_sig"), f"{w}.auth_sig"),
            _choice(o.get("authorize_on"), f"{w}.authorize_on", ("identity", "network", "none", UNKNOWN)),
            _number(o.get("shelf_life_years"), f"{w}.shelf_life_years", 0, 200),
            _choice(o.get("carries_keys"), f"{w}.carries_keys", ("yes", "no", UNKNOWN)),
            bool(str(o.get("owner") or "").strip()) and bool(str(o.get("purpose") or "").strip()))

    anchors: dict[str, Anchor] = {}
    for i, r in enumerate(_rows(top, "trust_anchors", MAX_ANCHORS)):
        w = f"trust_anchors[{i}]"
        o = _keys(r, w, {"id", "alg", "expires"})
        aid = _ident(o.get("id"), f"{w}.id")
        _unique(used, aid, f"{w}.id")
        anchors[aid] = used[aid] = Anchor(aid, _sig(o.get("alg"), f"{w}.alg"), _date(o.get("expires"), f"{w}.expires"))

    exemptions: list[Exemption] = []
    for i, r in enumerate(_rows(top, "exceptions", MAX_EXCEPTIONS)):
        w = f"exceptions[{i}]"
        o = _keys(r, w, {"id", "rule", "targets", "owner", "expires", "control", "reason"})
        xid = _ident(o.get("id"), f"{w}.id")
        _unique(used, xid, f"{w}.id")
        rule = str(o.get("rule") or "").upper()
        if rule not in RULES:
            _fail(f"{w}.rule", "is not a rule id of this review")
        targets = o.get("targets")
        if not isinstance(targets, list) or not targets or len(targets) > 500:
            _fail(f"{w}.targets", "must list the ids it covers")
        expires = _date(o.get("expires"), f"{w}.expires")
        used[xid] = True
        exemptions.append(Exemption(
            xid, rule, tuple(_ident(t, f"{w}.targets[{j}]") for j, t in enumerate(targets)),
            all(str(o.get(k) or "").strip() for k in ("owner", "control")) and expires is not None, expires))

    ops = _keys(top.get("operations") or {}, "operations", {"break_glass_tested", "rollback_plan", "monitor_first"})
    operations = {k: _choice(ops.get(k), f"operations.{k}", ("yes", "no", UNKNOWN))
                  for k in ("break_glass_tested", "rollback_plan", "monitor_first")}

    for key, limit in (("network_policies", netpol.MAX_POLICIES), ("firewall_rules", fw_verify.MAX_RULES)):
        _rows(top, key, limit)
    members: dict[str, list[str]] = {s: [] for s in segments}
    for wl in workloads.values():
        members[wl.segment].append(wl.id)
    return Design(segments, workloads, peps, flows, anchors, exemptions, operations,
                  top.get("network_policies"), top.get("firewall_rules"), members)


def _net(value: Any, where: str, *, host: bool = False) -> str:
    """Canonical network. ``host`` refuses 10.0.0.5/16, which would silently stand for the whole /16."""
    try:
        return str(ipaddress.ip_network(str(value), strict=host))
    except ValueError:
        _fail(where, "must be an IP address such as 192.0.2.10, or a network with no host bits such as 192.0.2.0/24" if host
              else "must be an IP address or network such as 192.0.2.0/24")


def _ports(value: Any, where: str) -> list[tuple[int, int]] | None:
    """Merged port ranges, or None for any port."""
    entries = len(value) if isinstance(value, (list, tuple)) else str(value).count(",") + 1
    if entries > MAX_PORT_RANGES:
        _fail(where, f"has more than {MAX_PORT_RANGES} entries")
    try:
        spans = fw_verify._parse_ports(value)
        return None if spans == [(1, fw_verify.PORT_MAX)] else spans  # nothing listens on port 0
    except ValueError:
        _fail(where, "must be a port, a list such as 80,443, a range such as 8000-8100, or any")


def _firewall_rules(rules: list[Any]) -> list[dict[str, Any]]:
    """Check each rule and number it. Reports use positions, not names."""
    work = 0
    out: list[dict[str, Any]] = []
    for i, r in enumerate(rules):
        w = f"firewall_rules[{i}]"
        o = _keys(r, w, _RULE_KEYS)
        if any(o.get(k) is None for k in ("action", "src", "dst", "proto", "port")):
            # A left-out field would mean "any", which is the widest thing it could mean.
            _fail(w, "needs action, src, dst, proto and port; write any where you mean any")
        proto = str(o["proto"])
        if isinstance(o["proto"], (bool, list, dict)) or not _PROTO.fullmatch(proto):
            _fail(f"{w}.proto", "must be a protocol such as tcp, udp or any")
        spans = _ports(o["port"], f"{w}.port")
        names = [t for t in re.split(r"[,/| ]+", proto) if t]
        boxes = sum(5 if t.lower() in fw_verify._ANY_WORDS or "-" in t else 1 for t in names) * len(spans or [0])
        if all(str(o[k]).strip().lower() in ("any", "*", "all") for k in ("src", "dst")):
            boxes *= 2
        work += boxes * boxes
        out.append({"id": f"rule-{i + 1}", **{k: o[k] for k in ("action", "src", "dst", "proto", "port")}})
    if work > MAX_FIREWALL_WORK:
        _fail("firewall_rules", "combine too many protocols and ports for one review; split them by zone")
    return out


def _strings(obj: Any) -> list[str]:
    """Every string in the design, plus 'key: value' for scalar pairs so key-based secret patterns can match."""
    out: list[str] = []
    stack: list[Any] = [obj]
    while stack:
        cur = stack.pop()
        if isinstance(cur, dict):
            for k, v in cur.items():
                if isinstance(v, str):
                    out.append(f"{k}: {v}")
                stack.append(v)
        elif isinstance(cur, (list, tuple)):
            stack.extend(cur)
        elif isinstance(cur, str):
            out.append(cur)
    return out


# --------------------------------------------------------------------------- aliasing
def alias_design(raw: dict[str, Any]) -> dict[str, Any]:
    """Replace every id by a position label: S1 is the first segment, W3 the third workload, F2 the second flow.

    The labels follow file order, so the reader can decode a report with the design open and the model never needs
    the real names. Policy and firewall entries are always reported by position.
    """
    parse_design(raw)  # validate first, so lookups below cannot fail
    out = json.loads(json.dumps(raw, default=str))
    names: dict[str, str] = {}
    for key, prefix in (("segments", "S"), ("workloads", "W"), ("enforcement", "P"), ("flows", "F"),
                        ("trust_anchors", "A"), ("exceptions", "X")):
        for i, row in enumerate(out.get(key) or [], 1):
            names[str(row["id"])] = f"{prefix}{i}"
    for key in ("segments", "workloads", "enforcement", "flows", "trust_anchors", "exceptions"):
        for row in out.get(key) or []:
            row["id"] = names[str(row["id"])]
            for ref in ("segment", "src", "dst"):
                if ref in row:
                    row[ref] = names[str(row[ref])]
            for ref in ("segments", "targets"):
                if ref in row:
                    # An exception target may be a policy position or a typo; a typo must not leak the real name.
                    row[ref] = [names.get(str(x), str(x) if _POSITION.fullmatch(str(x)) else "unmatched") for x in row[ref]]
    out.pop("system", None)
    return out


_POSITION = re.compile(r"(?:policy|rule)-\d{1,4}|design")


# --------------------------------------------------------------------------- review
@dataclass
class _Hit:
    rule: str
    severity: str
    status: str
    target: str
    note: str = ""


class _Review:
    def __init__(self, d: Design, profile: str, horizon: int) -> None:
        self.d, self.profile, self.horizon = d, profile, horizon
        self.today = standards._today()
        self.hits: list[_Hit] = []
        self.facts = {"decided": 0, "unknown": 0}
        self._steps = 0
        self._routes: dict[str, dict[str, str]] = {}
        self._listed: dict[tuple[str, str], list[tuple[str, netpol.PortSpace]]] = {}

    # -- helpers
    def add(self, rule: str, severity: str, target: str, note: str = "", status: str = "open") -> None:
        self.hits.append(_Hit(rule, severity, status, target, note))

    def need(self, value: Any, rule: str, target: str, question: str) -> bool:
        """True when the design states ``value``. Otherwise record the open question."""
        if value is None or value == UNKNOWN:
            self.facts["unknown"] += 1
            self.add(rule, "info", target, question, UNKNOWN)
            return False
        self.facts["decided"] += 1
        return True

    def segment_of(self, end: str) -> Segment:
        return self.d.segments[end] if end in self.d.segments else self.d.segments[self.d.workloads[end].segment]

    def members(self, end: str) -> list[str]:
        """Graph nodes for a flow end: the workload, the segment's workloads, or the empty segment itself."""
        return (self.d.members[end] or [end]) if end in self.d.segments else [end]

    def crowded(self, end: str) -> bool:
        """True when a segment stands for more than one workload, or for ones the design does not list."""
        listed = len(self.d.members[end])
        return listed > 1 or (listed == 0 and self.d.segments[end].tier != "untrusted")

    def role(self, node: str) -> str:
        return self.d.workloads[node].role if node in self.d.workloads else "workload"

    def is_control(self, node: str) -> bool:
        return self.role(node) in CONTROL_ROLES or self.segment_of(node).tier == "control"

    def floor(self, transport: str) -> tuple[int, str, str | None, int]:
        """(level, grade, exception id, exception level) for a transport, from the active profile table."""
        rows = {r["function"]: r for r in standards.PROFILE_STANDARD[self.profile]}
        fallback = {"min_grade": "S" if self.profile == "S" else "H768"}
        row = rows.get(transport) if (rows.get(transport) or {}).get("min_grade") else rows.get("tls")
        row = row if row and row.get("min_grade") else fallback
        grade = row["min_grade"]
        exc = row.get("exception_grade")
        return zt_graph.PQC_LEVEL[grade], grade, row.get("exception_id"), zt_graph.PQC_LEVEL[exc] if exc else 99

    def enforcing(self, segment: str, mode: str = "enforce", *, inside: bool = False) -> list[Pep]:
        return [p for p in self.d.peps.values() if segment in p.segments and p.mode == mode
                and (not inside or p.kind in EAST_WEST_KINDS)]

    # -- segments and enforcement
    def segments(self) -> None:
        for s in self.d.segments.values():
            if s.tier == "untrusted":
                continue
            high = s.tier in ("sensitive", "control")
            for way, value in (("ingress", s.ingress), ("egress", s.egress)):
                if self.need(value, "SEG-01", s.id, f"What is the default for {way}?") and value == "allow":
                    self.add("SEG-01", "high" if high or way == "ingress" else "medium", s.id, f"{way} default is allow")
            peps = [p for p in self.d.peps.values() if s.id in p.segments]
            if not self.enforcing(s.id):
                if self.enforcing(s.id, UNKNOWN):  # one of them may be enforcing
                    self.need(UNKNOWN, "SEG-02", s.id, "Is the enforcement point enforcing or only monitoring?")
                else:
                    self.facts["decided"] += 1
                    self.add("SEG-02", "critical" if high else "high", s.id,
                             "only monitored" if peps else "no enforcement point listed")
            else:
                self.facts["decided"] += 1
            if self.crowded(s.id):
                sev = "high" if high else "medium"
                sure, maybe = (bool(self.enforcing(s.id, m, inside=True)) for m in ("enforce", UNKNOWN))
                if not sure and not maybe and s.intra != "allow":  # no answer about the default changes this
                    self.add("SEG-05", sev, s.id, ("deny is stated, but " if s.intra == "deny" else "")
                             + "nothing listed can enforce a deny inside the segment")
                elif self.need(s.intra, "SEG-05", s.id, "Is traffic inside the segment denied by default?"):
                    if s.intra == "allow":
                        self.add("SEG-05", sev, s.id, "workloads can reach each other freely")
                    elif not sure:
                        self.need(UNKNOWN, "SEG-05", s.id, "Does an enforcement point that sees traffic inside the segment enforce, or only monitor?")
            roles = [self.role(m) for m in self.d.members[s.id]]
            others = {"workload"} if s.tier == "control" else set(ROLES) - CONTROL_ROLES
            if CONTROL_ROLES & set(roles) and s.tier != "user":
                if others & set(roles):
                    self.add("SEG-07", "high", s.id, "shared with other workloads")
                elif s.tier != "control":
                    self.add("SEG-07", "medium", s.id, f"the segment is marked tier: {s.tier}, so rules for the control plane do not apply to it")
        for w in self.d.workloads.values():
            tier = self.segment_of(w.id).tier
            if w.role in CONTROL_ROLES and tier in ("untrusted", "user"):
                self.add("SEG-07", "critical" if tier == "untrusted" else "high", w.id, f"sits in a segment with tier: {tier}")
        for p in self.d.peps.values():
            high = any(self.d.segments[x].tier in ("sensitive", "control") for x in p.segments)
            if self.need(p.mode, "SEG-03", p.id, "Is it enforcing or only monitoring?") and p.mode == "monitor":
                self.add("SEG-03", "medium", p.id)
            if self.need(p.on_failure, "SEG-04", p.id, "Does it fail open or closed?") and p.on_failure == "open":
                self.add("SEG-04", "high" if high else "medium", p.id)
            if self.need(p.logs, "SEG-10", p.id, "Does it log allow and deny decisions?") and p.logs == "no":
                self.add("SEG-10", "medium", p.id)

    # -- reachability
    def graph(self) -> tuple[dict[str, set[str]], dict[str, set[str]]]:
        """(reach, unchecked): where each node can go through listed flows and segments that are open inside.

        ``unchecked`` maps a node to the sources that reach it by a flow without mutual authentication and
        identity-based access, or by an open segment, where nothing checks at all.
        """
        adj: dict[str, set[str]] = {}
        unchecked: dict[str, set[str]] = {}

        def join(sources: list[str], targets: list[str], checked: bool) -> None:
            for a in sources:
                adj.setdefault(a, set()).update(targets)
            if not checked:
                for b in targets:
                    unchecked.setdefault(b, set()).update(sources)
        for src, dst, checked in {(f.src, f.dst, f.auth in ("mutual", UNKNOWN) and f.authorize_on in ("identity", UNKNOWN))
                                  for f in self.d.flows.values()}:  # an open question is not yet a missing check
            join(self.members(src), self.members(dst), checked)
        for s in self.d.segments.values():
            if s.intra == "allow":
                join(self.d.members[s.id], self.d.members[s.id], False)
        for table in (adj, unchecked):
            for node, others in table.items():
                others.discard(node)
        return adj, unchecked

    @staticmethod
    def _parents(adj: dict[str, set[str]], start: str) -> dict[str, tuple[int, str]]:
        """Shortest distance and previous hop for every node reachable from ``start``."""
        seen = {start: (0, "")}
        q = deque([start])
        while q:
            u = q.popleft()
            for v in sorted(adj.get(u, set()) - seen.keys()):
                seen[v] = (seen[u][0] + 1, u)
                q.append(v)
        return seen

    @staticmethod
    def _path(seen: dict[str, tuple[int, str]], end: str) -> list[str]:
        out = [end]
        while seen[out[-1]][1]:
            out.append(seen[out[-1]][1])
        return out[::-1]

    @staticmethod
    def _unchecked_routes(adj: dict[str, set[str]], unchecked: dict[str, set[str]], t: str) -> dict[str, str]:
        """Next hop towards the nearest node that reaches ``t`` unchecked, on paths that avoid ``t``. Empty = is one."""
        back: dict[str, set[str]] = {}
        for a, targets in adj.items():
            for b in targets:
                back.setdefault(b, set()).add(a)
        step = dict.fromkeys(sorted(unchecked.get(t, ())), "")
        q = deque(step)
        while q:
            u = q.popleft()
            for v in sorted(back.get(u, set()) - step.keys() - {t}):
                step[v] = u
                q.append(v)
        return step

    def _exposure(self, start: str, tier: str, t: str, adj: dict[str, set[str]], unchecked: dict[str, set[str]],
                  seen: dict[str, tuple[int, str]]) -> tuple[str, list[str]] | None:
        """(severity, path) for the worst way from ``start`` to the protected node ``t``."""
        direct = t in adj.get(start, ())
        if not self.is_control(t) or self.role(t) in REACHABLE_CONTROL_ROLES:
            # A sensitive segment may be used through a front end. It should not face the outside itself.
            return ("high", [start, t]) if direct and tier == "untrusted" and self.segment_of(t).tier == "sensitive" else None
        if direct:
            return "critical" if tier == "untrusted" else "high", [start, t]
        if tier == "untrusted":
            # Any last hop that checks nothing is a way in, not only the one on the shortest path.
            if t not in self._routes:
                self._routes[t] = self._unchecked_routes(adj, unchecked, t)
            step = self._routes[t].get(start)
            if step is not None:
                way = [start]
                while step:
                    way.append(step)
                    step = self._routes[t][step]
                return "medium", [*way, t]
        return "low", self._path(seen, t)

    def nodes(self) -> list[str]:
        return [n for s in self.d.segments for n in (self.d.members[s] or [s])]

    def reachability(self) -> dict[str, Any]:
        adj, unchecked = self.graph()
        nodes = self.nodes()
        blast = {}
        # Keep the worst route to each protected node so one weak design does not print hundreds of paths.
        worst: dict[str, tuple[int, str, list[str]]] = {}
        for n in nodes:
            seen = self._parents(adj, n)
            blast[n] = {"direct": len(adj.get(n, ())), "reachable": len(seen) - 1}
            tier = self.segment_of(n).tier
            if tier not in ("untrusted", "user") or (self.role(n) == "admin" and tier == "user"):
                continue  # an administrator in a user segment is expected to manage the control plane
            for t in seen:
                found = self._exposure(n, tier, t, adj, unchecked, seen) if t != n else None
                if found is None:
                    continue
                cand = (SEVERITY_RANK[found[0]], *found)
                if t not in worst or (cand[0], len(cand[2]), cand[2]) < (worst[t][0], len(worst[t][2]), worst[t][2]):
                    worst[t] = cand
        for t, (_, sev, path) in worst.items():
            hops = len(path) - 1
            self.add("SEG-08", sev, t, f"{' -> '.join(path[:8])}{' ...' if len(path) > 8 else ''} ({hops} hop{'s' if hops > 1 else ''}"
                     + (")" if hops == 1 else ", each hop would have to be compromised)"))
        flat = max(0, len(nodes) - 1)
        inner = [n for n in nodes if self.segment_of(n).tier != "untrusted"]
        avg = round(sum(blast[n]["reachable"] for n in inner) / len(inner), 1) if inner else 0.0
        return {"per_node": blast, "flat_network_reach": flat, "average_reach_through_flows": avg,
                "note": "reachable counts every workload an attacker could step to through listed flows and segments that are open inside, one compromise at a time"}

    def chokepoints(self) -> list[dict[str, Any]] | None:
        """Smallest set of hops whose control cuts every path from untrusted and user segments to protected ones.

        None when the design has too many workload pairs to work it out.
        """
        nodes = self.nodes()
        src = [n for n in nodes if self.segment_of(n).tier in ("untrusted", "user")]
        dst = [n for n in nodes if n not in set(src) and (self.is_control(n) or self.segment_of(n).tier == "sensitive")]
        adj, _ = self.graph()
        if sum(len(v) for v in adj.values()) > zt_graph.MAX_EDGES:
            return None
        edges = [{"src": a, "dst": b} for a in sorted(adj) for b in sorted(adj[a])]
        used = {e["src"] for e in edges} | {e["dst"] for e in edges}
        src, dst = [n for n in src if n in used], [n for n in dst if n in used]
        if not src or not dst:
            return []
        try:
            cut = zt_graph.optimize_segmentation(edges, untrusted_sources=src, sensitive_targets=dst)
        except zt_graph.TopologyError:
            return None
        seen: dict[tuple[str, str], None] = dict.fromkeys((e["src"], e["dst"]) for e in cut["optimal_pep_placements"])
        return [{"src": a, "dst": b} for a, b in seen]

    # -- flows
    def flows(self) -> None:
        strongest = max((zt_graph.PQC_LEVEL[f.grade] for f in self.d.flows.values()
                         if f.grade != UNKNOWN and self._carries_keys(f) == "no"), default=0)
        for f in self.d.flows.values():
            a, b = self.segment_of(f.src), self.segment_of(f.dst)
            guarded = "sensitive" in (a.tier, b.tier) or any(self.is_control(n) for e in (f.src, f.dst) for n in self.members(e))
            count = 65_536 if f.ports is None else sum(hi - lo + 1 for lo, hi in f.ports)
            if f.proto in PORTLESS:
                count = 0
            anything = [w for w, on in (("any port", count > ANY_PORTS), ("any protocol", f.proto == "any")) if on]
            wide = anything + [w for w, on in (
                (f"{count} ports", WIDE_PORTS < count <= ANY_PORTS),
                ("whole source segment", f.src in self.d.segments and self.crowded(f.src)),
                ("whole destination segment", f.dst in self.d.segments and self.crowded(f.dst))) if on]
            if wide:
                self.add("SEG-06", "high" if guarded and anything else "medium", f.id, ", ".join(wide))
            if not f.documented:
                self.add("SEG-11", "low", f.id)
            self._identity(f, a, b, guarded)
            self._crypto(f, guarded, strongest)
        for w in self.d.workloads.values():
            if (self.segment_of(w.id).tier in ("untrusted", "user") and w.role not in CONTROL_ROLES
                    and w.credential_ttl_hours is None):
                continue  # not asked of people's devices, but judged when stated
            if self.need(w.credential_ttl_hours, "ID-02", w.id, "How long does its credential live, in hours?"):
                ttl = w.credential_ttl_hours or 0
                if ttl > 24 * 90:
                    self.add("ID-02", "medium", w.id, f"{ttl / 24:.0f} days")
                elif ttl > 24 * 7:
                    self.add("ID-02", "low", w.id, f"{ttl / 24:.0f} days")

    def _carries_keys(self, f: Flow) -> str:
        """yes, no or unknown. Only a flow whose whole source or destination is a CA or key store is asked about."""
        if f.carries_keys != UNKNOWN:
            return f.carries_keys
        ends = [{self.role(n) for n in self.members(e)} for e in (f.src, f.dst)]
        if {"kms"} in ends:
            return "yes"
        return UNKNOWN if any(e <= KEY_ROLES or "kms" in e for e in ends) else "no"

    def _identity(self, f: Flow, a: Segment, b: Segment, guarded: bool) -> None:
        public = a.tier == "untrusted"  # anonymous clients cannot be asked for a workload identity
        one_sided = public or b.tier == "untrusted"  # and a public service does not check ours
        if self.need(f.auth, "ID-01", f.id, "Do both ends authenticate (mutual), only the server, or neither?"):
            if f.auth == "none" or (f.auth == "server" and not one_sided):
                self.add("ID-01", "high" if guarded or f.auth == "none" else "medium", f.id,
                         "no authentication" if f.auth == "none" else "only the server proves who it is")
        if not public and self.need(f.authorize_on, "SEG-09", f.id, "Is access decided on identity or on network location?"):
            if f.authorize_on != "identity":
                self.add("SEG-09", "high" if guarded or f.authorize_on == "none" else "medium", f.id,
                         "no authorization" if f.authorize_on == "none" else "")
        if f.auth != "none" and f.transport != "none" and (f.auth != UNKNOWN or f.auth_sig != UNKNOWN):
            self.need(_stated(f.auth_sig), "PQC-05", f.id, "Which signature algorithm proves identity?")
            if f.auth_sig == "classical":
                self.add("PQC-05", "medium" if self.profile == "S" else "low", f.id)
            elif f.auth_sig in ("pq", "pq?") and self.profile == "S":
                self.add("PQC-05", "medium", f.id, "post-quantum, but profile S requires ML-DSA-87")

    def _outlives(self, f: Flow) -> bool:
        return f.shelf_life_years is not None and self.today.year + f.shelf_life_years >= self.horizon

    def _judge(self, f: Flow, grade: str, guarded: bool) -> tuple[str, str] | None:
        """Severity and note when ``grade`` is below the floor for this flow; None when it meets it.

        Each protocol has its own floor. When the protocol is not stated, the mildest answer counts.
        """
        found = [self._against(t, f, grade, guarded) for t in self._protocols(f)]
        if None in found:
            return None
        return max((x for x in found if x), key=lambda x: SEVERITY_RANK[x[0]])

    @staticmethod
    def _protocols(f: Flow) -> tuple[str, ...]:
        return TRANSPORTS[:4] if f.transport == UNKNOWN else (f.transport,)

    def at_floor(self, f: Flow) -> bool:
        """Does the flow meet the floor for sure?"""
        return f.grade != UNKNOWN and not any(self._against(t, f, f.grade, False) for t in self._protocols(f))

    def _against(self, transport: str, f: Flow, grade: str, guarded: bool) -> tuple[str, str] | None:
        floor, name, exc_id, exc_level = self.floor(transport)
        level = zt_graph.PQC_LEVEL[grade]
        if grade == "P512":  # below target for every profile and protocol, whatever its rank against other grades
            return "medium", f"ML-KEM-512, floor {name}"
        if level >= floor:
            return None
        bits = [f"{'plaintext' if grade == 'PLAINTEXT' else grade}, floor {name}"]
        if self._outlives(f):
            bits.append(f"data must stay secret for {f.shelf_life_years:g} years")
        if level <= 1:
            sev = "critical" if self._outlives(f) or (grade == "PLAINTEXT" and guarded) else "high"
        elif level >= exc_level:
            sev = "medium"
            bits.append(f"recorded exception {exc_id} fits this case")
        else:
            sev = "high" if level == 2 else "medium"
        return sev, "; ".join(bits)

    def _crypto(self, f: Flow, guarded: bool, strongest: int) -> None:
        blank = f.transport == UNKNOWN and f.grade == UNKNOWN
        if blank:
            self.need(UNKNOWN, "PQC-01", f.id, "How is it protected (tls, ssh, ipsec, wireguard, none) and with which key exchange?")
        elif self.need(f.grade, "PQC-01", f.id, "Which key exchange group is negotiated?") and f.transport == UNKNOWN:
            self.need(UNKNOWN, "PQC-01", f.id, "Which protocol carries it (tls, ssh, ipsec, wireguard, none)?")

        def judged(value: Any, rule: str, question: str) -> bool:
            """A flow with nothing stated gets one question. What it does state is judged all the same."""
            return value not in (None, UNKNOWN) if blank else self.need(value, rule, f.id, question)
        # An unknown key exchange can only be as good as the best one. What is bad even then is certain.
        level = zt_graph.PQC_LEVEL[f.grade] if f.grade != UNKNOWN else max(zt_graph.PQC_LEVEL.values())
        after = zt_graph.PQC_LEVEL[f.onward] if f.onward not in (None, UNKNOWN) else level
        if min(level, after) < strongest:
            keys = self._carries_keys(f)
            if judged(keys, "PQC-07", "Does a private key or shared secret cross this flow, or only a signing request?") and keys == "yes":
                self.add("PQC-07", "high", f.id, f"{f.onward if after < level else f.grade} here, up to {zt_graph.PQC_FROM_LEVEL[strongest]} elsewhere")
        bad = self._judge(f, f.grade, guarded) if f.grade != UNKNOWN else None
        if f.grade != UNKNOWN:
            if bad:
                self.add("PQC-01", bad[0], f.id, bad[1])
                if level <= 1 and bad[0] != "critical":  # the answer can turn this into a critical finding
                    self.need(f.shelf_life_years, "PQC-01", f.id, "For how many years must this data stay secret?")
            elif f.evidence != "probed":
                self.add("PQC-08", "info", f.id, "", "unproven")
        if "CPSK" in (f.grade, f.onward) and judged(f.psk_delivery, "PQC-04", "How was the pre-shared key delivered?"):
            if f.psk_delivery == "classical":
                self.add("PQC-04", "high", f.id)
        # A pre-shared key has no weaker offer to fall back to, so it is not asked about. A stated fallback still counts.
        if (level >= 3 or (level == 2 and f.fallback != UNKNOWN)) and judged(f.fallback, "PQC-02", "Will it accept a classical exchange if the peer does not offer post-quantum?"):
            if f.fallback != "none":
                self.add("PQC-02", "critical" if f.fallback == "plaintext" and guarded else "high", f.id, f"{f.fallback} accepted")
        judged(f.decrypted, "PQC-03", "Is it decrypted anywhere between the two ends, such as at a proxy or load balancer?")
        if f.onward is not None and self.need(f.onward, "PQC-03", f.id, "What protects the leg after decryption?"):
            onward = self._judge(f, f.onward, guarded)
            if onward and (after < level or not bad):  # not repeated when the first leg has the same weakness
                self.add("PQC-03", onward[0], f.id, onward[1])
        if self.profile == "S" and f.grade != "PLAINTEXT" and judged(f.cipher, "PQC-09", "Which bulk cipher is used?"):
            if f.cipher != "aes256":
                self.add("PQC-09", "medium", f.id)

    # -- anchors and operations
    def anchors_and_operations(self) -> None:
        if not self.d.anchors:
            self.need(None, "PQC-06", "design", "Which root keys or certificate authorities issue workload identities?")
        strict = self.profile == "S"
        for a in self.d.anchors.values():
            self.need(_stated(a.alg), "PQC-06", a.id, "Which algorithm does it sign with?")
            if a.alg in ("pq", "pq?") and strict:
                self.add("PQC-06", "medium", a.id, "post-quantum, but profile S requires ML-DSA-87")
            if not self.need(a.expires, "PQC-06", a.id, "When does it expire?") or a.expires is None:
                if a.alg == "classical":  # the date can only make this worse
                    self.add("PQC-06", "medium" if strict else "low", a.id, "classical signature, expiry not stated")
                continue
            if a.expires < self.today:
                self.add("PQC-06", "high", a.id, f"expired {a.expires.isoformat()}")
            elif a.alg == "classical":
                year = a.expires.year
                sev = "high" if year > 2035 or (strict and year > 2030) else "medium" if year > 2030 or strict else "low"
                self.add("PQC-06", sev, a.id, f"valid into {year}")
        ops = self.d.operations
        if self.need(ops["break_glass_tested"], "OPS-01", "design", "Is there a tested emergency access path?") and ops["break_glass_tested"] == "no":
            self.add("OPS-01", "medium", "design")
        for key, q in (("rollback_plan", "Is there a rollback plan?"), ("monitor_first", "Does each segment run in monitor mode before enforcement?")):
            if self.need(ops[key], "OPS-02", "design", q) and ops[key] == "no":
                self.add("OPS-02", "medium", "design", "no rollback plan" if key == "rollback_plan" else "no monitor stage")
        pdps = [w for w in self.d.workloads.values() if w.role == "pdp"]
        if len(pdps) == 1:
            self.add("OPS-03", "low", pdps[0].id)
        elif not pdps and self.d.peps:
            self.need(None, "OPS-03", "design", "Which workload makes the policy decisions (role: pdp)?")

    # -- policy versus design
    def kubernetes(self) -> dict[str, Any] | None:
        if self.d.policies is None:
            return None
        pols, skipped = netpol.parse_policies(self.d.policies)
        pods = {w.id: w.pod for w in self.d.workloads.values() if w.pod is not None}
        if skipped:
            self.need(None, "POL-07", "design", f"{skipped} policy object(s) are not networking.k8s.io/v1 NetworkPolicy and were not read.")
        unplaced = [w.id for w in self.d.workloads.values() if w.in_cluster is None
                    and (self.segment_of(w.id).tier not in ("untrusted", "user") or w.role in CONTROL_ROLES)]
        for wid in unplaced:
            self.need(None, "POL-07", wid, _WHERE)
        if not pods:
            self.need(None, "POL-07", "design", "No workload has a k8s block, so the policies could not be matched to the design.")
        if len(pods) ** 2 > MAX_POLICY_PAIRS:
            raise DesignError("too many Kubernetes workloads to compare in one review; split the design by namespace")
        ev = netpol.Evaluator(pols, list(pods.values()), len(self.d.workloads) - len(pods))
        read = len(pols)
        if pods and not unplaced:  # a policy for other pods says nothing about this design
            pols = [p for p in pols if p.index in ev.selecting]
        self._addresses_agree()
        self._openings(pols, pods, unplaced)
        vague: set[str] = set()  # pods with an open question that can change what the policies mean for them
        if netpol.has_ip_blocks(pols):
            vague = {w for w, p in pods.items() if p.address is None}
            if vague:
                self.need(None, "POL-07", "design", "A policy uses ipBlock, but not every k8s workload has an address to compare it with.")
            for w in self.d.workloads.values():
                if w.in_cluster is False and w.address is None:
                    self.need(None, "POL-07", w.id, "What is its address? A policy uses ipBlock, and it may cover this workload.")
        keys = netpol.namespace_label_keys(pols)
        for wid, pod in pods.items():
            if not pod.labels_stated:
                vague.add(wid)
                self.need(None, "POL-07", wid, "Which labels does it have (k8s.labels)?")
            if keys - set(pod.namespace_labels) and not pod.namespace_labels_stated:
                vague.add(wid)
                self.need(None, "POL-07", wid, "Which labels does its namespace have (k8s.namespace_labels)? A policy picks namespaces by label.")
        open_in: set[str] = set()
        for wid, pod in pods.items():
            missing = [d.lower() for d in ("Ingress", "Egress") if ev.isolated(pod, d) is False]
            if missing:
                self.add("POL-03", "high" if "ingress" in missing else "medium", wid, f"no {' or '.join(missing)} policy selects it")
            if "ingress" in missing:
                open_in.add(wid)
        wanted: dict[tuple[str, str], netpol.PortSpace] = {}
        flow_ids: dict[tuple[str, str], list[tuple[str, netpol.PortSpace]]] = {}
        expanded = 0
        for f in self.d.flows.values():
            ins, outs = [a for a in self.members(f.src) if a in pods], [b for b in self.members(f.dst) if b in pods]
            if (ins or outs) and not _space(f):
                self.need(None, "POL-07", f.id, f"NetworkPolicy only covers TCP, UDP and SCTP, so this check says nothing about {f.proto}. "
                          "Does the network plugin allow it, and only here?")
            expanded += len(ins) * len(outs)
            if expanded > MAX_EXPANDED_FLOWS:
                raise DesignError("whole-segment flows expand to too many workload pairs; name the workloads or split the design")
            space = _space(f)
            for a in ins:
                for b in outs:
                    if a != b:
                        flow_ids.setdefault((a, b), []).append((f.id, space))
        for pair, listed in flow_ids.items():
            wanted[pair] = netpol.union([x for _, x in listed])
        pairs = 0
        for a, pa in pods.items():
            for b, pb in pods.items():
                if a == b:
                    continue
                pairs += 1
                got, loose, undetermined = ev.allowed(pa, pb)
                if undetermined:
                    self.need(None, "POL-07", b, _PORTS)
                listed_ports = wanted.get((a, b), {})
                extra = netpol.subtract(got, listed_ports)
                if extra and b not in open_in:  # an unisolated destination is already POL-03
                    self.add("POL-01", "high", b, f"from {a}: {netpol.describe(extra)}")
                asked = a in vague or b in vague
                if not asked and netpol.subtract(netpol.subtract(loose, got), listed_ports) and b not in open_in:
                    self.need(None, "POL-07", b, f"An ipBlock may also let {a} in, depending on the network plugin. Leave these addresses out with except.")
                for fid, space in flow_ids.get((a, b), []):
                    if not netpol.subtract(space, got):
                        continue
                    if (asked or undetermined) and ev.could_allow(pa, pb, space):
                        continue  # the answer to a question above decides this
                    if netpol.subtract(space, loose):
                        self.add("POL-02", "medium", fid)
                    else:
                        self.need(None, "POL-07", fid, "Only an ipBlock allows this, and not every network plugin applies one to pods. Use a selector.")
        self._outside_the_cluster(ev, pods)
        return {"policies": read, "skipped": skipped, "select_no_declared_workload": read - len(pols), "pairs_compared": pairs}

    def _flows_of(self, wid: str, direction: str) -> list[tuple[str, netpol.PortSpace]]:
        """(far end, ports) of the listed flows of one workload in one direction."""
        if not self._listed:
            for f in self.d.flows.values():
                space = _space(f)
                for way, near, far in (("Egress", f.src, f.dst), ("Ingress", f.dst, f.src)):
                    for w in self.members(near):
                        self._listed.setdefault((w, way), []).append((far, space))
        return self._listed.get((wid, direction), [])

    def _anywhere(self, end: str) -> bool:
        s = self.d.segments.get(end)
        return s is not None and s.tier == "untrusted" and not s.cidrs

    def _openings(self, pols: list[netpol.Policy], pods: dict[str, netpol.Pod], unplaced: list[str]) -> None:
        """Rules that open more than named peers, unless a listed flow needs exactly that."""
        declared = [ipaddress.ip_network(c) for s in self.d.segments.values() for c in self._inside(s)]
        chosen: dict[tuple[int, str], dict[str, bool | None]] = {}
        needed: dict[tuple[str, str, str, int], netpol.PortSpace] = {}  # by flows whose far end uses it, or may
        known: dict[tuple[str, str, int], bool | None] = {}
        numbers: dict[tuple[netpol.Span, ...], int] = {}  # a short name for each set of addresses

        def uses(far: str, x: netpol.Opening, block: int) -> bool | None:
            key = (far, x.kind, block)
            if key not in known:
                known[key] = self._uses(far, x)
            return known[key]
        for x in netpol.openings(pols):
            key = (x.policy.index, x.direction)
            if key not in chosen:
                chosen[key] = {w: says for w, p in pods.items() if (says := netpol.selects(x.policy, p, x.direction)) is not False}
                chosen[key].update(dict.fromkeys(unplaced))  # None: an open question decides whether it is selected
            left = []
            block = numbers.setdefault(x.blocks, len(numbers))
            for w, says in chosen[key].items():
                want = (w, x.direction, x.kind, block)  # the kind too: "everyone" and "pods" both have no blocks
                if want not in needed and x.kind == "wide":
                    needed[want] = self._together(w, x)
                elif want not in needed:
                    needed[want] = netpol.union([
                        space for far, space in self._flows_of(w, x.direction) if x.kind != "pods" and uses(far, x, block) is not False])
                ports, names = netpol.rule_ports(x.rule, x.policy, pods.get(w) if x.direction == "Ingress" else None)
                if names and says:
                    self.need(None, "POL-07", w if x.direction == "Ingress" else f"policy-{x.policy.index}", _PORTS)
                if says and netpol.subtract(ports, needed[want]):
                    left.append(w)
            if not left:  # needed by a flow, or no declared workload is selected for certain
                continue
            way = f"{x.direction.lower()} {'to' if x.direction == 'Egress' else 'from'}"
            if x.kind == "block":
                # A block over declared addresses is compared with those one by one. This one covers none of them.
                if not any(netpol.touches(x.blocks, d) for d in declared):
                    self.add("POL-01", "high", f"policy-{x.policy.index}", f"{way} an ipBlock that no listed flow uses")
                continue
            guarded = x.direction == "Ingress" and any(self.is_control(w) or self.segment_of(w).tier == "sensitive" for w in left)
            what = {"everyone": "every address", "pods": "every pod in the cluster", "wide": "a very wide range"}[x.kind]
            self.add("POL-06", "high" if guarded else "medium", f"policy-{x.policy.index}", f"{way} {what}")

    def _uses(self, far: str, x: netpol.Opening) -> bool | None:
        """Does a flow with this far end need the opening? None = no address stated."""
        if self._anywhere(far):
            return x.kind == "everyone" or (x.kind == "block" and all(netpol.is_public(b) for b in x.blocks))
        nets = [ipaddress.ip_network(a) for a in self._addresses(far)]
        return (any(netpol.touches(x.blocks, n) for n in nets) if nets else None) if x.kind == "block" else False

    def _together(self, w: str, x: netpol.Opening) -> netpol.PortSpace:
        """The ports for which the listed flows of ``w``, taken together, need every address of a wide block."""
        flows = [(space, netpol.PUBLIC if self._anywhere(far) else tuple(
            n for a in self._addresses(far) or self._could_be(far) if netpol.touches(x.blocks, n := ipaddress.ip_network(a))))
                 for far, space in self._flows_of(w, x.direction)]
        if not netpol.inside(x.blocks, [n for _, nets in flows for n in nets]):
            return {}
        out: list[netpol.PortSpace] = [space for space, nets in flows if netpol.inside(x.blocks, nets)]
        for proto in netpol.PROTOS:
            cuts = sorted({y for space, _ in flows for lo, hi in space.get(proto, []) for y in (lo, hi + 1)})
            self._steps += len(cuts) * sum(len(space.get(proto, [])) + len(nets) for space, nets in flows)
            if self._steps > MAX_OPENING_STEPS:
                raise DesignError("too many port ranges to compare with a wide ipBlock; split the design or name fewer ports")
            for lo, end in zip(cuts, cuts[1:], strict=False):
                here = [n for space, nets in flows if any(a <= lo <= b for a, b in space.get(proto, [])) for n in nets]
                if netpol.inside(x.blocks, here):
                    out.append({proto: [(lo, end - 1)]})
        return netpol.union(out)

    def _outside_the_cluster(self, ev: netpol.Evaluator, pods: dict[str, netpol.Pod]) -> None:
        """Flows and openings with one end in Kubernetes and the other end somewhere else."""
        expanded = 0
        for f in self.d.flows.values():
            space = _space(f)
            for way, near, far in (("Egress", f.src, f.dst), ("Ingress", f.dst, f.src)):
                here = [w for w in self.members(near) if w in pods]
                there = [o for o in ([far] if self._anywhere(far) else self.members(far)) if o not in pods] if here else []
                expanded += len(here) * len(there)
                if expanded > MAX_EXPANDED_FLOWS:
                    raise DesignError("whole-segment flows expand to too many workload pairs; name the workloads or split the design")
                for o in there:
                    nets = self._outside_nets(o)
                    unplaced = o in self.d.workloads and self.d.workloads[o].in_cluster is None
                    if unplaced:
                        self.need(None, "POL-07", o, _WHERE)
                    elif nets is None and o in self.d.segments:
                        self.need(None, "POL-07", f.id, "Add cidrs or workloads to the segment at the other end so the policy can be checked.")
                    if unplaced or (nets is None and o in self.d.segments):
                        for w in here:
                            if not netpol.fits(space, *ev.anyone(pods[w], way)):  # wherever the other end is
                                self.add("POL-02", "medium", f.id, f"no {way.lower()} rule for {w} allows this to anyone")
                        continue
                    for w in here:
                        sure, maybe, names = ev.outside(pods[w], way, nets)
                        if not netpol.subtract(space, sure):
                            continue
                        if netpol.fits(space, maybe, names):
                            if not pods[w].labels_stated:
                                continue  # already asked, and the answer decides this
                            self.need(None, "POL-07", f.id, "A policy may allow only part of this. List the other end's cidrs the way the "
                                      "policy splits them, and use port numbers instead of names.")
                        else:
                            self.add("POL-02", "medium", f.id, f"no {way.lower()} rule for {w} matches the other end; list any proxy or "
                                     "ingress controller in between as a workload")
        # Openings to declared peers outside the cluster that no flow lists.
        far_ends = [o.id for o in self.d.workloads.values() if o.id not in pods and (
            o.in_cluster is False or self.segment_of(o.id).tier in ("untrusted", "user"))]
        far_ends += [s.id for s in self.d.segments.values() if s.cidrs and not any(m in pods for m in self.d.members[s.id])]
        for o in far_ends:
            nets = self._outside_nets(o)
            if not nets:
                continue
            same = {o, *self.d.members[o]} if o in self.d.segments else {o, self.d.workloads[o].segment}
            for w, pod in pods.items():
                for way in ("Egress", "Ingress"):
                    _, maybe, names = ev.outside(pod, way, nets, openings=True)
                    if names and way == "Ingress":
                        self.need(None, "POL-07", w, _PORTS)
                    extra = netpol.subtract(maybe, netpol.union([x for far, x in self._flows_of(w, way) if far in same])) if maybe else {}
                    if extra:
                        self.add("POL-01", "high", w, f"{'to' if way == 'Egress' else 'from'} {o}: {netpol.describe(extra)}")

    def _addresses_agree(self) -> None:
        """An address in two segments, or outside its own, makes every comparison with a policy unreliable."""
        spans = []
        for s in self.d.segments.values():
            nets = self._inside(s)
            spans += [(n.version, int(n.network_address), int(n.broadcast_address), s.id) for n in map(ipaddress.ip_network, nets)]
            if s.cidrs:
                own = [ipaddress.ip_network(c) for c in s.cidrs]
                for m in self.d.members[s.id]:
                    addr = self.d.workloads[m].address
                    if addr and not any(n.version == a.version and a.subnet_of(n) for a in [ipaddress.ip_network(addr)] for n in own):  # type: ignore[arg-type]
                        self.need(None, "POL-07", m, "Its address is outside the cidrs of its segment. Which one is right?")
        open_: list[tuple[int, int, int, str]] = []
        clash: set[tuple[str, str]] = set()
        for x in sorted(spans):
            open_ = [y for y in open_ if y[0] == x[0] and y[2] >= x[1]]
            clash |= {(y[3], x[3]) for y in open_ if y[3] != x[3]}
            open_.append(x)
        for a, b in sorted(clash):
            self.need(None, "POL-07", b, f"Its addresses overlap with {a}. Which segment do they belong to?")

    def _outside_nets(self, end: str) -> tuple[netpol.Net, ...] | None:
        if self._anywhere(end):
            return netpol.INTERNET
        found = self._addresses(end)
        return tuple(ipaddress.ip_network(x) for x in found) or None

    def firewall(self) -> dict[str, Any] | None:
        rules = self.d.firewall_rules
        if rules is None:
            return None
        numbered = _firewall_rules(rules)
        self._addresses_agree()
        register: list[dict[str, Any]] = []
        origin: list[str] = []
        unsure: list[dict[str, Any]] = []  # flows with an unstated end, as wide as any answer could make them
        unsure_of: list[str] = []
        unasked: list[tuple[str, dict[str, Any]]] = []
        inside = 0
        for f in self.d.flows.values():
            if self.segment_of(f.src).id == self.segment_of(f.dst).id:
                inside += 1  # a zone firewall never sees traffic that stays inside one segment, but a rule may list it
            local = self.segment_of(f.src).id == self.segment_of(f.dst).id
            srcs, dsts = self._addresses(f.src), self._addresses(f.dst)
            port = "any" if f.ports is None else ",".join(f"{a}-{b}" for a, b in f.ports)
            if not srcs or not dsts:
                wide = [{"src": s, "dst": d, "proto": f.proto, "port": port} for s in srcs or self._could_be(f.src)
                        for d in dsts or self._could_be(f.dst) if "any" in (s, d) or (":" in s) == (":" in d)]
                unsure += wide
                unsure_of += ["" if local else f.id] * len(wide)
                if local:
                    unasked += [(f.id, x) for x in wide]
                else:
                    self.need(None, "POL-07", f.id, _ENDS)
                continue
            pairs = [(s, d) for s in srcs for d in dsts if "any" in (s, d) or (":" in s) == (":" in d)]
            if not pairs:
                self.need(None, "POL-07", f.id, "One end has only IPv4 addresses and the other only IPv6, so no rule can match.")
            for s, d in pairs:
                register.append({"src": s, "dst": d, "proto": f.proto, "port": port})
                origin.append("" if local else f.id)
        if len(register) + len(unsure) > fw_verify.MAX_FLOWS:
            raise DesignError("too many address pairs for one firewall check; split the design by segment")
        try:
            res = fw_verify.verify_firewall_rules(numbered, authorized_flows=register)
            wider = fw_verify.verify_firewall_rules(numbered, authorized_flows=register + unsure) if unsure else res
        except ValueError:  # FirewallVerifyError is one
            raise DesignError("firewall_rules could not be read; check action, src, dst, proto and port") from None
        exposed = [str(x) for x in wider["unauthorized_exposure_rule_ids"]]  # complete, unlike the findings list, which is cut
        if not wider["proof_exact"]:  # keep what is certain; the rest becomes one question below
            exposed = [str(x["rule_id"]) for x in wider["findings"] if x["kind"] == "unauthorized_exposure"]
        for rid in exposed:
            self.add("POL-01", "high", rid, "wider than the listed flows")
        if res["proof_exact"] and not res["has_explicit_default_deny"]:
            self.add("POL-04", "medium", "design")
        self._rule_shape(numbered, res["findings"], {*exposed, *wider["unauthorized_exposure_rule_ids"]})
        if res["findings_truncated"]:
            self.need(None, "POL-07", "design", "The firewall check found more than it can list. Remove duplicate rules or split them by zone.")
        doubted = {str(x) for x in res["unauthorized_exposure_rule_ids"]} - {str(x) for x in wider["unauthorized_exposure_rule_ids"]}
        exact = self._internet_flows(numbered, register, origin, exposed, unsure, doubted) and res["proof_exact"] and wider["proof_exact"]
        if doubted and unasked:
            boxes = [b for x in fw_verify.parse_rule_list(numbered) if x.rule_id in doubted for b in x.boxes]
            budget = fw_verify._Budget(fw_verify.DEFAULT_MAX_BOX_OPS)
            for fid in {fid: 0 for fid, x in unasked for _, y, _ in fw_verify._parse_flow(x, 1) if fw_verify._any_intersect(boxes, y, budget)}:
                self.need(None, "POL-07", fid, _ENDS)
        if not exact:
            self.need(None, "POL-07", "design", "The rule set was too large for an exact answer. Split it by zone.")
        for chk in res["flow_register_checks"]:
            entry, fid = register[chk["flow_index"] - 1], origin[chk["flow_index"] - 1]
            if fid and not chk["compliant"] and chk["verdict"] != "undetermined" and "any" not in (entry["src"], entry["dst"]):
                self.add("POL-02", "medium", fid, str(chk["verdict"]).replace("_", " "))
        verdicts: dict[str, set[str]] = {}
        for chk in wider["flow_register_checks"]:
            if chk["flow_index"] > len(register):
                verdicts.setdefault(unsure_of[chk["flow_index"] - 1 - len(register)], set()).add(chk["verdict"])
        for fid, says in verdicts.items():
            if fid and says <= {"deny", "implicit_deny"}:
                self.add("POL-02", "medium", fid, "blocked, whatever address the unstated end has")
        return {"rules": res["rules_checked"], "proof_exact": exact, "address_pairs": len(register),
                "flows_inside_a_segment_not_checked": inside}

    def _rule_shape(self, rules: list[dict[str, Any]], found: list[dict[str, Any]], exposed: set[str]) -> None:
        """POL-05 from the firewall check, without what the design asks for or what is harmless."""
        by_id = {r["id"]: r for r in rules}
        for x in found:
            rule = by_id.get(str(x["rule_id"]))
            if rule is None or x["kind"] not in ("any_any_allow", "admin_plane_exposure", "shadowed_contradiction", "broad_any_protocol_allow"):
                continue
            severity = x["severity"]
            if x["kind"] == "any_any_allow" and str(rule["proto"]).strip().lower() in ("icmp", "icmpv6", "ipv6-icmp", "icmp6"):
                severity = "medium"  # reachability messages, not a service
            if x["kind"] == "admin_plane_exposure" and rule["id"] not in exposed and not REMOTE_ADMIN_PORTS & set(x["ports"]):
                continue  # exactly a listed flow, such as a public application on 8443
            if x["kind"] == "shadowed_contradiction" and str(rule["action"]).lower() not in ("allow", "pass", "accept", "permit") and all(
                    str(rule[k]).strip().lower() in ("any", "*", "all") for k in ("src", "dst", "proto", "port")):
                continue  # a second deny-all at the end changes nothing
            self.add("POL-05", severity, rule["id"], x["kind"].replace("_", " "))

    def _inside(self, s: Segment) -> list[str]:
        """Networks and workload addresses of one segment, without overlaps."""
        nets = [ipaddress.ip_network(x) for x in (*s.cidrs, *(self.d.workloads[m].address for m in self.d.members[s.id])) if x]
        v4 = ipaddress.collapse_addresses(n for n in nets if isinstance(n, ipaddress.IPv4Network))
        v6 = ipaddress.collapse_addresses(n for n in nets if isinstance(n, ipaddress.IPv6Network))
        return [str(n) for n in (*v4, *v6)]

    def _internet_flows(self, rules: list[dict[str, Any]], register: list[dict[str, Any]], origin: list[str],
                        reported: list[str], unsure: list[dict[str, Any]], doubted: set[str]) -> bool:
        """Judge flows to or from anywhere on public addresses only, and find rules that also open declared ones.

        A flow to the internet does not make "allow to any" safe: that rule reaches every internal address too. And a
        rule set that blocks private ranges first still allows the flow. Returns False when the work limit was hit.
        Rules that only a flow in ``unsure`` could explain are added to ``doubted``.
        """
        if not any("any" in (e["src"], e["dst"]) for e in register + unsure):
            return True
        budget = fw_verify._Budget(fw_verify.DEFAULT_MAX_BOX_OPS)
        parsed = fw_verify.parse_rule_list(rules)
        declared = sorted({c for s in self.d.segments.values() if s.tier != "untrusted" for c in self._inside(s)})
        exact = sum(len(r.boxes) for r in parsed) * len(declared) <= fw_verify.DEFAULT_MAX_BOX_OPS
        if not exact:
            return False
        listed: list[fw_verify.Box] = []
        for entry, fid in zip(register, origin, strict=True):
            for _, boxes, _ in fw_verify._parse_flow(entry, 1):
                if entry["dst"] != "any":
                    listed.extend(boxes)
                if "any" not in (entry["src"], entry["dst"]):
                    continue
                left = list(boxes)
                for end in ("src", "dst"):
                    if entry[end] == "any":
                        left = [y for b in left if (y := _clip(b, end, _PUBLIC_V6)) is not None]
                        left, ok = fw_verify._subtract_boxes(left, [_side(end, n) for n in (*_NOT_PUBLIC, *declared)], budget)
                        exact = exact and ok
                verdict, ok = _first_match(parsed, left, "dst" if entry["dst"] == "any" else "src", budget)
                exact = exact and ok
                if ok and verdict:
                    self.add("POL-02", "medium", fid, verdict)
        maybe = [b for e in unsure if e["dst"] != "any" for _, boxes, _ in fw_verify._parse_flow(e, 1) for b in boxes]
        unplaced: list[str] = []
        for s in self.d.segments.values():
            gaps = [m for m in self.d.members[s.id] if self.d.workloads[m].address is None]
            if s.tier != "untrusted" and not s.cidrs and (gaps or not self.d.members[s.id]):
                unplaced += gaps or [s.id]
                maybe += [_side("dst", a) for a in self._inside(s)]  # the source may be in the same segment
        # Traffic inside one segment never crosses the firewall.
        for s in self.d.segments.values():
            inside = self._inside(s)
            listed.extend(y for a in inside for b in inside if (y := _clip(_side("src", a), "dst", b)) is not None)
        seen: list[fw_verify.Box] = []
        hidden: dict[str, None] = {}
        for rule in parsed:
            if rule.action == "allow" and rule.rule_id not in reported:
                into = [y for b in rule.boxes for n in declared if (y := _clip(b, "dst", n)) is not None]
                if unplaced:  # an end without an address or a segment range may be anywhere that is not declared
                    rest, ok = fw_verify._subtract_boxes(list(rule.boxes), seen, budget)
                    rest, ok2 = fw_verify._subtract_boxes(rest, listed + maybe + [_side("dst", n) for n in declared], budget)
                    exact = exact and ok and ok2
                    if rest and ok and ok2:
                        hidden.update(dict.fromkeys(unplaced))
                left, ok = fw_verify._subtract_boxes(into, seen, budget)
                left, ok2 = fw_verify._subtract_boxes(left, listed, budget)
                exact = exact and ok and ok2
                sure, ok3 = fw_verify._subtract_boxes(left, maybe, budget) if maybe else (left, True)
                exact = exact and ok3
                if left and ok and ok2 and ok3 and not sure:
                    doubted.add(rule.rule_id)
                    hidden.update(dict.fromkeys(unplaced))
                if sure and ok and ok2 and ok3:
                    self.add("POL-01", "high", rule.rule_id, "meant for the internet, but also opens declared internal addresses")
            seen.extend(rule.boxes)
        for end in hidden:
            self.need(None, "POL-07", end, "What is its address? A rule meant for the internet may also open it.")
        return exact

    def _could_be(self, end: str) -> list[str]:
        """Every address an end without a stated one could have. A workload is inside the cidrs of its segment."""
        inside = self.d.segments[self.d.workloads[end].segment].cidrs if end in self.d.workloads else ()
        return list(inside) or ["0.0.0.0/0", "::/0"]

    def _addresses(self, end: str) -> list[str]:
        if end in self.d.workloads:
            addr = self.d.workloads[end].address
            return [addr] if addr else []
        cidrs = self.d.segments[end].cidrs
        if cidrs:
            return list(cidrs)
        if self.d.segments[end].tier == "untrusted":
            return ["any"]
        found = [self.d.workloads[m].address for m in self.d.members[end]]
        return [x for x in found if x] if found and all(found) else []

    # -- exceptions
    def exceptions(self) -> None:
        for x in self.d.exemptions:
            hits = [h for h in self.hits if h.rule == x.rule and h.target in x.targets and h.status == "open"]
            if not x.complete:
                self.add("EXC-01", "medium", x.id)
            elif x.expires is not None and x.expires < self.today:
                self.add("EXC-02", "high", x.id, f"expired {x.expires.isoformat()}")
            elif not hits:
                self.add("EXC-03", "low", x.id)
            else:
                for h in hits:
                    if h.severity == "critical":
                        h.note = (h.note + "; " if h.note else "") + "an exception does not clear a critical finding"
                    else:
                        h.status = "accepted"


_ENDS = "Add an address or cidrs to both ends so the firewall rules can be checked."
_PORTS = "A policy uses a named port. Which named ports does it have (k8s.ports)?"
_WHERE = "Is it in this cluster? Add its k8s block, or k8s: no (and an address if it has one)."


def _space(f: Flow) -> netpol.PortSpace:
    """NetworkPolicy speaks TCP, UDP and SCTP only, so any other protocol compares as nothing."""
    spans = list(f.ports) if f.ports is not None else [(0, netpol.PORT_MAX)]
    return {p: spans for p in (netpol.PROTOS if f.proto == "any" else (f.proto.upper(),)) if p in netpol.PROTOS}


def _first_match(rules: list[fw_verify.ParsedRule], boxes: list[fw_verify.Box], end: str, budget: fw_verify._Budget) -> tuple[str, bool]:
    """('' or what is wrong, exact) for a flow whose ``end`` side is the internet.

    Blocking a few bad internet addresses does not break the flow. Blocking a port, a protocol or one of the
    design's own hosts does, however small, so only the internet side of what is blocked is measured.
    """
    def public(b: fw_verify.Box) -> tuple[int, int]:
        return getattr(b, f"{end}_lo"), getattr(b, f"{end}_hi")
    for version in sorted({b.version for b in boxes}):
        part = [b for b in boxes if b.version == version]
        total = sum(hi - lo + 1 for lo, hi in fw_verify._merge([public(b) for b in part]))
        blocked: list[tuple[int, int]] = []
        allowed = denied = False
        for rule in rules:
            hit = [(max(x[0], y[0]), min(x[1], y[1])) for b in part for c in rule.boxes if b.intersects(c)
                   for x, y in [(public(b), public(c))]]
            if not budget.charge(len(part) * len(rule.boxes)):
                return "", False
            if not hit:
                continue
            part, ok = fw_verify._subtract_boxes(part, rule.boxes, budget)
            if not ok:
                return "", False
            if rule.action == "deny":
                denied = True
                blocked += hit
            else:
                allowed = True
        blocked += [public(b) for b in part]
        if sum(hi - lo + 1 for lo, hi in fw_verify._merge(blocked)) * 256 > total or not allowed:
            return ("partial " if allowed else "") + ("deny" if denied else "implicit deny"), True
    return "", True


def _side(end: str, network: str) -> fw_verify.Box:
    """Every packet of one IP version with ``network`` as its source or destination."""
    version, lo, hi = fw_verify._parse_addr(network, "network")[0]
    full = (0, fw_verify._vmax(version))
    src, dst = ((lo, hi), full) if end == "src" else (full, (lo, hi))
    return fw_verify.Box(version, *src, *dst, 0, fw_verify.PROTO_MAX, 0, fw_verify.PORT_MAX)


def _clip(box: fw_verify.Box, end: str, network: str) -> fw_verify.Box | None:
    """``box`` limited to ``network`` on one side. A box of the other IP version is left alone for _PUBLIC_V6 only."""
    version, lo, hi = fw_verify._parse_addr(network, "network")[0]
    if version != box.version:
        return box if network == _PUBLIC_V6 else None
    low, high = max(lo, getattr(box, f"{end}_lo")), min(hi, getattr(box, f"{end}_hi"))
    return replace(box, **{f"{end}_lo": low, f"{end}_hi": high}) if low <= high else None


def _group(hits: list[_Hit]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    grouped: dict[tuple[str, str, str], list[_Hit]] = {}
    for h in hits:
        grouped.setdefault((h.rule, h.severity, h.status), []).append(h)
    for (rule, sev, status), rows in grouped.items():
        title, why, fix, src = RULES[rule]
        uniq = sorted({(r.target, r.note): r for r in rows}.values(), key=lambda r: (r.target, r.note))
        out.append({
            "rule": rule, "title": title, "severity": sev, "status": status, "count": len(uniq),
            "targets": [{"id": r.target, **({"note": r.note} if r.note else {})} for r in uniq[:MAX_TARGETS_SHOWN]],
            "targets_not_shown": max(0, len(uniq) - MAX_TARGETS_SHOWN),
            "why": why, "fix": fix, "fact_ids": list(src),
            "basis": "cited source" if src else "project practice",
        })
    out.sort(key=lambda r: (STATUS_RANK[r["status"]], SEVERITY_RANK[r["severity"]], r["rule"]))
    return out


def _verdict(findings: list[dict[str, Any]]) -> tuple[str, str]:
    open_ = [f for f in findings if f["status"] == "open"]
    if any(f["severity"] in ("critical", "high") for f in open_):
        return "not_ready", "Open critical or high findings. Do not switch to enforcement on this design."
    if any(f["status"] == UNKNOWN for f in findings):
        return "incomplete", "The design leaves questions open. Answer them before you rely on the rest."
    if any(f["severity"] == "medium" for f in open_):
        return "needs_work", "No high findings. Medium findings are still open."
    if any(f["status"] == "unproven" for f in findings):
        return "unproven", "The design holds up on paper. Probe the flows before you call it done."
    return "no_open_findings", "No open finding above low from these rules. This is a design review, not a certification."


def review_design(raw: dict[str, Any], *, profile: str | None = None, horizon_year: int = DEFAULT_HORIZON_YEAR,
                  alias_ids: bool = False) -> dict[str, Any]:
    """Review a segmentation design. ``profile`` overrides the design's own profile (T when neither is set)."""
    if not isinstance(raw, dict):
        raise DesignError("the design must be a mapping")
    if "policy_files" in raw:
        raise DesignError("policy_files is only read when the design is loaded from a file; use network_policies here")
    chosen = _choice(profile if profile is not None else raw.get("profile"), "profile", ("s", "t"), "t").upper()
    if isinstance(horizon_year, bool) or not isinstance(horizon_year, int) or not 2026 <= horizon_year <= 2060:
        raise DesignError("horizon_year must be a year from 2026 to 2060")
    if alias_ids:
        raw = alias_design(raw)
    d = parse_design(raw)
    r = _Review(d, chosen, horizon_year)
    try:
        r.segments()
        reach = r.reachability()
        r.flows()
        r.anchors_and_operations()
        k8s, fw = r.kubernetes(), r.firewall()
    except netpol.NetworkPolicyError as exc:
        raise DesignError(f"network_policies: {exc}") from None
    r.exceptions()
    findings = _group(r.hits)
    verdict, meaning = _verdict(findings)
    cuts = r.chokepoints()
    asked = [{"target": h.target, "rule": h.rule, "question": h.note} for h in r.hits if h.status == UNKNOWN]
    ok = [f for f in d.flows.values() if r.at_floor(f)]
    inner = [s for s in d.segments.values() if s.tier != "untrusted"]
    total = r.facts["decided"] + r.facts["unknown"]
    known = {f["id"] for f in standards.FACTS}
    cited = sorted({x for f in findings for x in f["fact_ids"]} & known)
    return {
        "schema": SCHEMA, "profile": chosen, "verdict": verdict, "meaning": meaning,
        "horizon_year": horizon_year,
        "coverage": {
            "segments_deny_by_default": f"{sum(s.ingress == s.egress == 'deny' for s in inner)}/{len(inner)}",
            "segments_with_enforcement": f"{sum(bool(r.enforcing(s.id)) for s in inner)}/{len(inner)}",
            "flows_at_profile_floor": f"{len(ok)}/{len(d.flows)}",
            "flows_proven_by_probe": f"{sum(f.evidence == 'probed' for f in ok)}/{len(d.flows)}",
            "questions_answered": f"{r.facts['decided']}/{total}",
        },
        "counts": {s: sum(f["count"] for f in findings if f["status"] == s) for s in STATUS_RANK},
        "findings": findings,
        "questions": asked[:MAX_LISTED], "questions_not_shown": max(0, len(asked) - MAX_LISTED),
        "order_of_work": _order(findings),
        "reach": reach, "chokepoints": (cuts or [])[:MAX_LISTED],
        "chokepoints_not_shown": max(0, len(cuts or []) - MAX_LISTED), "chokepoints_worked_out": cuts is not None,
        "policy_check": {"kubernetes": k8s, "firewall": fw},
        "sources": [{"id": f["id"], "source": f["source"], "checked": f["checked"], "status": f["status"]}
                    for f in standards.FACTS if f["id"] in cited],
        "ids_are_aliases": alias_ids,
        "limits": [
            "Reviews what the design says. It does not discover workloads, scan a network or read a live cluster.",
            "A finding-free result means these rules found nothing. It is not a compliance or certification statement.",
            f"The horizon year ({horizon_year}) is an assumption about when recorded classical traffic becomes readable. Nobody knows the real date.",
            "Kubernetes checks cover networking.k8s.io/v1 NetworkPolicy only, for the workloads listed in the design.",
            "Pods and addresses that the design does not declare are not seen, even when a selector or rule lets them in.",
            "A policy or firewall rule open to every source is not reported when a listed internet flow uses it, although internal sources can use it too.",
        ],
    }


def _order(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out = []
    for name, rules in _PHASES:
        live = [f for f in findings if f["rule"] in rules and f["status"] in ("open", "unproven")]
        if live:
            live.sort(key=lambda f: (SEVERITY_RANK[str(f["severity"])], f["rule"]))
            out.append({"step": name, "rules": list(dict.fromkeys(f["rule"] for f in live)), "fixes": list(dict.fromkeys(f["fix"] for f in live))})
    return out


# --------------------------------------------------------------------------- report
def to_markdown(res: dict[str, Any]) -> str:
    """Plain Markdown report. Ids are restricted to safe characters when parsed, so cells need no escaping."""
    lines = ["# Segmentation design review", "", f"**Verdict: {res['verdict'].replace('_', ' ')}.** {res['meaning']}", "",
             f"Profile {res['profile']}. Horizon year {res['horizon_year']}.", "", "| Measure | Result |", "|---|---|"]
    lines += [f"| {k.replace('_', ' ').capitalize()} | {v} |" for k, v in res["coverage"].items()]
    for status, head in (("open", "Open findings"), ("accepted", "Covered by an exception"), ("unproven", "Claimed, not proven")):
        rows = [f for f in res["findings"] if f["status"] == status]
        if not rows:
            continue
        lines += ["", f"## {head}", ""]
        for f in rows:
            lines += [f"### {f['rule']} {f['title']} ({f['severity']}, {f['count']})", "", f["why"], ""]
            lines += [f"- `{t['id']}`" + (f": {t['note']}" if t.get("note") else "") for t in f["targets"]]
            if f["targets_not_shown"]:
                lines.append(f"- and {f['targets_not_shown']} more")
            lines += ["", f"Fix: {f['fix']}", "",
                      f"Basis: {', '.join(f['fact_ids']) or 'project practice'}.", ""]
    if res["questions"]:
        lines += ["", "## Questions the design leaves open", ""]
        lines += [f"- `{q['target']}` ({q['rule']}): {q['question']}" for q in res["questions"]]
        if res["questions_not_shown"]:
            lines.append(f"- and {res['questions_not_shown']} more")
    if res["order_of_work"]:
        lines += ["", "## Order of work", ""]
        lines += [f"{i}. {s['step']}: {', '.join(s['rules'])}" for i, s in enumerate(res["order_of_work"], 1)]
    if res["chokepoints"]:
        rest = res["chokepoints_not_shown"]
        lines += ["", "## Fewest flows to control first", "",
                  f"It takes all {len(res['chokepoints']) + rest} flows to cut every listed path from untrusted and user segments to "
                  f"protected ones. The first {len(res['chokepoints'])} are shown, and they are not enough on their own." if rest else
                  "Controlling these flows cuts every listed path from untrusted and user segments to protected ones.", ""]
        lines += [f"- `{c['src']}` to `{c['dst']}`" for c in res["chokepoints"]]
        if rest:
            lines.append(f"- and {rest} more")
    elif not res["chokepoints_worked_out"]:
        lines += ["", "## Fewest flows to control first", "", "Not worked out: the design has too many workload pairs."]
    lines += ["", "## Limits", ""] + [f"- {x}" for x in res["limits"]]
    lines += ["", "## Sources", ""] + [f"- {s['id']}: {s['source']} (checked {s['checked']})" for s in res["sources"]]
    return "\n".join(lines) + "\n"
