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
import json
import re
from collections import deque
from dataclasses import dataclass, field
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
DEFAULT_HORIZON_YEAR = 2035  # NIST IR 8547 disallows quantum-vulnerable public-key algorithms after 2035

_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,79}")
_PORT = re.compile(r"[0-9]{1,5}")
UNKNOWN = "unknown"

TIERS = ("untrusted", "user", "workload", "sensitive", "control")
ROLES = ("workload", "admin", "pdp", "ca", "kms", "idp", "dns", "logging")
CONTROL_ROLES = frozenset({"pdp", "ca", "kms", "idp"})
KEY_ROLES = frozenset({"ca", "kms"})  # a key store hands out secrets; a CA may, or may only sign a request
REACHABLE_CONTROL_ROLES = frozenset({"idp"})  # sign-in has to be reachable; it still needs an enforcement point
PEP_KINDS = ("host", "node", "sidecar", "hypervisor", "cloud", "gateway", "network")
EAST_WEST_KINDS = frozenset({"host", "node", "sidecar", "hypervisor", "cloud"})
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
    "SEG-07": ("Control-plane service shares a segment with ordinary workloads",
               "The policy engine, certificate authority, key store and sign-in service decide who gets in. SP 800-207 "
               "Sec. 3.4.1 keeps the control plane logically separate from the data plane.",
               "Move control-plane services to their own segment with tier: control.",
               ("nist-sp800-207",)),
    "SEG-08": ("Control plane is on a path from an untrusted or user segment",
               "Whoever controls the policy engine or the signing key does not need to break the cryptography.",
               "Remove direct flows. On longer paths, make the last hop check identity in both directions, then cut the "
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
    "PQC-06": ("Long-lived trust anchor is classical",
               "A root that outlives the algorithm lets a future attacker mint valid identities for every segment.",
               "Shorten its life or stand up an ML-DSA root beside it, and rehearse the switch.",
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
               "A wide ipBlock can include addresses inside the cluster as well as outside it.",
               "List the specific ranges, or send the traffic through an egress gateway.", ("k8s-networkpolicy",)),
    "POL-07": ("Policy could not be compared with the design",
               "A missing address, label or named port leaves the answer open.",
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


def _load_yaml_docs(text: str, what: str) -> list[Any]:
    if len(text.encode("utf-8", "ignore")) > MAX_BYTES:
        raise DesignError(f"{what} is larger than {MAX_BYTES} bytes")
    try:
        return list(yaml.load_all(text, Loader=_StrictLoader))  # noqa: S506 - _StrictLoader extends SafeLoader
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        where = f" near line {mark.line + 1}" if mark is not None else ""
        raise DesignError(f"{what} is not valid YAML or JSON{where}") from None
    except RecursionError:
        raise DesignError(f"{what} is nested too deeply") from None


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
    p = Path(path)
    try:
        real = p.resolve(strict=True)
    except (OSError, RuntimeError):
        raise DesignError("design file not found") from None
    if roots is not None and not any(real.is_relative_to(r) for r in roots):
        raise DesignError("design file is outside the folders the operator allowed (PQC_CODE_SCAN_ROOTS)")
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
    for i, name in enumerate(names):
        try:
            child = (real.parent / str(name)).resolve(strict=True)
        except (OSError, RuntimeError):
            raise DesignError(f"policy_files[{i}] not found") from None
        if not child.is_relative_to(real.parent):
            raise DesignError(f"policy_files[{i}] must be in the design file's folder")
        docs.extend(_load_yaml_docs(_read(child, f"policy_files[{i}]"), f"policy_files[{i}]"))
    raw["network_policies"] = docs
    return raw


def _read(p: Path, what: str) -> str:
    if p.suffix.lower() not in (".yaml", ".yml", ".json") or not p.is_file():
        raise DesignError(f"{what} must be a .yaml, .yml or .json file")
    if p.stat().st_size > MAX_BYTES:
        raise DesignError(f"{what} is larger than {MAX_BYTES} bytes")
    try:
        return p.read_text(encoding="utf-8")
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
    expires_year: int | None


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
        return _dt.date.fromisoformat(str(value))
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


def _sig(value: Any, where: str) -> str:
    """Classify a signature algorithm: mldsa87, pq, classical or unknown."""
    if value is None:
        return UNKNOWN
    text = re.sub(r"[^a-z0-9]", "", str(value).lower())
    if text == UNKNOWN:
        return UNKNOWN
    if text == "mldsa87":
        return "mldsa87"
    if text.startswith(("mldsa", "slhdsa", "sshmldsa", "lms", "hsslms", "xmss")):
        return "pq"
    if text.startswith(("rsa", "ecdsa", "ed25519", "ed448", "p256", "p384", "p521", "ecp", "es256", "es384", "es512",
                        "rs256", "rs384", "rs512", "ps256", "ps384", "ps512", "sshed25519", "sshrsa", "secp")):
        return "classical"
    _fail(where, "must name a signature algorithm such as ml-dsa-65, ecdsa-p384 or rsa-3072, or unknown")


def _cipher(value: Any, where: str) -> str:
    if value is None:
        return UNKNOWN
    text = re.sub(r"[^a-z0-9]", "", str(value).lower())
    if text == UNKNOWN:
        return UNKNOWN
    if "aes256" in text:
        return "aes256"
    if "aes128" in text or "chacha20" in text or "aes192" in text:
        return "other"
    _fail(where, "must name a cipher such as aes-256-gcm, aes-128-gcm or chacha20-poly1305, or unknown")


def _str_map(value: Any, where: str) -> dict[str, str]:
    if value is None:
        return {}
    if not isinstance(value, dict) or len(value) > 100:
        _fail(where, "must be a mapping of up to 100 labels")
    return {str(k): str(v) for k, v in value.items()}


def _unique(ids: dict[str, Any], new: str, where: str) -> None:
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
    for i, r in enumerate(_rows(top, "workloads", MAX_WORKLOADS)):
        w = f"workloads[{i}]"
        o = _keys(r, w, {"id", "segment", "role", "credential_ttl_hours", "address", "k8s"})
        wid = _ident(o.get("id"), f"{w}.id")
        _unique(used, wid, f"{w}.id")
        seg = str(o.get("segment"))
        if seg not in segments:
            _fail(f"{w}.segment", "is not a declared segment")
        pod = None
        if o.get("k8s") is not None:
            k = _keys(o["k8s"], f"{w}.k8s", {"namespace", "labels", "namespace_labels", "ports"})
            ns = str(k.get("namespace") or "default")
            ports = _str_map(k.get("ports"), f"{w}.k8s.ports")
            if any(not _PORT.fullmatch(v) or not 0 < int(v) <= 65535 for v in ports.values()):
                _fail(f"{w}.k8s.ports", "must map names to port numbers")
            pod = netpol.Pod(ns, _str_map(k.get("labels"), f"{w}.k8s.labels"),
                             {**_str_map(k.get("namespace_labels"), f"{w}.k8s.namespace_labels"), netpol.NS_NAME_LABEL: ns},
                             {n: int(v) for n, v in ports.items()})
        workloads[wid] = used[wid] = Workload(
            wid, seg, _choice(o.get("role"), f"{w}.role", ROLES, "workload"),
            _number(o.get("credential_ttl_hours"), f"{w}.credential_ttl_hours", 0.01, 200_000),
            _net(o["address"], f"{w}.address") if o.get("address") is not None else None, pod)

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
        try:
            spans = fw_verify._parse_ports(port) if port is not None else None
        except ValueError:
            _fail(f"{w}.port", "must be a port, a list such as 80,443, a range such as 8000-8100, or any")
        transport = _choice(o.get("transport"), f"{w}.transport", TRANSPORTS)
        grade = _grade(o.get("kex"), f"{w}.kex")
        if transport == "none":
            if grade not in (UNKNOWN, "PLAINTEXT"):
                _fail(f"{w}.kex", "cannot be set when transport is none")
            grade = "PLAINTEXT"
        decrypted = _choice(o.get("decrypted_on_path"), f"{w}.decrypted_on_path", ("yes", "no", UNKNOWN), "no")
        if decrypted == "no" and o.get("onward_kex") is not None:
            _fail(f"{w}.onward_kex", "needs decrypted_on_path: yes")
        flows[fid] = used[fid] = Flow(
            fid, ends[0], ends[1], _choice(o.get("proto"), f"{w}.proto", ("tcp", "udp", "sctp", "any"), "tcp"),
            tuple(spans) if spans is not None else None, transport, grade,
            _choice(o.get("kex_evidence"), f"{w}.kex_evidence", ("probed", "configured", "declared"), "declared"),
            _choice(o.get("fallback"), f"{w}.fallback", ("none", "classical", "plaintext", UNKNOWN)),
            None if decrypted == "no" else _grade(o.get("onward_kex"), f"{w}.onward_kex"),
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
        exp = _date(o.get("expires"), f"{w}.expires")
        anchors[aid] = used[aid] = Anchor(aid, _sig(o.get("alg"), f"{w}.alg"), exp.year if exp else None)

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


def _net(value: Any, where: str) -> str:
    import ipaddress
    try:
        return str(ipaddress.ip_network(str(value), strict=False))
    except ValueError:
        _fail(where, "must be an IP address or network such as 192.0.2.0/24")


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

    def enforcing(self, segment: str, *, inside: bool = False) -> list[Pep]:
        return [p for p in self.d.peps.values() if segment in p.segments and p.mode == "enforce"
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
                if peps and all(p.mode == UNKNOWN for p in peps):
                    self.need(UNKNOWN, "SEG-02", s.id, "Is the enforcement point enforcing or only monitoring?")
                else:
                    self.facts["decided"] += 1
                    self.add("SEG-02", "critical" if high else "high", s.id,
                             "only monitored" if peps else "no enforcement point listed")
            else:
                self.facts["decided"] += 1
            if len(self.d.members[s.id]) > 1 and self.need(s.intra, "SEG-05", s.id, "Is traffic inside the segment denied by default?"):
                if s.intra == "allow":
                    self.add("SEG-05", "high" if high else "medium", s.id, "workloads can reach each other freely")
                elif not self.enforcing(s.id, inside=True):
                    self.add("SEG-05", "high" if high else "medium", s.id, "deny is stated, but nothing listed can enforce it inside the segment")
            roles = [self.role(m) for m in self.d.members[s.id]]
            if any(r in CONTROL_ROLES for r in roles) and "workload" in roles:
                self.add("SEG-07", "high", s.id)
        for p in self.d.peps.values():
            high = any(self.d.segments[x].tier in ("sensitive", "control") for x in p.segments)
            if self.need(p.mode, "SEG-03", p.id, "Is it enforcing or only monitoring?") and p.mode == "monitor":
                self.add("SEG-03", "medium", p.id)
            if self.need(p.on_failure, "SEG-04", p.id, "Does it fail open or closed?") and p.on_failure == "open":
                self.add("SEG-04", "high" if high else "medium", p.id)
            if self.need(p.logs, "SEG-10", p.id, "Does it log allow and deny decisions?") and p.logs == "no":
                self.add("SEG-10", "medium", p.id)

    # -- reachability
    def _checked_hop(self, a: str, b: str) -> bool:
        """True when every flow from a to b authenticates both ends and authorizes on identity."""
        hop = [f for f in self.d.flows.values() if a in self.members(f.src) and b in self.members(f.dst)]
        return bool(hop) and all(f.auth == "mutual" and f.authorize_on == "identity" for f in hop)

    def graph(self) -> dict[str, set[str]]:
        adj: dict[str, set[str]] = {}
        for f in self.d.flows.values():
            for a in self.members(f.src):
                adj.setdefault(a, set()).update(b for b in self.members(f.dst) if b != a)
        return adj

    @staticmethod
    def _paths(adj: dict[str, set[str]], start: str) -> dict[str, list[str]]:
        paths = {start: [start]}
        q = deque([start])
        while q:
            u = q.popleft()
            for v in sorted(adj.get(u, ())):
                if v not in paths:
                    paths[v] = [*paths[u], v]
                    q.append(v)
        return paths

    def nodes(self) -> list[str]:
        return [n for s in self.d.segments for n in (self.d.members[s] or [s])]

    def reachability(self) -> dict[str, Any]:
        adj = self.graph()
        nodes = self.nodes()
        blast = {}
        # Keep the worst route to each control node so one weak design does not print hundreds of paths.
        worst: dict[str, tuple[int, str, list[str]]] = {}
        for n in nodes:
            paths = self._paths(adj, n)
            blast[n] = {"direct": len(adj.get(n, ())), "reachable": len(paths) - 1}
            tier = self.segment_of(n).tier
            if tier not in ("untrusted", "user") or self.role(n) == "admin":
                continue
            for t, path in paths.items():
                if t == n or not self.is_control(t) or self.role(t) in REACHABLE_CONTROL_ROLES:
                    continue
                if len(path) == 2:
                    sev = "critical" if tier == "untrusted" else "high"
                else:
                    sev = "medium" if tier == "untrusted" and not self._checked_hop(path[-2], t) else "low"
                cand = (SEVERITY_RANK[sev], sev, path)
                if t not in worst or (cand[0], len(path), path) < (worst[t][0], len(worst[t][2]), worst[t][2]):
                    worst[t] = cand
        for t, (_, sev, path) in worst.items():
            hops = len(path) - 1
            self.add("SEG-08", sev, t, f"{' -> '.join(path[:8])}{' ...' if len(path) > 8 else ''} ({hops} hop{'s' if hops > 1 else ''}"
                     + (")" if hops == 1 else ", each hop would have to be compromised)"))
        flat = max(0, len(nodes) - 1)
        inner = [n for n in nodes if self.segment_of(n).tier != "untrusted"]
        avg = round(sum(blast[n]["reachable"] for n in inner) / len(inner), 1) if inner else 0.0
        return {"per_node": blast, "flat_network_reach": flat, "average_reach_through_flows": avg,
                "note": "reachable counts every workload an attacker could step to through listed flows, one compromise at a time"}

    def chokepoints(self) -> list[dict[str, Any]]:
        """Smallest set of flows whose control cuts every path from untrusted and user segments to protected ones."""
        nodes = self.nodes()
        src = [n for n in nodes if self.segment_of(n).tier in ("untrusted", "user")]
        dst = [n for n in nodes if n not in set(src) and (self.is_control(n) or self.segment_of(n).tier == "sensitive")]
        edges = [{"src": a, "dst": b, "pqc_grade": "UNVERIFIED" if f.grade == UNKNOWN else f.grade}
                 for f in self.d.flows.values() for a in self.members(f.src) for b in self.members(f.dst) if a != b]
        used = {e["src"] for e in edges} | {e["dst"] for e in edges}
        src, dst = [n for n in src if n in used], [n for n in dst if n in used]
        if not src or not dst or not edges or len(edges) > zt_graph.MAX_EDGES:
            return []
        try:
            cut = zt_graph.optimize_segmentation(edges, untrusted_sources=src, sensitive_targets=dst)
        except zt_graph.TopologyError:
            return []
        seen: dict[tuple[str, str], None] = dict.fromkeys((e["src"], e["dst"]) for e in cut["optimal_pep_placements"])
        return [{"src": a, "dst": b} for a, b in seen][:MAX_TARGETS_SHOWN]

    # -- flows
    def flows(self) -> None:
        strongest = max((zt_graph.PQC_LEVEL[f.grade] for f in self.d.flows.values()
                         if f.grade != UNKNOWN and self._carries_keys(f) == "no"), default=0)
        for f in self.d.flows.values():
            a, b = self.segment_of(f.src), self.segment_of(f.dst)
            guarded = b.tier in ("sensitive", "control") or a.tier in ("sensitive", "control")
            wide = [w for w, on in (("any port", f.ports is None or f.ports == ((0, 65535),)), ("any protocol", f.proto == "any"),
                                    ("whole source segment", len(self.members(f.src)) > 1),
                                    ("whole destination segment", len(self.members(f.dst)) > 1)) if on]
            if wide:
                self.add("SEG-06", "high" if guarded and ("any port" in wide or "any protocol" in wide) else "medium", f.id, ", ".join(wide))
            if not f.documented:
                self.add("SEG-11", "low", f.id)
            self._identity(f, a, guarded)
            self._crypto(f, guarded, strongest)
        for w in self.d.workloads.values():
            if self.segment_of(w.id).tier in ("untrusted", "user"):
                continue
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
        return UNKNOWN if any(e <= KEY_ROLES for e in ends) else "no"

    def _identity(self, f: Flow, a: Segment, guarded: bool) -> None:
        public = a.tier == "untrusted"  # anonymous clients cannot be asked for a workload identity
        if self.need(f.auth, "ID-01", f.id, "Do both ends authenticate (mutual), only the server, or neither?"):
            if f.auth == "none" or (f.auth == "server" and not public):
                self.add("ID-01", "high" if guarded or f.auth == "none" else "medium", f.id,
                         "no authentication" if f.auth == "none" else "only the server proves who it is")
        if not public and self.need(f.authorize_on, "SEG-09", f.id, "Is access decided on identity or on network location?"):
            if f.authorize_on != "identity":
                self.add("SEG-09", "high" if guarded or f.authorize_on == "none" else "medium", f.id,
                         "no authorization" if f.authorize_on == "none" else "")
        if f.auth in ("mutual", "server") and f.transport != "none":
            if self.need(f.auth_sig, "PQC-05", f.id, "Which signature algorithm proves identity?"):
                if f.auth_sig == "classical":
                    self.add("PQC-05", "medium" if self.profile == "S" else "low", f.id)
                elif f.auth_sig == "pq" and self.profile == "S":
                    self.add("PQC-05", "medium", f.id, "post-quantum, but profile S requires ML-DSA-87")

    def _outlives(self, f: Flow) -> bool:
        return f.shelf_life_years is not None and self.today.year + f.shelf_life_years >= self.horizon

    def _judge(self, f: Flow, grade: str, guarded: bool) -> tuple[str, str] | None:
        """Severity and note when ``grade`` is below the floor for this flow; None when it meets it."""
        floor, name, exc_id, exc_level = self.floor(f.transport)
        level = zt_graph.PQC_LEVEL[grade]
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
        if f.transport == UNKNOWN and f.grade == UNKNOWN:
            self.need(UNKNOWN, "PQC-01", f.id, "How is it protected (tls, ssh, ipsec, wireguard, none) and with which key exchange?")
            return
        if not self.need(f.grade, "PQC-01", f.id, "Which key exchange group is negotiated?"):
            return
        level = zt_graph.PQC_LEVEL[f.grade]
        bad = self._judge(f, f.grade, guarded)
        if level < strongest:
            keys = self._carries_keys(f)
            if self.need(keys, "PQC-07", f.id, "Does a private key or shared secret cross this flow, or only a signing request?") and keys == "yes":
                self.add("PQC-07", "high", f.id, f"{f.grade} here, up to {zt_graph.PQC_FROM_LEVEL[strongest]} elsewhere")
        if bad:
            self.add("PQC-01", bad[0], f.id, bad[1])
        elif f.evidence != "probed":
            self.add("PQC-08", "info", f.id, "", "unproven")
        if f.grade == "CPSK" and self.need(f.psk_delivery, "PQC-04", f.id, "How was the pre-shared key delivered?"):
            if f.psk_delivery == "classical":
                self.add("PQC-04", "high", f.id)
        if level >= 3 and self.need(f.fallback, "PQC-02", f.id, "Will it accept a classical exchange if the peer does not offer post-quantum?"):
            if f.fallback != "none":
                self.add("PQC-02", "critical" if f.fallback == "plaintext" and guarded else "high", f.id, f"{f.fallback} accepted")
        if f.onward is not None and self.need(f.onward, "PQC-03", f.id, "What protects the leg after decryption?"):
            onward = self._judge(f, f.onward, guarded)
            if onward and zt_graph.PQC_LEVEL[f.onward] < level:
                self.add("PQC-03", onward[0], f.id, onward[1])
        if self.profile == "S" and f.grade != "PLAINTEXT" and self.need(f.cipher, "PQC-09", f.id, "Which bulk cipher is used?"):
            if f.cipher != "aes256":
                self.add("PQC-09", "medium", f.id)

    # -- anchors and operations
    def anchors_and_operations(self) -> None:
        if not self.d.anchors:
            self.need(None, "PQC-06", "design", "Which root keys or certificate authorities issue workload identities?")
        for a in self.d.anchors.values():
            if not self.need(a.alg, "PQC-06", a.id, "Which algorithm does it sign with?") or a.alg != "classical":
                continue
            if self.need(a.expires_year, "PQC-06", a.id, "When does it expire?"):
                year = a.expires_year or 0
                strict = self.profile == "S"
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
        if not pods:
            self.need(None, "POL-07", "design", "No workload has a k8s block, so the policies could not be matched to the design.")
            return {"policies": len(pols), "skipped": skipped, "pairs_compared": 0}
        if len(pods) ** 2 > MAX_POLICY_PAIRS:
            raise DesignError("too many Kubernetes workloads to compare in one review; split the design by namespace")
        for idx, way in netpol.broad_ip_blocks(pols):
            self.add("POL-06", "medium", f"policy-{idx}", way.lower())
        open_in: set[str] = set()
        for wid, pod in pods.items():
            missing = [d.lower() for d in ("Ingress", "Egress") if not netpol.selecting(pols, pod, d)]
            if missing:
                self.add("POL-03", "high" if "ingress" in missing else "medium", wid, f"no {' or '.join(missing)} policy selects it")
            if "ingress" in missing:
                open_in.add(wid)
        wanted: dict[tuple[str, str], netpol.PortSpace] = {}
        flow_ids: dict[tuple[str, str], list[tuple[str, netpol.PortSpace]]] = {}
        expanded = 0
        for f in self.d.flows.values():
            expanded += len(self.members(f.src)) * len(self.members(f.dst))
            if expanded > MAX_EXPANDED_FLOWS:
                raise DesignError("whole-segment flows expand to too many workload pairs; name the workloads or split the design")
            spans = list(f.ports) if f.ports is not None else [(0, 65535)]
            space = {p: spans for p in (netpol.PROTOS if f.proto == "any" else (f.proto.upper(),))}
            for a in self.members(f.src):
                for b in self.members(f.dst):
                    if a in pods and b in pods and a != b:
                        have = wanted.setdefault((a, b), {})
                        for p, iv in space.items():
                            have[p] = [*have.get(p, []), *iv]
                        flow_ids.setdefault((a, b), []).append((f.id, space))
        pairs = 0
        for a, pa in pods.items():
            for b, pb in pods.items():
                if a == b:
                    continue
                pairs += 1
                got, undetermined, _, _ = netpol.allowed(pols, pa, pb)
                if undetermined:
                    self.need(None, "POL-07", b, "A policy uses a named port this workload does not define (k8s.ports).")
                extra = netpol.subtract(got, wanted.get((a, b), {}))
                if extra and b not in open_in:  # an unisolated destination is already POL-03
                    self.add("POL-01", "high", b, f"from {a}: {netpol.describe(extra)}")
                for fid, space in flow_ids.get((a, b), []):
                    if not undetermined and netpol.subtract(space, got):
                        self.add("POL-02", "medium", fid)
        return {"policies": len(pols), "skipped": skipped, "pairs_compared": pairs}

    def firewall(self) -> dict[str, Any] | None:
        rules = self.d.firewall_rules
        if rules is None:
            return None
        if any(not isinstance(r, dict) for r in rules):
            raise DesignError("firewall_rules must be a list of mappings")
        numbered = [{**r, "id": f"rule-{i}"} for i, r in enumerate(rules, 1)]  # report positions, not names
        register: list[dict[str, Any]] = []
        origin: list[str] = []
        inside = 0
        for f in self.d.flows.values():
            if self.segment_of(f.src).id == self.segment_of(f.dst).id:
                inside += 1  # a zone firewall never sees traffic that stays inside one segment
                continue
            srcs, dsts = self._addresses(f.src), self._addresses(f.dst)
            if not srcs or not dsts:
                self.need(None, "POL-07", f.id, "Add an address or cidrs to both ends so the firewall rules can be checked.")
                continue
            port = "any" if f.ports is None else ",".join(f"{a}-{b}" for a, b in f.ports)
            for s in srcs:
                for d in dsts:
                    register.append({"src": s, "dst": d, "proto": f.proto, "port": port})
                    origin.append(f.id)
        if len(register) > fw_verify.MAX_FLOWS:
            raise DesignError("too many address pairs for one firewall check; split the design by segment")
        try:
            res = fw_verify.verify_firewall_rules(numbered, authorized_flows=register)
        except fw_verify.FirewallVerifyError:
            raise DesignError("firewall_rules could not be read; each needs action, src, dst, proto and port") from None
        for x in res["findings"]:
            kind, rid = x["kind"], str(x["rule_id"])
            if kind.startswith("unauthorized_exposure"):
                self.add("POL-01", "high", rid, "wider than the listed flows")
            elif kind == "missing_explicit_default_deny":
                self.add("POL-04", "medium", "design")
            elif kind in ("any_any_allow", "admin_plane_exposure", "shadowed_contradiction", "broad_any_protocol_allow"):
                self.add("POL-05", x["severity"], rid, kind.replace("_", " "))
            elif kind == "verification_budget_exceeded":
                self.need(None, "POL-07", "design", "The rule set was too large for an exact answer. Split it by zone.")
        for chk in res["flow_register_checks"]:
            if not chk["compliant"]:
                self.add("POL-02", "medium", origin[chk["flow_index"] - 1], str(chk["verdict"]).replace("_", " "))
        return {"rules": res["rules_checked"], "proof_exact": res["proof_exact"], "address_pairs": len(register),
                "flows_inside_a_segment_not_checked": inside}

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


def _group(hits: list[_Hit]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    grouped: dict[tuple[str, str, str], list[_Hit]] = {}
    for h in hits:
        grouped.setdefault((h.rule, h.severity, h.status), []).append(h)
    for (rule, sev, status), rows in grouped.items():
        title, why, fix, src = RULES[rule]
        uniq = list({(r.target, r.note): r for r in rows}.values())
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
    graded = [f for f in d.flows.values() if f.grade != UNKNOWN]
    ok = [f for f in graded if zt_graph.PQC_LEVEL[f.grade] >= r.floor(f.transport)[0]]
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
        "questions": [{"target": h.target, "rule": h.rule, "question": h.note} for h in r.hits if h.status == UNKNOWN][:200],
        "order_of_work": _order(findings),
        "reach": reach, "chokepoints": r.chokepoints(),
        "policy_check": {"kubernetes": k8s, "firewall": fw},
        "sources": [{"id": f["id"], "source": f["source"], "checked": f["checked"], "status": f["status"]}
                    for f in standards.FACTS if f["id"] in cited],
        "ids_are_aliases": alias_ids,
        "limits": [
            "Reviews what the design says. It does not discover workloads, scan a network or read a live cluster.",
            "A finding-free result means these rules found nothing. It is not a compliance or certification statement.",
            f"The horizon year ({horizon_year}) is an assumption about when recorded classical traffic becomes readable. Nobody knows the real date.",
            "Kubernetes checks cover networking.k8s.io/v1 NetworkPolicy only, for the workloads listed in the design.",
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
    if res["order_of_work"]:
        lines += ["", "## Order of work", ""]
        lines += [f"{i}. {s['step']}: {', '.join(s['rules'])}" for i, s in enumerate(res["order_of_work"], 1)]
    if res["chokepoints"]:
        lines += ["", "## Fewest flows to control first", "",
                  "Controlling these flows cuts every listed path from untrusted and user segments to protected ones.", ""]
        lines += [f"- `{c['src']}` to `{c['dst']}`" for c in res["chokepoints"]]
    lines += ["", "## Limits", ""] + [f"- {x}" for x in res["limits"]]
    lines += ["", "## Sources", ""] + [f"- {s['id']}: {s['source']} (checked {s['checked']})" for s in res["sources"]]
    return "\n".join(lines) + "\n"
