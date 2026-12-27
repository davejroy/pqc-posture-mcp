# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Static checks of crypto configuration snippets against the reference profile.

Pure parsing: nothing is executed or fetched. Inputs should have secret values
redacted (replace keys with <redacted>). If secrets are detected they are never
echoed back; the result only says that they were present.

Line-start patterns use ``[ \\t]*``, never ``\\s*``: under MULTILINE the whitespace
class also matches newlines, which made a search quadratic in the number of blank
lines (32,000 newlines blocked the event loop for ~17 s). See pqc_mcp_common.secrets.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from typing import Any

import yaml

from pqc_mcp_common.secrets import contains_secret
from pqc_posture_mcp.gap import build_gap
from pqc_posture_mcp.standards import legend_for

KINDS = ("openssl", "traefik", "postgres", "sshd", "swanctl", "wireguard")

CLASSICAL_TLS = {"x25519", "x448", "secp256r1", "prime256v1", "secp384r1", "secp521r1",
                 "p-256", "p-384", "p-521", "ffdhe2048", "ffdhe3072", "ffdhe4096",
                 "ffdhe6144", "ffdhe8192", "curvep256", "curvep384", "curvep521"}
PQ_TLS_GRADE = {"mlkem1024": "S", "secp384r1mlkem1024": "H1024",
                "x25519mlkem768": "H768", "secp256r1mlkem768": "H768",
                "mlkem768": "P768", "mlkem512": "P512"}
# UNVERIFIED (PQ advertised, not confirmed) ranks with FAIL: no verdict, fail-closed in every gate.
GRADE_RANK = {"S": 0, "H1024": 1, "H768": 2, "P768": 3, "HX": 4, "P512": 5, "CPSK": 6, "C": 7, "FAIL": 8, "UNVERIFIED": 8}


@dataclass
class Finding:
    rule: str
    severity: str  # high | medium | low | info
    message: str
    fix: str = ""


def _secrets_present(text: str) -> bool:
    return contains_secret(text)


def _best(grades: list[str]) -> str:
    return min(grades, key=lambda g: GRADE_RANK[g]) if grades else "FAIL"


def _tls_groups(groups: list[str], role: str, profile: str, where: str,
                findings: list[Finding], first_required: bool = True) -> str:
    norm = [g.strip().lower().lstrip("?*") for g in groups if g.strip()]
    pq = [PQ_TLS_GRADE[g] for g in norm if g in PQ_TLS_GRADE]
    classical = [g for g in norm if g in CLASSICAL_TLS]
    grade = _best(pq) if pq else ("C" if classical else "FAIL")
    if profile == "S":
        if role == "m2m":
            if "mlkem1024" not in norm:
                findings.append(Finding("TLS-S-01", "high", f"{where}: MLKEM1024 is not offered (strict machine-to-machine requires pure ML-KEM-1024)",
                                        "Put MLKEM1024 first, SecP384r1MLKEM1024 second"))
            elif first_required and norm[0] != "mlkem1024":
                findings.append(Finding("TLS-S-02", "medium", f"{where}: MLKEM1024 is present but not first", "List MLKEM1024 first"))
            if any(g in ("x25519mlkem768", "secp256r1mlkem768", "mlkem768") for g in norm):
                findings.append(Finding("TLS-S-03", "medium", f"{where}: a 768-level group is enabled on a machine-to-machine endpoint", "Remove it, or record exception E-09 if browsers must connect"))
        else:
            if not any(g in ("mlkem1024", "secp384r1mlkem1024") for g in norm):
                findings.append(Finding("TLS-S-04", "medium", f"{where}: no 1024-level group for a human-facing UI", "Add SecP384r1MLKEM1024 before X25519MLKEM768"))
        if classical:
            findings.append(Finding("TLS-S-05", "high", f"{where}: classical-only groups enabled ({', '.join(classical)}): downgrade path for HNDL",
                                    "Remove classical groups; clients that need them get a recorded exception"))
    else:
        if not pq:
            findings.append(Finding("TLS-T-01", "high", f"{where}: no post-quantum group enabled", "Add X25519MLKEM768 (or stronger)"))
    if "mlkem512" in norm:
        findings.append(Finding("TLS-ALL-01", "high", f"{where}: MLKEM512 (category 1) is below the reference profile", "Remove MLKEM512"))
    return grade


def lint_openssl(text: str, role: str, profile: str) -> tuple[str, list[Finding]]:
    f: list[Finding] = []
    m = re.search(r"(?im)^[ \t]*Groups[ \t]*=[ \t]*([^\n]+)", text)
    raw = m.group(1) if m else text.strip()
    groups = re.split(r"[:/,\s]+", raw)
    grade = _tls_groups(groups, role, profile, "openssl Groups", f)
    mp = re.search(r"(?im)^[ \t]*MinProtocol[ \t]*=[ \t]*(\S+)", text)
    if not mp or mp.group(1).lower() not in ("tlsv1.3",):
        f.append(Finding("TLS-ALL-02", "high" if profile == "S" else "medium",
                         "MinProtocol is not TLSv1.3", "Set MinProtocol = TLSv1.3 in [system_default_sect]"))
    if m is None:
        f.append(Finding("OPENSSL-01", "info", "No 'Groups =' line found; treated the input as a bare group list",
                         "OpenSSL's default list omits the 1024 groups: set Groups explicitly on clients and servers"))
    return grade, f


def lint_traefik(text: str, role: str, profile: str) -> tuple[str, list[Finding]]:
    f: list[Finding] = []
    try:
        doc = yaml.safe_load(text) or {}
    except yaml.YAMLError as exc:
        return "FAIL", [Finding("TRAEFIK-00", "high", f"YAML parse error: {exc.__class__.__name__}", "Paste the dynamic config tls: section")]
    options = ((doc.get("tls") or {}).get("options") or {}) if isinstance(doc, dict) else {}
    if not options:
        return "FAIL", [Finding("TRAEFIK-01", "high", "No tls.options found; Traefik uses Go defaults (X25519MLKEM768 at best on Go 1.24+)",
                                "Add tls.options.m2m and tls.options.ui (see deploy/traefik/pqc-mcp.yml for an example)")]
    grades = []
    for name, opt in options.items():
        opt = opt or {}
        curves = opt.get("curvePreferences") or []
        r = "ui" if name.lower() in ("ui", "browser", "web") else role
        if not curves:
            f.append(Finding("TRAEFIK-02", "high", f"tls option '{name}': no curvePreferences (Go defaults apply)", "Set curvePreferences explicitly"))
            grades.append("H768")
        else:
            grades.append(_tls_groups([str(c) for c in curves], r, profile, f"tls option '{name}'", f, first_required=False))
            if r == "m2m" and profile == "S" and "MLKEM1024" not in [str(c) for c in curves]:
                f.append(Finding("TRAEFIK-03", "info", f"tls option '{name}': Traefik v3.7 has no MLKEM1024 name yet, so H1024 is its ceiling",
                                 "Record exception or front with an OpenSSL 3.5 proxy for grade S"))
        if str(opt.get("minVersion", "")) != "VersionTLS13":
            f.append(Finding("TLS-ALL-02", "high" if profile == "S" else "medium", f"tls option '{name}': minVersion is not VersionTLS13", "minVersion: VersionTLS13"))
    return _best(grades), f


def lint_postgres(text: str, role: str, profile: str) -> tuple[str, list[Finding]]:
    f: list[Finding] = []
    def val(key: str) -> str | None:
        m = re.search(rf"(?im)^[ \t]*{key}[ \t]*=[ \t]*'?([^'#\n]+)'?", text)
        return m.group(1).strip() if m else None
    if (val("ssl") or "off").lower() not in ("on", "true", "1"):
        f.append(Finding("PG-01", "high", "ssl is not on", "ssl = on"))
    groups = val("ssl_groups") or val("ssl_ecdh_curve")
    if not groups:
        f.append(Finding("PG-02", "high", "ssl_groups not set: PostgreSQL 18 default X25519:prime256v1 has no PQ",
                         "ssl_groups = 'MLKEM1024:SecP384r1MLKEM1024'"))
        grade = "C"
    else:
        grade = _tls_groups(groups.split(":"), role, profile, "ssl_groups", f)
    if (val("ssl_min_protocol_version") or "").lower() != "tlsv1.3":
        f.append(Finding("TLS-ALL-02", "high" if profile == "S" else "medium", "ssl_min_protocol_version is not TLSv1.3", "ssl_min_protocol_version = 'TLSv1.3'"))
    return grade, f


_OPENSSH10_DEFAULT_KEX = [
    "mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com",
    "curve25519-sha256", "curve25519-sha256@libssh.org",
    "ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521",
]
# Names outside the default that a + or ^ wildcard can still select (OpenSSH matches against all it supports).
_OPENSSH_OTHER_KEX = [
    "diffie-hellman-group-exchange-sha256", "diffie-hellman-group16-sha512", "diffie-hellman-group18-sha512",
    "diffie-hellman-group14-sha256", "diffie-hellman-group14-sha1", "diffie-hellman-group1-sha1",
    "diffie-hellman-group-exchange-sha1",
]


def lint_sshd(text: str, role: str, profile: str) -> tuple[str, list[Finding]]:
    from pqc_posture_mcp.ssh_probe import grade_kex
    f: list[Finding] = []
    def lst(key: str) -> list[str] | None:
        m = re.search(rf"(?im)^[ \t]*{key}[ \t]+(\S+)", text)
        return [x for x in m.group(1).split(",") if x] if m else None
    kex = lst("KexAlgorithms")
    if kex and kex[0][:1] in "+-^":
        # +, - and ^ change the built-in default instead of replacing it. Resolve them against the
        # OpenSSH 10.x default, the same assumption the unset case makes, so a line that only adds
        # or removes a classical name keeps the ML-KEM hybrid the server still offers.
        from fnmatch import fnmatchcase
        op, names = kex[0][0], [kex[0][1:], *kex[1:]]
        names = [n for n in names if n]
        if op in "+^" and any(c in n for n in names for c in "*?"):
            # sshd only takes wildcards with '-'. With '+' or '^' it rejects the line and does not start.
            f.append(Finding("SSH-01", "high", f"KexAlgorithms uses a wildcard with '{op}': sshd only accepts wildcards with '-' and would refuse this config",
                             "KexAlgorithms mlkem768x25519-sha256"))
            return "FAIL", f
        def expand(pats: list[str]) -> list[str]:
            # Only reached for '-' wildcards or plain names; a plain name is kept even if it is not known.
            out: list[str] = []
            for n in pats:
                hits = [k for k in _OPENSSH10_DEFAULT_KEX + _OPENSSH_OTHER_KEX if fnmatchcase(k, n)] if any(c in n for c in "*?") else [n]
                out += [h for h in hits if h not in out]
            return out
        if op == "+":
            kex = _OPENSSH10_DEFAULT_KEX + [n for n in expand(names) if n not in _OPENSSH10_DEFAULT_KEX]
        elif op == "^":
            front = expand(names)
            kex = front + [k for k in _OPENSSH10_DEFAULT_KEX if k not in front]
        else:
            kex = [k for k in _OPENSSH10_DEFAULT_KEX if not any(fnmatchcase(k, n) for n in names)]
        f.append(Finding("SSH-01", "medium", f"KexAlgorithms uses '{op}' to change the OpenSSH default: graded against the 10.x default, older OpenSSH differs",
                         "KexAlgorithms mlkem768x25519-sha256"))
    if kex == []:
        f.append(Finding("SSH-01", "high", "KexAlgorithms resolves to an empty list: sshd would have no usable KEX",
                         "KexAlgorithms mlkem768x25519-sha256"))
        return "FAIL", f
    if kex is None:
        f.append(Finding("SSH-01", "medium", "KexAlgorithms not set: the OpenSSH default applies (10.x: mlkem768x25519 first, classical fallbacks allowed)",
                         "KexAlgorithms mlkem768x25519-sha256"))
        grade = "H768"
    else:
        grade, _ = grade_kex(kex)
        classical = [k for k in kex if k.startswith(("curve25519", "ecdh-", "diffie-hellman"))]
        if classical and profile == "S":
            f.append(Finding("SSH-02", "high", f"classical KEX enabled ({', '.join(classical)})", "Remove classical KEX; SSH only inside the IPsec core"))
        if grade == "C" and profile != "S":
            f.append(Finding("SSH-07", "high", "no post-quantum KEX enabled", "Add mlkem768x25519-sha256 first in KexAlgorithms (OpenSSH 9.9+)"))
        if grade == "HX":
            f.append(Finding("SSH-03", "medium", "only sntrup761 hybrid (not NIST)", "Prefer mlkem768x25519-sha256 (OpenSSH 9.9+)"))
        if grade in ("H768", "HX") and profile == "S":
            f.append(Finding("SSH-04", "info", "SSH cannot reach ML-KEM-1024 with OpenSSH 10.6", "Exception E-04: keep SSH inside the ML-KEM-1024 IPsec core"))
    ciphers = lst("Ciphers")
    if profile == "S" and (ciphers is None or any(c != "aes256-gcm@openssh.com" for c in ciphers)):
        f.append(Finding("SSH-05", "medium", "Ciphers is not restricted to aes256-gcm@openssh.com", "Ciphers aes256-gcm@openssh.com"))
    hk = lst("HostKeyAlgorithms")
    if not hk or not any(h.startswith("ssh-mldsa") for h in hk):
        f.append(Finding("SSH-06", "low", "no ML-DSA host key algorithm", "OpenSSH 10.6+: HostKeyAlgorithms ssh-mldsa44-ed25519,ssh-ed25519"))
    return grade, f


_PROPOSAL = re.compile(r"(?im)^[ \t]*(proposals|esp_proposals)[ \t]*=[ \t]*([^\n]+)")


def lint_swanctl(text: str, role: str, profile: str) -> tuple[str, list[Finding]]:
    f: list[Finding] = []
    props = _PROPOSAL.findall(text)
    if not props:
        return "FAIL", [Finding("IPSEC-00", "high", "no proposals / esp_proposals lines found", "Paste the connections { } block")]
    grades = []
    for key, value in props:
        for prop in [p.strip() for p in value.split(",") if p.strip()]:
            toks = prop.lower().split("-")
            has_mlkem1024 = any(t.endswith("mlkem1024") for t in toks)
            weak = [t for t in toks if t.startswith(("modp", "x25519", "curve25519", "aes128", "sha1", "md5", "3des", "prfsha1", "prfsha256"))]
            if has_mlkem1024:
                # The reference IPsec form (ecp384 + ke1_mlkem1024 + PPK) is the strict target.
                grades.append("S" if ("ecp384" in toks or "ecp521" in toks) else "H1024")
            elif any("mlkem" in t for t in toks):
                grades.append("H768")
                f.append(Finding("IPSEC-01", "high", f"{key}: '{prop}' uses ML-KEM below 1024", "Use ke1_mlkem1024"))
            else:
                grades.append("C")
                f.append(Finding("IPSEC-02", "high", f"{key}: '{prop}' has no ML-KEM additional key exchange", "Add -ke1_mlkem1024 (strongSwan 6.x, RFC 9370)"))
            if "aes256gcm16" not in toks:
                f.append(Finding("IPSEC-03", "medium", f"{key}: '{prop}' is not AES-256-GCM", "Use aes256gcm16"))
            if key == "proposals" and "prfsha384" not in toks and "prfsha512" not in toks:
                f.append(Finding("IPSEC-04", "medium", f"proposals: '{prop}' PRF is not SHA-384/512", "Use prfsha384"))
            if "ecp384" not in toks and "ecp521" not in toks:
                f.append(Finding("IPSEC-05", "low", f"{key}: '{prop}' first exchange is not ECP-384 (CNSA 2.0 IPsec profile shape)", "Use ecp384 as the first key exchange"))
            if weak:
                f.append(Finding("IPSEC-06", "high", f"{key}: weak or non-CNSA transforms {weak}", "Remove them"))
    if not re.search(r"(?im)^[ \t]*ppk_required[ \t]*=[ \t]*yes", text):
        f.append(Finding("IPSEC-07", "high" if profile == "S" else "low", "ppk_required = yes is missing (RFC 8784 PPK, second hard problem)", "Add ppk_id and ppk_required = yes"))
    if re.search(r"(?im)^[ \t]*version[ \t]*=[ \t]*1\b", text):
        f.append(Finding("IPSEC-08", "high", "IKEv1 configured", "version = 2"))
    if not re.search(r"(?im)^[ \t]*fragmentation[ \t]*=[ \t]*(yes|force)", text):
        f.append(Finding("IPSEC-09", "medium", "IKE fragmentation not enabled (ML-KEM-1024 payloads are large)", "fragmentation = yes"))
    if re.search(r"(?im)^[ \t]*auth[ \t]*=[ \t]*psk\b", text):
        f.append(Finding("IPSEC-10", "info", "PSK authentication: symmetric and quantum-resistant, but not the CNSA 2.0 IPsec profile shape", "Prefer ECDSA P-384 certs now, ML-DSA-87 later (E-13)"))
    return _best(grades), f


def lint_wireguard(text: str, role: str, profile: str) -> tuple[str, list[Finding]]:
    f: list[Finding] = []
    peers = re.split(r"(?im)^[ \t]*\[Peer\][ \t\r]*$", text)[1:]
    if not peers:
        return "FAIL", [Finding("WG-00", "high", "no [Peer] sections found", "Paste the full config with keys redacted")]
    missing = [i + 1 for i, p in enumerate(peers) if not re.search(r"(?im)^[ \t]*PresharedKey[ \t]*=", p)]
    if missing:
        f.append(Finding("WG-01", "high", f"peer(s) {missing} have no PresharedKey: classical-only key exchange (HNDL)", "wg genpsk per peer; store it in your secrets manager; add PresharedKey on both ends"))
    for i, p in enumerate(peers, 1):
        if re.search(r"(?im)^[ \t]*Endpoint[ \t]*=", p) and re.search(r"(?im)^[ \t]*AllowedIPs[ \t]*=.*0\.0\.0\.0/0", p) and role == "site":
            f.append(Finding("WG-02", "high", f"peer {i}: 0.0.0.0/0 on a site-to-site link", "Restrict AllowedIPs"))
    if profile == "S":
        f.append(Finding("WG-03", "info", "WireGuard is fixed to Curve25519/ChaCha20/BLAKE2s and cannot meet CNSA 2.0",
                         "Site links move to IPsec ML-KEM-1024 + PPK; road-warrior clients stay exception E-01 with a PSK"))
    return ("C" if missing else "CPSK"), f


LINTERS = {"openssl": lint_openssl, "traefik": lint_traefik, "postgres": lint_postgres,
           "sshd": lint_sshd, "swanctl": lint_swanctl, "wireguard": lint_wireguard}


def lint_config(kind: str, text: str, profile: str = "S", role: str = "m2m") -> dict:
    if kind not in LINTERS:
        raise ValueError(f"unknown kind '{kind}'; use one of {', '.join(KINDS)}")
    secrets = _secrets_present(text)
    grade, findings = LINTERS[kind](text, role, profile)
    if secrets:
        findings.insert(0, Finding("SECRET-00", "high", "Secret material was present in the input (values not echoed)",
                                   "Redact keys before linting. If this text passed through a cloud model, rotate those secrets"))
    failed = any(x.severity == "high" for x in findings)
    result: dict[str, Any] = {
        "kind": kind, "profile": profile, "role": role, "grade": grade,
        "verdict": "fail" if failed else "pass",
        "secrets_detected": secrets,
        "legend": legend_for([grade]),
        "findings": [asdict(x) for x in findings],
    }
    result["gap"] = build_gap(result)
    return result
