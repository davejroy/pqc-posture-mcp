# Copyright 2026 Tyrvant Technologies LLC / The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Structured parsers for YAML, JSON, TOML, Terraform/HCL, Dockerfiles, proxies, dotenv, PEM, and manifests.

Uses Python stdlib (`json`, `tomllib`, `re`) plus guarded `yaml.safe_load_all` and `certs.inspect_pem`
with strict document/node/alias bounds to prevent DoS/YAML bombs on untrusted inputs.

Scholarly & Standards References (see docs/MATHEMATICAL-FOUNDATIONS.md Sec. 0 & 9):
  - Deterministic structured-tree traversal over YAML/JSON/TOML/HCL/Docker/proxy/PEM configs
    aligns with OMB M-26-15 App. A Sec. 5 (externalized crypto configuration) & Sec. 6 (SAST/CBOM).
  - TLS/IKE/SSH/X.509 checks enforce NIST SP 800-52r2 (DOI:10.6028/NIST.SP.800-52r2),
    RFC 10024 (hybrid TLS), RFC 10042 (hybrid SSH), RFC 9370 (IKEv2 ADDKE), RFC 9881/9909/9935,
    and NSA CNSA 2.0.
"""

from __future__ import annotations

import base64
import json
import re
import tomllib
from pathlib import Path
from typing import Any

from pqc_mcp_common.secrets import contains_secret
from pqc_posture_mcp.codescan_rules import (
    _CBC,
    _JWT_NONE,
    _QV,
    _TLS_12,
    _TLS_NOVERIFY,
    _TLS_OLD,
    _WEAK,
    detect_line_secret,
    effective_severity,
    is_placeholder_value,
    is_rule_suppressed,
    make_finding,
    parse_inline_suppression,
    strip_comments_for_lang,
)

MAX_YAML_DOCS = 32
MAX_STRUCT_NODES = 5000

_LEGACY_TLS_VAL_RE = re.compile(r"(?i)\b(sslv?[23]|tls(?:v|_)?1(?:[._]?[01]\b|(?![._]?\d))|versiontls1[01]\b)")
_TLS12_VAL_RE = re.compile(r"(?i)\b(tls(?:v|_)?1[._]?2|versiontls12)\b")
_TLS13_VAL_RE = re.compile(r"(?i)\b(tls(?:v|_)?1[._]?3|versiontls13)\b")
_WEAK_CIPHER_VAL_RE = re.compile(r"(?i)\b(rc4|3des|des-ede3|des_ede3|des-cbc|md5|null|anull|enull|export|aes[-_]\d+[-_]ecb|cbc[-_]sha1?\b|tls_rsa_with_)")
_CLASSICAL_CURVE_RE = re.compile(r"(?i)\b(x25519|x448|secp256r1|prime256v1|secp384r1|secp521r1|p-?256|p-?384|p-?521|ffdhe\d+)\b")
_PQ_GROUP_RE = re.compile(r"(?i)\b(secp384r1mlkem1024|x25519mlkem768|secp256r1mlkem768|ml-?kem-?(?:512|768|1024))\b")
_KMS_CLASSICAL_RE = re.compile(r"(?i)\b(rsa_?(?:1024|2048|3072|4096)|ecc_?nist_?p(?:256|384|521)|ecc_?secg_?p256k1)\b")
_KMS_PQC_RE = re.compile(r"(?i)\b(ml_?dsa_?(?:44|65|87)|ml_?kem_?(?:512|768|1024))\b")
_JWT_CLASSICAL_RE = re.compile(r"\b(RS|PS|ES)(256|384|512)\b|\bEdDSA\b")
_OPENSSL30_IMAGE_RE = re.compile(r"(?i)^(?:docker\.io/|library/)?(ubuntu:(?:20\.04|22\.04|24\.04|focal|jammy|noble)|debian:(?:11|12|bullseye|bookworm)|python:3\.\d+-(?:slim-)?(?:bullseye|bookworm)|alpine:3\.(?:1[0-9]|20))\b")
_GHA_PIN_RE = re.compile(r"@[0-9a-f]{40}$")
_TF_LEGACY_POLICY_RE = re.compile(r"(?i)(?:TLS-1-[01]|TLS1_0|TLS1_1|SSLv3|2016-08|ELBSecurityPolicy-2015|TLS_1_0|TLS_1_1)")
_TF_TLS12_POLICY_RE = re.compile(r"(?i)(?:TLS-1-2|TLS1_2|TLS_1_2)")
_SSH_DIRECTIVE_RE = re.compile(
    r"(?i)^(kexalgorithms|hostkeyalgorithms|pubkeyacceptedalgorithms|pubkeyacceptedkeytypes|hostbasedacceptedalgorithms|"
    r"casignaturealgorithms|hostkey|macs|ciphers)(?:\s*=\s*|\s+)(\S.*)$"
)
_SSH_PQ_KEX_RE = re.compile(r"^(?:mlkem768x25519-sha256|mlkem1024nistp384-sha384|mlkem768nistp256-sha256|sntrup761x25519-sha512(?:@openssh\.com)?)$")
_SSH_WEAK_CIPHER_RE = re.compile(r"(?i)\b(aes(?:128|192|256)-cbc|3des-cbc|blowfish-cbc|cast128-cbc|arcfour(?:128|256)?|rijndael-cbc@lysator\.liu\.se)\b")
_BASE64_CAND_RE = re.compile(r"^[A-Za-z0-9+/=\s]{40,8192}$")

_TLS_KEYS = {
    "minversion", "min_version", "minimum_protocol_version", "min_tls_version",
    "ssl_protocols", "ssl-protocols", "sslprotocol", "tls_minimum_protocol_version",
    "tls_min_version", "ssl_min_protocol_version", "minprotocol", "ssl_policy",
    "tls_policy", "security_policy", "minimum_tls_version",
}
_CIPHER_KEYS = {
    "ciphersuites", "cipher_suites", "ciphers", "ssl_ciphers", "ssl-ciphers",
    "sslciphersuite", "cipher", "encryption_algorithm", "sse_algorithm",
}
_CURVE_KEYS = {
    "curvepreferences", "curve_preferences", "groups", "ssl_groups", "ssl_ecdh_curve",
    "ecdh_curves", "curves", "kexalgorithms", "kex_algorithms",
}
_ALG_KEYS = {
    "algorithm", "alg", "algorithms", "jwt_alg", "jwt_algorithm", "signing_algorithm",
    "key_spec", "customer_master_key_spec", "keyspec", "hash_algorithm", "digest",
}
# Keys where the value "none" means unsigned JWTs: an algorithm key (alg, algorithm, algorithms,
# or a name ending in one of them, such as JWT_ALG, TOKEN_ALGORITHM or jwtAlgorithm). A word below
# in the key, or in the section it sits under, marks a cipher, hash, compression, encryption or
# other non-JWT algorithm; there "none" is not a JWT setting, so it stays a placeholder.
_JWT_ALG_SUFFIXES = ("alg", "algorithm", "algorithms")
_NON_JWT_ALG_WORDS = (
    "cipher", "hash", "digest", "checksum", "compress", "encrypt", "sse", "kms", "ssl", "tls",
    "kex", "exchange", "kdf", "password", "passwd", "balanc", "sort",
)


def _name_words(text: str) -> list[str]:
    """Words of a key or section path: split on case changes and anything not a letter or digit."""
    return re.findall(r"[a-z0-9]+", re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", text).lower())


def _is_jwt_alg_key(key: str, section: str = "") -> bool:
    if not key.lower().endswith(_JWT_ALG_SUFFIXES):
        return False
    words = _name_words(section) + _name_words(key)
    return not any(w.startswith(_NON_JWT_ALG_WORDS) for w in words)


_SECRET_KEYS = {
    "private_key", "privatekey", "jwt_secret", "signing_key", "encryption_key",
    "aes_key", "hmac_secret", "presharedkey", "preshared_key", "client_secret",
    "api_key", "password", "passwd", "secret_key",
}


def _find_line(lines: list[str], needle: str, fallback: int = 1) -> int:
    if not needle:
        return fallback
    low = needle.lower()
    for i, ln in enumerate(lines, 1):
        if low in ln.lower():
            return i
    return fallback


def _scan_raw_secrets(path: str, lines: list[str]) -> list[dict]:
    out: list[dict] = []
    for i, ln in enumerate(lines, 1):
        sk = detect_line_secret(ln)
        if sk:
            out.append({"file": path, "line": i, "kind": sk})
    return out


def _check_base64_privkey(val: str) -> bool:
    if not isinstance(val, str) or len(val) < 40 or len(val) > 8192 or not _BASE64_CAND_RE.match(val.strip()):
        return False
    try:
        raw = base64.b64decode(val.strip(), validate=True)
    except Exception:
        return False
    return b"PRIVATE KEY-----" in raw


def _audit_kv_tree(
    obj: Any,
    *,
    path: str,
    language: str,
    parser: str,
    context: str,
    profile: str,
    include_info: bool,
    lines: list[str],
    suppressions: dict[int, set[str] | None],
) -> tuple[list[dict], list[dict], int]:
    """Walk a parsed YAML/JSON/TOML tree with bounded node budget."""
    findings: list[dict] = []
    secrets_found: list[dict] = []
    seen: set[tuple[int, str, str]] = set()
    suppressed = 0
    visited = 0

    def emit(
        lineno: int,
        rule_id: str,
        category: str,
        algorithm: str,
        severity: str,
        advice: str,
        excerpt: str = "",
        *,
        parameter_set: str | None = None,
        cwe: str = "",
        fact_id: str = "",
        profile_s_severity: str = "",
    ) -> None:
        nonlocal suppressed
        sev = effective_severity(severity, profile, profile_s_severity)
        if not include_info and sev == "info":
            return
        if is_rule_suppressed(suppressions.get(lineno), rule_id):
            suppressed += 1
            return
        key = (lineno, rule_id, algorithm)
        if key in seen:
            return
        seen.add(key)
        ex = excerpt or (lines[lineno - 1] if 1 <= lineno <= len(lines) else "")
        findings.append(
            make_finding(
                file=path, line=lineno, language=language, rule=rule_id,
                category=category, algorithm=algorithm, severity=sev,
                excerpt=ex, advice=advice, parser=parser, context=context,
                parameter_set=parameter_set, cwe=cwe, fact_id=fact_id,
            )
        )

    def walk(node: Any, key_path: str) -> None:
        nonlocal visited
        if visited >= MAX_STRUCT_NODES:
            return
        visited += 1

        if isinstance(node, dict):
            # JWK private key check: {"kty": "RSA"|"EC"|"OKP", "d": "..."}
            if "kty" in node and isinstance(node.get("d"), str) and not is_placeholder_value(node["d"]):
                ln = _find_line(lines, '"d"')
                secrets_found.append({"file": path, "line": ln, "kind": "JWK private key"})

            # Kubernetes Secret/ConfigMap base64 private key check
            if node.get("kind") in ("Secret", "ConfigMap") and isinstance(node.get("data"), dict):
                for dk, dv in node["data"].items():
                    if isinstance(dv, str) and (_check_base64_privkey(dv) or "PRIVATE KEY-----" in dv):
                        ln = _find_line(lines, str(dk))
                        secrets_found.append({"file": path, "line": ln, "kind": "Kubernetes embedded private key"})

            # OpenAPI server URLs over plain HTTP
            if "openapi" in node or "swagger" in node:
                servers = node.get("servers")
                if isinstance(servers, list):
                    for srv in servers:
                        if isinstance(srv, dict) and isinstance(srv.get("url"), str):
                            u = srv["url"].strip()
                            if u.startswith("http://") and not any(h in u for h in ("localhost", "127.0.0.1", "example")):
                                ln = _find_line(lines, u)
                                emit(ln, "openapi-http-server", "weak", "Unencrypted HTTP", "medium",
                                     "OpenAPI server URL uses unencrypted HTTP. Enforce HTTPS with TLS 1.3 + ML-KEM.",
                                     u, cwe="CWE-319", fact_id="omb-m2209")

            for k, v in node.items():
                ks = str(k)
                kl = ks.lower().replace("-", "_")
                sub_path = f"{key_path}.{ks}" if key_path else ks

                # GitHub Actions unpinned `uses:` check
                if kl == "uses" and isinstance(v, str) and "@" in v and not v.startswith("./"):
                    ref = v.strip().rsplit("@", 1)[-1]
                    if not _GHA_PIN_RE.search(v.strip()) and not is_placeholder_value(ref):
                        ln = _find_line(lines, v.strip())
                        emit(ln, "gha-unpinned-action", "agility", "Mutable GitHub Action tag", "medium",
                             "GitHub Action is pinned to a mutable tag/branch instead of a 40-char commit SHA (OpenSSF Pinned-Dependencies).",
                             f"uses: {v}", cwe="CWE-829")
                    continue

                # TLS verification disabled flags
                if kl in ("insecureskipverify", "insecure_skip_verify", "ssl_verify", "tls_verify", "verify_ssl") and (
                    (kl.startswith("insecure") and v is True) or (not kl.startswith("insecure") and v is False)
                ):
                    ln = _find_line(lines, ks)
                    emit(ln, "cfg-tls-noverify", "weak", "TLS verify disabled", "high", _TLS_NOVERIFY,
                         f"{sub_path}: {v}", cwe="CWE-295")
                    continue

                # Unencrypted storage flags (IaC / K8s / CloudFormation)
                if kl in ("storage_encrypted", "encrypted") and v is False:
                    ln = _find_line(lines, ks)
                    emit(ln, "iac-unencrypted-storage", "weak", "Unencrypted storage", "high",
                         "Data-at-rest encryption is disabled. Enable AES-256 encryption (CNSA 2.0).",
                         f"{sub_path}: false", cwe="CWE-311")
                    continue

                # Secret key with literal non-placeholder value
                if kl in _SECRET_KEYS and isinstance(v, str) and not is_placeholder_value(v) and len(v.strip()) >= 8:
                    vs = v.strip()
                    if "__helm_tpl__" not in vs and not vs.startswith(("os.environ/", "/run/secrets/", "/etc/", "vault:", "arn:", "${{", "${", "{{")):
                        ln = _find_line(lines, ks)
                        secrets_found.append({"file": path, "line": ln, "kind": f"hardcoded {ks}"})
                        continue

                # TLS version keys (including K8s annotations)
                if kl in _TLS_KEYS or kl.endswith(("ssl_protocols", "min_tls_version", "minversion", "ssl_policy")):
                    _check_tls_value(ks, sub_path, v)

                # Cipher suite keys
                if kl in _CIPHER_KEYS or kl.endswith(("ssl_ciphers", "ciphersuites", "cipher_suites")):
                    _check_cipher_value(ks, sub_path, v)

                # Curve / group keys
                if kl in _CURVE_KEYS or kl.endswith(("curvepreferences", "curve_preferences", "ssl_groups")):
                    _check_curve_value(ks, sub_path, v)

                # Algorithm / KMS / JWT keys
                if kl in _ALG_KEYS or kl.endswith(("algorithm", "key_spec")):
                    _check_alg_value(ks, sub_path, v)

                # Env var dicts / lists (Docker Compose / K8s / GitHub Actions)
                if kl == "node_tls_reject_unauthorized" and str(v).strip() == "0":
                    ln = _find_line(lines, ks)
                    emit(ln, "cfg-tls-noverify", "weak", "TLS verify disabled", "high", _TLS_NOVERIFY,
                         f"{ks}: 0", cwe="CWE-295")

                walk(v, sub_path)
            return

        if isinstance(node, list):
            for item in node:
                walk(item, key_path)

    def _flatten_str(val: Any) -> str:
        if isinstance(val, list):
            return " ".join(str(x) for x in val)
        return str(val or "")

    def _check_tls_value(key: str, sub_path: str, val: Any) -> None:
        s = _flatten_str(val)
        if not s or is_placeholder_value(s):
            return
        ln = _find_line(lines, key)
        if _LEGACY_TLS_VAL_RE.search(s) or _TF_LEGACY_POLICY_RE.search(s):
            emit(ln, "cfg-tls-legacy", "weak", "Legacy TLS", "high", _TLS_OLD,
                 f"{sub_path}: {s}", cwe="CWE-327", fact_id="nist-sp800-52r2")
        elif (_TLS12_VAL_RE.search(s) or _TF_TLS12_POLICY_RE.search(s)) and not _TLS13_VAL_RE.search(s):
            emit(ln, "cfg-tls-12-floor", "cnsa-gap", "TLS 1.2", "medium", _TLS_12,
                 f"{sub_path}: {s}", cwe="CWE-327", fact_id="eo14306")

    def _check_cipher_value(key: str, sub_path: str, val: Any) -> None:
        s = _flatten_str(val)
        if not s or is_placeholder_value(s):
            return
        ln = _find_line(lines, key)
        if _WEAK_CIPHER_VAL_RE.search(s):
            emit(ln, "cfg-weak-cipher", "weak", "Weak cipher suite", "high",
                 "Weak, ECB, CBC-SHA1, RC4, 3DES, or static-RSA cipher configured. Enforce TLS 1.3 AES-256-GCM-SHA384.",
                 f"{sub_path}: {s}", cwe="CWE-327", fact_id="nist-sp800-52r2")
        elif re.search(r"(?i)\baes[-_]?128\b", s) and not re.search(r"(?i)\baes[-_]?256\b", s):
            emit(ln, "cnsa-aes128", "cnsa-gap", "AES-128-GCM", "low",
                 "AES-128 is below CNSA 2.0 (AES-256 required).", f"{sub_path}: {s}",
                 parameter_set="AES-128-GCM", fact_id="cnsa2-algorithms", profile_s_severity="medium")

    def _check_curve_value(key: str, sub_path: str, val: Any) -> None:
        s = _flatten_str(val)
        if not s or is_placeholder_value(s):
            return
        ln = _find_line(lines, key)
        pqs = _PQ_GROUP_RE.findall(s)
        cls = _CLASSICAL_CURVE_RE.findall(s)
        if pqs:
            for g in dict.fromkeys(pqs):
                gl = g.lower()
                if "mlkem512" in gl or "ml-kem-512" in gl:
                    emit(ln, "pqc-mlkem-512-gap", "cnsa-gap", "ML-KEM-512", "medium",
                         "ML-KEM-512 (Category 1) is below the reference profile floor.",
                         f"{sub_path}: {g}", parameter_set="ML-KEM-512", fact_id="nist-fips203", profile_s_severity="high")
                elif "x25519mlkem768" in gl:
                    emit(ln, "pqc-hybrid", "pqc-ready", "Hybrid ML-KEM", "info",
                         "Hybrid PQC key exchange configured.", f"{sub_path}: {g}",
                         parameter_set="X25519MLKEM768", fact_id="rfc10024")
                    emit(ln, "pqc-x25519-fips-caveat", "cnsa-gap", "X25519MLKEM768 (FIPS IG D.S caveat)", "low",
                         "Under FIPS 140-3 IG D.S, X25519 is non-approved; prefer SecP384r1MLKEM1024 or pure MLKEM1024.",
                         f"{sub_path}: {g}", parameter_set="X25519MLKEM768", fact_id="fips140-3-ig-ds")
                else:
                    param = "SecP384r1MLKEM1024" if "384" in gl else ("ML-KEM-1024" if "1024" in gl else "ML-KEM-768")
                    emit(ln, "pqc-hybrid" if "secp" in gl else "pqc-mlkem", "pqc-ready",
                         "Hybrid ML-KEM" if "secp" in gl else "ML-KEM", "info",
                         "PQC key exchange group configured.", f"{sub_path}: {g}",
                         parameter_set=param, fact_id="rfc10024")
        if cls:
            if pqs and profile == "S":
                emit(ln, "cfg-classical-fallback", "quantum-vulnerable", "Classical TLS fallback", "high",
                     f"Classical fallback group(s) enabled alongside PQC ({', '.join(dict.fromkeys(cls))}): HNDL downgrade path under Profile S.",
                     f"{sub_path}: {s}", cwe="CWE-327", fact_id="cnsa2-profiles")
            elif not pqs:
                emit(ln, "cfg-classical-groups", "quantum-vulnerable", "Classical key exchange", "high",
                     f"Only classical key-exchange group(s) configured ({', '.join(dict.fromkeys(cls))}). Enable MLKEM1024 / SecP384r1MLKEM1024.",
                     f"{sub_path}: {s}", cwe="CWE-327", fact_id="rfc10024")

    def _check_alg_value(key: str, sub_path: str, val: Any) -> None:
        s = _flatten_str(val)
        # "none" is a real JWT algorithm value (unsigned tokens), not a placeholder, but only for a
        # JWT algorithm key.
        jwt_none = s.strip().lower() == "none" and _is_jwt_alg_key(key, sub_path)
        if not s or (is_placeholder_value(s) and not jwt_none):
            return
        ln = _find_line(lines, key)
        sl = s.lower().strip()
        if sl == "none":
            emit(ln, "jwt-alg-none", "weak", "JWT none", "high", _JWT_NONE, f"{sub_path}: none", cwe="CWE-347")
        elif re.search(r"(?i)\b(md5|sha-?1)\b", s):
            alg = "MD5" if "md5" in sl else "SHA-1"
            emit(ln, "weak-md5" if alg == "MD5" else "weak-sha1", "weak", alg, "high", _WEAK,
                 f"{sub_path}: {s}", parameter_set=alg, cwe="CWE-328")
        elif _WEAK_CIPHER_VAL_RE.search(s):
            emit(ln, "cfg-weak-cipher", "weak", "Weak cipher", "high", _WEAK, f"{sub_path}: {s}", cwe="CWE-327")
        elif re.search(r"(?i)\bcbc\b", s):
            emit(ln, "weak-cbc", "weak", "CBC mode", "medium", _CBC, f"{sub_path}: {s}", cwe="CWE-327")
        elif _JWT_CLASSICAL_RE.search(s):
            emit(ln, "jwt-alg", "quantum-vulnerable", "JWT RSA/ECDSA", "medium",
                 "Classical JWT signing algorithm configured. Plan RFC 9964 ML-DSA-87 JWS.",
                 f"{sub_path}: {s}", cwe="CWE-327", fact_id="omb-m2615")
        elif _KMS_CLASSICAL_RE.search(s):
            emit(ln, "cfg-classical-key", "quantum-vulnerable", "RSA/ECC", "high", _QV,
                 f"{sub_path}: {s}", cwe="CWE-327", fact_id="omb-m2615")
        elif _KMS_PQC_RE.search(s):
            emit(ln, "pqc-mldsa" if "dsa" in sl else "pqc-mlkem", "pqc-ready",
                 "ML-DSA" if "dsa" in sl else "ML-KEM", "info",
                 "PQC algorithm configured.", f"{sub_path}: {s}", fact_id="aws-kms-pqc")

    walk(obj, "")
    return findings, secrets_found, suppressed


def scan_yaml(
    path: str, text: str, *, profile: str = "S", context: str = "config", include_info: bool = True
) -> tuple[list[dict], list[dict], int]:
    """Audit YAML configs (GitHub Actions, K8s, Helm, Compose, Traefik, Envoy, OpenAPI)."""
    lines = text.splitlines()
    secrets_found = _scan_raw_secrets(path, lines)
    suppressions = {i: parse_inline_suppression(ln) for i, ln in enumerate(lines, 1)}

    # Guard against YAML anchor/alias bombs before calling safe_load_all.
    if text.count("*") > 200 and text.count("&") > 10:
        return [], secrets_found, 0

    try:
        import yaml
    except ImportError:
        return [], secrets_found, 0

    # Replace Helm template expressions `{{ ... }}` with harmless strings so YAML parses cleanly.
    sanitized = re.sub(r"\{\{[^{}\n]{0,200}\}\}", '"__helm_tpl__"', text)
    docs: list[Any] = []
    try:
        for i, doc in enumerate(yaml.safe_load_all(sanitized)):
            if i >= MAX_YAML_DOCS:
                break
            if doc is not None:
                docs.append(doc)
    except Exception:
        return [], secrets_found, 0

    findings: list[dict] = []
    suppressed = 0
    for doc in docs:
        f, s, sup = _audit_kv_tree(
            doc, path=path, language="yaml", parser="yaml", context=context,
            profile=profile, include_info=include_info, lines=lines, suppressions=suppressions,
        )
        findings.extend(f)
        secrets_found.extend(s)
        suppressed += sup
    return findings, secrets_found, suppressed


def scan_json(
    path: str, text: str, *, profile: str = "S", context: str = "config", include_info: bool = True
) -> tuple[list[dict], list[dict], int]:
    """Audit JSON configs (OpenAPI, JWK/JWKS, CloudFormation/ARM/KMS, appsettings)."""
    lines = text.splitlines()
    secrets_found = _scan_raw_secrets(path, lines)
    suppressions = {i: parse_inline_suppression(ln) for i, ln in enumerate(lines, 1)}
    try:
        doc = json.loads(text)
    except ValueError:
        return [], secrets_found, 0
    f, s, sup = _audit_kv_tree(
        doc, path=path, language="json", parser="json", context=context,
        profile=profile, include_info=include_info, lines=lines, suppressions=suppressions,
    )
    secrets_found.extend(s)
    return f, secrets_found, sup


def scan_toml(
    path: str, text: str, *, profile: str = "S", context: str = "config", include_info: bool = True
) -> tuple[list[dict], list[dict], int]:
    """Audit TOML configs using Python stdlib `tomllib`."""
    lines = text.splitlines()
    secrets_found = _scan_raw_secrets(path, lines)
    suppressions = {i: parse_inline_suppression(ln) for i, ln in enumerate(lines, 1)}
    try:
        doc = tomllib.loads(text)
    except ValueError:
        return [], secrets_found, 0
    f, s, sup = _audit_kv_tree(
        doc, path=path, language="toml", parser="toml", context=context,
        profile=profile, include_info=include_info, lines=lines, suppressions=suppressions,
    )
    secrets_found.extend(s)
    return f, secrets_found, sup


def scan_dockerfile(
    path: str, text: str, *, profile: str = "S", context: str = "iac", include_info: bool = True
) -> tuple[list[dict], list[dict], int]:
    """Instruction-aware Dockerfile / Containerfile auditor."""
    lines = text.splitlines()
    secrets_found = _scan_raw_secrets(path, lines)
    suppressions = {i: parse_inline_suppression(ln) for i, ln in enumerate(lines, 1)}
    findings: list[dict] = []
    suppressed = 0

    def emit(lineno: int, rule_id: str, cat: str, alg: str, sev: str, advice: str, excerpt: str, *, cwe: str = "", fact_id: str = "") -> None:
        nonlocal suppressed
        if not include_info and sev == "info":
            return
        if is_rule_suppressed(suppressions.get(lineno), rule_id):
            suppressed += 1
            return
        findings.append(
            make_finding(
                file=path, line=lineno, language="dockerfile", rule=rule_id,
                category=cat, algorithm=alg, severity=sev, excerpt=excerpt,
                advice=advice, parser="dockerfile", context=context, cwe=cwe, fact_id=fact_id,
            )
        )

    # Collapse backslash continuations while preserving starting line numbers.
    instructions: list[tuple[int, str]] = []
    cur_line = 0
    buf: list[str] = []
    for i, raw in enumerate(lines, 1):
        stripped = raw.strip()
        if not buf:
            if not stripped or stripped.startswith("#"):
                continue
            cur_line = i
        if stripped.endswith("\\"):
            buf.append(stripped[:-1].strip())
        else:
            buf.append(stripped)
            instructions.append((cur_line, " ".join(buf)))
            buf = []
    if buf:
        instructions.append((cur_line, " ".join(buf)))

    for lineno, inst in instructions:
        parts = inst.split(None, 1)
        if len(parts) < 2:
            continue
        cmd, rest = parts[0].upper(), parts[1].strip()
        if cmd == "FROM":
            img = rest.split()[0]
            if img.lower() != "scratch":
                if _OPENSSL30_IMAGE_RE.match(img):
                    emit(lineno, "docker-openssl30-base", "cnsa-gap", "OpenSSL 3.0 base image", "medium",
                         f"Base image '{img}' ships OpenSSL 3.0 (no native ML-KEM TLS 1.3). Use Debian 13 / Trixie, Ubuntu 26.04, or OpenSSL 3.5+ base.",
                         inst, fact_id="runtimes")
                if "@sha256:" not in img and ":" in img and img.endswith(":latest"):
                    emit(lineno, "docker-mutable-latest", "agility", "Unpinned :latest image", "low",
                         "Pin container base images by immutable @sha256 digest.", inst, cwe="CWE-829")
        elif cmd in ("ENV", "ARG"):
            if re.search(r"(?i)NODE_TLS_REJECT_UNAUTHORIZED(?:[ \t]*=[ \t]*|[ \t]+)['\"]?0", rest):
                emit(lineno, "cfg-tls-noverify", "weak", "TLS verify disabled", "high", _TLS_NOVERIFY, inst, cwe="CWE-295")
            if contains_secret(rest):
                secrets_found.append({"file": path, "line": lineno, "kind": f"Dockerfile {cmd} secret"})
        elif cmd == "RUN":
            if re.search(r"\bcurl\b[^\n]*(?:\s-k\b|--insecure|--tlsv1\.[01]|--sslv[23])", rest):
                emit(lineno, "cli-weak-hash-or-tls", "weak", "Insecure curl TLS", "high", _TLS_NOVERIFY, inst, cwe="CWE-295")
            if re.search(r"\bopenssl\s+(?:genrsa|ecparam|gendsa|dhparam)\b", rest):
                emit(lineno, "cli-openssl-classical", "quantum-vulnerable", "RSA/ECC", "medium", _QV, inst, cwe="CWE-327", fact_id="omb-m2615")

    return findings, secrets_found, suppressed


def scan_hcl(
    path: str, text: str, *, profile: str = "S", context: str = "iac", include_info: bool = True
) -> tuple[list[dict], list[dict], int]:
    """Pure-stdlib Terraform / HCL cryptographic auditor (comment-aware)."""
    lines = text.splitlines()
    secrets_found = _scan_raw_secrets(path, lines)
    suppressions = {i: parse_inline_suppression(ln) for i, ln in enumerate(lines, 1)}
    cleaned = strip_comments_for_lang(text, "terraform")
    findings: list[dict] = []
    suppressed = 0

    def emit(lineno: int, rule_id: str, cat: str, alg: str, sev: str, advice: str, excerpt: str, *, parameter_set: str | None = None, cwe: str = "", fact_id: str = "") -> None:
        nonlocal suppressed
        if not include_info and sev == "info":
            return
        if is_rule_suppressed(suppressions.get(lineno), rule_id):
            suppressed += 1
            return
        findings.append(
            make_finding(
                file=path, line=lineno, language="terraform", rule=rule_id,
                category=cat, algorithm=alg, severity=sev, excerpt=excerpt,
                advice=advice, parser="hcl", context=context,
                parameter_set=parameter_set, cwe=cwe, fact_id=fact_id,
            )
        )

    kv_re = re.compile(r"^[ \t]*([A-Za-z_][A-Za-z0-9_-]*)[ \t]*=[ \t]*([^\n]+)")
    for lineno, code, raw in cleaned:
        m = kv_re.match(code)
        if not m:
            continue
        k, v = m.group(1).lower(), m.group(2).strip().strip('"').strip("'")
        if not v or v.startswith(("var.", "local.", "data.")):
            continue
        if k in ("storage_encrypted", "encrypted") and v.lower() == "false":
            emit(lineno, "iac-unencrypted-storage", "weak", "Unencrypted storage", "high",
                 "Storage encryption is disabled. Enable AES-256 encryption.", raw, cwe="CWE-311")
            continue
        if is_placeholder_value(v):
            continue
        if k in ("ssl_policy", "minimum_protocol_version", "min_tls_version", "min_protocol_version", "tls_policy"):
            if _TF_LEGACY_POLICY_RE.search(v) or _LEGACY_TLS_VAL_RE.search(v):
                emit(lineno, "tf-tls-legacy", "weak", "Legacy TLS", "high", _TLS_OLD, raw, cwe="CWE-327", fact_id="nist-sp800-52r2")
            elif _TF_TLS12_POLICY_RE.search(v) and not _TLS13_VAL_RE.search(v):
                emit(lineno, "tf-tls-12-floor", "cnsa-gap", "TLS 1.2", "medium", _TLS_12, raw, cwe="CWE-327", fact_id="eo14306")
        elif k in ("customer_master_key_spec", "key_spec"):
            if _KMS_CLASSICAL_RE.search(v):
                emit(lineno, "tf-kms-classical", "quantum-vulnerable", "RSA/ECC", "high", _QV, raw, cwe="CWE-327", fact_id="omb-m2615")
            elif _KMS_PQC_RE.search(v):
                emit(lineno, "pqc-mldsa" if "dsa" in v.lower() else "pqc-mlkem", "pqc-ready",
                     "ML-DSA" if "dsa" in v.lower() else "ML-KEM", "info", "PQC KMS key spec configured.", raw, fact_id="aws-kms-pqc")
        elif k == "algorithm" and v.upper() in ("RSA", "ECDSA", "ED25519"):
            emit(lineno, "tf-tls-private-key", "quantum-vulnerable", v.upper(), "high", _QV, raw, cwe="CWE-327", fact_id="omb-m2615")
        elif k == "rsa_bits" and v.isdigit() and int(v) < 2048:
            emit(lineno, "tf-rsa-weak-size", "weak", f"RSA-{v}", "high", f"RSA-{v} is below 2048-bit minimum.", raw, parameter_set=f"RSA-{v}", cwe="CWE-326")
        elif k in _SECRET_KEYS and len(v) >= 8:
            secrets_found.append({"file": path, "line": lineno, "kind": f"Terraform {k} secret"})

    return findings, secrets_found, suppressed


def scan_service_config(
    path: str, text: str, lang_hint: str, *, profile: str = "S", context: str = "config", include_info: bool = True
) -> tuple[list[dict], list[dict], int]:
    """Audit Nginx, HAProxy, Apache, OpenSSL, SSH, strongSwan, PostgreSQL, WireGuard, and INI/properties configs."""
    lines = text.splitlines()
    secrets_found = _scan_raw_secrets(path, lines)
    suppressions = {i: parse_inline_suppression(ln) for i, ln in enumerate(lines, 1)}
    findings: list[dict] = []
    suppressed = 0

    def emit(lineno: int, rule_id: str, cat: str, alg: str, sev: str, advice: str, excerpt: str, *, parameter_set: str | None = None, cwe: str = "", fact_id: str = "") -> None:
        nonlocal suppressed
        if not include_info and sev == "info":
            return
        if is_rule_suppressed(suppressions.get(lineno), rule_id):
            suppressed += 1
            return
        findings.append(
            make_finding(
                file=path, line=lineno, language=lang_hint, rule=rule_id,
                category=cat, algorithm=alg, severity=sev, excerpt=excerpt,
                advice=advice, parser="service-config", context=context,
                parameter_set=parameter_set, cwe=cwe, fact_id=fact_id,
            )
        )

    for i, raw in enumerate(lines, 1):
        stripped = raw.lstrip()
        if stripped.startswith(";"):  # INI-style comment line
            continue
        # Nginx and friends allow several `;`-terminated directives on one line, so tokenize by `;`.
        for stmt in raw.split("#", 1)[0].split(";"):
            _scan_service_statement(i, raw, stmt.strip(), emit)

    return findings, secrets_found, suppressed


def _ssh_list(value: str) -> list[str]:
    """Split an OpenSSH algorithm list, dropping `+`/`^` modifiers; a `-` (remove) list yields nothing."""
    v = value.strip().strip('"')
    if v.startswith("-"):
        return []
    return [a.strip().lower() for a in v.lstrip("+^").split(",") if a.strip()]


def _scan_ssh_statement(i: int, raw: str, key: str, value: str, emit: Any) -> bool:
    """OpenSSH sshd_config / ssh_config algorithm directives. Returns True if `key` was handled."""
    if key == "kexalgorithms":
        algs = _ssh_list(value)
        pq = [a for a in algs if _SSH_PQ_KEX_RE.match(a)]
        weak = [a for a in algs if a.endswith("-sha1") or a in ("diffie-hellman-group1-sha1",)]
        for a in pq:
            emit(i, "pqc-hybrid", "pqc-ready", "Hybrid PQ SSH KEX", "info",
                 "Post-quantum hybrid SSH key exchange configured.", raw, parameter_set=a, fact_id="rfc10042")
        if weak:
            emit(i, "cfg-ssh-weak-kex", "weak", "SHA-1 SSH key exchange", "high",
                 f"SHA-1 based key exchange enabled ({', '.join(weak)}). Remove it; prefer mlkem768x25519-sha256 "
                 "with sntrup761x25519-sha512 as fallback.", raw, cwe="CWE-327", fact_id="rfc10042")
        replaces_defaults = not value.strip().strip('"').startswith(("+", "^", "-"))
        if algs and not pq and replaces_defaults:
            emit(i, "cfg-ssh-classical-kex", "quantum-vulnerable", "Classical SSH key exchange", "high",
                 f"Only classical SSH key exchange configured ({', '.join(algs)}). Add mlkem768x25519-sha256 "
                 "(OpenSSH 9.9+) and sntrup761x25519-sha512@openssh.com (OpenSSH 8.5+).",
                 raw, cwe="CWE-327", fact_id="rfc10042")
        return True
    if key in ("hostkeyalgorithms", "pubkeyacceptedalgorithms", "pubkeyacceptedkeytypes",
               "hostbasedacceptedalgorithms", "casignaturealgorithms"):
        algs = _ssh_list(value)
        sha1 = [a for a in algs if a in ("ssh-rsa", "ssh-dss") or a.startswith(("ssh-rsa-cert", "ssh-dss-cert"))]
        if sha1:
            emit(i, "cfg-ssh-sha1-signature", "weak", "SHA-1 SSH signature", "high",
                 f"SHA-1 / DSA signature algorithms enabled ({', '.join(sha1)}). Use rsa-sha2-512 or ssh-ed25519.",
                 raw, cwe="CWE-327", fact_id="rfc10042")
        sha256 = [a for a in algs if a.startswith("rsa-sha2-256")]
        if sha256:
            emit(i, "cfg-ssh-sha256-signature", "cnsa-gap", "SHA-256 SSH signature", "info",
                 "SHA-256 used where SHA-512 is available: prefer rsa-sha2-512 (or ssh-ed25519).", raw, fact_id="cnsa2-algorithms")
        return True
    if key == "hostkey":
        name = value.strip().strip('"').rsplit("/", 1)[-1].lower()
        if "_dsa_" in name or name.endswith("_dsa_key"):
            emit(i, "cfg-ssh-sha1-signature", "weak", "DSA host key", "high",
                 "DSA host keys are SHA-1/1024-bit only. Remove; use Ed25519 or RSA (rsa-sha2-512).", raw,
                 cwe="CWE-327", fact_id="rfc10042")
        elif any(t in name for t in ("rsa", "ecdsa", "ed25519", "ed448")):
            emit(i, "cfg-ssh-classical-hostkey", "quantum-vulnerable", "Classical SSH host key", "medium",
                 "Classical host key signature (no ML-DSA SSH host keys in OpenSSH yet). Keep SSH inside the "
                 "ML-KEM protected IPsec core (exception E-04) and track ML-DSA host key support.",
                 raw, cwe="CWE-327", fact_id="rfc10042")
        return True
    if key == "macs":
        algs = _ssh_list(value)
        weak = [a for a in algs if a.startswith(("hmac-sha1", "hmac-md5", "umac-64", "hmac-ripemd160"))]
        if weak:
            emit(i, "cfg-ssh-weak-mac", "weak", "Weak SSH MAC", "high",
                 f"Weak MAC algorithms enabled ({', '.join(weak)}). Use hmac-sha2-512-etm@openssh.com.",
                 raw, cwe="CWE-328", fact_id="cnsa2-algorithms")
        if any(a.startswith("hmac-sha2-256") for a in algs):
            emit(i, "cfg-ssh-sha256-mac", "cnsa-gap", "HMAC-SHA-256", "info",
                 "SHA-256 used where SHA-512 is available: prefer hmac-sha2-512-etm@openssh.com.", raw, fact_id="cnsa2-algorithms")
        return True
    return False


def _scan_service_statement(i: int, raw: str, code: str, emit: Any) -> None:
    """Audit one directive (one `;`-separated statement) of a service config line."""
    if not code:
        return
    low = code.lower()

    m = _SSH_DIRECTIVE_RE.match(code)
    if m:
        key = m.group(1).lower()
        if key == "ciphers":
            val = m.group(2)
            if val.strip().strip('"').startswith("-"):
                return
            algs = _ssh_list(val)
            weak_ssh = [a for a in algs if _SSH_WEAK_CIPHER_RE.fullmatch(a)]
            if weak_ssh:
                emit(i, "cfg-ssh-weak-cipher", "weak", "Weak SSH cipher", "high",
                     f"Weak SSH ciphers enabled ({', '.join(dict.fromkeys(weak_ssh))}). "
                     "Use aes256-gcm@openssh.com (CNSA 2.0 AES-256).", raw, cwe="CWE-327", fact_id="cnsa2-algorithms")
                return
        elif _scan_ssh_statement(i, raw, key, m.group(2), emit):
            return

    # Nginx / Apache / HAProxy / OpenSSL / Postgres TLS protocols
    if re.match(r"^(?:ssl_protocols|sslprotocol|ssl-default-bind-options|minprotocol|ssl_min_protocol_version)\b", low):
        if _LEGACY_TLS_VAL_RE.search(code):
            emit(i, "cfg-tls-legacy", "weak", "Legacy TLS", "high", _TLS_OLD, raw, cwe="CWE-327", fact_id="nist-sp800-52r2")
        elif _TLS12_VAL_RE.search(code) and not _TLS13_VAL_RE.search(code):
            emit(i, "cfg-tls-12-floor", "cnsa-gap", "TLS 1.2", "medium", _TLS_12, raw, cwe="CWE-327", fact_id="eo14306")
        return

    # Cipher suites
    if re.match(r"^(?:ssl_ciphers|sslciphersuite|ssl-default-bind-ciphers|ciphers|ssl_conf_command\s+ciphersuites)\b", low):
        if _WEAK_CIPHER_VAL_RE.search(code):
            emit(i, "cfg-weak-cipher", "weak", "Weak TLS cipher suite", "high",
                 "Weak cipher suite configured. Restrict to TLS 1.3 AES-256-GCM-SHA384.", raw, cwe="CWE-327", fact_id="nist-sp800-52r2")
        return

    # Curves / Groups / KEX
    if re.match(r"^(?:ssl_ecdh_curve|ssl_conf_command\s+groups|groups|ssl_groups|curves|kexalgorithms|proposals|esp_proposals)\b", low):
        pqs = _PQ_GROUP_RE.findall(code)
        cls = _CLASSICAL_CURVE_RE.findall(code)
        if pqs:
            for g in dict.fromkeys(pqs):
                gl = g.lower()
                if "mlkem512" in gl:
                    emit(i, "pqc-mlkem-512-gap", "cnsa-gap", "ML-KEM-512", "medium",
                         "ML-KEM-512 (Category 1) is below the reference profile floor.", raw,
                         parameter_set="ML-KEM-512", fact_id="nist-fips203")
                else:
                    param = "SecP384r1MLKEM1024" if "384" in gl else ("X25519MLKEM768" if "x25519" in gl else "ML-KEM-1024")
                    emit(i, "pqc-hybrid" if ("secp" in gl or "x25519" in gl) else "pqc-mlkem", "pqc-ready",
                         "Hybrid ML-KEM" if ("secp" in gl or "x25519" in gl) else "ML-KEM", "info",
                         "PQC key exchange configured.", raw, parameter_set=param, fact_id="rfc10024")
        elif cls:
            emit(i, "cfg-classical-groups", "quantum-vulnerable", "Classical key exchange", "high",
                 f"Only classical key exchange configured ({', '.join(dict.fromkeys(cls))}). Add MLKEM1024 / SecP384r1MLKEM1024.",
                 raw, cwe="CWE-327", fact_id="rfc10024")


def scan_env(
    path: str, text: str, *, profile: str = "S", context: str = "config", include_info: bool = True
) -> tuple[list[dict], list[dict], int]:
    """Audit dotenv files (.env, .env.example) with placeholder suppression."""
    lines = text.splitlines()
    secrets_found: list[dict] = []
    suppressions = {i: parse_inline_suppression(ln) for i, ln in enumerate(lines, 1)}
    findings: list[dict] = []
    suppressed = 0

    def emit(lineno: int, rule_id: str, cat: str, alg: str, sev: str, advice: str, excerpt: str, *, cwe: str = "", fact_id: str = "") -> None:
        nonlocal suppressed
        if not include_info and sev == "info":
            return
        if is_rule_suppressed(suppressions.get(lineno), rule_id):
            suppressed += 1
            return
        findings.append(
            make_finding(
                file=path, line=lineno, language="dotenv", rule=rule_id,
                category=cat, algorithm=alg, severity=sev, excerpt=excerpt,
                advice=advice, parser="dotenv", context=context, cwe=cwe, fact_id=fact_id,
            )
        )

    for i, raw in enumerate(lines, 1):
        sk = detect_line_secret(raw)
        if sk:
            secrets_found.append({"file": path, "line": i, "kind": sk})
            continue
        code = raw.split("#", 1)[0].strip()
        if not code or "=" not in code:
            continue
        k, v = [p.strip() for p in code.split("=", 1)]
        v_clean = v.strip("'\"")
        kl = k.lower()
        # "none" for a JWT algorithm key is the unsigned-JWT setting, not a placeholder.
        alg_none = v_clean.lower() == "none" and _is_jwt_alg_key(k)
        if is_placeholder_value(v_clean) and not alg_none:
            continue
        if kl == "node_tls_reject_unauthorized" and v_clean == "0":
            emit(i, "cfg-tls-noverify", "weak", "TLS verify disabled", "high", _TLS_NOVERIFY, raw, cwe="CWE-295")
        elif any(t in kl for t in ("tls", "ssl")) and _LEGACY_TLS_VAL_RE.search(v_clean):
            emit(i, "cfg-tls-legacy", "weak", "Legacy TLS", "high", _TLS_OLD, raw, cwe="CWE-327", fact_id="nist-sp800-52r2")
        elif any(t in kl for t in ("jwt", "alg", "cipher", "hash")):
            if v_clean.lower() == "none":
                emit(i, "jwt-alg-none", "weak", "JWT none", "high", _JWT_NONE, raw, cwe="CWE-347")
            elif _JWT_CLASSICAL_RE.search(v_clean):
                emit(i, "jwt-alg", "quantum-vulnerable", "JWT RSA/ECDSA", "medium",
                     "Classical JWT algorithm configured in env.", raw, cwe="CWE-327", fact_id="omb-m2615")
            elif _WEAK_CIPHER_VAL_RE.search(v_clean) or re.search(r"(?i)\b(md5|sha-?1)\b", v_clean):
                emit(i, "cfg-weak-cipher", "weak", "Weak crypto", "high", _WEAK, raw, cwe="CWE-327")
        elif any(t in kl for t in ("secret", "password", "passwd", "api_key", "private_key", "token")) and len(v_clean) >= 12:
            if not v_clean.startswith(("/", "http://", "https://")):
                secrets_found.append({"file": path, "line": i, "kind": f"dotenv {k} secret"})

    return findings, secrets_found, suppressed


def scan_pem(
    path: str, text: str, *, profile: str = "S", context: str = "config", include_info: bool = True
) -> tuple[list[dict], list[dict], int]:
    """Audit PEM certificate files via offline X.509 inspection; never echo private keys."""
    lines = text.splitlines()
    secrets_found = _scan_raw_secrets(path, lines)
    if secrets_found:
        return [], secrets_found, 0
    if "-----BEGIN CERTIFICATE-----" not in text:
        return [], secrets_found, 0
    try:
        from pqc_posture_mcp import certs
        info = certs.inspect_pem(text)
    except Exception:
        return [], secrets_found, 0

    findings: list[dict] = []
    for idx, cert in enumerate(info.get("certificates") or [], 1):
        sig = cert.get("signature") or {}
        key = cert.get("public_key") or {}
        if sig.get("weak"):
            findings.append(
                make_finding(
                    file=path, line=1, language="pem", rule="pem-weak-sig",
                    category="weak", algorithm=sig.get("name", "SHA-1"), severity="high",
                    excerpt=f"Certificate #{idx}: signature {sig.get('name')} (OID {sig.get('oid')})",
                    advice="SHA-1/MD5 certificate signature is broken today. Reissue immediately.",
                    parser="x509-pem", context=context, cwe="CWE-328",
                )
            )
        if key.get("family") == "RSA" and isinstance(key.get("size_bits"), int) and key["size_bits"] < 2048:
            findings.append(
                make_finding(
                    file=path, line=1, language="pem", rule="pem-rsa-weak-size",
                    category="weak", algorithm=f"RSA-{key['size_bits']}", severity="high",
                    excerpt=f"Certificate #{idx}: RSA-{key['size_bits']}",
                    advice="RSA key size is below 2048 bits. Reissue immediately.",
                    parser="x509-pem", context=context, parameter_set=f"RSA-{key['size_bits']}", cwe="CWE-326",
                )
            )
        if sig.get("pqc"):
            if include_info:
                findings.append(
                    make_finding(
                        file=path, line=1, language="pem", rule="pem-pqc-cert",
                        category="pqc-ready", algorithm=sig.get("name", "PQC"), severity="info",
                        excerpt=f"Certificate #{idx}: PQC signature {sig.get('name')}",
                        advice="Post-quantum certificate signature detected. CNSA 2.0 requires ML-DSA-87.",
                        parser="x509-pem", context=context, parameter_set=sig.get("name"), fact_id="pqc-oids",
                    )
                )
        else:
            fam = key.get("family", "RSA/ECC")
            param = f"RSA-{key['size_bits']}" if fam == "RSA" and key.get("size_bits") else None
            findings.append(
                make_finding(
                    file=path, line=1, language="pem", rule="pem-classical-cert",
                    category="quantum-vulnerable", algorithm=fam, severity="medium",
                    excerpt=f"Certificate #{idx}: {fam} key / {sig.get('name')} signature",
                    advice="Classical X.509 certificate. Plan migration to FIPS 204 ML-DSA-87 (EO 14412 deadline Dec 31, 2031).",
                    parser="x509-pem", context=context, parameter_set=param, cwe="CWE-327", fact_id="eo14412",
                )
            )
    return findings, secrets_found, 0


def extract_dependencies(path: str, text: str) -> list[str]:
    """Extract dependency package names from manifests using structured parsers where safe."""
    name = Path(path).name.lower()
    out: list[str] = []

    if name == "pyproject.toml":
        try:
            data = tomllib.loads(text)
        except ValueError:
            data = {}
        proj = data.get("project") if isinstance(data, dict) else {}
        if isinstance(proj, dict):
            deps = list(proj.get("dependencies") or [])
            opt = proj.get("optional-dependencies") or {}
            if isinstance(opt, dict):
                for lst in opt.values():
                    if isinstance(lst, list):
                        deps.extend(lst)
            for item in deps:
                if isinstance(item, str):
                    m = re.match(r"\s*([A-Za-z0-9_.\-]+)", item)
                    if m:
                        out.append(m.group(1))
        groups = data.get("dependency-groups") if isinstance(data, dict) else {}
        if isinstance(groups, dict):
            for lst in groups.values():
                if isinstance(lst, list):
                    for item in lst:
                        if isinstance(item, str):
                            m = re.match(r"\s*([A-Za-z0-9_.\-]+)", item)
                            if m:
                                out.append(m.group(1))
        tool = data.get("tool") if isinstance(data, dict) else None
        poetry = (tool.get("poetry") or {}) if isinstance(tool, dict) else {}
        if isinstance(poetry, dict):
            for sec in ("dependencies", "dev-dependencies"):
                d = poetry.get(sec)
                if isinstance(d, dict):
                    out.extend(k for k in d if k.lower() != "python")
            for grp in (poetry.get("group") or {}).values() if isinstance(poetry.get("group"), dict) else []:
                if isinstance(grp, dict) and isinstance(grp.get("dependencies"), dict):
                    out.extend(k for k in grp["dependencies"] if k.lower() != "python")
        return out

    if name == "cargo.toml":
        try:
            data = tomllib.loads(text)
        except ValueError:
            data = {}
        if isinstance(data, dict):
            for sec in ("dependencies", "dev-dependencies", "build-dependencies"):
                d = data.get(sec)
                if isinstance(d, dict):
                    out.extend(str(k) for k in d)
        return out

    if name in ("package.json", "composer.json"):
        try:
            data = json.loads(text)
        except ValueError:
            return []
        if isinstance(data, dict):
            keys = ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies") if name == "package.json" else ("require", "require-dev")
            for key in keys:
                d = data.get(key)
                if isinstance(d, dict):
                    out.extend(str(k) for k in d)
        return out

    if name == "go.mod":
        return re.findall(r"^\s*(?:require\s+)?([a-z0-9.\-]+\.[a-z]{2,}/[^\s]+)\s+v", text, re.M)

    if name == "pom.xml":
        # Regex-based extraction avoids stdlib xml.etree.ElementTree Semgrep alerts.
        for g, a in re.findall(r"<groupId>\s*([^<\s]+)\s*</groupId>\s*<artifactId>\s*([^<\s]+)\s*</artifactId>", text):
            out.append(f"{g}:{a}")
        return out

    if name in ("build.gradle", "build.gradle.kts"):
        return [f"{g}:{a}" for g, a in re.findall(r"['\"]([\w.\-]+):([\w.\-]+):", text)]

    if name.endswith(".csproj"):
        return re.findall(r'<PackageReference[ \t]+[^>"]*Include="([^"]+)"', text)  # NOSONAR - single-tag non-overlapping match

    if name == "gemfile":
        return re.findall(r"^\s*gem\s+['\"]([^'\"]+)['\"]", text, re.M)

    if name == "pipfile":
        try:
            data = tomllib.loads(text)
        except ValueError:
            return []
        if isinstance(data, dict):
            for sec in ("packages", "dev-packages"):
                d = data.get(sec)
                if isinstance(d, dict):
                    out.extend(str(k) for k in d)
        return out

    # requirements*.txt / constraints*.txt / *.in
    for line in text.splitlines():
        clean = line.split("#", 1)[0].strip()
        if not clean or clean.startswith(("-", "--")):
            continue
        m = re.match(r"([A-Za-z0-9_.\-\[\]]+)", clean)
        if m:
            out.append(m.group(1).split("[")[0])
    return out
