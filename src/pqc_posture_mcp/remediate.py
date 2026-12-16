# Copyright 2026 Tyrvant Technologies LLC / The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Read-only CNSA 2.0 remediation diff generator for configs, IaC, Dockerfiles, and Python code.

Proposes minimal, reviewable unified diffs alongside rollback steps and verification commands.
Never modifies files on disk, never executes shell commands, and refuses inputs containing secrets.

Standards References (see docs/MATHEMATICAL-FOUNDATIONS.md):
  - NSA CNSA 2.0 (ML-KEM-1024, ML-DSA-87, AES-256, SHA-384/512), NIST FIPS 203/204,
    NIST SP 800-52r2 (DOI:10.6028/NIST.SP.800-52r2), RFC 10024 (TLS hybrid groups),
    RFC 10042 (SSH hybrid KEX), and RFC 9370 (IKEv2 ADDKE1).
"""

from __future__ import annotations

import difflib
import re
from typing import Any

from pqc_mcp_common.secrets import contains_secret

SUPPORTED_KINDS = (
    "openssl", "traefik", "nginx", "postgres", "sshd", "swanctl",
    "dockerfile", "terraform", "python",
)


class RemediationError(ValueError):
    pass


def _diff(kind: str, before: str, after: str) -> str:
    return "".join(
        difflib.unified_diff(
            before.splitlines(keepends=True),
            after.splitlines(keepends=True),
            fromfile=f"a/{kind}",
            tofile=f"b/{kind}",
            n=3,
        )
    )


def _fix_openssl(text: str, profile: str) -> tuple[str, list[str], str]:
    groups = "MLKEM1024:SecP384r1MLKEM1024" if profile == "S" else "SecP384r1MLKEM1024:X25519MLKEM768"
    out = text
    changes: list[str] = []
    if re.search(r"(?im)^[ \t]*MinProtocol[ \t]*=", out):
        out = re.sub(r"(?im)^([ \t]*MinProtocol[ \t]*=[ \t]*)[^\n]*", r"\1TLSv1.3", out)
    else:
        out = out.rstrip("\n") + "\nMinProtocol = TLSv1.3\n"
    changes.append("Enforce MinProtocol = TLSv1.3")

    if re.search(r"(?im)^[ \t]*Groups[ \t]*=", out):
        out = re.sub(r"(?im)^([ \t]*Groups[ \t]*=[ \t]*)[^\n]*", rf"\1{groups}", out)
    else:
        out = out.rstrip("\n") + f"\nGroups = {groups}\n"
    changes.append(f"Set Groups = {groups}")
    return out, changes, "openssl s_client -connect <host>:443 -groups MLKEM1024 -tls1_3 </dev/null"


def _fix_nginx(text: str, profile: str) -> tuple[str, list[str], str]:
    groups = "MLKEM1024:SecP384r1MLKEM1024" if profile == "S" else "SecP384r1MLKEM1024:X25519MLKEM768"
    out = text
    changes: list[str] = []
    if re.search(r"(?im)^[ \t]*ssl_protocols\b", out):
        out = re.sub(r"(?im)^([ \t]*)ssl_protocols[ \t]+[^;\n]+;", r"\1ssl_protocols TLSv1.3;", out)  # NOSONAR - bounded single-line directive
    else:
        out = out.rstrip("\n") + "\nssl_protocols TLSv1.3;\n"
    changes.append("Restrict ssl_protocols to TLSv1.3")

    if re.search(r"(?im)^[ \t]*ssl_ciphers\b", out):
        out = re.sub(r"(?im)^([ \t]*)ssl_ciphers[ \t]+[^;\n]+;", r"\1ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384;", out)  # NOSONAR - bounded single-line directive
        changes.append("Replace legacy ssl_ciphers with TLS 1.3 TLS_AES_256_GCM_SHA384")

    if re.search(r"(?im)^[ \t]*(?:ssl_ecdh_curve|ssl_conf_command[ \t]+Groups)\b", out):
        out = re.sub(r"(?im)^([ \t]*)(?:ssl_ecdh_curve|ssl_conf_command[ \t]+Groups)[ \t]+[^;\n]+;", rf"\1ssl_conf_command Groups {groups};", out)  # NOSONAR - bounded single-line directive
    else:
        out = out.rstrip("\n") + f"\nssl_conf_command Groups {groups};\n"
    changes.append(f"Set ssl_conf_command Groups {groups}")
    return out, changes, "nginx -t && pqc_probe_network(target='<host>', protocol='tls', port=443, authorized_to_scan=True)"


def _fix_traefik(text: str, profile: str) -> tuple[str, list[str], str]:
    curves = "        - SecP384r1MLKEM1024" if profile == "S" else "        - SecP384r1MLKEM1024\n        - X25519MLKEM768"
    out = text
    changes: list[str] = []
    if re.search(r"(?im)^[ \t]*minVersion[ \t]*:", out):
        out = re.sub(r"(?im)^([ \t]*minVersion[ \t]*:[ \t]*)[^\n]*", r"\1VersionTLS13", out)
    else:
        out = out.rstrip("\n") + "\n      minVersion: VersionTLS13\n"
    changes.append("Enforce minVersion: VersionTLS13")

    if re.search(r"(?im)^[ \t]*curvePreferences[ \t]*:", out):
        out = re.sub(
            r"(?im)^([ \t]*)curvePreferences[ \t]*:(?:[^\n]*\n(?:\1[ \t]+-[^\n]*\n)*|[^\n]*)",
            rf"\1curvePreferences:\n{curves}\n",
            out,
        )
    else:
        out = out.rstrip("\n") + f"\n      curvePreferences:\n{curves}\n"
    changes.append("Set PQC curvePreferences (note: Traefik v3.7 ceiling is H1024 under exception E-15)")
    return out, changes, "pqc_lint_configuration(kind='traefik', text=<redacted>, profile='S')"


def _fix_postgres(text: str, profile: str) -> tuple[str, list[str], str]:
    groups = "MLKEM1024:SecP384r1MLKEM1024" if profile == "S" else "SecP384r1MLKEM1024:X25519MLKEM768"
    out = text
    changes: list[str] = []
    for key, val in (("ssl", "on"), ("ssl_min_protocol_version", "'TLSv1.3'"), ("ssl_groups", f"'{groups}'")):
        if re.search(rf"(?im)^[ \t]*{key}[ \t]*=", out):
            out = re.sub(rf"(?im)^([ \t]*{key}[ \t]*=[ \t]*)[^\n]*", rf"\1{val}", out)
        else:
            out = out.rstrip("\n") + f"\n{key} = {val}\n"
        changes.append(f"Set {key} = {val}")
    return out, changes, "pqc_probe_network(target='<host>', protocol='tls', port=5432, starttls='postgres', authorized_to_scan=True)"


def _fix_sshd(text: str, profile: str) -> tuple[str, list[str], str]:
    out = text
    changes: list[str] = []
    if re.search(r"(?im)^[ \t]*KexAlgorithms\b", out):
        out = re.sub(r"(?im)^([ \t]*KexAlgorithms[ \t]+)[^\n]*", r"\1mlkem768x25519-sha256", out)
    else:
        out = out.rstrip("\n") + "\nKexAlgorithms mlkem768x25519-sha256\n"
    changes.append("Restrict KexAlgorithms to mlkem768x25519-sha256 (keep SSH inside IPsec core per exception E-04)")

    if re.search(r"(?im)^[ \t]*Ciphers\b", out):
        out = re.sub(r"(?im)^([ \t]*Ciphers[ \t]+)[^\n]*", r"\1aes256-gcm@openssh.com", out)
    else:
        out = out.rstrip("\n") + "\nCiphers aes256-gcm@openssh.com\n"
    changes.append("Restrict Ciphers to aes256-gcm@openssh.com")
    return out, changes, "sshd -t && pqc_probe_network(target='<host>', protocol='ssh', port=22, authorized_to_scan=True)"


def _fix_swanctl(text: str, profile: str) -> tuple[str, list[str], str]:
    out = text
    changes: list[str] = []
    if re.search(r"(?im)^[ \t]*proposals[ \t]*=", out):
        out = re.sub(r"(?im)^([ \t]*proposals[ \t]*=[ \t]*)[^\n]*", r"\1aes256gcm16-prfsha384-ecp384-ke1_mlkem1024", out)
    if re.search(r"(?im)^[ \t]*esp_proposals[ \t]*=", out):
        out = re.sub(r"(?im)^([ \t]*esp_proposals[ \t]*=[ \t]*)[^\n]*", r"\1aes256gcm16-ecp384-ke1_mlkem1024", out)
    if re.search(r"(?im)^[ \t]*version[ \t]*=[ \t]*1\b", out):
        out = re.sub(r"(?im)^([ \t]*version[ \t]*=[ \t]*)1\b", r"\g<1>2", out)
    if not re.search(r"(?im)^[ \t]*ppk_required[ \t]*=[ \t]*yes", out):
        out = out.rstrip("\n") + "\n    ppk_required = yes\n"
    if not re.search(r"(?im)^[ \t]*fragmentation[ \t]*=[ \t]*(?:yes|force)", out):
        out = out.rstrip("\n") + "    fragmentation = yes\n"
    changes.append("Upgrade IKEv2/ESP proposals to aes256gcm16 + ecp384 + ke1_mlkem1024, ppk_required = yes, fragmentation = yes")
    return out, changes, "swanctl --load-all --noprompt && pqc_probe_network(target='<host>', protocol='ike', authorized_to_scan=True)"


def _fix_dockerfile(text: str, profile: str) -> tuple[str, list[str], str]:
    out = text
    changes: list[str] = []
    if re.search(r"(?im)^FROM\s+ubuntu:(?:20\.04|22\.04|24\.04|focal|jammy|noble)\b", out):
        out = re.sub(r"(?im)^(FROM\s+)ubuntu:(?:20\.04|22\.04|24\.04|focal|jammy|noble)\S*", r"\1ubuntu:26.04 # pin @sha256:<digest>", out)
        changes.append("Upgrade OpenSSL 3.0 Ubuntu base image to Ubuntu 26.04 (OpenSSL 3.5+) and pin by @sha256 digest")
    if re.search(r"(?im)^FROM\s+debian:(?:11|12|bullseye|bookworm)\b", out):
        out = re.sub(r"(?im)^(FROM\s+)debian:(?:11|12|bullseye|bookworm)\S*", r"\1debian:13-slim # pin @sha256:<digest>", out)
        changes.append("Upgrade Debian base image to Debian 13 (Trixie, OpenSSL 3.5+) and pin by @sha256 digest")
    if re.search(r"(?im)NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0", out):
        out = re.sub(r"(?im)^[^\n]*NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0[^\n]*\n?", "", out)
        changes.append("Remove insecure NODE_TLS_REJECT_UNAUTHORIZED=0")
    if re.search(r"\bcurl\b[^\n]*(?:\s-k\b|--insecure)", out):
        out = re.sub(r"(\bcurl\b[^\n]*?)(?:[ \t]+-k\b|[ \t]+--insecure\b)", r"\1 --tlsv1.3", out)  # NOSONAR - bounded single-line curl arg
        changes.append("Replace curl -k/--insecure with --tlsv1.3")
    return out, changes, "docker build . && docker run --rm <image> openssl version"


def _fix_terraform(text: str, profile: str) -> tuple[str, list[str], str]:
    out = text
    changes: list[str] = []
    if re.search(r'(?i)ssl_policy[ \t]*=[ \t]*"[^"]*(?:TLS-1-[012]|2015|2016)[^"]*"', out):  # NOSONAR - bounded HCL attribute
        out = re.sub(r'(?i)(ssl_policy\s*=\s*)"[^"]*"', r'\1"ELBSecurityPolicy-TLS13-1-3-2021-06"', out)
        changes.append("Upgrade ALB/ELB ssl_policy to TLS 1.3-only policy")
    if re.search(r"(?i)storage_encrypted\s*=\s*false\b", out):
        out = re.sub(r"(?i)(storage_encrypted\s*=\s*)false\b", r"\1true", out)
        changes.append("Enable storage_encrypted = true (AES-256)")
    if re.search(r'(?i)(customer_master_key_spec|key_spec)\s*=\s*"RSA_\d+"', out):
        out = re.sub(r'(?i)((?:customer_master_key_spec|key_spec)\s*=\s*)"RSA_\d+"', r'\1"ML_DSA_87" # or "ML_KEM_1024" for KEM', out)
        changes.append("Upgrade AWS KMS key_spec from RSA to CNSA 2.0 ML_DSA_87 / ML_KEM_1024")
    return out, changes, "terraform plan && pqc_audit_codebase(mode='files', files=[...], profile='S')"


def _fix_python(text: str, profile: str) -> tuple[str, list[str], str]:
    out = text
    changes: list[str] = []
    if re.search(r"\bhashlib\.(?:md5|sha1)\b", out):
        out = re.sub(r"\bhashlib\.(?:md5|sha1)\b", "hashlib.sha512", out)
        changes.append("Replace hashlib.md5/sha1 with CNSA 2.0 hashlib.sha512")
    if re.search(r"\bmodes\.(?:ECB|CBC)\(\)", out):
        out = re.sub(r"\bmodes\.(?:ECB|CBC)\(\)", "modes.GCM(nonce)  # use 96-bit unique secrets.token_bytes(12)", out)
        changes.append("Replace ECB/CBC mode with authenticated AES-256-GCM")
    if re.search(r"\bTLSVersion\.(?:TLSv1|TLSv1_1|TLSv1_2)\b", out):
        out = re.sub(r"\bTLSVersion\.(?:TLSv1|TLSv1_1|TLSv1_2)\b", "TLSVersion.TLSv1_3", out)
        changes.append("Raise SSLContext minimum_version floor to TLSVersion.TLSv1_3")
    if re.search(r"\bverify\s*=\s*False\b", out):
        out = re.sub(r"\bverify\s*=\s*False\b", "verify=True", out)
        changes.append("Re-enable TLS certificate verification (verify=True)")
    if re.search(r"""['"]verify_signature['"]\s*:\s*False\b""", out):
        out = re.sub(r"""(['"]verify_signature['"]\s*:\s*)False\b""", r"\1True", out)
        changes.append("Re-enable JWT signature verification")
    return out, changes, "pytest && pqc_audit_codebase(mode='files', files=[...], profile='S')"


_FIXERS = {
    "openssl": _fix_openssl,
    "traefik": _fix_traefik,
    "nginx": _fix_nginx,
    "postgres": _fix_postgres,
    "sshd": _fix_sshd,
    "swanctl": _fix_swanctl,
    "dockerfile": _fix_dockerfile,
    "terraform": _fix_terraform,
    "python": _fix_python,
}


def generate_fix(kind: str, text: str, *, profile: str = "S") -> dict[str, Any]:
    """Generate a read-only CNSA 2.0 remediation unified diff, change list, and rollback plan."""
    k = (kind or "").strip().lower()
    if k not in _FIXERS:
        raise RemediationError(f"Unknown kind '{kind}'; choose one of: {', '.join(SUPPORTED_KINDS)}")
    if profile not in ("S", "T"):
        raise RemediationError("profile must be 'S' or 'T'")
    if not isinstance(text, str) or not text.strip():
        raise RemediationError("text must be non-empty")
    if len(text) > 100_000:
        raise RemediationError("text exceeds 100,000 character safety cap")
    if contains_secret(text) or "PRIVATE KEY-----" in text:
        raise RemediationError("Secret or private key material detected in input; redact secrets before generating fixes and rotate exposed keys")

    patched, changes, verify_cmd = _FIXERS[k](text, profile)
    diff_str = _diff(k, text, patched)
    return {
        "kind": k,
        "profile": profile,
        "changed": patched != text,
        "changes": changes,
        "unified_diff": diff_str,
        "patched_text": patched,
        "verify_command": verify_cmd,
        "rollback_steps": [
            f"Back up the original {k} file before applying this patch.",
            "Apply in a staging/canary environment first with a verified break-glass path.",
            "If clients fail to negotiate TLS 1.3 / ML-KEM, restore the backup and record a dated exception (pqc_verify_compliance(check='exceptions')).",
        ],
        "fact_ids": ["cnsa2-algorithms", "cnsa2-profiles", "omb-m2615"],
    }
