# Copyright 2026 Tyrvant Technologies LLC / The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Standardized error code catalog (PQC-E100 to PQC-E599) and diagnostic helpers.

Every failure surfaced by `pqc-setup doctor`, `pqc_health_check`, and `gap.classify_fail`
maps to a stable code in `ERROR_CATALOG` documented in `docs/ERROR-CODES.md`.
Codes never include secrets, credentials, or sensitive host paths.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ErrorSpec:
    code: str
    category: str
    title: str
    hint: str
    docs_anchor: str


ERROR_CATALOG: dict[str, ErrorSpec] = {
    # 1xx: Environment, Setup & Storage
    "PQC-E101": ErrorSpec(
        code="PQC-E101",
        category="environment",
        title="Unsupported Python version",
        hint="Install Python 3.12 or newer (Python 3.14+ recommended) and reinstall via `uv tool install pqc-posture-mcp`.",
        docs_anchor="pqc-e101",
    ),
    "PQC-E102": ErrorSpec(
        code="PQC-E102",
        category="environment",
        title="Skills SHA-512 manifest mismatch",
        hint="Reinstall from a signed release (`uv tool install --reinstall pqc-posture-mcp`) or restore the unmodified content directory.",
        docs_anchor="pqc-e102",
    ),
    "PQC-E103": ErrorSpec(
        code="PQC-E103",
        category="environment",
        title="Malformed client configuration file",
        hint="Fix the syntax error in the AI client's JSON/TOML config file, or run `pqc-setup install --client print` to paste manually.",
        docs_anchor="pqc-e103",
    ),
    "PQC-E104": ErrorSpec(
        code="PQC-E104",
        category="storage",
        title="CBOM data directory not writable or unsafe",
        hint="Point PQC_DATA_DIR to a private, non-symlink directory owned by your user (chmod 0700 on Unix) and retry.",
        docs_anchor="pqc-e104",
    ),
    # 2xx: Scope, Authorization & Governance
    "PQC-E201": ErrorSpec(
        code="PQC-E201",
        category="scope",
        title="Scan not authorized",
        hint="Set authorized_to_scan=true only for systems you own or are authorized in writing to test.",
        docs_anchor="pqc-e201",
    ),
    "PQC-E202": ErrorSpec(
        code="PQC-E202",
        category="scope",
        title="Target outside probe allowlist",
        hint="If you own this target, add its CIDR or exact hostname to PQC_ALLOWED_TARGETS on the server, then retry. Do not add systems you do not own.",
        docs_anchor="pqc-e202",
    ),
    "PQC-E203": ErrorSpec(
        code="PQC-E203",
        category="scope",
        title="Address or request not valid",
        hint="Check the address: it must be a bare hostname or IP that resolves to a probeable non-denied address (cloud metadata and link-local addresses are always refused).",
        docs_anchor="pqc-e203",
    ),
    "PQC-E204": ErrorSpec(
        code="PQC-E204",
        category="auth",
        title="Insufficient authentication or RBAC scope",
        hint="Configure a valid bearer token with the required scope (pqc:read, pqc:write, or pqc:ack_backslide) in MCP_TOKENS_FILE.",
        docs_anchor="pqc-e204",
    ),
    "PQC-E205": ErrorSpec(
        code="PQC-E205",
        category="governance",
        title="Tool arguments exceed safety limit",
        hint="Reduce the payload size (for example redact comments or split large batches) to fit within MCP_MAX_ARGS.",
        docs_anchor="pqc-e205",
    ),
    # 3xx: Network & Protocol Probes
    "PQC-E301": ErrorSpec(
        code="PQC-E301",
        category="network",
        title="Connection refused",
        hint="Nothing is listening on that port. Probe the right port (for example 443 or 8443 for TLS, 22 for SSH).",
        docs_anchor="pqc-e301",
    ),
    "PQC-E302": ErrorSpec(
        code="PQC-E302",
        category="network",
        title="Timed out or filtered",
        hint="A firewall or VLAN rule is probably dropping the connection, or this is not the expected service. Check the path from the probe host, then retry with timeout_s 15.",
        docs_anchor="pqc-e302",
    ),
    "PQC-E303": ErrorSpec(
        code="PQC-E303",
        category="protocol",
        title="No TLS 1.3 answer",
        hint="No TLS 1.3 key exchange answered. The port may not be TLS, the host may need SNI, or it may offer TLS 1.2 only. Retry with sni set to the hostname; if it is TLS 1.2 only, enable TLS 1.3 first.",
        docs_anchor="pqc-e303",
    ),
    "PQC-E304": ErrorSpec(
        code="PQC-E304",
        category="protocol",
        title="SSH or IKEv2 protocol mismatch",
        hint="Confirm the target port speaks SSH (TCP 22) or IKEv2 (UDP 500/4500) and is reachable without NAT/firewall drops.",
        docs_anchor="pqc-e304",
    ),
    # 4xx: Cryptography, OpenSSL & FIPS 140-3
    "PQC-E401": ErrorSpec(
        code="PQC-E401",
        category="crypto",
        title="OpenSSL 3.5+ not detected for live ML-KEM TLS handshakes",
        hint="Install OpenSSL 3.5+ on PATH, run Python 3.15+ / PQC_HANDSHAKE_PYTHON with OpenSSL 3.5+, or use the official GHCR container image for full live ML-KEM-768/1024 handshake verification. Offline tools, math solvers, and SSH/config linting work without OpenSSL 3.5+.",
        docs_anchor="pqc-e401",
    ),
    "PQC-E402": ErrorSpec(
        code="PQC-E402",
        category="crypto",
        title="FIPS 140-3 host posture not active",
        hint="Run on a FIPS-enabled OS (Ubuntu Pro FIPS 24.04 or RHEL 9 FIPS) using system Python (`uv --python-preference only-system`) or remove PQC_FIPS_STRICT=1 for non-FIPS hosts. See docs/FIPS-140-3-INSTALL.md.",
        docs_anchor="pqc-e402",
    ),
    "PQC-E403": ErrorSpec(
        code="PQC-E403",
        category="crypto",
        title="Invalid certificate PEM or secret material rejected",
        hint="Provide public X.509 certificate PEM blocks only; redact all private keys, PSKs, and passwords before passing inputs.",
        docs_anchor="pqc-e403",
    ),
    # 5xx: Parsing, Input Validation & General
    "PQC-E501": ErrorSpec(
        code="PQC-E501",
        category="input",
        title="Config not parsed",
        hint="The config text had no recognisable crypto section. Paste the full block with keys redacted.",
        docs_anchor="pqc-e501",
    ),
    "PQC-E502": ErrorSpec(
        code="PQC-E502",
        category="input",
        title="Invalid parameter or schema",
        hint="Verify the tool parameter types, ranges, and required keys against the tool schema.",
        docs_anchor="pqc-e502",
    ),
    "PQC-E599": ErrorSpec(
        code="PQC-E599",
        category="general",
        title="Unclassified error",
        hint="Inspect the raw error message and run `pqc-setup doctor --json` (or the `pqc_health_check` tool) to gather safe diagnostics.",
        docs_anchor="pqc-e599",
    ),
}

# Maps gap.classify_fail `fail_reason` slugs to stable PQC-E* error codes.
FAIL_REASON_TO_CODE: dict[str, str] = {
    "not_authorized": "PQC-E201",
    "not_allowlisted": "PQC-E202",
    "invalid_target": "PQC-E203",
    "refused": "PQC-E301",
    "timeout_or_filtered": "PQC-E302",
    "no_tls13_groups": "PQC-E303",
    "config_not_parsed": "PQC-E501",
    "pq_unverified": "PQC-E401",
    "unknown": "PQC-E599",
}


def error_spec(code: str) -> ErrorSpec:
    """Return the ErrorSpec for `code`, falling back safely to PQC-E599."""
    return ERROR_CATALOG.get(code, ERROR_CATALOG["PQC-E599"])


def error_code_for_fail_reason(reason: str) -> str:
    """Return the stable `PQC-E*` code for a `gap.classify_fail` reason."""
    return FAIL_REASON_TO_CODE.get(reason, "PQC-E599")


def format_error(code: str, detail: str = "") -> str:
    """Format a concise user-facing error line prefixed with `[PQC-E###]`."""
    spec = error_spec(code)
    suffix = f" — {detail}" if detail else ""
    return f"[{spec.code}] {spec.title}{suffix}. Hint: {spec.hint}"


def catalog_as_dicts() -> list[dict[str, str]]:
    """Return the full catalog sorted by code as plain JSON-serializable dicts."""
    return [
        {
            "code": s.code,
            "category": s.category,
            "title": s.title,
            "hint": s.hint,
            "docs": f"docs/ERROR-CODES.md#{s.docs_anchor}",
        }
        for _, s in sorted(ERROR_CATALOG.items())
    ]
