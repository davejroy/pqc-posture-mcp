# Copyright 2026 Tyrvant Technologies LLC / The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Unified v2.0.0 15-tool MCP surface (`pqc_<verb>_<noun>`) for pqc-posture-mcp.

Consolidates the v1.x 35-tool surface into 15 cleanly scoped, uniformly named
`pqc_<verb>_<noun>` tools (plus opt-in `pqc_acknowledge_backslide` for human-only
backslide acknowledgement), cutting LLM context overhead by ~60% while retaining
100% of capabilities, strict per-tool RBAC scopes (`pqc:read`, `pqc:write`,
`pqc:ack_backslide`), and TDQS Grade A (`5/5` across all 4 coherence dimensions).
"""

from __future__ import annotations

import asyncio
import functools
import inspect
import os
import weakref
from collections.abc import Callable
from typing import Annotated, Any, Literal

from fastmcp import FastMCP
from fastmcp.exceptions import ToolError
from pydantic import ConfigDict, Field, ValidationError, validate_call

from pqc_posture_mcp import scheduler
from pqc_posture_mcp.untrusted import sanitize_text

RO = {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False}
RO_NET = {**RO, "openWorldHint": True}
WRITE = {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False}
WRITE_CBOM = {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": True}

PROFILE = Annotated[Literal["S", "T"], Field(description="Target compliance profile: S (strict CNSA 2.0, default) or T (transition).")]
HOST_OPT = Annotated[str | None, Field(description="Authorized target hostname or IP literal (e.g. 192.0.2.10 or proxy.example.internal).", max_length=253)]
TIMEOUT = Annotated[float, Field(ge=0.5, le=15, description="Per-probe handshake timeout budget in seconds (0.5 to 15).")]
AUTHORIZED = Annotated[bool, Field(description="Must be true to confirm you own the target or hold written authorization to probe it.")]


class HandlerCollector:
    """Captures internal v1 handler functions while forwarding resources and prompts to FastMCP."""

    def __init__(self, mcp: FastMCP) -> None:
        self._mcp = mcp
        self.handlers: dict[str, Callable[..., Any]] = {}

    def tool(self, *args: Any, **kwargs: Any) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
        def _decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
            # The v2 tools call these v1 handlers directly, bypassing FastMCP's argument
            # validation. validate_call re-applies every v1 Field limit (ports, timeouts, ranges).
            self.handlers[fn.__name__] = _validated(fn)
            return fn
        return _decorator

    def resource(self, *args: Any, **kwargs: Any) -> Any:
        return self._mcp.resource(*args, **kwargs)

    def prompt(self, *args: Any, **kwargs: Any) -> Any:
        return self._mcp.prompt(*args, **kwargs)


def _validated(fn: Callable[..., Any]) -> Callable[..., Any]:
    try:
        return validate_call(config=ConfigDict(arbitrary_types_allowed=True))(fn)
    except Exception:  # noqa: BLE001 - an unvalidatable signature keeps the raw handler
        return fn


def _safe_error_text(text: str) -> str:
    """ToolError text never carries raw markup: strip controls and escape angle brackets."""
    clean = sanitize_text(str(text), max_len=400)
    return clean.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _validation_message(exc: ValidationError) -> str:
    """Field locations and reasons only; never the rejected input value (no reflection)."""
    parts = []
    for err in exc.errors(include_input=False, include_url=False)[:5]:
        loc = ".".join(str(x) for x in err.get("loc", ()) if x != "v__args") or "argument"
        parts.append(f"{loc}: {err.get('msg', 'invalid')}")
    return "invalid arguments: " + "; ".join(parts)


async def _call(fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
    """Run a v1 handler without blocking the event loop.

    Sync handlers (probes open sockets and spawn subprocesses) run in a worker thread via
    asyncio.to_thread, so one slow probe never stalls pqc_check_health or other calls.
    """
    try:
        if inspect.iscoroutinefunction(fn) or inspect.iscoroutinefunction(getattr(fn, "__wrapped__", None)):
            res = fn(*args, **kwargs)
        else:
            res = await asyncio.to_thread(functools.partial(fn, *args, **kwargs))
        if inspect.isawaitable(res):
            return await res
        return res
    except ValidationError as exc:
        raise ToolError(_validation_message(exc)) from None
    except ToolError as exc:
        raise ToolError(_safe_error_text(str(exc))) from exc


DEFAULT_MAX_CONCURRENT_PROBES = 4
_PROBE_SEMAPHORES: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Semaphore] = weakref.WeakKeyDictionary()


def max_concurrent_probes() -> int:
    """Server-wide cap on live probe calls running at once (PQC_MAX_CONCURRENT_PROBES, default 4)."""
    try:
        return max(1, int(os.environ.get("PQC_MAX_CONCURRENT_PROBES", DEFAULT_MAX_CONCURRENT_PROBES)))
    except ValueError:
        return DEFAULT_MAX_CONCURRENT_PROBES


def _probe_semaphore() -> asyncio.Semaphore:
    loop = asyncio.get_running_loop()
    sem = _PROBE_SEMAPHORES.get(loop)
    if sem is None:
        sem = asyncio.Semaphore(max_concurrent_probes())
        _PROBE_SEMAPHORES[loop] = sem
    return sem


async def _probe_call(fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
    """`_call` for live network probes, bounded by the server-wide probe semaphore."""
    async with _probe_semaphore():
        return await _call(fn, *args, **kwargs)


_AUDIENCE_V1 = {"gov_only": "government", "citizen": "general"}
_LINT_ROLE_V1 = {"server": "ui", "client": "ui"}


def _drift_observations(observations: list[dict[str, Any]] | None) -> list[dict[str, Any]] | None:
    """The v2 schema documents `timestamp`; the drift engine reads `at`. Accept both."""
    if observations is None:
        return None
    out: list[dict[str, Any]] = []
    for o in observations:
        if isinstance(o, dict) and "at" not in o and "timestamp" in o:
            o = {**o, "at": o["timestamp"]}
        out.append(o)
    return out


def register(
    mcp: FastMCP,
    handlers: dict[str, Callable[..., Any]],
    *,
    write_auth: Any = None,
    ack_auth: Any = None,
    enable_ack_backslide: bool = False,
) -> None:
    """Register the 15 unified v2.0.0 `pqc_<verb>_<noun>` tools onto `mcp`."""

    @mcp.tool(annotations={**RO_NET, "title": "Probe network endpoints for PQC"}, tags={"probe", "network"}, timeout=300)
    async def pqc_probe_network(
        protocol: Annotated[Literal["tls", "ssh", "ike", "tls_versions", "many"], Field(description="Protocol mode: tls (TLS 1.3 ML-KEM Finished-verified), ssh (SSH KEX/NEWKEYS), ike (UDP IKEv2 RFC 9370 ADDKE1), tls_versions (SSL/TLS protocol floor & TLS 1.2 suites), or many (parallel batch sweep).")],
        authorized_to_scan: AUTHORIZED = False,
        host: HOST_OPT = None,
        port: Annotated[int | None, Field(ge=1, le=65535, description="Target TCP/UDP port (defaults: 443 for tls/tls_versions, 22 for ssh, 500 for ike; ike accepts only 500 or 4500). The operator's PQC_ALLOWED_PORTS limits which ports may be probed.")] = None,
        targets: Annotated[list[dict[str, Any]] | None, Field(description="For protocol='many': list of {host, port, protocol, sni?} targets (max 32).", max_length=32)] = None,
        sni: Annotated[str | None, Field(description="Optional TLS SNI hostname when probing by IP.", max_length=253)] = None,
        starttls: Annotated[Literal["none", "postgres"], Field(description="For protocol='tls' or 'tls_versions': STARTTLS wrapper (none or postgres).")] = "none",
        groups: Annotated[list[Annotated[str, Field(max_length=64)]] | None, Field(description="For protocol='tls': optional list of TLS 1.3 key-exchange groups to test (max 16).", max_length=16)] = None,
        audience: Annotated[Literal["gov_only", "citizen"], Field(description="For protocol='tls_versions': SP 800-52r2 audience profile.")] = "gov_only",
        enumerate_suites: Annotated[bool, Field(description="For protocol='tls_versions': enumerate TLS 1.2 cipher suites.")] = True,
        timeout_s: TIMEOUT = 5.0,
    ) -> dict:
        """Probe authorized network endpoints over TLS 1.3, SSH, or UDP IKEv2 for post-quantum readiness.

        When to use vs. sibling tools: Use this for live network handshakes and batch sweeps;
        use `pqc_inspect_certificates` for X.509 certificate chains, or `pqc_lint_configuration`
        and `pqc_audit_codebase` for offline checks without network access.

        Returns a structured grade (`S`..`C`, `FAIL`, or `UNVERIFIED` when PQ is advertised but not confirmed), plain-English legend, `gap` guidance,
        and SHA-512 integrity metadata. Refuses unauthorized or out-of-scope targets.
        """
        if protocol == "many":
            if not targets:
                raise ToolError("targets is required when protocol='many'")
            tok = scheduler.SHARED_PROBE_SEMAPHORE.set(_probe_semaphore())
            try:
                return await _call(
                    handlers["pqc_probe_many"],
                    targets=targets,
                    authorized_to_scan=authorized_to_scan,
                    timeout_s=timeout_s,
                )
            finally:
                scheduler.SHARED_PROBE_SEMAPHORE.reset(tok)
        if not host:
            raise ToolError(f"host is required when protocol='{protocol}'")
        if protocol == "tls":
            return await _probe_call(
                handlers["pqc_probe_tls"],
                host=host,
                authorized_to_scan=authorized_to_scan,
                port=port or 443,
                sni=sni,
                starttls=starttls,
                groups=groups,
                timeout_s=timeout_s,
            )
        if protocol == "ssh":
            return await _probe_call(
                handlers["pqc_probe_ssh"],
                host=host,
                authorized_to_scan=authorized_to_scan,
                port=port or 22,
                timeout_s=timeout_s,
            )
        if protocol == "ike":
            return await _probe_call(
                handlers["pqc_probe_ike"],
                host=host,
                authorized_to_scan=authorized_to_scan,
                port=port or 500,
                timeout=min(timeout_s, 10.0),
            )
        return await _probe_call(
            handlers["pqc_probe_tls_versions"],
            host=host,
            authorized_to_scan=authorized_to_scan,
            port=port or 443,
            sni=sni,
            starttls=starttls,
            audience=_AUDIENCE_V1.get(audience, audience),
            enumerate_suites=enumerate_suites,
            timeout=timeout_s,
        )

    @mcp.tool(annotations={**RO_NET, "title": "Inspect X.509 certificates for PQC"}, tags={"probe", "pki"}, timeout=30)
    async def pqc_inspect_certificates(
        pem: Annotated[str | None, Field(description="Offline PEM-encoded public X.509 certificate chain (never paste private keys).", max_length=65536)] = None,
        host: HOST_OPT = None,
        port: Annotated[int, Field(ge=1, le=65535, description="Live TLS port when inspecting by host (default 443).")] = 443,
        sni: Annotated[str | None, Field(description="Optional TLS SNI hostname when inspecting by IP.", max_length=253)] = None,
        timeout_s: TIMEOUT = 5.0,
        authorized_to_scan: AUTHORIZED = False,
    ) -> dict:
        """Inspect X.509 certificate chains (offline PEM or live TLS) for PQC signature and key OIDs.

        Provide either `pem` for zero-network offline inspection (never paste private keys; inputs
        with private key headers are refused) or `host` with `authorized_to_scan=True` (and optional
        `port`/`sni`/`timeout_s`) to fetch a live TLS peer chain without modifying the remote host.

        When to use vs. sibling tools: Use this to classify leaf/chain algorithms (ML-DSA, SLH-DSA,
        LMS/XMSS, RSA, ECDSA) and expiry risk; use `pqc_probe_network` to test TLS/SSH/IKEv2 key
        exchange, or `pqc_audit_codebase` to scan PEM files inside a repository.

        Returns per-certificate key/signature OID classifications, quantum-safety flags, validity
        dates, and SHA-512 fingerprints; raises ToolError on refused private keys or denied hosts.
        """
        return await _probe_call(
            handlers["pqc_inspect_certs"],
            host=host,
            port=port,
            sni=sni,
            pem=pem,
            authorized_to_scan=authorized_to_scan,
            timeout=timeout_s,
        )

    @mcp.tool(annotations={**RO, "title": "Audit codebase and IaC for crypto"}, tags={"code", "inventory"}, timeout=60)
    async def pqc_audit_codebase(
        files: Annotated[list[dict[str, str]] | None, Field(description="Inline list of {path, content} files to audit (max 200 files). Never include real secrets.", max_length=200)] = None,
        directory: Annotated[str | None, Field(description="Local directory path under operator-allowlisted PQC_CODE_SCAN_ROOTS.", max_length=400)] = None,
        profile: PROFILE = "S",
        include_docs: Annotated[bool, Field(description="Audit fenced code/config snippets in Markdown and Jupyter (.ipynb) notebooks.")] = True,
        include_tests: Annotated[bool, Field(description="Include test files and fixtures in findings (excluded from production verdict).")] = True,
        include_pqc_ready: Annotated[bool, Field(description="Include informational PQC-ready findings.")] = True,
    ) -> dict:
        """Audit source code, IaC, YAML, Dockerfiles, Terraform, Nginx, PEM, Markdown, and notebooks.

        When to use vs. sibling tools: Use this for multi-file SAST/IaC cryptographic discovery;
        use `pqc_lint_configuration` for single service config grading, `pqc_score_readiness`
        for 5-pillar CNSA 2.0 scoring/exports, or `pqc_analyze_sbom` for SBOM version blockers.

        Returns categorized findings, suppressed counts, CBOM candidates, and redacted secret warnings.
        """
        return await _call(
            handlers["pqc_scan_code"],
            files=files,
            directory=directory,
            include_pqc_ready=include_pqc_ready,
            profile=profile,
            include_docs=include_docs,
            include_tests=include_tests,
        )

    @mcp.tool(annotations={**RO, "title": "Lint service configuration for PQC"}, tags={"lint"})
    async def pqc_lint_configuration(
        kind: Annotated[Literal["openssl", "traefik", "postgres", "sshd", "swanctl", "wireguard"], Field(description="Service configuration format to evaluate.")],
        text: Annotated[str, Field(description="Raw configuration text with all keys/secrets REDACTED first.", max_length=65536)],
        profile: PROFILE = "S",
        role: Annotated[Literal["server", "client"], Field(description="Service role for role-sensitive config rules (default server).")] = "server",
    ) -> dict:
        """Lint a service configuration file offline against CNSA 2.0 (Profile S) or Transition (Profile T).

        When to use vs. sibling tools: Use this to grade a single service config (`openssl`, `traefik`,
        `postgres`, `sshd`, `swanctl`, `wireguard`); use `pqc_generate_remediation` to produce a
        read-only unified diff fix, or `pqc_audit_codebase` for multi-file repositories.

        Returns grade, findings, gap guidance, and refuses/redacts embedded secrets.
        """
        # v1 roles are m2m/ui/site/roadwarrior. v2 has always reached lint with a non-m2m role, i.e. the
        # "ui" rules; keep that behaviour now that handler arguments are validated (see _validated).
        return await _call(handlers["pqc_lint_config"], kind=kind, text=text, profile=profile,
                           role=_LINT_ROLE_V1.get(role, "ui"))

    @mcp.tool(annotations={**RO, "title": "Score CNSA 2.0 readiness and export"}, tags={"report", "standards"})
    async def pqc_score_readiness(
        findings: Annotated[list[dict[str, Any]] | None, Field(description="Findings list from pqc_audit_codebase or pqc-scan (max 500).", max_length=500)] = None,
        secrets_found: Annotated[list[dict[str, Any]] | None, Field(description="Optional redacted secret hits list (max 200).", max_length=200)] = None,
        profile: PROFILE = "S",
        system_name: Annotated[str, Field(description="System or repository label for exports.", max_length=120)] = "target-system",
        export_format: Annotated[Literal["summary", "sarif", "oscal", "html", "badge"], Field(description="Export format: summary (JSON + SVG badge), sarif (SARIF 2.1.0), oscal (NIST OSCAL 1.1.2), html (CSP-locked offline report), or badge (SVG).")] = "summary",
        include_stored_cbom: Annotated[bool, Field(description="Factor stored CBOM assets into the readiness score.")] = True,
    ) -> dict:
        """Compute a deterministic 0-100 CNSA 2.0 readiness score (A+..F) and compliance exports.

        Runs offline and read-only (never writes files or probes networks): accepts `findings` and
        optional `secrets_found`, optionally merges stored local CBOM assets (`include_stored_cbom`),
        scores against `profile` (`S` or `T`), and renders `export_format` (`summary`, `sarif`,
        `oscal`, `html`, or `badge`) labeled with `system_name`.

        When to use vs. sibling tools: Use this after `pqc_audit_codebase` or `pqc_analyze_sbom`
        to compute 5-pillar CNSA 2.0 scores, MITRE ATT&CK / OWASP 2025 mappings, and machine-readable
        SARIF/OSCAL/HTML/SVG exports; use `pqc_generate_report` for narrative Markdown gap reports
        or OMB M-26-15 compliance packs.

        Returns numeric score (0-100), letter grade (`A+`..`F`), 5-pillar breakdown, CNSA 2.0
        deadline risk matrix, and requested export payload; idempotent and safe to call repeatedly.
        """
        return await _call(
            handlers["pqc_cnsa_score"],
            findings=findings,
            secrets_found=secrets_found,
            profile=profile,
            system_name=system_name,
            export_format=export_format,
            include_stored_cbom=include_stored_cbom,
        )

    @mcp.tool(annotations={**RO, "title": "Analyze SBOM for PQC version blockers"}, tags={"inventory", "standards"})
    async def pqc_analyze_sbom(
        sbom_json: Annotated[str, Field(description="CycloneDX or SPDX SBOM JSON document string (max 2 MB).", max_length=2_000_000)],
        profile: PROFILE = "S",
    ) -> dict:
        """Analyze a CycloneDX or SPDX SBOM for version-level PQC and CNSA 2.0 library blockers.

        When to use vs. sibling tools: Use this to identify outdated crypto runtimes (OpenSSL <3.5,
        Go <1.26, Node <22.20, strongSwan <6.0.2, PostgreSQL <18) from software bills of materials;
        use `pqc_audit_codebase` to scan source code and IaC directly.

        Returns verdict, deduplicated crypto components, blockers with upgrade hints, and CBOM candidates.
        """
        return await _call(handlers["pqc_ingest_sbom"], sbom_json=sbom_json, profile=profile)

    @mcp.tool(annotations={**RO, "title": "Generate read-only remediation diff"}, tags={"lint", "code"})
    async def pqc_generate_remediation(
        kind: Annotated[Literal["openssl", "traefik", "nginx", "postgres", "sshd", "swanctl", "dockerfile", "terraform", "python"], Field(description="Target configuration or source code kind.")],
        text: Annotated[str, Field(description="Current configuration or source snippet (redact secrets first; inputs with secrets are refused).", max_length=65536)],
        profile: PROFILE = "S",
    ) -> dict:
        """Generate a read-only CNSA 2.0 unified diff, verification command, and rollback steps.

        When to use vs. sibling tools: Use this after `pqc_lint_configuration` or `pqc_audit_codebase`
        to propose minimal, reviewable configuration or code fixes without modifying files on disk.

        Returns unified diff, patched text, verification command, and rollback checklist; refuses secrets.
        """
        return await _call(handlers["pqc_generate_fix"], kind=kind, text=text, profile=profile)

    @mcp.tool(annotations={**RO, "title": "Read CBOM inventory and analytics"}, tags={"cbom", "math"})
    async def pqc_read_cbom(
        action: Annotated[Literal["list", "export", "diversity", "compare", "history"], Field(description="Read action: list (assets & backslides), export (validated CycloneDX 1.6 CBOM + SHA-512), diversity (Shannon entropy & HHI monoculture score), compare (6-axis product lattice posture comparison), or history (stored probe history).")],
        grade: Annotated[str | None, Field(description="For action='list': optional grade filter (e.g. C, H768, S).", max_length=16)] = None,
        system_name: Annotated[str, Field(description="For action='export': system name in CBOM metadata.", max_length=120)] = "pqc-inventory",
        target: Annotated[str | None, Field(description="For action='history': optional target endpoint filter.", max_length=253)] = None,
        limit: Annotated[int, Field(ge=1, le=200, description="For action='history': max history rows (1 to 200).")] = 50,
        previous_grade: Annotated[str | None, Field(description="For action='compare': previous PQC grade (e.g. C, H768, S).", max_length=16)] = None,
        current_grade: Annotated[str | None, Field(description="For action='compare': current PQC grade (e.g. H768, H1024, S).", max_length=16)] = None,
        previous_cert: Annotated[str | None, Field(description="For action='compare': previous certificate algorithm.", max_length=64)] = None,
        current_cert: Annotated[str | None, Field(description="For action='compare': current certificate algorithm.", max_length=64)] = None,
        previous_aes256: Annotated[bool | None, Field(description="For action='compare': previous AES-256 status.")] = None,
        current_aes256: Annotated[bool | None, Field(description="For action='compare': current AES-256 status.")] = None,
        previous_cmvp: Annotated[bool | None, Field(description="For action='compare': previous FIPS 140-3 CMVP status.")] = None,
        current_cmvp: Annotated[bool | None, Field(description="For action='compare': current FIPS 140-3 CMVP status.")] = None,
    ) -> dict:
        """Read the CycloneDX 1.6 CBOM inventory, probe history, assumption diversity, or posture lattice.

        Runs offline and read-only against the local SQLite CBOM store: `action='list'` lists assets
        and backslide flags (optional `grade` filter); `action='export'` renders a validated
        CycloneDX 1.6 JSON CBOM with SHA-512 digest (`system_name`); `action='diversity'` computes
        Shannon entropy and HHI monoculture risk; `action='compare'` evaluates a 6-axis product
        lattice between `previous_grade`/`current_grade` (plus optional cert/AES-256/CMVP fields);
        `action='history'` returns stored probe records filtered by `target` and `limit`.

        When to use vs. sibling tools: Use this for all read-only CBOM queries and mathematical
        posture comparisons; use `pqc_write_cbom` to add, probe-and-record, or unregister entries,
        and `pqc_watch_drift` for statistical E-detector downgrade alerts over probe history.

        Returns structured CBOM rows, validated CycloneDX 1.6 JSON + SHA-512, diversity metrics, or
        lattice comparison verdict; raises ToolError if `action='compare'` omits required grades.
        """
        if action == "list":
            return await _call(handlers["pqc_cbom_list"], grade=grade)
        if action == "export":
            return await _call(handlers["pqc_cbom_export"], system_name=system_name)
        if action == "diversity":
            return await _call(handlers["pqc_cbom_diversity"])
        if action == "compare":
            if not previous_grade or not current_grade:
                raise ToolError("previous_grade and current_grade are required when action='compare'")
            return await _call(
                handlers["pqc_compare_posture"],
                previous_grade=previous_grade,
                current_grade=current_grade,
                previous_cert=previous_cert,
                current_cert=current_cert,
                previous_aes256=previous_aes256,
                current_aes256=current_aes256,
                previous_cmvp=bool(previous_cmvp),
                current_cmvp=bool(current_cmvp),
            )
        return await _call(handlers["pqc_probe_history"], limit=limit, target=target)

    @mcp.tool(annotations={**WRITE_CBOM, "title": "Write CBOM inventory entries"}, tags={"cbom"}, auth=write_auth)
    async def pqc_write_cbom(
        action: Annotated[Literal["add_asset", "update_asset", "record_probe", "remove_asset"], Field(description="Write action: add_asset (manual catalog entry), update_asset (edit metadata of an existing entry in place by asset_id), record_probe (live probe + persist verified grade), or remove_asset (unregister reversible local catalog entry by asset_id). Requires pqc:write scope on HTTP.")],
        asset_id: Annotated[str | None, Field(description="For action='update_asset' or 'remove_asset': asset identifier from pqc_read_cbom action='list'.", max_length=120)] = None,
        name: Annotated[str | None, Field(description="For action='add_asset' or 'record_probe': short asset name. For action='update_asset': new name.", max_length=160)] = None,
        asset_type: Annotated[Literal["protocol", "algorithm", "certificate", "related-crypto-material", "key", "service"], Field(description="For action='add_asset': CycloneDX crypto asset type.")] = "protocol",
        location: Annotated[str | None, Field(description="For action='add_asset': host:port, URL, or file location.", max_length=253)] = None,
        address: Annotated[str | None, Field(description="For action='add_asset': optional canonical host:port address for backslide high-water matching.", max_length=255)] = None,
        host: HOST_OPT = None,
        port: Annotated[int | None, Field(ge=1, le=65535, description="For action='record_probe': target port.")] = None,
        protocol: Annotated[Literal["tls", "ssh", "postgres"], Field(description="For action='record_probe': protocol to probe.")] = "tls",
        authorized_to_scan: AUTHORIZED = False,
        sni: Annotated[str | None, Field(description="For action='record_probe': optional TLS SNI hostname.", max_length=253)] = None,
        algorithms: Annotated[list[Annotated[str, Field(max_length=80)]] | None, Field(description="For action='add_asset': algorithm names (max 30).", max_length=30)] = None,
        cipher_suites: Annotated[list[Annotated[str, Field(max_length=80)]] | None, Field(description="For action='add_asset' or 'update_asset': cipher suite names, e.g. TLS_AES_256_GCM_SHA384 (max 30).", max_length=30)] = None,
        grade: Annotated[str | None, Field(description="For action='add_asset': posture grade (S, H1024, H768, HX, CPSK, C, FAIL, UNVERIFIED).", max_length=16)] = None,
        exception_id: Annotated[str | None, Field(description="Optional documented exception ID (e.g. E-04).", max_length=16)] = None,
        owner: Annotated[str | None, Field(description="Optional asset owner.", max_length=120)] = None,
        notes: Annotated[str | None, Field(description="Optional operator notes (never include secrets).", max_length=500)] = None,
        subject: Annotated[str | None, Field(description="For certificate assets: subject DN.", max_length=253)] = None,
        issuer: Annotated[str | None, Field(description="For certificate assets: issuer DN.", max_length=253)] = None,
        not_after: Annotated[str | None, Field(description="For certificate assets: ISO-8601 expiry timestamp.", max_length=64)] = None,
        sha512_fingerprint: Annotated[str | None, Field(description="For certificate assets: 128-hex SHA-512 fingerprint.", max_length=200)] = None,
        material_type: Annotated[str | None, Field(description="For related-crypto-material: key/PSK material type.", max_length=64)] = None,
        size_bits: Annotated[int | None, Field(ge=64, le=16384, description="For related-crypto-material: key size in bits.")] = None,
        storage: Annotated[str | None, Field(description="For related-crypto-material: storage location (e.g. HSM, secrets manager).", max_length=120)] = None,
        clear: Annotated[list[Literal["owner", "notes", "exception_id", "algorithms", "cipher_suites", "subject", "issuer", "not_after", "sha512_fingerprint", "material_type", "size_bits", "storage"]] | None, Field(description="For action='update_asset': optional field names to remove from the asset.", max_length=12)] = None,
        timeout_s: TIMEOUT = 5.0,
    ) -> dict:
        """Add, edit, probe-and-record, or unregister entries in the local CycloneDX 1.6 CBOM catalog.

        Actions: `action='add_asset'` stores a manual cryptographic asset (requires `name`, optional
        `location`/`address`/`grade`/`algorithms`/certificate/key metadata); `action='update_asset'`
        edits metadata of one existing entry in place by `asset_id` (only the fields passed change,
        `clear` removes fields; grade, location and protocol are never edited, and probe-sourced
        entries accept only name/owner/notes/exception_id); `action='record_probe'`
        executes an allowlisted live TLS/SSH/Postgres handshake (requires `host` and
        `authorized_to_scan=True`, `openWorldHint=True`) and appends a timestamped observation
        (`idempotentHint=False`) with monotonic high-water backslide protection; `action='remove_asset'`
        unregisters a single reversible local catalog entry by `asset_id` without modifying external
        infrastructure or audit history (`destructiveHint=False`).

        When to use vs. sibling tools: Use this to update the local CBOM catalog; use `pqc_read_cbom`
        for read-only exports, history, diversity, or comparisons, and `pqc_probe_network` to run
        ephemeral live probes without persisting them.

        Returns the updated asset record, grade, and backslide status; raises ToolError on missing
        required action fields, unauthorized targets, or invalid metadata. Requires `pqc:write` on HTTP.
        """
        if action == "update_asset":
            if not asset_id:
                raise ToolError("asset_id is required when action='update_asset'")
            return await _call(
                handlers["pqc_cbom_update_asset"],
                asset_id=asset_id,
                name=name,
                owner=owner,
                notes=notes,
                exception_id=exception_id,
                algorithms=algorithms,
                cipher_suites=cipher_suites,
                subject=subject,
                issuer=issuer,
                not_after=not_after,
                sha512_fingerprint=sha512_fingerprint,
                material_type=material_type,
                size_bits=size_bits,
                storage=storage,
                clear=clear,
            )
        if action == "remove_asset":
            if not asset_id:
                raise ToolError("asset_id is required when action='remove_asset'")
            return await _call(handlers["pqc_cbom_remove_asset"], asset_id=asset_id)
        if action == "record_probe":
            if not host:
                raise ToolError("host is required when action='record_probe'")
            return await _probe_call(
                handlers["pqc_cbom_record_probe"],
                host=host,
                port=port or (22 if protocol == "ssh" else (5432 if protocol == "postgres" else 443)),
                protocol=protocol,
                authorized_to_scan=authorized_to_scan,
                name=name,
                sni=sni,
                owner=owner,
                exception_id=exception_id,
                timeout_s=timeout_s,
            )
        if not name:
            raise ToolError("name is required when action='add_asset'")
        return await _call(
            handlers["pqc_cbom_add_asset"],
            name=name,
            asset_type=asset_type,
            location=location,
            address=address,
            host=host,
            algorithms=algorithms,
            cipher_suites=cipher_suites,
            grade=grade,
            exception_id=exception_id,
            owner=owner,
            notes=notes,
            subject=subject,
            issuer=issuer,
            not_after=not_after,
            sha512_fingerprint=sha512_fingerprint,
            material_type=material_type,
            size_bits=size_bits,
            storage=storage,
        )

    if enable_ack_backslide and "pqc_cbom_ack_backslide" in handlers:
        @mcp.tool(annotations={**WRITE, "title": "Acknowledge PQ grade backslide"}, tags={"cbom", "audit"}, auth=ack_auth)
        async def pqc_acknowledge_backslide(
            location: Annotated[str, Field(description="Exact high-water location/endpoint whose probe-confirmed grade drop is being acknowledged.", max_length=253)],
            reason: Annotated[str, Field(description="Human-authored justification for accepting or scheduling remediation of the regression.", max_length=500)],
        ) -> dict:
            """Record a human-only audit acknowledgement for a probe-confirmed PQC grade regression.

            When to use vs. sibling tools: Only invoked by an authorized human operator (never
            automated agents) with `pqc:ack_backslide` scope (HTTP) or `PQC_ENABLE_ACK_BACKSLIDE=1`
            (stdio). Does not clear or suppress the high-water backslide flag.
            """
            return await _call(handlers["pqc_cbom_ack_backslide"], location=location, reason=reason)

    @mcp.tool(annotations={**RO_NET, "title": "Verify standards, CMVP, and KMS agility"}, tags={"standards", "cmvp", "kms"})
    async def pqc_verify_compliance(
        check: Annotated[Literal["cmvp", "kms_agility", "profile", "facts_search", "facts_freshness", "exceptions", "zt_touchpoints"], Field(description="Compliance lookup: cmvp (FIPS 140-3 certificate PQC check), kms_agility (OMB M-26-15 App. A Sec. 5 KMS/HSM metadata check), profile (Profile S/T reference table), facts_search (verified PQC fact register), facts_freshness (staleness alarm), exceptions (documented exception register), or zt_touchpoints (OMB M-26-15 Zero-Trust pillar touchpoints).")],
        query: Annotated[str | None, Field(description="For check='facts_search', 'cmvp' (cert number), 'exceptions' (ID like E-04), or 'zt_touchpoints' (pillar).", max_length=200)] = None,
        profile: PROFILE = "S",
        keys: Annotated[list[dict[str, Any]] | None, Field(description="For check='kms_agility': list of KMS/HSM key metadata dicts (never paste key material; max 500).", max_length=500)] = None,
        live: Annotated[bool, Field(description="For check='cmvp': allow optional live NIST CMVP lookup if not in offline register.")] = False,
        max_age_days: Annotated[int, Field(ge=1, le=365, description="For check='facts_freshness' or 'kms_agility': staleness/rotation threshold in days (default 60).")] = 60,
    ) -> dict:
        """Look up primary-verified PQC standards, FIPS 140-3 CMVP modules, exceptions, and KMS agility.

        Checks: `check='cmvp'` inspects a FIPS 140-3 certificate number in `query` (offline register
        first, optional `live=True` NIST lookup); `check='kms_agility'` audits KMS/HSM key metadata
        in `keys` (refuses secret key material, uses `max_age_days`); `check='profile'` returns NSA
        CNSA 2.0 `profile` (`S` or `T`) targets; `check='facts_search'` / `facts_freshness` query
        dated primary-source facts; `check='exceptions'` lists or looks up exception IDs (e.g. `E-04`);
        `check='zt_touchpoints'` returns OMB M-26-15 Zero-Trust policy touchpoints.

        When to use vs. sibling tools: Use this for authoritative standards facts, CMVP lookups, and
        OMB M-26-15 policy checklists; use `pqc_verify_zero_trust` for mathematical topology, min-cut,
        and 4D firewall proofs; use `pqc_score_readiness` for quantitative 0-100 CNSA 2.0 scoring
        and SARIF/OSCAL/HTML exports; use `pqc_generate_report` for executive Markdown narratives.

        Returns dated primary-source facts, CMVP status, exception triggers, or KMS agility findings;
        raises ToolError on invalid certificate numbers or missing `keys`.
        """
        if check == "cmvp":
            raw_cert = (query or "").strip().lstrip("#")
            cert_num = int(raw_cert) if raw_cert.isdigit() else 0
            return await _call(handlers["pqc_cmvp_lookup"], certificate=cert_num, live=live)
        if check == "kms_agility":
            if not keys:
                raise ToolError("keys metadata list is required when check='kms_agility'")
            return await _call(handlers["pqc_check_kms_agility"], keys=keys, max_age_days=max(max_age_days, 30))
        if check == "profile":
            return await _call(handlers["pqc_get_profile"], profile=profile)
        if check == "facts_search":
            return await _call(handlers["pqc_search_facts"], query=query or "")
        if check == "facts_freshness":
            return await _call(handlers["pqc_facts_freshness"], max_age_days=max_age_days)
        if check == "exceptions":
            if query:
                return await _call(handlers["pqc_get_exception"], exception_id=query)
            return await _call(handlers["pqc_list_exceptions"])
        return await _call(handlers["pqc_zt_touchpoints"], pillar=query)

    @mcp.tool(annotations={**RO, "title": "Generate PQC gap report or evidence pack"}, tags={"report"})
    async def pqc_generate_report(
        kind: Annotated[Literal["gap_report", "evidence_pack"], Field(description="Report type: gap_report (11-section Markdown PQC gap report) or evidence_pack (OMB M-26-15 / EO 14412 / M-22-09 executive compliance evidence pack).")],
        profile: PROFILE = "S",
        system_name: Annotated[str, Field(description="System or organization name for report header.", max_length=120)] = "target-system",
        source: Annotated[Literal["last_run", "history", "cbom", "results"], Field(description="For kind='gap_report': input source (last_run, history, cbom, or inline results).")] = "last_run",
        results: Annotated[list[dict[str, Any]] | None, Field(description="Optional inline probe results list (max 200).", max_length=200)] = None,
        zt_statuses: Annotated[dict[str, Literal["met", "partial", "not_met", "not_applicable", "unknown"]] | None, Field(description="For kind='evidence_pack': optional Zero-Trust touchpoint status overrides.")] = None,
    ) -> dict:
        """Render an 11-section PQC Markdown gap report or OMB M-26-15 / EO 14412 evidence pack.

        Runs offline and read-only (never probes networks or writes files): `kind='gap_report'`
        builds an 11-section Markdown assessment from `source` (`last_run`, `history`, `cbom`, or
        inline `results`) graded against `profile` (`S` or `T`); `kind='evidence_pack'` assembles
        an OMB M-26-15 / EO 14412 / M-22-09 executive compliance pack incorporating optional
        `zt_statuses` pillar overrides and `system_name` branding.

        When to use vs. sibling tools: Use this for executive narrative compliance reports;
        use `pqc_score_readiness` for quantitative 0-100 CNSA 2.0 scoring, SARIF 2.1.0,
        NIST OSCAL 1.1.2, or HTML/SVG exports, and `pqc_verify_compliance` for raw standards facts.

        Returns formatted Markdown report text, executive summary counts, Tyrvant branding
        (overridable via `PQC_BRAND`), and SHA-512 integrity digest; idempotent and read-only.
        """
        if kind == "evidence_pack":
            return await _call(handlers["pqc_evidence_pack"], system_name=system_name, zt_statuses=zt_statuses)
        return await _call(
            handlers["pqc_gap_report"],
            source="results" if results is not None else source,
            results=results,
            profile=profile,
            title=system_name,
        )

    @mcp.tool(annotations={**RO, "title": "Verify Zero-Trust topology, segmentation, or firewall"}, tags={"zero-trust", "math"})
    async def pqc_verify_zero_trust(
        mode: Annotated[Literal["topology", "segmentation", "firewall"], Field(description="Verification mode: topology (semiring weakest-link PQC/AAL & lateral paths), segmentation (Gusfield/Gomory-Hu all-pairs min-cut & PEP placement), or firewall (exact 4D packet-header hyper-rectangle shadowing/leak proof).")],
        flows: Annotated[list[dict[str, Any]] | None, Field(description="For mode='topology' or 'segmentation': list of flow/edge dicts (max 500).", max_length=500)] = None,
        nodes: Annotated[list[dict[str, Any]] | None, Field(description="For mode='topology' or 'segmentation': optional list of zone/node dicts (max 200).", max_length=200)] = None,
        untrusted_sources: Annotated[list[Annotated[str, Field(max_length=120)]] | None, Field(description="For mode='topology' or 'segmentation': untrusted source node IDs (max 50).", max_length=50)] = None,
        sensitive_targets: Annotated[list[Annotated[str, Field(max_length=120)]] | None, Field(description="For mode='topology' or 'segmentation': sensitive crown-jewel node IDs (max 50).", max_length=50)] = None,
        rules: Annotated[list[dict[str, Any]] | None, Field(description="For mode='firewall': ordered firewall rule list {id, action, src, dst, proto, port} (max 500).", max_length=500)] = None,
        authorized_flows: Annotated[list[dict[str, Any]] | None, Field(description="For mode='firewall': optional Flow Register authorized flows to verify (max 200).", max_length=200)] = None,
    ) -> dict:
        """Run deterministic Zero-Trust mathematical verifiers (semiring routing, Gomory-Hu min-cut, 4D firewall).

        When to use vs. sibling tools: Use this for formal architecture and firewall policy
        verification; use `pqc_plan_migration` for budgeted rollout scheduling or `pqc_watch_drift`
        for continuous probe-stream monitoring.

        Returns exact weakest-link paths, min-cut PEP edges, or exact 4D shadowed/leaked rule proofs.
        """
        if mode == "firewall":
            if not rules:
                raise ToolError("rules list is required when mode='firewall'")
            return await _call(handlers["zt_verify_firewall_rules"], rules=rules, authorized_flows=authorized_flows)
        if not flows:
            raise ToolError(f"flows list is required when mode='{mode}'")
        if mode == "segmentation":
            return await _call(
                handlers["zt_optimize_segmentation"],
                flows=flows,
                nodes=nodes,
                untrusted_sources=untrusted_sources,
                sensitive_targets=sensitive_targets,
            )
        return await _call(
            handlers["zt_analyze_topology"],
            flows=flows,
            nodes=nodes,
            untrusted_sources=untrusted_sources,
            sensitive_targets=sensitive_targets,
        )

    @mcp.tool(annotations={**RO, "title": "Plan budgeted CNSA 2.0 migration"}, tags={"pqc", "math", "planning"})
    async def pqc_plan_migration(
        assets: Annotated[list[dict[str, Any]], Field(description="Asset list [{id, grade, shelf_life_years, effort_hours, value, depends_on?}] (max 200).", max_length=200)],
        budget_hours: Annotated[float, Field(ge=0.5, le=100_000, description="Total engineering effort budget in hours (0.5 to 100000).")],
        deadline_year: Annotated[int, Field(ge=2026, le=2040, description="Target compliance deadline year (e.g. 2027, 2030, 2031).")] = 2030,
    ) -> dict:
        """Compute a priority-ranked, dependency-ordered CNSA 2.0 migration plan under an effort budget.

        Runs offline and read-only: evaluates `assets` (each with `id`, `grade`, `shelf_life_years`,
        `effort_hours`, `value`, optional `depends_on`) against `budget_hours` and `deadline_year`
        using stochastic Mosca Harvest-Now-Decrypt-Later (X + Y > Z) risk and precedence DAG
        scheduling.

        When to use vs. sibling tools: Use this after discovery (`pqc_probe_network`, `pqc_audit_codebase`,
        or `pqc_read_cbom`) to sequence which systems to migrate first; use `pqc_verify_zero_trust`
        for network topology/firewall proofs and `pqc_generate_remediation` for config/code diffs.

        Returns ordered migration schedule, HNDL risk retired percentage, deferred assets, and
        deadline exposure; raises ToolError on cyclic dependencies or invalid budgets.
        """
        return await _call(handlers["pqc_plan_migration"], assets=assets, budget_hours=budget_hours, deadline_year=deadline_year)

    @mcp.tool(annotations={**RO, "title": "Watch continuous PQC drift via E-detector"}, tags={"pqc", "math", "monitoring"})
    async def pqc_watch_drift(
        observations: Annotated[list[dict[str, Any]] | None, Field(description="Optional chronological probe observations [{grade, timestamp?, endpoint?}] (uses stored probe history if omitted; max 1000).", max_length=1000)] = None,
        target: Annotated[str | None, Field(description="Optional target endpoint filter when reading stored probe history.", max_length=253)] = None,
        min_grade: Annotated[str, Field(description="Minimum compliant grade (default H768; use S for strict CNSA 2.0).", max_length=16)] = "H768",
        alpha: Annotated[float, Field(ge=1e-6, le=0.25, description="False-alarm bound alpha (ARL >= 1/alpha; 1e-6 to 0.25, default 0.01).")] = 0.01,
        p0: Annotated[float, Field(ge=0.001, le=0.5, description="Baseline null non-compliance flake rate p0 (0.001 to 0.5, default 0.02).")] = 0.02,
    ) -> dict:
        """Detect silent PQC downgrades over continuous probe streams using anytime-valid E-detectors.

        Runs offline and read-only: analyzes chronological `observations` (or stored local probe
        history filtered by `target` when `observations` is omitted) against `min_grade` (default
        `H768`, or `S` for strict CNSA 2.0) under false-alarm bound `alpha` and null flake rate `p0`
        using Ville's inequality and a Page/CUSUM E-detector.

        When to use vs. sibling tools: Use this for statistically rigorous compliance drift alerting
        over time; use `pqc_read_cbom(action='history')` for raw probe rows and `pqc_probe_network`
        to collect fresh live handshakes.

        Returns mixture e-value, anytime-valid p-value, Page E-detector statistic, alert flag, and
        observation count; idempotent and safe to call anytime.
        """
        return await _call(
            handlers["pqc_drift_watch"],
            target=target,
            min_grade=min_grade,
            alpha=alpha,
            p0=p0,
            observations=_drift_observations(observations),
        )

    @mcp.tool(annotations={**RO, "title": "Check local PQC tooling health"}, tags={"diagnostics"})
    async def pqc_check_health() -> dict:
        """Run a zero-network read-only self-diagnostic of local OpenSSL 3.5+, FIPS 140-3, CBOM dir, and scope.

        Inspects the local runtime environment only (never opens sockets or modifies files): verifies
        whether OpenSSL 3.5+ ML-KEM groups are available (`PQC-E401`), whether the host/OpenSSL FIPS
        140-3 provider is active, whether the local SQLite CBOM data directory is writable (`PQC-E104`),
        and summarizes the active `PQC_ALLOWED_TARGETS` probe allowlist.

        When to use vs. sibling tools: Use this to diagnose local server/environment readiness before
        running probes; use `pqc_probe_network` to test remote TLS/SSH/IKEv2 endpoints, `pqc_audit_codebase`
        to scan source code and IaC, and `pqc_verify_compliance` for FIPS 140-3 CMVP certificate lookups.

        Returns structured readiness checks, `PQC-E*` error codes, and concrete remediation hints;
        idempotent and safe to call anytime.
        """
        return await _call(handlers["pqc_health_check"])
