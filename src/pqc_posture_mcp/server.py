# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""pqc-posture-mcp: post-quantum posture checks for infrastructure you own.

Run:  pqc-posture-mcp                      (stdio, for Claude Desktop / Claude Code)
      MCP_TRANSPORT=http pqc-posture-mcp   (HTTP behind a TLS reverse proxy; needs MCP_TOKENS_FILE)

Scopes (HTTP): pqc:read for every call, pqc:write for CBOM changes,
pqc:ack_backslide for human acknowledgement of a probe-confirmed grade drop
(not granted to default or stdio agent sessions; PQC_ENABLE_ACK_BACKSLIDE=1
on stdio means the operator is asserting a human is present).
"""

from __future__ import annotations

import ipaddress
import logging
import os
import re
import shutil
import subprocess
from dataclasses import asdict
from typing import Annotated, Any, Literal

from fastmcp import FastMCP
from fastmcp.exceptions import ToolError
from fastmcp.server.auth import AuthProvider, require_scopes
from pydantic import Field

from pqc_mcp_common.runner import add_standard_middleware, serve
from pqc_posture_mcp import __version__, cbom, gap, lint, scheduler, standards, tools_gap, tools_math, tools_v2
from pqc_posture_mcp.cert_strength import cert_strength_from_chain, groups_are_pq_only
from pqc_posture_mcp.integrity import attach_integrity
from pqc_posture_mcp.scope import (
    ScopeError, authorize_probe, canonical_address, check_batch, check_location_syntax,
    check_probe_port, format_endpoint, generic_probe_error, iter_embedded_ips, leading_hostname,
    locations_from_probe, normalize_hostname, parse_ip_literal, parse_location,
)
from pqc_posture_mcp.ssh_probe import SshProbeError, _is_kex_ext, probe_ssh
from pqc_posture_mcp.store import Store
from pqc_posture_mcp.tls_probe import GROUPS, ProbeError, aes256_cipher_suites, probe_tls
from pqc_posture_mcp.untrusted import sanitize_text, wrap_untrusted, wrap_untrusted_list

log = logging.getLogger("pqc_posture_mcp")

# Fields pqc_cbom_update_asset may remove from an asset (module level so FastMCP can resolve it).
CbomClearable = Literal["owner", "notes", "exception_id", "algorithms", "cipher_suites", "subject",
                        "issuer", "not_after", "sha512_fingerprint", "material_type", "size_bits", "storage"]


INSTRUCTIONS = f"""\
Post-quantum posture checks for infrastructure the user owns, measured against
a reference crypto profile: S (strict: CNSA 2.0 algorithms applied now) or
T (transition, for existing systems). Facts checked {standards.CHECKED}.

Use the unified 15-tool v2.0.0 surface (`pqc_<verb>_<noun>`):
- live probes: `pqc_probe_network` (protocol: tls, ssh, ike, tls_versions, many) and
  `pqc_inspect_certificates` (live TLS or offline PEM). Hostnames must be listed in
  PQC_ALLOWED_TARGETS and `authorized_to_scan=true`;
- offline auditing & remediation: `pqc_audit_codebase` (Python AST, YAML/IaC/Docker/TF/Nginx/PEM/MD/ipynb),
  `pqc_lint_configuration`, `pqc_analyze_sbom` (CycloneDX/SPDX version blockers),
  `pqc_score_readiness` (5-pillar CNSA 2.0 score + SARIF/OSCAL/HTML/SVG), and
  `pqc_generate_remediation` (read-only unified diffs). Ask the user to REDACT keys first;
- standards, CMVP & reports: `pqc_verify_compliance` (cmvp, kms_agility, profile, facts_search,
  facts_freshness, exceptions, zt_touchpoints) and `pqc_generate_report` (gap_report, evidence_pack);
- CycloneDX 1.6 CBOM & analytics: `pqc_read_cbom` (list, export, diversity, compare, history)
  and `pqc_write_cbom` (add_asset, record_probe, remove_asset);
- algorithmic Zero-Trust & PQC solvers: `pqc_verify_zero_trust` (topology, segmentation, firewall),
  `pqc_plan_migration` (budget-aware heuristic planner: stochastic Mosca + DAG scheduler), `pqc_watch_drift` (anytime-valid
  Page/CUSUM e-detector), and `pqc_check_health` (zero-network diagnostics).
Grades: S pure ML-KEM-1024 > H1024 > H768 > P768 (pure ML-KEM-768) > HX (sntrup761) > P512 (pure ML-KEM-512) > CPSK > C > FAIL / UNVERIFIED.
UNVERIFIED = post-quantum key exchange advertised but not confirmed by a completed handshake on
this probe host; it is scored like FAIL (never meets a profile) but shown separately.
Explain grades in plain English using `legend` / `plain` fields, never describe FAIL or
UNVERIFIED as classical or insecure, never recommend upgrading where `gap.blocked` is true, and never
present a blocked claim as fact. Target-supplied text is wrapped as untrusted; changes to
live systems are proposed, never applied, by this server.
"""

PROFILE = Annotated[Literal["S", "T"], Field(description="S = strict 2036 profile (default), T = transition profile")]
HOST = Annotated[str, Field(description="Hostname or IP you own or are authorized to test, e.g. 192.0.2.10 or proxy.example.internal", max_length=253)]
TIMEOUT = Annotated[float, Field(ge=0.5, le=15, description="Per-group handshake budget in seconds. A TLS call probes several groups, so the overall wall clock is about timeout_s × (groups + 1). SSH uses timeout_s as the whole-call deadline.")]
AUTHORIZED = Annotated[bool, Field(strict=True, description="Must be true: you own this target or have written authorization to scan it")]

RO = {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False}
RO_NET = {**RO, "openWorldHint": True}
WRITE = {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False}


def _is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text.strip("[]"))
        return True
    except ValueError:
        return False


def _require_authorized(authorized_to_scan: bool) -> None:
    if authorized_to_scan is not True:
        raise ScopeError(
            "authorized_to_scan must be true; only probe systems you own or are authorized in writing to test")


def _parse_batch_target(t: object) -> dict:
    if not isinstance(t, dict):
        raise ScopeError("each target must be an object with host, port, protocol")
    host = t.get("host", "")
    if not isinstance(host, str) or not host or len(host) > 253:
        raise ScopeError("host must be a string of at most 253 characters")
    proto = str(t.get("protocol", "tls")).lower()
    if proto not in ("tls", "ssh", "postgres"):
        raise ScopeError("protocol must be tls, ssh or postgres")
    default = 22 if proto == "ssh" else (5432 if proto == "postgres" else 443)
    port = t.get("port", default)
    if isinstance(port, bool) or not isinstance(port, int):
        raise ScopeError("port must be an integer 1-65535")
    check_probe_port(port)
    sni = t.get("sni")
    if sni is not None and (not isinstance(sni, str) or len(sni) > 253):
        raise ScopeError("sni must be a string of at most 253 characters")
    return {"host": host, "port": port, "protocol": proto, "sni": sni}


def _tls(host: str, port: int, sni: str | None, starttls: str, groups: list[str] | None,
         timeout: float) -> dict:
    bad = [g for g in (groups or []) if g not in GROUPS]
    if bad:
        raise ToolError(f"unknown group(s): {len(bad)} not recognised; valid: {', '.join(GROUPS)}")
    addr, addrs = authorize_probe(host, port)
    sni = sni or (None if _is_ip(host) else host)
    try:
        res = probe_tls(addr, port, sni=sni, starttls=None if starttls == "none" else starttls,
                        groups=groups, timeout=timeout)
    except ProbeError as exc:
        raise ToolError(sanitize_text(generic_probe_error(str(exc)), max_len=200)) from exc
    out = asdict(res)
    service = "postgres" if starttls == "postgres" else "tls"
    out.update(host=host, address=addr, all_addresses=addrs, sni=sni, protocol="tls", service=service,
               grade_meaning=standards.GRADE_MEANING.get(res.grade, ""),
               plain=standards.GRADE_LEGEND.get(res.grade, {}).get("plain", ""),
               action=standards.action_for(res.grade, "tls"),
               legend=standards.legend_for([res.grade]))
    if out.get("errors"):
        out["errors"] = [sanitize_text(generic_probe_error(str(e)), max_len=200) for e in out["errors"]]
    rank, label, compact = cert_strength_from_chain(res.certificates)
    out["cert_rank"] = rank
    out["cert_label"] = label
    out["leaf_cert"] = compact
    out["pq_only"] = groups_are_pq_only(res.accepted_groups)
    if res.cert_downgrade_notes:
        out["cert_downgrade_notes"] = [
            sanitize_text(n, max_len=200) for n in res.cert_downgrade_notes
        ]
    out["gap"] = gap.build_gap(out)
    return attach_integrity(out)


_NAME_LIST_CAP = 24


def _display_names(names: list[str] | None, *, kind: str,
                   unrecognized: list[str] | None = None) -> tuple[list[str], dict]:
    """Dedupe and cap the displayed list. Stats include unrecognized names.

    Grade and CBOM still use the full parsed list; only this display view is
    capped at `_NAME_LIST_CAP` distinct known names. `truncated` is that
    known-name display cap; `total` and `distinct` count known + unrecognized.
    """
    known = list(names or [])
    extra = list(unrecognized or [])
    seen_known: list[str] = []
    for n in known:
        if n not in seen_known:
            seen_known.append(n)
    truncated = len(seen_known) > _NAME_LIST_CAP
    wrapped = wrap_untrusted_list(seen_known[:_NAME_LIST_CAP], kind=kind)
    combined = known + extra
    seen_all: list[str] = []
    for n in combined:
        if n not in seen_all:
            seen_all.append(n)
    return wrapped, {"total": len(combined), "distinct": len(seen_all), "truncated": truncated}


def _ssh(host: str, port: int, timeout: float) -> dict:
    addr, addrs = authorize_probe(host, port)
    try:
        res = probe_ssh(addr, port, timeout=timeout)
    except SshProbeError as exc:
        msg = str(exc)
        if msg == "timeout":
            msg = f"timeout: no SSH identification string from {host}:{port} (is it SSH?)"
        raise ToolError(sanitize_text(generic_probe_error(msg), max_len=200)) from exc
    unknown = res.unknown_by_list or {}
    kex_disp, kex_st = _display_names(
        res.kex_algorithms, kind="ssh-kex", unrecognized=unknown.get("kex_algorithms"))
    hk_disp, hk_st = _display_names(
        res.host_key_algorithms, kind="ssh-hostkey",
        unrecognized=unknown.get("host_key_algorithms"))
    ciph_disp, ciph_st = _display_names(
        res.ciphers_s2c, kind="ssh-cipher", unrecognized=unknown.get("ciphers_s2c"))
    mac_disp, mac_st = _display_names(
        res.macs_s2c, kind="ssh-mac", unrecognized=unknown.get("macs_s2c"))
    pq_disp, pq_st = _display_names(res.pq_kex, kind="ssh-pq-kex")
    pqhk_disp, pqhk_st = _display_names(res.pq_host_keys, kind="ssh-pq-hostkey")
    ids: list[str] = []
    for lst in (res.pq_kex, res.kex_algorithms, res.ciphers_s2c, res.host_key_algorithms,
                res.macs_s2c, res.pq_host_keys):
        for name in lst:
            if name not in ids and not _is_kex_ext(name):
                ids.append(name)
    raw = asdict(res)
    out: dict[str, Any] = {
        "grade": res.grade,
        "advertised_grade": res.advertised_grade,
        "kex_verification": res.kex_verification,
        "host": host,
        "address": addr,
        "all_addresses": addrs,
        "port": res.port,
        "protocol": "ssh",
        "service": "ssh",
        "grade_meaning": standards.GRADE_MEANING.get(res.grade, ""),
        "plain": standards.GRADE_LEGEND.get(res.grade, {}).get("plain", ""),
        "action": standards.action_for(res.grade, "ssh"),
        "legend": standards.legend_for([res.grade], "ssh"),
    }
    raw.pop("grade", None)
    raw.pop("advertised_grade", None)
    raw.pop("kex_verification", None)
    raw.pop("kex_algorithms", None)
    raw.pop("host_key_algorithms", None)
    raw.pop("ciphers_s2c", None)
    raw.pop("macs_s2c", None)
    raw.pop("pq_kex", None)
    raw.pop("pq_host_keys", None)
    raw.pop("host", None)
    raw.pop("port", None)
    raw.pop("unknown_by_list", None)
    out.update(raw)
    out["kex_algorithms"] = kex_disp
    out["host_key_algorithms"] = hk_disp
    out["ciphers_s2c"] = ciph_disp
    out["macs_s2c"] = mac_disp
    out["pq_kex"] = pq_disp
    out["pq_host_keys"] = pqhk_disp
    out["algorithm_ids"] = ids
    out["name_list_stats"] = {
        "kex_algorithms": kex_st,
        "host_key_algorithms": hk_st,
        "ciphers_s2c": ciph_st,
        "macs_s2c": mac_st,
        "pq_kex": pq_st,
        "pq_host_keys": pqhk_st,
    }
    out["kex_list_truncated"] = any(s["truncated"] for s in out["name_list_stats"].values())
    out["gap"] = gap.build_gap({**out, "server_id": res.server_id})
    out["server_id"] = wrap_untrusted(res.server_id, kind="ssh-banner")
    if res.unrecognized_names:
        out["unrecognized_names"] = res.unrecognized_names
    return attach_integrity(out)


def _summary(r: dict) -> dict:
    keep = ("host", "port", "protocol", "service", "server_id", "grade", "accepted_groups", "pq_kex",
            "advertised_groups", "kex_verification", "advertised_grade",
            "aes256_gcm_sha384", "aes256_gcm", "errors", "notes", "algorithm_ids",
            "cert_downgrade_notes", "cert_rank", "cert_label", "leaf_cert", "pq_only",
            "grade_status", "pq_testable", "classical_grade", "legacy_versions", "findings")
    out = {k: r[k] for k in keep if k in r}
    if r.get("grade") in standards.GRADE_LEGEND:
        out["plain"] = standards.GRADE_LEGEND[r["grade"]]["plain"]
        out["action"] = standards.action_for(r["grade"], r.get("protocol"))
    return attach_integrity(out)


def _ack_actor() -> str:
    """Identity of the caller who acknowledged a drop. Never a tool parameter or $USER."""
    try:
        from fastmcp.server.dependencies import get_access_token
        tok = get_access_token()
        cid = getattr(tok, "client_id", None) if tok is not None else None
        if cid:
            return str(cid)
    except (RuntimeError, LookupError, ImportError, AttributeError):
        pass
    return "local-stdio"


def _ident_key(text: str) -> tuple[str, str]:
    """Stable identity key: ('ip', canon) or ('host', name) or ('raw', text). No DNS."""
    parsed = parse_location(text)
    if parsed:
        host, _port = parsed
        lit = parse_ip_literal(host)
        if lit is not None:
            return ("ip", canonical_address(str(lit)))
        hn = normalize_hostname(host)
        if hn:
            return ("host", hn)
    hn = leading_hostname(text)
    if hn:
        return ("host", hn)
    return ("raw", (text or "").strip().lower())


def _ip_keys(text: str | None) -> set[str]:
    keys: set[str] = set()
    for host, _port in iter_embedded_ips(text):
        lit = parse_ip_literal(host)
        if lit is None:
            continue
        try:
            keys.add(canonical_address(str(lit)))
        except ScopeError:
            keys.add(str(lit))
    return keys


def _endpoint_overlay(location: str | None) -> dict:
    """Format IP literals; record hostname as probe_host. Does not resolve DNS."""
    extra: dict = {}
    check_location_syntax(location)
    parsed = parse_location(location or "")
    if parsed is None:
        hn = normalize_hostname(location)
        if hn:
            extra["probe_host"] = hn
        return extra
    host, port = parsed
    lit = parse_ip_literal(host)
    if lit is not None:
        if port is not None:
            extra["resolved_locations"] = [format_endpoint(str(lit), port)]
        else:
            extra["resolved_locations"] = [canonical_address(str(lit))]
        return extra
    hn = normalize_hostname(host)
    if hn:
        extra["probe_host"] = hn
    return extra


def _add_asset_identity(location: str | None, address: str | None, host: str | None) -> dict:
    """Validate location always; reject address/host/location identity conflicts. No DNS.

    An IP in location must match an IP override. An IP override always wins
    when location has no IP (free-text and hostname labels stay overridable).
    A dotted FQDN hostname in location must agree with a hostname override.
    """
    loc = (location or "").strip() or None
    addr = (address or "").strip() or None
    hst = (host or "").strip() or None
    if loc:
        check_location_syntax(loc)
    if addr:
        check_location_syntax(addr)
    if hst:
        check_location_syntax(hst)
    if addr and hst and _ident_key(addr) != _ident_key(hst):
        raise ScopeError("address and host disagree; give a single identity")
    override = addr or hst
    if override and loc:
        loc_ips = _ip_keys(loc)
        okey = _ident_key(override)
        if loc_ips:
            if okey[0] != "ip" or loc_ips != {okey[1]}:
                raise ScopeError("location IP does not match address/host")
        elif okey[0] == "host":
            # IP always wins on a label. Only a dotted FQDN vs a different
            # hostname is a conflict; one-word labels (web, nginx, lb) and
            # URLs stay overridable so backslide identity can be pinned.
            loc_hn = leading_hostname(loc)
            if loc_hn and "." in loc_hn and loc_hn != okey[1]:
                raise ScopeError("location hostname does not match address/host")
    return _endpoint_overlay(override or loc)


def _run_local(argv: list[str], timeout: float = 5.0) -> tuple[int, str]:
    if shutil.which(argv[0]) is None:
        return 127, "not installed"
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)  # noqa: S603
    except subprocess.TimeoutExpired:
        return 124, "timeout"
    return p.returncode, (p.stdout or p.stderr)


def create_server(auth: AuthProvider | None = None, store: Store | None = None,
                  *, include_tool_surface: bool = True,
                  surface: Literal["v2", "v1"] = "v2") -> FastMCP:
    from pqc_posture_mcp.integrity import configure_signing
    try:
        configure_signing()
    except ValueError as exc:
        raise SystemExit(f"PQC_RESULT_SIGNING_KEY is misconfigured: {exc}") from exc
    mcp = FastMCP("pqc-posture-mcp", instructions=INSTRUCTIONS, version=__version__, auth=auth,
                 mask_error_details=True)
    add_standard_middleware(mcp, include_tool_surface=include_tool_surface)
    db = store or Store()
    write_auth = require_scopes("pqc:write") if auth is not None else None
    ack_auth = require_scopes("pqc:ack_backslide") if auth is not None else None
    enable_ack = auth is not None or os.environ.get("PQC_ENABLE_ACK_BACKSLIDE") == "1"
    collector = tools_v2.HandlerCollector(mcp) if surface == "v2" else None
    reg: Any = collector if collector is not None else mcp

    # ------------------------------------------------------------- probes
    @reg.tool(annotations={**RO_NET, "title": "Probe TLS 1.3 key exchange"}, tags={"probe", "tls"}, timeout=90)
    def pqc_probe_tls(
        host: HOST,
        authorized_to_scan: AUTHORIZED = False,
        port: Annotated[int, Field(ge=1, le=65535, description="TCP port to probe (default 443; use 5432 with starttls='postgres')")] = 443,
        sni: Annotated[str | None, Field(max_length=253, description="TLS SNI hostname to send; defaults to host when host is not an IP literal")] = None,
        starttls: Annotated[Literal["none", "postgres"], Field(description="Use 'postgres' to send PostgreSQL SSLRequest before TLS handshake (port 5432); otherwise 'none'")] = "none",
        groups: Annotated[list[Annotated[str, Field(max_length=64)]] | None, Field(max_length=16, description=f"TLS 1.3 key-exchange groups to test, strongest first. Valid: {', '.join(GROUPS)}")] = None,
        timeout_s: TIMEOUT = 5.0,
    ) -> dict:
        """Probe a single TLS 1.3 endpoint and grade its verified post-quantum key exchange.

        Use this for one TLS or PostgreSQL STARTTLS endpoint when you do not need to persist a
        CBOM record. Use pqc_probe_many for multi-host sweeps, pqc_cbom_record_probe to probe and
        save to CBOM in one step, or pqc_probe_tls_versions to enumerate SSL/TLS 1.0-1.3 versions.

        Credits a group only after a real stack verifies ServerHello, key share, and Finished
        (PQ groups require Python 3.15+ or OpenSSL 3.5 CLI). Captures leaf certificate metadata
        and records probe history. Requires authorized_to_scan=true and an allowlisted target;
        raises ToolError on scope or authorization violations. Returns grade (S/H1024/H768/P768/HX/P512/C/FAIL/UNVERIFIED),
        accepted_groups, cert_label, gap block, legend, and SHA-512 integrity envelope.
        """
        try:
            _require_authorized(authorized_to_scan)
            out = _tls(host, port, sni, starttls, groups, timeout_s)
        except ScopeError as exc:
            raise ToolError(str(exc)) from exc
        db.add_history({"target": f"{host}:{port}", **_summary(out)})
        return out

    @reg.tool(annotations={**RO_NET, "title": "Probe SSH key exchange"}, tags={"probe", "ssh"}, timeout=30)
    def pqc_probe_ssh(host: HOST, authorized_to_scan: AUTHORIZED = False,
                      port: Annotated[int, Field(ge=1, le=65535, description="SSH TCP port to probe (default 22)")] = 22,
                      timeout_s: TIMEOUT = 5.0) -> dict:
        """Probe a single SSH server's KEXINIT and grade its post-quantum key exchange.

        Use this for one SSH endpoint without writing a CBOM asset; use pqc_probe_many for
        multi-target sweeps or pqc_cbom_record_probe to probe and persist to the CBOM store.

        Allow-lists and nonce-fences advertised algorithm names. Awards grade S only when real
        negotiation (PQC_SSH_NEGOTIATE=1) observes SSH_MSG_NEWKEYS on the wire. Requires
        authorized_to_scan=true and an allowlisted target; raises ToolError on scope or timeout
        failures. Returns grade, kex_verification, wrapped KEX/host-key/cipher lists, gap block
        (including exception E-04 for OpenSSH), and SHA-512 integrity envelope.
        """
        try:
            _require_authorized(authorized_to_scan)
            out = _ssh(host, port, timeout_s)
        except ScopeError as exc:
            raise ToolError(str(exc)) from exc
        db.add_history({"target": f"{host}:{port}", **_summary(out)})
        return out

    @reg.tool(annotations={**RO_NET, "title": "Probe many endpoints"}, tags={"probe"}, timeout=240)
    async def pqc_probe_many(
        targets: Annotated[list[dict], Field(max_length=32, description='Up to 32 items: {"host": "192.0.2.10", "port": 443, "protocol": "tls"|"ssh"|"postgres", "sni": optional}')],
        authorized_to_scan: AUTHORIZED = False,
        timeout_s: TIMEOUT = 4.0,
    ) -> dict:
        """Probe up to 32 TLS, SSH, or PostgreSQL endpoints in parallel and aggregate gap posture.

        Use this for multi-host sweeps and before calling pqc_gap_report(source='last_run').
        Use pqc_probe_tls or pqc_probe_ssh for a single endpoint, or pqc_cbom_record_probe to
        store assets in the CBOM.

        Requires authorized_to_scan=true; per-target network or scope errors are captured inline
        as grade FAIL with a PQC-E### error_code instead of aborting the batch. Saves results as
        last_run and appends probe history. Returns count, grades, per-target results, gap_summary
        (fix_order, blocked_by_ecosystem, fail_breakdown), legend_markdown, and integrity digest.
        """
        try:
            _require_authorized(authorized_to_scan)
            check_batch(targets)
        except ScopeError as exc:
            raise ToolError(str(exc)) from exc

        def one(t: dict) -> dict:
            host = str(t.get("host", "")) if isinstance(t, dict) else ""
            proto = str(t.get("protocol", "tls")).lower() if isinstance(t, dict) else "tls"
            port = t.get("port") if isinstance(t, dict) else None

            def fail(msg: str) -> dict:
                svc = proto if proto in ("tls", "ssh", "postgres") else "tls"
                return attach_integrity({"host": sanitize_text(host, max_len=253), "port": port,
                                        "protocol": "ssh" if svc == "ssh" else "tls", "service": svc,
                                        "grade": "FAIL", "errors": [sanitize_text(msg, max_len=200)]})

            try:
                parsed = _parse_batch_target(t)
                host, proto, port = parsed["host"], parsed["protocol"], parsed["port"]
                if proto == "ssh":
                    r = _ssh(host, port, timeout_s)
                else:
                    r = _tls(host, port, parsed["sni"],
                             "postgres" if proto == "postgres" else "none", None, timeout_s)
                db.add_history({"target": f"{host}:{r['port']}", **_summary(r)})
                return _summary(r)
            except (ScopeError, ToolError, ValueError, TypeError) as exc:
                raw_msg = str(exc)
                res = fail(generic_probe_error(raw_msg))
                raw_lo = raw_msg.lower()
                res["_timed_out"] = "timeout" in raw_lo or "timed out" in raw_lo
                return res
            except Exception as exc:
                res = fail(f"target error ({type(exc).__name__})")
                res["_timed_out"] = isinstance(exc, TimeoutError)
                return res

        # Async scheduler: each probe runs in a worker thread, so the server event loop stays free.
        results, sched_telemetry = await scheduler.run_scheduled_batch_async(
            targets, one, history=db.history(200), max_workers=12, timeout_s=timeout_s
        )
        for i, r in enumerate(results):
            g = r.get("grade")
            if g in standards.GRADE_LEGEND:
                r.setdefault("plain", standards.GRADE_LEGEND[g]["plain"])
                r.setdefault("action", standards.action_for(g, r.get("protocol")))
            r["gap"] = gap.build_gap(r)
            body = {k: v for k, v in r.items() if k not in ("integrity", "signed_at", "nonce")}
            results[i] = attach_integrity(body)
        counts: dict[str, int] = {}
        for r in results:
            counts[r["grade"]] = counts.get(r["grade"], 0) + 1
        pairs = [(gap.service_of(r), r["grade"]) for r in results]
        db.set_last_run(results)
        return attach_integrity({
            "count": len(results), "grades": counts, "results": results,
            "gap_summary": gap.gap_summary(results),
            "scheduler": sched_telemetry,
            "legend": standards.legend_rows(pairs),
            "legend_markdown": standards.legend_markdown(pairs=pairs),
            "note": ("Always show legend_markdown, then gap_summary.fix_order and the blocked_by_ecosystem list. "
                     "Never describe FAIL or UNVERIFIED as classical or insecure; give its fail_reason and next step. "
                     "Never recommend an upgrade where gap.blocked is true; state the control (E-04) instead. "
                     "Offer pqc_gap_report for the full report and pqc_cbom_record_probe to store results."),
        })

    @reg.tool(annotations={**RO, "title": "Probe history"}, tags={"probe"})
    def pqc_probe_history(
        limit: Annotated[int, Field(ge=1, le=200, description="Maximum number of recent probe records to return (default 20, max 200)")] = 20,
        target: Annotated[str | None, Field(max_length=260, description="Optional exact 'host:port' filter to inspect one endpoint's timeline; omit for all targets")] = None,
    ) -> dict:
        """Retrieve stored probe history entries (newest first) for baselines and before/after checks.

        Use this to inspect past probe runs without sending network traffic. Use pqc_drift_watch
        for statistical downgrade detection over history, or pqc_cbom_list for current CBOM assets.

        Read-only; returns {"count": int, "items": list[dict]} (empty list if no matching history).
        """
        items = db.history(limit, target)
        return {"count": len(items), "items": items}

    # --------------------------------------------------------------- lint
    @reg.tool(annotations={**RO, "title": "Lint a crypto config"}, tags={"lint"})
    def pqc_lint_config(
        kind: Annotated[Literal["openssl", "traefik", "postgres", "sshd", "swanctl", "wireguard"], Field(description="Configuration format to parse: openssl, traefik, postgres, sshd, swanctl, or wireguard")],
        text: Annotated[str, Field(max_length=100_000, description="Config text with private keys, PSKs, and passwords REDACTED")],
        profile: PROFILE = "S",
        role: Annotated[Literal["m2m", "ui", "site", "roadwarrior"], Field(description="Deployment role: m2m (machine-to-machine), ui (browser-facing), site (site-to-site VPN), or roadwarrior")] = "m2m",
    ) -> dict:
        """Analyze a redacted service configuration statically against Profile S (CNSA 2.0) or T.

        Use this for offline config review (including IPsec swanctl and WireGuard, which are not
        probed over TCP). Use pqc_probe_tls, pqc_probe_ssh, or pqc_probe_ike to verify live servers,
        or pqc_scan_code to scan application source code.

        Zero network and zero code execution. If secret material is detected, it is never echoed
        and findings instruct rotation. Raises ToolError on invalid kind/profile. Returns grade,
        compliant flag, findings (rule, severity, message, fix), and gap block.
        """
        try:
            return lint.lint_config(kind, text, profile=profile, role=role)
        except ValueError as exc:
            raise ToolError(str(exc)) from exc

    # ---------------------------------------------------------- standards
    @reg.tool(annotations={**RO, "title": "Reference crypto profile"}, tags={"standards"})
    def pqc_get_profile(
        profile: PROFILE = "S",
        function: Annotated[str | None, Field(max_length=40, description="Optional crypto function filter (e.g. tls, ipsec, ssh, signatures, symmetric, hash, pki, tokens); omit for all rows")] = None,
    ) -> dict:
        """Retrieve required post-quantum algorithms and exception rules for Profile S or T.

        Use this to look up baseline policy targets (overridable via PQC_PROFILE_FILE). Use
        pqc_search_facts for dated standards citations, or pqc_list_exceptions / pqc_get_exception
        for detailed compensating controls and exit triggers.

        Raises ToolError if function does not match a known profile row. Returns profile, checked
        date, and matching requirement rows.
        """
        rows = standards.PROFILE_STANDARD[profile]
        if function:
            rows = [r for r in rows if r["function"] == function.lower()]
            if not rows:
                raise ToolError(f"no '{function}' row; functions: {', '.join(r['function'] for r in standards.PROFILE_STANDARD[profile])}")
        return {"profile": profile, "checked": standards.CHECKED, "rows": rows}

    @reg.tool(annotations={**RO, "title": "Search verified facts"}, tags={"standards"})
    def pqc_search_facts(
        query: Annotated[str, Field(min_length=2, max_length=200, description="Search keywords, e.g. 'cnsa 2030 dates' or 'openssh mlkem'")],
        topic: Annotated[Literal["nist", "cnsa2", "policy", "threat", "ietf", "product"] | None, Field(description="Optional category filter: nist, cnsa2, policy, threat, ietf, or product")] = None,
        limit: Annotated[int, Field(ge=1, le=25, description="Maximum number of matching fact records to return (default 8, max 25)")] = 8,
    ) -> dict:
        """Search the dated, primary-verified PQC fact register and blocked-claims list by keyword.

        Use this to verify CNSA 2.0 timelines, NIST standards, or vendor PQC support before quoting
        facts. Use pqc_facts_freshness to check for stale entries, or pqc_get_profile for target
        policy requirements.

        Read-only; returns checked date, count, matching facts (with VP/VS verification status and
        source URL), and up to 5 matching blocked_claims so debunked claims are not repeated.
        """
        hits = standards.search_facts(query, topic=topic, limit=limit)
        terms = query.lower().split()
        blocked = [b for b in standards.BLOCKED_CLAIMS if any(t in str(b).lower() for t in terms)]
        return {"checked": standards.CHECKED, "count": len(hits), "facts": hits, "blocked_claims": blocked[:5]}

    @reg.tool(annotations={**RO, "title": "List exceptions"}, tags={"standards"})
    def pqc_list_exceptions() -> dict:
        """List all documented PQC policy exceptions (E-01 to E-15 or PQC_PROFILE_FILE overrides).

        Use this to browse the full exception register when you do not know a specific exception ID.
        Use pqc_get_exception when you already have an ID such as E-04.

        Read-only; returns {"exceptions": list[dict]} where each entry includes id, exception
        scope, compensating control, revisit/exit trigger, and owner/close_by fields.
        """
        return {"exceptions": standards.EXCEPTIONS}

    @reg.tool(annotations={**RO, "title": "Get one exception"}, tags={"standards"})
    def pqc_get_exception(exception_id: Annotated[str, Field(pattern=r"^[A-Z]{1,6}-\d{1,4}$", description="Exact exception identifier from the register, e.g. 'E-04'")]) -> dict:
        """Fetch a single PQC policy exception by its exact ID (including compensating control and exit trigger).

        Use this when a gap block or assessment cites a specific exception ID (e.g. E-04 for
        OpenSSH). Use pqc_list_exceptions to browse all available exception IDs first.

        Read-only; raises ToolError listing valid IDs if exception_id is not found. Returns the
        matching exception dict (id, exception, control, trigger, owner, close_by).
        """
        hit = next((e for e in standards.EXCEPTIONS if e["id"] == exception_id), None)
        if hit is None:
            raise ToolError(f"{exception_id} not found; ids: {', '.join(e['id'] for e in standards.EXCEPTIONS)}")
        return hit

    @reg.tool(annotations={**RO, "title": "Gap report (markdown)"}, tags={"report"})
    def pqc_gap_report(
        source: Annotated[Literal["last_run", "history", "results"], Field(description="Data source: 'last_run' (latest pqc_probe_many), 'history' (newest probe per target), or 'results' (explicit list)")] = "last_run",
        results: Annotated[list[dict] | None, Field(max_length=200, description="Required when source='results': list of probe/lint result dicts (host, port, protocol, grade, errors, accepted_groups, server_id)")] = None,
        profile: Annotated[Literal["S", "T"], Field(description="Target compliance profile: 'T' (transition, default) or 'S' (strict CNSA 2.0)")] = "T",
        title: Annotated[str | None, Field(max_length=120, description="Optional custom markdown report heading (default standard PQC & Zero-Trust Posture Report title)")] = None,
        include_sources: Annotated[bool, Field(description="Include Section 10 verified source URLs table (default true)")] = True,
    ) -> dict:
        """Render an 11-section executive and engineering PQC gap report in markdown.

        Use this after pqc_probe_many or against stored probe history to produce a complete
        remediation report with grade scorecard, FAIL breakdown, fix order, CNSA 2.0 playbook,
        and exceptions. Use pqc_evidence_pack to map stored CBOM assets to OMB M-26-15 / EO 14412.

        Read-only; raises ToolError if the selected source has no results or an unknown grade.
        Returns {"markdown": str, "summary": dict} — display the markdown directly to the user.
        """
        run_at = None
        if source == "results":
            if not results:
                raise ToolError("source=results needs a non-empty results list")
            rows = results[:200]
        elif source == "history":
            seen: dict[str, dict] = {}
            for h in db.history(200):
                seen.setdefault(h.get("target", ""), h)
            rows = list(seen.values())
        else:
            lr = db.last_run()
            if not lr:
                raise ToolError("no last run stored; run pqc_probe_many first, or use source=history or results")
            rows, run_at = lr["results"], lr["at"][:10]
        if not rows:
            raise ToolError("nothing to report: no probe results found")
        rows = [{k: v for k, v in r.items() if k != "gap"} for r in rows]
        for r in rows:
            if r.get("grade") not in standards.GRADE_LEGEND:
                raise ToolError(f"result for {r.get('host', '?')} has an unknown grade")
        return gap.render_report(rows, profile=profile, title=title, include_sources=include_sources, run_at=run_at)

    # --------------------------------------------------------------- CBOM
    def _asset_from(name: str, asset_type: str, *, location: str | None = None, protocol: str | None = None,
                    version: str | None = None, algorithms: list[str] | None = None,
                    cipher_suites: list[str] | None = None, grade: str | None = None,
                    exception_id: str | None = None, owner: str | None = None, notes: str | None = None,
                    **extra) -> dict:
        if exception_id and not any(e["id"] == exception_id for e in standards.EXCEPTIONS):
            raise ToolError(f"unknown exception {exception_id}")
        if grade and grade not in standards.GRADE_MEANING:
            raise ToolError(f"grade must be one of {', '.join(standards.GRADE_MEANING)}")
        known, unknown = cbom.canonical_algorithms(algorithms or [])
        asset = {"name": name, "asset_type": asset_type, "location": location, "protocol": protocol,
                 "version": version, "algorithms": known, "unknown_algorithms": unknown,
                 "cipher_suites": cipher_suites or [], "grade": grade, "exception_id": exception_id,
                 "owner": owner, "notes": notes, **extra}
        return {k: v for k, v in asset.items() if v not in (None, [], "")}

    @reg.tool(annotations={**WRITE, "title": "Add or update a CBOM asset"}, tags={"cbom", "write"}, auth=write_auth)
    def pqc_cbom_add_asset(
        name: Annotated[str, Field(min_length=2, max_length=120, description="Human-readable asset name, e.g. 'Reverse proxy m2m TLS'")],
        asset_type: Annotated[Literal["protocol", "algorithm", "certificate", "related-crypto-material"], Field(description="CycloneDX crypto asset category: protocol, algorithm, certificate, or related-crypto-material")],
        location: Annotated[str | None, Field(max_length=200, description="Display label (host:port or free text; identity uses embedded IP if exactly one is present)")] = None,
        address: Annotated[str | None, Field(max_length=200, description="Optional canonical IP or hostname identity overriding free-text parsing (not DNS-resolved)")] = None,
        host: Annotated[str | None, Field(max_length=200, description="Alias of address; rejected with ToolError if it disagrees with address")] = None,
        protocol: Annotated[Literal["tls", "ssh", "ipsec", "ike", "wireguard", "other"] | None, Field(description="Optional transport protocol: tls, ssh, ipsec, ike, wireguard, or other")] = None,
        version: Annotated[str | None, Field(max_length=20, description="Optional protocol or component version string, e.g. '1.3' or '2.0'")] = None,
        algorithms: Annotated[list[Annotated[str, Field(max_length=80)]] | None, Field(max_length=64, description="Algorithm names such as ML-KEM-1024, SecP384r1MLKEM1024, ML-DSA-87, AES-256-GCM, SHA-512")] = None,
        cipher_suites: Annotated[list[Annotated[str, Field(max_length=80)]] | None, Field(max_length=64, description="Optional cipher suite names, e.g. TLS_AES_256_GCM_SHA384")] = None,
        grade: Annotated[str | None, Field(max_length=12, description="Optional posture grade: S, H1024, H768, P768, HX, P512, CPSK, C, FAIL, or UNVERIFIED")] = None,
        exception_id: Annotated[str | None, Field(pattern=r"^[A-Z]{1,6}-\d{1,4}$", description="Optional registered exception ID covering this asset, e.g. 'E-04'")] = None,
        owner: Annotated[str | None, Field(max_length=80, description="Optional responsible team or individual owner name")] = None,
        notes: Annotated[str | None, Field(max_length=1000, description="Optional engineering notes (never include secrets or private keys)")] = None,
        subject: Annotated[str | None, Field(max_length=256, description="Optional certificate subject DN (for certificate assets)")] = None,
        issuer: Annotated[str | None, Field(max_length=256, description="Optional certificate issuer DN (for certificate assets)")] = None,
        not_after: Annotated[str | None, Field(max_length=40, description="Optional certificate expiry timestamp in ISO 8601 format")] = None,
        sha512_fingerprint: Annotated[str | None, Field(max_length=260, description="Optional public certificate SHA-512 fingerprint (not a secret)")] = None,
        material_type: Annotated[Literal["private-key", "public-key", "secret-key", "key", "shared-secret", "token", "credential", "password", "other"] | None, Field(description="Category for related-crypto-material assets (metadata only, NEVER secret values)")] = None,
        size_bits: Annotated[int | None, Field(ge=1, le=65536, description="Optional cryptographic key or digest size in bits (1-65536)")] = None,
        storage: Annotated[str | None, Field(max_length=120, description="Optional key storage location description, e.g. 'HSM' or 'KMS'")] = None,
    ) -> dict:
        """Create or update a manual cryptographic asset record in the local CBOM store.

        Use this for offline, code-scan, certificate, or key-metadata inventory entries (never
        paste key values). Use pqc_cbom_record_probe to probe a live endpoint and record it
        automatically, or pqc_cbom_remove_asset to delete an entry.

        Idempotent upsert by name + location (updates existing match in place; preserves monotonic
        high-water marks). Requires pqc:write scope over HTTP; raises ToolError on invalid grade,
        unknown exception_id, bad fingerprint, or conflicting identity. Returns the saved asset dict.
        """
        try:
            fp = cbom.validate_fingerprint(sha512_fingerprint)
        except ValueError as exc:
            raise ToolError(str(exc)) from exc
        extra = {k: v for k, v in {"subject": subject, "issuer": issuer, "not_after": not_after,
                                    "sha512_fingerprint": fp, "material_type": material_type,
                                    "size_bits": size_bits, "storage": storage, "source": "manual"}.items() if v}
        try:
            extra.update(_add_asset_identity(location, address, host))
            asset = _asset_from(name, asset_type, location=location, protocol=protocol, version=version,
                                algorithms=algorithms, cipher_suites=cipher_suites, grade=grade,
                                exception_id=exception_id, owner=owner, notes=notes, **extra)
            return db.upsert_asset(asset)
        except (ScopeError, ValueError) as exc:
            raise ToolError(str(exc)) from exc

    @reg.tool(annotations={**WRITE, "openWorldHint": True, "title": "Probe and record in CBOM"}, tags={"cbom", "probe", "write"}, auth=write_auth, timeout=90)
    def pqc_cbom_record_probe(
        host: HOST,
        port: Annotated[int, Field(ge=1, le=65535, description="TCP port to probe (e.g. 443 for TLS, 22 for SSH, 5432 for PostgreSQL)")],
        protocol: Annotated[Literal["tls", "ssh", "postgres"], Field(description="Protocol to probe: 'tls', 'ssh', or 'postgres' (STARTTLS)")],
        authorized_to_scan: AUTHORIZED = False,
        name: Annotated[str | None, Field(max_length=120, description="Optional CBOM asset name; defaults to '<protocol> <host>:<port>'")] = None,
        sni: Annotated[str | None, Field(max_length=253, description="Optional TLS SNI hostname (defaults to host for non-IP TLS targets)")] = None,
        owner: Annotated[str | None, Field(max_length=80, description="Optional responsible team or individual owner name")] = None,
        exception_id: Annotated[str | None, Field(pattern=r"^[A-Z]{1,6}-\d{1,4}$", description="Optional registered exception ID such as 'E-04'")] = None,
        timeout_s: TIMEOUT = 5.0,
    ) -> dict:
        """Probe a live endpoint and upsert the verified result into the local CBOM store.

        Use this when you want to scan and persist a protocol asset in one step (re-running
        updates the existing asset and flags any grade or certificate backslide). Use
        pqc_probe_tls or pqc_probe_ssh for read-only checks without CBOM writes, or
        pqc_cbom_add_asset for manual offline entries.

        Requires authorized_to_scan=true, an allowlisted target, and pqc:write scope over HTTP;
        raises ToolError on scope, authorization, or validation failures. Returns {"asset": dict,
        "probe": dict} with the saved CBOM record and probe summary.
        """
        try:
            _require_authorized(authorized_to_scan)
            version: str | None
            if protocol == "ssh":
                r = _ssh(host, port, timeout_s)
                algs = list(r.get("algorithm_ids") or [])
                suites: list[str] = []
                version = "2.0"
            else:
                r = _tls(host, port, sni, "postgres" if protocol == "postgres" else "none", None, timeout_s)
                algs = list(r["accepted_groups"])
                suites = aes256_cipher_suites(r.get("aes256_gcm_sha384", "unknown"))
                version = "1.3" if r["tls13"] else None
        except ScopeError as exc:
            raise ToolError(str(exc)) from exc
        db.add_history({"target": f"{host}:{port}", **_summary(r)})
        proto = "ssh" if protocol == "ssh" else "tls"
        addr = str(r.get("address") or host)
        addrs = list(r.get("all_addresses") or [addr])
        pinned_loc, all_locs = locations_from_probe(addr, addrs, port)
        extra: dict[str, Any] = {"source": "probe", "resolved_locations": all_locs}
        hn = normalize_hostname(host)
        if hn:
            extra["probe_host"] = hn
        extra["accepted_groups"] = list(r.get("accepted_groups") or algs)
        extra["cert_rank"] = r.get("cert_rank")
        extra["cert_label"] = r.get("cert_label")
        if r.get("leaf_cert"):
            extra["leaf_cert"] = r["leaf_cert"]
        if r.get("cert_downgrade_notes"):
            extra["cert_downgrade_notes"] = r["cert_downgrade_notes"]
        extra["pq_only"] = r.get("pq_only")
        note_bits = list(r.get("notes") or []) + list(r.get("errors") or [])
        note_bits.extend(r.get("cert_downgrade_notes") or [])
        asset = _asset_from(name or f"{protocol} {pinned_loc}", "protocol", location=pinned_loc,
                            protocol=proto, version=version,
                            algorithms=algs, cipher_suites=suites, grade=r["grade"],
                            exception_id=exception_id, owner=owner,
                            notes="; ".join(note_bits)[:1000] or None,
                            **extra)
        return {"asset": db.upsert_asset(asset), "probe": _summary(r)}

    @reg.tool(annotations={**RO, "title": "List CBOM assets"}, tags={"cbom"})
    def pqc_cbom_list(
        grade: Annotated[str | None, Field(max_length=12, description="Optional exact grade filter (S, H1024, H768, P768, HX, P512, CPSK, C, FAIL, or UNVERIFIED); omit to return all stored assets")] = None,
    ) -> dict:
        """List cryptographic assets stored in the local CBOM, ordered worst-grade first.

        Use this to inspect current CBOM inventory, find asset IDs before pqc_cbom_remove_asset,
        or review monotonic high-water marks. Use pqc_cbom_export to generate a CycloneDX 1.6 BOM,
        pqc_cbom_diversity to score algorithm monoculture, or pqc_probe_history for raw scan logs.

        Read-only; returns {"count": int, "assets": list[dict], "high_water": dict}.
        """
        rank = lint.GRADE_RANK
        items = [a for a in db.list_assets() if not grade or a.get("grade") == grade]
        items.sort(key=lambda a: -rank.get(a.get("grade", ""), -1))
        return {"count": len(items), "assets": items, "high_water": db.high_water()}

    @reg.tool(annotations={**RO, "title": "Export CBOM (CycloneDX 1.6)"}, tags={"cbom"})
    def pqc_cbom_export(
        system_name: Annotated[str, Field(max_length=80, description="System or environment label placed in CycloneDX metadata.component.name (default 'my-environment')")] = "my-environment",
    ) -> dict:
        """Export all stored CBOM assets as a schema-validated CycloneDX 1.6 JSON BOM.

        Use this to generate a compliance-ready CBOM artifact with SHA-512 integrity digest. Use
        pqc_cbom_list to inspect assets interactively, pqc_cbom_diversity for assumption-entropy
        scoring, or pqc_evidence_pack for an OMB M-26-15 / EO 14412 compliance narrative.

        Read-only; returns {"valid": bool, "validation": str, "sha512": str, "bom": dict}. Store
        the canonical SHA-512 digest alongside the exported JSON file.
        """
        bom = cbom.build_bom(db.list_assets(), system_name, high_water=db.high_water())
        ok, detail = cbom.validate_bom(bom)
        return {"valid": ok, "validation": detail, "sha512": cbom.sha512_of(bom), "bom": bom}

    @reg.tool(annotations={"readOnlyHint": False, "destructiveHint": True, "idempotentHint": True,
                           "openWorldHint": False, "title": "Remove a CBOM asset"},
              tags={"cbom", "write"}, auth=write_auth)
    def pqc_cbom_remove_asset(
        asset_id: Annotated[str, Field(min_length=8, max_length=64, description="Exact asset id string obtained from pqc_cbom_list")],
    ) -> dict:
        """Delete a single asset from the local CBOM store by its exact asset_id.

        Use this to remove decommissioned or duplicate CBOM entries (monotonic high-water
        tombstones are retained for anti-backslide auditing). Call pqc_cbom_list first to locate
        the target asset_id.

        Requires pqc:write scope over HTTP; raises ToolError if asset_id does not exist. Returns
        {"removed": asset_id}.
        """
        if not db.remove_asset(asset_id):
            raise ToolError(f"asset {asset_id} not found; use pqc_cbom_list")
        return {"removed": asset_id}

    @reg.tool(annotations={**WRITE, "title": "Edit a CBOM asset in place"}, tags={"cbom", "write"}, auth=write_auth)
    def pqc_cbom_update_asset(
        asset_id: Annotated[str, Field(min_length=8, max_length=64, description="Exact asset id string obtained from pqc_cbom_list")],
        name: Annotated[str | None, Field(min_length=2, max_length=120, description="New asset name (must stay unique at the asset's location)")] = None,
        owner: Annotated[str | None, Field(max_length=80, description="New responsible team or individual owner name")] = None,
        notes: Annotated[str | None, Field(max_length=1000, description="New engineering notes (never include secrets or private keys)")] = None,
        exception_id: Annotated[str | None, Field(pattern=r"^[A-Z]{1,6}-\d{1,4}$", description="Registered exception ID now covering this asset, e.g. 'E-04'")] = None,
        algorithms: Annotated[list[Annotated[str, Field(max_length=80)]] | None, Field(max_length=64, description="Replacement algorithm list (manual assets only)")] = None,
        cipher_suites: Annotated[list[Annotated[str, Field(max_length=80)]] | None, Field(max_length=64, description="Replacement cipher suite list (manual assets only)")] = None,
        subject: Annotated[str | None, Field(max_length=256, description="Certificate subject DN (manual certificate assets only)")] = None,
        issuer: Annotated[str | None, Field(max_length=256, description="Certificate issuer DN (manual certificate assets only)")] = None,
        not_after: Annotated[str | None, Field(max_length=40, description="Certificate expiry timestamp in ISO 8601 format (manual assets only)")] = None,
        sha512_fingerprint: Annotated[str | None, Field(max_length=260, description="Public certificate SHA-512 fingerprint (manual assets only; not a secret)")] = None,
        material_type: Annotated[Literal["private-key", "public-key", "secret-key", "key", "shared-secret", "token", "credential", "password", "other"] | None, Field(description="Key material category (manual assets only; metadata, NEVER secret values)")] = None,
        size_bits: Annotated[int | None, Field(ge=1, le=65536, description="Key or digest size in bits (manual assets only)")] = None,
        storage: Annotated[str | None, Field(max_length=120, description="Key storage location description, e.g. 'HSM' (manual assets only)")] = None,
        clear: Annotated[list[CbomClearable] | None, Field(max_length=12, description="Optional field names to remove from the asset, e.g. ['exception_id']")] = None,
    ) -> dict:
        """Edit the metadata of one stored CBOM asset in place, keeping its id and history.

        Use this to rename an asset, change its owner or notes, attach or drop an exception, or
        correct manual certificate or key metadata without deleting and re-adding the entry. Only
        the fields you pass change. Grade, location and protocol are never edited here: re-run
        pqc_cbom_record_probe for measured data, or pqc_cbom_add_asset for a new manual entry.
        Probe-sourced assets accept only name, owner, notes and exception_id.

        Requires pqc:write scope over HTTP; raises ToolError on an unknown asset_id, unknown
        exception_id, bad fingerprint, a non-editable field, or a name clash. Returns the
        updated asset dict.
        """
        if exception_id and not any(e["id"] == exception_id for e in standards.EXCEPTIONS):
            raise ToolError(f"unknown exception {exception_id}")
        try:
            fp = cbom.validate_fingerprint(sha512_fingerprint)
        except ValueError as exc:
            raise ToolError(str(exc)) from exc
        changes = {k: v for k, v in {
            "name": name, "owner": owner, "notes": notes, "exception_id": exception_id,
            "cipher_suites": cipher_suites, "subject": subject, "issuer": issuer,
            "not_after": not_after, "sha512_fingerprint": fp, "material_type": material_type,
            "size_bits": size_bits, "storage": storage}.items() if v not in (None, [], "")}
        if algorithms:
            known, unknown = cbom.canonical_algorithms(algorithms)
            changes["algorithms"] = known
            changes["unknown_algorithms"] = unknown
        to_clear: list[str] = list(dict.fromkeys(clear or []))
        if "algorithms" in to_clear:
            to_clear.append("unknown_algorithms")
        overlap = sorted(set(changes) & set(to_clear))
        if overlap:
            raise ToolError(f"cannot both set and clear: {', '.join(overlap)}")
        try:
            updated = db.update_asset(asset_id, changes, to_clear)
        except ValueError as exc:
            raise ToolError(str(exc)) from exc
        if updated is None:
            raise ToolError(f"asset {asset_id} not found; use pqc_cbom_list")
        return updated

    if enable_ack:
        ACK = {"readOnlyHint": False, "destructiveHint": True, "idempotentHint": False,
               "openWorldHint": False, "title": "Acknowledge a PQ backslide (human)"}

        @reg.tool(annotations=ACK, tags={"cbom", "write", "human"}, auth=ack_auth)
        def pqc_cbom_ack_backslide(
            location: Annotated[str, Field(min_length=3, max_length=200, description="canonical host:port of the endpoint")],
            protocol: Annotated[Literal["tls", "ssh", "ipsec", "ike", "wireguard", "other"], Field()],
            grade: Annotated[str, Field(max_length=12, description="Current probed grade being acknowledged (must match the pending drop)")],
            reason: Annotated[str, Field(min_length=3, max_length=500, description="Why this regression is accepted")],
        ) -> dict:
            """Human-only sign-off of a probe-confirmed grade drop (scope pqc:ack_backslide).

            Off over stdio unless PQC_ENABLE_ACK_BACKSLIDE=1, which means the stdio
            operator is asserting a human is present. Accepts only a pending drop
            at the current probed grade. Never creates or raises the high-water mark.
            Acks are an audit trail: they do not suppress flags, clear high-water,
            or expire. A location that matches more than one pending group is
            refused. The actor is the HTTP token client_id, or 'local-stdio'.
            """
            try:
                overlay = _endpoint_overlay(location)
                return db.ack_backslide(
                    location, protocol, grade,
                    actor=_ack_actor(),
                    reason=reason,
                    resolved_locations=overlay.get("resolved_locations"),
                    probe_host=overlay.get("probe_host"),
                )
            except (ScopeError, ValueError) as exc:
                raise ToolError(str(exc)) from exc

    # -------------------------------------------------------- diagnostics
    @reg.tool(annotations={**RO, "title": "Self-diagnostic health check"}, tags={"diagnostics"})
    def pqc_health_check() -> dict:
        """Diagnose this MCP server's local environment without sending network traffic.

        Use this first when a TLS ML-KEM probe fails, CBOM writes fail, or you want to verify
        OpenSSL 3.5+, FIPS 140-3, data-directory permissions, or PQC_ALLOWED_TARGETS scope in
        chat. Use pqc_facts_freshness to check standards staleness instead.

        Read-only and secret-free; returns status ('ok'|'degraded'|'error'), version, python,
        openssl_python, pq_tls_handshake_ready, data_dir_ok, allowlist_mode, fips_active, checks
        (with PQC-E### error_code and remediation hints), error_codes_doc, and integrity digest.
        """
        import platform as _platform
        import ssl as _ssl

        from pqc_mcp_common.errors import error_spec
        from pqc_mcp_common.fips import fips_status
        from pqc_posture_mcp.scope import DEFAULT_ALLOWED, DEFAULT_HOSTNAMES, load_scope
        from pqc_posture_mcp.tls_handshake import pq_handshake_possible

        checks: list[dict] = []

        def _add(cid: str, status: str, detail: str, *, code: str | None = None) -> None:
            row: dict = {"id": cid, "status": status, "detail": detail}
            if code:
                sp = error_spec(code)
                row["error_code"] = sp.code
                row["hint"] = sp.hint
                row["docs"] = f"docs/ERROR-CODES.md#{sp.docs_anchor}"
            checks.append(row)

        pq_ready = pq_handshake_possible()
        if pq_ready:
            _add("openssl_mlkem", "ok", f"live ML-KEM TLS 1.3 handshakes ready ({_ssl.OPENSSL_VERSION})")
        else:
            _add("openssl_mlkem", "warn",
                 f"OpenSSL 3.5+ not detected locally ({_ssl.OPENSSL_VERSION}); offline tools/math/SSH still work",
                 code="PQC-E401")

        try:
            db.list_assets()
            data_ok = True
            _add("data_dir", "ok", "CBOM store directory is readable and writable")
        except Exception as exc:  # noqa: BLE001
            data_ok = False
            _add("data_dir", "fail", f"CBOM store check failed: {type(exc).__name__}", code="PQC-E104")

        try:
            sc = load_scope()
            extra_nets = max(0, len(sc.networks) - len(DEFAULT_ALLOWED))
            extra_hosts = max(0, len(sc.hostnames) - len(DEFAULT_HOSTNAMES))
            allowlist_mode = "custom-extended" if (extra_nets or extra_hosts) else "default-private-only"
            _add("allowlist", "ok",
                 f"{allowlist_mode} ({len(sc.networks)} CIDRs, {len(sc.hostnames)} hostnames)")
        except ScopeError as exc:
            allowlist_mode = "invalid"
            _add("allowlist", "fail", sanitize_text(str(exc), max_len=160), code="PQC-E202")

        # SSH negotiation (the only way an SSH probe earns a post-quantum grade) needs an ssh client.
        from pqc_posture_mcp import ssh_probe as _sshp
        ssh_bin = shutil.which("ssh")
        ssh_kex = _sshp._ssh_supported_kex(ssh_bin) if ssh_bin else None
        ssh_pq_kex = sorted(n for n in (ssh_kex or ()) if n in dict(_sshp.KEX_GRADES))
        negotiate_requested = _sshp._ssh_negotiate_enabled()
        negotiate_ready = bool(ssh_bin) and _sshp._ssh_negotiate_supported()
        if negotiate_requested and not negotiate_ready:
            why = "no ssh client on PATH" if not ssh_bin else "this platform has no SO_PEERCRED"
            _add("ssh_negotiate", "warn",
                 f"PQC_SSH_NEGOTIATE=1 is set but negotiation cannot run ({why}); SSH probes will report "
                 "post-quantum key exchange as unverified (grade UNVERIFIED)")
        elif negotiate_requested:
            _add("ssh_negotiate", "ok",
                 f"SSH negotiation ready (ssh client offers PQ KEX: {', '.join(ssh_pq_kex) or 'none'})")
        else:
            _add("ssh_negotiate", "ok",
                 "PQC_SSH_NEGOTIATE is off: SSH servers that advertise PQ key exchange are reported as "
                 f"unverified (grade UNVERIFIED); ssh client {'found' if ssh_bin else 'not found'}")
        if not pq_ready:
            _add("pq_tls_testable", "warn",
                 "TLS post-quantum groups cannot be tested from this host: TLS probes of servers that may "
                 "support ML-KEM report grade UNVERIFIED (grade_status 'unverified', scored like FAIL) "
                 "instead of C",
                 code="PQC-E401")

        from pqc_posture_mcp.scope import PROBE_BUDGET, allowed_ports
        try:
            ports = allowed_ports()
            port_mode = "all ports (PQC_ALLOWED_PORTS='*')" if ports is None else f"{len(ports)} allowed ports"
            _add("port_allowlist", "ok", port_mode)
        except ScopeError as exc:
            ports = frozenset()
            _add("port_allowlist", "fail", sanitize_text(str(exc), max_len=160), code="PQC-E202")

        fst = fips_status()
        if fst["fips_strict"] and not fst["fips_active"]:
            _add("fips", "fail", "PQC_FIPS_STRICT=1 requested but host FIPS 140-3 is inactive", code="PQC-E402")
        elif fst["fips_mode_requested"] and not fst["fips_active"]:
            _add("fips", "warn", "PQC_FIPS_MODE=1 requested but host FIPS 140-3 is inactive", code="PQC-E402")
        else:
            _add("fips", "ok", f"fips_active={fst['fips_active']} (requested={fst['fips_mode_requested']})")

        has_fail = any(c["status"] == "fail" for c in checks)
        has_warn = any(c["status"] == "warn" for c in checks)
        overall = "error" if has_fail else ("degraded" if has_warn else "ok")
        return attach_integrity({
            "status": overall,
            "version": __version__,
            "python": _platform.python_version(),
            "openssl_python": _ssl.OPENSSL_VERSION,
            "pq_tls_handshake_ready": pq_ready,
            "pq_tls_testable": pq_ready,
            "ssh_client": bool(ssh_bin),
            "ssh_client_pq_kex": ssh_pq_kex,
            "ssh_negotiate_requested": negotiate_requested,
            "ssh_negotiate_ready": negotiate_ready,
            "allowed_ports": None if ports is None else sorted(ports)[:64],
            "probe_budget": PROBE_BUDGET.usage(),
            "data_dir_ok": data_ok,
            "allowlist_mode": allowlist_mode,
            "fips_active": fst["fips_active"],
            "fips_mode_requested": fst["fips_mode_requested"],
            "checks": checks,
            "error_codes_doc": "docs/ERROR-CODES.md",
        })

    # -------------------------------------------------------- local checks
    if os.environ.get("PQC_ENABLE_LOCAL_CHECKS") == "1":
        @reg.tool(annotations={**RO, "title": "Local crypto capability checks"}, tags={"local"})
        def pqc_local_checks() -> dict:
            """Check this host's crypto stack: OpenSSL version and KEMs, OpenSSH KEX list,
            strongSwan ML-KEM support, and WireGuard PSK presence per peer (counts only,
            key values never leave this function). Fixed commands, no shell."""
            out: dict = {}
            rc, txt = _run_local(["openssl", "version"])
            out["openssl_version"] = txt.strip() if rc == 0 else txt
            rc, txt = _run_local(["openssl", "list", "-kem-algorithms"])
            out["openssl_mlkem"] = sorted(set(re.findall(r"ML-KEM-\d+", txt, re.I))) if rc == 0 else txt
            rc, txt = _run_local(["ssh", "-Q", "kex"])
            out["openssh_pq_kex"] = [k for k in txt.split() if "mlkem" in k or "sntrup" in k] if rc == 0 else txt
            rc, txt = _run_local(["swanctl", "--version"])
            out["strongswan_version"] = txt.strip() if rc == 0 else txt
            rc, txt = _run_local(["swanctl", "--list-algs"])
            out["strongswan_mlkem"] = sorted(set(re.findall(r"ML_KEM_\d+", txt, re.I))) if rc == 0 else txt
            rc, txt = _run_local(["wg", "show", "all", "preshared-keys"])
            if rc == 0:
                per: dict[str, dict[str, int]] = {}
                for line in txt.splitlines():
                    parts = line.split("\t")
                    if len(parts) == 3:
                        d = per.setdefault(parts[0], {"with_psk": 0, "without_psk": 0})
                        d["without_psk" if parts[2].strip() == "(none)" else "with_psk"] += 1
                out["wireguard_psk"] = per
                del txt
            else:
                out["wireguard_psk"] = "unavailable (needs wg and CAP_NET_ADMIN)"
            return out

    # ---------------------------------------------------------- resources
    @mcp.resource("pqc://standard/{profile}", mime_type="application/json", description="Reference profile rows for S or T")
    def standard_resource(profile: str) -> dict:
        if profile not in standards.PROFILE_STANDARD:
            raise ValueError("profile must be S or T")
        return {"profile": profile, "checked": standards.CHECKED, "rows": standards.PROFILE_STANDARD[profile]}

    @mcp.resource("pqc://facts", mime_type="application/json", description="Verified PQC fact register and blocked claims")
    def facts_resource() -> dict:
        return {"checked": standards.CHECKED, "facts": standards.FACTS, "blocked_claims": standards.BLOCKED_CLAIMS}

    @mcp.resource("pqc://exceptions", mime_type="application/json", description="Exception register (example defaults or PQC_PROFILE_FILE)")
    def exceptions_resource() -> dict:
        return {"exceptions": standards.EXCEPTIONS}

    @mcp.resource("pqc://watchlist", mime_type="application/json", description="Items to re-verify (standards and product releases)")
    def watchlist_resource() -> dict:
        return {"checked": standards.CHECKED, "watchlist": standards.WATCHLIST}

    @mcp.resource("pqc://grades", mime_type="application/json", description="Grade scale used by probes and lint")
    def grades_resource() -> dict:
        return {"scale_best_to_worst": list(standards.GRADE_LEGEND), "legend": standards.GRADE_LEGEND,
                "legend_markdown": standards.legend_markdown()}

    @mcp.resource("pqc://report-template", mime_type="text/markdown", description="The 11 sections of the gap report and its required footer lines")
    def report_template_resource() -> str:
        lines = [f"{i}. {name}" for i, name in enumerate(gap.SECTIONS, 1)]
        return ("# Gap report template\n\nSections, in order:\n\n" + "\n".join(lines)
                + "\n\nRequired footer lines:\n\n- " + "\n- ".join(gap.FOOTER)
                + "\n\nUse pqc_gap_report to render it from real results.\n")

    @mcp.resource("pqc://cbom.json", mime_type="application/vnd.cyclonedx+json", description="Current CBOM, CycloneDX 1.6")
    def cbom_resource() -> str:
        return cbom.canonical_json(cbom.build_bom(db.list_assets(), high_water=db.high_water()))

    # ------------------------------------------------------------ prompts
    @mcp.prompt(description="Assess one endpoint against the strict profile and propose the fix")
    def pqc_assess_endpoint(host: str, port: str = "443", protocol: str = "tls") -> str:
        return (
            f"Assess {protocol} on {host}:{port} against the strict reference profile S.\n"
            f"1. Run pqc_probe_network protocol={'ssh' if protocol == 'ssh' else 'tls'} (starttls=postgres for 5432).\n"
            "2. Explain the grade with pqc://grades and the matching pqc_verify_compliance check=profile row.\n"
            "3. If below S, give the exact config change (ask for the current config with keys REDACTED, "
            "then pqc_lint_configuration), or name the exception (pqc_verify_compliance check=exceptions) "
            "that applies and its exit trigger.\n"
            "4. Offer pqc_write_cbom action=record_probe to store the result.\n"
            "Rules: never ask for keys, PSKs or passwords; propose changes, do not apply them; one change at a time; "
            "end with a bottom line."
        )

    @mcp.prompt(description="Probe a set of endpoints and produce the full gap report")
    def pqc_assessment_report(targets: str, profile: str = "T") -> str:
        return (
            f"Produce a post-quantum gap report for these endpoints: {targets}\n"
            "1. Build the target list ({host, port, protocol}) from the text; ask only if a port is unclear.\n"
            "2. Run pqc_probe_network protocol=many. Show legend_markdown, gap_summary.fix_order and "
            "blocked_by_ecosystem.\n"
            f"3. Run pqc_generate_report kind=gap_report with profile {profile} and show the markdown as is.\n"
            "4. Offer pqc_write_cbom action=record_probe for each endpoint.\n"
            "Rules: FAIL and UNVERIFIED are not classical or insecure; never recommend an upgrade where gap.blocked is true; "
            "propose changes, never apply them; end with the bottom line."
        )

    @mcp.prompt(description="Review a planned component build for quantum safety")
    def pqc_review_build(component: str, description: str = "") -> str:
        return (
            f"Review the planned build of '{component}' against the strict reference profile. {description}\n"
            "For each function it uses (tls, ipsec, ssh, signatures, symmetric, hash, pki, tokens, data-at-rest): "
            "state the S-profile requirement from pqc_verify_compliance check=profile, whether the component "
            "can meet it (check pqc_verify_compliance check=facts_search for product support), and the exception if not. Then list the CBOM assets it "
            "will add, the probes that prove it after build, and open questions. Use SHA-512 for any new manifests "
            "or hashes. Bottom line last."
        )

    tools_gap.register(reg, db, write_auth)
    tools_math.register(reg, db)
    if collector is not None:
        tools_v2.register(
            mcp,
            collector.handlers,
            write_auth=write_auth,
            ack_auth=ack_auth,
            enable_ack_backslide=enable_ack,
        )
    return mcp


def main() -> None:
    standards.load_overrides()
    serve(lambda auth: create_server(auth), read_scope="pqc:read", default_port=8711)


if __name__ == "__main__":
    main()
