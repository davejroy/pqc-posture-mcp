# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""GSA RFI gap-closure tools: certificates, TLS versions, code scan, CMVP, IKEv2, KMS agility,
facts freshness and the evidence pack. Kept apart from server.py so each stays readable."""

from __future__ import annotations

import ipaddress
from typing import Annotated, Literal

from fastmcp import FastMCP
from fastmcp.exceptions import ToolError
from pydantic import Field

from pqc_mcp_common.zt_pqc import PILLARS, touchpoints
from pqc_posture_mcp import certs, cmvp, codescan, evidence_pack, ike_probe, kms_agility, standards, tls_versions
from pqc_posture_mcp.integrity import attach_integrity
from pqc_posture_mcp.scope import ScopeError, resolve_target, validate_port
from pqc_posture_mcp.store import Store
from pqc_posture_mcp.tls_probe import ProbeError

RO = {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False}
RO_NET = {**RO, "openWorldHint": True}
HOST = Annotated[str, Field(description="Hostname or IP you own or are authorized to test", max_length=253)]
TIMEOUT = Annotated[float, Field(ge=0.5, le=15, description="Per-connection timeout in seconds")]
AUTHORIZED = Annotated[bool, Field(
    description="Set true only if you own or are authorized in writing to probe this target. Refused otherwise."
)]
MAX_PEM = 200_000


def _require_authorized(flag: bool) -> None:
    if flag is not True:
        raise ToolError("authorized_to_scan must be true; only probe systems you own or are authorized in writing to test")


def _is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text.strip("[]"))
        return True
    except ValueError:
        return False


def _target(host: str, port: int) -> tuple[str, list[str]]:
    try:
        validate_port(port)
        return resolve_target(host)
    except ScopeError as exc:
        raise ToolError(str(exc)) from exc


def register(mcp: FastMCP, db: Store, write_auth=None) -> None:  # noqa: C901 - one block of tool defs

    @mcp.tool(annotations={**RO_NET, "title": "Inspect certificates"}, tags={"probe", "pki"}, timeout=30)
    def pqc_inspect_certs(
        host: Annotated[str | None, Field(description="Endpoint to fetch the chain from (in scope only)", max_length=253)] = None,
        port: Annotated[int, Field(ge=1, le=65535)] = 443,
        sni: Annotated[str | None, Field(max_length=253)] = None,
        pem: Annotated[str | None, Field(description="Or paste PEM certificates (public only, max 10)", max_length=MAX_PEM)] = None,
        authorized_to_scan: AUTHORIZED = False,
        timeout: TIMEOUT = 5.0,
    ) -> dict:
        """Classify each certificate's signature and key (ML-DSA, SLH-DSA, LMS/XMSS, RSA, ECDSA...) and grade the
        chain PQ-CNSA2 / PQ / MIXED / CLASSICAL. Give host (requires authorized_to_scan=true) OR pem (offline)."""
        if bool(host) == bool(pem):
            raise ToolError("give exactly one of host or pem")
        try:
            if pem:
                return attach_integrity(certs.inspect_pem(pem))
            _require_authorized(authorized_to_scan)
            addr, addrs = _target(host, port)
            out = certs.inspect_endpoint(addr, port, sni or (None if _is_ip(host) else host), timeout)
            out.update(host=host, port=port, address=addr)
            return attach_integrity(out)
        except certs.CertError as exc:
            raise ToolError(str(exc)) from exc

    @mcp.tool(annotations={**RO_NET, "title": "Probe TLS versions and TLS 1.2 suites"}, tags={"probe", "tls"}, timeout=180)
    def pqc_probe_tls_versions(
        host: HOST,
        authorized_to_scan: AUTHORIZED = False,
        port: Annotated[int, Field(ge=1, le=65535)] = 443,
        sni: Annotated[str | None, Field(max_length=253)] = None,
        starttls: Literal["none", "postgres"] = "none",
        audience: Annotated[Literal["government", "general"], Field(description="government applies SP 800-52r2 strictly")] = "government",
        enumerate_suites: bool = True,
        timeout: TIMEOUT = 5.0,
    ) -> dict:
        """Which of SSL 3.0 / TLS 1.0 / 1.1 / 1.2 / 1.3 the endpoint accepts, and its TLS 1.2 suites against
        NIST SP 800-52r2. Read-only ClientHellos; up to ~45 connections. Requires authorized_to_scan=true."""
        _require_authorized(authorized_to_scan)
        addr, addrs = _target(host, port)
        try:
            res = tls_versions.probe_versions(addr, port, sni=sni or (None if _is_ip(host) else host),
                                              starttls=None if starttls == "none" else starttls,
                                              timeout=timeout, audience=audience, enumerate_suites=enumerate_suites)
        except ProbeError as exc:
            raise ToolError(str(exc)) from exc
        out = tls_versions.as_dict(res)
        out.update(host=host, port=port, address=addr, fact_ids=["nist-sp800-52r2", "eo14306", "omb-m2615"])
        return attach_integrity(out)

    @mcp.tool(annotations={**RO, "title": "Scan code for crypto use"}, tags={"code", "inventory"}, timeout=60)
    def pqc_scan_code(
        files: Annotated[list[dict] | None, Field(max_length=codescan.MAX_FILES, description="[{path, content}] source files and manifests (max 500 files / 2 MB)")] = None,
        directory: Annotated[str | None, Field(description="Server-side directory, only under PQC_CODE_SCAN_ROOTS", max_length=1024)] = None,
        include_pqc_ready: bool = True,
    ) -> dict:
        """Find quantum-vulnerable crypto (RSA, ECC, DH, classical JWT), weak primitives (MD5, SHA-1, DES, RC4,
        ECB), PQC-ready use (ML-KEM, ML-DSA, SLH-DSA) and algorithms hard-coded in source. Returns CBOM
        candidates for pqc_cbom_add_asset. Lines that look like secrets are never echoed."""
        if bool(files) == bool(directory):
            raise ToolError("give exactly one of files or directory")
        try:
            batch = codescan.collect_dir(directory) if directory else files
            res = codescan.scan_files(batch, include_info=include_pqc_ready)
        except codescan.CodeScanError as exc:
            raise ToolError(str(exc)) from exc
        out = {"files_scanned": res.files_scanned, "bytes_scanned": res.bytes_scanned, **codescan.summarize(res),
               "findings": res.findings, "dependencies": res.dependencies, "skipped": res.skipped[:50],
               "truncated": res.truncated, "fact_ids": ["omb-m2615"]}
        if res.secrets_found:
            out["secrets_found"] = res.secrets_found
            out["secret_warning"] = ("Private key material is committed in source. Rotate those keys and remove "
                                     "them from history. Their contents were not read into this result.")
        return out

    @mcp.tool(annotations={**RO_NET, "title": "Check a FIPS 140-3 certificate for PQC"}, tags={"standards", "cmvp"}, timeout=20)
    def pqc_cmvp_lookup(
        certificate: Annotated[int, Field(ge=1, le=99999, description="CMVP certificate number, e.g. 5586")],
        needed: Annotated[list[Literal["ML-KEM", "ML-DSA", "SLH-DSA", "LMS", "XMSS"]] | None, Field(max_length=5, description="Algorithms you need covered")] = None,
        live: Annotated[bool, Field(description="Read the NIST page if not in the register (operator must set PQC_ENABLE_CMVP_LOOKUP=1)")] = False,
    ) -> dict:
        """Does a FIPS 140-3 module certificate list the PQC algorithms you rely on? Offline register first;
        optional live read of the NIST CMVP page."""
        try:
            return cmvp.check_certificate(certificate, needed=list(needed) if needed else None, live=live)
        except cmvp.CmvpError as exc:
            raise ToolError(str(exc)) from exc

    @mcp.tool(annotations={**RO_NET, "title": "Probe IKEv2 for ML-KEM"}, tags={"probe", "ipsec"}, timeout=90)
    def pqc_probe_ike(
        host: HOST,
        authorized_to_scan: AUTHORIZED = False,
        port: Annotated[Literal[500, 4500], Field(description="500, or 4500 for NAT-T")] = 500,
        timeout: Annotated[float, Field(ge=0.5, le=10)] = 3.0,
    ) -> dict:
        """Grade an IPsec gateway: does IKEv2 accept ML-KEM-1024 / 768 / 512 as an RFC 9370 additional key
        exchange? Sends IKE_SA_INIT only (no IKE_AUTH, no tunnel, no credentials). Requires authorized_to_scan=true."""
        _require_authorized(authorized_to_scan)
        addr, addrs = _target(host, port)
        try:
            res = ike_probe.probe_ike(addr, port, timeout=timeout)
        except (ike_probe.IkeProbeError, OSError) as exc:
            raise ToolError(f"IKE probe failed: {exc}") from exc
        from dataclasses import asdict
        out = asdict(res)
        out.update(host=host, address=addr, protocol="ipsec",
                   plain=standards.GRADE_LEGEND.get(res.grade, {}).get("plain", ""),
                   fact_ids=["ikev2-mlkem", "strongswan-6", "omb-m2615"])
        return attach_integrity(out)

    @mcp.tool(annotations={**RO, "title": "Check KMS/HSM crypto agility"}, tags={"kms", "agility"})
    def pqc_check_kms_agility(
        keys: Annotated[list[dict], Field(description="Key METADATA records, e.g. {id, key_spec, usage, created, rotation, backing}. Never key material.", max_length=2000)],
        max_age_days: Annotated[int, Field(ge=30, le=3650)] = 365,
        hsm_required: bool = False,
    ) -> dict:
        """Check a KMS/HSM key inventory against M-26-15 App. A Sec. 5 (ECC and PQC keys, native PQC) and CNSA 2.0.
        Works with AWS KMS ListKeys/DescribeKey output or any similar export. Refuses anything that looks like a key."""
        try:
            return kms_agility.check(keys, max_age_days=max_age_days, hsm_required=hsm_required, today=standards._today())
        except kms_agility.KmsAgilityError as exc:
            raise ToolError(str(exc)) from exc

    @mcp.tool(annotations={**RO, "title": "Facts freshness alarm"}, tags={"standards"})
    def pqc_facts_freshness(max_age_days: Annotated[int | None, Field(ge=1, le=3650)] = None) -> dict:
        """Which facts in the register are older than the freshness window (default 60 days, PQC_FACT_MAX_AGE_DAYS)
        or unverified. Re-check stale facts before you quote them in anything you hand to a customer."""
        return standards.facts_freshness(max_age_days=max_age_days)

    @mcp.tool(annotations={**RO, "title": "Zero trust PQC touchpoints"}, tags={"standards", "zero-trust"})
    def pqc_zt_touchpoints(pillar: Annotated[Literal[PILLARS] | None, Field(description="Filter by pillar")] = None) -> dict:  # type: ignore[valid-type]
        """Where PQC must land in a zero trust architecture (M-26-15 App. A Sec. 7), with the tool that gives evidence for each."""
        return {"touchpoints": touchpoints(pillar)}

    @mcp.tool(annotations={**RO, "title": "Evidence pack"}, tags={"report"})
    def pqc_evidence_pack(
        system_name: Annotated[str, Field(max_length=80)] = "my-environment",
        extra_findings: Annotated[list[dict] | None, Field(description="[{requirement, summary, status: evidence|gap}] from other tools", max_length=200)] = None,
        zt_statuses: Annotated[dict[str, Literal["met", "partial", "not_met", "not_applicable", "unknown"]] | None,
                               Field(description="Touchpoint id -> status, e.g. {'ZTPQ-NW-1': 'partial'}")] = None,
    ) -> dict:
        """Map what the CBOM and probes show to OMB M-26-15, EO 14412, EO 14306 and M-22-09. Markdown + JSON with a
        SHA-512 digest. Engineering evidence, not a compliance attestation."""
        try:
            return evidence_pack.build(db.list_assets(), system_name=system_name,
                                       extra_findings=extra_findings, zt_statuses=zt_statuses)
        except ValueError as exc:
            raise ToolError(str(exc)) from exc
