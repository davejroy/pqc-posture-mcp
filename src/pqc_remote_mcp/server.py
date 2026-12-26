# Copyright 2026 Tyrvant Technologies LLC / The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""pqc-remote-mcp: stateless, zero-network, read-only remote MCP server.

Designed for safe public Streamable HTTP hosting (such as https://mcp.tyrvant.com/pqc/mcp
and the Claude.ai Connector Directory). Exposes only deterministic, in-memory, read-only
tools:
  - 7 Zero-Trust & Post-Quantum mathematical verification and optimization solvers
  - 11 offline PQC auditing, config linting, PEM certificate inspection, inline code
    scanning, offline FIPS 140-3 CMVP lookup, KMS crypto-agility, standards & reporting tools
  - 11 citation-verified PQC & Zero-Trust assessment skills, 79 checks, exception register,
    docs, and templates (mounted without unannotated compatibility transforms)

Security invariants:
  - Zero outbound network connections (no TLS/SSH/IKE probes, no live CMVP HTTP fetches).
  - Zero server-side filesystem scanning (inline payloads only).
  - Zero persistent disk writes or multi-tenant CBOM database state.
  - Every tool is strictly read-only, non-destructive, idempotent, and closed-world.

Run:
    MCP_TRANSPORT=http MCP_HOST=0.0.0.0 MCP_PORT=8713 MCP_PATH=/pqc/mcp \\
        MCP_PUBLIC_READONLY=1 MCP_ALLOWED_HOSTS=mcp.tyrvant.com pqc-remote-mcp
"""

from __future__ import annotations

from typing import Annotated, Any, Literal

from fastmcp import FastMCP
from fastmcp.exceptions import ToolError
from fastmcp.server.auth import AuthProvider
from pydantic import Field
from starlette.requests import Request
from starlette.responses import JSONResponse

from pqc_mcp_common import governance
from pqc_mcp_common.brand import brand_metadata
from pqc_mcp_common.runner import add_standard_middleware, mount_child, serve
from pqc_posture_mcp import (
    cbom,
    cert_strength,
    certs,
    cmvp,
    cnsa_score,
    codescan,
    drift,
    exporters,
    fw_verify,
    gap,
    kms_agility,
    lint,
    migration_planner,
    remediate,
    sbom_bridge,
    segmentation,
    standards,
    zt_graph,
)
from pqc_posture_mcp.integrity import attach_integrity
from pqc_remote_mcp import __version__
from pqc_skills_mcp.server import create_server as create_skills

RO = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "idempotentHint": True,
    "openWorldHint": False,
}
PROFILE = Annotated[
    Literal["S", "T"],
    Field(description="Target compliance profile: 'S' (strict CNSA 2.0) or 'T' (transition baseline)"),
]
MAX_PEM = 200_000

INSTRUCTIONS = f"""\
Stateless, zero-network, read-only Post-Quantum Cryptography (CNSA 2.0) and Zero-Trust
Architecture MCP server by Tyrvant Technologies LLC (v{__version__}, facts checked {standards.CHECKED}).

Unified 14-tool v2.0.0 read-only surface (`pqc_<verb>_<noun>`):
- Offline auditing & remediation: `pqc_inspect_certificates` (PEM only), `pqc_audit_codebase`
  (inline files only), `pqc_lint_configuration`, `pqc_score_readiness` (5-pillar CNSA 2.0 +
  SARIF/OSCAL/HTML/SVG), `pqc_analyze_sbom`, and `pqc_generate_remediation`.
- Standards & reporting: `pqc_verify_compliance` (offline CMVP, KMS agility, profile, facts,
  exceptions) and `pqc_generate_report` (inline gap report).
- Algorithmic Zero-Trust & PQC solvers: `pqc_verify_zero_trust` (topology, segmentation,
  firewall) and `pqc_analyze_posture` (migration, drift, diversity, compare).
- Assessment skills, 79 checks, docs & templates: `pqc_skills_list`, `pqc_skills_read`,
  `pqc_skills_search`, and `pqc_skills_render_template`.

All inputs are processed statelessly in memory with no outbound network access and no
persistent storage. Never submit private keys, PSKs, API keys, or secrets.
"""


def create_server(auth: AuthProvider | None = None, *, include_tool_surface: bool = True,
                  surface: Literal["v2", "v1"] = "v2") -> FastMCP:
    mcp = FastMCP(
        "pqc-remote-mcp",
        instructions=INSTRUCTIONS,
        version=__version__,
        auth=auth,
        mask_error_details=True,
    )
    add_standard_middleware(mcp, include_tool_surface=False)
    if include_tool_surface:
        governance.add_tool_surface_resource(mcp)

    handlers: dict[str, Any] = {}

    class _Collector:
        def tool(self, *args: Any, **kwargs: Any):
            def _dec(fn):
                handlers[fn.__name__] = fn
                return fn
            return _dec

    reg: Any = _Collector() if surface == "v2" else mcp

    # ------------------------------------------------------------ healthz
    @mcp.custom_route("/healthz", methods=["GET"])
    async def healthz(_request: Request) -> JSONResponse:
        return JSONResponse(
            {
                "status": "ok",
                "server": "pqc-remote-mcp",
                "version": __version__,
                "mode": "public-readonly",
            }
        )

    # -------------------------------------------------------- math solvers
    @reg.tool(
        annotations={**RO, "title": "Analyze Zero-Trust & PQC topology (semiring)"},
        tags={"zero-trust", "math", "graph"},
    )
    def zt_analyze_topology(
        flows: Annotated[
            list[dict[str, Any]],
            Field(
                max_length=5000,
                description="Directed network flows: [{src, dst, pqc_grade, aal, sensitivity, protocol, port, compromise_prob?}]",
            ),
        ],
        nodes: Annotated[
            list[dict[str, Any]] | None,
            Field(max_length=500, description="Optional node metadata: [{id, zone, role, target_aal, target_pqc}]"),
        ] = None,
        untrusted_sources: Annotated[
            list[Annotated[str, Field(max_length=120)]] | None,
            Field(max_length=100, description="Optional untrusted source node IDs to trace paths from"),
        ] = None,
        sensitive_targets: Annotated[
            list[Annotated[str, Field(max_length=120)]] | None,
            Field(max_length=100, description="Optional crown-jewel or management target node IDs"),
        ] = None,
    ) -> dict[str, Any]:
        """Compute weakest-link PQC grades, SP 800-63B-4 AAL ceilings, and lateral attack paths.

        Use this to evaluate end-to-end exposure and control-plane isolation (SP 800-207 Sec. 3.4.1)
        across a network flow graph. Use zt_optimize_segmentation to compute where to place PEPs
        or PQC terminators, or zt_verify_firewall_rules to verify ordered ACL rules.

        Deterministic, stateless, and read-only; raises ToolError on malformed graphs. Returns
        bottleneck PQC and AAL matrices, control-plane violations, highest-probability lateral
        paths, and prioritized remediations.
        """
        try:
            return zt_graph.analyze_topology(
                flows,
                nodes=nodes,
                untrusted_sources=untrusted_sources,
                sensitive_targets=sensitive_targets,
            )
        except zt_graph.TopologyError as exc:
            raise ToolError(str(exc)) from exc

    @reg.tool(
        annotations={**RO, "title": "Optimize Zero-Trust micro-segmentation & PEP placement"},
        tags={"zero-trust", "math", "graph"},
    )
    def zt_optimize_segmentation(
        flows: Annotated[
            list[dict[str, Any]],
            Field(max_length=5000, description="Directed network flows: [{src, dst, pqc_grade, aal, sensitivity, protocol, port}]"),
        ],
        nodes: Annotated[
            list[dict[str, Any]] | None,
            Field(max_length=500, description="Optional node metadata: [{id, zone, role}]"),
        ] = None,
        untrusted_sources: Annotated[
            list[Annotated[str, Field(max_length=120)]] | None,
            Field(max_length=100, description="Untrusted or user-zone source node IDs"),
        ] = None,
        sensitive_targets: Annotated[
            list[Annotated[str, Field(max_length=120)]] | None,
            Field(max_length=100, description="Sensitive or management destination node IDs"),
        ] = None,
    ) -> dict[str, Any]:
        """Solve optimal Zero-Trust segmentation cuts and minimum-cardinality PEP / PQC placement.

        Use this when deciding where to insert Policy Enforcement Points or PQC terminators
        (OMB M-26-15 ZTPQ-NW-2) to shrink blast radius. Use zt_analyze_topology to inspect attack
        paths and AAL/PQC weakest links, or zt_verify_firewall_rules to audit packet-filter rules.

        Deterministic, stateless, and read-only; raises ToolError on invalid flows. Returns
        Gomory-Hu min-cut tree edges, blast-radius partitions, and the optimal PEP placement cut set.
        """
        try:
            return zt_graph.optimize_segmentation(
                flows,
                nodes=nodes,
                untrusted_sources=untrusted_sources,
                sensitive_targets=sensitive_targets,
            )
        except zt_graph.TopologyError as exc:
            raise ToolError(str(exc)) from exc

    @reg.tool(
        annotations={**RO, "title": "Formally verify firewall rules (4D interval algebra)"},
        tags={"zero-trust", "math", "firewall"},
    )
    def zt_verify_firewall_rules(
        rules: Annotated[
            list[dict[str, Any]],
            Field(max_length=500, description="Ordered firewall rules: [{id, action: 'allow'|'deny', src, dst, proto, port}]"),
        ],
        authorized_flows: Annotated[
            list[dict[str, Any]] | None,
            Field(max_length=500, description="Optional Flow Register entries [{src, dst, proto, port}] to check for unauthorized drift"),
        ] = None,
    ) -> dict[str, Any]:
        """Formally verify ordered firewall policies for shadowing, leaks, and default-deny compliance.

        Use this to audit packet-filter rule lists via exact 4D (src/dst/proto/port) interval
        subtraction (NIST SP 800-53 SC-7(5)). Use zt_analyze_topology or zt_optimize_segmentation
        for multi-hop graph path and PEP placement analysis.

        Deterministic, stateless, and read-only; raises ToolError on invalid CIDRs/ports. Returns
        shadowed and contradictory dead rules, any-any exposures, default-deny verdict, and drift.
        """
        try:
            return fw_verify.verify_firewall_rules(rules, authorized_flows=authorized_flows)
        except fw_verify.FirewallVerifyError as exc:
            raise ToolError(str(exc)) from exc

    @reg.tool(
        annotations={**RO, "title": "Plan optimal PQC migration (Mosca + submodular)"},
        tags={"pqc", "math", "planning"},
    )
    def pqc_plan_migration(
        assets: Annotated[
            list[dict[str, Any]],
            Field(
                min_length=1,
                max_length=500,
                description="Asset inventory list [{id, grade, effort_hours, migration_years, shelf_life_years, impact, covers?, depends_on?, blocked?}]",
            ),
        ],
        budget_hours: Annotated[
            float | None,
            Field(ge=0.5, le=100000.0, description="Optional engineering effort budget in hours; omit to schedule all eligible assets"),
        ] = None,
        deadline_year: Annotated[
            int,
            Field(ge=2026, le=2040, description="Target CNSA 2.0 / EO 14412 compliance deadline year (2026-2040, default 2030)"),
        ] = 2030,
    ) -> dict[str, Any]:
        """Compute a deterministic, budget-aware, dependency-ordered PQC migration schedule.

        Use this to prioritize which assets to upgrade first under an engineering-hour budget
        against CNSA 2.0 / EO 14412 deadlines. Use pqc_gap_report for per-endpoint config fixes or
        pqc_compare_posture to compare two candidate target states.

        Deterministic closed-form Weibull Mosca (X+Y>Z) and submodular DAG scheduling; stateless
        and read-only. Raises ToolError on invalid asset records. Returns ordered schedule,
        deferred/blocked assets, hours used, and HNDL risk retired.
        """
        try:
            return migration_planner.plan_migration(
                assets,
                budget_hours=budget_hours,
                deadline_year=deadline_year,
            )
        except migration_planner.PlannerError as exc:
            raise ToolError(str(exc)) from exc

    @reg.tool(
        annotations={**RO, "title": "Continuous cryptographic drift e-detector"},
        tags={"pqc", "math", "monitoring"},
    )
    def pqc_drift_watch(
        observations: Annotated[
            list[dict[str, Any]],
            Field(
                min_length=1,
                max_length=1000,
                description="Chronological posture observations [{grade, at?}] to evaluate for silent downgrades",
            ),
        ],
        min_grade: Annotated[
            str,
            Field(max_length=10, description="Minimum compliant grade threshold (S, H1024, H768, HX, CPSK, or C; default 'H768')"),
        ] = "H768",
        alpha: Annotated[
            float,
            Field(ge=1e-6, le=0.25, description="Anytime-valid false-alarm bound guaranteeing ARL >= 1/alpha (default 0.01)"),
        ] = 0.01,
        p0: Annotated[
            float,
            Field(ge=0.001, le=0.5, description="Null-hypothesis baseline transient flake rate (default 0.02)"),
        ] = 0.02,
    ) -> dict[str, Any]:
        """Detect silent PQC posture drift and downgrades across chronological observation streams.

        Use this for statistically sound continuous drift alerting (anytime-valid sequential
        e-detector with Ville's inequality false-alarm control). Use pqc_compare_posture to
        compare two single snapshots instead of a sequence.

        Stateless and read-only; raises ToolError on invalid min_grade or parameter ranges. Returns
        alert status, e-value / threshold ratio, downgrade count, and observation summary.
        """
        try:
            return drift.evaluate_drift_stream(observations, min_grade=min_grade, p0=p0, alpha=alpha)
        except ValueError as exc:
            raise ToolError(str(exc)) from exc

    @reg.tool(
        annotations={**RO, "title": "CBOM cryptographic assumption diversity"},
        tags={"cbom", "math"},
    )
    def pqc_cbom_diversity(
        assets: Annotated[
            list[dict[str, Any]],
            Field(
                min_length=1,
                max_length=1000,
                description="CBOM asset list [{name, algorithms?, grade?, cipher_suites?}] to evaluate cryptographic assumption diversity",
            ),
        ],
    ) -> dict[str, Any]:
        """Quantify cryptographic hard-problem monoculture and diversity across a CBOM asset list.

        Use this to measure over-concentration in a single mathematical hardness family (for
        example Module-LWE vs. hash-based hedges). Use pqc_plan_migration to schedule upgrades
        across those assets.

        Stateless and read-only; returns Shannon entropy, effective algorithm families (e^H),
        Herfindahl-Hirschman Index (HHI), family breakdown counts, and monoculture risk verdict.
        """
        return cbom.assumption_diversity(assets)

    @reg.tool(
        annotations={**RO, "title": "Compare cryptographic posture (6-axis product lattice)"},
        tags={"pqc", "math"},
    )
    def pqc_compare_posture(
        previous_grade: Annotated[
            str,
            Field(max_length=10, description="Baseline key-exchange grade (S, H1024, H768, HX, CPSK, C, FAIL, or UNVERIFIED)"),
        ],
        current_grade: Annotated[
            str,
            Field(max_length=10, description="Candidate or new key-exchange grade (S, H1024, H768, HX, CPSK, C, FAIL, or UNVERIFIED)"),
        ],
        previous_cert: Annotated[
            str | None,
            Field(max_length=40, description="Optional baseline leaf certificate label, e.g. 'mldsa-87', 'p-384', or 'rsa-2048'"),
        ] = None,
        current_cert: Annotated[
            str | None,
            Field(max_length=40, description="Optional new leaf certificate label, e.g. 'slh-dsa', 'mldsa-87', or 'p-256'"),
        ] = None,
        previous_aes256: Annotated[
            bool | None,
            Field(description="Optional flag indicating whether baseline used AES-256-GCM (true/false/null if unknown)"),
        ] = None,
        current_aes256: Annotated[
            bool | None,
            Field(description="Optional flag indicating whether current state uses AES-256-GCM (true/false/null if unknown)"),
        ] = None,
        previous_cmvp: Annotated[
            bool,
            Field(description="Whether the baseline module held FIPS 140-3 CMVP validation (default false)"),
        ] = False,
        current_cmvp: Annotated[
            bool,
            Field(description="Whether the current module holds FIPS 140-3 CMVP validation (default false)"),
        ] = False,
    ) -> dict[str, Any]:
        """Compare two cryptographic posture states across a 6-axis product lattice.

        Use this to evaluate whether a proposed or observed change is a strict upgrade, strict
        regression, or Pareto trade-off (for example ML-DSA-87 vs. SLH-DSA under CNSA 2.0). Use
        pqc_drift_watch for multi-observation time-series drift detection.

        Deterministic, stateless, and read-only; returns order relation (upgrade/regression/equal/
        incomparable), per-axis deltas across (KEM, hedge, signature, symmetric, CNSA 2.0, CMVP),
        and mtu_budget_current handshake packet-size estimate.
        """
        v_prev = cert_strength.posture_from_probe(
            previous_grade, cert_label=previous_cert, aes256=previous_aes256, cmvp_validated=previous_cmvp
        )
        v_cur = cert_strength.posture_from_probe(
            current_grade, cert_label=current_cert, aes256=current_aes256, cmvp_validated=current_cmvp
        )
        out = cert_strength.compare_posture(v_prev, v_cur)
        out["mtu_budget_current"] = cert_strength.estimate_mtu_budget(current_grade, current_cert)
        return out

    # ---------------------------------------------- offline audit & lint
    @reg.tool(annotations={**RO, "title": "Lint a crypto config"}, tags={"lint"})
    def pqc_lint_config(
        kind: Annotated[
            Literal["openssl", "traefik", "postgres", "sshd", "swanctl", "wireguard"],
            Field(description="Configuration format to parse: openssl, traefik, postgres, sshd, swanctl, or wireguard"),
        ],
        text: Annotated[
            str,
            Field(max_length=100_000, description="Config text with private keys, PSKs, and passwords REDACTED"),
        ],
        profile: PROFILE = "S",
        role: Annotated[
            Literal["m2m", "ui", "site", "roadwarrior"],
            Field(description="Deployment role: m2m (machine-to-machine), ui (browser-facing), site (site-to-site VPN), or roadwarrior"),
        ] = "m2m",
    ) -> dict:
        """Analyze a redacted service configuration statically against Profile S (CNSA 2.0) or T.

        Use this for offline review of openssl, traefik, postgres, sshd, swanctl, or wireguard
        configs. Use pqc_scan_code to scan application source code or dependency manifests instead.

        Zero network, stateless, and zero code execution. If secret material is detected, it is
        never echoed and findings instruct rotation. Raises ToolError on invalid kind/profile.
        Returns grade, compliant flag, findings (rule, severity, message, fix), and gap block.
        """
        try:
            return lint.lint_config(kind, text, profile=profile, role=role)
        except ValueError as exc:
            raise ToolError(str(exc)) from exc

    @reg.tool(annotations={**RO, "title": "Inspect PEM certificates"}, tags={"pki"})
    def pqc_inspect_certs(
        pem: Annotated[
            str,
            Field(
                min_length=20,
                max_length=MAX_PEM,
                description="Public X.509 PEM certificate chain to inspect offline (max 10 certs; private keys refused)",
            ),
        ],
    ) -> dict:
        """Classify a public X.509 PEM certificate chain for post-quantum vs. classical OIDs.

        Use this for offline certificate/PKI inspection (ML-DSA, SLH-DSA, LMS/XMSS, RSA, ECDSA).
        Use pqc_lint_config for TLS/SSH/VPN server configs or pqc_cmvp_lookup for FIPS 140-3
        module validation checks.

        Zero network and stateless; refuses any PEM containing private-key headers with ToolError.
        Returns chain grade (PQ-CNSA2/PQ/MIXED/CLASSICAL), per-cert OID/expiry details, and
        SHA-512 integrity digest.
        """
        try:
            return attach_integrity(certs.inspect_pem(pem))
        except certs.CertError as exc:
            raise ToolError(str(exc)) from exc

    @reg.tool(annotations={**RO, "title": "Scan inline code, IaC, configs, and docs"}, tags={"code", "inventory"})
    def pqc_scan_code(
        files: Annotated[
            list[dict[str, str]],
            Field(
                min_length=1,
                max_length=codescan.MAX_FILES,
                description="Inline file list [{path, content}] covering code, YAML/JSON/TOML/Terraform/Docker/proxy configs, PEM certs, manifests, Markdown, or Jupyter notebooks (max 500 files / 2 MB total)",
            ),
        ],
        include_pqc_ready: Annotated[
            bool,
            Field(description="Include informational hits for PQC-ready algorithms/libraries such as ML-KEM or ML-DSA (default true)"),
        ] = True,
        profile: Annotated[
            Literal["S", "T"],
            Field(description="Target compliance profile for severity calibration: 'S' (strict CNSA 2.0, default) or 'T' (transition)"),
        ] = "S",
        include_docs: Annotated[
            bool,
            Field(description="Include fenced snippet and secret auditing for Markdown/RST docs and Jupyter notebooks (default true)"),
        ] = True,
        include_tests: Annotated[
            bool,
            Field(description="Include findings inside test files/fixtures tagged with context='test' (default true)"),
        ] = True,
    ) -> dict:
        """Scan inline source code, IaC, configs, manifests, notebooks, and docs statically for crypto risks.

        Use this for multi-language Python AST, YAML/K8s/GitHub Actions/Compose/Helm/OpenAPI,
        JSON/TOML/Terraform/Dockerfile/Nginx/HAProxy/PEM/dotenv/Markdown/Jupyter auditing on
        inline payloads. Use pqc_lint_config for single-service deep posture grading (openssl,
        traefik, postgres, sshd, swanctl, wireguard).

        Zero network and zero server filesystem access. Lines containing private keys or secrets
        are never echoed. Returns files_scanned, verdict, summary breakdowns (by_category,
        by_algorithm, by_severity, by_format, by_context), findings, crypto dependencies, CBOM
        candidates, suppressed_count, and secret_warning if keys were spotted.
        """
        try:
            res = codescan.scan_files(
                files,
                include_info=include_pqc_ready,
                profile=profile,
                include_docs=include_docs,
                include_tests=include_tests,
            )
        except codescan.CodeScanError as exc:
            raise ToolError(str(exc)) from exc
        # Repository-derived strings are fenced as UNTRUSTED SCAN EVIDENCE (LLM01).
        out = codescan.mcp_payload(res)
        out["fact_ids"] = ["omb-m2615", "cnsa2-algorithms", "nist-sp800-52r2"]
        if res.secrets_found:
            out["secret_warning"] = (
                "Private key or hardcoded secret material is present in the submitted source/config. "
                "Rotate those keys and remove them from history. Their contents were not echoed."
            )
        return out

    @reg.tool(annotations={**RO, "title": "Check a FIPS 140-3 certificate for PQC"}, tags={"standards", "cmvp"})
    def pqc_cmvp_lookup(
        certificate: Annotated[
            int,
            Field(ge=1, le=99999, description="NIST FIPS 140-3 CMVP certificate number from the offline register, e.g. 5586"),
        ],
        needed: Annotated[
            list[Literal["ML-KEM", "ML-DSA", "SLH-DSA", "LMS", "XMSS"]] | None,
            Field(max_length=5, description="Optional list of required PQC algorithms to verify coverage against"),
        ] = None,
    ) -> dict:
        """Verify whether a FIPS 140-3 CMVP module certificate in the curated register covers PQC algorithms.

        Use this to validate FIPS 140-3 PQC module coverage for procurement or OMB M-26-15 checks.
        Use pqc_search_facts for broader NIST/CNSA 2.0 policy lookups.

        Zero network and stateless (uses the bundled offline curated CMVP register only). Raises
        ToolError if the certificate number is not in the offline register. Returns module
        metadata, validated PQC algorithms, and coverage verdict for needed algorithms.
        """
        try:
            return cmvp.check_certificate(certificate, needed=list(needed) if needed else None, live=False)
        except cmvp.CmvpError as exc:
            raise ToolError(str(exc)) from exc

    @reg.tool(annotations={**RO, "title": "Check KMS/HSM crypto agility"}, tags={"kms", "agility"})
    def pqc_check_kms_agility(
        keys: Annotated[
            list[dict[str, Any]],
            Field(
                min_length=1,
                max_length=2000,
                description="Key METADATA records [{id, key_spec, usage, created, rotation, backing}] (e.g. AWS KMS DescribeKey). Never pass key material.",
            ),
        ],
        max_age_days: Annotated[
            int,
            Field(ge=30, le=3650, description="Maximum allowed key age in days before flagging rotation debt (default 365)"),
        ] = 365,
        hsm_required: Annotated[
            bool,
            Field(description="When true, flag non-HSM software-backed keys as findings (default false)"),
        ] = False,
    ) -> dict:
        """Evaluate KMS or HSM key metadata inventories for PQC readiness and crypto agility.

        Use this to audit cloud KMS / HSM key metadata exports against OMB M-26-15 App. A Sec. 5
        and CNSA 2.0. Use pqc_inspect_certs for X.509 PEM certificates.

        Zero network and stateless; refuses any record containing raw key material with ToolError.
        Returns summary metrics, PQC/ECC readiness classification, rotation/HSM findings, and fixes.
        """
        try:
            return kms_agility.check(
                keys,
                max_age_days=max_age_days,
                hsm_required=hsm_required,
                today=standards._today(),
            )
        except kms_agility.KmsAgilityError as exc:
            raise ToolError(str(exc)) from exc

    # ---------------------------------------------------------- standards
    @reg.tool(annotations={**RO, "title": "Reference crypto profile"}, tags={"standards"})
    def pqc_get_profile(
        profile: PROFILE = "S",
        function: Annotated[
            str | None,
            Field(
                max_length=40,
                description="Optional crypto function filter (e.g. tls, ipsec, ssh, signatures, symmetric, hash, pki, tokens); omit for all rows",
            ),
        ] = None,
    ) -> dict:
        """Retrieve required post-quantum algorithms and exception rules for Profile S or T.

        Use this to look up baseline CNSA 2.0 / transition policy targets. Use pqc_search_facts
        for dated standards citations, or pqc_list_exceptions / pqc_get_exception for compensating
        controls and exit triggers.

        Stateless and read-only; raises ToolError if function does not match a known profile row.
        Returns profile, checked date, and matching requirement rows.
        """
        rows = standards.PROFILE_STANDARD[profile]
        if function:
            rows = [r for r in rows if r["function"] == function.lower()]
            if not rows:
                raise ToolError(
                    f"no '{function}' row; functions: {', '.join(r['function'] for r in standards.PROFILE_STANDARD[profile])}"
                )
        return {"profile": profile, "checked": standards.CHECKED, "rows": rows}

    @reg.tool(annotations={**RO, "title": "Search verified facts"}, tags={"standards"})
    def pqc_search_facts(
        query: Annotated[
            str,
            Field(min_length=2, max_length=200, description="Search keywords, e.g. 'cnsa 2030 dates' or 'openssh mlkem'"),
        ],
        topic: Annotated[
            Literal["nist", "cnsa2", "policy", "threat", "ietf", "product"] | None,
            Field(description="Optional category filter: nist, cnsa2, policy, threat, ietf, or product"),
        ] = None,
        limit: Annotated[
            int,
            Field(ge=1, le=25, description="Maximum number of matching fact records to return (default 8, max 25)"),
        ] = 8,
    ) -> dict:
        """Search the dated, primary-verified PQC fact register and blocked-claims list by keyword.

        Use this to verify CNSA 2.0 timelines, NIST standards, or vendor PQC support before citing
        facts. Use pqc_facts_freshness to check for stale entries, or pqc_get_profile for target
        policy requirements.

        Stateless and read-only; returns checked date, count, matching facts (with VP/VS
        verification status and source URL), and up to 5 matching blocked_claims.
        """
        hits = standards.search_facts(query, topic=topic, limit=limit)
        terms = query.lower().split()
        blocked = [b for b in standards.BLOCKED_CLAIMS if any(t in str(b).lower() for t in terms)]
        return {"checked": standards.CHECKED, "count": len(hits), "facts": hits, "blocked_claims": blocked[:5]}

    @reg.tool(annotations={**RO, "title": "List exceptions"}, tags={"standards"})
    def pqc_list_exceptions() -> dict:
        """List all documented PQC policy exceptions (E-01 to E-15).

        Use this to browse the full exception register when you do not know a specific exception ID.
        Use pqc_get_exception when you already have an ID such as E-04.

        Stateless and read-only; returns {"exceptions": list[dict]} with id, scope, compensating
        control, revisit/exit trigger, and owner/close_by fields.
        """
        return {"exceptions": standards.EXCEPTIONS}

    @reg.tool(annotations={**RO, "title": "Get one exception"}, tags={"standards"})
    def pqc_get_exception(
        exception_id: Annotated[
            str,
            Field(pattern=r"^[A-Z]{1,6}-\d{1,4}$", description="Exact exception identifier from the register, e.g. 'E-04'"),
        ],
    ) -> dict:
        """Fetch a single PQC policy exception by its exact ID (including compensating control and exit trigger).

        Use this when a gap block or assessment cites a specific exception ID (e.g. E-04 for
        OpenSSH). Use pqc_list_exceptions to browse all available exception IDs first.

        Stateless and read-only; raises ToolError listing valid IDs if exception_id is not found.
        Returns the matching exception dict (id, exception, control, trigger, owner, close_by).
        """
        hit = next((e for e in standards.EXCEPTIONS if e["id"] == exception_id), None)
        if hit is None:
            raise ToolError(f"{exception_id} not found; ids: {', '.join(e['id'] for e in standards.EXCEPTIONS)}")
        return hit

    @reg.tool(annotations={**RO, "title": "Facts freshness alarm"}, tags={"standards"})
    def pqc_facts_freshness(
        max_age_days: Annotated[
            int | None,
            Field(ge=1, le=3650, description="Optional freshness threshold in days; defaults to PQC_FACT_MAX_AGE_DAYS or 60 days"),
        ] = None,
    ) -> dict:
        """Check whether any entries in the bundled PQC fact register are stale or unverified.

        Use this before citing standards or product timelines in customer-facing reports. Use
        pqc_search_facts to read individual fact records.

        Stateless and read-only; returns fresh/stale counts, threshold_days, and any stale or
        unverified fact IDs.
        """
        return standards.facts_freshness(max_age_days=max_age_days)

    @reg.tool(annotations={**RO, "title": "Gap report (markdown)"}, tags={"report"})
    def pqc_gap_report(
        results: Annotated[
            list[dict[str, Any]],
            Field(
                min_length=1,
                max_length=200,
                description="List of probe or lint result dicts (host, port, protocol, grade, errors, accepted_groups, server_id)",
            ),
        ],
        profile: Annotated[
            Literal["S", "T"],
            Field(description="Target compliance profile: 'T' (transition, default) or 'S' (strict CNSA 2.0)"),
        ] = "T",
        title: Annotated[
            str | None,
            Field(max_length=120, description="Optional custom markdown report heading"),
        ] = None,
        include_sources: Annotated[
            bool,
            Field(description="Include Section 10 verified source URLs table (default true)"),
        ] = True,
    ) -> dict:
        """Render an 11-section executive and engineering PQC gap report in markdown from inline results.

        Use this to turn lint outputs or collected endpoint grades into a complete remediation
        report with grade scorecard, FAIL breakdown, fix order, CNSA 2.0 playbook, and exceptions.
        Use pqc_plan_migration to compute a budget-constrained upgrade schedule.

        Stateless and read-only; raises ToolError if results is empty or contains an unknown grade.
        Returns {"markdown": str, "summary": dict}.
        """
        rows = [{k: v for k, v in r.items() if k != "gap"} for r in results[:200]]
        for r in rows:
            if r.get("grade") not in standards.GRADE_LEGEND:
                raise ToolError(f"result for {r.get('host', '?')} has an unknown grade")
        return gap.render_report(rows, profile=profile, title=title, include_sources=include_sources, run_at=None)

    @reg.tool(annotations={**RO, "title": "Compute CNSA 2.0 readiness scorecard"}, tags={"report", "standards"})
    def pqc_cnsa_score(
        findings: Annotated[
            list[dict[str, Any]] | None,
            Field(max_length=1000, description="Optional findings list from pqc_scan_code to score against CNSA 2.0 pillars"),
        ] = None,
        secrets_found: Annotated[
            list[dict[str, Any]] | None,
            Field(max_length=200, description="Optional secret-alert metadata list from pqc_scan_code (never pass secret values)"),
        ] = None,
        profile: PROFILE = "S",
        system_name: Annotated[
            str,
            Field(max_length=80, description="System label embedded in optional OSCAL/HTML exports (default 'my-environment')"),
        ] = "my-environment",
        export_format: Annotated[
            Literal["none", "sarif", "oscal", "html", "badge"],
            Field(description="Optional export format: 'none' (default), 'sarif' (SARIF 2.1.0), 'oscal' (OSCAL 1.1.2), 'html' (executive report), or 'badge' (SVG)"),
        ] = "none",
    ) -> dict[str, Any]:
        """Compute a deterministic 0-100 CNSA 2.0 readiness score, deadline matrix, and optional SARIF/OSCAL/HTML export.

        Use this after pqc_scan_code to produce a 5-pillar CNSA 2.0 grade (A+..F), CNSSP 15 /
        EO 14412 / EO 14306 deadline risk status, MITRE ATT&CK / OWASP mappings, and optional
        SARIF 2.1.0, NIST OSCAL 1.1.2, HTML, or SVG badge exports. Use pqc_gap_report for an
        endpoint-by-endpoint markdown report.

        Stateless, zero network, and strictly read-only. Returns score, grade, pillars, deadlines,
        shields_badge, fact_ids, and the requested export payload when export_format != 'none'.
        """
        score_data = cnsa_score.score_posture(
            findings=findings,
            secrets_found=secrets_found,
            profile=profile,
        )
        out: dict[str, Any] = dict(score_data)
        if export_format == "sarif":
            out["sarif"] = exporters.to_sarif(findings or [], secrets_found=secrets_found)
        elif export_format == "oscal":
            out["oscal_export"] = exporters.to_oscal_assessment_results(
                score_data, findings or [], system_name=system_name, secrets_found=secrets_found
            )
        elif export_format == "html":
            out["html"] = exporters.to_html_report(
                score_data, findings or [], system_name=system_name, secrets_found=secrets_found
            )
        elif export_format == "badge":
            out["badge_svg"] = cnsa_score.render_badge_svg(score_data)
        return out

    @reg.tool(annotations={**RO, "title": "Ingest SBOM for PQC & CNSA 2.0 blockers"}, tags={"inventory", "standards"})
    def pqc_ingest_sbom(
        sbom_json: Annotated[
            str,
            Field(min_length=2, max_length=2_000_000, description="CycloneDX or SPDX SBOM JSON document string (max 2 MB, max 5000 components)"),
        ],
        profile: PROFILE = "S",
    ) -> dict[str, Any]:
        """Analyze a CycloneDX or SPDX SBOM for version-level PQC and CNSA 2.0 library blockers.

        Use this to bridge software supply-chain SBOMs into CBOM candidates and identify exact
        version upgrades required (OpenSSL 3.5+, Go 1.26+, Node 22.20+, Traefik 3.7+, strongSwan
        6.0.2+, PostgreSQL 18+). Use pqc_scan_code to audit source code and IaC files directly.

        Stateless, zero network, and strictly read-only; raises ToolError on invalid SBOM JSON.
        Returns sbom_format, summary, components, blockers, cbom_candidates, and fact_ids.
        """
        try:
            return sbom_bridge.analyze_sbom(sbom_json, profile=profile)
        except sbom_bridge.SbomError as exc:
            raise ToolError(str(exc)) from exc

    @reg.tool(annotations={**RO, "title": "Generate CNSA 2.0 remediation diff"}, tags={"lint", "code"})
    def pqc_generate_fix(
        kind: Annotated[
            Literal["openssl", "traefik", "nginx", "postgres", "sshd", "swanctl", "dockerfile", "terraform", "python"],
            Field(description="Target config/IaC/code format: openssl, traefik, nginx, postgres, sshd, swanctl, dockerfile, terraform, or python"),
        ],
        text: Annotated[
            str,
            Field(min_length=1, max_length=100_000, description="Redacted config, IaC, Dockerfile, or Python snippet to patch (never pass secrets or private keys)"),
        ],
        profile: PROFILE = "S",
    ) -> dict[str, Any]:
        """Generate a read-only CNSA 2.0 unified diff, verification command, and rollback checklist.

        Use this after pqc_lint_config or pqc_scan_code identifies classical or weak crypto to
        produce a reviewable unified patch before human-approved deployment. Use pqc_lint_config
        to grade a service config without generating a patch.

        Stateless, zero network, and zero disk writes; refuses inputs containing private keys or
        secrets with ToolError. Returns changed, changes, unified_diff, patched_text,
        verify_command, rollback_steps, and fact_ids.
        """
        try:
            return remediate.generate_fix(kind, text, profile=profile)
        except remediate.RemediationError as exc:
            raise ToolError(str(exc)) from exc

    @mcp.resource(
        "pqc://brand",
        mime_type="application/json",
        description="Tyrvant Technologies brand metadata and official Navy/Gold palette",
    )
    def brand_resource() -> dict[str, Any]:
        return brand_metadata()

    if surface == "v2":
        @mcp.tool(annotations={**RO, "title": "Inspect PEM X.509 certificates for PQC"}, tags={"pki"})
        def pqc_inspect_certificates(
            pem: Annotated[str, Field(max_length=MAX_PEM, description="Offline PEM-encoded public X.509 certificate chain (never paste private keys).")],
        ) -> dict[str, Any]:
            """Inspect PEM-encoded X.509 certificates offline for PQC signature and key OIDs.

            When to use vs. sibling tools: Use this for PEM certificate chains; use
            `pqc_lint_configuration` for service configs or `pqc_audit_codebase` for code/IaC.
            Stateless, zero network, zero disk writes.
            """
            return handlers["pqc_inspect_certs"](pem=pem)

        @mcp.tool(annotations={**RO, "title": "Audit inline codebase and IaC for crypto"}, tags={"code", "inventory"})
        def pqc_audit_codebase(
            files: Annotated[list[dict[str, str]], Field(max_length=200, description="Inline list of {path, content} files to audit (never include secrets).")],
            profile: PROFILE = "S",
            include_docs: Annotated[bool, Field(description="Audit fenced snippets in Markdown and Jupyter (.ipynb) notebooks.")] = True,
            include_tests: Annotated[bool, Field(description="Include test files and fixtures in findings.")] = True,
            include_pqc_ready: Annotated[bool, Field(description="Include informational PQC-ready findings.")] = True,
        ) -> dict[str, Any]:
            """Audit inline source code, IaC, YAML, Dockerfiles, Terraform, Nginx, PEM, and notebooks.

            When to use vs. sibling tools: Use this for multi-file inline SAST/IaC discovery;
            use `pqc_score_readiness` for 5-pillar CNSA 2.0 scoring/exports or `pqc_analyze_sbom` for SBOMs.
            Stateless, zero network, zero disk writes.
            """
            return handlers["pqc_scan_code"](
                files=files,
                include_pqc_ready=include_pqc_ready,
                profile=profile,
                include_docs=include_docs,
                include_tests=include_tests,
            )

        @mcp.tool(annotations={**RO, "title": "Lint service configuration for PQC"}, tags={"lint"})
        def pqc_lint_configuration(
            kind: Annotated[Literal["openssl", "traefik", "postgres", "sshd", "swanctl", "wireguard"], Field(description="Service configuration format to evaluate.")],
            text: Annotated[str, Field(max_length=65536, description="Raw configuration text with all keys/secrets REDACTED first.")],
            profile: PROFILE = "S",
            role: Annotated[Literal["server", "client"], Field(description="Service role (default server).")] = "server",
        ) -> dict[str, Any]:
            """Lint a service configuration offline against CNSA 2.0 (Profile S) or Transition (Profile T).

            When to use vs. sibling tools: Use this to grade a single service config; use
            `pqc_generate_remediation` for a read-only unified diff fix.
            """
            return handlers["pqc_lint_config"](kind=kind, text=text, profile=profile, role=role)

        @mcp.tool(annotations={**RO, "title": "Score CNSA 2.0 readiness and export"}, tags={"report", "standards"})
        def pqc_score_readiness(
            findings: Annotated[list[dict[str, Any]] | None, Field(max_length=500, description="Findings list from pqc_audit_codebase (max 500).")] = None,
            secrets_found: Annotated[list[dict[str, Any]] | None, Field(max_length=200, description="Optional redacted secret hits list (max 200).")] = None,
            profile: PROFILE = "S",
            system_name: Annotated[str, Field(max_length=120, description="System or repository label for exports.")] = "target-system",
            export_format: Annotated[Literal["summary", "sarif", "oscal", "html", "badge"], Field(description="Export format: summary, sarif, oscal, html, or badge.")] = "summary",
        ) -> dict[str, Any]:
            """Compute a deterministic 0-100 CNSA 2.0 readiness score (A+..F) and compliance exports.

            When to use vs. sibling tools: Use this after `pqc_audit_codebase` for 5-pillar CNSA 2.0
            scores and SARIF/OSCAL/HTML/SVG outputs; use `pqc_generate_report` for narrative Markdown gap reports.
            """
            return handlers["pqc_cnsa_score"](
                findings=findings,
                secrets_found=secrets_found,
                profile=profile,
                system_name=system_name,
                export_format=export_format,
            )

        @mcp.tool(annotations={**RO, "title": "Analyze SBOM for PQC version blockers"}, tags={"inventory", "standards"})
        def pqc_analyze_sbom(
            sbom_json: Annotated[str, Field(max_length=2_000_000, description="CycloneDX or SPDX SBOM JSON document string (max 2 MB).")],
            profile: PROFILE = "S",
        ) -> dict[str, Any]:
            """Analyze a CycloneDX or SPDX SBOM offline for version-level PQC and CNSA 2.0 blockers.

            When to use vs. sibling tools: Use this for software bills of materials; use
            `pqc_audit_codebase` for inline source code and IaC scanning.
            """
            return handlers["pqc_ingest_sbom"](sbom_json=sbom_json, profile=profile)

        @mcp.tool(annotations={**RO, "title": "Generate read-only remediation diff"}, tags={"lint", "code"})
        def pqc_generate_remediation(
            kind: Annotated[Literal["openssl", "traefik", "nginx", "postgres", "sshd", "swanctl", "dockerfile", "terraform", "python"], Field(description="Target configuration or source code kind.")],
            text: Annotated[str, Field(max_length=65536, description="Current configuration or snippet (redact secrets first; inputs with secrets are refused).")],
            profile: PROFILE = "S",
        ) -> dict[str, Any]:
            """Generate a read-only CNSA 2.0 unified diff, verification command, and rollback steps.

            When to use vs. sibling tools: Use this after `pqc_lint_configuration` or `pqc_audit_codebase`
            to propose minimal, reviewable fixes without modifying files.
            """
            return handlers["pqc_generate_fix"](kind=kind, text=text, profile=profile)

        @mcp.tool(annotations={**RO, "title": "Verify offline standards, CMVP, and KMS agility"}, tags={"standards", "cmvp", "kms"})
        def pqc_verify_compliance(
            check: Annotated[Literal["cmvp", "kms_agility", "profile", "facts_search", "facts_freshness", "exceptions"], Field(description="Offline lookup: cmvp, kms_agility, profile, facts_search, facts_freshness, or exceptions.")],
            query: Annotated[str | None, Field(max_length=200, description="Certificate number (cmvp), search keywords (facts_search), or exception ID like E-04 (exceptions).")] = None,
            profile: PROFILE = "S",
            keys: Annotated[list[dict[str, Any]] | None, Field(max_length=500, description="For check='kms_agility': KMS/HSM key metadata list (never paste key material).")] = None,
            max_age_days: Annotated[int, Field(ge=1, le=365, description="Staleness/rotation threshold in days (default 60).")] = 60,
        ) -> dict[str, Any]:
            """Look up primary-verified PQC standards, offline FIPS 140-3 CMVP modules, exceptions, and KMS agility.

            When to use vs. sibling tools: Use this for authoritative standards facts and offline CMVP/KMS
            checks; use `pqc_generate_report` to assemble an inline Markdown gap report.
            """
            if check == "cmvp":
                raw_cert = (query or "").strip().lstrip("#")
                cert_num = int(raw_cert) if raw_cert.isdigit() else 0
                return handlers["pqc_cmvp_lookup"](certificate=cert_num)
            if check == "kms_agility":
                if not keys:
                    raise ToolError("keys metadata list is required when check='kms_agility'")
                return handlers["pqc_check_kms_agility"](keys=keys, max_age_days=max_age_days)
            if check == "profile":
                return handlers["pqc_get_profile"](profile=profile)
            if check == "facts_search":
                return handlers["pqc_search_facts"](query=query or "")
            if check == "facts_freshness":
                return handlers["pqc_facts_freshness"](max_age_days=max_age_days)
            if query:
                return handlers["pqc_get_exception"](exception_id=query)
            return handlers["pqc_list_exceptions"]()

        @mcp.tool(annotations={**RO, "title": "Generate inline PQC Markdown gap report"}, tags={"report"})
        def pqc_generate_report(
            results: Annotated[list[dict[str, Any]], Field(max_length=200, description="Inline probe/audit results list (max 200).")],
            profile: PROFILE = "S",
            title: Annotated[str, Field(max_length=120, description="Report title / system name.")] = "PQC Readiness Gap Report",
        ) -> dict[str, Any]:
            """Render an 11-section Markdown PQC gap report from inline results (stateless, zero disk).

            When to use vs. sibling tools: Use this for narrative Markdown reports; use
            `pqc_score_readiness` for quantitative CNSA 2.0 scoring, SARIF, OSCAL, or HTML exports.
            """
            return handlers["pqc_gap_report"](results=results, profile=profile, title=title)

        @mcp.tool(annotations={**RO, "title": "Verify Zero-Trust topology, segmentation, firewall, or design"}, tags={"zero-trust", "math"})
        def pqc_verify_zero_trust(
            mode: Annotated[Literal["topology", "segmentation", "firewall", "design"], Field(description="Verification mode: topology (semiring), segmentation (Gomory-Hu min-cut), firewall (exact 4D interval algebra), or design (rule-based review of a whole post-quantum micro-segmentation design).")],
            flows: Annotated[list[dict[str, Any]] | None, Field(max_length=500, description="For mode='topology' or 'segmentation': flow/edge dicts (max 500).")] = None,
            nodes: Annotated[list[dict[str, Any]] | None, Field(max_length=200, description="Optional zone/node dicts (max 200).")] = None,
            untrusted_sources: Annotated[list[Annotated[str, Field(max_length=120)]] | None, Field(max_length=50, description="Untrusted source node IDs (max 50).")] = None,
            sensitive_targets: Annotated[list[Annotated[str, Field(max_length=120)]] | None, Field(max_length=50, description="Sensitive target node IDs (max 50).")] = None,
            rules: Annotated[list[dict[str, Any]] | None, Field(max_length=500, description="For mode='firewall': ordered firewall rules (max 500).")] = None,
            authorized_flows: Annotated[list[dict[str, Any]] | None, Field(max_length=200, description="For mode='firewall': optional Flow Register authorized flows (max 200).")] = None,
            design: Annotated[dict[str, Any] | None, Field(description="For mode='design': inline design mapping, schema pqc-segmentation-design/1. Use placeholder ids; a hosted server sees what you send.")] = None,
            profile: Annotated[Literal["S", "T"] | None, Field(description="For mode='design': S (strict CNSA 2.0) or T (transition); omit to use the design's own profile.")] = None,
            horizon_year: Annotated[int, Field(ge=2026, le=2060, description="For mode='design': assumed year recorded classical traffic becomes readable (default 2035).")] = 2035,
            output: Annotated[Literal["json", "markdown"], Field(description="For mode='design': json (structured) or markdown (report text).")] = "json",
        ) -> dict[str, Any]:
            """Run deterministic Zero-Trust verifiers (semiring routing, min-cut, 4D firewall) or review a segmentation design.

            When to use vs. sibling tools: Use `mode='design'` to judge a whole post-quantum
            micro-segmentation design, and the other modes for one formal calculation on raw flows or
            firewall rules; use `pqc_analyze_posture` for migration scheduling, drift detection, or CBOM diversity.
            """
            if mode == "design":
                if design is None:
                    raise ToolError("design is required when mode='design'")
                try:
                    res = segmentation.review_design(design, profile=profile, horizon_year=horizon_year)
                except segmentation.DesignError as exc:
                    raise ToolError(str(exc)) from exc
                if output == "markdown":
                    return {"verdict": res["verdict"], "markdown": segmentation.to_markdown(res)}
                return res
            if mode == "firewall":
                if not rules:
                    raise ToolError("rules list is required when mode='firewall'")
                return handlers["zt_verify_firewall_rules"](rules=rules, authorized_flows=authorized_flows)
            if not flows:
                raise ToolError(f"flows list is required when mode='{mode}'")
            if mode == "segmentation":
                return handlers["zt_optimize_segmentation"](
                    flows=flows, nodes=nodes, untrusted_sources=untrusted_sources, sensitive_targets=sensitive_targets
                )
            return handlers["zt_analyze_topology"](
                flows=flows, nodes=nodes, untrusted_sources=untrusted_sources, sensitive_targets=sensitive_targets
            )

        @mcp.tool(annotations={**RO, "title": "Analyze PQC migration, drift, diversity, or lattice"}, tags={"pqc", "math"})
        def pqc_analyze_posture(
            mode: Annotated[Literal["migration", "drift", "diversity", "compare"], Field(description="Math mode: migration (Mosca/Weibull DAG planner), drift (anytime-valid Page/CUSUM E-detector), diversity (Shannon/HHI assumption monoculture), or compare (6-axis product lattice).")],
            assets: Annotated[list[dict[str, Any]] | None, Field(max_length=500, description="For mode='migration' or 'diversity': asset list (max 500).")] = None,
            budget_hours: Annotated[float, Field(gt=0, le=1_000_000, description="For mode='migration': engineering budget in hours.")] = 100.0,
            deadline_year: Annotated[int, Field(ge=2026, le=2040, description="For mode='migration': target compliance year.")] = 2030,
            observations: Annotated[list[dict[str, Any]] | None, Field(max_length=1000, description="For mode='drift': chronological probe observations (max 1000).")] = None,
            min_grade: Annotated[str, Field(max_length=16, description="For mode='drift': minimum compliant grade.")] = "H768",
            alpha: Annotated[float, Field(gt=0.0001, lt=0.5, description="For mode='drift': false-alarm bound alpha.")] = 0.01,
            previous_grade: Annotated[str | None, Field(max_length=16, description="For mode='compare': previous PQC grade.")] = None,
            current_grade: Annotated[str | None, Field(max_length=16, description="For mode='compare': current PQC grade.")] = None,
        ) -> dict[str, Any]:
            """Run formal PQC mathematical analyses: Mosca migration, E-detector drift, HHI diversity, or lattice comparison.

            When to use vs. sibling tools: Use this for quantitative PQC migration/drift/diversity/posture
            math; use `pqc_verify_zero_trust` for network topology, segmentation, or firewall proofs.
            """
            if mode == "migration":
                if not assets:
                    raise ToolError("assets list is required when mode='migration'")
                return handlers["pqc_plan_migration"](assets=assets, budget_hours=budget_hours, deadline_year=deadline_year)
            if mode == "drift":
                if not observations:
                    raise ToolError("observations list is required when mode='drift'")
                return handlers["pqc_drift_watch"](observations=observations, min_grade=min_grade, alpha=alpha)
            if mode == "diversity":
                if not assets:
                    raise ToolError("assets list is required when mode='diversity'")
                return handlers["pqc_cbom_diversity"](assets=assets)
            if not previous_grade or not current_grade:
                raise ToolError("previous_grade and current_grade are required when mode='compare'")
            return handlers["pqc_compare_posture"](previous_grade=previous_grade, current_grade=current_grade)

    # Mount the 4 unified read-only assessment skills tools without unannotated compat wrappers.
    # The child's own standard middleware is stripped: this server's stack already covers it.
    mount_child(mcp, create_skills(auth, include_tool_surface=False, include_compat_transforms=False, surface=surface))
    return mcp


def main() -> None:
    standards.load_overrides()
    serve(
        lambda auth: create_server(auth),
        read_scope="pqc:read",
        default_port=8713,
        allow_public_readonly=True,
    )


if __name__ == "__main__":
    main()
