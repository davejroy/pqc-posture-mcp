# Copyright 2026 Tyrvant Technologies LLC / The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Mathematical Zero-Trust & PQC Optimization MCP tools (Phase 2 & Phase 3).

Registers eight pure-Python, deterministic mathematical tools on ``pqc-posture-mcp``:
  - ``zt_analyze_topology``       Tropical (min,+) & Bottleneck semiring weakest-link PQC/AAL & attack paths
  - ``zt_optimize_segmentation``  Gomory-Hu all-pairs min-cut tree & optimal PEP / PQC-terminator placement
  - ``zt_verify_firewall_rules``  4D interval-algebra shadowing/redundancy, exposure & Flow Register check
  - ``zt_review_design``          Rule-based review of a post-quantum micro-segmentation design
  - ``pqc_plan_migration``        Stochastic Mosca HNDL + budgeted greedy/DAG planner (exact for <= 15 assets)
  - ``pqc_drift_watch``           Page e-detector (ARL >= 1/alpha) + Ville e-process p-value over probe history
  - ``pqc_cbom_diversity``        Cryptographic hard-problem Shannon entropy & HHI concentration index
  - ``pqc_compare_posture``       6-axis product-lattice cryptographic posture comparison
"""

from __future__ import annotations

from typing import Annotated, Any, Literal

from fastmcp import FastMCP
from fastmcp.exceptions import ToolError
from pydantic import Field

from pqc_mcp_common.brand import brand_metadata
from pqc_posture_mcp import cbom, cert_strength, codescan, drift, fw_verify, migration_planner, segmentation, zt_graph
from pqc_posture_mcp.store import Store

SENSITIVITY_DOC = (
    "sensitivity: positive number or label low=1, medium=3 (moderate=3), high=6, critical=10; "
    "port: 443, '443/tcp', '80,443' or '8000-8100'"
)


def _tool_error(exc: Exception) -> ToolError:
    """Descriptive ToolError for any input-validation failure (never an opaque 'Error calling tool')."""
    return ToolError(f"{type(exc).__name__}: {exc}" if not isinstance(exc, ValueError) else str(exc))

RO = {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False}


def register(mcp: FastMCP, db: Store) -> None:

    @mcp.tool(annotations={**RO, "title": "Analyze Zero-Trust & PQC topology (semiring)"}, tags={"zero-trust", "math", "graph"})
    def zt_analyze_topology(
        flows: Annotated[list[dict[str, Any]], Field(max_length=5000, description="Directed network flows: [{src, dst, pqc_grade, aal, sensitivity, protocol, port, compromise_prob?}]; " + SENSITIVITY_DOC)],
        nodes: Annotated[list[dict[str, Any]] | None, Field(max_length=500, description="Optional node metadata: [{id, zone, role, target_aal, target_pqc}]")] = None,
        untrusted_sources: Annotated[list[Annotated[str, Field(max_length=120)]] | None, Field(max_length=100, description="Optional untrusted source node IDs (case-sensitive; unknown or empty list is an error; omit to auto-detect)")] = None,
        sensitive_targets: Annotated[list[Annotated[str, Field(max_length=120)]] | None, Field(max_length=100, description="Optional crown-jewel or management target node IDs (case-sensitive; unknown or empty list is an error; omit to auto-detect)")] = None,
    ) -> dict[str, Any]:
        """Compute weakest-link PQC grades, SP 800-63B-4 AAL ceilings, and lateral attack paths.

        Use this to evaluate end-to-end exposure and control-plane isolation (SP 800-207 Sec. 3.4.1)
        across a network flow graph. Use zt_optimize_segmentation to compute where to place PEPs
        or PQC terminators, or zt_verify_firewall_rules to verify ordered ACL rules.

        Deterministic and read-only; raises ToolError on malformed graphs, unknown node IDs, or
        non-finite numbers. Weakest-link grades use walk semantics (conservative). Returns best-path
        and weakest-link PQC/AAL, control-plane violations (capped list + total count), and the
        highest-probability lateral paths.
        """
        try:
            return zt_graph.analyze_topology(
                flows,
                nodes=nodes,
                untrusted_sources=untrusted_sources,
                sensitive_targets=sensitive_targets,
            )
        except (ValueError, TypeError, KeyError, AttributeError) as exc:
            raise _tool_error(exc) from exc

    @mcp.tool(annotations={**RO, "title": "Optimize Zero-Trust micro-segmentation & PEP placement"}, tags={"zero-trust", "math", "graph"})
    def zt_optimize_segmentation(
        flows: Annotated[list[dict[str, Any]], Field(max_length=5000, description="Directed network flows: [{src, dst, pqc_grade, aal, sensitivity, protocol, port}]; " + SENSITIVITY_DOC)],
        nodes: Annotated[list[dict[str, Any]] | None, Field(max_length=500, description="Optional node metadata: [{id, zone, role}]")] = None,
        untrusted_sources: Annotated[list[Annotated[str, Field(max_length=120)]] | None, Field(max_length=100, description="Untrusted or user-zone source node IDs")] = None,
        sensitive_targets: Annotated[list[Annotated[str, Field(max_length=120)]] | None, Field(max_length=100, description="Sensitive or management destination node IDs")] = None,
    ) -> dict[str, Any]:
        """Compute Gomory-Hu segmentation cuts and minimum-cardinality PEP / PQC-terminator placement.

        Use this when deciding where to insert Policy Enforcement Points or PQC terminators
        (OMB M-26-15 ZTPQ-NW-2) to shrink blast radius. Use zt_analyze_topology to inspect attack
        paths and AAL/PQC weakest links, or zt_verify_firewall_rules to audit packet-filter rules.

        Deterministic and read-only; raises ToolError on invalid flows or unknown node IDs. Returns
        Gomory-Hu min-cut tree edges, the minimum-cardinality PEP/PQC-terminator cut set, and
        ``isolated`` (true only when no target is reachable from any source).
        """
        try:
            return zt_graph.optimize_segmentation(
                flows,
                nodes=nodes,
                untrusted_sources=untrusted_sources,
                sensitive_targets=sensitive_targets,
            )
        except (ValueError, TypeError, KeyError, AttributeError) as exc:
            raise _tool_error(exc) from exc

    @mcp.tool(annotations={**RO, "title": "Verify firewall rules (4D interval algebra)"}, tags={"zero-trust", "math", "firewall"})
    def zt_verify_firewall_rules(
        rules: Annotated[list[dict[str, Any]], Field(max_length=500, description="Ordered first-match firewall rules: [{id, action: 'allow'|'deny', src, dst, proto, port}]; src/dst 'any' = IPv4 and IPv6; proto = name, number 0-255 or 'any'; port = 443, '1000-2000', '80,443' or 'any' (ignored for portless protocols)")],
        authorized_flows: Annotated[list[dict[str, Any]] | None, Field(max_length=500, description="Optional Flow Register entries [{src, dst, proto, port}] (proto defaults to tcp); when given, allowed traffic outside the register is reported as unauthorized exposure")] = None,
        admin_ports: Annotated[list[Annotated[int, Field(ge=0, le=65535)]] | None, Field(max_length=100, description="Optional management/admin-plane ports to flag when reachable from a broad source (default 22, 3389, 5900, 8006, 8443, 9090, 2375, 2376, 6443, 10250)")] = None,
        mgmt_hosts: Annotated[list[Annotated[str, Field(max_length=64)]] | None, Field(max_length=100, description="Optional management host CIDRs; 443 to these is also treated as admin-plane")] = None,
    ) -> dict[str, Any]:
        """Verify ordered firewall policies for shadowing, redundancy, exposure and default deny.

        Use this to audit packet-filter rule lists via 4D (src/dst/IP-protocol/port) box
        subtraction under first-match semantics (NIST SP 800-53 SC-7(5), AC-4). Use
        zt_analyze_topology or zt_optimize_segmentation for multi-hop graph analysis.

        Deterministic and read-only; raises ToolError on invalid CIDRs/ports/protocols or duplicate
        rule IDs. Returns shadowed/contradictory and redundant rules, any-any / broad / admin-plane
        exposures, default-deny verdict, Flow Register verdicts and unauthorized exposure.
        ``proof_exact`` is false (with a finding) if the work budget was reached.
        """
        try:
            return fw_verify.verify_firewall_rules(
                rules, authorized_flows=authorized_flows, admin_ports=admin_ports, mgmt_hosts=mgmt_hosts
            )
        except (ValueError, TypeError, KeyError, AttributeError) as exc:
            raise _tool_error(exc) from exc

    @mcp.tool(annotations={**RO, "title": "Review a post-quantum segmentation design"}, tags={"zero-trust", "review"})
    def zt_review_design(
        design: Annotated[dict[str, Any] | None, Field(description="Design mapping (schema pqc-segmentation-design/1): segments, workloads, enforcement, flows, trust_anchors, exceptions, operations, optional network_policies or firewall_rules")] = None,
        design_path: Annotated[str | None, Field(max_length=400, description="Design file under operator-configured PQC_CODE_SCAN_ROOTS (mutually exclusive with design)")] = None,
        profile: Annotated[Literal["S", "T"] | None, Field(description="S (strict CNSA 2.0) or T (transition); omit to use the design's own profile")] = None,
        horizon_year: Annotated[int, Field(ge=2026, le=2060, description="Assumed year recorded classical traffic becomes readable (default 2035)")] = segmentation.DEFAULT_HORIZON_YEAR,
        alias_ids: Annotated[bool, Field(description="Replace every id with a position label such as S1, W3 or F2")] = False,
        output: Annotated[Literal["json", "markdown"], Field(description="json (structured) or markdown (report text)")] = "json",
    ) -> dict[str, Any]:
        """Review a post-quantum zero trust micro-segmentation design against cited rules.

        Use this to judge a whole design before or during a rollout. Use zt_analyze_topology,
        zt_optimize_segmentation or zt_verify_firewall_rules for one calculation on raw flows or rules.

        Deterministic and read-only: no probes and no cluster access. Raises ToolError on an unreadable
        design. Returns a verdict, findings, open questions, reach per workload and an order of work.
        """
        if (design is None) == (design_path is None):
            raise ToolError("give exactly one of design or design_path")
        try:
            if design_path is not None:
                roots = codescan._allowed_roots()
                if not roots:
                    raise ToolError("reading a design file is off; the operator must set PQC_CODE_SCAN_ROOTS")
                design = segmentation.load_design_file(design_path, roots=roots)
            res = segmentation.review_design(design or {}, profile=profile, horizon_year=horizon_year, alias_ids=alias_ids)
        except (ValueError, TypeError, KeyError, AttributeError) as exc:
            raise _tool_error(exc) from exc
        if output == "markdown":
            return {"verdict": res["verdict"], "markdown": segmentation.to_markdown(res)}
        return res

    @mcp.tool(annotations={**RO, "title": "Plan budgeted PQC migration (Mosca + greedy/exact)"}, tags={"pqc", "math", "planning"})
    def pqc_plan_migration(
        assets: Annotated[list[dict[str, Any]] | None, Field(max_length=500, description="Optional asset list [{id (unique), grade, effort_hours, migration_years, shelf_life_years, impact|value, covers?, depends_on? (existing ids), blocked?}]; omit to plan from stored CBOM assets")] = None,
        budget_hours: Annotated[float | None, Field(ge=0.5, le=100000.0, description="Optional engineering effort budget in hours; omit to schedule all eligible assets")] = None,
        deadline_year: Annotated[int, Field(ge=2026, le=2040, description="Target CNSA 2.0 / EO 14412 compliance deadline year (2026-2040, default 2030)")] = 2030,
    ) -> dict[str, Any]:
        """Compute a deterministic, budget-aware, dependency-ordered PQC migration schedule.

        Use this to prioritize which assets to upgrade first under an engineering-hour budget
        against CNSA 2.0 / EO 14412 deadlines. Use pqc_gap_report for per-endpoint config fixes or
        pqc_compare_posture to compare two candidate target states.

        Deterministic Weibull Mosca (X+Y>Z) risk plus a cost-benefit greedy over dependency closures
        (heuristic; no approximation guarantee with precedence constraints). With <= 15 eligible
        assets every precedence-closed subset is enumerated and the plan is optimal. Raises ToolError
        on duplicate ids, unknown depends_on, cycles, non-finite or out-of-range numbers, or an empty
        CBOM store. Returns ordered schedule, deferred/blocked assets, hours used, HNDL risk retired.
        """
        if assets is None:
            stored = db.list_assets()
            if not stored:
                raise ToolError("no assets supplied and CBOM store is empty; pass assets or record probes first")
            base_counts: dict[str, int] = {}
            for a in stored:
                base = str(a.get("location") or a.get("name") or a.get("id") or "")
                base_counts[base] = base_counts.get(base, 0) + 1
            seen_ids: set[str] = set()
            assets = []
            for idx, a in enumerate(stored):
                base = str(a.get("location") or a.get("name") or a.get("id") or f"asset-{idx + 1}")
                if base_counts.get(base, 0) > 1:
                    suffix = a.get("name") or a.get("id") or str(idx + 1)
                    aid = f"{base}#{suffix}" if str(suffix) != base else f"{base}#{a.get('id') or idx + 1}"
                else:
                    aid = base
                if aid in seen_ids:
                    aid = f"{aid}#{a.get('id') or idx + 1}"
                seen_ids.add(aid)
                assets.append(
                    {
                        "id": aid,
                        "grade": a.get("grade") or "C",
                        "effort_hours": 8.0,
                        "migration_years": 1.0,
                        "shelf_life_years": 7.0,
                        "impact": 10.0,
                    }
                )
        try:
            return migration_planner.plan_migration(
                assets,
                budget_hours=budget_hours,
                deadline_year=deadline_year,
            )
        except (ValueError, TypeError, KeyError, AttributeError) as exc:
            raise _tool_error(exc) from exc

    @mcp.tool(annotations={**RO, "title": "Continuous cryptographic drift e-detector"}, tags={"pqc", "math", "monitoring"})
    def pqc_drift_watch(
        target: Annotated[str | None, Field(max_length=260, description="Optional 'host:port' filter; omit to evaluate every target in stored probe history")] = None,
        min_grade: Annotated[str, Field(max_length=10, description="Minimum compliant grade threshold (S, H1024, H768, P768, HX, P512, CPSK, or C; default 'H768')")] = "H768",
        alpha: Annotated[float, Field(ge=1e-6, le=0.25, description="Detector threshold 1/alpha: average run length to false alarm ARL >= 1/alpha under the null (anytime-valid); NOT a per-run false-alarm probability (default 0.01)")] = 0.01,
        p0: Annotated[float, Field(ge=0.001, le=0.5, description="Null-hypothesis baseline transient flake rate (default 0.02)")] = 0.02,
        observations: Annotated[list[dict[str, Any]] | None, Field(max_length=1000, description="Optional explicit chronological observations [{grade, at? | timestamp?}] to evaluate instead of stored probe history; FAIL/missing grades count as probe errors, not downgrades")] = None,
    ) -> dict[str, Any]:
        """Detect silent PQC posture drift and VIP downgrades across probe history streams.

        Use this for continuous drift alerting: a Page e-detector whose alarm threshold 1/alpha
        guarantees ARL >= 1/alpha under the null, plus a Ville anytime-valid p-value. Use pqc_probe_history to view raw
        past probes or pqc_compare_posture to compare two single snapshots.

        Read-only; raises ToolError on invalid min_grade or parameter ranges. Returns per-target
        alert status, e-value / threshold ratio, downgrade count, and observation summary.
        """
        try:
            if observations is not None:
                return drift.evaluate_drift_stream(observations, min_grade=min_grade, p0=p0, alpha=alpha)
            hist = db.history(limit=500, target=target)
            return drift.evaluate_history_by_target(hist, min_grade=min_grade, p0=p0, alpha=alpha)
        except (ValueError, TypeError, KeyError, AttributeError) as exc:
            raise _tool_error(exc) from exc

    @mcp.tool(annotations={**RO, "title": "CBOM cryptographic assumption diversity"}, tags={"cbom", "math"})
    def pqc_cbom_diversity() -> dict[str, Any]:
        """Quantify cryptographic hard-problem monoculture and diversity across the stored CBOM.

        Use this after recording assets (via pqc_cbom_record_probe or pqc_cbom_add_asset) to check
        over-concentration in a single math family (e.g. Module-LWE vs. hash-based hedges). Use
        pqc_cbom_list to inspect individual assets or pqc_cbom_export to emit CycloneDX 1.6 JSON.

        Read-only; returns Shannon entropy, effective algorithm families (e^H), Herfindahl-Hirschman
        Index (HHI; monoculture warning at PQ HHI >= 0.85), family breakdown counts, and any
        unclassified algorithm names.
        """
        return cbom.assumption_diversity(db.list_assets())

    @mcp.tool(annotations={**RO, "title": "Compare cryptographic posture (6-axis product lattice)"}, tags={"pqc", "math"})
    def pqc_compare_posture(
        previous_grade: Annotated[str, Field(max_length=10, description="Baseline key-exchange grade (S, H1024, H768, P768, HX, P512, CPSK, C, FAIL, or UNVERIFIED)")],
        current_grade: Annotated[str, Field(max_length=10, description="Candidate or new key-exchange grade (S, H1024, H768, P768, HX, P512, CPSK, C, FAIL, or UNVERIFIED)")],
        previous_cert: Annotated[str | None, Field(max_length=40, description="Optional baseline leaf certificate label, e.g. 'mldsa-87', 'p-384', or 'rsa-2048'")] = None,
        current_cert: Annotated[str | None, Field(max_length=40, description="Optional new leaf certificate label, e.g. 'slh-dsa', 'mldsa-87', or 'p-256'")] = None,
        previous_aes256: Annotated[bool | None, Field(description="Optional flag indicating whether baseline used AES-256-GCM (true/false/null if unknown)")] = None,
        current_aes256: Annotated[bool | None, Field(description="Optional flag indicating whether current state uses AES-256-GCM (true/false/null if unknown)")] = None,
        previous_cmvp: Annotated[bool, Field(description="Whether the baseline module held FIPS 140-3 CMVP validation (default false)")] = False,
        current_cmvp: Annotated[bool, Field(description="Whether the current module holds FIPS 140-3 CMVP validation (default false)")] = False,
    ) -> dict[str, Any]:
        """Compare two cryptographic posture states across a 6-axis product lattice.

        Use this to evaluate whether a proposed or observed change is a strict upgrade, strict
        regression, or Pareto trade-off (for example ML-DSA-87 vs. SLH-DSA under CNSA 2.0). Use
        pqc_drift_watch for multi-observation time-series drift detection.

        Deterministic and read-only; returns order relation (upgrade/regression/equal/incomparable),
        per-axis deltas across (KEM, hedge, signature, symmetric, CNSA 2.0, CMVP), and
        mtu_budget_current handshake packet-size estimate.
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

    @mcp.resource("pqc://brand", mime_type="application/json", description="Tyrvant Technologies brand metadata and official Navy/Gold palette")
    def brand_resource() -> dict[str, Any]:
        return brand_metadata()
