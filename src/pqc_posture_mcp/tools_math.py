# Copyright 2026 Tyrvant Technologies LLC / The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Mathematical Zero-Trust & PQC Optimization MCP tools (Phase 2 & Phase 3).

Registers seven pure-Python, deterministic mathematical tools on ``pqc-posture-mcp``:
  - ``zt_analyze_topology``       Tropical (min,+) & Bottleneck semiring weakest-link PQC/AAL & attack paths
  - ``zt_optimize_segmentation``  Gomory-Hu all-pairs min-cut tree & optimal PEP / PQC-terminator placement
  - ``zt_verify_firewall_rules``  Exact 4D interval-algebra firewall shadowing, any-any & Flow Register proof
  - ``pqc_plan_migration``        Stochastic Mosca HNDL + monotone submodular knapsack/DAG migration planner
  - ``pqc_drift_watch``           Anytime-valid sequential e-detector (Ville's inequality) over probe history
  - ``pqc_cbom_diversity``        Cryptographic hard-problem Shannon entropy & HHI concentration index
  - ``pqc_compare_posture``       6-axis product-lattice cryptographic posture comparison
"""

from __future__ import annotations

from typing import Annotated, Any

from fastmcp import FastMCP
from fastmcp.exceptions import ToolError
from pydantic import Field

from pqc_mcp_common.brand import brand_metadata
from pqc_posture_mcp import cbom, cert_strength, drift, fw_verify, migration_planner, zt_graph
from pqc_posture_mcp.store import Store

RO = {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False}


def register(mcp: FastMCP, db: Store) -> None:

    @mcp.tool(annotations={**RO, "title": "Analyze Zero-Trust & PQC topology (semiring)"}, tags={"zero-trust", "math", "graph"})
    def zt_analyze_topology(
        flows: Annotated[list[dict[str, Any]], Field(max_length=5000, description="Directed flows: [{src, dst, pqc_grade, aal, sensitivity, protocol, port, compromise_prob?}]")],
        nodes: Annotated[list[dict[str, Any]] | None, Field(max_length=500, description="Optional node metadata: [{id, zone, role, target_aal, target_pqc}]")] = None,
        untrusted_sources: Annotated[list[Annotated[str, Field(max_length=120)]] | None, Field(max_length=100, description="Optional source node IDs to analyze from")] = None,
        sensitive_targets: Annotated[list[Annotated[str, Field(max_length=120)]] | None, Field(max_length=100, description="Optional crown-jewel / management target node IDs")] = None,
    ) -> dict[str, Any]:
        """Compute exact end-to-end weakest-link PQC grade, SP 800-63B-4 AAL ceilings, and
        maximum-probability lateral attack paths via Tropical (min,+) and Bottleneck semirings."""
        try:
            return zt_graph.analyze_topology(
                flows,
                nodes=nodes,
                untrusted_sources=untrusted_sources,
                sensitive_targets=sensitive_targets,
            )
        except zt_graph.TopologyError as exc:
            raise ToolError(str(exc)) from exc

    @mcp.tool(annotations={**RO, "title": "Optimize Zero-Trust micro-segmentation & PEP placement"}, tags={"zero-trust", "math", "graph"})
    def zt_optimize_segmentation(
        flows: Annotated[list[dict[str, Any]], Field(max_length=5000, description="Directed flows: [{src, dst, pqc_grade, aal, sensitivity, protocol, port}]")],
        nodes: Annotated[list[dict[str, Any]] | None, Field(max_length=500, description="Optional node metadata: [{id, zone, role}]")] = None,
        untrusted_sources: Annotated[list[Annotated[str, Field(max_length=120)]] | None, Field(max_length=100, description="Untrusted/user source node IDs")] = None,
        sensitive_targets: Annotated[list[Annotated[str, Field(max_length=120)]] | None, Field(max_length=100, description="Sensitive/management destination node IDs")] = None,
    ) -> dict[str, Any]:
        """Build a Gomory-Hu all-pairs minimum-cut tree for blast-radius boundaries and solve
        the minimum-cardinality PEP / PQC-terminator placement cut (OMB M-26-15 ZTPQ-NW-2)."""
        try:
            return zt_graph.optimize_segmentation(
                flows,
                nodes=nodes,
                untrusted_sources=untrusted_sources,
                sensitive_targets=sensitive_targets,
            )
        except zt_graph.TopologyError as exc:
            raise ToolError(str(exc)) from exc

    @mcp.tool(annotations={**RO, "title": "Formally verify firewall rules (4D interval algebra)"}, tags={"zero-trust", "math", "firewall"})
    def zt_verify_firewall_rules(
        rules: Annotated[list[dict[str, Any]], Field(max_length=500, description="Ordered rules: [{id, action: allow|deny, src, dst, proto, port}]")],
        authorized_flows: Annotated[list[dict[str, Any]] | None, Field(max_length=500, description="Optional Flow Register entries [{src, dst, proto, port}] to verify")] = None,
    ) -> dict[str, Any]:
        """Formally prove absence of shadowed rules, contradictory dead rules, any-any leaks,
        missing default-deny (SC-7(5), B2/B5), and Flow Register drift using exact 4D hyper-rectangle subtraction."""
        try:
            return fw_verify.verify_firewall_rules(rules, authorized_flows=authorized_flows)
        except fw_verify.FirewallVerifyError as exc:
            raise ToolError(str(exc)) from exc

    @mcp.tool(annotations={**RO, "title": "Plan optimal PQC migration (Mosca + submodular)"}, tags={"pqc", "math", "planning"})
    def pqc_plan_migration(
        assets: Annotated[list[dict[str, Any]] | None, Field(max_length=500, description="Assets [{id, grade, effort_hours, migration_years, shelf_life_years, impact, covers?, depends_on?, blocked?}]. Omit to use stored CBOM assets.")] = None,
        budget_hours: Annotated[float | None, Field(ge=0.5, le=100000.0, description="Optional engineering effort budget in hours")] = None,
        deadline_year: Annotated[int, Field(ge=2026, le=2040)] = 2030,
    ) -> dict[str, Any]:
        """Compute a budget-aware, dependency-ordered PQC migration plan maximizing stochastic
        Mosca HNDL risk retired per engineering hour via monotone submodular optimization."""
        if assets is None:
            stored = db.list_assets()
            if not stored:
                raise ToolError("no assets supplied and CBOM store is empty; pass assets or record probes first")
            assets = [
                {
                    "id": a.get("location") or a.get("name") or a.get("id"),
                    "grade": a.get("grade") or "C",
                    "effort_hours": 8.0,
                    "migration_years": 1.0,
                    "shelf_life_years": 7.0,
                    "impact": 10.0,
                }
                for a in stored
            ]
        try:
            return migration_planner.plan_migration(
                assets,
                budget_hours=budget_hours,
                deadline_year=deadline_year,
            )
        except migration_planner.PlannerError as exc:
            raise ToolError(str(exc)) from exc

    @mcp.tool(annotations={**RO, "title": "Continuous cryptographic drift e-detector"}, tags={"pqc", "math", "monitoring"})
    def pqc_drift_watch(
        target: Annotated[str | None, Field(max_length=260, description="Optional host:port filter; omit to evaluate all targets in probe history")] = None,
        min_grade: Annotated[str, Field(max_length=10, description="Minimum compliant grade (S, H1024, H768, HX, CPSK, C)")] = "H768",
        alpha: Annotated[float, Field(ge=1e-6, le=0.25, description="Anytime-valid false-alarm bound (ARL >= 1/alpha)")] = 0.01,
        p0: Annotated[float, Field(ge=0.001, le=0.5, description="Null hypothesis baseline flake rate")] = 0.02,
        observations: Annotated[list[dict[str, Any]] | None, Field(max_length=1000, description="Optional explicit chronological observations [{grade, at?}] instead of stored history")] = None,
    ) -> dict[str, Any]:
        """Run an anytime-valid sequential e-detector (Ville's inequality) to catch partial-fleet
        VIP downgrades and silent PQC drift without peeking false-alarm inflation."""
        try:
            if observations is not None:
                return drift.evaluate_drift_stream(observations, min_grade=min_grade, p0=p0, alpha=alpha)
            hist = db.history(limit=500, target=target)
            return drift.evaluate_history_by_target(hist, min_grade=min_grade, p0=p0, alpha=alpha)
        except ValueError as exc:
            raise ToolError(str(exc)) from exc

    @mcp.tool(annotations={**RO, "title": "CBOM cryptographic assumption diversity"}, tags={"cbom", "math"})
    def pqc_cbom_diversity() -> dict[str, Any]:
        """Measure mathematical hard-problem assumption diversity across the stored CBOM
        (Shannon entropy, effective families, and Herfindahl-Hirschman concentration index)."""
        return cbom.assumption_diversity(db.list_assets())

    @mcp.tool(annotations={**RO, "title": "Compare cryptographic posture (6-axis product lattice)"}, tags={"pqc", "math"})
    def pqc_compare_posture(
        previous_grade: Annotated[str, Field(max_length=10, description="Previous grade (S, H1024, H768, HX, CPSK, C, FAIL)")],
        current_grade: Annotated[str, Field(max_length=10, description="Current grade")],
        previous_cert: Annotated[str | None, Field(max_length=40, description="Optional previous leaf cert label, e.g. mldsa-87, p-384, rsa-2048")] = None,
        current_cert: Annotated[str | None, Field(max_length=40, description="Optional current leaf cert label, e.g. slh-dsa, mldsa-87, p-256")] = None,
        previous_aes256: bool | None = None,
        current_aes256: bool | None = None,
        previous_cmvp: bool = False,
        current_cmvp: bool = False,
    ) -> dict[str, Any]:
        """Compare two cryptographic states in a 6-axis product lattice (KEM, classical hedge,
        signature, symmetric, CNSA 2.0 compliance, CMVP validation) to distinguish strict upgrades,
        regressions, and Pareto trade-offs (e.g., ML-DSA-87 vs SLH-DSA under CNSA 2.0)."""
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
