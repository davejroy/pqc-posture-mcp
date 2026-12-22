# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""pqc-all-mcp: one install that serves every tool, resource and prompt.

It mounts the two servers without a namespace. Tool names are already distinct
(pqc_* from the posture server, skills_* from the skills server), so nothing is
renamed and every prompt and example in the docs works the same way.

Run:  pqc-all-mcp                      (stdio, for Claude Desktop / Claude Code)
      MCP_TRANSPORT=http pqc-all-mcp   (HTTP behind a TLS reverse proxy; needs MCP_TOKENS_FILE)

HTTP tokens need the pqc:read scope for every call. CBOM changes also need pqc:write.
"""

from __future__ import annotations

from fastmcp import FastMCP
from fastmcp.server.auth import AuthProvider

from pqc_all_mcp import __version__
from pqc_mcp_common.runner import add_standard_middleware, mount_child, serve
from pqc_posture_mcp import standards
from pqc_mcp_common import governance
from pqc_posture_mcp.server import create_server as create_posture
from pqc_skills_mcp.server import create_server as create_skills

INSTRUCTIONS = """\
Two toolsets in one server (Tyrvant Technologies pqc-posture-mcp v2.1.0).

1. Posture & mathematical engine tools (pqc_<verb>_<noun>): grade TLS/SSH/IKEv2
   endpoints for post-quantum key exchange (pqc_probe_network), verify X.509 cert
   chains (pqc_inspect_certificates) and FIPS 140-3 CMVP modules (pqc_verify_compliance),
   lint configs (pqc_lint_configuration), answer from a dated facts register, manage a
   CycloneDX 1.6 CBOM (pqc_read_cbom / pqc_write_cbom), and run algorithmic Zero-Trust /
   PQC analysis (pqc_verify_zero_trust: attack-path routing, min-cut PEP placement,
   firewall rule-set checks; pqc_plan_migration: budget-aware heuristic planner;
   pqc_watch_drift: anytime-valid drift detector). Read-only probes, private ranges only
   unless allowlisted. Only test systems the user owns or is authorized in writing to test.
2. Skills tools (pqc_skills_*): four assessment skills with 79 checks, reference docs,
   graph-aware BM25+PPR hybrid search, an exception register and fill-in templates.

New users: read the getting-started doc first (pqc_skills_read kind=doc_section
target=getting-started-pqc-assessment), then ask the user which systems to grade.
Never ask for secrets. Bottom line last.
"""

def create_server(auth: AuthProvider | None = None) -> FastMCP:
    mcp = FastMCP("pqc-all-mcp", instructions=INSTRUCTIONS, version=__version__, auth=auth,
                 mask_error_details=True)
    # One audit chain, rate limiter and output guard for the whole server: the children's own
    # stacks are stripped when they are mounted.
    add_standard_middleware(mcp, include_tool_surface=False)
    governance.add_tool_surface_resource(mcp)  # covers all mounted tools without child duplicates
    mount_child(mcp, create_posture(auth, include_tool_surface=False))
    mount_child(mcp, create_skills(auth, include_tool_surface=False))
    return mcp


def main() -> None:
    standards.load_overrides()
    serve(lambda auth: create_server(auth), read_scope="pqc:read", default_port=8713)


if __name__ == "__main__":
    main()
