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
from pqc_mcp_common.runner import serve
from pqc_posture_mcp import standards
from pqc_mcp_common import governance
from pqc_posture_mcp.server import create_server as create_posture
from pqc_skills_mcp.server import create_server as create_skills

INSTRUCTIONS = """\
Two toolsets in one server (Tyrvant Technologies pqc-posture-mcp v1.0.0).

1. Posture & Mathematical Engine tools (pqc_*, zt_*): grade TLS/SSH/IKEv2 endpoints
   for post-quantum key exchange, verify X.509 cert chains & FIPS 140-3 CMVP modules,
   lint configs, answer from a dated facts register, manage a CycloneDX 1.6 CBOM,
   and run mathematical Zero-Trust / PQC analysis (tropical attack-path routing,
   min-cut PEP placement, 4D firewall verification, Mosca/knapsack migration planning,
   and anytime-valid drift E-detectors). Read-only probes, private ranges only unless
   allowlisted. Only test systems the user owns or is authorized in writing to test.
2. Skills tools (skills_*): four assessment skills with 79 checks, reference docs,
   graph-aware BM25+PPR hybrid search, an exception register and fill-in templates.

New users: read the getting-started doc first (skills_get_doc_section on
getting-started-pqc-assessment), then ask the user which systems to grade.
Never ask for secrets. Bottom line last.
"""


def create_server(auth: AuthProvider | None = None) -> FastMCP:
    mcp = FastMCP("pqc-all-mcp", instructions=INSTRUCTIONS, version=__version__, auth=auth,
                 mask_error_details=True)
    governance.add_tool_surface_resource(mcp)  # covers all mounted tools without child duplicates
    mcp.mount(create_posture(auth, include_tool_surface=False))
    mcp.mount(create_skills(auth, include_tool_surface=False))
    return mcp


def main() -> None:
    standards.load_overrides()
    serve(lambda auth: create_server(auth), read_scope="pqc:read", default_port=8713)


if __name__ == "__main__":
    main()
