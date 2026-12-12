# `pqc-posture-mcp` `v1.1.1` — MCP Tool Definition Quality (`TDQS`) & 100% Schema Coverage

Built and open-sourced (Apache-2.0) by **David J. Roy, CISSP (`daveroythecyberguy`)** at **[Tyrvant Technologies LLC](https://tyrvant.com)** *(Veteran-Owned Small Business · Certified Texas VetHUB)*.

## What's New in `v1.1.1`
- **All 32 `pqc-posture-mcp` Tool Definitions Upgraded for AI Agent Clarity & Glama TDQS:** Every tool now provides action-verb framing, explicit *"When to use vs. sibling tools"* selection guidance, return-value shapes, authorization/failure/overwrite semantics matching `readOnlyHint`/`idempotentHint` annotations, and **100% `Field(description=...)` coverage** across every parameter.
- **Automated TDQS Regression Test:** Added `test_posture_tools_have_full_tdqs_parameter_descriptions` in `tests/test_diagnostics.py` so undocumented parameters or terse tool descriptions fail CI automatically.
- **Updated Tool Surface Pin:** Regenerated `tests/snapshots/tool_surface.sha512.json` covering the upgraded tool schemas.

---
**Provided to you from daveroythecyberguy at Tyrvant Technologies LLC | [tyrvant.com](https://tyrvant.com) | [info@tyrvant.com](mailto:info@tyrvant.com) | [daveroythecyberguy.com](https://daveroythecyberguy.com)**
