# Tyrvant Technologies LLC — Repository Security, Privacy & Quality Rules

> Public-safe repository guardrails enforced for every contributor and AI coding agent working in `pqc-posture-mcp`.

## 1. Zero-Leak Public Privacy Gate
- **Never commit secrets, credentials, or private infrastructure details** into source code, tests, docs, configs, or screenshots:
  - No private keys (`BEGIN ... PRIVATE KEY`), bearer tokens, API keys, or personal email addresses. Use `info@tyrvant.com` for public contact or RFC 2606 domains (`example.com`, `example.org`, `example.net`) in fixtures.
  - No live internal network inventories, non-documentation CGNAT/Tailscale/VPN host IPs, or real internal hostnames. Always use RFC 5737 documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and `.example` / `.internal` hostnames.
- **Automated Enforcement:** Run `uv run --extra test pytest tests/test_privacy_hygiene.py` before every push and PR.

## 2. Branding & Credential Accuracy
- **Organization / Author:** `Tyrvant Technologies LLC` (`https://tyrvant.com`), Founder `David J. Roy, CISSP`.
- **Business Designation:** `Veteran-Owned Small Business · Certified Texas VetHUB`. Do not claim unverified federal certifications (e.g., `SDVOSB`) unless explicitly authorized by the maintainer.
- **Visual Consistency:** Keep custom crests/badges in Tyrvant Navy & Gold and ensure dark-mode legibility on GitHub.

## 3. Supply-Chain & OpenSSF Scorecard Integrity
- **Every GitHub Action** MUST be pinned to a full 40-character commit SHA (`uses: owner/repo@<sha> # vX.Y.Z`).
- **Every Docker base image** MUST be pinned to an immutable digest (`image:tag@sha256:...`).
- **Every CI security/build Python tool** MUST be hash-locked (`pip install --require-hashes --no-deps -r requirements/<tool>.txt`) and tracked in `.github/dependabot.yml`.
- **Least privilege:** Keep top-level workflow `permissions: read-all` and `persist-credentials: false` on checkout steps.
- **No unpinned Node/npm CLI wrappers** in CI or release workflows when a pure-Python helper exists.
- **All changes to `main`** must flow through a pull request with every required CI, SAST, SCA, workflow-hardening (`zizmor`), secret-scan (`gitleaks`), and fuzzing (`cflite`) gate passing.

## 4. Defense-in-Depth & Multi-Model Review
- Encourage independent multi-model security review before minor/major releases (e.g., Antigravity, Copilot, Claude, Codex).
- Verify every finding empirically with tests rather than blindly accepting or rejecting automated suggestions.
- Whenever adding or modifying MCP tools, update `tests/snapshots/tool_surface.sha512.json` intentionally and document any new error codes in `docs/ERROR-CODES.md`.
- **Day-0 MCP Tool Definition Quality (`TDQS A` / Glama `100%`):** Every MCP tool must ship with an action-verb docstring, explicit "When to use vs. sibling tools" routing, 100% `Field(description=...)` parameter coverage, return/error behavior consistent with `readOnlyHint`/`idempotentHint` annotations, and intact `glama.json` maintainer verification.
- **Automatic OpenSSF + Glama + NIST SSDF Pre-PR Gate (MANDATORY on every coding task):** Before every PR or release, automatically verify:
  1. **OpenSSF Best Practices (`#18029`) & OpenSSF Scorecard (`>= 8.0/10`):** SHA-pinned Actions, digest-pinned Docker images, hash-locked CI tools, `ruff` + `mypy` + `pytest` passing, `MANIFEST.sha512` up to date, and zero unreviewed `CODEOWNERS` bypasses.
  2. **Glama (`TDQS A` / `100%`):** `tests/test_mcp_security.py` (including `tool_surface.sha512.json`), `tests/test_diagnostics.py` (100% `Field(description=...)` coverage), and `glama.json` verified.
  3. **NIST SSDF (SP 800-218) & Zero-Leak Privacy:** `tests/test_privacy_hygiene.py`, `tests/test_cnsa_policy.py`, `tests/test_threat_model.py`, and `CHANGELOG.md` updated.
- Always update `CHANGELOG.md` (with PR `#N` references) on every feature, security, or release PR so repository change history stays complete and auditable alongside GitHub Release notes.
