# Threat model: LLM, agent and MCP threats (T-01 to T-50)

This is the threat catalog for pqc-posture-mcp, pqc-skills-mcp and the combined server. Every
row names its source, where the risk lives, the control, and the test or file that proves it.
`tests/test_threat_model.py` fails the build if a row is removed, renumbered, or points at a
test that does not exist.

There is no official "top 50" list of LLM and agent threats. This catalog is built from the
published lists below, merged and de-duplicated, plus threats named in MCP security research.
Every item on each OWASP top 10 below maps to at least one row.

| Key | Source | Version |
|---|---|---|
| LLM01-10 | OWASP Top 10 for LLM Applications | 2025 |
| ASI01-10 | OWASP Top 10 for Agentic Applications | 2026 (Dec 2025) |
| MCP01-10 | OWASP MCP Top 10 | 2025 (beta) |
| CICD-SEC-1-10 | OWASP Top 10 CI/CD Security Risks | 2022 |
| AML.Txxxx | MITRE ATLAS techniques | current ATLAS data |
| Wiz-BP, Wiz-RG | Wiz MCP security best practices; Wiz research on MCP risks | 2025 |
| CIS 16.x | CIS Critical Security Controls v8, Control 16 | v8 |
| CNSA 2.0 | NSA CNSA 2.0 algorithm suite and FAQ | CSA 2022, FAQ updates |

## Scope and trust boundaries

- The servers are read-mostly tools. They probe hosts the operator allowlists, lint configs, and
  serve a signed skills library. They hold no model, no embeddings and no upstream credentials.
- The LLM client (Claude, another agent) is outside this repo. Rows marked **Client** list what
  the operator must configure there.
- Boundaries: client to server (stdio process boundary, or HTTPS with bearer tokens), server to
  probe targets (scope allowlist), maintainers to users (signed, attested releases), and CI
  runner to repo (fork guard, least-privilege token).

## Status key

- **Tested**: an automated test in this repo fails if the control breaks.
- **Enforced**: the control is in code or config; no dedicated test yet.
- **Partial**: some of the risk is covered; the rest is noted.
- **Client**: the risk lives in the agent or host; the control is operator guidance.
- **Gap**: open, with a plan.
- **N/A**: does not apply to this design; the reason is given.

## Catalog

### A. Prompt, context and output

| ID | Threat | Sources | Where | Control | Evidence | Status |
|---|---|---|---|---|---|---|
| T-01 | Direct prompt injection steers the agent to probe hosts it should not | LLM01, ASI01, AML.T0051 | Server | Scope is enforced in the server on every call, not by the prompt. Public targets refused | tests/test_posture_server.py::test_public_target_refused | Tested |
| T-02 | Indirect injection through probe results (hostile banner, cert or s_client text) | LLM01, MCP06, ASI06, AML.T0080 | Server | Parsers keep only known fields; hostile text is dropped and nonce-wrapped before it reaches the model | tests/test_adversarial.py::test_hostile_ssh_text_is_sanitized_and_not_grade_s | Tested |
| T-03 | Tool poisoning: hidden or steering instructions in tool names, descriptions or schemas | MCP03, ASI04, AML.T0110, Wiz-RG | Server | Metadata scanned for steering phrases and invisible Unicode | tests/test_mcp_security.py::test_metadata_has_no_hidden_or_steering_text | Tested |
| T-04 | Rug pull: tool metadata changes after a user approved the server | MCP03, Wiz-RG, AML.T0081 | Server | SHA-512 snapshot of every tool's metadata; any change needs a reviewed snapshot update | tests/test_mcp_security.py::test_tool_surface_matches_reviewed_snapshot | Tested |
| T-05 | Tool name collision or shadowing across servers | MCP09, ASI02, Wiz-BP | Server | Namespaced, unique tool names | tests/test_mcp_security.py::test_tool_names_are_namespaced_and_unique | Tested |
| T-06 | Unicode smuggling (tag characters, bidi controls, zero-width) in content the model reads | LLM01, AML.T0051 | Server | Unicode categories Cf, Co, Cs, Cn rejected in tool metadata | tests/test_mcp_security.py::test_metadata_has_no_hidden_or_steering_text | Tested |
| T-07 | Over-sharing: a tool returns secrets or more data than the task needs | MCP10, LLM02, AML.T0057 | Server | Secret values detected and never echoed; responses capped in size | tests/test_lint.py::test_secret_detected_and_not_echoed | Tested |
| T-08 | Internal details leak through errors and stack traces | LLM02 | Server | Error middleware returns no tracebacks | tests/test_runtime_guards.py::test_tool_errors_do_not_leak_tracebacks | Tested |
| T-09 | System prompt extraction | LLM07, AML.T0056 | Client | Server holds no system prompt or secrets in prompts. Keep secrets out of client prompts | src/pqc_posture_mcp/server.py (instructions are public text) | Client |
| T-10 | Markdown or link exfiltration when the client renders output | LLM05, AML.T0086 | Client | Outputs are structured JSON. Template placeholders stay literal. Client should not auto-load images or links | tests/test_hardening.py::test_template_placeholder_values_are_literal | Client |

### B. Tool misuse, execution and resource abuse

| ID | Threat | Sources | Where | Control | Evidence | Status |
|---|---|---|---|---|---|---|
| T-11 | SSRF: the probe tools used to reach hosts outside the allowlist | ASI02, MCP05, AML.T0053, Wiz-BP | Server | IP and hostname scope check on every target, property-tested | tests/test_fuzz.py::test_ip_literal_is_allowed_only_inside_the_allowlist | Tested |
| T-12 | DNS rebinding: a name that resolves in scope, then out; or HTTP transport reached via a rebound name | Wiz-RG | Server | Every resolved address must be in scope. HTTP checks Host and Origin | tests/test_fuzz.py::test_hostname_with_any_disallowed_answer_is_refused | Tested |
| T-13 | Cloud metadata and link-local endpoints (169.254.169.254 and peers) | ASI02, AML.T0055 | Server | Always denied, even if an operator allowlists the range | tests/test_hardening.py::test_denied_even_when_operator_allowlists_the_range | Tested |
| T-14 | Command injection into subprocesses (openssl, ssh) | MCP05, ASI05 | Server | argv lists only; `shell=True` banned by AST policy | tests/test_cnsa_policy.py::test_code_uses_only_cnsa_hashes_and_safe_primitives | Tested |
| T-15 | Parser crash or hang on hostile input | LLM05, ASI05 | Server | Fuzzed lint and target parsing; only typed errors escape | tests/test_fuzz.py::test_lint_never_crashes_on_hostile_config | Tested |
| T-16 | ReDoS in the secret scanner | LLM10, AML.T0029 | Server | Linear-time patterns, timed test | tests/test_hardening.py::test_secret_scan_is_linear_on_blank_lines | Tested |
| T-17 | Unbounded consumption, denial of wallet (huge inputs, call floods, giant replies) | LLM10, AML.T0034, AML.T0029 | Server | Every string and list bounded; rate limit; response cap; timeouts capped at 15 s | tests/test_mcp_security.py::test_every_tool_input_is_bounded | Tested |
| T-18 | Excessive agency: a write or network tool runs without the client knowing its effect | LLM06, ASI02, AML.T0053 | Server and Client | Every tool declares readOnly, destructive and openWorld hints; client applies human approval to writes | tests/test_mcp_security.py::test_every_tool_declares_annotations | Tested |
| T-19 | Unexpected code execution through unsafe deserialization or eval | ASI05, AML.T0011 | Server | pickle, yaml.load, eval and exec banned by AST policy | tests/test_cnsa_policy.py::test_code_uses_only_cnsa_hashes_and_safe_primitives | Tested |
| T-20 | The probe used as an attack tool against third parties | ASI02, ASI10 | Server and Ops | Private-range default scope, batch limit, auth on HTTP, responsible-use terms | tests/test_posture_server.py::test_probe_many_limit | Tested |

### C. Identity, privilege and secrets

| ID | Threat | Sources | Where | Control | Evidence | Status |
|---|---|---|---|---|---|---|
| T-21 | Token theft from config, files or logs | MCP01, AML.T0083, AML.T0098 | Server | Only SHA-512 token hashes stored; plaintext tokens in the file are rejected | tests/test_auth.py::test_plaintext_token_in_file_rejected | Tested |
| T-22 | No authentication on a network transport | MCP07 | Server | HTTP refuses to start without tokens; lab flag honoured on loopback only | tests/test_runtime_guards.py::test_http_without_tokens_refused_off_loopback | Tested |
| T-23 | Scope creep: a read client reaches write tools | MCP02, ASI03 | Server | Separate read and write scopes per tool | tests/test_auth.py::test_http_read_vs_write_scopes | Tested |
| T-24 | Stale, expired or revoked tokens keep working | MCP01, ASI03 | Server | Expiry enforced; token file reloads on change, no restart needed | tests/test_auth.py::test_verifier_reloads_on_change | Tested |
| T-25 | Confused deputy: the server acts with its own privileges for any caller | ASI03 | Server and Ops | No upstream credentials held; container runs as UID 10001; same scopes on the combined server | tests/test_all_server.py::test_http_scopes_on_combined_server | Tested |
| T-26 | Shadow or look-alike MCP servers; ambiguous tool prefixes | MCP09, Wiz-RG, AML.T0074 | Server and Client | pqc_ prefix and registry name check. The skills_ tools predate the prefix; rename to pqc_skills_ is planned for the next major version | tests/test_packaging.py::test_registry_name_line_in_readme | Partial |

### D. Supply chain and integrity

| ID | Threat | Sources | Where | Control | Evidence | Status |
|---|---|---|---|---|---|---|
| T-27 | Compromised or vulnerable Python dependency | LLM03, ASI04, MCP04, AML.T0010, CIS 16.4 | CI | CI tools hash-locked; pip-audit and a CycloneDX SBOM on every run | .github/workflows/ci.yml (static job) | Enforced |
| T-28 | Typosquatted package or server | MCP04, Wiz-RG, AML.T0104 | CI and Client | Exact names, `--require-hashes` installs; users install from the signed release only | requirements/ci-tools.txt | Enforced |
| T-29 | Compromised GitHub Action through a moved tag | CICD-SEC-3, CICD-SEC-8 | CI | Every `uses:` pinned to a 40-hex commit; actionlint and zizmor in CI | tests/test_cnsa_policy.py::test_workflow_actions_are_pinned_to_full_commits | Tested |
| T-30 | Container base image swapped behind a mutable tag | Wiz-BP, CICD-SEC-3 | CI | Base image pinned by digest; no `latest` tag published | tests/test_cnsa_policy.py::test_container_base_images_pinned_by_digest | Tested |
| T-31 | Unsigned or unattested release artifacts | CICD-SEC-9, SLSA, CNSA 2.0 | CI | SHA-512 checksums, build provenance and SBOM attestations, ML-DSA-87 signature (scripts/pqc_sign.sh) | tests/test_cnsa_policy.py::test_release_checksums_are_sha512_and_signed_with_provenance | Tested |
| T-32 | Skills library tampered with (knowledge poisoning) | LLM04, AML.T0099, AML.T0070 | Server | SHA-512 manifest verified at load; tampering detected | tests/test_skills_server.py::test_tampered_content_detected | Tested |
| T-33 | Outdated or wrong standards facts served as current (misinformation) | LLM09, ASI09 | Server | Dated facts register with sources; skill text must match it | tests/test_facts.py::test_skill_content_matches_register | Tested |
| T-34 | Overclaimed PQC grade from a spoofed handshake | LLM09, ASI08 | Server | Top grade needs a completed ML-KEM handshake; spoofed HelloRetryRequest is capped as advertised_unverified | tests/test_adversarial.py::test_hrr_only_hostile_server_is_not_grade_s | Tested |

### E. CI/CD pipeline

| ID | Threat | Sources | Where | Control | Evidence | Status |
|---|---|---|---|---|---|---|
| T-35 | Poisoned pipeline execution from fork PRs | CICD-SEC-4 | CI | GitHub-hosted ephemeral runners only; no `pull_request_target` workflows | tests/test_cnsa_policy.py::test_self_hosted_jobs_never_run_fork_code | Tested |
| T-36 | Over-privileged GITHUB_TOKEN | CICD-SEC-5, CICD-SEC-2 | CI | Read-only top-level permissions; write granted per job only where needed | tests/test_cnsa_policy.py::test_workflow_token_is_least_privilege | Tested |
| T-37 | Credentials persisted in the checkout and readable by later steps | CICD-SEC-6 | CI | `persist-credentials: false` on every checkout; zizmor gate | .github/workflows/ci.yml (static job, zizmor) | Enforced |
| T-38 | Build cache poisoning | CICD-SEC-9 | CI | Package-manager cache off in the release job; zizmor gate | .github/workflows/release.yml | Enforced |
| T-39 | CI runner keeps state between jobs | CICD-SEC-7 | CI | All workflows run exclusively on fresh ephemeral GitHub-hosted runners (`ubuntu-latest`, `windows-latest`, `macos-latest`) destroyed after each job | .github/workflows/ci.yml | Enforced |
| T-40 | Weak pipeline visibility: changes and runs not traceable | CICD-SEC-10 | CI and Ops | GitHub run logs, SBOM and provenance per release. OTel export of runner metrics is planned | .github/workflows/release.yml | Partial |
| T-41 | Script injection through untrusted workflow context | CICD-SEC-4 | CI | zizmor template-injection audit and actionlint on every run | .github/workflows/ci.yml (static job) | Enforced |

### F. Agentic system level

| ID | Threat | Sources | Where | Control | Evidence | Status |
|---|---|---|---|---|---|---|
| T-42 | Memory and context poisoning across sessions | ASI06, AML.T0080 | Server and Client | HTTP is stateless. The CBOM store accepts writes only with the write scope and bounded, validated fields | tests/test_posture_server.py::test_cbom_rejects_bad_fingerprint_and_exception | Tested |
| T-43 | Insecure inter-agent or client-server transport | ASI07 | Ops | TLS 1.3 floor in code; TLS terminates at the reverse proxy with hybrid ML-KEM groups. mTLS between proxy and server is not in this repo | tests/test_cnsa_policy.py::test_tls_contexts_floor_at_tls13 | Partial |
| T-44 | Cascading failures: one bad result drives many downstream decisions | ASI08 | Server | Unconfirmed results are capped and labelled; batch size, timeouts, and drift E-detector alerts bounded | tests/test_adversarial.py::test_finished_corrupting_proxy_is_not_grade_s | Tested |
| T-45 | Human-agent trust exploitation: confident output that is wrong or unverified | ASI09, LLM09 | Server and Client | Grades say plainly when a result is unconfirmed; no hybrid-compliance overclaims | tests/test_facts.py::test_no_psk_preference_or_hybrid_compliance_claim | Tested |
| T-46 | Rogue or compromised agent keeps calling after it goes bad | ASI10 | Server and Ops | Per-client rate limit, token expiry, revoke by editing the token file (hot reload), audit trail per caller | tests/test_auth.py::test_verifier | Tested |
| T-47 | No audit trail of tool calls | MCP08, CIS 8.2, CIS 8.5 | Server | One JSON audit line per call: tool, caller, outcome, duration, SHA-512 of arguments (arguments never logged by default; `MCP_AUDIT_TARGETS=1` adds short target fields such as host and port) | tests/test_runtime_guards.py::test_audit_records_calls_without_arguments | Tested |
| T-48 | Insecure output handling: the client pipes results into a shell, SQL or HTML | LLM05 | Client | Typed JSON outputs; client must escape or validate before reuse | tests/test_mcp_security.py::test_every_tool_declares_annotations | Client |
| T-49 | Vector and embedding weaknesses | LLM08, AML.T0070 | N/A | The servers have no embeddings or vector store; skills search is lexical over a signed corpus | src/pqc_skills_mcp/content.py | N/A |
| T-50 | Harvest now, decrypt later; classical signatures forged by a future quantum computer | CNSA 2.0 | Server, CI and Ops | SHA-384/512-only hashing, TLS 1.3 floor, ML-KEM at the proxy, ML-DSA-87 release signature. Sigstore attestations are ECDSA P-256 and are not CNSA 2.0 | tests/test_cnsa_policy.py::test_integrity_manifests_are_sha512 | Partial |

## OWASP coverage check

- LLM Top 10 2025: LLM01 T-01, T-02, T-06. LLM02 T-07, T-08. LLM03 T-27. LLM04 T-32. LLM05 T-10, T-15, T-48. LLM06 T-18. LLM07 T-09. LLM08 T-49. LLM09 T-33, T-34, T-45. LLM10 T-16, T-17.
- Agentic Top 10 2026: ASI01 T-01. ASI02 T-05, T-11, T-18, T-20. ASI03 T-23, T-24, T-25. ASI04 T-03, T-27. ASI05 T-14, T-15, T-19. ASI06 T-02, T-42. ASI07 T-43. ASI08 T-34, T-44. ASI09 T-33, T-45. ASI10 T-20, T-46.
- MCP Top 10 2025: MCP01 T-21, T-24. MCP02 T-23. MCP03 T-03, T-04. MCP04 T-27, T-28. MCP05 T-11, T-14. MCP06 T-02. MCP07 T-22. MCP08 T-47. MCP09 T-05, T-26. MCP10 T-07.

## Open items

- T-26: rename `skills_*` tools to `pqc_skills_*` in the next major version, with an alias period.
- T-40: export pipeline metrics through OpenTelemetry.
- T-43: mTLS between the reverse proxy and the server container (see `docs/ENTERPRISE-INTEGRATION.md`).
- T-50: LMS or XMSS (SP 800-208) signing from a hardware module when one is available. Until then,
  ML-DSA-87 is the CNSA 2.0 signature and the Sigstore attestations are a supply-chain aid only.

## References

- OWASP Top 10 for LLM Applications 2025: https://genai.owasp.org/llm-top-10/
- OWASP Top 10 for Agentic Applications 2026: https://genai.owasp.org/
- OWASP MCP Top 10: https://owasp.org/projects/mcp-top-10
- OWASP Top 10 CI/CD Security Risks: https://owasp.org/www-project-top-10-ci-cd-security-risks/
- MITRE ATLAS: https://atlas.mitre.org/
- NSA CNSA 2.0 advisory: https://media.defense.gov/2025/May/30/2003728741/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS.PDF
- NSA CNSA 2.0 FAQ: https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF
- NIST SP 800-218 SSDF: https://csrc.nist.gov/pubs/sp/800/218/final
- CIS Critical Security Controls v8: https://www.cisecurity.org/controls/v8
