# Security Architecture & Compliance Control Matrix

**Maintained by Tyrvant Technologies LLC** · Apache-2.0  
This document maps every built-in security control in `pqc-posture-mcp`, `pqc-skills-mcp`, and `pqc-all-mcp` to **OWASP Top 10:2025**, **OWASP Top 10 for LLM Applications (2025)**, **OWASP Agentic/MCP Security**, **NIST SP 800-53 Rev 5**, **CMMC 2.0 / NIST SP 800-171 Rev 3**, **FedRAMP**, **OMB M-26-15**, and **EO 14412**.

> This matrix documents **engineering controls implemented by the server** to assist architects and ISSOs evaluating deployment in regulated environments. It is engineering evidence, not a formal compliance attestation or ATO.

---

## 1. OWASP Top 10:2025 (Web & API Security)

| OWASP ID | Risk | Built-in Server Controls | Module(s) |
|---|---|---|---|
| **A01:2025** | Broken Access Control | Per-tool RBAC scopes (`pqc:read`, `pqc:write`, `pqc:ack_backslide`, `skills:read`); fail-closed HTTP auth; explicit `authorized_to_scan=true` gate; target CIDR/hostname allowlist with IPv4-mapped/NAT64/Teredo/octal/hex collapse; server-side code-scan root jail (`PQC_CODE_SCAN_ROOTS`). | `auth.py`, `scope.py`, `server.py`, `codescan.py` |
| **A02:2025** | Security Misconfiguration | Fail-closed startup (refuses HTTP without tokens off loopback, refuses invalid signing keys, refuses tampered `MANIFEST.sha512`, refuses tool-surface mismatch); non-root UID 10001 read-only container with `cap_drop: ALL`; HTTP hardening headers (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Cache-Control: no-store`, `Referrer-Policy: no-referrer`). | `runner.py`, `http_guard.py`, `Dockerfile`, `compose.yaml` |
| **A03:2025** | Software Supply Chain Failures | SHA-512 content manifests (`MANIFEST.sha512`), `governance://tool-surface` SHA-512 pinning, GitHub Actions pinned to full commit SHAs, SLSA build provenance (`actions/attest-build-provenance`), Trivy + Semgrep CE in CI, CycloneDX 1.6 CBOM export. | `content.py`, `governance.py`, `.github/workflows/*` |
| **A04:2025** | Cryptographic Failures | SHA-512 token hashing, SHA-512 hash-chained audit logs, optional **FIPS 204 ML-DSA-87** and **Hybrid Ed25519+ML-DSA-87** signed scan results, TLS 1.3 + ML-KEM Traefik edge config, CBOM hard-problem assumption diversity scoring. | `auth.py`, `audit.py`, `integrity.py`, `cbom.py` |
| **A05:2025** | Injection | Pure-Python binary protocol parsers (TLS/SSH/IKEv2); fixed `argv` lists with zero shell execution (`shell=False`); `yaml.safe_load` / bounded `yaml.safe_load_all` only; 100% `html.escape` + strict `default-src 'none'` CSP on HTML exports; env-scoped `action.yml` inputs (OWASP CICD-SEC-4); $O(n)$ 21-state NFA prompt-injection fence neutralizer (`untrusted.py`); ReDoS-safe patterns. | `tls_probe.py`, `ssh_probe.py`, `ike_probe.py`, `untrusted.py`, `lint.py`, `codescan_structured.py`, `exporters.py`, `action.yml` |
| **A06:2025** | Insecure Design | Read-only network probes (never authenticate, never send app data, never mutate live infrastructure); human-only `pqc:ack_backslide` separation of duties; monotonic high-water no-backsliding store; product-lattice posture comparison. | `server.py`, `store.py`, `cert_strength.py` |
| **A07:2025** | Authentication Failures | Constant-time full-scan SHA-512 verification; 384-bit minimum token length; query-string token rejection (`401`); $O(1)$ GCRA per-token and per-peer throttling + Count-Min Sketch + anytime-valid e-detector for rotating-token sprays; atomic token reload via `(st_mtime_ns, st_size, st_ino)` + revocation denylist (`MCP_TOKEN_DENYLIST_FILE`). | `auth.py`, `http_guard.py` |
| **A08:2025** | Software or Data Integrity Failures | Atomic temp-file + `fsync` + `os.replace` writes with cross-process locking (`fcntl.flock` on POSIX, `msvcrt.locking` on Windows) and symlink/junction rejection; SHA-512 hash-chained audit logs (`verify_audit_chain`); PQ-signed scan evidence; `MCP_TOOL_SURFACE_SHA512` rug-pull prevention. | `store.py`, `audit.py`, `integrity.py`, `governance.py` |
| **A09:2025** | Security Logging & Alerting Failures | Structured JSONL audit logging per tool call with SHA-512 argument digests (no raw secrets logged) and Merkle hash-chaining (`seq`, `prev_sha512`, `entry_sha512`); `RedactQueryLogFilter` scrubbing URLs/tokens from uvicorn and app logs; SIEM/Cribl/Splunk/Sentinel ingestion ready. | `audit.py`, `http_guard.py`, `deploy/siem/README.md` |
| **A10:2025** | Mishandling of Exceptional Conditions | `mask_error_details=True` and `ErrorHandlingMiddleware(include_traceback=False)`; strict `Deadline` wall-clock budgets with connect-timeout fail-fast; per-target batch isolation; fail-closed lock and token-file handling. | `runner.py`, `deadline.py`, `tls_probe.py`, `store.py` |

---

## 2. OWASP Top 10 for LLM Applications (2025) & Agentic/MCP Security

| Threat ID | Risk | Built-in Server Controls |
|---|---|---|
| **LLM01 / AST05** | Prompt Injection (Indirect via Banners, Certs, Code, HTML) | Dual-layer defense: (1) `untrusted.py` $O(n)$ 21-state NFA neutralizes fence-escape lookalikes (Unicode homoglyphs, ANSI, leet) and wraps target strings in per-call random-nonce `[UNTRUSTED SCAN EVIDENCE <nonce>]` blocks; (2) `OutputGuardMiddleware` strips control, bidi, zero-width, and Unicode tag-block characters globally across every tool output. |
| **LLM02** | Sensitive Information Disclosure | `secrets.py` + `OutputGuardMiddleware` detect and redact PEM private keys, AWS/GitHub/Slack tokens, JWTs, and bearer headers; `kms_agility.py` rejects any record containing key-material fields; `audit.py` hashes tool arguments instead of logging plaintext values. |
| **LLM03 / AST02** | Supply Chain & MCP Rug Pulls | `governance://tool-surface` computes a canonical SHA-512 over every tool's name, description, schemas, and annotations; pinning `MCP_TOOL_SURFACE_SHA512` halts startup if any tool definition drifts. Bundled skills/docs verify against `MANIFEST.sha512`. |
| **LLM05** | Improper Output Handling | Per-string character caps (`MCP_MAX_STRING`), total response byte cap (`MCP_MAX_RESPONSE`), strict control-char stripping, and structured JSON schemas. |
| **LLM06 / AST03** | Excessive Agency | All probes, linters, and mathematical solvers are strictly read-only (`readOnlyHint=True`). CBOM writes require `pqc:write`; backslide acknowledgements require `pqc:ack_backslide` (human-in-the-loop). Live infrastructure is never mutated. |
| **LLM09** | Misinformation & Hallucinated Standards | Every standard fact carries a verification status (`VP` verified primary, `VS` verified secondary, `UV` unverified), source URL, and `checked` date; `BLOCKED_CLAIMS` explicitly forbids common PQC myths; `pqc_verify_compliance` (`check=facts_freshness`) alarms when facts age past 60 days. |
| **LLM10** | Unbounded Consumption | `ArgumentLimitMiddleware` (`MCP_MAX_ARGS`), per-client `RateLimitingMiddleware`, `ResponseLimitingMiddleware`, $O(1)$ GCRA ASGI throttling, bounded batch sizes, `Deadline` timeouts, and per-subnet AIMD concurrency governance. |

---

## 3. Federal & Enterprise Framework Alignment (NIST 800-53r5, CMMC 2.0, FedRAMP)

| Control Family | NIST SP 800-53 Rev 5 | CMMC 2.0 / SP 800-171r3 | FedRAMP / OMB / EO Alignment | How `pqc-posture-mcp` Supports It |
|---|---|---|---|---|
| **Access Control** | `AC-2`, `AC-3`, `AC-4`, `AC-6` | `3.1.1`, `3.1.2`, `3.1.5` | OMB M-22-09, SP 800-207 | Scoped HTTP tokens (`pqc:read`, `pqc:write`, `pqc:ack_backslide`); `pqc_verify_zero_trust` (`firewall`, `topology`) checks least-privilege flows and control-plane isolation. |
| **Audit & Accountability** | `AU-2`, `AU-3`, `AU-8`, `AU-9`, `AU-12` | `3.3.1`, `3.3.2`, `3.3.8` | FedRAMP ConMon, OWASP MCP08 | UTC ISO-8601 JSONL audit trail with SHA-512 hash-chaining (`verify_audit_chain`) protecting audit integrity (`AU-9`) and ready for SIEM/Cribl ingestion. |
| **Configuration Management** | `CM-2`, `CM-6`, `CM-7`, `CM-8` | `3.4.2`, `3.4.6` | EO 14412, OMB M-26-15 Sec. 6 | Config linting (`pqc_lint_configuration`), CycloneDX 1.6 CBOM (`pqc_read_cbom`), multi-format SAST/IaC/SBOM auditing (`pqc_audit_codebase`, `pqc_analyze_sbom`, `pqc-scan`), read-only remediation diffs (`pqc_generate_remediation`), OSCAL 1.1.2 / SARIF 2.1.0 exports (`pqc_score_readiness`), minimal non-root container image. See [`MATHEMATICAL-FOUNDATIONS.md`](MATHEMATICAL-FOUNDATIONS.md) for peer-reviewed mathematical references. |
| **Identification & Auth** | `IA-2`, `IA-5`, `IA-9` | `3.5.1`, `3.5.2`, `3.5.3` | SP 800-63-4, OMB M-19-17 | Hashed non-person identity bearer tokens with expiry & revocation denylist; `pqc_verify_zero_trust` (`topology`) checks end-to-end AAL3 ceilings on admin paths; mTLS reverse-proxy ready. |
| **Risk Assessment** | `RA-3`, `RA-5` | `3.11.2` | OMB M-26-15, EO 14412 | Diagnostic TLS/SSH/IKEv2 PQC posture probes (negotiation evidence does not establish peer identity or a completed IPsec tunnel; see [diagnostic evidence limits](DIAGNOSTIC-EVIDENCE-LIMITS.md)), `pqc_plan_migration` (stochastic Mosca HNDL scheduler), and `pqc_watch_drift` (anytime-valid continuous monitoring). |
| **System & Comms Protection** | `SC-5`, `SC-7`, `SC-8`, `SC-12`, `SC-13`, `SC-17` | `3.13.1`, `3.13.8`, `3.13.10`, `3.13.11` | FIPS 140-3, CNSA 2.0, EO 14306 | Target allowlist + SSRF denial; TLS 1.3 + ML-KEM probing & SP 800-52r2 checks (`pqc_probe_network`); `pqc_verify_compliance` FIPS 140-3 CMVP & KMS agility; `pqc_verify_zero_trust` Gomory-Hu min-cut PEP placement. |
| **System & Info Integrity** | `SI-4`, `SI-7`, `SI-10` | `3.14.6` | FedRAMP ConMon, SLSA | `MANIFEST.sha512`, `MCP_TOOL_SURFACE_SHA512`, ML-DSA-87/Hybrid signed probe results, monotonic high-water backslide detection, and strict Pydantic input validation. |
| **Supply Chain Risk** | `SR-3`, `SR-11` | `3.17` | EO 14028 / EO 14412 | Pinned GitHub Actions SHAs, SHA-512 release checksums, SLSA build provenance attestations, Trivy/Semgrep CI gates, and CBOM assumption-diversity scoring. |

---

## Need Enterprise Integration or FedRAMP / CMMC / PQC Readiness Support?

**Tyrvant Technologies LLC** (Veteran-Owned Small Business · Certified Texas VetHUB) provides hands-on Post-Quantum Cryptography migration engineering, Zero-Trust Architecture assessments, and Governed AI / MCP deployments for federal, SLED, and commercial organizations.  
Learn more: [aicyberpro.net](https://aicyberpro.net)
