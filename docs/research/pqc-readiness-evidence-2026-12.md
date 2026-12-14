# PQC readiness and network evaluation evidence

Research record: 2026-12-05 (ported to `main` 2026-12-14)
Repository: [davejroy/pqc-posture-mcp](https://github.com/davejroy/pqc-posture-mcp)

> **Citation status:** the papers and links below were collected for the 2026-12-05 research record and carried over unchanged. Re-verify each one before citing it in an assessment or a release note.

## Executive summary

The migration literature consistently treats PQC readiness as a discovery and evidence problem before it is an algorithm replacement problem. A useful assessment needs to identify which cryptographic function is used, which assets depend on it, how long protected data must remain confidential, what each endpoint advertises, what a real client negotiates, and what evidence is missing.

A TLS key-share capability probe is useful, but it is not proof of an end-to-end quantum-safe session. TLS key establishment, certificate chains, signature schemes, client negotiation, protocol fallback, and deployment behavior must be reported as separate evidence planes. Network measurements also need controlled baselines for handshake size, latency, fragmentation, and failure behavior.

## Changes informed by this research

- A TLS group is credited only after a real TLS stack completes the handshake (`verification = handshake_completed`). A HelloRetryRequest that names a group is recorded as `advertised_unverified`, never as accepted.
- The HelloRetryRequest parser now accepts only a well-formed TLS 1.3 HRR that names a group. Handshake and extension lengths must match exactly, extensions may not repeat, and a plain ServerHello is not treated as evidence for an empty key share.
- Pure ML-KEM-768 and ML-KEM-512 now have their own grades, `P768` and `P512`. They are no longer reported as the hybrid `H768` grade or as classical-only.
- Gap reports list pure ML-KEM endpoints below the configured profile and point to a standardized hybrid group where policy calls for hybrid key establishment.

These are evidence-quality improvements. They do not make the probe a client-compatibility or network-performance test.

## Standards and network guidance

- [NIST IR 8547 final: Transition to Post-Quantum Cryptography Standards](https://csrc.nist.gov/pubs/ir/8547/final), October 2026. This final report supersedes the initial public draft. Apply its dates and migration statements only within their stated scope.
- [NIST FIPS 203: ML-KEM](https://csrc.nist.gov/pubs/fips/203/final), [FIPS 204: ML-DSA](https://csrc.nist.gov/pubs/fips/204/final), and [FIPS 205: SLH-DSA](https://csrc.nist.gov/pubs/fips/205/final) define the currently standardized NIST KEM and signature algorithms.
- [NIST NCCoE Migration to PQC](https://www.nccoe.nist.gov/applied-cryptography/migration-to-pqc) frames cryptographic discovery and inventory as inputs to risk prioritization and migration planning.
- [NIST SP 1800-38B, Quantum Readiness: Cryptographic Discovery](https://www.nccoe.nist.gov/sites/default/files/2023-12/pqc-migration-nist-sp-1800-38b-preliminary-draft.pdf) describes practical discovery and inventory work. Treat the linked document according to its published draft status.
- [RFC 10024](https://www.rfc-editor.org/info/rfc10024) standardizes traditional/PQ hybrid key agreement groups for TLS 1.3, including X25519MLKEM768, SecP256r1MLKEM768, and SecP384r1MLKEM1024.
- [RFC 9954](https://www.rfc-editor.org/rfc/rfc9954) describes hybrid key exchange in TLS 1.3. [RFC 10042](https://www.rfc-editor.org/info/rfc10042) standardizes hybrid key-exchange methods for SSH.

Standards are normative sources. Research papers below provide methods and measurements; they do not override standards or prove the readiness of a specific deployment.

## Scholarly and technical papers

### Migration and readiness

1. Hasan, Simpson, Rezazadeh Baee, Islam, Rahman, Armstrong, Gauravaram, and McKague, “A Framework for Migrating to Post-Quantum Cryptography: Security Dependency Analysis and Case Studies” (2023; updated 2024). [arXiv:2307.06520](https://arxiv.org/abs/2307.06520). Uses cryptographic dependency analysis to make migration prioritization more concrete. MCP implication: model dependencies and ownership rather than returning only a flat endpoint grade.
2. Näther, Herzinger, Gazdag, Steghöfer, Daum, and Loebenberger, “Migrating Software Systems towards Post-Quantum-Cryptography — A Systematic Literature Review” (2024; updated 2025). [arXiv:2404.12854](https://arxiv.org/abs/2404.12854). Finds inconsistent terminology and identifies recurring migration phases and operational roles. MCP implication: expose explicit lifecycle states, owners, evidence, and next steps.

### Network discovery and deployment

3. Sowa, Hoang, Yeluru, Qie, Nikolich, Iyer, and Cao, “Post-Quantum Cryptography (PQC) Network Instrument: Measuring PQC Adoption Rates and Identifying Migration Pathways” (2024). [arXiv:2408.00054](https://arxiv.org/abs/2408.00054). Describes a network measurement instrument and protocol adoption observations. MCP implication: network-wide inventory should record protocol, endpoint, method, timestamp, and measurement limitations.
4. Haque, Vinberg, Edwards, and Cruz, “Empirical Study of Post-Quantum Cryptography Adoption Status in SSH Infrastructure” (2026). [arXiv:2611.09703](https://arxiv.org/abs/2611.09703). Measures PQC support across a large SSH sample and shows deployment varies by host and entity. MCP implication: assess SSH key exchange and SSH host-key/signature posture separately.
5. Haque, Vinberg, Edwards, and Cruz, “Empirical Assessment of Post-Quantum Cryptography Adoption Status in TLS” (2026). [arXiv:2611.09707](https://arxiv.org/abs/2611.09707). Measures multiple TLS-protected protocols and reports uneven adoption. Its percentages are sample-specific, not universal readiness estimates. MCP implication: preserve denominator, protocol, target selection, and scan date with aggregate statistics.

### Measurement quality and performance

6. Delgado, “Observability for Post-Quantum TLS Readiness: A Multi-Surface Evidence Framework” (2026). [arXiv:2605.02978](https://arxiv.org/abs/2605.02978). Separates passive session observations, active capability probes, certificate-chain evidence, and registry knowledge; tests cases such as resumption, fragmentation, truncation, and temporal drift. MCP implication: keep evidence planes distinct and represent unknown, stale, contradictory, and unobserved states instead of collapsing them into one pass/fail.
7. Feretzakis and Papaspyridis, “A Ground-Truth Lab Dataset for Testing How TLS Scanners Report ML-KEM Key Exchange” (2026). [arXiv:2612.05462](https://arxiv.org/abs/2612.05462). Uses controlled endpoints and recorded handshakes to compare scanner output to known behavior. MCP implication: maintain labelled lab fixtures, independent parsers, raw test inputs, and scanner regression cases.
8. Rahul, Hanawal, Kulkarni, Saravanan, and Reddy, “PQC Migration: End-to-End Performance Profiling of Post Quantum Cryptographic Algorithms in mTLS” (2026). [arXiv:2611.21206](https://arxiv.org/abs/2611.21206). Evaluates TLS 1.3 throughput, connection time, CPU, and energy under varied network conditions. MCP implication: add a separate benchmark mode for cold/warm handshakes, p50/p95 latency, CPU, and bytes; do not infer performance from a capability probe.
9. Gillot, Buchanan, and Turino, “Testing TLS 1.3 PQC on constrained devices and microcontrollers” (2026). [arXiv:2610.27766](https://arxiv.org/abs/2610.27766). Benchmarks algorithm combinations on constrained hardware and reports implementation- and device-dependent costs. MCP implication: benchmark the actual software/hardware profile rather than extrapolating from server-class systems.

## Product requirements derived from the evidence

1. **Inventory and provenance:** every observation should include target identity, protocol, port, measurement type, tool version, timestamp, vantage point, allowlist/scope, and a reason when a result is missing.
2. **Separate cryptographic functions:** key establishment, certificate/public-key algorithms, signatures, SSH host keys, trust chain, and protocol version are distinct controls.
3. **Differentiate offers from negotiated sessions:** server capability is a lower bound. To claim session behavior, record a successful handshake from named client implementations and negotiated parameters.
4. **Keep pure PQ and hybrid states distinct:** ML-KEM-768 is not X25519MLKEM768. A pure-PQ group and a hybrid group need different labels and policy treatment.
5. **Model uncertainty explicitly:** unreachable, not tested, unsupported, malformed response, stale evidence, and contradictory observations must not collapse into a security failure or success.
6. **Network evaluation:** capture handshake size and fragmentation behavior, MTU/path effects, retry/fallback behavior, latency distributions, and client/server versions in a controlled lab.
7. **Evidence-linked remediation:** tie each recommendation to a standard or dated source and include a reproducible verification command or test.
8. **Safe active scanning:** probe only authorized targets; preserve allowlisting and explain the exact packet behavior and data sent.

## Verification plan for this repository

- `tests/test_pure_pq_grades.py` constructs valid HRR, non-HRR ServerHello, and malformed, truncated and duplicate-extension TLS responses.
- Grade tests assert that X25519MLKEM768 is `H768`, pure ML-KEM-768 is `P768`, and pure ML-KEM-512 is `P512`.
- Existing live OpenSSL/Go tests continue to provide known-server cases; keep them labelled by toolchain and version.
- Follow-up: add a reproducible client matrix and a dedicated performance/packet-size harness. Keep those results separate from endpoint capability grades.

## Source quality and cautions

- Standards and IETF RFCs are treated as normative sources.
- The arXiv papers above are research records/preprints. Confirm peer-reviewed publication status before using them as formal assurance evidence.
- Reported adoption percentages are observations from each paper's sampling method and time window; do not treat them as a universal baseline.
- PQC posture grades are engineering guidance. They are not a compliance attestation and do not establish whole-session or whole-enterprise quantum safety.

## Research links

- [NIST PQC project and standards](https://csrc.nist.gov/Projects/post-quantum-cryptography)
- [NIST NCCoE migration project](https://www.nccoe.nist.gov/applied-cryptography/migration-to-pqc)
- [IETF TLS post-quantum work](https://datatracker.ietf.org/wg/tls/documents/)
- [arXiv PQC migration framework](https://arxiv.org/abs/2307.06520)
- [arXiv PQC systematic review](https://arxiv.org/abs/2404.12854)
- [arXiv network measurement instrument](https://arxiv.org/abs/2408.00054)