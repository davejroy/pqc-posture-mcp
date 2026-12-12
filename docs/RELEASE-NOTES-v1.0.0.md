# pqc-posture-mcp v1.0.0 — Tyrvant Technologies Public Release

## A Note from the Founder

My engineering roots began in the **United States Air Force** as a **B-1B Lancer avionics systems technician**, working on mission-critical systems where failure was never an option. From there, I moved into managing the design and build-out of large-scale cellular networks, and ultimately into enterprise networking and cybersecurity architecture.

For the past year—well before the late-November and early-December 2026 headlines surrounding AI-accelerated cryptographic research—I have been advising organizations that **we cannot afford to wait until 2035**. Enterprises and government agencies need to be actively driving toward **CNSA 2.0 readiness in 2027**. Given the velocity of AI advances in 2026 and the acceleration coming in 2027, the window for passive planning is closed. Because a real cryptographic and architectural transition requires **at least a full year of discovery, planning, testing, and disciplined implementation**, the time to become post-quantum ready and CNSA 2.0 aligned is **today**.

Two foundational truths drove the design of `pqc-posture-mcp`:
1. **You cannot have a secure network if your encryption can be harvested today and decrypted tomorrow.**
2. **You cannot have a secure network without rigorous Zero Trust architecture.**

I built and open-sourced this toolkit to give engineers, architects, and Federal, State, Local, and commercial security teams a clear, practical, mathematically grounded way to discover *where* they are exposed, prioritize *what* to fix first, and verify *how* to secure their networks in the post-AI modern era.

Please let me know if there's anything I can do to make this program better, or if you find any gaps, errors, or omissions, please email me at **[info@tyrvant.com](mailto:info@tyrvant.com)**.

— **David J. Roy, CISSP (`daveroythecyberguy`)**, Founder, **[Tyrvant Technologies LLC](https://tyrvant.com)** (Veteran-Owned · Certified Texas VetHUB) | [tyrvant.com](https://tyrvant.com) | [daveroythecyberguy.com](https://daveroythecyberguy.com) | [info@tyrvant.com](mailto:info@tyrvant.com)

---

## Release Highlights (`v1.0.0`)

- **Works With Your Preferred AI Assistant:** Native one-command setup (`pqc-setup install`) for **Claude Code, OpenAI Codex CLI, Google Gemini CLI / Antigravity, Claude Desktop, Cursor, VS Code, and air-gapped local LLMs via LiteLLM/Ollama** — verified cross-LLM JSON Schema compatibility across all **46 MCP tools**.
- **Live Post-Quantum & Compliance Discovery:** Anti-spoofing TLS 1.3 ML-KEM handshake probes, wire-level SSH KEX/NEWKEYS verification, live UDP IKEv2 RFC 9370 ML-KEM probes, X.509 PQC certificate inspection, source/dependency SAST/SCA scanning (including NIST SP 800-227 Sec. 4.6.2 hybrid combiner auditing), FIPS 140-3 CMVP & post-Sept 21, 2026 FIPS 140-2 Historical sunset verification, KMS crypto-agility checks, CycloneDX 1.6 CBOM export, and OMB M-26-15 / EO 14412 evidence packs.
- **Executable Zero-Trust & PQC Mathematical Engine (Pure Python, Zero External Solvers):**
  - `zt_analyze_topology` — Tropical $(\min, +)$ attack-path routing, widest-path $(\max, \min)$ trust ceilings, and cycle-safe weakest-link exposure.
  - `zt_optimize_segmentation` — Gusfield / Gomory-Hu all-pairs min-cut tree & Dinic max-flow minimum-cardinality PEP / PQC-terminator placement.
  - `zt_verify_firewall_rules` — Exact 4D packet-header hyper-rectangle subtraction proving shadowed rules, partial denies, leaks, and `SC-7(5)` default-deny compliance.
  - `pqc_plan_migration` — Stochastic Mosca Inequality ($X + Y > Z$) + Khuller–Moss–Naor submodular knapsack/DAG rollout scheduler.
  - `pqc_drift_watch` — True non-resetting supermartingale mixture e-process (exact Ville anytime-valid p-value) + exact Page change-point e-detector ($\text{ARL} \ge 1/\alpha$).
  - `pqc_cbom_diversity` & `pqc_compare_posture` — Shannon/HHI assumption-diversity scoring, 6-axis product-lattice comparator, and PQC wire-size / MTU fragmentation budgets.
- **Enterprise, Government & FIPS 140-3 Ready:** Hardened against OWASP Top 10:2025, OWASP LLM/Agentic/MCP Top 10, NIST SP 800-53r5, CMMC 2.0 / SP 800-171r3, and FedRAMP; optional `--fips` / `--fips-strict` install mode, FIPS 204 ML-DSA-87 result signing, keyed HMAC-SHA512 audit chains, Kubernetes `restricted` Pod Security manifests, and SIEM ingestion guides.

## Quick Start

```bash
uv tool install git+https://github.com/davejroy/pqc-posture-mcp
pqc-setup install          # Auto-detects Claude, Codex, Gemini & Cursor (or pass --client code|codex|gemini|desktop)
pqc-setup doctor           # Verify installation & SHA-512 skills manifest
```

See [`docs/QUICKSTART.md`](docs/QUICKSTART.md), [`docs/GOVERNMENT-ADOPTION-GUIDE.md`](docs/GOVERNMENT-ADOPTION-GUIDE.md), [`docs/FIPS-140-3-INSTALL.md`](docs/FIPS-140-3-INSTALL.md), and [`docs/MATHEMATICAL-FOUNDATIONS.md`](docs/MATHEMATICAL-FOUNDATIONS.md).

---
**Provided to you from daveroythecyberguy at Tyrvant Technologies LLC | [tyrvant.com](https://tyrvant.com) | [info@tyrvant.com](mailto:info@tyrvant.com) | [daveroythecyberguy.com](https://daveroythecyberguy.com)**
