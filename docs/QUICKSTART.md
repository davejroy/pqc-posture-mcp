# Quickstart & Copy-Paste Prompt Cookbook

Go from zero to verified post-quantum and Zero-Trust results in **under 2 minutes** using **Claude Code, OpenAI Codex CLI, Google Gemini CLI / Antigravity, Claude Desktop, Cursor, VS Code, or a local air-gapped LLM**.

---

## Step 1: Install & Pick Your AI Client (30 Seconds)

### Install via `uv` (works immediately on Windows, macOS, and Linux)
```bash
uv tool install git+https://github.com/davejroy/pqc-posture-mcp
```

Then connect your preferred AI client in **one command**:

| Your AI Client | One-Command Setup | Config Location |
|---|---|---|
| **Auto-detect all installed clients** | `pqc-setup install` | Detects Claude, Codex, Gemini, Cursor |
| **Claude Code** | `pqc-setup install --client code` | `claude mcp add --scope user` |
| **Claude Desktop** | `pqc-setup install --client desktop` | `claude_desktop_config.json` |
| **OpenAI Codex CLI** | `pqc-setup install --client codex` | `~/.codex/config.toml` |
| **Google Gemini CLI / Antigravity** | `pqc-setup install --client gemini` | `~/.gemini/settings.json` |
| **Cursor** | `pqc-setup install --client cursor` | `~/.cursor/mcp.json` |
| **VS Code / Manual Paste** | `pqc-setup install --client print` | Prints JSON, TOML, and CLI snippets |

> **Need FIPS 140-3?** Add `--fips` (or `--fips-strict`) to `pqc-setup install` and install against your OS system Python — see [FIPS-140-3-INSTALL.md](FIPS-140-3-INSTALL.md).

### Choosing the Right Flavor for Your Model
- **`--flavor all`** *(default, 50 tools)*: Best for Claude 4.x, OpenAI Codex / GPT-5, and Gemini 2.5/3.x.
- **`--flavor posture`** *(35 tools)*: Probes, multi-format code/IaC auditor, CNSA 2.0 scorecard, SBOM bridge, remediation diffs, CBOM, compliance & 7 math solvers without skills text (leaner context).
- **`--flavor skills`** *(15 tools)*: Offline Zero-Trust & PQC assessment skills/templates (11 core tools + 4 compatibility views) with **zero network access**.
- **Zero-LLM Terminal CLI (`pqc-scan`)**: Run `pqc-scan . --profile S --format table` (or `sarif`, `cbom`, `oscal`, `html`, `markdown`, `badge`) with no LLM or network access required.

Verify your setup anytime:
```bash
pqc-setup doctor
```

---

## Step 2: Try These Prompts in Your First 60 Seconds

### 1. Zero-Network Quick Win — Check Firewall Rules Algorithmically (`pqc_verify_zero_trust`, `mode='firewall'`)
Paste this into Claude, Codex, or Gemini right away (no network access needed):
> *"Use `pqc_verify_zero_trust` with `mode='firewall'` to check this firewall policy for shadowed rules, any-any leaks, and missing default-deny:*
> *1. allow 10.10.0.0/24 -> 10.20.0.0/24 tcp 443*
> *2. deny 10.10.0.5/32 -> 10.20.0.0/24 tcp 443*
> *3. allow 0.0.0.0/0 -> 10.20.0.0/24 tcp 22"*

It deterministically shows (exhaustive check via exact interval subtraction) that Rule 2 is completely shadowed by Rule 1, flags Rule 3 as an internet-exposed SSH leak, and reports missing explicit default-deny (`SC-7(5)`).

### 2. Zero-Network Quick Win — Build a Budgeted CNSA 2.0 Migration Plan (`pqc_plan_migration`)
> *"Use `pqc_plan_migration` with a 120-hour engineering budget to prioritize migrating these systems against CNSA 2.0 / EO 14412 deadlines:*
> *- `vpn-core` (grade C, 10-year data sensitivity, 30h effort, critical)*
> *- `pki-root` (grade C, 15-year data sensitivity, 40h effort, must finish before `edge-tls`)*
> *- `edge-tls` (grade H768, 7-year data sensitivity, 25h effort, depends on `pki-root`)*
> *- `internal-ssh` (grade C, 5-year data sensitivity, 20h effort)"*

It computes stochastic Mosca risk ($X + Y > Z$; Mosca 2018) and returns a priority-ranked, dependency-ordered rollout plan. See [`MATHEMATICAL-FOUNDATIONS.md`](MATHEMATICAL-FOUNDATIONS.md) for the exact equations, scope notes, and peer-reviewed citations behind the solvers.

### 3. Live Network Probe — Grade a Local or Private Host (`pqc_probe_network`)
By default, live probes only connect to **RFC 1918 / loopback private ranges** (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `127.0.0.0/8`) and require explicit scan authorization (`authorized_to_scan=true`).
> *"I am authorized to scan my internal lab. Run `pqc_probe_network` (`protocol='tls'` on `10.0.0.10:443` and `protocol='ssh'` on `10.0.0.10:22`), explain the grades in plain English, and tell me what to fix first."*

**Want to probe a public domain you own?** Pass `--targets` during setup (or set `PQC_ALLOWED_TARGETS`):
```bash
pqc-setup install --client codex --targets "api.yourdomain.com,203.0.113.0/24"
```

### 4. Zero-Trust Topology & Minimum-Cut PEP Placement (`pqc_verify_zero_trust`)
> *"Use `pqc_verify_zero_trust` (`mode='topology'` and `mode='segmentation'`) on this architecture: `internet -> dmz-proxy (H768, AAL2) -> app-tier (C, AAL2) -> db-tier (C, AAL1)` and `admin-workstation -> control-plane (S, AAL3)` plus a forbidden path `dmz-proxy -> control-plane (C, AAL1)`. Find the weakest PQC link, control-plane isolation violations, and the minimum-cut place to insert a PQC terminator."*

### 5. Lint a Config Before Deploying (`pqc_lint_configuration`)
> *"Lint this `sshd_config` against Profile S (CNSA 2.0) and Profile T (transition) using `pqc_lint_configuration`:*
> *`KexAlgorithms mlkem768x25519-sha256,curve25519-sha256`*
> *`Ciphers aes256-gcm@openssh.com`"*

### 6. Build a CycloneDX 1.6 CBOM & Check Algorithm Monoculture (`pqc_read_cbom`)
> *"Record my probe results into the CBOM (`pqc_write_cbom`), export a validated CycloneDX 1.6 CBOM with its SHA-512 digest (`pqc_read_cbom(action='export')`), and run `pqc_read_cbom(action='diversity')` to check whether we have a lattice monoculture."*

### 7. Monitor Continuous Drift (`pqc_watch_drift`) & Generate Executive Evidence (`pqc_generate_report`)
> *"Run `pqc_watch_drift` over our stored probe history to check for silent PQC downgrades, then generate an OMB M-26-15 / EO 14412 evidence pack with `pqc_generate_report(kind='evidence_pack')`."*

---

## Using Sovereign, Enterprise, or 100% Air-Gapped Local LLMs

`pqc-posture-mcp` runs **100% locally** and sends **zero telemetry** to Tyrvant Technologies or any third party. The only external connection (if any) is the LLM provider *you* choose:

- **Commercial / Gov Cloud:** Claude Enterprise / Claude for Gov, Azure OpenAI / Codex Gov, Google Vertex AI / Gemini Assured Workloads.
- **100% Air-Gapped / CMMC / Classified Enclaves:** Run local open-weight models (**Ollama**, **vLLM**, **Llama**, **Qwen**, **DeepSeek**) behind **LiteLLM** using [`deploy/clients/litellm-mcp.yaml`](../deploy/clients/litellm-mcp.yaml) over loopback or mTLS HTTP.

---

*Built & maintained by **Tyrvant Technologies LLC** (Veteran-Owned · Certified Texas VetHUB) - [tyrvant.com](https://tyrvant.com)*
