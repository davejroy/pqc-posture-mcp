# Connecting AI Clients (Claude, Codex, Gemini, Cursor, VS Code & Local LLMs)

Replace example hostnames with systems you own or are authorized to test. Keep HTTP bearer tokens in a secrets manager; never paste tokens into an AI chat.

## Install the Package First
```bash
uv tool install git+https://github.com/davejroy/pqc-posture-mcp
```
Or use the verified release installers (see [`docs/INSTALL.md`](../../docs/INSTALL.md)). On a FIPS 140-3 VM, add `--python-preference only-system` and `--fips` (see [`docs/FIPS-140-3-INSTALL.md`](../../docs/FIPS-140-3-INSTALL.md)).

---

## 1. Claude Code
Automatic:
```bash
pqc-setup install --client code
```
Or manually (local stdio):
```bash
claude mcp add --scope user pqc-all -- pqc-all-mcp
# Or split servers:
claude mcp add --scope user pqc-posture -- pqc-posture-mcp
claude mcp add --scope user pqc-skills -- pqc-skills-mcp
```
Remote HTTPS (behind a TLS 1.3 reverse proxy):
```bash
claude mcp add --transport http pqc-posture https://pqc-posture.example.internal/mcp \
  --header "Authorization: Bearer $PQC_POSTURE_TOKEN"
```

## 2. OpenAI Codex CLI
Automatic (safely backs up and updates `~/.codex/config.toml`):
```bash
pqc-setup install --client codex
```
Or via Codex CLI:
```bash
codex mcp add pqc-all -- pqc-all-mcp
```
Or paste [`codex_config.toml`](codex_config.toml) into `~/.codex/config.toml`.

## 3. Google Gemini CLI & Antigravity
Automatic (safely backs up and updates `~/.gemini/settings.json`):
```bash
pqc-setup install --client gemini
```
Or via Gemini CLI:
```bash
gemini mcp add --scope user pqc-all pqc-all-mcp
```
Or merge [`gemini_settings.json`](gemini_settings.json) into `~/.gemini/settings.json`.

## 4. Claude Desktop
Automatic:
```bash
pqc-setup install --client desktop
```
Or merge [`claude_desktop_config.json`](claude_desktop_config.json) into Claude Desktop (Settings -> Developer -> Edit Config) and fully quit/reopen Claude Desktop. On Windows with WSL, see [`claude_desktop_config.wsl.json`](claude_desktop_config.wsl.json).

## 5. Cursor & VS Code (GitHub Copilot)
- **Cursor:** Run `pqc-setup install --client cursor` (updates `~/.cursor/mcp.json`).
- **VS Code:** Copy [`vscode_mcp.json`](vscode_mcp.json) to `.vscode/mcp.json` in your workspace.

## 6. Air-Gapped / Local LLMs via LiteLLM (Ollama, vLLM, Qwen, Llama)
Merge [`litellm-mcp.yaml`](litellm-mcp.yaml) into your LiteLLM proxy `config.yaml`, set `PQC_POSTURE_TOKEN` and `PQC_SKILLS_TOKEN` in its environment, and restart. Every local or enterprise model behind LiteLLM can then use both servers with zero data leaving your enclave.

---

## HTTP RBAC Token Scopes

| Token Purpose | Required Scopes |
|---|---|
| Read-only posture queries, probes & math solvers | `pqc:read` |
| Agents that record or update CBOM assets | `pqc:read,pqc:write` |
| Human sign-off acknowledging a PQ grade drop | `pqc:read,pqc:ack_backslide` *(never bundled with `pqc:write`; off over stdio unless `PQC_ENABLE_ACK_BACKSLIDE=1`)* |
| Offline Zero-Trust & PQC skills server | `skills:read` |
