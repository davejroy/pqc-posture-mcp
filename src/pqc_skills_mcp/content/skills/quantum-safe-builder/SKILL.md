---
name: quantum-safe-builder
description: "Build or onboard one component (service, host, agent, database, model) to the strict post-quantum + zero-trust profile: build card, configs, CBOM row, firewall request, exceptions and tests."
---

# Quantum-Safe Builder

Use this skill whenever someone adds or changes one component of an environment they own. That includes:

- a new service, container, VM or host
- an AI agent, automation workflow or MCP server
- a model download or a database
- any new data flow between hosts

It turns the strict profile S from the `pqc-readiness` skill into a concrete, testable build. Use `pqc-readiness` for PQ facts, `zt-network-architect` for network design, and `zt-network-assessor` to audit afterward. If the `pqc-posture-mcp` server is connected, use its probes, linter and CBOM tools for steps 4, 10 and 11.

## Hard rules
1. **Verify versions live.** Never assume a library, OS or vendor supports a PQ group. Check with the commands below and label results LIVE or DOC.
2. **No secrets in chat or files.**
   - Secrets are entered only on the owner's own machine, saved straight into a secrets manager with a descriptive note, and tested there.
   - PSKs, PPKs and private keys are generated on the host that uses them and never pasted into a chat, ticket or document.
3. **Human approval before every firewall, DNS, VPN, IdP or key change.** One change, verify, rollback. A human clicks Save/Apply.
4. **Strict core, hybrid edge, wrapped payloads.**
   - A component inside the core must meet grade **S** for machine-to-machine traffic, or **H1024** for human UIs.
   - A component that touches a third party gets a numbered exception.
5. **Q-sensitive data stays local.** Q-sensitive means it must stay secret past 2030: secrets, regulated data (CUI, health, financial), client data, personal records, strategy. It never goes to cloud LLMs, chat apps, email, remote MCP servers or CDN-fronted apps unless wrapped.
6. **Least privilege and one identity per agent or service** (OMB M-19-17). No shared keys. Agent tool output is untrusted (OWASP Agentic Top 10).
7. **Label facts vs recommendations.** End with a one-line bottom line.

## Library and platform gate (fail = rebuild before onboarding)
| Runtime | Minimum for strict TLS | Why |
|---|---|---|
| OpenSSL | 3.5 (Debian 13 / Ubuntu 26.04 / recent Alpine) | ML-KEM groups. Ubuntu 24.04 and Debian 12 ship OpenSSL 3.0 (no ML-KEM) |
| Go | 1.26 (SecP384r1MLKEM1024 by default); 1.27 for `tls.MLKEM1024` and ML-DSA | |
| Node | 22.20 LTS / 24.5 (OpenSSL 3.5) | |
| Python | 3.15 for `SSLContext.set_groups`; otherwise rely on `OPENSSL_CONF` | |
| Erlang/OTP | 28.3 (secp384r1mlkem1024) | Erlang-based apps |
| strongSwan | 6.0.2+ with ML-KEM (`swanctl --list-algs`) | IPsec core |
| OpenSSH | 10.x (mlkem768x25519), 10.6 for `ssh-mldsa44-ed25519` | Exception E-04 until mlkem1024 ships |
| Traefik | v3.7.x (`SecP384r1MLKEM1024` in `curvePreferences`) | No `MLKEM1024` name yet |
| PostgreSQL | 18 (`ssl_groups`) | Default has no PQ, so set it |

## Procedure
1. **Intake.** Fill the build card (template below): name, owner, host/VLAN, purpose, data class, ends controlled, inbound and outbound flows (host:port), protocols, libraries, identities and secrets needed.
2. **Classify the data and place it.**
   - Q-sensitive goes in the core only: internal VLANs, or remote hosts reached over the IPsec ML-KEM-1024 link.
   - Published, low-sensitivity apps go in a DMZ behind the edge proxy or tunnel.
   - Admin UIs go on the management network only, never through a public CDN or tunnel.
3. **Pick crypto per flow** from the strict table:
   - m2m TLS: `MLKEM1024:SecP384r1MLKEM1024`, TLS 1.3, AES-256-GCM.
   - UI TLS: add `X25519MLKEM768` (exception E-09).
   - Cross-site: IPsec `aes256gcm16-prfsha384-ecp384-ke1_mlkem1024` + PPK.
   - SSH: inside the core only.
   - Data at rest: AES-256.
   - Signatures: ML-DSA-87 (from a CA that supports it), with ECDSA P-384 only by exception.
4. **Run the platform gate.**
```bash
docker exec <ctr> sh -c 'openssl version 2>/dev/null; python3 -c "import ssl,sys;print(sys.version.split()[0], ssl.OPENSSL_VERSION)" 2>/dev/null; node -p "process.versions.openssl" 2>/dev/null'
go version -m <binary> | head -1      # Go build version of a binary
lsb_release -ds; swanctl --version 2>/dev/null; ssh -V
```
5. **Apply the config recipes:**
   - OpenSSL hosts and images: `[system_default_sect]` `MinProtocol = TLSv1.3`, `Groups = MLKEM1024:SecP384r1MLKEM1024:X25519MLKEM768`. Set on both ends; mount it into containers via `OPENSSL_CONF`.
   - Traefik: TLS options `m2m` = `[SecP384r1MLKEM1024]` and `ui` = `[SecP384r1MLKEM1024, X25519MLKEM768]`, both `minVersion: VersionTLS13`. App containers publish no ports; the reverse proxy is the only published port.
   - Postgres: `ssl_groups = 'MLKEM1024:SecP384r1MLKEM1024'`, `ssl_min_protocol_version = 'TLSv1.3'`.
   - Node code: `ecdhCurve: 'MLKEM1024:SecP384r1MLKEM1024'`. Python 3.15: `ctx.set_groups(...)`. Go 1.27: `CurvePreferences: {tls.MLKEM1024, tls.SecP384r1MLKEM1024}`.
   - Windows clients: `Enable-TlsEccCurve -Name 'secp384r1_mlkem1024' -Position 0`.
6. **Identity and secrets.**
   - One identity per agent or service: its own certificate (≤24 h for agents, ≤90 days for services), its own AI-gateway key with a model allowlist (Q-sensitive keys reach local models only), and its own scoped workflow or queue role.
   - Tokens ≤15 min.
   - Secrets live in the secrets manager at a path like `/<area>/<service>/<name>` with a descriptive note. They never go in compose files or chat.
7. **Supply chain.**
   - Pin images and models by digest.
   - Build a SHA-512 manifest, sign it with ML-DSA-87 and LMS (offline), and verify it in the deploy or load script before start.
   - Classical cosign may sit alongside.
8. **Network request.** Write the firewall rule request as host:port per interface, placed above block-all, logged, with no `any`/`any` and no NAT east-west. Put the interface under IDS coverage. Agents reach models only through the AI gateway.
9. **AI-specific controls.**
   - Set a `data_class` tag on every request (unknown = Q-sensitive).
   - LLM tracing: 30-90-day retention, masking for Q-sensitive data.
   - Strip or flag instructions in retrieved content.
   - Side-effecting tools need a human approval step. Chat notifications carry "pending" pings only, never content.
   - Remote MCP servers get no Q-sensitive data.
10. **Verify.**
    - Probe the new endpoints (`pqc_probe_network` with `protocol=tls` / `protocol=ssh`, or `openssl s_client -groups`). Target: S for m2m, H1024 for UIs.
    - SSH KEX check.
    - `swanctl --list-sas` if the component crosses sites.
    - Restore test if it holds data.
    - Signature verification test, including a tampered-file negative test.
11. **Record.** Add the CBOM row (`pqc_write_cbom` with `action=record_probe`, or the `cbom_row` template), any exception rows (with ID, compensating control, trigger), the firewall change log and the probe output.
12. **Rollback plan.** The previous image or compose file, the snapshot ID, and the rule to remove. Written before the change.

## Build card template
```markdown
# Build card: <component>  (date, owner)
| Field | Value |
|---|---|
| Purpose / department | |
| Host / VLAN / zone (core, DMZ, MGMT) | |
| Data class (Q-sensitive / internal / public) | |
| Ends controlled? (both / one / none) | |
| Inbound flows (src -> host:port, proto) | |
| Outbound flows (host:port, proto; third parties) | |
| Runtime + library versions (LIVE) | |
| Crypto per flow (group, cipher, cert/sig) | |
| Identity (cert, gateway key, workflow role) | |
| Secrets (secret-manager paths only) | |
| Supply chain (digest, manifest, signatures) | |
| Firewall request (rules) | |
| Exceptions (IDs) | |
| Tests + results (grade, KEX, restore, sig-verify) | |
| Rollback | |
| Approval (who, when) | |
```

## Acceptance checklist
- [ ] Platform gate passed (no OpenSSL 3.0 base on any TLS-facing part).
- [ ] m2m grade S (or a recorded H1024 exception); UI grade ≥ H1024 inside the core.
- [ ] No Q-sensitive flow to a third party without wrapping.
- [ ] Per-agent identity and scoped keys; tokens ≤15 min.
- [ ] Digest-pinned; SHA-512 manifest dual-signed and verified before start.
- [ ] Firewall rules are host:port, logged, above block-all; IDS covers the interface.
- [ ] CBOM row and exception rows written.
- [ ] Rollback written and tested where possible.
- [ ] No secret in any file, log or chat.

## Final check
End with: `Bottom line: <component> is <grade>/<exceptions>, ready | blocked by <item>.`
