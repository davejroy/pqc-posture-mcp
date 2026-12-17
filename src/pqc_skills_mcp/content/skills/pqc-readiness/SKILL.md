---
name: pqc-readiness
description: Plan, assess and build post-quantum crypto readiness (CBOM, ML-KEM/ML-DSA, WireGuard PSK, IPsec PPK, TLS/SSH, PKI, AI stack) in a transition or strict CNSA 2.0 / 2036 profile.
---

# Post-Quantum Cryptography (PQC) Readiness (rev 2, 2026-10-17)

Use this skill to plan or assess a post-quantum migration for a network, lab, AI system, product or client. It covers:

- crypto discovery and a cryptographic bill of materials (CBOM)
- a house crypto standard
- key exchange for TLS, SSH and VPN
- WireGuard PSKs and IPsec ML-KEM-1024 with PPK
- PKI and signing
- the AI stack
- procurement
- federal and DoD deadline mapping

Pair it with `zt-network-architect` (design), `zt-network-assessor` (assessment) and `quantum-safe-builder` (building one component). **For PQ facts, this skill overrides the post-quantum lines in the other skills.**

## Profiles (pick one at the start and say which)
- **T: Transition.** For existing systems. Hybrid key exchange (X25519MLKEM768 or better) everywhere, plus WireGuard PSKs, SSH hybrid KEX and a dated migration plan.
- **S: Strict ("2036 profile").** CNSA 2.0 exclusive use, required now, plus the "beyond" hedges. Use it when the user asks for CNSA 2.0, "2036-ready", being ahead of the market, NSS/DoD/CUI futures, or any **new** build. House planning target (not a regulatory date): no classical-only key exchange in the core by Dec 31, 2027; every exception closed or re-justified by Dec 31, 2029. The official dates: Dec 31, 2030 (CNSSP 15 phase-out; EO 14412 key establishment; NSA's anticipated networking exclusive-use year; ASD end-2030) and Dec 31, 2031 (CNSSP 15 mandate; EO 14412 signatures).

## Hard rules
1. **Verified citations only.** Label every claim VERIFIED (primary), VERIFIED (secondary), VERIFIED (exists), NOT RE-VERIFIED or NOT FOUND. Recheck anything time-sensitive (draft vs final, versions, deadlines) before quoting it. Separate facts, inferences and recommendations.
2. **Standards, not candidates.**
   - Deploy only FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA, not for CNSA/NSS) and SP 800-208 (LMS/XMSS).
   - FN-DSA (FIPS 206) has **no public draft** yet ("in development").
   - HQC (FIPS number not yet assigned) has no draft.
   - Never deploy round-3 signature candidates. **HAWK was withdrawn July 29, 2026 after an AI-assisted attack.**
3. **Key establishment first.** Harvest-now-decrypt-later hits key exchange today. Signature forgery needs a quantum computer at attack time, so keep classical authentication short-lived.
4. **Strict core, hybrid edge, wrapped payloads.** Be strict where you control both ends. Third-party hops (Cloudflare, browsers, GitHub, cloud APIs) top out at hybrid ML-KEM-768. Wrap data that must stay secret past 2030 before it crosses them.
5. **No secrets in chat or files.** PSKs, PPKs and private keys are generated and moved on the owner's machines only, stored in a vault, and never echoed.
6. **Read-only first. Then one change, one approval, one verify, one rollback.** A human clicks Save/Apply.
7. **Be honest about limits.**
   - WireGuard's primitives are fixed (Curve25519, ChaCha20-Poly1305, BLAKE2s), so it can **never** be CNSA 2.0. A PSK is a hedge, not compliance.

## Strict profile (S): required algorithms (NSA CNSA 2.0 FAQ, VERIFIED primary)
| Function | Required | Exception-only fallback |
|---|---|---|
| TLS | TLS 1.3, **pure ML-KEM-1024** (`MLKEM1024`, 0x0202), `TLS_AES_256_GCM_SHA384`, ML-DSA-87 certificates | `SecP384r1MLKEM1024` (RFC 10024), then `X25519MLKEM768` for browsers/third parties |
| IKEv2/IPsec | P-384 + additional key exchange **ML-KEM-1024** (RFC 9370; strongSwan `ke1_mlkem1024`), AES-256-GCM, PRF SHA-384; **RFC 8784 PPK** ("beyond") | — |
| SSH | `mlkem1024-sha384`, `ssh-mldsa87` (CNSA SSH profile draft) | `mlkem768x25519-sha256` only inside an ML-KEM-1024 IPsec tunnel |
| Signatures | **Pure ML-DSA-87** (HashML-DSA not allowed) | ECDSA P-384, short-lived |
| Firmware/software/backups/models | LMS (SHA-256/192 recommended; HSS and XMSS^MT not allowed) or ML-DSA-87; dual-sign ("beyond") | — |
| Symmetric / hash | AES-256; SHA-384/512 (SHA3-384/512 only for internal hardware) | ChaCha20 only inside a recorded exception |
| Not compliant | ML-KEM-512/768 or ML-DSA-44/65 as the end state; SLH-DSA in NSS; FN-DSA; any candidate | — |

**"Beyond CNSA 2.0" hedges (recommendations):**

1. ML-KEM-1024 **plus** a 256-bit PPK on every long-haul link: two different hard problems.
2. ML-DSA-87 **plus** LMS dual signatures on long-lived trust (CA roots, backups, model manifests, golden images).
3. Wrap Q-sensitive payloads end-to-end before third-party hops.
4. Classical auth ≤15-min tokens, ≤24-h agent certificates, AAL3 sessions (12 h / 15 min idle).
5. A weekly downgrade probe.
6. Crypto agility plus a CycloneDX 1.6 CBOM.
7. Data-lifetime rule: Q-sensitive data never goes to cloud LLMs, third-party chat apps, email or CDN-fronted apps unless wrapped.

Grades for probes: **S** = MLKEM1024 · **H1024** = SecP384r1MLKEM1024 · **H768** = X25519MLKEM768 · **C** = classical · **FAIL** · **UNVERIFIED** = PQ advertised but not confirmed on this probe host (scored like FAIL).

## Reference: verified facts (checked 2026-10-17)

### Standards and policy
| Item | Fact | Status |
|---|---|---|
| FIPS 203/204/205 | Effective Aug 14, 2024 (89 FR 66052). ML-KEM-512/768/1024 = categories 1/3/5 | VERIFIED (primary) |
| FIPS 206 FN-DSA | No public draft; NIST lists it as "in development" (PQC page, Aug 5, 2026). NSA does not expect to add FN-DSA | VERIFIED (primary) |
| HQC | Selected Mar 11, 2025; draft planned about a year later, final in 2027; FIPS number not yet assigned; no draft as of Oct 27, 2026 | VERIFIED (primary) |
| SP 800-227 | KEM recommendations, final Sept 18, 2025 | VERIFIED (primary) |
| NIST IR 8547 | Final, Oct 27, 2026 (https://doi.org/10.6028/NIST.IR.8547). Quantum-vulnerable public-key algorithms deprecated after 2030 and disallowed after 2035. Hybrids can be validated via the SP 800-56C composite technique. 112-bit symmetric standards disallowed in 2030 | VERIFIED (primary) |
| SP 800-185r1 ipd | cSHAKE/KMAC/TupleHash/ParallelHash + streaming XOF; comments Oct 8 to Dec 7, 2026 | VERIFIED (primary) |
| Round 3 signatures | Active: FAEST, MAYO, MQOM, QR-UOV, SDitH, SNOVA, SQIsign, UOV. HAWK withdrawn (Anthropic's AI-found attack: HAWK-256 about 2^38 vs 2^64; specific to HAWK) | VERIFIED (primary) |
| CNSA 2.0 / CNSSP 15 | As quoted in NSA FAQ v2.2 (Oct 2026): new NSS acquisitions compliant from Jan 1, 2027; non-capable gear phased out by Dec 31, 2030 unless excepted; mandated by Dec 31, 2031. NSA does not require hybrids; only hybrids NSA has identified (today the IKEv2 ML-KEM-1024 additional key exchange) count as compliant. PSKs may mitigate the threat in special cases but may be prohibited by policy; ask NSA or CSfC | VERIFIED (primary) |
| CNSA 2.0 categories (support and prefer / exclusive) | Signing 2025/2030; browsers/servers/cloud 2025/2033; VPNs/routers 2026/2030; OS 2027/2033; niche 2030/2033; legacy replace by 2033. Cite the FAQ for parameters; the "May 2025" CSA still prints 2022 names | VERIFIED (primary) |
| EO 14412 (June 22, 2026) | HVA/high-impact systems: PQC key establishment by Dec 31, 2030 and signatures by Dec 31, 2031. FAR contractor FIPS incl. PQC by Dec 31, 2030. CBOM minimum elements. NIST pilot by Dec 31, 2027 | VERIFIED (primary) |
| DoW PQC Strategy (June 23, 2026) | Support PQC or phase out by 2030; use PQC by 2031; extends to the DIB incl. CMMC | VERIFIED (secondary) |
| Allies | UK NCSC 2028/2031/2035; EU high-risk use cases by 2030; Australia ASD stop traditional asymmetric crypto by end-2030 | VERIFIED (primary / secondary) |
| Threat estimates | Gidney 2025: RSA-2048 with <1M noisy qubits in <1 week. Google 2026: 256-bit ECDLP with <500k physical qubits. GRI 2025: 28-49% chance of a CRQC within 10 years | VERIFIED (primary) |

### Protocols and products
| Fact | Status |
|---|---|
| RFC 10024 (Aug 2026): hybrid TLS groups X25519MLKEM768 / SecP256r1MLKEM768 / SecP384r1MLKEM1024. Pure ML-KEM TLS draft in the RFC Editor queue | VERIFIED (primary) |
| RFC 10042 (Aug 2026): SSH mlkem768x25519-sha256, mlkem1024nistp384-sha384. CNSA 2.0 TLS/SSH/IPsec profiles (Independent Submission; IPsec is draft-guthrie-cnsa2-ipsec-profile) were sent to the RFC Editor, on stream hold as of Nov 2026; TLS and SSH accept pure ML-KEM-1024 only | VERIFIED (primary) |
| X.509 ML-DSA RFC 9881, ML-KEM RFC 9935, SLH-DSA RFC 9909; CMS RFC 9882/9936; JOSE/COSE ML-DSA RFC 9964; OpenPGP PQC RFC 9980 | VERIFIED (primary) |
| OpenSSH 10.6 (Oct 6, 2026): KEX up to mlkem768x25519 (**no ML-KEM-1024**); `ssh-mldsa44-ed25519` keys only | VERIFIED (primary) |
| OpenSSL 3.5: pure and hybrid ML-KEM groups, ML-DSA in TLS 1.3. **The default group list omits the 1024 groups; set them on both ends.** The 3.5 FIPS provider has no CMVP certificate yet | VERIFIED (primary/secondary) |
| Go 1.24 X25519MLKEM768 default; 1.26 adds the SecP*MLKEM hybrids by default; 1.27 opt-in `tls.MLKEM1024`, `crypto/mldsa`, ML-DSA in x509/TLS. FIPS module #5247 covers ML-KEM | VERIFIED (primary) |
| Traefik v3.7: `curvePreferences` accepts SecP384r1MLKEM1024; no MLKEM1024 name, no ML-DSA | VERIFIED (primary) |
| strongSwan 6.x: ML-KEM-512/768/1024 via RFC 9370; **no ML-DSA in stable** up to 6.1.0; PPK via `ppk_id` / `ppk_required` | VERIFIED (primary / secondary) |
| PAN-OS 12.1: ML-KEM-512/768/1024 additional IKE key exchanges, PA-400 series supported; IKE certificates RSA/ECDSA only | VERIFIED (primary / secondary) |
| Cloudflare: X25519MLKEM768 only on all legs; no ML-KEM-1024. Browsers: hybrid default in Chrome/Edge 131+, Firefox 132+, Safari 26 | VERIFIED (primary) |
| PostgreSQL 18 `ssl_groups` default X25519:prime256v1 (no PQ unless set). Node 22.20 LTS has OpenSSL 3.5.2. Python `set_groups` from 3.15. OTP 28.3 has secp384r1mlkem1024 | VERIFIED (primary) |
| Ubuntu 24.04 = OpenSSL 3.0.13 (no ML-KEM). Debian 13 / Ubuntu 26.04 = OpenSSL 3.5.x | VERIFIED (primary) |
| OpenBao 2.7.0: ML-DSA-44/65/87 PKI and Transit; MLKEM1024 listeners; no OCSP for ML-DSA issuers | VERIFIED (primary) |
| LUKS2 AES-256 XTS; ZFS aes-256-gcm | VERIFIED (primary) |
| Windows 11 Schannel: secp384r1_mlkem1024 etc., off by default (`Enable-TlsEccCurve`). No PQ in built-in IKEv2 found | VERIFIED (primary) / NOT FOUND |
| No shipping ML-DSA FIDO authenticator; cosign / Notation / model_signing have no ML-DSA; Telegram MTProto classical; Tailscale data plane not PQ (no PSKs); GitHub SSH mlkem768x25519 since Oct 14, 2026 | VERIFIED (primary) |
| FIPS 140-3 modules with PQC (CMVP, checked Oct 23, 2026): AWS-LC 3 #5314 (ML-KEM), Go #5247 (ML-KEM), Chainguard FIPS Provider for OpenSSL #5523 (ML-KEM and ML-DSA, Sep 15, 2026). Most modules in use still lack ML-DSA on their certificate | VERIFIED (primary) |
| WireGuard PSK (whitepaper Sec. 5.2) = the HNDL hedge. Rosenpass v0.2.3 is Linux-focused. Mullvad negotiates PSKs with ML-KEM-1024 + McEliece (Mullvad servers only) | VERIFIED (primary) |

### Known-bad or premature claims (block)
- "HAWK is viable"
- "FIPS 206 draft is published" / "FIPS 206 is final"
- "SLH-DSA is CNSA 2.0 approved"
- "HashML-DSA is fine for CNSA"
- "ML-KEM-768 meets CNSA 2.0"
- "OpenSSH supports ML-KEM-1024" (not as of 10.6)
- "Cloudflare supports ML-KEM-1024"
- "WireGuard can be made CNSA compliant"
- "Tailscale is PQ"
- "Hybrid TLS or SSH key exchange is CNSA 2.0 compliant"
- "NSA prefers pre-shared keys for quantum resistance"
- "SP 800-157 Rev 1 is final"
- "AES/SHA-2 are broken by quantum" (use AES-256 and SHA-384+)
- any "quantum-proof" claim without named algorithms

## Procedure
1. **Pick the profile (T or S)** and scope. Record the data lifetime per data class. Tag Q-sensitive data (must stay secret past 2030).
2. **Crypto discovery (CBOM)** for every host, service and container: protocol, library and version, key exchange/group, signature/certificate, symmetric cipher, hash, key storage, owner. Commands:
```bash
openssl version; swanctl --version; swanctl --list-algs | grep -i ml_kem
ssh -Q kex | grep -E 'mlkem|sntrup'; ssh -v <user>@<host> exit 2>&1 | grep 'kex: algorithm'
for g in MLKEM1024 SecP384r1MLKEM1024 X25519MLKEM768; do echo -n "$g: "; timeout 6 openssl s_client -connect <host>:<port> -tls1_3 -groups $g -brief </dev/null 2>&1 | grep -q 'Protocol version' && echo OK || echo no; done
openssl s_client -starttls postgres -connect <db>:5432 -groups MLKEM1024 -brief </dev/null
sudo wg show all preshared-keys | awk '{print $1, $2, ($3=="(none)"?"NO-PSK":"PSK-SET")}'
swanctl --list-sas | grep -i -E 'ML_KEM|KE1'
docker exec <ctr> sh -c 'openssl version 2>/dev/null || python3 -c "import ssl;print(ssl.OPENSSL_VERSION)"'
```
   Never print private keys, PSKs or PPKs.
3. **Grade and rank.**
   - P1: classical-only key exchange carrying long-lived secrets across untrusted networks.
   - P2: anything below the profile's target grade inside the core (S: m2m = S, UIs = H1024).
   - P3: classical-only signatures on long-lived trust.
   - P4: data at rest below AES-256.
   - Note regulated scope (CUI, NSS, HVA).
4. **House standard.** Use the profile table above. Record every deviation as a numbered exception with a compensating control and an upgrade trigger.
5. **Quick wins (days).**
   - A unique PSK per WireGuard peer, rotated quarterly.
   - SSH KEX `mlkem768x25519-sha256` (plus sntrup761 only in T).
   - TLS 1.3. Explicit groups `MLKEM1024:SecP384r1MLKEM1024:X25519MLKEM768` on OpenSSL 3.5 hosts (both ends).
   - Windows `Enable-TlsEccCurve secp384r1_mlkem1024`.
   - Move off OpenSSL 3.0 bases (Ubuntu 24.04, Debian 12).
6. **Protocol migration (weeks).**
   - IPsec IKEv2 `aes256gcm16-prfsha384-ecp384-ke1_mlkem1024` + PPK (strongSwan 6.x, PAN-OS 12.1). This replaces WireGuard in S.
   - Route-based (XFRM/VTI) so the firewall inspects decrypted traffic.
   - Keep WireGuard + PSK as a fallback until the IPsec link is stable.
7. **PKI and signing (months).**
   - ML-DSA-87 CA with a parallel ECDSA P-384 hierarchy.
   - Short leaves; CRL instead of OCSP for ML-DSA issuers.
   - LMS/ML-DSA-87 dual-signed manifests.
   - Detached ML-DSA-87 signatures alongside classical cosign.
8. **AI stack.**
   - Q-sensitive data goes to local models only. Cloud LLM prompts are HNDL-exposed.
   - Per-agent identities (OMB M-19-17).
   - ≤15-min tokens; ML-DSA JWS (RFC 9964) where both ends are yours.
   - Model files: SHA-512 manifest + ML-DSA-87 + LMS, verified before load.
   - Strict TLS on gateways and vector DBs.
   - Chat and notification apps carry alerts only, never sensitive content.
9. **Procurement.** Use the CISA PQC product-category list. Ask vendors for named algorithms (ML-KEM-1024, ML-DSA-87, LMS), FIPS 140-3 status and dates. Map to EO 14412/FAR and DoW/CMMC.
10. **Verify** after each change with step 2. Record the grade in the CBOM.
11. **Monitor.**
    - Weekly probe.
    - Quarterly: NIST CSRC PQC, CNSA 2.0 FAQ, IETF profiles, CISA list, CMVP, and vendor triggers (strongSwan ML-DSA, OpenSSH ML-KEM-1024, Traefik MLKEM1024, Cloudflare 1024, FIDO PQ, cosign ML-DSA).
12. **Report.** CBOM, grades, risk ranking, house standard, exception register, roadmap with dates (Dec 31, 2027 house core target; Dec 31, 2030 CNSSP 15 phase-out and EO 14412 key establishment; Dec 31, 2031 CNSSP 15 mandate and EO 14412 signatures), POA&M (CA-5).

## Assessment checks
Transition checks (PQ-xx) apply to profile T. Strict checks (PQS-xx) are added for profile S.

| ID | Check | Standards |
|---|---|---|
| PQ-01 | Crypto inventory/CBOM exists and is current | CM-8, PM-5; OMB M-23-02; EO 14412 |
| PQ-02 | House standard approved; no candidate algorithms (e.g., HAWK) | SC-13; FIPS 203/204/205 |
| PQ-03 | Every WireGuard peer has a unique vaulted PSK with a rotation and loss procedure | SC-12, SC-12(2); WireGuard Sec. 5.2 |
| PQ-04 | SSH negotiates a PQ hybrid KEX | SC-8(1), SC-13; RFC 10042 |
| PQ-05 | Controlled TLS endpoints negotiate at least X25519MLKEM768 | SC-8, SC-13; RFC 10024 |
| PQ-06 | IPsec on regulated paths has ML-KEM, or a dated plan | SC-12(3); RFC 9370 |
| PQ-07 | ZTNA connectors/clients are current and PQ-hybrid | SC-8 |
| PQ-08 | Long-lived data at rest uses AES-256; backups encrypted | SC-28(1), CP-9(8) |
| PQ-09 | PKI/signing roadmap exists (lifetimes, ML-DSA, LMS) | SC-17, SI-7(15), SR-11 |
| PQ-10 | AI gateway/agents: library versions known; no secrets to cloud LLMs; agent traffic on protected tunnels | SC-8, IA-9; M-19-17 |
| PQ-11 | Procurement requires PQC-capable products where CISA lists the category | SA-4, SR-5 |
| PQ-12 | Deadlines mapped (EO 14412, CNSA 2.0, DoW/CMMC) | PL-2, CA-5 |
| PQS-01 | Site-to-site links use IKEv2 ML-KEM-1024 (KE1) + AES-256-GCM + SHA-384 **and** a PPK; WireGuard is fallback only | SC-8(1), SC-12; CNSA 2.0; RFC 9370, RFC 8784 |
| PQS-02 | Machine-to-machine TLS grades **S** (MLKEM1024) or a recorded H1024 exception; TLS 1.3 only | SC-8(1), SC-13; CNSA TLS profile |
| PQS-03 | Human-facing UIs grade ≥ H768, and only inside the core | SC-7, SC-8; E-09 |
| PQS-04 | SSH only inside the strict core; KEX restricted to mlkem768x25519 (exception) until mlkem1024 ships | SC-8; E-04 |
| PQS-05 | Internal CA: ML-DSA-87 root (offline) and intermediates; leaves ≤90 days (agents ≤24 h); CRL published | SC-17, IA-5(2), SC-12(3) |
| PQS-06 | Long-lived artifacts (backups, models, images, golden configs) have a SHA-512 manifest dual-signed with ML-DSA-87 + LMS, verified before use | SI-7(15), SR-11; SP 800-208 |
| PQS-07 | No RSA/ECC key wrapping of data at rest (e.g., no RSA master key on backups); AES-256 everywhere | SC-28(1), CP-9(8) |
| PQS-08 | Q-sensitive data never reaches cloud LLMs, third-party chat apps, email or CDN-fronted apps unwrapped; enforced by gateway allowlists | AC-4, SC-8; principle 7 |
| PQS-09 | Classical auth is short-lived (tokens ≤15 min, AAL3 sessions) wherever PQ auth is unavailable | SC-23, IA-5(2); SP 800-63-4 |
| PQS-10 | No TLS-facing component on OpenSSL < 3.5 / Go < 1.26 / Node < 22.20 / OTP < 28.3 | CM-8, SI-2 |
| PQS-11 | Weekly downgrade probe runs; any C/FAIL/UNVERIFIED grade in the core is tracked to closure | CA-7, DE.CM-09 |
| PQS-12 | Exception register: each entry has a compensating control, owner, trigger and quarterly review | CA-5, PM-4 |
| PQS-13 | Audit logs protected by a signed SHA-512 hash chain (ML-DSA-87) | AU-9(3) |
| PQS-14 | Validated-module status recorded (modules whose certificate covers the PQC algorithms in use preferred; ML-DSA coverage noted) | IA-7, SC-13 |

## Templates
House standard row:
```
| Function | Profile | Required | Exception fallback | Source (status) | Exception ID |
```
CBOM row:
```
| Asset | Service | Library+version | KEX/group | Signature/cert | Symmetric | Hash | Key store | Grade | Owner | Next |
```
Exception row:
```
| ID | Exception | Data at risk | Compensating control | Owner | Trigger to close | Review date |
```
Finding:
```
| ID | Finding | Evidence (LIVE/DOC) | HNDL exposure | Severity | Standard (status) | Fix | Due |
```

## Final checks
- The profile is stated.
- Every algorithm is standardized, or clearly marked as a draft/candidate.
- No PSK, PPK or private key appears anywhere.
- Deadlines carry a source and status.
- Exceptions are numbered.
- End with a one-line bottom line.
