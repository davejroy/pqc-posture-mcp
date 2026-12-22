# Example gap report

**Prepared by:** Tyrvant Technologies | **Profile:** Transition (Profile T) | **Run Date:** `2026-10-17` | **Engine:** `pqc-posture-mcp {{VERSION}}`

> **Built by David J. Roy, CISSP (`daveroythecyberguy`) at Tyrvant Technologies LLC** ([tyrvant.com](https://tyrvant.com) | [daveroythecyberguy.com](https://daveroythecyberguy.com)): Provided free and open-source to help organizations accelerate **CNSA 2.0** and **Zero Trust** readiness. Please let me know if there's anything I can do to make this program better, or if you find any gaps, errors, or omissions, please email me at info@tyrvant.com.

## 1. Summary

> **Executive Bottom Line:** 1 of 6 endpoints is classical only: fix it first. 4 of 6 meet profile T.

| Posture Metric | Measurement | Status |
|---|---|---|
| Endpoints Assessed | 6 (3 ssh, 3 tls) | IN SCOPE |
| Meets Profile T | 4 of 6 [########....] 67% | ACTION REQUIRED |
| Post-Quantum Key Exchange (S / H1024 / H768 / P768) | 3 of 6 [######......] 50% | MIXED |
| Immediate Remediation (Classical C / Non-NIST HX) | 2 | URGENT - FIX FIRST |
| Ecosystem Blocked / Needs Retest (FAIL / UNVERIFIED) | 1 blocked \| 1 FAIL | TRACK EXCEPTIONS |

- Run date: 2026-10-17
- Tool version: pqc-posture-mcp {{VERSION}}
- Facts checked: 2026-12-11
- Scope: 6 endpoints (3 ssh, 3 tls)
- Profile: T (transition)
- Bottom line: 1 of 6 endpoints is classical only: fix it first. 4 of 6 meet profile T.

## 2. What the grades mean

| Grade | Level | What it means | What to do |
|---|---|---|---|
| **H1024** | Very strong | Mixes today's well-tested encryption with the new quantum-safe one at high strength. Safe even if either half were broken. | Strong, but not CNSA 2.0: the NSA profiles allow only pure ML-KEM-1024. Move to S, or record an exception. |
| **H768 (TLS)** | Good | Mixes today's encryption with the new quantum-safe one at medium strength. This is what current web browsers and many modern servers use. It protects recorded traffic from being decrypted by a future quantum computer. | Fine for most systems. On TLS, add H1024 (SecP384r1MLKEM1024) if you handle long-lived secrets or follow a strict standard. |
| **H768 (SSH)** | Good | Mixes today's encryption with the new quantum-safe one at medium strength. This is what current web browsers and many modern servers use. It protects recorded traffic from being decrypted by a future quantum computer. | Highest SSH offers today. Keep SSH inside the IPsec ML-KEM-1024 core (exception E-04). Revisit when OpenSSH ships mlkem1024. |
| **HX** | Acceptable | Protected against future quantum attacks, but with an algorithm (sntrup761, common in SSH) that is not on the official US NIST list. It is strong in practice, but some regulations and auditors will not accept it. | Add mlkem768x25519-sha256 first in KexAlgorithms and keep sntrup761 as a fallback. |
| **C** | Exposed | Uses only today's encryption. Someone can record the traffic now and decrypt it years later when quantum computers arrive (harvest now, decrypt later). | Upgrade OpenSSH and put mlkem768x25519-sha256 first in KexAlgorithms. |
| **FAIL** | Could not grade | The check could not finish: the service was unreachable, did not offer modern TLS 1.3, or was not the type of service expected. | See the FAIL breakdown. A FAIL is not classical and not insecure; the check did not finish. |

## 3. Results by grade

### H1024 (Very strong), 1

| Host | Port | Service | Detail |
|---|---|---|---|
| 192.0.2.122 | 8443 | tls | SecP384r1MLKEM1024 |

### H768 (Good), 2

| Host | Port | Service | Detail |
|---|---|---|---|
| 192.0.2.113 | 22 | ssh | mlkem768x25519-sha256 |
| 192.0.2.121 | 443 | tls | X25519MLKEM768 |

### HX (Acceptable), 1

| Host | Port | Service | Detail |
|---|---|---|---|
| 192.0.2.112 | 22 | ssh | sntrup761x25519-sha512 |

### C (Exposed), 1

| Host | Port | Service | Detail |
|---|---|---|---|
| 192.0.2.111 | 22 | ssh | none offered |

### FAIL (Could not grade), 1

| Host | Port | Service | Detail |
|---|---|---|---|
| 192.0.2.123 | 9443 | tls | cannot connect to 192.0.2.123:9443: Connection refused |

## 4. Gap to the profile, by grade

### H1024

| Endpoint | Service | Meets T | Meets S | Next grade | What to do | Verify |
|---|---|---|---|---|---|---|
| 192.0.2.122:8443 | tls | yes | no (exception only) | S | Not CNSA 2.0 yet. The NSA TLS profile allows only pure ML-KEM-1024, so a hybrid counts only as a recorded exception (E-15). Pure MLKEM1024 needs support on both ends. | Re-probe when your TLS stack lists MLKEM1024. |

### H768

| Endpoint | Service | Meets T | Meets S | Next grade | What to do | Verify |
|---|---|---|---|---|---|---|
| 192.0.2.113:22 | ssh | yes | no (exception only) | none | Blocked. No higher SSH grade exists to move to. Keep SSH inside the IPsec ML-KEM-1024 core (exception E-04) and revisit when OpenSSH ships mlkem1024. Control: E-04. | Re-probe after each OpenSSH release. |
| 192.0.2.121:443 | tls | yes | no | H1024 | OpenSSL: defaults omit SecP384r1MLKEM1024, so set Groups = SecP384r1MLKEM1024:X25519MLKEM768 explicitly on both ends. [openssl-35, checked 2026-12-11]; Traefik: add SecP384r1MLKEM1024 to curvePreferences in the tls options. [traefik-37, checked 2026-12-11]; Go services: current Go releases enable SecP384r1MLKEM1024 by default; rebuild with a current toolchain. [go-tls, checked 2026-12-11]; Windows Schannel: it is off by default; turn it on with Enable-TlsEccCurve for secp384r1_mlkem1024. [windows-schannel, checked 2026-12-11] | Run pqc_probe_tls again. Expect grade H1024. |

### HX

| Endpoint | Service | Meets T | Meets S | Next grade | What to do | Verify |
|---|---|---|---|---|---|---|
| 192.0.2.112:22 | ssh | yes | no | H768 | Add mlkem768x25519-sha256 first in KexAlgorithms and keep sntrup761x25519-sha512 as the fallback. [openssh-106, checked 2026-12-11] | `ssh -Q kex \| grep -E 'mlkem\|sntrup'` |

### C

| Endpoint | Service | Meets T | Meets S | Next grade | What to do | Verify |
|---|---|---|---|---|---|---|
| 192.0.2.111:22 | ssh | no | no | H768 | Upgrade OpenSSH to a release that has mlkem768x25519-sha256 (check with the verify command). [openssh-106, checked 2026-12-11]; Put mlkem768x25519-sha256 first in KexAlgorithms in sshd_config (and the client config). [rfc10042, checked 2026-12-11] | `ssh -Q kex \| grep -E 'mlkem\|sntrup'` |

## 5. FAIL breakdown

### Connection refused (1)

Next step: Nothing is listening on that port. Probe the right port (for example 443 or 8443 for TLS, 22 for SSH).

- 192.0.2.123:9443 (tls)

## 6. Fix order

1. **Classical only (C) on any protocol**: 192.0.2.111:22 (ssh, C). Fix first: recorded traffic can be decrypted later. Use the fix_steps in each gap block.
2. **Not a NIST algorithm (HX)**: 192.0.2.112:22 (ssh, HX). Add the ML-KEM option first and keep the old one as a fallback.
3. **TLS hybrid-768 that can reach hybrid-1024**: 192.0.2.121:443 (tls, H768). Add SecP384r1MLKEM1024 to the group list (per-stack steps in each gap block).
4. **FAIL / UNVERIFIED hosts needing a retest or an allowlist change**: 192.0.2.123:9443 (tls, FAIL). See fail_breakdown for the reason and step per host. A FAIL or UNVERIFIED is not a verdict on the host's security, and neither counts as meeting a profile.
5. **Open exceptions without a close-by date**: E-04 (exception, SSH tops out at hybrid-768), E-15 (exception, TLS at hybrid SecP384r1MLKEM1024 instead of pure ML-KEM-1024). Name an owner and a close-by date for each, or record them in the exception register.
6. **Signature and host-key migration (ML-DSA roadmap)**: all certificates, SSH host keys, code and firmware signing. Probes cover key exchange only. Plan the ML-DSA move for signatures; timelines are in nist-ir8547 and cnsa2-dates.

### CNSA 2.0 Concrete Remediation Playbook (Where, What & How to Configure)

Use the targeted engineering actions below to move observed services toward **NSA CNSA 2.0** (ML-KEM-1024, ML-DSA-87, AES-256-GCM, SHA-384/512) and **NIST SP 800-207 Zero Trust**:

**1. TLS 1.3 / HTTPS Reverse Proxies & Web Servers (Target: `H1024` -> `S`)**
- **Where:** Edge reverse proxies (nginx, HAProxy, Envoy, Traefik, Apache), load balancers, and internal API gateways.
- **What to configure:** Enforce TLS 1.3 only, require `TLS_AES_256_GCM_SHA384`, and enable `MLKEM1024` + `SecP384r1MLKEM1024` on OpenSSL 3.5+ (keep `X25519MLKEM768` only on browser-facing edges under exception `E-09`).
  ```nginx
  ssl_protocols TLSv1.3;
  ssl_ecdh_curve MLKEM1024:SecP384r1MLKEM1024:X25519MLKEM768;
  ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384;
  ```
- **Verify:** `openssl s_client -connect <host>:443 -servername <fqdn> -tls1_3 -groups MLKEM1024:SecP384r1MLKEM1024` and re-run `pqc_probe_tls`.

**2. OpenSSH Administrative Access (Target: `H768` inside IPsec Core under `E-04`)**
- **Where:** `/etc/ssh/sshd_config.d/99-pqc.conf` on bastion hosts, hypervisors, and Linux servers (OpenSSH 10+).
- **What to configure:** Pin hybrid ML-KEM key exchange and AES-256-GCM; restrict SSH reachability to an ML-KEM-1024 IPsec or segmented Zero-Trust management plane until OpenSSH ships `ML-KEM-1024` and `ML-DSA-87`.
  ```text
  KexAlgorithms mlkem768x25519-sha256
  Ciphers aes256-gcm@openssh.com
  ```
- **Verify:** `ssh -vv -o KexAlgorithms=mlkem768x25519-sha256 <host>` and re-run `pqc_probe_ssh`.

**3. Certificates, FIPS 140-3 Modules & Zero-Trust Isolation (Cross-Cutting CNSA 2.0 Controls)**
- **PKI & Signatures:** Inventory all X.509 chains with `pqc_inspect_certs` and build a parallel **FIPS 204 ML-DSA-87** CA hierarchy (`E-10`) with 90-day service leaves and 24-hour workload/agent leaves.
- **FIPS 140-3 Validation:** Check module certificates with `pqc_cmvp_lookup` (e.g., OpenSSL `#5586`, Chainguard `#5523`, AWS-LC `#5314`, Go `#5247`); FIPS 140-2 modules moved to Historical status on Sep 21, 2026.
- **Zero-Trust Architecture:** Run `zt_analyze_topology`, `zt_optimize_segmentation`, and `zt_verify_firewall_rules` to isolate management/control planes (`SP 800-207 Sec. 3.4.1`), eliminate shadowed rules, and enforce default-deny (`SC-7(5)`).

## 7. Exceptions in effect

| ID | Exception | Control | Exit trigger | Owner | Close by |
|---|---|---|---|---|---|
| E-04 | SSH tops out at hybrid-768 | SSH only inside IPsec; restricted KEX list | OpenSSH mlkem1024 / ML-DSA-87 | NEEDED | NEEDED |
| E-15 | TLS at hybrid SecP384r1MLKEM1024 instead of pure ML-KEM-1024 | machine-to-machine inside the core; owner and close-by date recorded | both ends support the MLKEM1024 group | NEEDED | NEEDED |

Owner and close-by date are required for every exception. NEEDED means none is recorded yet.

## 8. Timeline context

- nist-ir8547: NIST IR 8547 (final, Oct 27, 2026): quantum-vulnerable public-key algorithms deprecated after 2030 and disallowed after 2035. Hybrids can be validated via the SP 800-56C composite key-establishment technique. 112-bit symmetric standards disallowed in 2030. Earlier EO 14412 deadlines still apply to federal HVAs and high-impact systems.
- cnsa2-dates: CNSSP 15 (as quoted in NSA FAQ v2.2, Oct 2026): CNSA 2.0 required in new NSS acquisitions from Jan 1, 2027; NSS equipment and services that cannot support CNSA 2.0 phased out by Dec 31, 2030 unless excepted; CNSA 2.0 mandated by Dec 31, 2031 unless otherwise noted. NSA does not require hybrids. Only hybrids NSA has identified (today the IKEv2 ML-KEM-1024 additional key exchange) count as CNSA 2.0 compliant. PSKs may mitigate the threat in special cases but may be prohibited by policy; ask NSA or CSfC.

## 9. Not covered

- What each client negotiates. Browsers, agents and libraries may choose a weaker group than the server offers.
- Certificates, signatures and SSH host keys (ML-DSA migration). The probes grade key exchange only.
- Live IPsec and WireGuard tunnels. Only configs you paste into the linter are checked.
- Data at rest, application-layer encryption, tokens and secrets handling.
- Systems outside the probe allowlist, and anything not in this run.

## 10. Sources

| Fact | URL | Checked |
|---|---|---|
| rfc10024 | https://www.rfc-editor.org/info/rfc10024 | 2026-12-11 |
| cnsa2-profiles | https://datatracker.ietf.org/doc/draft-becker-cnsa2-tls-profile/ | 2026-12-11 |
| cnsa2-dates | https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0__FAQ_v2.2.PDF | 2026-12-11 |
| openssh-106 | https://www.openssh.org/releasenotes.html | 2026-12-11 |
| openssl-35 | https://docs.openssl.org/3.5/ | 2026-12-11 |
| traefik-37 | https://github.com/traefik/traefik | 2026-12-11 |
| go-tls | https://go.dev/doc/go1.27 | 2026-12-11 |
| windows-schannel | https://learn.microsoft.com/windows/win32/secauthn/tls-supported-groups-in-windows-11-24h2-and-later | 2026-12-11 |
| rfc10042 | https://www.rfc-editor.org/info/rfc10042 | 2026-12-11 |
| nist-ir8547 | https://doi.org/10.6028/NIST.IR.8547 | 2026-12-11 |

## 11. Limits and bottom line

- Probes use a handshake-level check with an empty key share; no data is exchanged and nothing is authenticated.
- A grade describes one port at one moment.

The probe shows what a server offers, not what every client negotiates.

Engineering guidance, not a compliance attestation.

**Bottom line:** 1 of 6 endpoints is classical only: fix it first. 4 of 6 meet profile T.

---
**Provided to you from daveroythecyberguy at Tyrvant Technologies LLC | [tyrvant.com](https://tyrvant.com) | [info@tyrvant.com](mailto:info@tyrvant.com) | [daveroythecyberguy.com](https://daveroythecyberguy.com)**

[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/18029/badge)](https://www.bestpractices.dev/projects/18029)

*Free, open-source Post-Quantum Cryptography & Zero-Trust engineering toolkit (Apache-2.0) | [GitHub Repository](https://github.com/davejroy/pqc-posture-mcp) | [PyPI](https://pypi.org/project/pqc-posture-mcp/) | [Enterprise Assessments](https://aicyberpro.net)*
