---
title: Run your own PQC assessment
checked: 2026-10-17
tags: [pqc, assessment, getting-started]
---

# Run your own PQC assessment

This is the short path from "we should look at post-quantum" to a graded inventory, a fix list and an exception register. It uses both servers in this repo. Every step is read-only until you decide to change something.

## Why key exchange first

- Harvest now, decrypt later: traffic recorded today can be decrypted once a cryptographically relevant quantum computer exists. Key exchange is exposed now.
- Signature forgery needs that computer at attack time. Keep classical authentication short-lived and plan the signature move second.

## 1. Set scope and profile

- Write down what is in scope: sites, VLANs, hosts, services, VPNs, identity provider, AI gateway.
- Pick a profile per scope: **S** (strict, for new builds) or **T** (transition, for existing systems). Read `reference-profile`.
- Tag data that must stay secret past 2030 as Q-sensitive.
- Only probe systems you own or are authorized to test. The probe server refuses public addresses until you add them to `PQC_ALLOWED_TARGETS`.

## 2. Inventory and grade endpoints

Ask your MCP client, for example:

- "Use pqc_probe_network with protocol=many on these targets: 10.0.0.10:443 tls, 10.0.0.11:22 ssh, 10.0.0.12:5432 postgres."
- "Record each one in the CBOM with pqc_write_cbom action=record_probe."

What the example targets mean (use your own, these are placeholders):

- A target is written `host:port`. The host is the IP address or DNS name of a system you own. The port picks the service to test.
- `10.0.0.10:443` is a web server over TLS (port 443 is HTTPS). `10.0.0.11:22` is an SSH server (port 22). `10.0.0.12:5432` is a PostgreSQL database (port 5432).
- `10.0.0.x` is a private (RFC 1918) range, the kind of address your own internal systems usually have, so the probes allow it by default. Documentation-only ranges such as `192.0.2.x` (RFC 5737) are refused by the default scope.
- To find your own, check your router or firewall device list, your DHCP leases, or run `ip addr` on the host itself.
- The probe tool only reaches private, loopback and similar internal addresses by default. Public addresses are refused until you add them to `PQC_ALLOWED_TARGETS`.

Each probe result carries a plain-English legend for the grades it returns. The scale, best to worst: **S** pure ML-KEM-1024, **H1024** SecP384r1MLKEM1024, **H768** ML-KEM-768 hybrids, **P768** pure ML-KEM-768 (no hybrid), **HX** sntrup761 (not NIST), **P512** pure ML-KEM-512 (below baseline), **CPSK** classical plus a PSK, **C** classical, **FAIL** / **UNVERIFIED**. UNVERIFIED means the server advertises post-quantum key exchange but this probe host could not confirm it (OpenSSL < 3.5, or SSH negotiation off); it is scored like FAIL and never counts as meeting a profile.

## 3. Lint the configs that set those grades

Redact keys first. Then:

- "Lint this sshd_config for profile S" (`pqc_lint_configuration kind=sshd`).
- Same for `openssl.cnf`, Traefik dynamic config, `postgresql.conf`, `swanctl.conf` and WireGuard configs.

The linter never echoes a secret. If it finds one, rotate it.

## 4. Rank the findings

Use the `pqc-readiness` skill (`pqc_skills_read kind=skill_section target=pqc-readiness heading="Grade and rank"`):

- P1: classical-only key exchange carrying long-lived secrets across untrusted networks.
- P2: anything below the profile target inside the core.
- P3: classical-only signatures on long-lived trust.
- P4: data at rest below AES-256.

Score the checks with `pqc_skills_list kind=checks prefix=PQ` and `prefix=PQS`.

## 5. Record exceptions honestly

Start from `exception-register-example`. Keep the ones that apply, add an owner and a review date, delete the rest. Every exception gets a compensating control and a trigger that closes it.

## 6. Plan the moves

- Days: a unique PSK on every WireGuard peer, SSH `mlkem768x25519-sha256`, explicit TLS groups on OpenSSL 3.5 hosts, off OpenSSL 3.0 base images.
- Weeks: site links to IKEv2 with ML-KEM-1024 plus an RFC 8784 PPK.
- Months: an ML-DSA-87 CA, dual-signed (ML-DSA-87 + LMS) SHA-512 manifests for backups, images and models.

## 7. Export and keep it current

- `pqc_read_cbom action=export` gives a schema-validated CycloneDX 1.6 CBOM and its SHA-512 digest. Store both.
- Re-run the probes weekly and compare with `pqc_read_cbom action=history`.
- Re-check the facts quarterly: `pqc://watchlist` lists what to watch.

## Limits

- The probes test what a server offers. They do not prove what every client negotiates.
- Facts in `pqc://facts` were checked on the date shown. Standards and products move; verify before you quote one.
- This is engineering guidance, not a compliance attestation.

Inventory, grade, fix key exchange first, and write every gap down with a date to close it.
