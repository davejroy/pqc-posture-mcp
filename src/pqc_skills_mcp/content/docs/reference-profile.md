---
title: Reference crypto profile
checked: 2026-12-11
tags: [pqc, profile, cnsa2]
---

# Reference crypto profile

Two profiles. Pick one per scope and say which.

- **S (strict):** CNSA 2.0 algorithms applied now, plus hedges. Use it for new builds.
- **T (transition):** hybrid key exchange everywhere you control, for existing systems.

Override these rows with `PQC_PROFILE_FILE` (see the README).

## Profile S (strict)

| Function | Required | Exception fallback |
|---|---|---|
| tls | TLS 1.3 only; group MLKEM1024 (0x0202), confirmed by a completed handshake; TLS_AES_256_GCM_SHA384; ML-DSA-87 certificates when clients support them | SecP384r1MLKEM1024 under E-15 and X25519MLKEM768 for browser UIs under E-09. Both are recorded exceptions, not CNSA 2.0 compliance |
| ipsec | IKEv2 aes256gcm16-prfsha384-ecp384-ke1_mlkem1024; ESP aes256gcm16-ecp384-ke1_mlkem1024; RFC 8784 PPK required; IKE fragmentation | ECDSA P-384 IKE certificates until ML-DSA-87 ships (E-13) |
| ssh | mlkem1024-sha384 and ssh-mldsa87 when OpenSSH ships them | mlkem768x25519-sha256 only inside the IPsec core under E-04. A recorded exception, not CNSA 2.0 compliance |
| vpn-roadwarrior | IKEv2 as above when a PQ client exists | WireGuard + unique 256-bit PSK per peer, rotated quarterly (E-01) |
| signatures | pure ML-DSA-87; LMS (SHA-256/192, single tree) for firmware/backups/models; dual-sign long-lived artifacts | ECDSA P-384 with short lifetimes (E-10, E-11) |
| symmetric | AES-256 (GCM in transit, XTS on disk) | ChaCha20 only inside a recorded exception |
| hash | SHA-512 as the default for new code (manifests, token hashes, CBOM refs); SHA-384 where a protocol suite fixes it (TLS_AES_256_GCM_SHA384, prfsha384); SHA3-384/512 for internal hardware integrity only | SHA-256 only where a protocol fixes it, with a SHA-512 manifest alongside |
| pki | ML-DSA-87 offline root and intermediates; service leaves 90 days, agent leaves 24 h; CRL not OCSP | parallel ECDSA P-384 hierarchy (E-10) |
| tokens | ML-DSA-87 JWS (RFC 9964) where both ends are yours; 15-minute lifetime | ES384 JWT, 15 minutes (E-11) |
| data-at-rest | LUKS2 aes-xts-plain64 (512-bit key) / ZFS aes-256-gcm | none |
| modules | prefer FIPS 140-3 modules whose certificate lists the PQC algorithms used (e.g., #5314, #5247, #5523) | ML-DSA from a module whose CMVP certificate does not yet cover it (E-12) |
| not-allowed | ML-KEM-512/768 or ML-DSA-44/65 as the end state; SLH-DSA in NSS; FN-DSA; any round-3 candidate; RSA/ECDH-only key exchange | none |

## Profile T (transition)

| Function | Required | Exception fallback |
|---|---|---|
| tls | TLS 1.3; X25519MLKEM768 or stronger on everything you control | TLS 1.2 only where a device cannot do 1.3 |
| ssh | mlkem768x25519-sha256, then sntrup761x25519-sha512 | none |
| wireguard | unique 256-bit PSK on every peer, vaulted, rotated quarterly | none |
| ipsec | AES-256-GCM, PRF SHA-384, ECP-384; add ML-KEM-1024 (RFC 9370) when the platform supports it | dated plan |
| signatures | Ed25519, ECDSA P-384 or RSA-3072+; short certificate lifetimes; ML-DSA roadmap | none |
| symmetric | AES-256-GCM; ChaCha20-Poly1305 acceptable outside regulated scopes | none |
| hash | SHA-384/512, SHA-3 family | none |

## Probe grades

| Grade | Meaning |
|---|---|
| S | key exchange: pure ML-KEM-1024 confirmed by a completed handshake. CNSA 2.0 also needs ML-DSA-87 certificates, AES-256 and SHA-384, which this probe does not fully check |
| H1024 | hybrid SecP384r1MLKEM1024 (category 5 hybrid) |
| H768 | hybrid ML-KEM-768 (X25519MLKEM768 or SecP256r1MLKEM768) |
| P768 | pure ML-KEM-768 (NIST security category 3, post-quantum only, no classical hybrid component) |
| HX | post-quantum hybrid that is not a NIST algorithm (sntrup761) |
| P512 | pure ML-KEM-512 (NIST security category 1, below the transition baseline) |
| CPSK | classical key exchange mixed with a 256-bit pre-shared key (WireGuard PSK): quantum-resistant only if the PSK never crossed a classical channel |
| C | classical only: harvest-now-decrypt-later exposed |
| FAIL | no TLS 1.3 / unreachable / not the expected protocol |
| UNVERIFIED | post-quantum key exchange advertised but not confirmed by a completed handshake on this probe host (local OpenSSL < 3.5, or SSH negotiation off); no verdict, scored like FAIL |

Use S for machine-to-machine traffic you control. Anything below S, including H1024 for human UIs, needs a numbered exception, because hybrids are not CNSA 2.0.
