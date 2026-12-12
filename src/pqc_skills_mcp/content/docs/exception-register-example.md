---
title: Example exception register
checked: 2026-12-11
tags: [pqc, exceptions]
---

# Example exception register

These are common, honest gaps when you hold an environment to profile S. Copy the ones that apply,
add an owner and a review date, and delete the rest. Every exception needs a compensating control
and a trigger that closes it.

| ID | Exception | Compensating control | Trigger to close |
|---|---|---|---|
| E-01 | Road-warrior laptops on WireGuard + PSK | unique PSK per peer, rotated quarterly; Q-sensitive data wrapped at the app layer | a PQ IKEv2 client for the laptop OS |
| E-02 | Commercial VPN fallback (classical) | degraded browsing only; manual; never carries internal traffic | provider offers ML-KEM |
| E-03 | Overlay-VPN break-glass path | logged, time-boxed, no Q-sensitive data | PQ key exchange or PSK support in the overlay |
| E-04 | SSH tops out at hybrid-768 | SSH only inside IPsec; restricted KEX list | OpenSSH mlkem1024 / ML-DSA-87 |
| E-05 | Classical FIDO2 authenticators | AAL3 session limits; admin only over the core | a shipping ML-DSA authenticator |
| E-06 | DNS is classical | internal-only resolvers over VLANs/IPsec | PQ DNSSEC/DoT |
| E-07 | Chat and notification apps are classical | notices only, never content | a PQ end-to-end messenger you control |
| E-08 | Email is classical | no sensitive content | PQ S/MIME clients |
| E-09 | Browser UIs at hybrid-768 | reachable only inside the core | browser ML-KEM-1024 |
| E-10 | Parallel ECDSA P-384 CA | short leaves; ML-DSA preferred where supported | ML-DSA support in clients |
| E-11 | ES384 tokens | 15-minute lifetime | ML-DSA JWS in the IdP and libraries |
| E-12 | ML-DSA in use from a module whose CMVP certificate does not yet cover it | prefer modules whose certificate lists ML-DSA; track CMVP | the module in use gets a certificate covering ML-DSA |
| E-13 | IPsec authentication is classical ECDSA P-384 | PPK + ML-KEM-1024 protect the keys; 90-day certificates | ML-DSA in stable strongSwan / PAN-OS |
| E-15 | TLS at hybrid SecP384r1MLKEM1024 instead of pure ML-KEM-1024 | machine-to-machine inside the core; owner and close-by date recorded | both ends support the MLKEM1024 group |
| E-14 | Firewall IPsec head-end without PPK support | ML-KEM-1024 still protects key establishment; prefer a head-end with RFC 8784 PPK | PPK support verified on the head-end |

An exception without a trigger to close it is a permanent weakness with paperwork.
