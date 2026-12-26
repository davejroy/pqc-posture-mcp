# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Post-quantum facts, the reference crypto profile, example exceptions and a watch list.

Labels: VP = verified against a primary source, VS = verified against a
secondary source, UV = not yet verified (do not quote without a source).
Every fact carries `checked` (the date it was last verified)
and a source. Standards and product support move fast: re-verify anything
time-sensitive before you quote it to a client or an auditor.

The reference profile (S strict, T transition) and the example exception
register are defaults. Replace them with your own by pointing PQC_PROFILE_FILE
at a YAML file:

    standard:            # optional, replaces profile rows
      S: [{function: tls, required: "...", exception: "..."}]
      T: [...]
    exceptions:          # optional, replaces the example register
      - {id: E-01, exception: "...", control: "...", trigger: "..."}
"""

from __future__ import annotations

import datetime as _dt
import logging
import os

CHECKED = "2026-12-11"  # default for facts without their own checked date
DEFAULT_MAX_AGE_DAYS = 60

FACTS: list[dict] = [
    # --- NIST algorithms and documents
    {"id": "nist-fips203", "topic": "nist", "status": "VP",
     "statement": "FIPS 203 ML-KEM published Aug 13, 2024, effective Aug 14, 2024. ML-KEM-512/768/1024 = security categories 1/3/5.",
     "source": "https://doi.org/10.6028/NIST.FIPS.203"},
    {"id": "nist-fips204-205", "topic": "nist", "status": "VP",
     "statement": "FIPS 204 ML-DSA and FIPS 205 SLH-DSA effective Aug 14, 2024 (89 FR 66052, Doc. 2024-17956).",
     "source": "https://www.federalregister.gov/d/2024-17956"},
    {"id": "nist-fips206", "topic": "nist", "status": "VP",
     "statement": "FIPS 206 FN-DSA has no public draft; NIST lists it as 'in development' (PQC project page, Aug 5, 2026). Do not deploy. NSA does not expect to add FN-DSA to CNSA 2.0.",
     "source": "https://csrc.nist.gov/Projects/post-quantum-cryptography/post-quantum-cryptography-standardization"},
    {"id": "nist-hqc", "topic": "nist", "status": "VP",
     "statement": "HQC selected Mar 11, 2025 as a backup KEM; NIST planned a draft about a year later and a final in 2027; no draft published as of the Oct 27, 2026 project page. FIPS number not yet assigned publicly.",
     "source": "https://www.nist.gov/news-events/news/2025/03/nist-selects-hqc-fifth-algorithm-post-quantum-encryption"},
    {"id": "nist-sp800-227", "topic": "nist", "status": "VP",
     "statement": "SP 800-227 Recommendations for KEMs final Sept 18, 2025.",
     "source": "https://csrc.nist.gov/pubs/sp/800/227/final"},
    {"id": "nist-ir8547", "topic": "nist", "status": "VP",
     "statement": "NIST IR 8547 (final, Oct 27, 2026): quantum-vulnerable public-key algorithms deprecated after 2030 and disallowed after 2035. Hybrids can be validated via the SP 800-56C composite key-establishment technique. 112-bit symmetric standards disallowed in 2030. Earlier EO 14412 deadlines still apply to federal HVAs and high-impact systems.",
     "source": "https://doi.org/10.6028/NIST.IR.8547"},
    {"id": "nist-sp800-185r1", "topic": "nist", "status": "VP",
     "statement": "SP 800-185r1 initial public draft (cSHAKE, KMAC, TupleHash, ParallelHash + streaming XOF); comments Oct 8 to Dec 7, 2026.",
     "source": "https://doi.org/10.6028/NIST.SP.800-185r1.ipd"},
    {"id": "nist-sp800-52r2", "topic": "nist", "status": "VP", "checked": "2026-12-07",
     "statement": "NIST SP 800-52r2 (Aug 2019): government TLS servers shall support TLS 1.2 and shall support TLS 1.3 by Jan 1, 2024; servers for government-only clients should not use TLS 1.1 and shall not use TLS 1.0, SSL 3.0 or SSL 2.0; citizen-facing servers may allow TLS 1.0/1.1 when needed but never SSL. TLS 1.2 suites come from an approved list; prefer ephemeral (EC)DHE and AEAD (GCM or CCM) suites.",
     "source": "https://doi.org/10.6028/NIST.SP.800-52r2"},
    {"id": "nist-sp800-208", "topic": "nist", "status": "VP", "checked": "2026-12-07",
     "statement": "NIST SP 800-208 (Oct 2020) specifies stateful hash-based signatures LMS/HSS and XMSS/XMSS^MT. CNSA 2.0 lists LMS and XMSS for software and firmware signing. State must never be reused.",
     "source": "https://doi.org/10.6028/NIST.SP.800-208"},
    {"id": "pqc-oids", "topic": "nist", "status": "VP", "checked": "2026-12-07",
     "statement": "Certificate OIDs (NIST CSOR): ML-DSA-44/65/87 2.16.840.1.101.3.4.3.17-19 (RFC 9881); HashML-DSA .32-.34; SLH-DSA .20-.31 (RFC 9909); HashSLH-DSA .35-.46; ML-KEM-512/768/1024 2.16.840.1.101.3.4.4.1-3 (RFC 9935); HSS/LMS 1.2.840.113549.1.9.16.3.17, XMSS 1.3.6.1.5.5.7.6.34, XMSS^MT 1.3.6.1.5.5.7.6.35 (RFC 9802).",
     "source": "https://csrc.nist.gov/projects/computer-security-objects-register/algorithm-registration"},
    {"id": "nist-hawk", "topic": "nist", "status": "VP",
     "statement": "HAWK withdrawn from NIST's additional signature process July 29, 2026 after an AI-assisted attack (HAWK-256 key recovery about 2^38 vs 2^64). Remaining round-3 candidates: FAEST, MAYO, MQOM, QR-UOV, SDitH, SNOVA, SQIsign, UOV. Candidates are not standards.",
     "source": "https://www.nist.gov/news-events/news/2026/05/nine-candidates-advance-third-round-additional-digital-signatures-pqc"},
    {"id": "nist-lattice-2026-11", "topic": "threat", "status": "VS", "checked": "2026-12-11",
     "statement": "Late-Nov 2026 AI-assisted quantum algorithms targeting structured lattice problems (Module-LWE/Module-SIS) were independently confirmed 'galactic' (>2^1000 ops for production parameters). Standardized ML-KEM (FIPS 203) and ML-DSA (FIPS 204) remain secure; maintain crypto-agility and assumption diversity (e.g., HQC backup).",
     "source": "https://csrc.nist.gov/projects/post-quantum-cryptography"},
    # --- zero trust segmentation (used by the design review in segmentation.py)
    {"id": "nist-sp800-207", "topic": "nist", "status": "VP", "checked": "2026-12-26",
     "statement": "NIST SP 800-207 Zero Trust Architecture (final, Aug 2020). Sec. 2.1: all communication is secured regardless of network location; access is per session with least privilege. Sec. 3.1.2: micro-segmentation is one way to build a ZTA, with host agents or gateways as PEPs. Sec. 3.4.1: resources should not be reachable without accessing a PEP (some infrastructure such as DNS excepted), and the data plane and control plane are logically separate. Sec. 5.2: if the policy components are cut off or fail, access stops with them.",
     "source": "https://doi.org/10.6028/NIST.SP.800-207"},
    {"id": "nist-sp800-207a", "topic": "nist", "status": "VP", "checked": "2026-12-26",
     "statement": "NIST SP 800-207A (final, Sep 2023): combine network-tier and identity-tier policies. ID-SEG-REC-1 encrypt every service connection; ID-SEG-REC-2 authenticate each connection with a short-lived cryptographic service identity; ID-SEG-REC-3 authorize service to service on that identity. Enforcement should be non-bypassable, verifiable and independent of application code.",
     "source": "https://doi.org/10.6028/NIST.SP.800-207A"},
    {"id": "cisa-microsegmentation", "topic": "policy", "status": "VP", "checked": "2026-12-26",
     "statement": "CISA, Microsegmentation in Zero Trust Part One: Introduction and Planning (v1.0, July 29, 2025). Phases: identify candidate resources, identify dependencies, determine policies, deploy. Run new policy in a permissive mode that flags violations first, and keep a way to revert. It says a technical guide will follow; none was found on Dec 26, 2026. The guide does not cover encryption or post-quantum cryptography.",
     "source": "https://www.cisa.gov/sites/default/files/2025-07/ZT-Microsegmentation-Guidance-Part-One_508c.pdf"},
    {"id": "nsa-zig-network", "topic": "policy", "status": "VP", "checked": "2026-12-26",
     "statement": "NSA Zero Trust Implementation Guidelines, Network and Environment pillar (2026): Activity 5.2.2 recommends a deny-all, permit-by-exception posture and segmentation gateways; Activity 5.2.3 separates control, management and data planes; capability 5.4 is micro-segmentation.",
     "source": "https://www.nsa.gov/Cybersecurity/ZIG/Capabilities/Network-and-Environment/"},
    {"id": "k8s-networkpolicy", "topic": "product", "status": "VP", "checked": "2026-12-26",
     "statement": "Kubernetes NetworkPolicy: a pod is not isolated in a direction until a policy selects it for that direction; policies are additive; a connection needs both the source egress and the destination ingress to allow it; it covers TCP, UDP and SCTP only; it has no effect without a network plugin that enforces it; it covers nothing TLS related and cannot log allowed or blocked connections (page as of Kubernetes 1.38).",
     "source": "https://kubernetes.io/docs/concepts/services-networking/network-policies/"},
    # --- NSA CNSA 2.0
    {"id": "cnsa2-algorithms", "topic": "cnsa2", "status": "VP",
     "statement": "CNSA 2.0: ML-KEM-1024, pure ML-DSA-87 (HashML-DSA not allowed), AES-256, SHA-384/512, LMS/XMSS (LMS SHA-256/192 recommended; HSS and XMSS^MT not allowed). SHA3-384/512 only for internal hardware. SLH-DSA is not approved for any use in NSS.",
     "source": "https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0__FAQ_v2.2.PDF"},
    {"id": "cnsa2-dates", "topic": "cnsa2", "status": "VP",
     "statement": "CNSSP 15 (as quoted in NSA FAQ v2.2, Oct 2026): CNSA 2.0 required in new NSS acquisitions from Jan 1, 2027; NSS equipment and services that cannot support CNSA 2.0 phased out by Dec 31, 2030 unless excepted; CNSA 2.0 mandated by Dec 31, 2031 unless otherwise noted. NSA does not require hybrids. Only hybrids NSA has identified (today the IKEv2 ML-KEM-1024 additional key exchange) count as CNSA 2.0 compliant. PSKs may mitigate the threat in special cases but may be prohibited by policy; ask NSA or CSfC.",
     "source": "https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0__FAQ_v2.2.PDF"},
    {"id": "cnsa2-categories", "topic": "cnsa2", "status": "VP",
     "statement": "NSA CSA (2022, reposted May 2025) anticipated support-and-prefer / exclusive-use years: software/firmware signing 2025/2030; browsers, servers, cloud 2025/2033; VPNs and routers 2026/2030; operating systems 2027/2033; niche 2030/2033; legacy replace by 2033. These are NSA expectations, not CNSSP 15 mandates; the CNSSP 15 dates in cnsa2-dates govern where they are earlier.",
     "source": "https://media.defense.gov/2025/May/30/2003728741/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS.PDF"},
    # --- US policy and allies
    {"id": "eo14412", "topic": "policy", "status": "VP",
     "statement": "EO 14412 (June 22, 2026): federal HVA/high-impact systems PQC key establishment by Dec 31, 2030, PQC signatures by Dec 31, 2031; FAR rule for contractors (FIPS incl. PQC) by Dec 31, 2030; CISA/NIST CBOM minimum elements; NIST pilot by Dec 31, 2027.",
     "source": "https://www.whitehouse.gov/presidential-actions/2026/06/securing-the-nation-against-advanced-cryptographic-attacks/"},
    {"id": "omb-m2615", "topic": "policy", "status": "VP", "checked": "2026-12-07",
     "statement": "OMB M-26-15 (June 24, 2026; not for NSS): migrate as much quantum risk as feasible by Dec 31, 2030; PQC migration plan to OMB and ONCD within 120 days; phases 1 discovery (2026-2027), 2 pilots (2027-2028), 3 key establishment for HVAs and high-impact systems (2028-2030), 4 signatures (2031), 5 full migration (2035); aligns with NIST IR 8547. App A: TLS 1.3 by Jan 2, 2030 (Sec 4); KMS and HSMs must generate, store and manage both ECC and PQC keys and support PQC natively, crypto settings live in external configuration, devices can be set to use only acceptable algorithms (Sec 5); SCA on SBOMs, SAST, DAST and network scanners feed a central CBOM (Sec 6); PQC at zero trust touchpoints by pillar (Sec 7).",
     "source": "https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf"},
    {"id": "omb-m2209", "topic": "policy", "status": "VP", "checked": "2026-12-07",
     "statement": "OMB M-22-09 (Jan 26, 2022): federal zero trust strategy on five pillars (Identity, Devices, Networks, Applications and Workloads, Data); encrypt and authenticate all traffic, internal traffic included, as soon as practicable; heavy internal use of TLS 1.3; encrypted DNS where supported; HTTPS for all web and API traffic. Goals were due by end of FY2024.",
     "source": "https://www.whitehouse.gov/wp-content/uploads/2022/01/M-22-09.pdf"},
    {"id": "omb-m2302", "topic": "policy", "status": "VS", "checked": "2026-12-07",
     "statement": "OMB M-23-02 (Nov 18, 2022) set the annual inventory of quantum-vulnerable cryptographic systems. M-26-15 does not say it supersedes M-23-02, so cite both.",
     "source": "https://www.whitehouse.gov/wp-content/uploads/2022/11/M-23-02-M-Memo-on-Migrating-to-Post-Quantum-Cryptography.pdf"},
    {"id": "eo14306", "topic": "policy", "status": "VP", "checked": "2026-12-07",
     "statement": "EO 14306 (June 6, 2025) Sec 2(d) amends EO 14144 Sec 4(f)(ii): agencies support TLS 1.3 or a successor as soon as practicable, but not later than Jan 2, 2030.",
     "source": "https://www.govinfo.gov/content/pkg/FR-2025-06-11/html/2025-10804.htm"},
    {"id": "cisa-pqc-categories", "topic": "policy", "status": "UV", "checked": "2026-12-07",
     "statement": "CISA publishes a list of product categories where products widely use PQC standards; M-26-15 points agencies to it for procurement. The category list itself was not checked against the CISA page.",
     "source": "https://www.cisa.gov/resources-tools/resources/product-categories-technologies-use-post-quantum-cryptography-standards"},
    {"id": "dow-pqc", "topic": "policy", "status": "VP",
     "statement": "DoW PQC Strategy (released June 23, 2026): all DoW systems support PQC or are phased out by Dec 31, 2030, and use PQC by Dec 31, 2031; NSS must support CNSA 2.0; the DIB migrates too, with CMMC updates. For non-High-Assurance use, PSKs and symmetric key distribution are not counted as quantum resistant and are phased out by Dec 31, 2030.",
     "source": "https://dodcio.defense.gov/Portals/0/Documents/Library/DoW-PQC-Strategy.pdf"},
    {"id": "allies", "topic": "policy", "status": "VP",
     "statement": "UK NCSC milestones 2028/2031/2035; EU roadmap high-risk use cases by end-2030 (VS); Australia ASD: stop traditional asymmetric crypto by end-2030.",
     "source": "https://www.ncsc.gov.uk/guidance/pqc-migration-timelines"},
    {"id": "threat-estimates", "topic": "threat", "status": "VP",
     "statement": "Gidney (arXiv:2505.15917, May 2025): RSA-2048 with <1M noisy qubits in <1 week. Babbush, Gidney et al. (Google Quantum AI with co-authors incl. D. Boneh; arXiv:2603.28846, Mar 2026): 256-bit ECDLP with <500k physical qubits. GRI 2025: 28-49% chance of a CRQC within 10 years.",
     "source": "https://arxiv.org/abs/2505.15917"},
    # --- IETF
    {"id": "rfc10024", "topic": "ietf", "status": "VP",
     "statement": "RFC 10024 (Aug 2026) hybrid TLS groups: X25519MLKEM768 0x11EC, SecP256r1MLKEM768 0x11EB, SecP384r1MLKEM1024 0x11ED. Pure ML-KEM TLS (MLKEM1024 0x0202) is draft-ietf-tls-mlkem in the RFC Editor queue.",
     "source": "https://www.rfc-editor.org/info/rfc10024"},
    {"id": "rfc10042", "topic": "ietf", "status": "VP",
     "statement": "RFC 10042 (Aug 2026) SSH hybrid KEX: mlkem768x25519-sha256, mlkem768nistp256-sha256, mlkem1024nistp384-sha384.",
     "source": "https://www.rfc-editor.org/info/rfc10042"},
    {"id": "cnsa2-profiles", "topic": "ietf", "status": "VP",
     "statement": "NSA's CNSA 2.0 TLS, SSH and IPsec profiles (Independent Submission drafts; IPsec is draft-guthrie-cnsa2-ipsec-profile) completed IESG review and were sent to the RFC Editor, on stream hold as of Nov 2026. TLS and SSH: pure ML-KEM-1024 only (TLS MLKEM1024; SSH mlkem1024-sha384) and ML-DSA-87 only (SSH key name not final: ssh-mldsa87 vs ssh-mldsa-87). IPsec: P-384 ECDH or MODP-3072/4096 in IKE_SA_INIT plus ML-KEM-1024 as ADDKE1 (RFC 9370); ML-DSA-87 authentication required; PPK optional (RFC 9867 preferred).",
     "source": "https://datatracker.ietf.org/doc/draft-becker-cnsa2-tls-profile/"},
    {"id": "pq-rfcs", "topic": "ietf", "status": "VP",
     "statement": "X.509 ML-DSA RFC 9881, ML-KEM RFC 9935, SLH-DSA RFC 9909; CMS ML-DSA RFC 9882, ML-KEM RFC 9936; JOSE/COSE ML-DSA RFC 9964; OpenPGP PQC RFC 9980; IKEv2 PPK RFC 8784; multiple IKEv2 key exchanges RFC 9370.",
     "source": "https://www.rfc-editor.org/"},
    # --- products
    {"id": "ikev2-mlkem", "topic": "ietf", "status": "VP", "checked": "2026-12-07",
     "statement": "IKEv2 ML-KEM (draft-ietf-ipsecme-ikev2-mlkem-09, an Internet-Draft, not an RFC): IANA Key Exchange Method IDs ml-kem-512 = 35, ml-kem-768 = 36, ml-kem-1024 = 37, carried as RFC 9370 additional key exchanges (ADDKE1 = transform type 6) next to a classical group such as ECP-384 (20).",
     "source": "https://www.iana.org/assignments/ikev2-parameters/ikev2-parameters.xhtml"},
    {"id": "aws-kms-pqc", "topic": "product", "status": "VP", "checked": "2026-12-07",
     "statement": "AWS KMS key specs ML_DSA_44, ML_DSA_65, ML_DSA_87 (signing) and ML_KEM_512, ML_KEM_768, ML_KEM_1024 (ENCAPSULATE_DECAPSULATE; not in China Regions), next to ECC_NIST_P384 and RSA specs.",
     "source": "https://docs.aws.amazon.com/kms/latest/developerguide/mldsa.html"},
    {"id": "openssh-106", "topic": "product", "status": "VP",
     "statement": "OpenSSH 10.6 (Oct 6, 2026; 10.6p2 Nov 5, 2026): PQ KEX limited to mlkem768x25519-sha256 (default) and sntrup761x25519-sha512; no ML-KEM-1024; the only PQ signature is hybrid ssh-mldsa44-ed25519.",
     "source": "https://www.openssh.org/releasenotes.html"},
    {"id": "openssl-35", "topic": "product", "status": "VP",
     "statement": "OpenSSL 3.5 supports pure and hybrid ML-KEM TLS groups and ML-DSA in TLS 1.3. Its default group list omits SecP384r1MLKEM1024 and MLKEM1024: set Groups explicitly on both ends. For the FIPS provider's CMVP certificate see cmvp-pqc (#5586).",
     "source": "https://docs.openssl.org/3.5/"},
    {"id": "go-tls", "topic": "product", "status": "VP",
     "statement": "Go 1.24 X25519MLKEM768 on by default; Go 1.26 adds SecP256r1MLKEM768/SecP384r1MLKEM1024 by default; Go 1.27 opt-in tls.MLKEM1024, crypto/mldsa, ML-DSA in x509/TLS. Go FIPS module CMVP #5247 covers ML-KEM.",
     "source": "https://go.dev/doc/go1.27"},
    {"id": "traefik-37", "topic": "product", "status": "VP",
     "statement": "Traefik v3.7 curvePreferences accepts SecP384r1MLKEM1024 (and X25519MLKEM768); no MLKEM1024 name and no ML-DSA yet (issue #13782).",
     "source": "https://github.com/traefik/traefik"},
    {"id": "strongswan-6", "topic": "product", "status": "VP",
     "statement": "strongSwan 6.x: ML-KEM-512/768/1024 as RFC 9370 additional key exchanges (ke1_mlkem1024); no ML-DSA in stable up to 6.1.0; PPK via ppk_id/ppk_required.",
     "source": "https://docs.strongswan.org/docs/latest/config/proposals.html"},
    {"id": "panos-121", "topic": "product", "status": "VP",
     "statement": "PAN-OS 12.1: ML-KEM-512/768/1024 as additional IKEv2 key exchanges, PA-400 series supported; IKE certificates RSA/ECDSA only.",
     "source": "https://docs.paloaltonetworks.com/"},
    {"id": "cloudflare-pq", "topic": "product", "status": "VP",
     "statement": "Cloudflare offers X25519MLKEM768 only on all legs (edge, Tunnel, WARP, origin); no ML-KEM-1024. Browsers default to hybrids (Chrome/Edge 131+, Firefox 132+, Safari 26).",
     "source": "https://developers.cloudflare.com/ssl/post-quantum-cryptography/"},
    {"id": "postgres-18", "topic": "product", "status": "VP",
     "statement": "PostgreSQL 18 ssl_groups defaults to X25519:prime256v1, so PQ is off unless set (e.g., 'MLKEM1024:SecP384r1MLKEM1024').",
     "source": "https://www.postgresql.org/docs/18/runtime-config-connection.html"},
    {"id": "runtimes", "topic": "product", "status": "VP",
     "statement": "Node 22.20 LTS ships OpenSSL 3.5.2; Python SSLContext.set_groups from 3.15; Erlang/OTP 28.3 has secp384r1mlkem1024; Debian 13 and Ubuntu 26.04 ship OpenSSL 3.5.x; Ubuntu 24.04 ships OpenSSL 3.0.13 (no ML-KEM).",
     "source": "https://docs.python.org/3.15/library/ssl.html"},
    {"id": "openbao-27", "topic": "product", "status": "VP",
     "statement": "OpenBao 2.7.0 (Sep 23, 2026): ML-DSA-44/65/87 in PKI and Transit; listeners can use MLKEM1024 or SecP384r1MLKEM1024; OCSP does not work with ML-DSA issuers; no SLH-DSA.",
     "source": "https://openbao.org/community/release-notes/2-7-0/"},
    {"id": "windows-schannel", "topic": "product", "status": "VP",
     "statement": "Windows 11 Schannel supports secp384r1_mlkem1024 and other hybrids for TLS 1.3, off by default (Enable-TlsEccCurve); pure ML-KEM in preview; no PQ in built-in IKEv2 found.",
     "source": "https://learn.microsoft.com/windows/win32/secauthn/tls-supported-groups-in-windows-11-24h2-and-later"},
    {"id": "wireguard", "topic": "product", "status": "VP",
     "statement": "WireGuard is fixed to Curve25519, ChaCha20-Poly1305 and BLAKE2s, so it cannot meet CNSA 2.0. Its optional 256-bit PSK (whitepaper Sec. 5.2) is the HNDL hedge. DoW's PQC Strategy does not accept a PSK as quantum resistance outside High Assurance use.",
     "source": "https://www.wireguard.com/protocol/"},
    {"id": "auth-gaps", "topic": "product", "status": "UV",
     "statement": "No shipping ML-DSA FIDO authenticator; cosign, Notation and OpenSSF model_signing have no ML-DSA; Telegram MTProto is classical; Tailscale data plane is not PQ (no PSKs).",
     "source": "unverified: cite each vendor source before quoting"},
    {"id": "cmvp-pqc", "topic": "product", "status": "VP", "checked": "2026-10-23",
     "statement": "FIPS 140-3 modules with PQC: AWS-LC 3 (#5314, ML-KEM), Go module v1.0.0 (#5247, ML-KEM), Chainguard FIPS Provider for OpenSSL (#5523, ML-KEM, ML-DSA and SLH-DSA, Sep 15, 2026) (these three checked Oct 23, 2026); OpenSSL FIPS Provider for the 3.5 line (#5586, Active, validated Nov 13, 2026, ML-KEM, ML-DSA and SLH-DSA, no LMS or XMSS; checked Dec 7, 2026). Many modules in use still lack ML-DSA on their certificate. Look up the exact certificate for the module you run.",
     "source": "https://csrc.nist.gov/projects/cryptographic-module-validation-program"},
    {"id": "nist-sp800-227", "topic": "nist", "status": "VP", "checked": "2026-12-11",
     "statement": "NIST SP 800-227 (final Sep 2025): Recommendations for Key-Encapsulation Mechanisms. Specifies IND-CCA2 safe KEM operation and Sec. 4.6.2 hybrid KEM combiners: naive KDF(K1 || K2) is insufficient; approved hybrid combiners must bind both shared secrets, public encapsulation keys, ciphertexts, and context.",
     "source": "https://csrc.nist.gov/pubs/sp/800/227/final"},
    {"id": "fips140-3-ig-ds", "topic": "nist", "status": "VP", "checked": "2026-12-11",
     "statement": "FIPS 140-3 Implementation Guidance IG D.S covers ML-KEM (Scenario 1: pure FIPS 203 + SP 800-227 + CASTs) and approved hybrid KEMs (Scenario 2: KEM-Hybrid / KEM-Hybrid-Full). Under IG D.S, X25519 is non-approved and allowed only with 'no security claimed' (MIS Table 8) when paired with FIPS 203 ML-KEM, whereas SecP384r1MLKEM1024 uses FIPS-approved algorithms on both legs.",
     "source": "https://csrc.nist.gov/projects/cryptographic-module-validation-program/fips-140-3-ig-announcements"},
    {"id": "fips140-2-historical-2026", "topic": "policy", "status": "VP", "checked": "2026-12-11",
     "statement": "On Sep 21, 2026, NIST CMVP moved all remaining FIPS 140-2 certificates to the Historical List. Existing systems may continue under agency risk tracking/POA&M, but new federal, FedRAMP, and CMMC procurements require active FIPS 140-3 validations (including SP 800-90B Entropy Source Validation, ESV).",
     "source": "https://csrc.nist.gov/projects/cryptographic-module-validation-program"},
    {"id": "cyclonedx-cbom", "topic": "product", "status": "VP",
     "statement": "CycloneDX 1.6 adds the Cryptography Bill of Materials: components of type 'cryptographic-asset' with cryptoProperties (algorithm, protocol, certificate, related-crypto-material).",
     "source": "https://cyclonedx.org/capabilities/cbom/"},
]

for _f in FACTS:
    _f.setdefault("checked", CHECKED)

BLOCKED_CLAIMS = [
    "HAWK is viable",
    "FIPS 206 draft is published / FIPS 206 is final",
    "SLH-DSA is CNSA 2.0 approved",
    "HashML-DSA is fine for CNSA",
    "ML-KEM-768 meets CNSA 2.0",
    "OpenSSH supports ML-KEM-1024 (not as of 10.6)",
    "Cloudflare supports ML-KEM-1024",
    "WireGuard can be made CNSA compliant",
    "Tailscale is post-quantum",
    "Hybrid TLS or SSH key exchange is CNSA 2.0 compliant",
    "NSA prefers pre-shared keys for quantum resistance",
    "AES/SHA-2 are broken by quantum computers (use AES-256, SHA-384+)",
    "ML-KEM or ML-DSA were broken by late-2026 AI lattice papers (those algorithms are galactic >2^1000)",
    "any 'quantum-proof' claim without named algorithms",
]

PROFILE_STANDARD: dict[str, list[dict]] = {
    "S": [
        {"function": "tls", "min_grade": "S", "required": "TLS 1.3 only; group MLKEM1024 (0x0202), confirmed by a completed handshake; TLS_AES_256_GCM_SHA384; ML-DSA-87 certificates when clients support them",
         "exception": "SecP384r1MLKEM1024 under E-15 and X25519MLKEM768 for browser UIs under E-09. Both are recorded exceptions, not CNSA 2.0 compliance",
         "exception_grade": "H1024", "exception_id": "E-15"},
        {"function": "ipsec", "min_grade": "S", "required": "IKEv2 aes256gcm16-prfsha384-ecp384-ke1_mlkem1024; ESP aes256gcm16-ecp384-ke1_mlkem1024; RFC 8784 PPK required; IKE fragmentation",
         "exception": "ECDSA P-384 IKE certificates until ML-DSA-87 ships (E-13)"},
        {"function": "ssh", "min_grade": "S", "required": "mlkem1024-sha384 and ssh-mldsa87 when OpenSSH ships them",
         "exception": "mlkem768x25519-sha256 only inside the IPsec core under E-04. A recorded exception, not CNSA 2.0 compliance",
         "exception_grade": "H768", "exception_id": "E-04"},
        {"function": "vpn-roadwarrior", "min_grade": "CPSK", "required": "IKEv2 as above when a PQ client exists",
         "exception": "WireGuard + unique 256-bit PSK per peer, rotated quarterly (E-01)"},
        {"function": "signatures", "required": "pure ML-DSA-87; LMS (SHA-256/192, single tree) for firmware/backups/models; dual-sign long-lived artifacts",
         "exception": "ECDSA P-384 with short lifetimes (E-10, E-11)"},
        {"function": "symmetric", "required": "AES-256 (GCM in transit, XTS on disk)", "exception": "ChaCha20 only inside a recorded exception"},
        {"function": "hash", "required": "SHA-512 as the default for new code (manifests, token hashes, CBOM refs); SHA-384 where a protocol suite fixes it (TLS_AES_256_GCM_SHA384, prfsha384); SHA3-384/512 for internal hardware integrity only", "exception": "SHA-256 only where a protocol fixes it, with a SHA-512 manifest alongside"},
        {"function": "pki", "required": "ML-DSA-87 offline root and intermediates; service leaves 90 days, agent leaves 24 h; CRL not OCSP",
         "exception": "parallel ECDSA P-384 hierarchy (E-10)"},
        {"function": "tokens", "required": "ML-DSA-87 JWS (RFC 9964) where both ends are yours; 15-minute lifetime", "exception": "ES384 JWT, 15 minutes (E-11)"},
        {"function": "data-at-rest", "required": "LUKS2 aes-xts-plain64 (512-bit key) / ZFS aes-256-gcm", "exception": "none"},
        {"function": "modules", "required": "prefer FIPS 140-3 modules whose certificate lists the PQC algorithms used (e.g., #5314, #5247, #5523)", "exception": "ML-DSA from a module whose CMVP certificate does not yet cover it (E-12)"},
        {"function": "not-allowed", "required": "ML-KEM-512/768 or ML-DSA-44/65 as the end state; SLH-DSA in NSS; FN-DSA; any round-3 candidate; RSA/ECDH-only key exchange", "exception": "none"},
    ],
    "T": [
        {"function": "tls", "min_grade": "H768", "required": "TLS 1.3; X25519MLKEM768 or stronger on everything you control", "exception": "TLS 1.2 only where a device cannot do 1.3"},
        {"function": "ssh", "min_grade": "HX", "required": "mlkem768x25519-sha256, then sntrup761x25519-sha512", "exception": "none"},
        {"function": "wireguard", "min_grade": "CPSK", "required": "unique 256-bit PSK on every peer, vaulted, rotated quarterly", "exception": "none"},
        {"function": "ipsec", "required": "AES-256-GCM, PRF SHA-384, ECP-384; add ML-KEM-1024 (RFC 9370) when the platform supports it", "exception": "dated plan"},
        {"function": "signatures", "required": "Ed25519, ECDSA P-384 or RSA-3072+; short certificate lifetimes; ML-DSA roadmap", "exception": "none"},
        {"function": "symmetric", "required": "AES-256-GCM; ChaCha20-Poly1305 acceptable outside regulated scopes", "exception": "none"},
        {"function": "hash", "required": "SHA-384/512, SHA-3 family", "exception": "none"},
    ],
}

EXCEPTIONS: list[dict] = [
    {"id": "E-01", "exception": "Road-warrior laptops on WireGuard + PSK", "control": "unique PSK per peer, rotated quarterly; Q-sensitive data wrapped at the app layer", "trigger": "a PQ IKEv2 client for the laptop OS"},
    {"id": "E-02", "exception": "Commercial VPN fallback (classical)", "control": "degraded browsing only; manual; never carries internal traffic", "trigger": "provider offers ML-KEM"},
    {"id": "E-03", "exception": "Overlay-VPN break-glass path", "control": "logged, time-boxed, no Q-sensitive data", "trigger": "PQ key exchange or PSK support in the overlay"},
    {"id": "E-04", "exception": "SSH tops out at hybrid-768", "control": "SSH only inside IPsec; restricted KEX list", "trigger": "OpenSSH mlkem1024 / ML-DSA-87"},
    {"id": "E-05", "exception": "Classical FIDO2 authenticators", "control": "AAL3 session limits; admin only over the core", "trigger": "a shipping ML-DSA authenticator"},
    {"id": "E-06", "exception": "DNS is classical", "control": "internal-only resolvers over VLANs/IPsec", "trigger": "PQ DNSSEC/DoT"},
    {"id": "E-07", "exception": "Chat and notification apps are classical", "control": "notices only, never content", "trigger": "a PQ end-to-end messenger you control"},
    {"id": "E-08", "exception": "Email is classical", "control": "no sensitive content", "trigger": "PQ S/MIME clients"},
    {"id": "E-09", "exception": "Browser UIs at hybrid-768", "control": "reachable only inside the core", "trigger": "browser ML-KEM-1024"},
    {"id": "E-10", "exception": "Parallel ECDSA P-384 CA", "control": "short leaves; ML-DSA preferred where supported", "trigger": "ML-DSA support in clients"},
    {"id": "E-11", "exception": "ES384 tokens", "control": "15-minute lifetime", "trigger": "ML-DSA JWS in the IdP and libraries"},
    {"id": "E-12", "exception": "ML-DSA in use from a module whose CMVP certificate does not yet cover it", "control": "prefer modules whose certificate lists ML-DSA; track CMVP", "trigger": "the module in use gets a certificate covering ML-DSA"},
    {"id": "E-13", "exception": "IPsec authentication is classical ECDSA P-384", "control": "PPK + ML-KEM-1024 protect the keys; 90-day certificates", "trigger": "ML-DSA in stable strongSwan / PAN-OS"},
    {"id": "E-15", "exception": "TLS at hybrid SecP384r1MLKEM1024 instead of pure ML-KEM-1024", "control": "machine-to-machine inside the core; owner and close-by date recorded", "trigger": "both ends support the MLKEM1024 group"},
    {"id": "E-14", "exception": "Firewall IPsec head-end without PPK support", "control": "ML-KEM-1024 still protects key establishment; prefer a head-end with RFC 8784 PPK", "trigger": "PPK support verified on the head-end"},
]

WATCHLIST: list[str] = [
    "strongSwan stable with ML-DSA (PR #2626)",
    "OpenSSH with mlkem1024 or ML-DSA-87",
    "Traefik MLKEM1024 and ML-DSA (issue #13782)",
    "Cloudflare ML-KEM-1024",
    "A shipping FIDO ML-DSA authenticator",
    "cosign or OpenSSF model_signing with ML-DSA",
    "Chrome ML-DSA private trust anchors (Chrome 150 per CA/B minutes)",
    "CMVP: OpenSSL 3.5 FIPS provider and Go module v1.26 with ML-DSA",
    "NIST: FIPS 206 draft and the HQC draft standard",
    "IETF: CNSA 2.0 TLS/SSH/IPsec profiles as RFCs",
    "DoW/CMMC PQC rule text and the EO 14412 FAR rule",
]

GRADE_MEANING = {
    "S": ("key exchange: pure ML-KEM-1024 confirmed by a completed handshake. CNSA 2.0 also needs ML-DSA-87 "
          "certificates, AES-256 and SHA-384, which this probe does not fully check"),
    "H1024": "hybrid SecP384r1MLKEM1024 (category 5 hybrid)",
    "H768": "hybrid ML-KEM-768 (X25519MLKEM768 or SecP256r1MLKEM768)",
    "P768": "pure ML-KEM-768 (NIST security category 3, post-quantum only, no classical hybrid component)",
    "HX": "post-quantum hybrid that is not a NIST algorithm (sntrup761)",
    "P512": "pure ML-KEM-512 (NIST security category 1, below the transition baseline)",
    "CPSK": "classical key exchange mixed with a 256-bit pre-shared key (WireGuard PSK): quantum-resistant only if the PSK never crossed a classical channel",
    "C": "classical only: harvest-now-decrypt-later exposed",
    "FAIL": "no TLS 1.3 / unreachable / not the expected protocol",
    "UNVERIFIED": ("post-quantum key exchange advertised but not confirmed by a completed handshake on this probe "
                   "host (local OpenSSL < 3.5, or SSH negotiation off); no verdict, scored like FAIL"),
}

# Grades that carry no verdict. Every gate, score and weakest-link calculation treats them alike
# (rank/level 0, fail-closed); reports still show them separately.
NO_VERDICT_GRADES = frozenset({"FAIL", "UNVERIFIED"})


# Plain-English legend. `plain` is written for someone who has never heard of ML-KEM.
# `level` orders the grades from best to worst; `action` is the one-line next step.
GRADE_LEGEND = {
    "S": {"level": "Best", "name": "Strict post-quantum",
          "plain": "The key exchange uses only the new quantum-safe standard (ML-KEM-1024) at its highest strength, and a real connection proved it. Full CNSA 2.0 also needs ML-DSA-87 certificates, AES-256 and SHA-384.",
          "action": "Check the certificate chain uses ML-DSA-87 and the cipher is AES-256. Keep it patched."},
    "H1024": {"level": "Very strong", "name": "Hybrid, high strength",
              "plain": "Mixes today's well-tested encryption with the new quantum-safe one at high strength. Safe even if either half were broken.",
              "action": "Strong, but not CNSA 2.0: the NSA profiles allow only pure ML-KEM-1024. Move to S, or record an exception."},
    "H768": {"level": "Good", "name": "Hybrid, medium strength",
             "plain": "Mixes today's encryption with the new quantum-safe one at medium strength. This is what current web browsers and many modern servers use. It protects recorded traffic from being decrypted by a future quantum computer.",
             "action": "Fine for most systems. On TLS, add H1024 (SecP384r1MLKEM1024) if you handle long-lived secrets or follow a strict standard."},
    "P768": {"level": "Review", "name": "Pure post-quantum, medium strength",
             "plain": "Uses only the new quantum-safe standard (ML-KEM-768), with no classical half. It is quantum-safe, but it is not the hybrid that browsers and most transition profiles expect, so some clients may not connect.",
             "action": "Check client compatibility and your profile. Where the profile requires a hybrid, use X25519MLKEM768 or stronger."},
    "HX": {"level": "Acceptable", "name": "Quantum-resistant, not a NIST standard",
           "plain": "Protected against future quantum attacks, but with an algorithm (sntrup761, common in SSH) that is not on the official US NIST list. It is strong in practice, but some regulations and auditors will not accept it.",
           "action": "Acceptable for private use. Switch to an ML-KEM option (mlkem768x25519-sha256 in SSH) where compliance matters."},
    "P512": {"level": "Below target", "name": "Pure post-quantum, low strength",
             "plain": "Uses only ML-KEM-512, the lowest-strength NIST parameter set (category 1). It is quantum-resistant but below the baseline these tools grade against.",
             "action": "Replace it with a hybrid ML-KEM-768 group (X25519MLKEM768) or stronger."},
    "CPSK": {"level": "Acceptable", "name": "Classical plus a shared secret",
             "plain": "Normal encryption plus an extra pre-shared key (WireGuard). Quantum-resistant only if that key was never sent over an ordinary, quantum-vulnerable channel.",
             "action": "Confirm each peer has its own unique key that was shared safely."},
    "C": {"level": "Exposed", "name": "Classical only",
          "plain": "Uses only today's encryption. Someone can record the traffic now and decrypt it years later when quantum computers arrive (harvest now, decrypt later).",
          "action": "Fix first if it carries anything that must stay secret for years. Enable a hybrid option or upgrade the software."},
    "FAIL": {"level": "Could not grade", "name": "No result",
             "plain": "The check could not finish: the service was unreachable, did not offer modern TLS 1.3, or was not the type of service expected.",
             "action": "Check the address, port and protocol. If it only offers old TLS, it cannot do post-quantum at all."},
    "UNVERIFIED": {"level": "Not verified", "name": "Post-quantum claimed, not proven",
                   "plain": "The server says it supports quantum-safe key exchange, but this probe host could not complete that handshake to prove it (its OpenSSL is older than 3.5, or SSH negotiation is switched off). It is not graded as good or bad, and it counts as not meeting any target until it is verified.",
                   "action": "Re-run from a probe host with OpenSSL 3.5+ (or PQC_HANDSHAKE_PYTHON) for TLS, or with PQC_SSH_NEGOTIATE=1 and a recent OpenSSH client for SSH."},
}


# SSH cannot follow the generic advice: the highest grade OpenSSH offers is H768.
SSH_ACTION_OVERRIDES = {
    "H768": "Highest SSH offers today. Keep SSH inside the IPsec ML-KEM-1024 core (exception E-04). Revisit when OpenSSH ships mlkem1024.",
    "HX": "Add mlkem768x25519-sha256 first in KexAlgorithms and keep sntrup761 as a fallback.",
    "C": "Upgrade OpenSSH and put mlkem768x25519-sha256 first in KexAlgorithms.",
}


def action_for(grade: str, protocol: str | None = None) -> str:
    """One-line next step for a grade, protocol-aware (SSH has its own text)."""
    if protocol == "ssh" and grade in SSH_ACTION_OVERRIDES:
        return SSH_ACTION_OVERRIDES[grade]
    return GRADE_LEGEND.get(grade, {}).get("action", "")


def legend_rows(pairs) -> list[dict]:
    """Legend rows for (protocol, grade) pairs, best grade first.

    A grade whose advice differs for SSH gets one row per variant, labelled with the protocol.
    """
    order = list(GRADE_LEGEND)
    seen: dict[str, set[bool]] = {}
    for proto, g in pairs:
        if g in GRADE_LEGEND:
            seen.setdefault(g, set()).add(proto == "ssh" and g in SSH_ACTION_OVERRIDES)
    rows = []
    for g in sorted(seen, key=order.index):
        both = len(seen[g]) == 2
        for is_ssh in sorted(seen[g]):
            row = {"grade": g, **GRADE_LEGEND[g]}
            if is_ssh:
                row["action"] = SSH_ACTION_OVERRIDES[g]
            if both:
                row["label"] = f"{g} (SSH)" if is_ssh else f"{g} (TLS)"
            rows.append(row)
    return rows


def legend_for(grades, protocol: str | None = None) -> list[dict]:
    """Legend rows for just the grades present, best first."""
    return legend_rows([(protocol, g) for g in grades])


def legend_markdown(grades=None, protocol: str | None = None, pairs=None) -> str:
    if pairs is not None:
        rows = legend_rows(pairs)
    else:
        rows = legend_for(grades if grades is not None else list(GRADE_LEGEND), protocol)
    lines = ["| Grade | Level | What it means | What to do |", "|---|---|---|---|"]
    for r in rows:
        lines.append(f"| **{r.get('label', r['grade'])}** | {r['level']} | {r['plain']} | {r['action']} |")
    return "\n".join(lines)


# Next-level steps. Key: (service, grade). `fix_steps` are {"step", "fact"} pairs; the gap builder
# appends "[fact, checked DATE]" to each step. Never put a product version or a date in a step:
# versions live in FACTS (statement + checked date) and reach the reader through `sources`.
_P = "mlkem768x25519-sha256"
NEXT_LEVEL: dict[tuple[str, str], dict] = {
    ("ssh", "C"): {
        "next_grade": "H768", "blocked": False,
        "fix_steps": [
            {"step": f"Upgrade OpenSSH to a release that has {_P} (check with the verify command).", "fact": "openssh-106"},
            {"step": f"Put {_P} first in KexAlgorithms in sshd_config (and the client config).", "fact": "rfc10042"},
        ],
        "verify": "ssh -Q kex | grep -E 'mlkem|sntrup'", "fact_ids": ["openssh-106", "rfc10042"]},
    ("ssh", "HX"): {
        "next_grade": "H768", "blocked": False,
        "fix_steps": [
            {"step": f"Add {_P} first in KexAlgorithms and keep sntrup761x25519-sha512 as the fallback.", "fact": "openssh-106"},
        ],
        "verify": "ssh -Q kex | grep -E 'mlkem|sntrup'", "fact_ids": ["openssh-106"]},
    ("ssh", "H768"): {
        "next_grade": None, "blocked": True, "blocker_fact_id": "openssh-106", "exception_id": "E-04",
        "revisit": "OpenSSH ships mlkem1024 or ssh-mldsa87 (see cnsa2-profiles)",
        "message": "No higher SSH grade exists to move to. Keep SSH inside the IPsec ML-KEM-1024 core (exception E-04) and revisit when OpenSSH ships mlkem1024.",
        "fix_steps": [], "verify": "Re-probe after each OpenSSH release.", "fact_ids": ["openssh-106", "cnsa2-profiles"]},
    ("ssh", "CPSK"): {
        "next_grade": None, "blocked": False,
        "fix_steps": [
            {"step": "Confirm each peer has a unique 256-bit PSK, kept in a vault, rotated quarterly (profile T wireguard row).", "fact": "wireguard"},
        ],
        "verify": "Check the vault entry and its rotation date for every peer.", "fact_ids": ["wireguard"]},
    ("tls", "C"): {
        "next_grade": "H768", "blocked": False,
        "fix_steps": [
            {"step": "Enable TLS 1.3 on the server or proxy.", "fact": "rfc10024"},
            {"step": "Enable X25519MLKEM768 in the TLS group list (OpenSSL: Groups = X25519MLKEM768:X25519 on both ends).", "fact": "openssl-35"},
        ],
        "verify": "Run pqc_probe_tls again. Expect grade H768.", "fact_ids": ["rfc10024", "openssl-35"]},
    ("tls", "FAIL"): {
        "next_grade": "H768", "blocked": False,
        "fix_steps": [
            {"step": "If the service only offers TLS 1.2, enable TLS 1.3 first; PQ groups exist only in TLS 1.3.", "fact": "rfc10024"},
            {"step": "Then enable X25519MLKEM768 in the TLS group list.", "fact": "openssl-35"},
        ],
        "verify": "Run pqc_probe_tls again with sni set. Expect grade H768.", "fact_ids": ["rfc10024", "openssl-35"]},
    ("tls", "P512"): {
        "next_grade": "H768", "blocked": False,
        "fix_steps": [
            {"step": "Remove MLKEM512 from the TLS group list; it is NIST category 1, below the transition baseline.", "fact": "nist-fips203"},
            {"step": "Enable X25519MLKEM768 (or a stronger hybrid) in the TLS group list.", "fact": "rfc10024"},
        ],
        "verify": "Run pqc_probe_tls again. Expect grade H768 or better.", "fact_ids": ["nist-fips203", "rfc10024"]},
    ("tls", "P768"): {
        "next_grade": "H768", "blocked": False,
        "fix_steps": [
            {"step": "Where the profile requires hybrid key establishment, enable X25519MLKEM768 (or SecP384r1MLKEM1024) alongside or instead of pure MLKEM768.", "fact": "rfc10024"},
        ],
        "verify": "Run pqc_probe_tls again and confirm a hybrid group is in accepted_groups.", "fact_ids": ["rfc10024", "nist-fips203"]},
    ("tls", "H768"): {
        "next_grade": "H1024", "blocked": False,
        "fix_steps": [
            {"step": "OpenSSL: defaults omit SecP384r1MLKEM1024, so set Groups = SecP384r1MLKEM1024:X25519MLKEM768 explicitly on both ends.", "fact": "openssl-35"},
            {"step": "Traefik: add SecP384r1MLKEM1024 to curvePreferences in the tls options.", "fact": "traefik-37"},
            {"step": "Go services: current Go releases enable SecP384r1MLKEM1024 by default; rebuild with a current toolchain.", "fact": "go-tls"},
            {"step": "Windows Schannel: it is off by default; turn it on with Enable-TlsEccCurve for secp384r1_mlkem1024.", "fact": "windows-schannel"},
        ],
        "verify": "Run pqc_probe_tls again. Expect grade H1024.", "fact_ids": ["openssl-35", "traefik-37", "go-tls", "windows-schannel"]},
    ("tls", "H1024"): {
        "next_grade": "S", "blocked": False, "practical": False,
        "message": "Not CNSA 2.0 yet. The NSA TLS profile allows only pure ML-KEM-1024, so a hybrid counts only as a recorded exception (E-15). Pure MLKEM1024 needs support on both ends.",
        "exception_id": "E-15",
        "fix_steps": [], "verify": "Re-probe when your TLS stack lists MLKEM1024.",
        "fact_ids": ["rfc10024", "cnsa2-profiles", "cnsa2-dates"]},
    ("tls", "S"): {
        "next_grade": None, "blocked": False,
        "message": "Key exchange meets CNSA 2.0. Confirm ML-DSA-87 certificates and AES-256 separately; this probe does not prove them.",
        "fix_steps": [], "verify": "Re-probe after upgrades.", "fact_ids": ["cnsa2-profiles"]},
}
_PG_STEP = [{"step": "Set ssl_groups in postgresql.conf, for example 'MLKEM1024:SecP384r1MLKEM1024', then reload.", "fact": "postgres-18"}]
for _g, _n in (("C", "H1024"), ("H768", "H1024"), ("P768", "H1024"), ("P512", "H1024"), ("FAIL", "H1024")):
    NEXT_LEVEL[("postgres", _g)] = {"next_grade": _n, "blocked": False, "fix_steps": _PG_STEP,
                                    "verify": "Run pqc_probe_tls with starttls=postgres again.", "fact_ids": ["postgres-18"]}
NEXT_LEVEL[("postgres", "H1024")] = NEXT_LEVEL[("tls", "H1024")]
NEXT_LEVEL[("postgres", "S")] = NEXT_LEVEL[("tls", "S")]
NEXT_LEVEL[("wireguard", "CPSK")] = NEXT_LEVEL[("ssh", "CPSK")]
NEXT_LEVEL[("wireguard", "C")] = {
    "next_grade": "CPSK", "blocked": False,
    "fix_steps": [{"step": "Generate a unique PSK per peer (wg genpsk), vault it, add PresharedKey on both ends, rotate quarterly.", "fact": "wireguard"}],
    "verify": "Lint the config again with pqc_lint_config.", "fact_ids": ["wireguard"]}
NEXT_LEVEL[("ipsec", "C")] = {
    "next_grade": "S", "blocked": False,
    "fix_steps": [{"step": "Add ke1_mlkem1024 after ecp384 in proposals and esp_proposals, and set ppk_required = yes.", "fact": "strongswan-6"}],
    "verify": "Lint the config again with pqc_lint_config.", "fact_ids": ["strongswan-6"]}
NEXT_LEVEL[("ipsec", "H768")] = {**NEXT_LEVEL[("ipsec", "C")], "fix_steps": [{"step": "Replace ML-KEM-768 with ke1_mlkem1024.", "fact": "strongswan-6"}]}
NEXT_LEVEL[("ipsec", "H1024")] = {**NEXT_LEVEL[("ipsec", "C")], "fix_steps": [{"step": "Put ecp384 first, keep ke1_mlkem1024, set ppk_required = yes.", "fact": "strongswan-6"}]}
NEXT_LEVEL[("ipsec", "S")] = NEXT_LEVEL[("tls", "S")]


log = logging.getLogger("pqc_posture_mcp.standards")


def load_overrides(path: str | None = None) -> str | None:
    """Replace the reference profile and/or exceptions from PQC_PROFILE_FILE (YAML)."""
    path = path or os.environ.get("PQC_PROFILE_FILE")
    if not path:
        return None
    import yaml

    with open(path, encoding="utf-8") as fh:
        data = yaml.safe_load(fh) or {}
    std = data.get("standard")
    if std:
        for prof, rows in std.items():
            if prof not in ("S", "T") or not isinstance(rows, list):
                raise ValueError("standard: keys must be S or T with a list of rows")
            for r in rows:
                if not {"function", "required"} <= set(r):
                    raise ValueError("each standard row needs function and required")
                r.setdefault("exception", "none")
                for key in ("min_grade", "target_grade", "exception_grade"):
                    if key in r and r[key] not in GRADE_LEGEND:
                        raise ValueError(f"{key} must be one of {', '.join(GRADE_LEGEND)}")
            PROFILE_STANDARD[prof] = rows
    exc = data.get("exceptions")
    if exc:
        for e in exc:
            if not {"id", "exception", "control", "trigger"} <= set(e):
                raise ValueError("each exception needs id, exception, control, trigger")
        EXCEPTIONS[:] = exc
    log.info("loaded profile overrides from %s", path)
    return path


def search_facts(query: str, topic: str | None = None, limit: int = 10) -> list[dict]:
    terms = [t for t in query.lower().split() if t]
    scored = []
    for f in FACTS:
        if topic and f["topic"] != topic:
            continue
        hay = (f["id"] + " " + f["statement"]).lower()
        score = sum(hay.count(t) for t in terms) if terms else 1
        if score:
            scored.append((score, f))
    scored.sort(key=lambda x: -x[0])
    return [_with_age(f) for _, f in scored[:limit]]


def _today() -> _dt.date:
    override = os.environ.get("PQC_TODAY")  # for tests and reproducible reports
    return _dt.date.fromisoformat(override) if override else _dt.date.today()


def stale_after_days() -> int:
    try:
        return max(1, int(os.environ.get("PQC_FACT_MAX_AGE_DAYS", DEFAULT_MAX_AGE_DAYS)))
    except ValueError:
        return DEFAULT_MAX_AGE_DAYS


def _with_age(f: dict, today: _dt.date | None = None, max_age: int | None = None) -> dict:
    today = today or _today()
    max_age = max_age or stale_after_days()
    age = (today - _dt.date.fromisoformat(f["checked"])).days
    return dict(f, age_days=age, stale=age > max_age)


def facts_freshness(today: str | None = None, max_age_days: int | None = None) -> dict:
    """Report which facts are older than the freshness window (default 60 days)."""
    day = _dt.date.fromisoformat(today) if today else _today()
    max_age = max_age_days or stale_after_days()
    rows = [_with_age(f, day, max_age) for f in FACTS]
    stale = sorted((r for r in rows if r["stale"]), key=lambda r: -r["age_days"])
    oldest = max(rows, key=lambda r: r["age_days"]) if rows else None
    return {
        "today": day.isoformat(),
        "max_age_days": max_age,
        "total": len(rows),
        "stale_count": len(stale),
        "stale": [{"id": r["id"], "checked": r["checked"], "age_days": r["age_days"],
                   "source": r["source"]} for r in stale],
        "unverified": [r["id"] for r in rows if r["status"] == "UV"],
        "oldest": {"id": oldest["id"], "checked": oldest["checked"]} if oldest else None,
        "ok": not stale,
        "action": ("Re-verify the stale facts against their sources, update statement and "
                   "checked, then re-run." if stale else "All facts are inside the window."),
    }
