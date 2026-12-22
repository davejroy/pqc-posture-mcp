# Mathematical & Scholarly Foundations of `pqc-posture-mcp`

`pqc-posture-mcp` implements **deterministic algorithms drawn from published research** in pure Python (no external solver dependencies). This document states, for each engine, what is computed exactly, what is a heuristic, and where results are over-approximations.

> **Scope of claims:** The cited results are the published theorems the engines build on; the engines themselves are tested (unit, property and brute-force equivalence tests in `tests/test_math_*.py`), not formally verified. Where an engine is a heuristic or a conservative over-approximation, that is stated explicitly in its section. Every engine fails closed on malformed input (descriptive errors, no silent defaults for unknown IDs or non-finite numbers) and runs under explicit size/work limits.

---

## 0. Quantum Computing & Post-Quantum Cryptography Theory
**Modules:** [`src/pqc_posture_mcp/standards.py`](../src/pqc_posture_mcp/standards.py), [`src/pqc_posture_mcp/codescan_rules.py`](../src/pqc_posture_mcp/codescan_rules.py), [`src/pqc_posture_mcp/cbom.py`](../src/pqc_posture_mcp/cbom.py), [`src/pqc_posture_mcp/certs.py`](../src/pqc_posture_mcp/certs.py)

Every vulnerability classification and CNSA 2.0 policy rule in `pqc-posture-mcp` rests on four foundational quantum and post-quantum results:

1. **Quantum Collapse of Factoring & Discrete Logarithms (Shor, 1997):** Peter Shor demonstrated polynomial-time quantum algorithms for integer factorization and discrete logarithms (*SIAM J. Comput.* 26(5):1484–1509, DOI: [`10.1137/S0097539795293172`](https://doi.org/10.1137/S0097539795293172)). Consequently, RSA, finite-field Diffie-Hellman (DH/DSA), and Elliptic Curve Cryptography (ECDH, ECDSA, Ed25519/X25519) are classified as **quantum-vulnerable** and exposed to **Harvest-Now-Decrypt-Later (HNDL)** attacks. Recent fault-tolerant quantum resource estimates (Gidney 2025, `arXiv:2505.15917`; Babbush, Gidney, Boneh et al. 2026, `arXiv:2603.28846`) quantify physical-qubit budgets for RSA-2048 and 256-bit ECDLP.
2. **Quadratic Search Speedup & Symmetric/Hash Margins (Grover, 1996):** Lov Grover proved an $O(\sqrt{N})$ quantum unstructured-search algorithm (*STOC '96*, DOI: [`10.1145/237814.237866`](https://doi.org/10.1145/237814.237866)). Rather than breaking symmetric ciphers or collision-resistant hashes exponentially, Grover's algorithm halves the asymptotic brute-force key-search exponent—motivating NSA CNSA 2.0's requirement for **AES-256** and **SHA-384 / SHA-512** (flagging AES-128 and SHA-256 as `cnsa-gap` under Profile S while keeping MD5/SHA-1/DES/3DES/RC4/ECB flagged as classically broken today).
3. **Structured Lattice Cryptography (Regev, 2009; Bos et al., 2018; Ducas et al., 2018):** Oded Regev established worst-case-to-average-case reductions for the Learning With Errors (LWE) problem (*J. ACM* 56(6), DOI: [`10.1145/1568318.1568324`](https://doi.org/10.1145/1568318.1568324)). **ML-KEM (NIST FIPS 203)** derives from CRYSTALS-Kyber (Bos et al., *IEEE EuroS&P 2018*, DOI: [`10.1109/EuroSP.2018.00032`](https://doi.org/10.1109/EuroSP.2018.00032), Module-LWE + Fujisaki-Okamoto transform), and **ML-DSA (NIST FIPS 204)** derives from CRYSTALS-Dilithium (Ducas et al., *IACR TCHES 2018(1)*, DOI: [`10.13154/tches.v2018.i1.238-268`](https://doi.org/10.13154/tches.v2018.i1.238-268), Module-LWE / Module-SIS).
4. **Hash-Based Signatures & Assumption Diversity (Bernstein et al., 2019; NIST SP 800-208):** **SLH-DSA (NIST FIPS 205)** derives from SPHINCS+ (Bernstein et al., *ACM CCS 2019*, DOI: [`10.1145/3319535.3363229`](https://doi.org/10.1145/3319535.3363229)), while stateful hash-based **LMS/XMSS** are specified in NIST SP 800-208. Because their security relies solely on cryptographic hash properties rather than lattice assumptions, `pqc_cbom_diversity` models hash-based families separately from Module-LWE to measure cryptographic monoculture risk.

---

## 1. Zero-Trust Path & Bottleneck Algebra (Tropical Semirings)
**Module:** [`src/pqc_posture_mcp/zt_graph.py`](../src/pqc_posture_mcp/zt_graph.py) · **Tool:** `zt_analyze_topology`

A Zero-Trust architecture (NIST SP 800-207, DOI: [`10.6028/NIST.SP.800-207`](https://doi.org/10.6028/NIST.SP.800-207)) is modeled as a directed, weighted graph $G = (V, E)$ where vertices represent security zones (tagged with trust tier, control-plane status, and crown-jewel status) and edges $e = (u, v)$ carry a PQC grade $g(e)$, NIST SP 800-63B-4 Authentication Assurance Level $\text{aal}(e) \in \{0, 1, 2, 3\}$, and lateral traversal probability $p(e) \in (0, 1]$.

We evaluate $G$ simultaneously over two algebraic semirings:

1. **Tropical Shortest-Path Semiring** $(\mathbb{R}_{\ge 0} \cup \{\infty\}, \min, +)$ with edge weight $w(e) = -\ln p(e) \ge 0$:
   $$\text{Cost}(P) = \sum_{e \in P} (-\ln p(e)) = -\ln \prod_{e \in P} p(e)$$
   Minimizing additive path cost via **Dijkstra's algorithm** (Dijkstra, 1959, *Numerische Mathematik* 1:269–271, DOI: [`10.1007/BF01386390`](https://doi.org/10.1007/BF01386390)) in $O((|V| + |E|)\log|V|)$ yields the maximum-probability lateral attack path *under the model's independent per-edge probabilities* from any untrusted entry point to every crown jewel.
2. **Dual Bottleneck Analysis (Widest-Trust Ceiling + Cycle-Safe Weakest-Link Exposure):**
   - **Widest-Path Semiring** $(\mathcal{L}, \max, \min)$: $\text{BestPath}(s \leadsto t) = \max_{P: s \leadsto t} \min_{e \in P} g(e)$ gives the highest cryptographic floor an honest client can achieve between $s$ and $t$ (exact on directed cyclic graphs).
   - **Weakest-Link Exposure (walk semantics):** an edge $(u, v)$ is exposed on $s \leadsto t$ iff $u$ is reachable from $s$ and $t$ is reachable from $v$. Deciding whether an edge lies on some *simple* $s$-$t$ path is NP-hard in directed graphs, so the engine deliberately uses walk semantics, which is exact for walks and **conservative** for simple paths: it never misses an edge an attacker can traverse en route to $t$, and may additionally report edges that only lie on routes revisiting a node (side-cycles that return to the route; such witnesses are marked `weakest_path_is_walk`). Dead ends that cannot reach $t$ are never reported. Results feed NIST SP 800-207 Sec. 3.4.1 **control-plane isolation** checks; the returned violation list is capped (with a total count).

---

## 2. Optimal Micro-Segmentation & PEP Placement (All-Pairs Min-Cut Trees)
**Module:** [`src/pqc_posture_mcp/zt_graph.py`](../src/pqc_posture_mcp/zt_graph.py) · **Tool:** `zt_optimize_segmentation`

To determine the minimal blast-radius boundaries between *every* pair of network zones and the optimal choke points for inserting Policy Enforcement Points (PEPs) or PQC terminators (`ZTPQ-NW-2`):

1. **Exact $s$-$t$ Minimum Cut (Dinic's Algorithm, 1970):** Finds the minimum-capacity edge cut separating untrusted sources $S$ from crown jewels $T$ in $O(V^2 E)$ worst-case time. Edge capacities are $1 + \epsilon \cdot \text{pqc\_level}$ with $\sum \epsilon$-terms $< 1$, so the cut is a minimum-*cardinality* PEP set that prefers weaker links on ties; super-source/sink arcs get a capacity strictly larger than the total of all real edges so they can never be the cheaper cut. `isolated` is decided by reachability, not by the cut size.
2. **Gomory-Hu Tree via Gusfield's Construction (Gomory & Hu, 1961; Gusfield, 1990):** Builds the **exact all-pairs minimum cut tree** across all $\binom{|V|}{2}$ zone pairs using only $|V| - 1$ max-flow invocations instead of $\binom{|V|}{2}$ (Gomory & Hu 1961, *J. SIAM* 9(4):551–570, DOI: [`10.1137/0109047`](https://doi.org/10.1137/0109047); Gusfield 1990, *SIAM J. Comput.* 19(1):143–155, DOI: [`10.1137/0219009`](https://doi.org/10.1137/0219009)). The minimum-weight edge on the unique tree path between any $u, v \in V$ equals $\lambda(u, v) = \text{min-cut}(u, v)$.

---

## 3. 4D Packet-Header Firewall Verification (Hyper-Rectangle Algebra)
**Module:** [`src/pqc_posture_mcp/fw_verify.py`](../src/pqc_posture_mcp/fw_verify.py) · **Tool:** `zt_verify_firewall_rules`

Grounded in geometric data-plane verification (**Header Space Analysis**, Kazemian, Varghese, & McKeown, *USENIX NSDI 2012*), stateless ACL / firewall rules match 4-tuples in the discrete packet-header space (one copy per IP version, IPv6 using $[0, 2^{128}-1]$):
$$\mathcal{H} = [0, 2^{32}-1]_{\text{src}} \times [0, 2^{32}-1]_{\text{dst}} \times [0, 255]_{\text{proto}} \times [0, 65535]_{\text{port}}$$
`any` addresses cover both IPv4 and IPv6; `any` protocol is the full $[0, 255]$ axis. Packets of portless protocols (ICMP, GRE, ESP, …) span the whole port axis, so a port-restricted rule matches only port-bearing protocols (TCP, UDP, SCTP, DCCP, UDP-Lite) and a port given for a portless protocol is ignored.

Each rule $R_i$ defines a union of axis-aligned 4D hyper-rectangles $B_i \subset \mathcal{H}$ with action $a_i \in \{\text{allow}, \text{deny}\}$. Because firewalls evaluate first-match-wins, the **effective packet space** matched by rule $R_i$ is the exact set difference:
$$E_i = B_i \setminus \bigcup_{j < i} B_j$$

We compute $B \setminus C$ exactly in 4D by orthogonal slab slicing (at most $2d = 8$ disjoint sub-boxes per subtraction):
- If $E_i = \emptyset$, rule $R_i$ is **completely shadowed** (dead rule); if a preceding rule has the opposite action, it is a **contradictory shadow** (e.g., an intended `deny` silently overridden by an earlier broad `allow`).
- A non-shadowed rule is **redundant** if every packet in $E_i$ would receive the same explicit action from later rules were $R_i$ deleted; partially overlapping opposite-action rules are reported as **correlation** anomalies and later broad rules over earlier opposite-action exceptions as **generalization** (Al-Shaer & Hamed 2004).
- Subtracting the rules in order from $\mathcal{H}$ (for each IP version the ruleset names) finds the rule that empties the space; an **explicit default deny** (`NIST SP 800-53 SC-7(5)`) exists iff that rule is a `deny`.
- Each Flow Register entry is evaluated first-match; $\bigcup_{a_i = \text{allow}} E_i$ minus the register boxes is reported per rule as **unauthorized exposure** (`check A3`). Broad sources reaching configurable management ports and any-protocol subnet-to-subnet allows are flagged separately.
- All box arithmetic runs under a box-operation budget and a per-subtraction fragment cap. If either is hit, results are sound over-approximations, `proof_exact` is `false`, and a `verification_budget_exceeded` finding is emitted.

The shadowing, redundancy, default-deny, flow-verdict and exposure results are checked in the test suite against a brute-force first-match evaluator over every header-space equivalence class of randomly generated rulesets.

---

## 4. Stochastic Mosca Inequality & Submodular Migration Scheduling
**Module:** [`src/pqc_posture_mcp/migration_planner.py`](../src/pqc_posture_mcp/migration_planner.py) · **Tool:** `pqc_plan_migration`

### 4.1 Stochastic Mosca Urgency ($X + Y > Z$)
Michele Mosca's inequality (*IEEE Security & Privacy* 16(5):38–41, 2018, DOI: [`10.1109/msp.2018.3761723`](https://doi.org/10.1109/msp.2018.3761723)) compares data shelf-life $X$ (asset field `shelf_life_years`), migration duration $Y$ (`migration_years`), and CRQC arrival horizon $Z$. Because $Z$ is uncertain (cf. Gidney 2025; Babbush, Gidney, Boneh et al. 2026), we model $Z \sim \text{Weibull}(k, \lambda)$ from the origin year 2026 and, in the planning year (offset $o = \text{current\_year} - 2026 \ge 0$), condition on no CRQC having arrived yet:
$$P_{\text{HNDL}}(X, Y) = P(Z \le o + X + Y \mid Z > o) = 1 - \exp\!\left(-\left[\left(\frac{o + X + Y}{\lambda}\right)^k - \left(\frac{o}{\lambda}\right)^k\right]\right)$$
weighted by cryptographic vulnerability factor $v(g)$ and business impact $I_i$. The Weibull parameters are a calibrated assumption, not an estimate with stated confidence.

### 4.2 Dependency-Constrained Budgeted Coverage (Heuristic, Exact for Small Instances)
Given a finite engineering budget $B$ (hours) and prerequisite DAG $D = (V, A)$ (e.g., internal PKI must migrate before TLS leaves), maximizing total HNDL risk retired subject to $\sum_{i \in S} c_i \le B$ is a **monotone submodular maximization problem over a knapsack constraint** (Khuller, Moss, & Naor 1999, *Inf. Process. Lett.* 70(1):39–45, DOI: [`10.1016/S0020-0190(99)00031-9`](https://doi.org/10.1016/S0020-0190(99)00031-9); Sviridenko 2004, *Oper. Res. Lett.* 32(1):41–43, DOI: [`10.1016/S0167-6377(03)00062-2`](https://doi.org/10.1016/S0167-6377(03)00062-2)). The planner evaluates **both** the dependency-closure density-greedy schedule $S_{\text{greedy}}$ (with a small deadline-urgency multiplier on the density) and the best single feasible dependency closure $S_{\text{single}}$ within budget $B$, returning $\arg\max(F(S_{\text{greedy}}), F(S_{\text{single}}))$—which prevents instances where a small high-density task crowds out a large high-impact migration. **Guarantee:** for plain budgeted coverage (no precedence, no urgency weighting) this rule is the Khuller-Moss-Naor variant with ratio $(1 - 1/\sqrt{e}) \approx 0.39$; with precedence constraints and urgency weighting there is **no approximation guarantee** and the result is a deterministic heuristic. When at most 15 assets are eligible, the planner additionally enumerates every precedence-closed subset and returns an optimal selection (`optimality` reports which case applied). Ancestor closures are precomputed and bundle costs/gains maintained incrementally, so a 500-asset plan runs in well under a second; duplicate IDs, unknown prerequisites, cycles and non-finite or out-of-range numbers are rejected.

---

## 5. Anytime-Valid Sequential Drift Monitoring (E-Processes & E-Detectors)
**Module:** [`src/pqc_posture_mcp/drift.py`](../src/pqc_posture_mcp/drift.py) · **Tool:** `pqc_drift_watch`

Traditional fixed-horizon hypothesis tests (p-values) suffer false-alarm inflation under continuous monitoring ("peeking"). Following **Safe Anytime-Valid Inference (SAVI)** (Ramdas, Grünwald, Vovk, & Shafer 2023, *Statistical Science* 38(4):576–601, DOI: [`10.1214/23-STS894`](https://doi.org/10.1214/23-STS894)) and **nonparametric sequential change detection** (Shin, Ramdas, & Rinaldo 2024, *NEJSDS* 2(2):215–228, DOI: [`10.51387/23-NEJSDS51`](https://doi.org/10.51387/23-NEJSDS51)), we maintain **two distinct processes** over binary non-compliance indicators $X_t \in \{0, 1\}$ against composite null $H_0: p \le p_0$ using mixture likelihood ratios $e_t^{(j)} \in \{p_1/p_0, (1-p_1)/(1-p_0)\}$ for $p_1 \in \{0.15, 0.30, 0.50, 0.75\}$:

1. **Non-Resetting Mixture E-Process (Supermartingale):**
   $$E_t = \frac{1}{|M|} \sum_{j=1}^{|M|} \prod_{s=1}^t e_s^{(j)}$$
   Because $E_t$ never resets to $1$ and $\mathbb{E}_{H_0}[E_t] \le 1$, **Ville's Inequality** (Ville, 1939) gives $P_{H_0}(\exists t \ge 1 : E_t \ge 1/\alpha) \le \alpha$, yielding an **anytime-valid p-value** $p_t = \min(1, 1/\max_{s \le t} E_s)$.
2. **Page Change-Point E-Detector:**
   $$M_t^{(j)} = \max(1, M_{t-1}^{(j)}) \cdot e_t^{(j)}, \qquad D_t = \frac{1}{|M|} \sum_{j=1}^{|M|} M_t^{(j)}$$
   Restarting *before* multiplying by $e_t^{(j)}$ yields an **Average Run Length to false alarm** $\mathbb{E}_{H_0}[\tau] \ge 1/\alpha$ at stopping time $\tau = \inf\{t : D_t \ge 1/\alpha\}$, catching partial-fleet VIP downgrades (e.g., 1 of 8 load-balanced backends reverting to classical TLS) even after months of clean operation.

   **What $\alpha$ means:** for the detector, $\alpha$ sets the threshold $1/\alpha$ and bounds the *mean* time to a false alarm; it is **not** a per-run false-alarm probability. Over long compliant histories the detector will eventually alarm (in simulation at $p = p_0 = 0.02$, $\alpha = 0.01$, roughly two thirds of 1,000-probe streams alarm, while the mean run length stays far above $1/\alpha$). A probability bound over the whole stream comes only from the e-process p-value above. Probe errors (`FAIL` or missing grades) and unrecognized grades are counted separately and are not treated as downgrades.

---

## 6. Six-Axis Product-Lattice Order Theory & PQC Wire-Size Geometry
**Module:** [`src/pqc_posture_mcp/cert_strength.py`](../src/pqc_posture_mcp/cert_strength.py) · **Tool:** `pqc_compare_posture`

A single 1D numeric ranking of cryptographic states creates policy contradictions—for instance, ranking `SLH-DSA` above `ML-DSA-87` violates **NSA CNSA 2.0** (which approves ML-DSA-87, not SLH-DSA). We replace 1D total orders with a **6-axis product lattice**:
$$\mathcal{L} = L_{\text{kem}} \times L_{\text{hedge}} \times L_{\text{sig}} \times L_{\text{sym}} \times L_{\text{cnsa2}} \times L_{\text{cmvp}}$$
The CNSA 2.0 axis is fail-closed: the strict level requires a pure ML-KEM-1024 grade (`S`), a positively identified ML-DSA-87 leaf (not SLH-DSA, not unknown/unparsed/weak), and confirmed AES-256. A transition $v_{\text{old}} \to v_{\text{new}}$ is:
- **Strict upgrade** iff $v_{\text{old}} \le v_{\text{new}}$ componentwise with strict inequality on $\ge 1$ axis;
- **Strict regression** iff $v_{\text{new}} \le v_{\text{old}}$ with strict drop on $\ge 1$ axis;
- **Pareto trade-off** (incomparable) iff some axes improve while others regress (surfaced explicitly rather than hidden).

Paired with FIPS 203/204/205 wire-size modeling, `estimate_mtu_budget` evaluates TLS 1.3 ClientHello / ServerHello flight bytes against Ethernet 1,500 B MTU (1,460 B MSS), TCP IW10 (~14.6 KB), and IPv6/UDP 1,280 B IKEv2 fragmentation limits (RFC 7383 / RFC 9370).

---

## 7. Cryptographic Assumption Diversity & IND-CCA2 Hybrid KEM Combiners
**Modules:** [`src/pqc_posture_mcp/cbom.py`](../src/pqc_posture_mcp/cbom.py), [`src/pqc_posture_mcp/codescan.py`](../src/pqc_posture_mcp/codescan.py) · **Tool:** `pqc_cbom_diversity`

1. **Hard-Problem Monoculture Quantification (Shannon, 1948):** Classifies CBOM algorithm names (case-insensitive, parameter-set and hybrid names decomposed into every constituent, e.g. `sntrup761x25519-sha512` → NTRU Prime + ECDLP) into asymmetric assumption families $\mathcal{F} = \{\text{Module-LWE}, \text{Module-LWE/SIS}, \text{Hash-Based}, \text{Code-Based}, \text{NTRU Prime}, \text{NTRU lattice}, \text{plain LWE}, \text{ECDLP}, \text{Factoring}\}$ (unclassified names are listed in the output) and computes **Shannon entropy** $H = -\sum_i q_i \ln q_i$ (Shannon 1948, *Bell Syst. Tech. J.* 27(3):379–423, DOI: [`10.1002/j.1538-7305.1948.tb01338.x`](https://doi.org/10.1002/j.1538-7305.1948.tb01338.x)), effective independent families $N_{\text{eff}} = e^H$, and the **Herfindahl-Hirschman Index** $\text{HHI} = \sum_i q_i^2 \in [1/|\mathcal{F}|, 1]$ (flagging single-assumption monoculture when the post-quantum-family $\text{HHI} \ge 0.85$).
2. **IND-CCA2 Hybrid Combiner Binding (Giacon, Heuer, & Poettering, 2018; NIST SP 800-227 Sec. 4.6.2):** Giacon, Heuer, and Poettering (*PKC 2018*, DOI: [`10.1007/978-3-319-76578-5_7`](https://doi.org/10.1007/978-3-319-76578-5_7)) proved that naive $\text{KDF}(K_1 \parallel K_2)$ concatenation fails to preserve IND-CCA2 security if one component KEM is malleable. Approved combiners (NIST SP 800-227 Sec. 4.6.2; FIPS 140-3 IG D.S) must bind both shared secrets, public encapsulation keys, ciphertexts, and domain context:
   $$\text{Key} = \text{KDF}(K_1 \parallel K_2 \parallel ek_1 \parallel ek_2 \parallel c_1 \parallel c_2 \parallel \text{OtherInput})$$
   CycloneDX 1.6 exports emit explicit `dependencies` linking every hybrid combiner to its constituent primitives, and `codescan_ast.py` detects naive `KDF(K1 + K2)` concatenations statically.

---

## 8. Queueing, Sketching, and Graph-Aware Retrieval in the Server Runtime
- **Learning-Augmented Gittins / SRPT Probe Scheduler + AIMD Governor** ([`scheduler.py`](../src/pqc_posture_mcp/scheduler.py)): Orders batch probe targets by historical response latency and failure hazard (eliminating Head-of-Line blocking behind firewalled hosts) while dynamically adjusting per-`/24` subnet concurrency via Additive-Increase / Multiplicative-Decrease grounded in **Little's Law** ($L = \lambda W$, Little 1961, *Operations Research* 9(3):383–387, DOI: [`10.1287/opre.9.3.383`](https://doi.org/10.1287/opre.9.3.383)).
- **$O(1)$ GCRA + Keyed HMAC-SHA384 Count-Min Sketch + Page Spray E-Detector** ([`http_guard.py`](../src/pqc_mcp_common/http_guard.py)): Constant-time Theoretical Arrival Time (TAT) leaky-bucket rate limiting paired with a fixed-memory $4 \times 1024$ **Count-Min Sketch** (Cormode & Muthukrishnan 2005, *J. Algorithms* 55(1):58–75, DOI: [`10.1016/j.jalgor.2003.12.001`](https://doi.org/10.1016/j.jalgor.2003.12.001)) **keyed with a per-process 256-bit CSPRNG secret (`HMAC-SHA384`)** so open-source code visibility cannot be abused to precompute bucket-collision DoS payloads (Kerckhoffs's principle), plus a Page e-detector (`max(1, w) * e_t`) for distributed credential sprays.
- **Hybrid BM25 + Entity-Graph Spreading + Weighted Rank Fusion** ([`content.py`](../src/pqc_skills_mcp/content.py)): Combines lexical **Okapi BM25** scores (Robertson & Zaragoza 2009, *Foundations and Trends in Information Retrieval* 3(4):333–389, DOI: [`10.1561/1500000019`](https://doi.org/10.1561/1500000019)) with a single, undamped section → entity → section score spread over the skills–standards–checks–tools graph (seeded by the top-10 BM25 hits; PageRank-inspired, not an iterated Personalized PageRank), fused by a weighted **Reciprocal Rank Fusion** (Cormack, Clarke, & Büttcher 2009, *ACM SIGIR '09*, pp. 758–759, DOI: [`10.1145/1571941.1572114`](https://doi.org/10.1145/1571941.1572114)): $\text{score}(d) = 100\left(\frac{1}{k + \text{rank}_{\text{bm25}}(d)} + \frac{0.45}{k + \text{rank}_{\text{graph}}(d)}\right) + 0.15 \cdot \text{BM25}(d)$ with $k = 60$; the BM25 tie-break term means the ordering is close to, but not exactly, pure RRF.
- **Tamper-Evident SHA-512 / Keyed HMAC-SHA512 Audit Chain & FIPS 204 ML-DSA-87 Signing** ([`audit.py`](../src/pqc_mcp_common/audit.py), [`integrity.py`](../src/pqc_posture_mcp/integrity.py)): Every audit record binds `seq`, `prev_sha512`, and `entry_sha512` (with `O_NOFOLLOW` symlink protection on POSIX). *Threat-boundary note:* an unkeyed hash chain detects partial edits/deletions and requires external WORM/SIEM anchoring to prevent full-file recomputation by a local root attacker; setting `MCP_AUDIT_HMAC_KEY_FILE` adds keyed **HMAC-SHA512** authentication preventing local chain recomputation without the key. Probe results support FIPS 204 `ML-DSA-87` and hybrid `Ed25519+ML-DSA-87` signatures.

---

## 9. Static Program Analysis & Deterministic Multi-Format Auditing
**Modules:** [`src/pqc_posture_mcp/codescan_ast.py`](../src/pqc_posture_mcp/codescan_ast.py), [`src/pqc_posture_mcp/codescan_structured.py`](../src/pqc_posture_mcp/codescan_structured.py), [`src/pqc_posture_mcp/codescan_docs.py`](../src/pqc_posture_mcp/codescan_docs.py), [`src/pqc_posture_mcp/cnsa_score.py`](../src/pqc_posture_mcp/cnsa_score.py), [`src/pqc_posture_mcp/sbom_bridge.py`](../src/pqc_posture_mcp/sbom_bridge.py)

1. **Python Abstract Syntax Tree (AST) & Intra-Scope Constant Propagation:** Rather than brittle line regexes, `codescan_ast.py` parses Python source into an AST (`ast.parse`), tracks intra-scope constant bindings (`key_size`, curves, hash names, TLS version floors, JWT options), resolves multi-line API calls, and eliminates false positives on comments, docstrings, and regex-pattern definitions.
2. **Linear-Time Lexical Comment Stripping & Bounded Structured Parsing:** Multi-language source files are pre-tokenized in a single $O(n)$ pass to separate code from comments while still scanning raw text for leaked keys; YAML/JSON/TOML/HCL/Dockerfile/proxy/PEM/Jupyter parsers enforce strict document, alias, cell, and node caps to prevent YAML-bomb and algorithmic-complexity DoS (OWASP LLM10).
3. **Deterministic 5-Pillar CNSA 2.0 Additive Scorecard (`cnsa_score.py`):** Maps production findings, committed secrets, CBOM grades, and SBOM version blockers across five equal 20-point pillars (*Key Establishment, Signatures, Symmetric & Hash, Protocol Floor, Agility & Hygiene*) into a reproducible $0\text{–}100$ score (`A+`–`F`), isolating `test` and `doc-snippet` contexts from production verdict escalation.

---

## Verified Academic & Standards Bibliography

### Quantum Computing & Cryptanalysis
- Shor, P. W. (1997). *Polynomial-Time Algorithms for Prime Factorization and Discrete Logarithms on a Quantum Computer*. SIAM J. Comput. 26(5):1484–1509. DOI: [`10.1137/S0097539795293172`](https://doi.org/10.1137/S0097539795293172).
- Grover, L. K. (1996). *A Fast Quantum Mechanical Algorithm for Database Search*. Proc. 28th ACM STOC, pp. 212–219. DOI: [`10.1145/237814.237866`](https://doi.org/10.1145/237814.237866).
- Mosca, M. (2018). *Cybersecurity in an Era with Quantum Computers: Will We Be Ready?* IEEE Security & Privacy 16(5):38–41. DOI: [`10.1109/msp.2018.3761723`](https://doi.org/10.1109/msp.2018.3761723).
- Gidney, C. (2025). *How to Factor 2048-bit RSA Integers with Less Than a Million Noisy Qubits*. `arXiv:2505.15917`.
- Babbush, R., Gidney, C., Boneh, D., et al. (2026). *Quantum Resource Estimates for 256-bit ECDLP*. `arXiv:2603.28846`.

### Post-Quantum Cryptography & Hybrid KEM Combiners
- Regev, O. (2009). *On Lattices, Learning with Errors, Random Linear Codes, and Cryptography*. Journal of the ACM 56(6):1–40. DOI: [`10.1145/1568318.1568324`](https://doi.org/10.1145/1568318.1568324).
- Bos, J. W., Ducas, L., Kiltz, E., Lepoint, T., Lyubashevsky, V., Schanck, J. M., Schwabe, P., Seiler, G., & Stehlé, D. (2018). *CRYSTALS - Kyber: A CCA-Secure Module-Lattice-Based KEM*. IEEE EuroS&P 2018. DOI: [`10.1109/EuroSP.2018.00032`](https://doi.org/10.1109/EuroSP.2018.00032).
- Ducas, L., Kiltz, E., Lepoint, T., Lyubashevsky, V., Schwabe, P., Seiler, G., & Stehlé, D. (2018). *CRYSTALS-Dilithium: A Lattice-Based Digital Signature Scheme*. IACR TCHES 2018(1):238–268. DOI: [`10.13154/tches.v2018.i1.238-268`](https://doi.org/10.13154/tches.v2018.i1.238-268).
- Bernstein, D. J., Hülsing, A., Kölbl, S., Niederhagen, R., Rijneveld, J., & Schwabe, P. (2019). *The SPHINCS+ Signature Framework*. ACM CCS 2019. DOI: [`10.1145/3319535.3363229`](https://doi.org/10.1145/3319535.3363229).
- Giacon, F., Heuer, F., & Poettering, B. (2018). *KEM Combiners*. Public-Key Cryptography — PKC 2018. DOI: [`10.1007/978-3-319-76578-5_7`](https://doi.org/10.1007/978-3-319-76578-5_7).

### Graph Theory, Network Verification & Combinatorial Optimization
- Dijkstra, E. W. (1959). *A Note on Two Problems in Connexion with Graphs*. Numerische Mathematik 1:269–271. DOI: [`10.1007/BF01386390`](https://doi.org/10.1007/BF01386390).
- Gomory, R. E., & Hu, T. C. (1961). *Multi-Terminal Network Flows*. J. SIAM 9(4):551–570. DOI: [`10.1137/0109047`](https://doi.org/10.1137/0109047).
- Gusfield, D. (1990). *Very Simple Methods for All Pairs Network Flow Analysis*. SIAM J. Comput. 19(1):143–155. DOI: [`10.1137/0219009`](https://doi.org/10.1137/0219009).
- Kazemian, P., Varghese, G., & McKeown, N. (2012). *Header Space Analysis: Static Checking for Networks*. USENIX NSDI 2012.
- Al-Shaer, E. S., & Hamed, H. H. (2004). *Modeling and Management of Firewall Policies*. IEEE Transactions on Network and Service Management 1(1).
- Khuller, S., Moss, A., & Naor, J. (1999). *The Budgeted Maximum Coverage Problem*. Information Processing Letters 70(1):39–45. DOI: [`10.1016/S0020-0190(99)00031-9`](https://doi.org/10.1016/S0020-0190(99)00031-9).
- Sviridenko, M. (2004). *A Note on Maximizing a Submodular Set Function Subject to a Knapsack Constraint*. Operations Research Letters 32(1):41–43. DOI: [`10.1016/S0167-6377(03)00062-2`](https://doi.org/10.1016/S0167-6377(03)00062-2).

### Sequential Statistics, Information Theory, Streaming & Retrieval
- Shannon, C. E. (1948). *A Mathematical Theory of Communication*. Bell System Technical Journal 27(3):379–423. DOI: [`10.1002/j.1538-7305.1948.tb01338.x`](https://doi.org/10.1002/j.1538-7305.1948.tb01338.x).
- Little, J. D. C. (1961). *A Proof for the Queuing Formula: $L = \lambda W$*. Operations Research 9(3):383–387. DOI: [`10.1287/opre.9.3.383`](https://doi.org/10.1287/opre.9.3.383).
- Cormode, G., & Muthukrishnan, S. (2005). *An Improved Data Stream Summary: The Count-Min Sketch and Its Applications*. Journal of Algorithms 55(1):58–75. DOI: [`10.1016/j.jalgor.2003.12.001`](https://doi.org/10.1016/j.jalgor.2003.12.001).
- Robertson, S. E., & Zaragoza, H. (2009). *The Probabilistic Relevance Framework: BM25 and Beyond*. Foundations and Trends in Information Retrieval 3(4):333–389. DOI: [`10.1561/1500000019`](https://doi.org/10.1561/1500000019).
- Cormack, G. V., Clarke, C. L. A., & Büttcher, S. (2009). *Reciprocal Rank Fusion Outperforms Condorcet and Individual Rank Learning Methods*. ACM SIGIR '09, pp. 758–759. DOI: [`10.1145/1571941.1572114`](https://doi.org/10.1145/1571941.1572114).
- Ramdas, A., Grünwald, P., Vovk, V., & Shafer, G. (2023). *Game-Theoretic Statistics and Safe Anytime-Valid Inference*. Statistical Science 38(4):576–601. DOI: [`10.1214/23-STS894`](https://doi.org/10.1214/23-STS894).
- Shin, J., Ramdas, A., & Rinaldo, A. (2024). *E-detectors: A Nonparametric Framework for Sequential Change Detection*. New England Journal of Statistics in Data Science 2(2):215–228. DOI: [`10.51387/23-NEJSDS51`](https://doi.org/10.51387/23-NEJSDS51).

### Federal, Cryptographic & IETF Standards
- NIST FIPS 203 (ML-KEM, DOI: [`10.6028/NIST.FIPS.203`](https://doi.org/10.6028/NIST.FIPS.203)), FIPS 204 (ML-DSA, DOI: [`10.6028/NIST.FIPS.204`](https://doi.org/10.6028/NIST.FIPS.204)), FIPS 205 (SLH-DSA, DOI: [`10.6028/NIST.FIPS.205`](https://doi.org/10.6028/NIST.FIPS.205)), August 2024.
- NIST SP 800-227 (*Recommendations for Key-Encapsulation Mechanisms*, September 2025), SP 800-208 (*Stateful Hash-Based Signatures*, DOI: [`10.6028/NIST.SP.800-208`](https://doi.org/10.6028/NIST.SP.800-208)), SP 800-207 (*Zero Trust Architecture*, DOI: [`10.6028/NIST.SP.800-207`](https://doi.org/10.6028/NIST.SP.800-207)), SP 800-52r2 (DOI: [`10.6028/NIST.SP.800-52r2`](https://doi.org/10.6028/NIST.SP.800-52r2)), IR 8547 (Final, Oct 2026, DOI: [`10.6028/NIST.IR.8547`](https://doi.org/10.6028/NIST.IR.8547)).
- NIST FIPS 140-3 Implementation Guidance (IG D.S — Key Encapsulation Mechanisms & Hybrid KEMs; SP 800-90B ESV).
- NSA CNSA 2.0 Algorithm Suite & FAQ v2.2; OMB M-26-15, EO 14412, EO 14306, OMB M-22-09.
- IETF RFC 9370 (IKEv2 Multiple Key Exchanges), RFC 9881 (X.509 ML-DSA), RFC 9909 (X.509 SLH-DSA), RFC 9935 (X.509 ML-KEM), RFC 9964 (JOSE/COSE ML-DSA), RFC 10024 (Hybrid TLS 1.3 ML-KEM), RFC 10042 (Hybrid SSH ML-KEM).

---

*Authored & maintained by **Tyrvant Technologies LLC** (Veteran-Owned · Certified Texas VetHUB) — [tyrvant.com](https://tyrvant.com)*
