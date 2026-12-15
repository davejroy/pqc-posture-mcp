# Mathematical Foundations of `pqc-posture-mcp`

Unlike heuristic security scanners and static checklists, `pqc-posture-mcp` implements **eight deterministic mathematical methods drawn from published research** in pure Python (no external solver dependencies). They give formally checked results across Post-Quantum Cryptography (PQC) migration, Zero-Trust architecture, continuous monitoring, and MCP server security.

---

## 1. Zero-Trust Path & Bottleneck Algebra (Tropical Semirings)
**Module:** [`src/pqc_posture_mcp/zt_graph.py`](../src/pqc_posture_mcp/zt_graph.py) · **Tool:** `zt_analyze_topology`

A Zero-Trust architecture is modeled as a directed, weighted graph $G = (V, E)$ where vertices represent security zones (tagged with trust tier, control-plane status, and crown-jewel status) and edges $e = (u, v)$ carry a PQC grade $g(e)$, NIST SP 800-63B-4 Authentication Assurance Level $\text{aal}(e) \in \{0, 1, 2, 3\}$, and lateral traversal probability $p(e) \in (0, 1]$.

We evaluate $G$ simultaneously over two algebraic semirings:

1. **Tropical Shortest-Path Semiring** $(\mathbb{R}_{\ge 0} \cup \{\infty\}, \min, +)$ with edge weight $w(e) = -\ln p(e) \ge 0$:
   $$\text{Cost}(P) = \sum_{e \in P} (-\ln p(e)) = -\ln \prod_{e \in P} p(e)$$
   Minimizing additive path cost via Dijkstra's algorithm in $O((|V| + |E|)\log|V|)$ yields the **exact maximum-probability lateral attack path** from any untrusted entry point to every crown jewel.
2. **Dual Bottleneck Analysis (Widest-Trust Ceiling + Cycle-Safe Weakest-Link Exposure):**
   - **Widest-Path Semiring** $(\mathcal{L}, \max, \min)$: $\text{BestPath}(s \leadsto t) = \max_{P: s \leadsto t} \min_{e \in P} g(e)$ gives the highest cryptographic floor an honest client can achieve between $s$ and $t$ (exact on directed cyclic graphs).
   - **Cycle-Safe Weakest-Link Exposure:** Forward+reverse reachability finds the minimum-level edge lying on a genuine simple $s \leadsto t$ path (preventing dead-end side-cycles from falsely poisoning security verdicts) and flags NIST SP 800-207 Sec. 3.4.1 **control-plane isolation violations**.

---

## 2. Optimal Micro-Segmentation & PEP Placement (All-Pairs Min-Cut Trees)
**Module:** [`src/pqc_posture_mcp/zt_graph.py`](../src/pqc_posture_mcp/zt_graph.py) · **Tool:** `zt_optimize_segmentation`

To determine the minimal blast-radius boundaries between *every* pair of network zones and the optimal choke points for inserting Policy Enforcement Points (PEPs) or PQC terminators (`ZTPQ-NW-2`):

1. **Exact $s$-$t$ Minimum Cut (Dinic's Algorithm):** Finds the minimum-capacity edge cut separating untrusted sources $S$ from crown jewels $T$ in $O(V^2 E)$ worst-case time (practically near-linear on sparse enterprise zone graphs).
2. **Gusfield's Gomory-Hu Tree Construction (1990):** Computes the **exact all-pairs minimum cut** across all $\binom{|V|}{2}$ zone pairs using only $|V| - 1$ max-flow invocations instead of $\binom{|V|}{2}$, yielding a tree $T_{GH}$ whose minimum-weight edge on the unique tree path between any $u, v \in V$ equals $\lambda(u, v) = \text{min-cut}(u, v)$.

---

## 3. Exact 4D Packet-Header Firewall Verification (Hyper-Rectangle Algebra)
**Module:** [`src/pqc_posture_mcp/fw_verify.py`](../src/pqc_posture_mcp/fw_verify.py) · **Tool:** `zt_verify_firewall_rules`

Stateless ACL / firewall rules match 4-tuples in the discrete packet-header space:
$$\mathcal{H} = [0, 2^{32}-1]_{\text{src}} \times [0, 2^{32}-1]_{\text{dst}} \times [0, 255]_{\text{proto}} \times [0, 65535]_{\text{port}}$$

Each rule $R_i$ defines an axis-aligned 4D hyper-rectangle $B_i \subset \mathcal{H}$ with action $a_i \in \{\text{allow}, \text{deny}\}$. Because firewalls evaluate first-match-wins, the **effective packet space** matched by rule $R_i$ is the exact set difference:
$$E_i = B_i \setminus \bigcup_{j < i} B_j$$

We compute $B \setminus C$ exactly in 4D by orthogonal slab slicing (at most $2d = 8$ disjoint sub-boxes per subtraction):
- If $E_i = \emptyset$, rule $R_i$ is **provably completely shadowed** (dead rule); if a preceding rule has the opposite action, it is a **contradictory security shadow** (e.g., an intended `deny` silently overridden by an earlier broad `allow`).
- Subtracting all explicit rules from $\mathcal{H}$ proves whether an explicit **default-deny** rule (`NIST SP 800-53 SC-7(5)`) covers 100% of unmatched traffic.
- Intersecting effective `allow` boxes against declared Flow Register entries proves **unauthorized lateral leaks** (`check A3 / B2 / B5`).

---

## 4. Stochastic Mosca Inequality & Submodular Migration Scheduling
**Module:** [`src/pqc_posture_mcp/migration_planner.py`](../src/pqc_posture_mcp/migration_planner.py) · **Tool:** `pqc_plan_migration`

### 4.1 Stochastic Mosca Urgency ($X + Y > Z$)
Classical Mosca analysis compares deterministic shelf-life $X$, migration duration $Y$, and CRQC arrival horizon $Z$. Because CRQC arrival time $Z$ is uncertain (cf. Gidney 2025; Babbush, Gidney, Boneh et al. 2026; GRI expert forecasts), we model $Z \sim \text{Weibull}(k, \lambda)$ and compute the exact **Harvest-Now-Decrypt-Later (HNDL) exposure probability**:
$$P_{\text{HNDL}}(X, Y) = P(Z \le X + Y) = 1 - \exp\!\left(-\left(\frac{X + Y}{\lambda}\right)^k\right)$$
weighted by cryptographic vulnerability factor $v(g)$ and business impact $I_i$.

### 4.2 Dependency-Constrained Submodular Knapsack Optimization
Given a finite engineering budget $B$ (hours) and prerequisite DAG $D = (V, A)$ (e.g., internal PKI must migrate before TLS leaves), maximizing total HNDL risk retired subject to $\sum_{i \in S} c_i \le B$ is a **monotone submodular maximization problem over a knapsack constraint** (Khuller–Moss–Naor 1999; Sviridenko 2004). We evaluate **both** the dependency-closure density-greedy schedule $S_{\text{greedy}}$ and the best single feasible dependency closure $S_{\text{single}}$ within budget $B$, returning $\arg\max(F(S_{\text{greedy}}), F(S_{\text{single}}))$ — preventing adversarial knapsack instances where a small high-density task crowds out a large high-impact migration.

---

## 5. Anytime-Valid Sequential Drift Monitoring (E-Processes & E-Detectors)
**Module:** [`src/pqc_posture_mcp/drift.py`](../src/pqc_posture_mcp/drift.py) · **Tool:** `pqc_drift_watch`

Traditional fixed-horizon hypothesis tests (p-values) suffer catastrophic false-alarm inflation under continuous monitoring ("peeking"). Following recent sequential testing theory (**Ramdas et al. 2023; Shin, Ramdas, and Rinaldo 2024**), we maintain **two distinct, exact processes** over binary non-compliance indicators $X_t \in \{0, 1\}$ against composite null $H_0: p \le p_0$ using mixture likelihood ratios $e_t^{(j)} \in \{p_1/p_0, (1-p_1)/(1-p_0)\}$ for $p_1 \in \{0.15, 0.30, 0.50, 0.75\}$:

1. **Non-Resetting Mixture E-Process (True Supermartingale):**
   $$E_t = \frac{1}{|M|} \sum_{j=1}^{|M|} \prod_{s=1}^t e_s^{(j)}$$
   Because $E_t$ never resets to $1$ and $\mathbb{E}_{H_0}[E_t] \le 1$, **Ville's Inequality** guarantees $P_{H_0}(\exists t \ge 1 : E_t \ge 1/\alpha) \le \alpha$, yielding an exact **anytime-valid p-value** $p_t = \min(1, 1/\max_{s \le t} E_s)$.
2. **Exact Page Change-Point E-Detector:**
   $$M_t^{(j)} = \max(1, M_{t-1}^{(j)}) \cdot e_t^{(j)}, \qquad D_t = \frac{1}{|M|} \sum_{j=1}^{|M|} M_t^{(j)}$$
   Restarting *before* multiplying by $e_t^{(j)}$ guarantees an **Average Run Length to false alarm** $\mathbb{E}_{H_0}[\tau] \ge 1/\alpha$ at stopping time $\tau = \inf\{t : D_t \ge 1/\alpha\}$, rapidly catching partial-fleet VIP downgrades (e.g., 1 of 8 load-balanced backends reverting to classical TLS) even after months of clean operation.

---

## 6. Six-Axis Product-Lattice Order Theory & PQC Wire-Size Geometry
**Module:** [`src/pqc_posture_mcp/cert_strength.py`](../src/pqc_posture_mcp/cert_strength.py) · **Tool:** `pqc_compare_posture`

A single 1D numeric ranking of cryptographic states creates policy contradictions—for instance, ranking `SLH-DSA` above `ML-DSA-87` violates **NSA CNSA 2.0** (which approves ML-DSA-87, not SLH-DSA). We replace 1D total orders with a **6-axis product lattice**:
$$\mathcal{L} = L_{\text{kem}} \times L_{\text{hedge}} \times L_{\text{sig}} \times L_{\text{sym}} \times L_{\text{cnsa2}} \times L_{\text{cmvp}}$$
A transition $v_{\text{old}} \to v_{\text{new}}$ is:
- **Strict upgrade** iff $v_{\text{old}} \le v_{\text{new}}$ componentwise with strict inequality on $\ge 1$ axis;
- **Strict regression** iff $v_{\text{new}} \le v_{\text{old}}$ with strict drop on $\ge 1$ axis;
- **Pareto trade-off** (incomparable) iff some axes improve while others regress (surfaced explicitly rather than hidden).

Paired with exact FIPS 203/204/205 wire-size modeling, `estimate_mtu_budget` computes TLS 1.3 ClientHello / ServerHello flight bytes against Ethernet 1,500 B MTU (1,460 B MSS), TCP IW10 (~14.6 KB), and IPv6/UDP 1,280 B IKEv2 fragmentation limits (RFC 7383 / RFC 9370).

---

## 7. Cryptographic Assumption Diversity & SP 800-227 Hybrid Combiners
**Modules:** [`src/pqc_posture_mcp/cbom.py`](../src/pqc_posture_mcp/cbom.py), [`src/pqc_posture_mcp/codescan.py`](../src/pqc_posture_mcp/codescan.py) · **Tool:** `pqc_cbom_diversity`

1. **Hard-Problem Monoculture Quantification:** Classifies CBOM algorithms into underlying mathematical assumption families $\mathcal{F} = \{\text{Module-LWE}, \text{Hash-Based}, \text{Code/NTRU}, \text{ECC}, \text{RSA}, \text{Symmetric}\}$ and computes Shannon entropy $H = -\sum_i q_i \ln q_i$, effective independent families $N_{\text{eff}} = e^H$, and the **Herfindahl-Hirschman Index** $\text{HHI} = \sum_i q_i^2 \in [1/|\mathcal{F}|, 1]$ (flagging single-assumption monoculture risk).
2. **IND-CCA2 Hybrid Combiner Binding (NIST SP 800-227 Sec. 4.6.2 & FIPS 140-3 IG D.S):** Naive $\text{KDF}(K_1 \parallel K_2)$ concatenation does not preserve IND-CCA2 security. Approved combiners must bind both shared secrets, public keys, ciphertexts, and domain context:
   $$\text{Key} = \text{KDF}(K_1 \parallel K_2 \parallel ek_1 \parallel ek_2 \parallel c_1 \parallel c_2 \parallel \text{OtherInput})$$
   CycloneDX 1.6 exports explicitly emit `dependencies` linking every hybrid combiner to its constituent primitives.

---

## 8. Queueing, Sketching, and Graph-Aware Retrieval in the Server Runtime
- **Learning-Augmented Gittins / SRPT Probe Scheduler + AIMD Governor** ([`scheduler.py`](../src/pqc_posture_mcp/scheduler.py)): Orders batch probe targets by historical response latency and failure hazard (eliminating Head-of-Line blocking behind firewalled hosts) while dynamically adjusting per-`/24` subnet concurrency via Additive-Increase / Multiplicative-Decrease grounded in Little's Law ($L = \lambda W$).
- **$O(1)$ GCRA + Keyed HMAC-SHA384 Count-Min Sketch + Page Spray E-Detector** ([`http_guard.py`](../src/pqc_mcp_common/http_guard.py)): Constant-time Theoretical Arrival Time (TAT) leaky-bucket rate limiting paired with a fixed-memory $4 \times 1024$ Count-Min Sketch (Cormode–Muthukrishnan) **keyed with a per-process 256-bit CSPRNG secret (`HMAC-SHA384`)** so open-source code visibility cannot be abused to precompute bucket-collision DoS payloads (Kerckhoffs's principle), plus an exact Page e-detector (`max(1, w) * e_t`) for distributed credential sprays.
- **Hybrid BM25 + 2-Step Personalized PageRank + Reciprocal Rank Fusion** ([`content.py`](../src/pqc_skills_mcp/content.py)): Combines lexical Okapi BM25 scores with 2-step random-walk diffusion over the bipartite skills–standards–checks–tools knowledge graph via RRF ($\text{score}(d) = \sum_r \frac{1}{k + \text{rank}_r(d)}$, $k = 60$).
- **Tamper-Evident SHA-512 / Keyed HMAC-SHA512 Audit Chain & FIPS 204 ML-DSA-87 Signing** ([`audit.py`](../src/pqc_mcp_common/audit.py), [`integrity.py`](../src/pqc_posture_mcp/integrity.py)): Every audit record binds `seq`, `prev_sha512`, and `entry_sha512` (with `O_NOFOLLOW` symlink protection on POSIX). *Threat-boundary note:* an unkeyed hash chain detects partial edits/deletions and requires external WORM/SIEM anchoring to prevent full-file recomputation by a local root attacker; setting `MCP_AUDIT_HMAC_KEY_FILE` adds keyed **HMAC-SHA512** authentication preventing local chain recomputation without the key. Probe results support FIPS 204 `ML-DSA-87` and hybrid `Ed25519+ML-DSA-87` signatures.

---

## Selected References

- NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), August 2024.
- NIST SP 800-227, *Recommendations for Key-Encapsulation Mechanisms*, September 2025.
- NIST FIPS 140-3 Implementation Guidance (IG D.S — Key Encapsulation Mechanisms & Hybrid KEMs; SP 800-90B ESV).
- NIST SP 800-207 (*Zero Trust Architecture*), SP 800-52r2, SP 800-53r5, SP 800-171r3, IR 8547 (Final, Oct 2026).
- NSA CNSA 2.0 Algorithm Suite & FAQ v2.2; OMB M-26-15, EO 14412, EO 14306, OMB M-22-09.
- IETF RFC 9370 (IKEv2 Multiple Key Exchanges), RFC 10024 (Hybrid TLS 1.3 ML-KEM), RFC 10042 (Hybrid SSH ML-KEM).
- Gusfield, D. (1990). *Very Simple Methods for All Pairs Network Flow Analysis*. SIAM J. Comput. 19(1):143–155.
- Shin, J., Ramdas, A., & Rinaldo, A. (2024). *E-detectors: A Nonparametric Framework for Sequential Change Detection*. New England Journal of Statistics in Data Science.
- Cormode, G., & Muthukrishnan, S. (2005). *An Improved Data Stream Summary: The Count-Min Sketch and Its Applications*. Journal of Algorithms 55(1):58–75.
- Gidney, C. (2025). *How to Factor 2048-bit RSA Integers with Less Than a Million Noisy Qubits* (`arXiv:2505.15917`).
- Babbush, R., Gidney, C., Boneh, D., et al. (2026). *Quantum Resource Estimates for 256-bit ECDLP* (`arXiv:2603.28846`).

---

*Authored & maintained by **Tyrvant Technologies LLC** (Veteran-Owned · Certified Texas VetHUB) — [tyrvant.com](https://tyrvant.com)*
