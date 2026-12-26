# Segmentation design review

Review a post-quantum zero trust micro-segmentation design before you build it, or while you roll it out.

You write the design once, in a small vendor-neutral file. The review checks it against 35 fixed rules and tells you what breaks, what the design does not say, and what it claims but nobody has tested. The same file always gives the same answer. No model takes part in the decision.

It is one more mode of an existing tool: `pqc_verify_zero_trust` with `mode="design"`. It also runs as a plain command, `pqc-review-segmentation`, with no model and no network.

## The idea

Micro-segmentation and post-quantum cryptography fail in different ways, and each hides the other's gap.

- **Segmentation limits reach.** If one workload is taken over, how many others can it talk to?
- **Post-quantum key exchange limits time.** If someone records today's traffic, can they read it in ten years?
- **Identity joins the two.** An enforcement point that trusts an address enforces very little. One that trusts a certificate is only as strong as the authority that signed it.

Three consequences shape the rules:

1. **The control plane comes first.** The policy engine, certificate authority, key store and sign-in service decide who gets in. If an attacker can reach them, the cryptography does not matter.
2. **Key delivery sets the ceiling.** A flow with ML-KEM-1024 is no safer than the channel that delivered its private key or pre-shared key.
3. **Key exchange and signatures are different deadlines.** Recorded traffic is a problem today. A forged signature needs a working quantum computer at the time of the attack. The review ranks them that way.

## Run it

```bash
pqc-review-segmentation examples/segmentation-review/before.yaml
pqc-review-segmentation examples/segmentation-review/after.yaml --profile S
pqc-review-segmentation design.yaml --format json --fail-on high
```

Exit codes: `0` reviewed, `1` the `--fail-on` gate was hit, `2` the design could not be read.

From an MCP client, allow one folder and ask for the review by path:

```bash
export PQC_CODE_SCAN_ROOTS="$HOME/designs"
```

> Use `pqc_verify_zero_trust` with `mode='design'`, `design_path` set to my design file and `alias_ids` on. Show the open findings, then the questions.

## Keep a real design private

| Way to run it | What a model sees |
|---|---|
| `pqc-review-segmentation` | Nothing. No model, no network. |
| `design_path` with `alias_ids` | The path you typed, and findings that say `S1`, `W3` or `F2`. |
| `design_path` alone | Findings with your real ids. The file itself is not pasted into the chat. |
| `design` inline | The whole design. Use made-up names. |
| `pqc-remote-mcp` on someone else's host | The whole design, and so does that host. Use made-up names. |

With `alias_ids`, the label is the position in your file: `F2` is the second flow. Counts, port numbers and algorithm names still show.

The review opens no sockets, runs no commands, writes no files and keeps nothing. Owner names, reasons and controls are checked for presence and never repeated. A design that contains something shaped like a secret is refused.

## The design file

YAML or JSON, schema `pqc-segmentation-design/1`. Unknown keys are refused, so a typo cannot turn into a silent pass. A value you do not know should be `unknown`, or left out. Both are reported as questions.

| Section | Fields |
|---|---|
| top level | `schema`, `system`, `profile` (`S` or `T`) |
| `segments` | `id`, `tier` (`untrusted`, `user`, `workload`, `sensitive`, `control`), `ingress_default`, `egress_default`, `intra_segment` (`deny`, `allow`), `cidrs` |
| `workloads` | `id`, `segment`, `role` (`workload`, `admin`, `pdp`, `ca`, `kms`, `idp`, `dns`, `logging`), `credential_ttl_hours`, `address`, `k8s` (`namespace`, `labels`, `namespace_labels`, `ports`) |
| `enforcement` | `id`, `kind` (`host`, `node`, `sidecar`, `hypervisor`, `cloud`, `gateway`, `network`), `segments`, `mode` (`enforce`, `monitor`), `on_failure` (`closed`, `open`), `logs` |
| `flows` | `id`, `src`, `dst`, `proto`, `port`, `transport`, `kex`, `kex_evidence` (`probed`, `configured`, `declared`), `fallback`, `decrypted_on_path`, `onward_kex`, `psk_delivery`, `cipher`, `auth`, `auth_sig`, `authorize_on` (`identity`, `network`), `shelf_life_years`, `carries_keys`, `owner`, `purpose` |
| `trust_anchors` | `id`, `alg`, `expires` |
| `operations` | `break_glass_tested`, `rollback_plan`, `monitor_first` |
| `exceptions` | `id`, `rule`, `targets`, `owner`, `expires`, `control`, `reason` |
| optional policy | `policy_files` or `network_policies` (Kubernetes NetworkPolicy), `firewall_rules` (ordered: `id`, `action`, `src`, `dst`, `proto`, `port`) |

`src` and `dst` name a workload or a whole segment. `kex` takes the names your product uses, such as `X25519MLKEM768`. Two complete files are in [`examples/segmentation-review/`](../examples/segmentation-review/).

## Read the result

| Verdict | Meaning |
|---|---|
| `not_ready` | At least one critical or high finding is open. |
| `incomplete` | Nothing critical or high is open, but the design leaves questions that could hide one. |
| `needs_work` | Medium findings are open. |
| `unproven` | The design is right on paper. Some claims have not been probed. |
| `no_open_findings` | No rule at medium or above is open. This is not proof that the network is secure. |

Each finding is `open`, `accepted`, `unknown` or `unproven`. An exception needs a rule, targets, an owner, an expiry date and a compensating control. Critical findings cannot be accepted. An expired exception reopens the finding.

The result also gives an order of work (contain, protect keys, stop recordable traffic, make enforcement safe, prove it, then move signatures) and a reach table: how many workloads each one can get to, directly and in steps.

## Rules

"Project practice" means the rule is this project's judgement and no standard is claimed for it. Severity depends on the design. The thresholds behind it, such as how many hours count as a long-lived credential, are project practice too.

| Rule | Finding | Source fact |
|---|---|---|
| SEG-01 | Segment does not deny by default | `nist-sp800-207`, `nsa-zig-network` |
| SEG-02 | Segment can be reached without an enforcing policy enforcement point | `nist-sp800-207`, `nist-sp800-207a` |
| SEG-03 | Enforcement point only watches | `cisa-microsegmentation` |
| SEG-04 | Enforcement point fails open | `nist-sp800-207a` |
| SEG-05 | Traffic inside the segment is not controlled | `cisa-microsegmentation`, `nist-sp800-207a` |
| SEG-06 | Flow is broader than one service | `nist-sp800-207` |
| SEG-07 | Control-plane service shares a segment with ordinary workloads | `nist-sp800-207` |
| SEG-08 | Control plane is on a path from an untrusted or user segment | `nist-sp800-207` |
| SEG-09 | Access is decided by network location, not identity | `nist-sp800-207a`, `nist-sp800-207` |
| SEG-10 | Enforcement point does not log its decisions | `nist-sp800-207a`, `cisa-microsegmentation` |
| SEG-11 | Flow has no owner or purpose | project practice |
| ID-01 | Peers do not authenticate each other | `nist-sp800-207a` |
| ID-02 | Workload credential lives too long | `nist-sp800-207a` |
| PQC-01 | Key exchange is below the profile floor | `nist-ir8547`, `rfc10024`, `omb-m2615` |
| PQC-02 | Post-quantum flow may fall back to a weaker exchange | `omb-m2615` |
| PQC-03 | Traffic is decrypted on the way and continues with weaker protection | `omb-m2615` |
| PQC-04 | Pre-shared key was not delivered safely, or how is not known | `wireguard`, `dow-pqc` |
| PQC-05 | Peer identity uses a classical signature | `nist-ir8547`, `nist-fips204-205`, `cnsa2-algorithms` |
| PQC-06 | Long-lived trust anchor is classical | `nist-ir8547`, `cnsa2-dates` |
| PQC-07 | Channel that delivers keys or secrets is weaker than the traffic they protect | `omb-m2615`, `nist-ir8547` |
| PQC-08 | Post-quantum claim has not been probed | `omb-m2615` |
| PQC-09 | Bulk cipher is not AES-256 | `cnsa2-algorithms` |
| POL-01 | Policy allows traffic the design does not list | `k8s-networkpolicy`, `nist-sp800-207` |
| POL-02 | Policy blocks a flow the design needs | `cisa-microsegmentation` |
| POL-03 | Workload is not isolated by any NetworkPolicy | `k8s-networkpolicy` |
| POL-04 | Firewall rules have no explicit default deny | `nsa-zig-network` |
| POL-05 | Firewall rule is dangerously wide or contradicts an earlier rule | `nist-sp800-207` |
| POL-06 | NetworkPolicy opens a very wide address range | `k8s-networkpolicy` |
| POL-07 | Policy could not be compared with the design | `k8s-networkpolicy` |
| EXC-01 | Exception is incomplete | project practice |
| EXC-02 | Exception has expired | project practice |
| EXC-03 | Exception matches no finding | project practice |
| OPS-01 | No tested emergency access path | project practice |
| OPS-02 | No rollback or monitor-first stage | `cisa-microsegmentation` |
| OPS-03 | Only one policy decision point | `nist-sp800-207` |

Fact ids resolve with `pqc_verify_compliance` (`check='facts_search'`).

## What it cannot do

- **It reviews what you wrote.** If the file is wrong or out of date, so is the answer. It never looks at the running network. Use `pqc_probe_network` on hosts you are allowed to test, then record `kex_evidence: probed`.
- **`probed` is your word.** The review does not check that a probe took place.
- **It reads two kinds of policy.** Kubernetes `networking.k8s.io/v1` NetworkPolicy, and ordered firewall rules. It does not read Cilium, Calico or Istio policy, AdminNetworkPolicy, cloud security groups, or stateful and application-layer rules. A comparison with a NetworkPolicy assumes your network plugin enforces it.
- **It is not a compliance verdict.** No NIST, CISA or NSA document certifies a segmentation design, and this does not either.
- **Its horizon is an assumption.** The default year is 2035, the year after which NIST IR 8547 disallows quantum-vulnerable public-key algorithms. Nobody knows the real year. Change it with `horizon_year`.
- **It does not design for you.** It says which rule broke and what usually fixes it. Someone who knows the system still has to choose.
- **It has limits.** 100 segments, 300 workloads, 500 flows, 512 KB per design. Split larger estates by trust boundary.

## Sources

- `nist-sp800-207`: <https://doi.org/10.6028/NIST.SP.800-207>
- `nsa-zig-network`: <https://www.nsa.gov/Cybersecurity/ZIG/Capabilities/Network-and-Environment/>
- `nist-sp800-207a`: <https://doi.org/10.6028/NIST.SP.800-207A>
- `cisa-microsegmentation`: <https://www.cisa.gov/sites/default/files/2025-07/ZT-Microsegmentation-Guidance-Part-One_508c.pdf>
- `nist-ir8547`: <https://doi.org/10.6028/NIST.IR.8547>
- `rfc10024`: <https://www.rfc-editor.org/info/rfc10024>
- `omb-m2615`: <https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf>
- `wireguard`: <https://www.wireguard.com/protocol/>
- `dow-pqc`: <https://dodcio.defense.gov/Portals/0/Documents/Library/DoW-PQC-Strategy.pdf>
- `nist-fips204-205`: <https://www.federalregister.gov/d/2024-17956>
- `cnsa2-algorithms`: <https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0__FAQ_v2.2.PDF>
- `cnsa2-dates`: <https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0__FAQ_v2.2.PDF>
- `k8s-networkpolicy`: <https://kubernetes.io/docs/concepts/services-networking/network-policies/>
