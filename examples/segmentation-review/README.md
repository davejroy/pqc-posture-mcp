# Segmentation review example

A made-up bookshop, reviewed twice. Every name and address is synthetic (RFC 5737 documentation ranges).

| File | What it shows | Verdict |
|---|---|---|
| `before.yaml` | One flat network behind a gateway, classical key exchange, access decided by address | `not_ready` |
| `after.yaml` | One workload group per segment, node enforcement, identity-based access, hybrid ML-KEM, one dated exception | `no_open_findings` |
| `networkpolicies.yaml` | The Kubernetes NetworkPolicy objects that `after.yaml` is compared with | |

```bash
pqc-review-segmentation examples/segmentation-review/before.yaml
pqc-review-segmentation examples/segmentation-review/after.yaml
pqc-review-segmentation examples/segmentation-review/after.yaml --profile S
```

The third command holds the same design to the strict CNSA 2.0 profile, where hybrid ML-KEM-768 is not enough.

Copy `after.yaml` as a starting point for your own design. Format, rules and limits: [`docs/SEGMENTATION-REVIEW.md`](../../docs/SEGMENTATION-REVIEW.md).
