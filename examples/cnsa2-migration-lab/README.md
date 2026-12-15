# CNSA 2.0 Migration Lab (Before `F` → After `A+`)

Run `pqc-scan` locally to see the complete transformation from a classical, vulnerable stack to a CNSA 2.0–aligned stack:

```bash
# 1. Audit the legacy baseline (expected: low score / Grade F / high findings)
pqc-scan examples/cnsa2-migration-lab/before --profile S --format table

# 2. Generate SARIF 2.1.0 + Executive HTML report
pqc-scan examples/cnsa2-migration-lab/before --profile S --format html --output before-report.html

# 3. Audit the migrated CNSA 2.0 stack (expected: 100/100 Grade A+)
pqc-scan examples/cnsa2-migration-lab/after --profile S --format table
```
