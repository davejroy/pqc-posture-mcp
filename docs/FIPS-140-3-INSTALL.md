# FIPS 140-3 Installation & Verification Guide

`pqc-posture-mcp` is engineered to run cleanly inside **FIPS 140-3** environments (FedRAMP, CMMC 2.0, NIST SP 800-53 `SC-13`, DoD IL4/IL5) with zero weak-hash usage (`SHA-384`/`SHA-512` only, verified by CI AST policy tests).

> **Important FIPS 140-3 Boundary Note:**
> An open-source Python package cannot be "FIPS 140-3 validated" on its own. FIPS 140-3 compliance comes from executing Python against a **CMVP-validated OS cryptographic module** (such as Ubuntu Pro FIPS 24.04 OpenSSL, RHEL 9 OpenSSL FIPS provider, Chainguard FIPS `#5523`, or OpenSSL 3.5 FIPS `#5586`).
>
> **Critical pitfall avoided by `--fips`:** By default, `uv` downloads a standalone CPython binary that statically links its own *non-FIPS* OpenSSL. Passing `--fips` tells the installer to use **`--python-preference only-system`**, forcing `pqc-posture-mcp` to link strictly against your OS's CMVP-validated OpenSSL FIPS provider.

---

## Option A: Ubuntu Pro 24.04 LTS FIPS 140-3 VM

### 1. Enable OS FIPS 140-3 mode (requires Ubuntu Pro token)
```bash
sudo pro attach <YOUR_UBUNTU_PRO_TOKEN>
sudo pro enable fips-updates
sudo reboot
```

Verify the VM booted into FIPS mode:
```bash
cat /proc/sys/crypto/fips_enabled          # must print: 1
openssl list -providers                    # must show 'fips' with 'status: active'
python3 --version                          # Python 3.12+ linked to system OpenSSL
```

### 2. Install `pqc-posture-mcp` in FIPS 140-3 mode
Using the verified one-line installer (replace `--client` with `code`, `codex`, `gemini`, `desktop`, `cursor`, or `print`):
```bash
curl -fsSL https://github.com/davejroy/pqc-posture-mcp/releases/latest/download/install-all.sh \
  | sh -s -- --client codex --fips --fips-strict
```

Or install directly from GitHub using your **system Python** (never a downloaded non-FIPS Python):
```bash
uv tool install --python-preference only-system --python /usr/bin/python3 \
  git+https://github.com/davejroy/pqc-posture-mcp

# Configure your chosen AI client with PQC_FIPS_MODE=1 & PQC_FIPS_STRICT=1
pqc-setup install --client gemini --fips --fips-strict
```

Or without `uv` (pure OS `venv` + `pip`):
```bash
/usr/bin/python3 -m venv ~/pqc-fips-venv
~/pqc-fips-venv/bin/pip install --upgrade pip
~/pqc-fips-venv/bin/pip install git+https://github.com/davejroy/pqc-posture-mcp
~/pqc-fips-venv/bin/pqc-setup install --client code --fips --fips-strict
```

### 3. Verify FIPS 140-3 Readiness
```bash
pqc-setup doctor --fips
```

Expected output on a properly configured FIPS 140-3 VM:
```text
ok    Python 3.12.x
ok    posture: ... tools, ... resources, ... prompts load
ok    skills: ... tools, ... resources, ... prompts load
ok    all: ... tools, ... resources, ... prompts load
ok    skills content files match their SHA-512 manifest
info  Python OpenSSL: OpenSSL 3.x ...
info  OS kernel/policy FIPS: True
info  OpenSSL CLI FIPS provider: True (fips provider active)
ok    FIPS 140-3 posture active on this host
All good.
```

---

## Option B: RHEL 9 / Rocky / AlmaLinux FIPS 140-3 VM

### 1. Enable system FIPS mode
```bash
sudo fips-mode-setup --enable
sudo reboot
```

Verify after reboot:
```bash
fips-mode-setup --check                    # FIPS mode is enabled.
cat /proc/sys/crypto/fips_enabled          # 1
sudo dnf install -y python3.12 python3.12-pip openssl
```

### 2. Install against RHEL's system Python 3.12
```bash
/usr/bin/python3.12 -m venv ~/pqc-fips-venv
~/pqc-fips-venv/bin/pip install git+https://github.com/davejroy/pqc-posture-mcp
~/pqc-fips-venv/bin/pqc-setup install --client auto --fips --fips-strict
~/pqc-fips-venv/bin/pqc-setup doctor --fips
```

---

## Option C: Windows FIPS Policy Host

1. Enable Windows FIPS mode via Local Security Policy (`secpol.msc` -> Local Policies -> Security Options -> *System cryptography: Use FIPS compliant algorithms for encryption, hashing, and signing*) or PowerShell (Administrator):
   ```powershell
   Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\FipsAlgorithmPolicy" -Name "Enabled" -Value 1
   ```
2. Install with `-Fips` (and optionally `-FipsStrict`):
   ```powershell
   irm https://github.com/davejroy/pqc-posture-mcp/releases/latest/download/install-all.ps1 | iex
   # Or run locally with flags:
   .\install-all.ps1 -Client codex -Fips -FipsStrict
   pqc-setup doctor --fips
   ```
   > **Note:** On Windows, Python links its bundled OpenSSL unless built with a FIPS-validated OpenSSL provider (`OPENSSL_CONF`). For strict FedRAMP/CMMC production deployments, run `pqc-posture-mcp` on a Linux FIPS 140-3 VM or FIPS container (`deploy/fips/Dockerfile.fips`) behind a FIPS-validated TLS 1.3 reverse proxy.

---

## Option D: FIPS 140-3 Container (`deploy/fips/Dockerfile.fips`)

Build on a FIPS-enabled host using Red Hat UBI 9 (or your organization's digest-pinned Iron Bank / Chainguard FIPS Python base image):

```bash
docker build -f deploy/fips/Dockerfile.fips \
  --build-arg BASE_IMAGE=registry.access.redhat.com/ubi9/python-312@sha256:<YOUR_PINNED_DIGEST> \
  -t pqc-posture-mcp:1.0.0-fips .

# Run self-check inside the container
docker run --rm pqc-posture-mcp:1.0.0-fips pqc-setup doctor --fips
```

---

## Runtime Environment Variables for FIPS Mode

| Variable | Value | Behavior |
|---|---|---|
| `PQC_FIPS_MODE` | `1` | Enables FIPS posture logging and activates FIPS checks in `pqc-setup doctor`. |
| `PQC_FIPS_STRICT` | `1` | **Fail-closed:** refuses to start the MCP server if neither OS kernel FIPS nor an active OpenSSL FIPS provider is detected. |
| `OPENSSL_CONF` | `/etc/ssl/openssl.cnf` | Optional explicit OpenSSL configuration loading the `fips` provider. |
| `OPENSSL_FORCE_FIPS_MODE` | `1` | Enforces FIPS mode in RHEL/UBI OpenSSL 3.x libraries. |
| `PQC_RESULT_SIGNING_ALG` | `ml-dsa-87` | Uses FIPS 204 ML-DSA-87 (requires OpenSSL 3.5+ FIPS module such as CMVP `#5586`) for signed probe evidence. |

---

## Key 2026 FIPS 140-3 Compliance Rules (3PAO & FedRAMP Essentials)

1. **FIPS 140-2 Sunset (September 21, 2026):** All remaining FIPS 140-2 certificates moved to the CMVP Historical List on September 21, 2026. Existing systems may continue temporarily under documented risk/POA&M tracking, but **new FedRAMP, CMMC, and federal deployments require Active FIPS 140-3 modules**. `pqc_verify_compliance(check="cmvp")` flags `HISTORICAL_FIPS_140_2` vs `ACTIVE_FIPS_140_3` automatically.
2. **Mandatory SP 800-90B Entropy Source Validation (ESV):** Unlike FIPS 140-2, FIPS 140-3 requires a separate **ESV certificate** for the entropy source (e.g., Linux `jitterentropy` / hardware TRNG conditioned per SP 800-90B). Confirm your OS vendor's CMVP security policy includes its ESV certificate number.
3. **FIPS 140-3 IG D.S & NIST SP 800-227 Hybrid KEMs:**
   - Pure ML-KEM (`MLKEM1024`) follows IG D.S Scenario 1 (FIPS 203 + SP 800-227 + CASTs).
   - Approved hybrid KEMs follow IG D.S Scenario 2 (`KEM-Hybrid` / `KEM-Hybrid-Full`) and require ciphertext/public-key-bound combiners (SP 800-227 Sec. 4.6.2).
   - **3PAO Caveat:** `X25519MLKEM768` relies on X25519 (non-approved in FIPS 140-3, permitted only as *"no security claimed"* in MIS Table 8 alongside FIPS 203 ML-KEM). For FedRAMP / CNSA 2.0 hybrid legs, prefer **`SecP384r1MLKEM1024`** (both legs FIPS-approved) or pure **`MLKEM1024`**.

---

## Testing Checklist for Your FIPS 140-3 VM

When you spin up your FIPS 140-3 VM to validate after release, run:
1. `cat /proc/sys/crypto/fips_enabled` -> confirms `1`
2. `openssl list -providers` -> confirms `fips` active
3. `pqc-setup doctor --fips` -> confirms all 3 servers load, SHA-512 manifest passes, and FIPS checks pass
4. `PQC_FIPS_STRICT=1 uv run --python-preference only-system --with-editable ".[test]" pytest -q` -> verifies the entire test suite runs cleanly under strict FIPS 140-3 (confirming zero accidental MD5/SHA-1/non-FIPS calls at runtime)
5. `pqc_verify_compliance(check="cmvp", query="5586")` inside your AI client -> verifies CMVP certificate lookup against your VM's OpenSSL version.

---

*Maintained by **Tyrvant Technologies LLC** (Veteran-Owned · Certified Texas VetHUB) - [tyrvant.com](https://tyrvant.com)*
