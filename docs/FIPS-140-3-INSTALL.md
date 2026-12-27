# FIPS 140-3 Installation & Verification Guide

The server reports OS policy, cryptography backend and OpenSSL CLI signals. These can describe different libraries. Record the actual module version, operating environment, applicable security policy and approved configuration independently. The installer’s system Python preference alone cannot establish which provider handles an operation.

The field `fips_active` means at least one positive signal. The legacy field `fully_validated` means OS policy plus a positive backend or CLI signal. Neither field certifies the deployment.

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
| `PQC_FIPS_STRICT` | `1` | Refuses startup unless OS policy, the cryptography backend or the OpenSSL CLI reports active. A single positive signal suffices. |
| `OPENSSL_CONF` | `/etc/ssl/openssl.cnf` | Optional explicit OpenSSL configuration loading the `fips` provider. |
| `OPENSSL_FORCE_FIPS_MODE` | `1` | Enforces FIPS mode in RHEL/UBI OpenSSL 3.x libraries. |
| `PQC_RESULT_SIGNING_ALG` | `ml-dsa-87` | Uses FIPS 204 ML-DSA-87 (requires OpenSSL 3.5+ FIPS module such as CMVP `#5586`) for signed probe evidence. |

---

## Reviewing deployment evidence

1. Record the OS policy state and the output of `openssl list -providers`. Identify which OpenSSL executable produced the report.
2. Compare those observations with Python linkage and backend status from the deployed interpreter. Resolve conflicting signals before relying on them.
3. Record the results of `pqc-setup doctor --fips` and the tests actually executed, including skips. Test results cover exercised paths only.
4. Compare the deployed module, version and configuration against the applicable certificate and security policy. A CMVP lookup by certificate number does not inspect the local installation.
