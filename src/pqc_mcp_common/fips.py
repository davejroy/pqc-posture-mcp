# Copyright 2026 Tyrvant Technologies LLC / The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""FIPS 140-3 posture detection and optional strict startup enforcement.

Checks host OS kernel FIPS status, Python OpenSSL linkage, cryptography backend
FIPS status, and OpenSSL CLI FIPS provider activation without invoking any
non-CNSA hash functions.

Environment variables:
  PQC_FIPS_MODE=1        Enable FIPS posture checks and advertise FIPS mode.
  PQC_FIPS_STRICT=1      Fail closed at startup if host FIPS 140-3 is not active.
  OPENSSL_CONF=<path>    Optional OpenSSL config loading the FIPS provider.
"""

from __future__ import annotations

import importlib
import logging
import os
import platform
import shutil
import ssl
import subprocess
from pathlib import Path
from collections.abc import Callable
from contextlib import AbstractContextManager
from typing import Any

log = logging.getLogger("pqc_mcp.fips")


def _linux_kernel_fips() -> bool | None:
    p = Path("/proc/sys/crypto/fips_enabled")
    if not p.is_file():
        return None
    try:
        return p.read_text(encoding="ascii").strip() == "1"
    except OSError:
        return None


def _windows_fips_policy() -> bool | None:
    if os.name != "nt":
        return None
    try:
        winreg = importlib.import_module("winreg")
        root = getattr(winreg, "HKEY_LOCAL_MACHINE", None)
        open_key = getattr(winreg, "OpenKey", None)
        query_value = getattr(winreg, "QueryValueEx", None)
        if root is None or not hasattr(winreg, "REG_DWORD") or not callable(open_key) or not callable(query_value):
            return None
        open_key_typed: Callable[[object, str], AbstractContextManager[object]] = open_key
        query_value_typed: Callable[[object, str], tuple[object, int]] = query_value
        with open_key_typed(
            root,
            r"SYSTEM\CurrentControlSet\Control\Lsa\FipsAlgorithmPolicy",
        ) as key:
            val, kind = query_value_typed(key, "Enabled")
            # Only a binary REG_DWORD policy value is usable evidence.
            if kind != winreg.REG_DWORD or type(val) is not int or val not in (0, 1):
                return None
            return val == 1
    except (ImportError, OSError, TypeError, ValueError):
        return None


def _cryptography_fips() -> bool | None:
    try:
        from cryptography.hazmat.backends.openssl import backend
        fn = getattr(backend, "_fips_enabled", None)
        if isinstance(fn, bool):
            return fn
        is_fips = getattr(backend, "_is_fips_enabled", None)
        if callable(is_fips):
            return bool(is_fips())
    except Exception:
        pass
    return None


def _openssl_fips_provider() -> tuple[bool | None, str]:
    exe = shutil.which("openssl")
    if not exe:
        return None, "openssl CLI not on PATH"
    try:
        res = subprocess.run(  # noqa: S603
            [exe, "list", "-providers"],
            capture_output=True, text=True, timeout=5, check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return None, f"openssl check failed: {type(exc).__name__}"
    if res.returncode != 0:
        return False, (res.stderr or res.stdout or "nonzero exit").strip()[:160]
    text = res.stdout or ""
    lines = text.splitlines()
    in_fips = False
    for line in lines:
        stripped = line.strip().lower()
        if stripped == "fips":
            in_fips = True
            continue
        if in_fips:
            if not line.startswith((" ", "\t")) and stripped:
                in_fips = False
                continue
            # Exact match: OpenSSL prints "status: inactive" for a provider that failed its self-test.
            if stripped.replace(" ", "") == "status:active":
                return True, "fips provider active"
    return False, "fips provider not active"


def fips_status() -> dict[str, Any]:
    """Inspect current host and Python cryptographic FIPS 140-3 posture."""
    kernel = _linux_kernel_fips() if platform.system() == "Linux" else _windows_fips_policy()
    crypto_fips = _cryptography_fips()
    ossl_provider, ossl_detail = _openssl_fips_provider()
    env_mode = os.environ.get("PQC_FIPS_MODE") == "1"
    env_strict = os.environ.get("PQC_FIPS_STRICT") == "1"
    ossl_conf = os.environ.get("OPENSSL_CONF") or None
    ossl_force = os.environ.get("OPENSSL_FORCE_FIPS_MODE") or None

    # Active when kernel/OS FIPS policy OR OpenSSL FIPS provider OR cryptography backend reports FIPS
    active = bool(kernel is True or crypto_fips is True or ossl_provider is True)
    fully_validated = bool(
        (kernel is True or os.name == "nt" and kernel is True)
        and (ossl_provider is True or crypto_fips is True)
    )
    notes: list[str] = []
    if not active:
        notes.append(
            "Host is NOT running in FIPS 140-3 mode. For FedRAMP/CMMC FIPS workloads, run on a "
            "FIPS-enabled OS (Ubuntu Pro FIPS 24.04 or RHEL 9 FIPS) using the system Python "
            "(uv --python-preference only-system) so OpenSSL uses its validated FIPS provider."
        )
    elif not fully_validated:
        notes.append(
            "Partial FIPS signals detected. Confirm both OS kernel FIPS mode and Python's linked "
            "OpenSSL FIPS provider are active (see docs/FIPS-140-3-INSTALL.md)."
        )

    return {
        "fips_mode_requested": env_mode,
        "fips_strict": env_strict,
        "fips_active": active,
        "fully_validated": fully_validated,
        "os": platform.system(),
        "os_kernel_fips": kernel,
        "python_openssl": ssl.OPENSSL_VERSION,
        "cryptography_fips": crypto_fips,
        "openssl_cli_fips_provider": ossl_provider,
        "openssl_cli_detail": ossl_detail,
        "openssl_conf": ossl_conf,
        "openssl_force_fips_mode": ossl_force,
        "notes": notes,
    }


def enforce_fips_mode() -> dict[str, Any]:
    """Check FIPS mode at server startup; fail closed if PQC_FIPS_STRICT=1 and host is non-FIPS."""
    st = fips_status()
    if st["fips_mode_requested"] or st["fips_strict"]:
        log.info(
            "FIPS mode requested (strict=%s, active=%s, os_fips=%s, openssl=%s)",
            st["fips_strict"], st["fips_active"], st["os_kernel_fips"], st["python_openssl"],
        )
    if st["fips_strict"] and not st["fips_active"]:
        raise SystemExit(
            "PQC_FIPS_STRICT=1 refused startup: host OS / OpenSSL FIPS 140-3 provider is not active "
            f"(os_kernel_fips={st['os_kernel_fips']}, openssl_cli={st['openssl_cli_detail']}, "
            f"python_openssl={st['python_openssl']}). See docs/FIPS-140-3-INSTALL.md."
        )
    return st
