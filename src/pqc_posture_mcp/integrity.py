# Copyright 2026 Tyrvant Technologies LLC / The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Hashed and post-quantum signed scan results (SHA-512 + ML-DSA-87 / Hybrid / Ed25519).

Every probe result carries a SHA-512 digest of its canonical JSON. A ``KeyProvider``
adds tamper-evident signatures:
- **ML-DSA-87 (FIPS 204 / CNSA 2.0)** via OpenSSL 3.5+ CLI (``PQC_RESULT_SIGNING_KEY``
  pointing to an ML-DSA-87 PEM key) — sets ``"pq": True``.
- **Hybrid Ed25519 + ML-DSA-87** (``PQC_RESULT_SIGNING_KEY`` + ``PQC_RESULT_PQ_SIGNING_KEY``)
  — dual-signed envelope safe if either classical or lattice signature holds (``"pq": True``).
- **Ed25519 (classical transition hook)** when only an Ed25519 PEM is supplied (``"pq": False``).

No key material is bundled. If a signing key env var is set, it is loaded once at
startup and a missing, unreadable, or invalid key refuses to start (fail-closed).
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import shutil
import subprocess
import tempfile
import warnings
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol

_UNSET = object()
_cached_provider: KeyProvider | None | object = _UNSET


def canonical_bytes(obj: Any) -> bytes:
    """UTF-8 JSON with sorted keys; integrity fields are excluded by the caller."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str).encode("utf-8")


class KeyProvider(Protocol):
    def sign(self, data: bytes) -> bytes: ...
    def key_id(self) -> str: ...
    def algorithm(self) -> str: ...
    def is_pq(self) -> bool: ...


def _openssl_supports_mldsa() -> str | None:
    exe = shutil.which("openssl")
    if not exe:
        return None
    try:
        res = subprocess.run([exe, "list", "-signature-algorithms"], capture_output=True, text=True, timeout=5, check=False)  # noqa: S603
    except (OSError, subprocess.TimeoutExpired):
        return None
    return exe if res.returncode == 0 and "ML-DSA-87" in res.stdout.upper() else None


class Ed25519PemKeyProvider:
    """Ed25519 signer from a PEM private key file (classical transition hook)."""

    def __init__(self, pem: bytes, *, key_id: str | None = None) -> None:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import (
            Encoding, PublicFormat, load_pem_private_key,
        )

        key = load_pem_private_key(pem, password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError("Ed25519 key expected")
        self._key = key
        pub = key.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
        raw_id = hashlib.sha512(pub).hexdigest()[:16]
        self._key_id = key_id or f"ed25519:{raw_id}"

    def sign(self, data: bytes) -> bytes:
        return self._key.sign(data)

    def key_id(self) -> str:
        return self._key_id

    def algorithm(self) -> str:
        return "Ed25519"

    def is_pq(self) -> bool:
        return False


class MlDsa87OpenSslKeyProvider:
    """Pure FIPS 204 ML-DSA-87 signer backed by OpenSSL 3.5+ ``pkeyutl -sign``."""

    def __init__(self, pem_path: str | os.PathLike[str], *, key_id: str | None = None) -> None:
        exe = _openssl_supports_mldsa()
        if not exe:
            raise ValueError("ML-DSA-87 signing requires OpenSSL 3.5+ on PATH")
        self._exe = exe
        self._path = str(Path(pem_path).resolve())
        chk = subprocess.run(
            [exe, "pkey", "-in", self._path, "-noout", "-text_pub"],  # noqa: S603
            capture_output=True, text=True, timeout=5, check=False,
        )
        if chk.returncode != 0 or "ML-DSA-87" not in (chk.stdout or "").upper():
            raise ValueError("PQC_RESULT_SIGNING_KEY is not an ML-DSA-87 PEM private key")
        pub_proc = subprocess.run(
            [exe, "pkey", "-in", self._path, "-pubout", "-outform", "DER"],  # noqa: S603
            capture_output=True, timeout=5, check=False,
        )
        if pub_proc.returncode != 0 or not pub_proc.stdout:
            raise ValueError("PQC_RESULT_SIGNING_KEY is not a valid ML-DSA-87 PEM private key")
        raw_id = hashlib.sha512(pub_proc.stdout).hexdigest()[:16]
        self._key_id = key_id or f"ml-dsa-87:{raw_id}"

    def sign(self, data: bytes) -> bytes:
        with tempfile.TemporaryDirectory() as td:
            in_p = Path(td) / "msg.bin"
            sig_p = Path(td) / "msg.sig"
            in_p.write_bytes(data)
            proc = subprocess.run(
                [self._exe, "pkeyutl", "-sign", "-inkey", self._path, "-in", str(in_p), "-out", str(sig_p)],  # noqa: S603
                capture_output=True, timeout=10, check=False,
            )
            if proc.returncode != 0 or not sig_p.exists():
                raise ValueError(f"ML-DSA-87 signing failed: {proc.stderr.decode('utf-8', 'replace')[:200]}")
            return sig_p.read_bytes()

    def key_id(self) -> str:
        return self._key_id

    def algorithm(self) -> str:
        return "ML-DSA-87"

    def is_pq(self) -> bool:
        return True


class HybridKeyProvider:
    """Dual-signed Ed25519 + ML-DSA-87 composite signer (JSON-encoded signature pair)."""

    def __init__(self, classical: KeyProvider, pq: KeyProvider) -> None:
        self._classical = classical
        self._pq = pq

    def sign(self, data: bytes) -> bytes:
        envelope = {
            "ed25519": base64.b64encode(self._classical.sign(data)).decode("ascii"),
            "ml_dsa_87": base64.b64encode(self._pq.sign(data)).decode("ascii"),
        }
        return json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def key_id(self) -> str:
        return f"hybrid:{self._classical.key_id()}+{self._pq.key_id()}"

    def algorithm(self) -> str:
        return "Ed25519+ML-DSA-87"

    def is_pq(self) -> bool:
        return True


def _load_single_provider(path: Path) -> KeyProvider:
    try:
        pem = path.read_bytes()
    except FileNotFoundError as exc:
        raise ValueError(f"PQC_RESULT_SIGNING_KEY file not found: {path}") from exc
    except PermissionError as exc:
        raise ValueError(f"PQC_RESULT_SIGNING_KEY is unreadable: {path}") from exc
    except OSError as exc:
        raise ValueError(f"PQC_RESULT_SIGNING_KEY cannot be read: {path}") from exc
    if b"PRIVATE KEY" not in pem:
        raise ValueError("PQC_RESULT_SIGNING_KEY is not a PEM private key")
    try:
        return Ed25519PemKeyProvider(pem)
    except Exception:
        # Try OpenSSL 3.5+ ML-DSA-87 PEM key
        try:
            return MlDsa87OpenSslKeyProvider(path)
        except ValueError as pq_exc:
            raise ValueError(
                f"PQC_RESULT_SIGNING_KEY must be an Ed25519 or ML-DSA-87 PEM private key ({pq_exc})"
            ) from pq_exc


def load_key_provider(path: str | os.PathLike[str] | None = None) -> KeyProvider | None:
    raw = os.environ.get("PQC_RESULT_SIGNING_KEY") if path is None else str(path)
    pq_raw = os.environ.get("PQC_RESULT_PQ_SIGNING_KEY") if path is None else None
    if not raw and not pq_raw:
        return None
    if raw and pq_raw:
        classical = _load_single_provider(Path(raw))
        pq = MlDsa87OpenSslKeyProvider(Path(pq_raw))
        return HybridKeyProvider(classical, pq)
    if pq_raw:
        return MlDsa87OpenSslKeyProvider(Path(pq_raw))
    return _load_single_provider(Path(raw))  # type: ignore[arg-type]


def reset_signing_cache() -> None:
    """Test helper: drop the cached provider so the next configure reloads."""
    global _cached_provider
    _cached_provider = _UNSET


def configure_signing(path: str | os.PathLike[str] | None = None) -> KeyProvider | None:
    """Load and cache the signing provider. Raises ValueError if the env path is unusable."""
    global _cached_provider
    _cached_provider = load_key_provider(path)
    return _cached_provider


def cached_key_provider() -> KeyProvider | None:
    if _cached_provider is _UNSET:
        configure_signing()
    return None if _cached_provider is _UNSET else _cached_provider  # type: ignore[return-value]


def attach_integrity(payload: dict, *, key_provider: KeyProvider | None = None) -> dict:
    """Return a copy of payload with an ``integrity`` block. Existing integrity is replaced."""
    body = {k: v for k, v in payload.items() if k != "integrity"}
    provider = cached_key_provider() if key_provider is None else key_provider
    if provider is not None:
        body = {
            **body,
            "signed_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "nonce": secrets.token_hex(16),
        }
    digest = hashlib.sha512(canonical_bytes(body)).hexdigest()
    block: dict[str, Any] = {
        "alg": "SHA-512", "sha512": digest, "canonical": "sorted-json",
        "keyed": False,
        "note": "Unkeyed SHA-512: detects accidental change only; authenticity needs the signature block",
    }
    if provider is not None:
        sig = provider.sign(canonical_bytes(body))
        pq_flag = bool(getattr(provider, "is_pq", lambda: False)())
        sig_block: dict[str, Any] = {
            "alg": provider.algorithm(),
            "key_id": provider.key_id(),
            "sig_b64": base64.b64encode(sig).decode("ascii"),
            "pq": pq_flag,
        }
        if not pq_flag:
            sig_block["note"] = "Ed25519 is classical; wire ML-DSA-87 (PQC_RESULT_PQ_SIGNING_KEY) for PQ attestation"
        block["signature"] = sig_block
    return {**body, "integrity": block}


def _verify_mldsa87(pub_pem: bytes, sig: bytes, data: bytes) -> bool:
    exe = _openssl_supports_mldsa()
    if not exe:
        return False
    with tempfile.TemporaryDirectory() as td:
        pub_p = Path(td) / "pub.pem"
        msg_p = Path(td) / "msg.bin"
        sig_p = Path(td) / "msg.sig"
        pub_p.write_bytes(pub_pem)
        msg_p.write_bytes(data)
        sig_p.write_bytes(sig)
        proc = subprocess.run(
            [exe, "pkeyutl", "-verify", "-pubin", "-inkey", str(pub_p), "-in", str(msg_p), "-sigfile", str(sig_p)],  # noqa: S603
            capture_output=True, timeout=10, check=False,
        )
        return proc.returncode == 0


def check_digest(payload: dict) -> bool:
    """True when the unkeyed SHA-512 digest matches the body.

    This detects accidental corruption only. Anyone can recompute an unkeyed digest after
    editing the body, so it says nothing about who produced the payload. Use
    `verify_signature` for authenticity.
    """
    body = {k: v for k, v in payload.items() if k != "integrity"}
    block = payload.get("integrity") or {}
    if not isinstance(block, dict):
        return False
    return block.get("sha512") == hashlib.sha512(canonical_bytes(body)).hexdigest()


HYBRID_ALG = "Ed25519+ML-DSA-87"
_KNOWN_ALGS = frozenset({"Ed25519", "ML-DSA-87", HYBRID_ALG})


def _is_ed25519_pub(pem: bytes) -> bool:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.hazmat.primitives.serialization import load_pem_public_key

    try:
        return isinstance(load_pem_public_key(pem), Ed25519PublicKey)
    except Exception:
        return False


def expected_algorithm(public_key_pem: bytes | None, pq_public_key_pem: bytes | None) -> str | None:
    """The signature algorithm the verifier's own keys require (never read from the payload).

    Both keys -> hybrid (both signatures must verify); a PQ key alone -> ML-DSA-87; a classical
    key alone -> Ed25519 (or ML-DSA-87 when that key is not an Ed25519 public key).
    """
    if public_key_pem and pq_public_key_pem:
        return HYBRID_ALG
    if pq_public_key_pem:
        return "ML-DSA-87"
    if public_key_pem:
        return "Ed25519" if _is_ed25519_pub(public_key_pem) else "ML-DSA-87"
    return None


def verify_signature(
    payload: dict,
    *,
    public_key_pem: bytes | None = None,
    pq_public_key_pem: bytes | None = None,
    expected_alg: str | None = None,
) -> bool:
    """Authenticity check: digest matches AND a signature of the pinned algorithm verifies.

    The algorithm is pinned by the caller (`expected_alg`) or derived from the keys the caller
    supplies; the payload's own `alg` field must equal it, so a payload cannot downgrade a hybrid
    verifier to an Ed25519-only check. At least one key is required.
    """
    pinned = expected_alg or expected_algorithm(public_key_pem, pq_public_key_pem)
    if pinned is None or pinned not in _KNOWN_ALGS:
        return False
    if not check_digest(payload):
        return False
    body = {k: v for k, v in payload.items() if k != "integrity"}
    raw_body = canonical_bytes(body)
    sig_info = (payload.get("integrity") or {}).get("signature") or {}
    if not isinstance(sig_info, dict) or str(sig_info.get("alg") or "") != pinned:
        return False
    sig_b64 = sig_info.get("sig_b64")
    if not sig_b64:
        return False
    try:
        sig_bytes = base64.b64decode(sig_b64, validate=True)
    except Exception:
        return False

    if pinned == HYBRID_ALG:
        if not public_key_pem or not pq_public_key_pem:
            return False
        try:
            env = json.loads(sig_bytes.decode("utf-8"))
            c_sig = base64.b64decode(env["ed25519"], validate=True)
            p_sig = base64.b64decode(env["ml_dsa_87"], validate=True)
        except Exception:
            return False
        return _verify_ed25519(public_key_pem, c_sig, raw_body) and _verify_mldsa87(pq_public_key_pem, p_sig, raw_body)

    if pinned == "ML-DSA-87":
        key_pem = pq_public_key_pem or public_key_pem
        return bool(key_pem and _verify_mldsa87(key_pem, sig_bytes, raw_body))

    if not public_key_pem:
        return False
    return _verify_ed25519(public_key_pem, sig_bytes, raw_body)


def verify_integrity(
    payload: dict,
    *,
    public_key_pem: bytes | None = None,
    pq_public_key_pem: bytes | None = None,
    expected_alg: str | None = None,
) -> bool:
    """Backward-compatible wrapper.

    With keys: same as `verify_signature` (algorithm pinned from the keys or `expected_alg`;
    supplying both keys requires the hybrid signature). Without keys: deprecated alias of
    `check_digest` (unkeyed, NOT an authenticity check) and emits a DeprecationWarning.
    """
    if not public_key_pem and not pq_public_key_pem and not expected_alg:
        warnings.warn(
            "verify_integrity() without a public key only checks an unkeyed SHA-512 digest (not "
            "authenticity); call check_digest() for that, or verify_signature() with a key",
            DeprecationWarning,
            stacklevel=2,
        )
        return check_digest(payload)
    return verify_signature(
        payload, public_key_pem=public_key_pem, pq_public_key_pem=pq_public_key_pem, expected_alg=expected_alg,
    )


def _verify_ed25519(public_key_pem: bytes, sig: bytes, data: bytes) -> bool:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.hazmat.primitives.serialization import load_pem_public_key

    try:
        pub = load_pem_public_key(public_key_pem)
    except Exception:
        return False
    if not isinstance(pub, Ed25519PublicKey):
        return False
    try:
        pub.verify(sig, data)
    except Exception:
        return False
    return True
