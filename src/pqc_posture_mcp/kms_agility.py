# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Crypto-agility check for a key management service (KMS) or HSM inventory.

OMB M-26-15 Appendix A Sec. 5 says KMS and HSMs "must be able to generate, store, and manage
different types of keys (e.g., both ECC and PQC keys) and support the new PQC algorithms natively."
This check reads a key inventory (metadata only) and reports how far it meets that, plus CNSA 2.0
points (ML-DSA-87, ML-KEM-1024, AES-256) and rotation hygiene.

Input is a list of key records with metadata such as id, key_spec / algorithm, usage, created,
rotation, backing. Any field that looks like key material makes the whole call fail: this check
never needs a key, and refusing beats silently dropping one.
"""

from __future__ import annotations

import datetime as dt
import re
from typing import TypedDict

from pqc_mcp_common.secrets import contains_secret

MAX_KEYS = 2000
FAMILIES = (
    ("ML-DSA", re.compile(r"(?i)ml[-_]?dsa|dilithium")),
    ("ML-KEM", re.compile(r"(?i)ml[-_]?kem|kyber")),
    ("SLH-DSA", re.compile(r"(?i)slh[-_]?dsa|sphincs")),
    ("LMS/XMSS", re.compile(r"(?i)\b(lms|hss|xmss)")),
    ("ECC", re.compile(r"(?i)ecc|ecdsa|ecdh|\bec[_-]|p-?256|p-?384|p-?521|secp|nist_?p|ed25519|x25519|curve25519")),
    ("RSA", re.compile(r"(?i)rsa")),
    ("AES", re.compile(r"(?i)aes|symmetric_default|^symmetric")),
    ("HMAC", re.compile(r"(?i)hmac")),
)
PQC = {"ML-DSA", "ML-KEM", "SLH-DSA", "LMS/XMSS"}
CLASSICAL_ASYM = {"ECC", "RSA"}
_KEY_FIELDS = {"key", "private_key", "privatekey", "secret", "material", "key_material", "plaintext", "d", "pem"}
_B64_BLOB = re.compile(r"^[A-Za-z0-9+/=_-]{120,}$")


class KmsAgilityError(ValueError):
    pass


class _KeyRow(TypedDict):
    id: str
    spec: str
    family: str
    size: int | None
    enabled: bool
    usage: str
    backing: str
    age_days: int | None
    rotation: object


def _spec(rec: dict) -> str:
    for k in ("key_spec", "keySpec", "KeySpec", "algorithm", "alg", "type", "customer_master_key_spec"):
        if rec.get(k):
            return str(rec[k])
    return ""


def _family(spec: str) -> str:
    for name, pat in FAMILIES:
        if pat.search(spec):
            return name
    return "UNKNOWN"


def _size(spec: str) -> int | None:
    m = re.search(r"(\d{2,5})", spec)
    return int(m.group(1)) if m else None


def _guard(rec: dict) -> None:
    for k, v in rec.items():
        if str(k).lower() in _KEY_FIELDS:
            raise KmsAgilityError(f"field '{k}' looks like key material; send metadata only")
        if isinstance(v, str) and (contains_secret(v) or _B64_BLOB.match(v.strip())):
            raise KmsAgilityError(f"field '{k}' looks like key material or a secret; send metadata only")


def _age_days(value, today: dt.date) -> int | None:
    if not value:
        return None
    try:
        d = dt.date.fromisoformat(str(value)[:10])
    except ValueError:
        return None
    return (today - d).days


_DEAD_STATES = {"disabled", "pendingdeletion", "pendingimport", "pendingreplicadeletion", "unavailable",
                "destroyed", "destroyscheduled", "false"}


def _is_enabled(rec: dict) -> bool:
    """Read lowercase input and the provider field names (AWS KeyState/Enabled, GCP state)."""
    for k in ("enabled", "Enabled"):
        if k in rec:
            v = rec[k]
            if v is False or str(v).strip().lower() in ("false", "0", "no", "disabled"):
                return False
    for k in ("state", "KeyState", "key_state", "keyState"):
        if k in rec and rec[k] is not None:
            if str(rec[k]).strip().lower().replace("_", "").replace("-", "") in _DEAD_STATES:
                return False
    return True


def check(keys: list[dict], *, today: dt.date | None = None, max_age_days: int = 365,
          hsm_required: bool = False) -> dict:
    if not isinstance(keys, list) or not keys:
        raise KmsAgilityError("keys must be a non-empty list of key metadata records")
    if len(keys) > MAX_KEYS:
        raise KmsAgilityError(f"at most {MAX_KEYS} keys per call")
    today = today or dt.date.today()
    rows: list[_KeyRow] = []
    fam_count: dict[str, int] = {}
    for i, rec in enumerate(keys):
        if not isinstance(rec, dict):
            raise KmsAgilityError(f"key {i} is not an object")
        _guard(rec)
        spec = _spec(rec)
        fam = _family(spec)
        fam_count[fam] = fam_count.get(fam, 0) + 1
        enabled = _is_enabled(rec)
        age = _age_days(rec.get("created") or rec.get("creation_date") or rec.get("CreationDate"), today)
        rot = rec.get("rotation") if "rotation" in rec else rec.get("rotation_enabled")
        rows.append({"id": str(rec.get("id") or rec.get("KeyId") or rec.get("arn") or f"key-{i}")[:120],
                     "spec": spec[:60], "family": fam, "size": _size(spec), "enabled": enabled,
                     "usage": str(rec.get("usage") or rec.get("KeyUsage") or "")[:40],
                     "backing": str(rec.get("backing") or rec.get("origin") or rec.get("Origin") or "")[:40],
                     "age_days": age, "rotation": rot})
    live = [r for r in rows if r["enabled"]]
    fams = {r["family"] for r in live}
    findings: list[dict] = []

    def add(check_id, ok, severity, text, fix=""):
        findings.append({"check": check_id, "pass": ok, "severity": "info" if ok else severity, "finding": text, "fix": fix})

    add("holds-ecc-and-pqc", bool(fams & {"ECC"}) and bool(fams & PQC), "high",
        "Holds both ECC and PQC key types (M-26-15 App. A Sec. 5)." if fams & {"ECC"} and fams & PQC
        else "Does not show both ECC and PQC key types in use.",
        "Create a test ML-DSA or ML-KEM key in the KMS/HSM to prove native PQC support.")
    add("pqc-signing", "ML-DSA" in fams or "SLH-DSA" in fams or "LMS/XMSS" in fams, "high",
        "PQC signing keys present." if fams & {"ML-DSA", "SLH-DSA", "LMS/XMSS"} else "No PQC signing keys.",
        "Add ML-DSA-87 signing keys for code, tokens and certificates.")
    mldsa = [r for r in live if r["family"] == "ML-DSA"]
    if mldsa:
        add("cnsa-mldsa87", any(r["size"] == 87 for r in mldsa), "medium",
            "ML-DSA-87 present (CNSA 2.0)." if any(r["size"] == 87 for r in mldsa) else "ML-DSA below level 87.",
            "Use ML-DSA-87 for CNSA 2.0 systems.")
    add("pqc-kem", "ML-KEM" in fams, "medium",
        "ML-KEM keys present." if "ML-KEM" in fams else "No ML-KEM keys (fine if the KMS only signs and wraps).",
        "Where the KMS does key establishment, add ML-KEM-1024.")
    aes = [r for r in live if r["family"] == "AES"]
    if aes:
        short = [r["id"] for r in aes if r["size"] and r["size"] < 256]
        add("aes-256", not short, "medium", "Symmetric keys are AES-256." if not short else f"{len(short)} symmetric key(s) under 256 bits.",
            "Re-key to AES-256 (CNSA 2.0).")
    rsa_small = [r["id"] for r in live if r["family"] == "RSA" and r["size"] and r["size"] < 3072]
    if rsa_small:
        add("rsa-size", False, "high", f"{len(rsa_small)} RSA key(s) under 3072 bits.", "Retire them; plan ML-DSA or ML-KEM replacements.")
    classical = [r for r in live if r["family"] in CLASSICAL_ASYM]
    if classical:
        add("classical-inventory", False, "medium",
            f"{len(classical)} quantum-vulnerable asymmetric key(s) still active.",
            "List each in the CBOM with an owner and a PQC replacement date (EO 14412 Sec. 4(b): key establishment 2030, signatures 2031 for HVA and high-impact systems).")
    old = [r["id"] for r in live if r["age_days"] is not None and r["age_days"] > max_age_days and r["rotation"] in (None, False, "false", "disabled")]
    if old:
        add("rotation", False, "low", f"{len(old)} key(s) older than {max_age_days} days with no rotation set.", "Turn on rotation or document the exception.")
    if hsm_required:
        soft = [r["id"] for r in live if r["backing"] and not re.search(r"(?i)hsm|cloudhsm|external_key_store|tpm", r["backing"])]
        add("hsm-backing", not soft, "medium", "All keys are HSM-backed." if not soft else f"{len(soft)} key(s) not HSM-backed.",
            "Move them to an HSM-backed key store.")
    unknown = [r["id"] for r in rows if r["family"] == "UNKNOWN"]
    if unknown:
        add("unknown-spec", False, "low", f"{len(unknown)} key(s) with no recognisable algorithm.", "Add key_spec or algorithm to each record.")
    failed = [f for f in findings if not f["pass"]]
    high = any(f["severity"] == "high" for f in failed)
    verdict = "MEETS" if not failed else ("DOES_NOT_MEET" if high else "PARTIAL")
    return {"verdict": verdict, "keys": len(rows), "active": len(live), "families": fam_count,
            "findings": findings, "keys_table": rows[:200],
            "wording_note": "M-26-15 asks that KMS/HSMs hold both ECC and PQC key types and support PQC natively. "
                            "It does not use the phrase 'dual key'.",
            "fact_ids": ["omb-m2615", "eo14412", "cnsa2-algorithms", "aws-kms-pqc"]}
