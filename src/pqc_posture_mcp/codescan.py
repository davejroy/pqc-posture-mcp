# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Source and dependency scan for quantum-vulnerable and PQC-ready crypto use.

OMB M-26-15 Appendix A asks agencies to find cryptographic functions in code with SAST and SCA
(Sec. 6) and to choose algorithms in configuration rather than in the binary (Sec. 5). This module finds those places with plain pattern rules. It is a triage aid, not a
parser: it will miss crypto chosen through config or reflection, and it can flag a match inside a
comment. Every finding carries the file, line and rule so a person can check it.

Input is file content the caller passes in. Scanning a directory on this host needs the operator
to list allowed roots in PQC_CODE_SCAN_ROOTS. A line that looks like a secret is never echoed.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from pqc_mcp_common.secrets import contains_secret

MAX_FILES = 500
MAX_TOTAL_BYTES = 2_000_000
MAX_FINDINGS = 1000
LANG_BY_EXT = {
    ".py": "python", ".java": "java", ".kt": "java", ".go": "go", ".js": "js", ".mjs": "js", ".cjs": "js",
    ".ts": "js", ".tsx": "js", ".jsx": "js", ".c": "c", ".h": "c", ".cc": "c", ".cpp": "c", ".hpp": "c",
    ".rs": "rust", ".cs": "csharp",
}
MANIFESTS = {"requirements.txt", "pyproject.toml", "package.json", "go.mod", "pom.xml", "build.gradle",
             "build.gradle.kts", "cargo.toml"}


@dataclass(frozen=True)
class Rule:
    id: str
    langs: tuple[str, ...]          # () = every language
    pattern: re.Pattern
    category: str                   # quantum-vulnerable | weak | cnsa-gap | pqc-ready | agility
    algorithm: str                  # catalogue name when one fits, else a plain label
    severity: str
    advice: str


def _r(id_, langs, pat, cat, alg, sev, advice):
    return Rule(id_, tuple(langs), re.compile(pat), cat, alg, sev, advice)


_QV = "Quantum-vulnerable public-key crypto. Inventory it and plan the move to ML-KEM / ML-DSA (M-26-15 App. A Sec. 4-5)."
_SIGN = "Classical signature. Plan ML-DSA-87 (CNSA 2.0) or a hybrid while ecosystems catch up."
_WEAK = "Weak today, quantum or not. Replace it."

RULES: tuple[Rule, ...] = (
    # --- quantum-vulnerable key establishment and signatures
    _r("py-rsa", ["python"], r"\brsa\.generate_private_key\b|\bRSA\.generate\(|\bpadding\.OAEP\b|PKCS1_OAEP", "quantum-vulnerable", "RSA", "high", _QV),
    _r("py-ec", ["python"], r"\bec\.generate_private_key\b|\bec\.(SECP\d+R1|ECDH)\b|\bECC\.generate\(", "quantum-vulnerable", "ECC", "high", _QV),
    _r("py-x25519", ["python"], r"\bX25519PrivateKey\b|\bX448PrivateKey\b", "quantum-vulnerable", "X25519", "high", _QV),
    _r("py-ed25519", ["python"], r"\bEd25519PrivateKey\b|\bEd448PrivateKey\b", "quantum-vulnerable", "Ed25519", "medium", _SIGN),
    _r("py-dh", ["python"], r"\bdh\.generate_parameters\b|\bdsa\.generate_private_key\b", "quantum-vulnerable", "DH/DSA", "high", _QV),
    _r("java-kpg", ["java"], r"KeyPairGenerator\.getInstance\(\s*\"(RSA|EC|DSA|DH|X25519|X448|Ed25519|Ed448|XDH|EdDSA)\"", "quantum-vulnerable", "RSA/ECC", "high", _QV),
    _r("java-ka", ["java"], r"KeyAgreement\.getInstance\(\s*\"(ECDH|DH|XDH|X25519)\"", "quantum-vulnerable", "ECDH", "high", _QV),
    _r("java-sig", ["java"], r"Signature\.getInstance\(\s*\"[A-Za-z0-9]*with(RSA|ECDSA|DSA)", "quantum-vulnerable", "RSA/ECDSA", "medium", _SIGN),
    _r("java-cipher-rsa", ["java"], r"Cipher\.getInstance\(\s*\"RSA", "quantum-vulnerable", "RSA", "high", _QV),
    _r("go-rsa", ["go"], r"\brsa\.(GenerateKey|EncryptOAEP|EncryptPKCS1v15|SignPKCS1v15|SignPSS)\b", "quantum-vulnerable", "RSA", "high", _QV),
    _r("go-ecdsa", ["go"], r"\becdsa\.(GenerateKey|Sign|SignASN1)\b", "quantum-vulnerable", "ECDSA", "medium", _SIGN),
    _r("go-ecdh", ["go"], r"\becdh\.(P256|P384|P521|X25519)\(\)|\bcurve25519\.X25519\b", "quantum-vulnerable", "ECDH", "high", _QV),
    _r("go-ed25519", ["go"], r"\bed25519\.(GenerateKey|Sign)\b", "quantum-vulnerable", "Ed25519", "medium", _SIGN),
    _r("node-kp", ["js"], r"generateKeyPair(Sync)?\(\s*['\"](rsa|rsa-pss|ec|ed25519|ed448|x25519|x448|dsa|dh)['\"]", "quantum-vulnerable", "RSA/ECC", "high", _QV),
    _r("node-ecdh", ["js"], r"\bcreateECDH\(|\bcreateDiffieHellman\(|\bpublicEncrypt\(", "quantum-vulnerable", "ECDH/RSA", "high", _QV),
    _r("webcrypto", ["js"], r"name\s*:\s*['\"](RSA-OAEP|RSA-PSS|RSASSA-PKCS1-v1_5|ECDSA|ECDH|Ed25519|X25519)['\"]", "quantum-vulnerable", "RSA/ECC", "high", _QV),
    _r("jwt-alg", [], r"['\"](RS|PS|ES)(256|384|512)['\"]|\bEdDSA['\"]", "quantum-vulnerable", "JWT RSA/ECDSA", "medium",
       "Token signed with a classical algorithm. M-26-15 App. A Sec. 7 names PQC-signed tokens as a Zero Trust touchpoint."),
    _r("c-openssl", ["c"], r"\b(RSA_generate_key(_ex)?|EC_KEY_new_by_curve_name|ECDH_compute_key|DH_generate_key|EVP_PKEY_(RSA|EC|X25519|ED25519)\b)", "quantum-vulnerable", "RSA/ECC", "high", _QV),
    _r("rust-crypto", ["rust"], r"\b(rsa::RsaPrivateKey|p256::|p384::|x25519_dalek|ed25519_dalek|ring::(agreement|signature)::(ECDH|ECDSA|ED25519|RSA|X25519))", "quantum-vulnerable", "RSA/ECC", "high", _QV),
    _r("cs-crypto", ["csharp"], r"\b(RSA\.Create|ECDsa\.Create|ECDiffieHellman\.Create|RSACryptoServiceProvider|DSA\.Create)\b", "quantum-vulnerable", "RSA/ECC", "high", _QV),
    # --- weak primitives
    _r("weak-md5", [], r"(?i)\bmd5\b", "weak", "MD5", "high", _WEAK),
    _r("weak-sha1", [], r"(?i)\bsha-?1\b(?!\d)|\bsha1\(|SHA1withRSA", "weak", "SHA-1", "high", _WEAK),
    _r("weak-des", [], r"(?i)\b(3des|desede|tripledes|des-ede3(-cbc)?|des-cbc)\b|\bDES3?\.new\(|['\"]DES(ede)?/", "weak", "DES/3DES", "high", _WEAK),
    _r("weak-rc4", [], r"(?i)\b(rc4|arcfour)\b", "weak", "RC4", "high", _WEAK),
    _r("weak-blowfish", [], r"(?i)\bblowfish\b", "weak", "Blowfish", "medium", _WEAK),
    _r("weak-ecb", [], r"(?i)\b(MODE_ECB|modes\.ECB|/ECB/|aes-\d+-ecb)\b", "weak", "ECB mode", "high", "ECB leaks patterns. Use GCM."),
    # --- CNSA 2.0 gap (fine for transition, short of the strict profile)
    _r("cnsa-aes128", [], r"(?i)\baes[-_]?128\b|aes-128-gcm", "cnsa-gap", "AES-128-GCM", "low",
       "AES-128 is short of CNSA 2.0, which wants AES-256."),
    # --- PQC-ready
    _r("pqc-mlkem", [], r"(?i)\bml[-_]?kem[-_]?(512|768|1024)?\b|\bmlkem(512|768|1024)\b|crypto/mlkem", "pqc-ready", "ML-KEM", "info", "PQC key establishment found. Check the parameter set (1024 for CNSA 2.0)."),
    _r("pqc-mldsa", [], r"(?i)\bml[-_]?dsa[-_]?(44|65|87)?\b", "pqc-ready", "ML-DSA", "info", "PQC signature found. ML-DSA-87 for CNSA 2.0."),
    _r("pqc-slhdsa", [], r"(?i)\bslh[-_]?dsa\b|\bsphincs\+?", "pqc-ready", "SLH-DSA", "info", "Hash-based PQC signature found."),
    _r("pqc-legacy-names", [], r"(?i)\b(kyber(512|768|1024)?|dilithium[235]?)\b", "pqc-ready", "Kyber/Dilithium (pre-standard)", "medium",
       "Pre-standard name. Kyber and Dilithium drafts are not the FIPS 203/204 algorithms; move to ML-KEM / ML-DSA."),
    _r("pqc-liboqs", [], r"(?i)\bliboqs\b|\boqs\.(KeyEncapsulation|Signature)\b|oqsprovider", "pqc-ready", "liboqs", "low",
       "liboqs is a research library; its own docs say not to rely on it in production. Prefer a validated module."),
    _r("pqc-hybrid", [], r"(?i)X25519MLKEM768|SecP384r1MLKEM1024|SecP256r1MLKEM768|mlkem768x25519|mlkem1024nistp384", "pqc-ready", "Hybrid ML-KEM", "info", "Hybrid PQC key exchange found."),
    _r("pqc-x25519-fips-caveat", [], r"(?i)\bX25519MLKEM768\b", "cnsa-gap", "X25519MLKEM768 (FIPS IG D.S caveat)", "low",
       "Under FIPS 140-3 IG D.S, X25519 is non-approved (MIS Table 8 'no security claimed'); for FedRAMP/CNSA 2.0 hybrid legs prefer SecP384r1MLKEM1024 or pure MLKEM1024."),
    _r("pqc-naive-combiner", [], r"(?i)(hkdf|kdf|sha384|sha512)\s*\([^)\n]{0,80}(mlkem|kyber|pq_?secret|kem_?ss)[^)\n]{0,40}\+[^)\n]{0,40}(ecdh|x25519|classical|ecc)[A-Za-z0-9_]*\s*\)", "weak", "Non-bound hybrid KEM combiner", "high",
       "Naive KDF(K1 || K2) concatenation does not preserve IND-CCA2 security. Bind ciphertexts and public keys per NIST SP 800-227 Sec. 4.6.2 (or use TLS 1.3 / RFC 9370 / X-Wing)."),
    # --- agility hint: algorithm fixed in code rather than config
    _r("agility-hardcoded", [], r"(?i)(algorithm|alg|cipher|curve|kex)\s*[:=]\s*['\"](RSA|EC|ECDH|ECDSA|P-?256|P-?384|secp\d+r1|x25519|RS256|ES256|ES384)['\"]", "agility", "hard-coded choice", "low",
       "Algorithm chosen in code. Move it to config so a PQC swap is a config change (M-26-15 App. A Sec. 5)."),
)

# Dependency names: (pattern on the dependency name, label, category, note). No version thresholds are claimed.
DEP_RULES: tuple[tuple[re.Pattern, str, str, str], ...] = (
    (re.compile(r"(?i)^(cryptography)$"), "pyca/cryptography", "crypto-lib", "ML-KEM/ML-DSA need a recent release; check the installed version against its changelog."),
    (re.compile(r"(?i)^(pycryptodome|pycryptodomex|pycrypto)$"), "PyCryptodome", "crypto-lib", "No FIPS 203/204 support known; pycrypto is unmaintained."),
    (re.compile(r"(?i)^(pyopenssl|m2crypto)$"), "OpenSSL binding", "crypto-lib", "PQC depends on the linked OpenSSL (3.5+ ships ML-KEM/ML-DSA)."),
    (re.compile(r"(?i)^(liboqs-python|oqs)$"), "liboqs", "pqc-lib", "Research library; not for production per its own docs."),
    (re.compile(r"(?i)^(node-forge|jsrsasign|elliptic|tweetnacl|jose|jsonwebtoken)$"), "JS crypto/JWT", "crypto-lib", "Classical algorithms only unless the release notes say otherwise."),
    (re.compile(r"(?i)^@noble/(post-quantum|curves|ciphers)$"), "@noble", "crypto-lib", "@noble/post-quantum implements ML-KEM/ML-DSA/SLH-DSA."),
    (re.compile(r"(?i)^(golang\.org/x/crypto|github\.com/cloudflare/circl)$"), "Go crypto", "crypto-lib", "circl and Go 1.24+ crypto/mlkem carry ML-KEM."),
    (re.compile(r"(?i)^(org\.bouncycastle:.*|bouncycastle)$"), "Bouncy Castle", "crypto-lib", "Recent releases carry ML-KEM/ML-DSA; check the version."),
    (re.compile(r"(?i)^(ring|rsa|p256|p384|x25519-dalek|ed25519-dalek|openssl|rustls|aws-lc-rs)$"), "Rust crypto", "crypto-lib", "aws-lc-rs and rustls carry ML-KEM hybrids in recent releases."),
    (re.compile(r"(?i)^(pqcrypto.*|ml-kem|ml-dsa|slh-dsa|oqs-sys)$"), "Rust PQC", "pqc-lib", "PQC implementation; check validation status."),
)

# Families whose name fixes the algorithm. Others need a parameter set read from the code line.
FIXED_CATALOGUE = {"Ed25519": "Ed25519", "X25519": "X25519", "AES-128-GCM": "AES-128-GCM"}

# (family, pattern, catalogue name). A CBOM candidate names an algorithm only when the
# line states its parameter set; it never substitutes the CNSA 2.0 target.
_PARAM_RULES: list[tuple[str, re.Pattern, str]] = [
    ("ML-KEM", re.compile(r"(?i)(?:ml[-_]?kem|kyber)[\w.]{0,20}?1024"), "ML-KEM-1024"),
    ("ML-KEM", re.compile(r"(?i)(?:ml[-_]?kem|kyber)[\w.]{0,20}?768"), "ML-KEM-768"),
    ("ML-KEM", re.compile(r"(?i)(?:ml[-_]?kem|kyber)[\w.]{0,20}?512"), "ML-KEM-512"),
    ("ML-DSA", re.compile(r"(?i)ml[-_]?dsa[\w.]{0,20}?87|dilithium[-_]?5"), "ML-DSA-87"),
    ("ML-DSA", re.compile(r"(?i)ml[-_]?dsa[\w.]{0,20}?65|dilithium[-_]?3"), "ML-DSA-65"),
    ("ML-DSA", re.compile(r"(?i)ml[-_]?dsa[\w.]{0,20}?44|dilithium[-_]?2"), "ML-DSA-44"),
    ("ECDSA", re.compile(r"(?i)p[-_]?384|secp384r1|ES384"), "ECDSA-P384-SHA384"),
    ("ECDH", re.compile(r"(?i)p[-_]?384|secp384r1"), "ECDH-P384"),
    ("ECDH", re.compile(r"(?i)p[-_]?256|secp256r1|prime256v1"), "ECDH-P256"),
    ("RSA", re.compile(r"\b3072\b"), "RSA-3072"),
]


def catalogue_name(family: str, excerpt: str) -> str | None:
    """Catalogue name the code line supports, or None when its parameter set is not stated."""
    if family in FIXED_CATALOGUE:
        return FIXED_CATALOGUE[family]
    for fam, rx, name in _PARAM_RULES:
        if fam == family and rx.search(excerpt or ""):
            return name
    return None


class CodeScanError(ValueError):
    pass


@dataclass
class ScanResult:
    files_scanned: int = 0
    bytes_scanned: int = 0
    findings: list[dict] = field(default_factory=list)
    dependencies: list[dict] = field(default_factory=list)
    secrets_found: list[dict] = field(default_factory=list)
    skipped: list[dict] = field(default_factory=list)
    truncated: bool = False


def _lang(path: str) -> str | None:
    return LANG_BY_EXT.get(Path(path).suffix.lower())


def _excerpt(line: str) -> str:
    if contains_secret(line):
        return "[line hidden: looks like a secret]"
    s = line.strip()
    return s[:160] + ("..." if len(s) > 160 else "")


def _deps(path: str, text: str) -> list[str]:
    name = Path(path).name.lower()
    out: list[str] = []
    if name == "requirements.txt":
        for line in text.splitlines():
            m = re.match(r"\s*([A-Za-z0-9_.\-\[\]]+)", line.split("#", 1)[0])
            if m:
                out.append(m.group(1).split("[")[0])
    elif name == "pyproject.toml":
        out += [m.group(1).split("[")[0] for m in re.finditer(r"['\"]([A-Za-z0-9_.\-\[\]]+)\s*[<>=~!;\"']", text)]
    elif name == "package.json":
        import json
        try:
            data = json.loads(text)
        except ValueError:
            return []
        for key in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
            out += list((data.get(key) or {}).keys())
    elif name == "go.mod":
        out += re.findall(r"^\s*(?:require\s+)?([a-z0-9.\-]+\.[a-z]{2,}/[^\s]+)\s+v", text, re.M)
    elif name == "pom.xml":
        for g, a in re.findall(r"<groupId>([^<]+)</groupId>\s*<artifactId>([^<]+)</artifactId>", text):
            out.append(f"{g}:{a}")
    elif name in ("build.gradle", "build.gradle.kts"):
        out += [f"{g}:{a}" for g, a in re.findall(r"['\"]([\w.\-]+):([\w.\-]+):", text)]
    elif name == "cargo.toml":
        sect = re.split(r"^\[", text, flags=re.M)
        for s in sect:
            if s.startswith(("dependencies]", "dev-dependencies]", "build-dependencies]")):
                out += re.findall(r"^([A-Za-z0-9_\-]+)\s*=", s, re.M)
    return out


def scan_files(files: list[dict], *, include_info: bool = True) -> ScanResult:
    """files: [{"path": str, "content": str}]. Returns findings with no secret text."""
    if not isinstance(files, list) or not files:
        raise CodeScanError("files must be a non-empty list of {path, content}")
    if len(files) > MAX_FILES:
        raise CodeScanError(f"at most {MAX_FILES} files per call")
    res = ScanResult()
    for f in files:
        path = str(f.get("path") or "")[:300]
        text = f.get("content")
        if not path or not isinstance(text, str):
            res.skipped.append({"path": path or "?", "reason": "missing path or content"})
            continue
        if res.bytes_scanned + len(text) > MAX_TOTAL_BYTES:
            res.skipped.append({"path": path, "reason": f"over the {MAX_TOTAL_BYTES} byte limit"})
            res.truncated = True
            continue
        res.files_scanned += 1
        res.bytes_scanned += len(text)
        base = Path(path).name.lower()
        if base in MANIFESTS:
            for dep in dict.fromkeys(_deps(path, text)):
                for pat, label, cat, note in DEP_RULES:
                    if pat.match(dep):
                        res.dependencies.append({"file": path, "dependency": dep, "family": label, "category": cat, "note": note})
                        break
            continue
        lang = _lang(path)
        if lang is None:
            res.skipped.append({"path": path, "reason": "not a recognised source or manifest file"})
            continue
        for n, line in enumerate(text.splitlines(), 1):
            if "PRIVATE KEY-----" in line:
                res.secrets_found.append({"file": path, "line": n, "kind": "private key block"})
                continue
            for rule in RULES:
                if rule.langs and lang not in rule.langs:
                    continue
                if not include_info and rule.severity == "info":
                    continue
                if rule.pattern.search(line):
                    if len(res.findings) >= MAX_FINDINGS:
                        res.truncated = True
                        break
                    res.findings.append({"file": path, "line": n, "language": lang, "rule": rule.id,
                                         "category": rule.category, "algorithm": rule.algorithm,
                                         "severity": rule.severity, "excerpt": _excerpt(line), "advice": rule.advice})
    return res


def _allowed_roots() -> list[Path]:
    raw = os.environ.get("PQC_CODE_SCAN_ROOTS", "")
    return [Path(p).resolve() for p in (x.strip() for x in raw.split(",")) if p]


def collect_dir(root: str) -> list[dict]:
    """Read source files under an operator-allowed root. Symlinks are not followed."""
    roots = _allowed_roots()
    if not roots:
        raise CodeScanError("directory scanning is off; the operator must set PQC_CODE_SCAN_ROOTS")
    target = Path(root).resolve()
    if not any(target == r or r in target.parents for r in roots):
        raise CodeScanError("path is outside PQC_CODE_SCAN_ROOTS")
    files: list[dict] = []
    total = 0
    skip_dirs = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", "target", "vendor"}
    for dirpath, dirnames, filenames in os.walk(target, followlinks=False):
        dirnames[:] = [d for d in dirnames if d not in skip_dirs]
        for fn in filenames:
            p = Path(dirpath) / fn
            if p.is_symlink() or not (fn.lower() in MANIFESTS or _lang(fn)):
                continue
            try:
                size = p.stat().st_size
                if size > 512_000 or total + size > MAX_TOTAL_BYTES:
                    continue
                files.append({"path": str(p.relative_to(target)), "content": p.read_text(errors="replace")})
                total += size
            except OSError:
                continue
            if len(files) >= MAX_FILES:
                return files
    return files


def summarize(res: ScanResult) -> dict:
    by_cat: dict[str, int] = {}
    by_alg: dict[str, int] = {}
    for f in res.findings:
        by_cat[f["category"]] = by_cat.get(f["category"], 0) + 1
        by_alg[f["algorithm"]] = by_alg.get(f["algorithm"], 0) + 1
    qv = by_cat.get("quantum-vulnerable", 0)
    ready = by_cat.get("pqc-ready", 0)
    groups: dict[tuple[str, str | None], list[dict]] = {}
    for f in res.findings:
        family = f["algorithm"].split("/")[0].split(" ")[0]
        if family not in FIXED_CATALOGUE and family not in {fam for fam, _r, _n in _PARAM_RULES}:
            continue
        groups.setdefault((f["algorithm"], catalogue_name(family, f.get("excerpt", ""))), []).append(f)
    candidates = []
    for (alg, name), hits in sorted(groups.items(), key=lambda kv: (kv[0][0], kv[0][1] or "")):
        files = sorted({h["file"] for h in hits})[:20]
        cand = {"name": f"code: {alg}" + (f" ({name})" if name else ""), "asset_type": "algorithm",
                "algorithms": [name] if name else [], "location": ", ".join(files),
                "note": f"{len(hits)} code reference(s)"}
        if not name:
            cand["parameter_set"] = "unknown"
            cand["note"] += ("; the code does not state the parameter set, so confirm it before"
                             " pqc_cbom_add_asset")
        candidates.append(cand)
    if qv and not ready:
        verdict = "CLASSICAL_ONLY"
    elif qv and ready:
        verdict = "MIXED"
    elif ready:
        verdict = "PQC_PRESENT"
    else:
        verdict = "NO_PUBLIC_KEY_CRYPTO_FOUND"
    return {"verdict": verdict, "by_category": by_cat, "by_algorithm": by_alg,
            "cbom_candidates": candidates,
            "notes": ["Pattern rules, not a parser: check each finding before you act on it.",
                      "Crypto chosen in config files, libraries or at runtime is not visible to this scan."]}
