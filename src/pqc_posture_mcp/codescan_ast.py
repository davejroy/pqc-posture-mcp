# Copyright 2026 Tyrvant Technologies LLC / The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Pure-stdlib Python AST cryptographic auditor with intra-scope constant propagation.

Avoids brittle line-regex false positives on comments, docstrings, and regex/rule
definitions while accurately resolving multi-line calls, key sizes, curves, TLS
floors, JWT options, weak KDFs/ciphers/modes/PRNGs, and PQC/CNSA 2.0 usage.

Scholarly & Standards References (see docs/MATHEMATICAL-FOUNDATIONS.md Sec. 9):
  - Single-pass intra-scope constant propagation over Python's abstract syntax tree (AST)
    suppresses lexical false positives in comments/docstrings while resolving bound constants.
  - Cryptographic classifications follow Shor (1997, DOI:10.1137/S0097539795293172),
    Grover (1996, DOI:10.1145/237814.237866), Giacon-Heuer-Poettering (2018,
    DOI:10.1007/978-3-319-76578-5_7), NIST FIPS 203/204/205, SP 800-52r2, and NSA CNSA 2.0.
"""

from __future__ import annotations

import ast
import re
from typing import Any

from pqc_posture_mcp.codescan_rules import (
    _CBC,
    _JWT_NONE,
    _QV,
    _SIGN,
    _TLS_12,
    _TLS_NOVERIFY,
    _TLS_OLD,
    _WEAK,
    detect_line_secret,
    effective_severity,
    is_rule_suppressed,
    make_finding,
    parse_inline_suppression,
)

_WEAK_HASH_NAMES = {"md4", "md5", "sha1", "sha-1", "ripemd160", "ripemd-160"}
_CRYPTO_VAR_RE = re.compile(r"(?i)(?:^|_)(?:key|iv|nonce|salt|token|secret|seed|session|otp|csrf)(?:$|_)")
_GROUP_VAR_RE = re.compile(r"(?i)(?:group|curve|kex|kem|tls|ssl|cipher|alg|algorithm|sig|jwt)")
_AGILITY_VALS = {
    "rsa", "ec", "ecdh", "ecdsa", "p-256", "p256", "p-384", "p384", "secp256r1",
    "secp384r1", "secp521r1", "x25519", "rs256", "rs384", "rs512", "es256", "es384", "es512",
}
_JWT_CLASSICAL = {"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA"}
_JWT_HMAC = {"HS256", "HS384", "HS512"}
_JWT_PARAM = {"ES256": "ECDSA-P256-SHA256", "ES384": "ECDSA-P384-SHA384", "ES512": "ECDSA-P521-SHA512", "EdDSA": "Ed25519"}
_CURVE_PARAM = {
    "secp256r1": "ECDH-P256", "p256": "ECDH-P256", "p-256": "ECDH-P256", "prime256v1": "ECDH-P256",
    "secp384r1": "ECDH-P384", "p384": "ECDH-P384", "p-384": "ECDH-P384",
    "secp521r1": "ECDH-P521", "p521": "ECDH-P521", "p-521": "ECDH-P521",
}
_WEAK_CURVES = {"secp192r1", "sect163k1", "sect163r2", "p192", "p-192"}
_WEAK_TLS_CIPHER_RE = re.compile(r"(?i)\b(RC4|3DES|DES|MD5|NULL|aNULL|eNULL|EXPORT|EXP|ADH|AECDH)\b")
_LEGACY_SSL_PROTOS = frozenset({
    "PROTOCOL_SSLv2", "PROTOCOL_SSLv3", "PROTOCOL_SSLv23",
    "PROTOCOL_" + "TLSv1", "PROTOCOL_" + "TLSv1_1",
})
_PQ_COMBINE_LEFT = re.compile(r"(?i)(mlkem|kyber|pq_?secret|kem_?ss|pqc)")
_PQ_COMBINE_RIGHT = re.compile(r"(?i)(ecdh|x25519|classical|ecc)")
_KDF_FUNCS = {"hkdf", "kdf", "sha384", "sha512", "sha256", "derive", "pbkdf2_hmac"}


_CLASSICAL_KEX_CIPHER_RE = re.compile(r"(?i)(?:^|[:\s,+!-])(?:ECDHE|EECDH|DHE|EDH|kRSA|kECDHE|kDHE|AES\d*-GCM-SHA\d+|AES\d*-SHA\d*)(?:[-:\s,]|$)")


def _dotted(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    return ""


def _resolve(node: ast.AST | None, env: dict[str, Any]) -> Any:
    if node is None:
        return None
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.Name):
        return env.get(node.id)
    if isinstance(node, ast.Attribute):
        return _dotted(node)
    if isinstance(node, ast.Call):
        d = _dotted(node.func)
        if d:
            return d
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return [_resolve(e, env) for e in node.elts]
    if isinstance(node, ast.Dict):
        out: dict[Any, Any] = {}
        for k, v in zip(node.keys, node.values):
            rk = _resolve(k, env)
            if isinstance(rk, (str, int)):
                out[rk] = _resolve(v, env)
        return out
    return None


def _kw(call: ast.Call, name: str) -> ast.AST | None:
    for kw in call.keywords:
        if kw.arg == name:
            return kw.value
    return None


def _is_docstring_stmt(stmt: ast.stmt) -> bool:
    return isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str)


def _collect_docstring_lines(tree: ast.AST) -> set[int]:
    lines: set[int] = set()
    for node in ast.walk(tree):
        body = getattr(node, "body", None)
        if isinstance(body, list) and body and _is_docstring_stmt(body[0]):
            first = body[0]
            start = getattr(first, "lineno", 0)
            end = getattr(first, "end_lineno", start) or start
            lines.update(range(start, end + 1))
    return lines


def _is_rule_or_regex_call(node: ast.Call) -> bool:
    d = _dotted(node.func)
    return d in {"re.compile", "_r", "Rule", "Pattern.compile"} or d.endswith(".compile")


def _extract_pqc_param(text: str) -> tuple[str, str | None] | None:
    low = text.lower()
    if "x25519mlkem768" in low:
        return ("Hybrid ML-KEM", "X25519MLKEM768")
    if "secp384r1mlkem1024" in low or "mlkem1024nistp384" in low:
        return ("Hybrid ML-KEM", "SecP384r1MLKEM1024")
    if "secp256r1mlkem768" in low or "mlkem768nistp256" in low:
        return ("Hybrid ML-KEM", "SecP256r1MLKEM768")
    m = re.search(r"ml[-_]?kem[-_]?(512|768|1024)", low)
    if m:
        return ("ML-KEM", f"ML-KEM-{m.group(1)}")
    m = re.search(r"ml[-_]?dsa[-_]?(44|65|87)", low)
    if m:
        return ("ML-DSA", f"ML-DSA-{m.group(1)}")
    if "slh_dsa" in low or "slh-dsa" in low or "slhdsa" in low:
        return ("SLH-DSA", None)
    return None


def scan_python_ast(
    path: str,
    text: str,
    *,
    profile: str = "S",
    context: str = "code",
    include_info: bool = True,
) -> tuple[list[dict], list[dict], int] | None:
    """Scan Python source via `ast.parse`.

    Returns `(findings, secrets_found, suppressed_count)` or `None` if `SyntaxError`
    (signaling caller to fall back to comment-stripped lexical scanning).
    """
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return None

    lines = text.splitlines()
    suppressions: dict[int, set[str] | None] = {
        i: parse_inline_suppression(ln) for i, ln in enumerate(lines, 1)
    }
    secrets_found: list[dict] = []
    for i, ln in enumerate(lines, 1):
        sk = detect_line_secret(ln)
        if sk:
            secrets_found.append({"file": path, "line": i, "kind": sk})

    doc_lines = _collect_docstring_lines(tree)
    findings: list[dict] = []
    seen: set[tuple[int, str]] = set()
    suppressed_count = 0

    def _line(lineno: int) -> str:
        return lines[lineno - 1] if 1 <= lineno <= len(lines) else ""

    def emit(
        lineno: int,
        rule_id: str,
        category: str,
        algorithm: str,
        severity: str,
        advice: str,
        *,
        parameter_set: str | None = None,
        cwe: str = "",
        fact_id: str = "",
        profile_s_severity: str = "",
    ) -> None:
        nonlocal suppressed_count
        if lineno in doc_lines:
            return
        sev = effective_severity(severity, profile, profile_s_severity)
        if not include_info and sev == "info":
            return
        if is_rule_suppressed(suppressions.get(lineno), rule_id):
            suppressed_count += 1
            return
        key = (lineno, rule_id)
        if key in seen:
            return
        seen.add(key)
        findings.append(
            make_finding(
                file=path,
                line=lineno,
                language="python",
                rule=rule_id,
                category=category,
                algorithm=algorithm,
                severity=sev,
                excerpt=_line(lineno),
                advice=advice,
                parser="python-ast",
                context=context,
                parameter_set=parameter_set,
                cwe=cwe,
                fact_id=fact_id,
            )
        )

    # Track imported module/symbol aliases (alias -> canonical full name).
    imports: dict[str, str] = {}
    fn_aliases: set[str] = set()

    def _canonical(name: str) -> str:
        if not name:
            return ""
        parts = name.split(".")
        head = imports.get(parts[0], parts[0])
        return ".".join([head, *parts[1:]]) if len(parts) > 1 else head

    def _visit_block(stmts: list[ast.stmt], parent_env: dict[str, Any]) -> None:
        env = dict(parent_env)
        for stmt in stmts:
            if _is_docstring_stmt(stmt):
                continue
            _visit_stmt(stmt, env)

    def _visit_stmt(stmt: ast.stmt, env: dict[str, Any]) -> None:
        lineno = getattr(stmt, "lineno", 1)

        if isinstance(stmt, ast.Import):
            for alias in stmt.names:
                asname = alias.asname or alias.name.split(".")[0]
                imports[asname] = alias.name
                _check_import(lineno, alias.name, "")
            return

        if isinstance(stmt, ast.ImportFrom):
            mod = stmt.module or ""
            for alias in stmt.names:
                asname = alias.asname or alias.name
                full = f"{mod}.{alias.name}" if mod else alias.name
                imports[asname] = full
                _check_import(lineno, mod, alias.name)
            return

        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            _visit_block(stmt.body, env)
            return

        if isinstance(stmt, ast.ClassDef):
            _visit_block(stmt.body, env)
            return

        if isinstance(stmt, ast.Assign):
            val = _resolve(stmt.value, env)
            for tgt in stmt.targets:
                if isinstance(tgt, ast.Name):
                    # `gen = rsa.generate_private_key` makes `gen(...)` an alias of the API.
                    if isinstance(stmt.value, ast.Attribute) or (isinstance(stmt.value, ast.Name) and val is None):
                        dotted = _canonical(_dotted(stmt.value))
                        if "." in dotted:
                            imports[tgt.id] = dotted
                            fn_aliases.add(tgt.id)
                    elif tgt.id in fn_aliases:
                        imports.pop(tgt.id, None)
                        fn_aliases.discard(tgt.id)
                    if val is not None:
                        env[tgt.id] = val
                    _check_assignment(lineno, tgt.id, stmt.value, val, env)
                elif isinstance(tgt, ast.Attribute):
                    _check_attr_assign(lineno, tgt, stmt.value, val, env)
            _walk_expr(stmt.value, env)
            return

        if isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
            val = _resolve(stmt.value, env)
            if isinstance(stmt.target, ast.Name):
                if val is not None:
                    env[stmt.target.id] = val
                _check_assignment(lineno, stmt.target.id, stmt.value, val, env)
            elif isinstance(stmt.target, ast.Attribute):
                _check_attr_assign(lineno, stmt.target, stmt.value, val, env)
            _walk_expr(stmt.value, env)
            return

        # Control-flow blocks
        for attr in ("body", "orelse", "finalbody"):
            sub = getattr(stmt, attr, None)
            if isinstance(sub, list) and sub and isinstance(sub[0], ast.stmt):
                _visit_block(sub, env)
        if isinstance(stmt, ast.Try):
            for h in stmt.handlers:
                _visit_block(h.body, env)
        if isinstance(stmt, ast.With):
            for item in stmt.items:
                _walk_expr(item.context_expr, env)
        elif hasattr(stmt, "value") and isinstance(stmt.value, ast.AST):
            _walk_expr(stmt.value, env)
        elif hasattr(stmt, "test") and isinstance(stmt.test, ast.AST):
            _walk_expr(stmt.test, env)

    def _check_import(lineno: int, mod: str, name: str) -> None:
        full = f"{mod}.{name}".strip(".")
        low = full.lower()
        if low == "oqs" or low.startswith("oqs.") or "liboqs" in low:
            emit(lineno, "pqc-liboqs", "pqc-ready", "liboqs", "low",
                 "liboqs is a research library; its own docs advise against production use. Prefer a FIPS 140-3 validated module.",
                 fact_id="cmvp-pqc")
        elif "pqcrypto" in low or ".mldsa" in low or ".mlkem" in low or low.endswith(("mldsa", "mlkem")):
            pqc = _extract_pqc_param(full)
            if pqc:
                fam, param = pqc
                if param == "ML-KEM-512":
                    emit(lineno, "pqc-mlkem-512-gap", "cnsa-gap", "ML-KEM-512", "medium",
                         "ML-KEM-512 (NIST Category 1) is below the reference profile floor (ML-KEM-768 transition, ML-KEM-1024 CNSA 2.0).",
                         parameter_set=param, fact_id="nist-fips203", profile_s_severity="high")
                rule = "pqc-mlkem" if fam == "ML-KEM" else ("pqc-mldsa" if fam == "ML-DSA" else "pqc-slhdsa")
                emit(lineno, rule, "pqc-ready", fam, "info",
                     f"PQC {fam} import found. Verify CNSA 2.0 parameter set (ML-KEM-1024 / ML-DSA-87).",
                     parameter_set=param, fact_id="nist-fips203")
        elif any(tok in low for tok in ("kyber", "dilithium")):
            emit(lineno, "pqc-legacy-names", "pqc-ready", "Kyber/Dilithium (pre-standard)", "medium",
                 "Pre-standard draft name. Move to FIPS 203 ML-KEM / FIPS 204 ML-DSA.",
                 fact_id="nist-fips203")

    def _check_assignment(lineno: int, var_name: str, expr: ast.AST, val: Any, env: dict[str, Any]) -> None:
        # Non-CSPRNG assigned to crypto/token/key variable
        if isinstance(expr, ast.Call):
            fn = _canonical(_dotted(expr.func))
            if (fn.startswith("random.") or fn in {"randint", "randrange", "choice", "getrandbits", "randbytes"}) and _CRYPTO_VAR_RE.search(var_name):
                emit(lineno, "py-weak-prng", "weak", "Non-CSPRNG", "high",
                     "Python `random` module is not cryptographically secure. Use `secrets` or `os.urandom` for keys, nonces, IVs, and tokens.",
                     cwe="CWE-338")
        if isinstance(val, str):
            low = val.lower().strip()
            if _GROUP_VAR_RE.search(var_name):
                if low in _AGILITY_VALS:
                    emit(lineno, "agility-hardcoded", "agility", "hard-coded choice", "low",
                         "Algorithm chosen in code. Move it to configuration so a PQC swap is a config change (M-26-15 App. A Sec. 5).",
                         fact_id="omb-m2615")
                if val in _JWT_CLASSICAL:
                    emit(lineno, "jwt-alg", "quantum-vulnerable", "JWT RSA/ECDSA", "medium",
                         "Token signed with a classical algorithm. M-26-15 App. A Sec. 7 names PQC-signed tokens as a Zero Trust touchpoint.",
                         parameter_set=_JWT_PARAM.get(val), cwe="CWE-327", fact_id="omb-m2615")
                pqc = _extract_pqc_param(val)
                if pqc:
                    fam, param = pqc
                    if param == "X25519MLKEM768":
                        emit(lineno, "pqc-hybrid", "pqc-ready", "Hybrid ML-KEM", "info",
                             "Hybrid PQC key exchange found.", parameter_set=param, fact_id="rfc10024")
                        emit(lineno, "pqc-x25519-fips-caveat", "cnsa-gap", "X25519MLKEM768 (FIPS IG D.S caveat)", "low",
                             "Under FIPS 140-3 IG D.S, X25519 is non-approved (MIS Table 8 'no security claimed'); for FedRAMP/CNSA 2.0 hybrid legs prefer SecP384r1MLKEM1024 or pure MLKEM1024.",
                             parameter_set=param, fact_id="fips140-3-ig-ds")
                    elif param == "ML-KEM-512":
                        emit(lineno, "pqc-mlkem-512-gap", "cnsa-gap", "ML-KEM-512", "medium",
                             "ML-KEM-512 (NIST Category 1) is below the reference profile floor.",
                             parameter_set=param, fact_id="nist-fips203", profile_s_severity="high")
                    else:
                        rule = "pqc-hybrid" if fam == "Hybrid ML-KEM" else ("pqc-mlkem" if fam == "ML-KEM" else "pqc-mldsa")
                        emit(lineno, rule, "pqc-ready", fam, "info",
                             f"{fam} configured.", parameter_set=param, fact_id="rfc10024")

    def _check_attr_assign(lineno: int, target: ast.Attribute, expr: ast.AST, val: Any, env: dict[str, Any]) -> None:
        attr = target.attr
        val_s = str(val or _dotted(expr))
        if attr == "minimum_version":
            if any(x in val_s for x in ("SSLv3", "TLSv1_1", "TLSv1\b")) or val_s.endswith(("TLSv1", "TLSv1_1", "SSLv3")):
                emit(lineno, "py-tls-legacy", "weak", "Legacy TLS", "high", _TLS_OLD, cwe="CWE-327", fact_id="nist-sp800-52r2")
            elif val_s.endswith("TLSv1_2"):
                emit(lineno, "py-tls-12-floor", "cnsa-gap", "TLS 1.2", "medium", _TLS_12, cwe="CWE-327", fact_id="eo14306")
        elif attr == "verify_mode" and val_s.endswith("CERT_NONE"):
            emit(lineno, "py-tls-noverify", "weak", "TLS verify disabled", "high", _TLS_NOVERIFY, cwe="CWE-295")

    def _walk_expr(node: ast.AST, env: dict[str, Any]) -> None:
        for child in ast.walk(node):
            if isinstance(child, ast.Call):
                if _is_rule_or_regex_call(child):
                    continue
                _check_call(child, env)
            elif isinstance(child, ast.Attribute):
                _check_attr_ref(child)

    def _check_attr_ref(node: ast.Attribute) -> None:
        lineno = getattr(node, "lineno", 1)
        canon = _canonical(_dotted(node))
        if canon.endswith("AES.MODE_ECB") or canon.endswith("MODE_ECB"):
            emit(lineno, "weak-ecb", "weak", "ECB mode", "high", "ECB leaks plaintext patterns. Use AES-256-GCM.", cwe="CWE-327")
        elif canon.endswith("AES.MODE_CBC") or canon.endswith("MODE_CBC"):
            emit(lineno, "weak-cbc", "weak", "CBC mode", "medium", _CBC, cwe="CWE-327")

    def _check_call(call: ast.Call, env: dict[str, Any]) -> None:
        lineno = getattr(call, "lineno", 1)
        raw_fn = _dotted(call.func)
        fn = _canonical(raw_fn)
        short = raw_fn.split(".")[-1] if raw_fn else ""
        low_fn = fn.lower()

        # --- Asymmetric RSA ---
        if fn.endswith(("rsa.generate_private_key", "RSA.generate")):
            bits = _resolve(_kw(call, "key_size"), env)
            if bits is None:
                # rsa.generate_private_key(public_exponent, key_size) or RSA.generate(bits)
                idx = 1 if fn.endswith("generate_private_key") else 0
                if len(call.args) > idx:
                    bits = _resolve(call.args[idx], env)
            param = f"RSA-{bits}" if isinstance(bits, int) and bits in (1024, 2048, 3072, 4096) else None
            if isinstance(bits, int) and bits < 2048:
                emit(lineno, "py-rsa-weak-size", "weak", f"RSA-{bits}", "high",
                     f"RSA-{bits} is critically weak (<2048 bits) and quantum-vulnerable. Replace immediately.",
                     parameter_set=param, cwe="CWE-326")
            emit(lineno, "py-rsa", "quantum-vulnerable", "RSA", "high", _QV,
                 parameter_set=param, cwe="CWE-327", fact_id="omb-m2615")
            return

        if fn.endswith(("padding.OAEP", "PKCS1_OAEP.new")):
            emit(lineno, "py-rsa", "quantum-vulnerable", "RSA", "high", _QV, cwe="CWE-327", fact_id="omb-m2615")
            return

        if fn.endswith(("padding.PKCS1v15", "PKCS1_v1_5.new")):
            emit(lineno, "weak-pkcs1v15", "weak", "RSA PKCS#1 v1.5", "high",
                 "PKCS#1 v1.5 padding is vulnerable to Bleichenbacher attacks. Use OAEP and plan migration to ML-KEM.",
                 cwe="CWE-780")
            return

        # --- Asymmetric ECC / ECDH / X25519 / Ed25519 / DH / DSA ---
        if fn.endswith(("ec.generate_private_key", "ECC.generate")):
            curve_arg = _kw(call, "curve") or (call.args[0] if call.args else None)
            curve_val = str(_resolve(curve_arg, env) or "").lower().split(".")[-1]
            param = _CURVE_PARAM.get(curve_val)
            if curve_val in _WEAK_CURVES:
                emit(lineno, "py-ec-weak-curve", "weak", f"ECC ({curve_val})", "high",
                     f"Elliptic curve {curve_val} provides insufficient classical security and is quantum-vulnerable.",
                     cwe="CWE-326")
            emit(lineno, "py-ec", "quantum-vulnerable", "ECC", "high", _QV,
                 parameter_set=param, cwe="CWE-327", fact_id="omb-m2615")
            return

        if fn.endswith(("X25519PrivateKey.generate", "X448PrivateKey.generate")):
            alg = "X448" if "X448" in fn else "X25519"
            emit(lineno, "py-x25519", "quantum-vulnerable", alg, "high", _QV,
                 parameter_set=alg, cwe="CWE-327", fact_id="omb-m2615")
            return

        if fn.endswith(("Ed25519PrivateKey.generate", "Ed448PrivateKey.generate")):
            alg = "Ed448" if "Ed448" in fn else "Ed25519"
            emit(lineno, "py-ed25519", "quantum-vulnerable", alg, "medium", _SIGN,
                 parameter_set=alg, cwe="CWE-327", fact_id="eo14412")
            return

        if fn.endswith(("dh.generate_parameters", "dsa.generate_private_key", "DSA.generate")):
            emit(lineno, "py-dh", "quantum-vulnerable", "DH/DSA", "high", _QV, cwe="CWE-327", fact_id="omb-m2615")
            return

        # --- Hashes (hashlib / hmac / cryptography.hashes / PyCryptodome) ---
        if fn in ("hashlib.md5", "hashlib.sha1", "MD5.new", "SHA.new", "SHA1.new") or fn.endswith(("hashes.MD5", "hashes.SHA1")):
            alg = "MD5" if "md5" in low_fn else "SHA-1"
            rule = "weak-md5" if alg == "MD5" else "weak-sha1"
            ufs = _resolve(_kw(call, "usedforsecurity"), env)
            sev = "low" if ufs is False else "high"
            advice = (
                f"{alg} marked usedforsecurity=False (non-cryptographic checksum). Confirm it is never used for integrity/auth."
                if ufs is False else _WEAK
            )
            emit(lineno, rule, "weak", alg, sev, advice, parameter_set=alg, cwe="CWE-328")
            return

        if fn == "hashlib.new" and call.args:
            alg_val = str(_resolve(call.args[0], env) or "").lower().strip()
            if alg_val in _WEAK_HASH_NAMES:
                alg = "MD5" if "md5" in alg_val else ("SHA-1" if "sha" in alg_val else alg_val.upper())
                rule = "weak-md5" if alg == "MD5" else "weak-sha1"
                ufs = _resolve(_kw(call, "usedforsecurity"), env)
                emit(lineno, rule, "weak", alg, "low" if ufs is False else "high", _WEAK,
                     parameter_set=alg if alg in ("MD5", "SHA-1") else None, cwe="CWE-328")
                return

        if fn in ("hmac.new", "hmac.digest"):
            dig = _resolve(_kw(call, "digestmod"), env)
            if dig is None and len(call.args) >= 3:
                dig = _resolve(call.args[2], env)
            dig_s = str(dig or "").lower()
            if any(w in dig_s for w in ("md5", "sha1", "sha-1")):
                alg = "MD5" if "md5" in dig_s else "SHA-1"
                emit(lineno, "weak-md5" if alg == "MD5" else "weak-sha1", "weak", f"HMAC-{alg}", "high",
                     f"Weak hash {alg} in HMAC. Use HMAC-SHA-384 or HMAC-SHA-512 (CNSA 2.0).", cwe="CWE-328")
                return

        # --- Symmetric Ciphers & Modes ---
        if fn.endswith("modes.ECB"):
            emit(lineno, "weak-ecb", "weak", "ECB mode", "high", "ECB leaks plaintext patterns. Use AES-256-GCM.", cwe="CWE-327")
            return
        if fn.endswith("modes.CBC"):
            emit(lineno, "weak-cbc", "weak", "CBC mode", "medium", _CBC, cwe="CWE-327")
            return
        if fn.endswith(("algorithms.TripleDES", "DES.new", "DES3.new")):
            emit(lineno, "weak-des", "weak", "DES/3DES", "high", _WEAK, parameter_set="3DES", cwe="CWE-327")
            return
        if fn.endswith(("algorithms.ARC4", "ARC4.new")):
            emit(lineno, "weak-rc4", "weak", "RC4", "high", _WEAK, parameter_set="RC4", cwe="CWE-327")
            return
        if fn.endswith(("algorithms.Blowfish", "algorithms.CAST5", "algorithms.IDEA", "Blowfish.new")):
            emit(lineno, "weak-blowfish", "weak", "Blowfish", "medium", _WEAK, parameter_set="Blowfish", cwe="CWE-327")
            return
        if fn.endswith("algorithms.AES") and call.args:
            key_val = _resolve(call.args[0], env)
            if isinstance(key_val, (bytes, bytearray)) and len(key_val) == 16:
                emit(lineno, "cnsa-aes128", "cnsa-gap", "AES-128-GCM", "low",
                     "16-byte (128-bit) AES key is below CNSA 2.0 (AES-256 required).",
                     parameter_set="AES-128-GCM", fact_id="cnsa2-algorithms", profile_s_severity="medium")
                return

        # --- KDFs ---
        if fn.endswith("PBKDF2HMAC") or fn == "hashlib.pbkdf2_hmac":
            alg_arg = _resolve(_kw(call, "algorithm") or (call.args[0] if call.args else None), env)
            iters = _resolve(_kw(call, "iterations") or (call.args[3] if fn == "hashlib.pbkdf2_hmac" and len(call.args) > 3 else None), env)
            if any(w in str(alg_arg or "").lower() for w in ("md5", "sha1", "sha-1")):
                emit(lineno, "weak-kdf-hash", "weak", "PBKDF2-SHA1", "high",
                     "PBKDF2 configured with weak hash. Use SHA-384/SHA-512 or Argon2id.", cwe="CWE-916")
            if isinstance(iters, int) and iters < 100_000:
                emit(lineno, "weak-kdf-iterations", "weak", "Low-iteration PBKDF2", "medium",
                     f"PBKDF2 iterations ({iters}) is below modern OWASP/NIST minimums (>=600,000 for SHA-256 / >=210,000 for SHA-512).",
                     cwe="CWE-916")
            return

        # --- TLS / SSL ---
        if fn in ("ssl.SSLContext",) and call.args:
            proto = str(_resolve(call.args[0], env) or "").split(".")[-1]
            if proto in _LEGACY_SSL_PROTOS:
                emit(lineno, "py-tls-legacy", "weak", "Legacy TLS", "high", _TLS_OLD, cwe="CWE-327", fact_id="nist-sp800-52r2")
            return

        if short == "set_ciphers" and call.args:
            cstr = str(_resolve(call.args[0], env) or "")
            if _WEAK_TLS_CIPHER_RE.search(cstr):
                emit(lineno, "py-tls-weak-cipher", "weak", "Weak TLS cipher suite", "high",
                     "Weak or non-AEAD TLS cipher suite configured. Restrict to TLS 1.3 AES-256-GCM-SHA384.",
                     cwe="CWE-327", fact_id="nist-sp800-52r2")
            if _CLASSICAL_KEX_CIPHER_RE.search(cstr):
                emit(lineno, "py-tls-classical-kex", "quantum-vulnerable", "Classical TLS 1.2 key exchange", "high",
                     "TLS 1.2 cipher list relies on ECDHE/DHE/RSA key exchange (harvest-now-decrypt-later). "
                     "Require TLS 1.3 with an ML-KEM group (MLKEM1024 / SecP384r1MLKEM1024).",
                     cwe="CWE-327", fact_id="rfc10024")
            return

        if short == "set_groups" and call.args:
            gstr = str(_resolve(call.args[0], env) or "")
            pqc = _extract_pqc_param(gstr)
            if pqc:
                fam, param = pqc
                emit(lineno, "pqc-hybrid" if fam == "Hybrid ML-KEM" else "pqc-mlkem", "pqc-ready", fam, "info",
                     "TLS PQC group configured via set_groups().", parameter_set=param, fact_id="rfc10024")
                if "x25519mlkem768" in gstr.lower():
                    emit(lineno, "pqc-x25519-fips-caveat", "cnsa-gap", "X25519MLKEM768 (FIPS IG D.S caveat)", "low",
                         "Under FIPS 140-3 IG D.S, X25519 is non-approved; prefer SecP384r1MLKEM1024 or pure MLKEM1024.",
                         parameter_set="X25519MLKEM768", fact_id="fips140-3-ig-ds")
            elif gstr:
                emit(lineno, "py-tls-classical-groups", "quantum-vulnerable", "Classical TLS groups", "high",
                     "TLS group list contains no ML-KEM group. Add MLKEM1024 / SecP384r1MLKEM1024.",
                     cwe="CWE-327", fact_id="rfc10024")
            return

        if fn.startswith(("requests.", "httpx.")):
            v = _resolve(_kw(call, "verify"), env)
            if v is False:
                emit(lineno, "py-tls-noverify", "weak", "TLS verify disabled", "high", _TLS_NOVERIFY, cwe="CWE-295")
                return

        # --- JWT ---
        if fn.endswith(("jwt.encode", "jwt.decode")):
            alg = _resolve(_kw(call, "algorithm"), env)
            algs = _resolve(_kw(call, "algorithms"), env)
            opts = _resolve(_kw(call, "options"), env)
            verify_kw = _resolve(_kw(call, "verify"), env)
            alg_list = [alg] if isinstance(alg, str) else ([a for a in algs if isinstance(a, str)] if isinstance(algs, list) else [])
            if verify_kw is False or (isinstance(opts, dict) and opts.get("verify_signature") is False) or any(a.lower() == "none" for a in alg_list):
                emit(lineno, "jwt-alg-none", "weak", "JWT none/unverified", "high", _JWT_NONE, cwe="CWE-347")
            for a in alg_list:
                if a in _JWT_CLASSICAL:
                    emit(lineno, "jwt-alg", "quantum-vulnerable", "JWT RSA/ECDSA", "medium",
                         "Token signed with a classical algorithm. Plan RFC 9964 ML-DSA-87 JWS (M-26-15 App. A Sec. 7).",
                         parameter_set=_JWT_PARAM.get(a), cwe="CWE-327", fact_id="omb-m2615")
                elif a in _JWT_HMAC and fn.endswith("jwt.encode") and len(call.args) >= 2 and isinstance(call.args[1], ast.Constant) and isinstance(call.args[1].value, str):
                    emit(lineno, "jwt-hs-hardcoded", "weak", f"JWT {a} hardcoded secret", "high",
                         "Hardcoded HMAC JWT secret in source code. Load signing keys from a KMS/secrets manager.",
                         cwe="CWE-798")
                elif a.upper().startswith("ML-DSA"):
                    emit(lineno, "pqc-mldsa", "pqc-ready", "ML-DSA", "info",
                         "PQC ML-DSA JWS algorithm found (RFC 9964).", parameter_set=a.upper(), fact_id="pq-rfcs")
            return

        # --- PQC Naive Hybrid KEM Combiner (SP 800-227 Sec. 4.6.2) ---
        if short.lower() in _KDF_FUNCS and call.args:
            first = call.args[0]
            if isinstance(first, ast.BinOp) and isinstance(first.op, ast.Add):
                left = _dotted(first.left)
                right = _dotted(first.right)
                if (_PQ_COMBINE_LEFT.search(left) and _PQ_COMBINE_RIGHT.search(right)) or (
                    _PQ_COMBINE_LEFT.search(right) and _PQ_COMBINE_RIGHT.search(left)
                ):
                    emit(lineno, "pqc-naive-combiner", "weak", "Non-bound hybrid KEM combiner", "high",
                         "Naive KDF(K1 || K2) concatenation does not preserve IND-CCA2 security. Bind ciphertexts and public keys per NIST SP 800-227 Sec. 4.6.2.",
                         cwe="CWE-327", fact_id="nist-sp800-227")
                    return

        # --- OQS / PQC calls ---
        if fn.startswith("oqs.") and short in ("KeyEncapsulation", "Signature"):
            emit(lineno, "pqc-liboqs", "pqc-ready", "liboqs", "low",
                 "liboqs is a research library; prefer a FIPS 140-3 validated module for production.",
                 fact_id="cmvp-pqc")
            if call.args:
                arg0 = str(_resolve(call.args[0], env) or "")
                pqc = _extract_pqc_param(arg0)
                if pqc:
                    fam, param = pqc
                    emit(lineno, "pqc-mlkem" if fam == "ML-KEM" else "pqc-mldsa", "pqc-ready", fam, "info",
                         f"{fam} invoked via liboqs.", parameter_set=param, fact_id="nist-fips203")

    _visit_block(tree.body, {})
    return findings, secrets_found, suppressed_count
