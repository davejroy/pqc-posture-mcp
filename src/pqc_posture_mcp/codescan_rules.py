# Copyright 2026 Tyrvant Technologies LLC / The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Unified cryptographic rule catalog, secret redaction helpers, and file classification.

Pure stdlib + pqc_mcp_common.secrets so both runtime scans and ClusterFuzzLite fuzzers
can import this module without third-party dependencies.

Scholarly & Standards References (see docs/MATHEMATICAL-FOUNDATIONS.md):
  - Shor (1997), DOI:10.1137/S0097539795293172; Grover (1996), DOI:10.1145/237814.237866
  - Regev (2009), J. ACM 56(6), DOI:10.1145/1568318.1568324 (LWE foundation for ML-KEM / ML-DSA)
  - Bos et al. (2018), IEEE EuroS&P, DOI:10.1109/EuroSP.2018.00032 (CRYSTALS-Kyber / ML-KEM)
  - Ducas et al. (2018), IACR TCHES 2018(1), DOI:10.13154/tches.v2018.i1.238-268 (CRYSTALS-Dilithium / ML-DSA)
  - Bernstein et al. (2019), ACM CCS, DOI:10.1145/3319535.3363229 (SPHINCS+ / SLH-DSA)
  - Giacon, Heuer & Poettering (2018), PKC 2018, DOI:10.1007/978-3-319-76578-5_7 (KEM combiners; detects naive XOR/concat)
  - NIST FIPS 203/204/205, SP 800-227 (KEMs), SP 800-52r2 (TLS), IR 8547, NSA CNSA 2.0.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path

from pqc_mcp_common.secrets import contains_secret

# Severity ordering (highest first) used for prioritization under response caps.
SEVERITY_RANK: dict[str, int] = {"high": 0, "medium": 1, "low": 2, "info": 3}

# Source code languages mapped by file extension.
LANG_BY_EXT: dict[str, str] = {
    ".py": "python", ".pyi": "python",
    ".java": "java", ".kt": "java", ".kts": "java", ".scala": "java",
    ".go": "go",
    ".js": "js", ".mjs": "js", ".cjs": "js", ".ts": "js", ".tsx": "js", ".jsx": "js",
    ".c": "c", ".h": "c", ".cc": "c", ".cpp": "c", ".hpp": "c",
    ".rs": "rust",
    ".cs": "csharp",
    ".rb": "ruby",
    ".php": "php",
    ".swift": "swift",
    ".sh": "shell", ".bash": "shell", ".zsh": "shell", ".ps1": "shell",
}

# Dependency manifests recognized by exact basename or glob/suffix patterns.
MANIFESTS: frozenset[str] = frozenset({
    "requirements.txt", "pyproject.toml", "package.json", "go.mod",
    "pom.xml", "build.gradle", "build.gradle.kts", "cargo.toml",
    "pipfile", "composer.json", "gemfile",
})

# Structured configuration, IaC, certificate, and document extensions.
YAML_EXTS: frozenset[str] = frozenset({".yml", ".yaml"})
JSON_EXTS: frozenset[str] = frozenset({".json"})
TOML_EXTS: frozenset[str] = frozenset({".toml"})
HCL_EXTS: frozenset[str] = frozenset({".tf", ".tfvars", ".hcl"})
CONFIG_EXTS: frozenset[str] = frozenset({".conf", ".cnf", ".cfg", ".ini", ".properties"})
PEM_EXTS: frozenset[str] = frozenset({".pem", ".crt", ".cer"})
DOC_EXTS: frozenset[str] = frozenset({".md", ".mdx", ".rst"})
NOTEBOOK_EXTS: frozenset[str] = frozenset({".ipynb"})

# Extensions whose raw contents should never be read by directory walks (binary keystores / raw private keys).
SENSITIVE_KEY_EXTS: frozenset[str] = frozenset({".key", ".p12", ".pfx", ".jks", ".keystore", ".der"})

# Exact basenames for extensionless or named config/container files.
NAMED_CONFIGS: dict[str, str] = {
    "dockerfile": "dockerfile",
    "containerfile": "dockerfile",
    "nginx.conf": "nginx",
    "haproxy.cfg": "haproxy",
    "sshd_config": "sshd",
    "ssh_config": "sshd",
    "swanctl.conf": "swanctl",
    "strongswan.conf": "swanctl",
    "postgresql.conf": "postgres",
    "openssl.cnf": "openssl",
    "openssl.conf": "openssl",
}

# Directories skipped during operator-authorized directory walks.
SKIP_DIRS: frozenset[str] = frozenset({
    ".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build",
    "target", "vendor", ".hypothesis", ".pytest_cache", ".mypy_cache",
    ".ruff_cache", ".terraform", ".tox", ".nox", ".next", ".nuxt", "htmlcov",
})

# Test path markers used to tag findings with context="test".
_TEST_PATH_RE = re.compile(
    r"((?:^|/)(?:tests?|__tests__|spec|specs|fixtures?)/)|((?:^|/)(?:test_[^/]+\.py|[^/]+_test\.(?:py|go)|[^/]+\.(?:test|spec)\.[a-z]+)$)",
    re.IGNORECASE,
)

# Inline suppression directive: `# pqc-scan: ignore` or `# pqc-scan: ignore[rule-a, rule-b]`
_SUPPRESS_RE = re.compile(r"(?:#|//|/\*)\s*pqc-scan:\s*ignore(?:\[([A-Za-z0-9_, -]+)\])?", re.IGNORECASE)

# Placeholder values that must NOT trigger hardcoded-secret findings.
_PLACEHOLDER_RE = re.compile(
    r"^(?:$|<[^>]{1,64}>|\$\{\{[^}]{1,120}\}\}|\$\{[^}]{1,80}\}|\$[A-Z_][A-Z0-9_]*|\{\{[^}]{1,80}\}\}|\*{3,}|x{4,}|0{8,}|"
    r"changeme|change[_-]?me|replace[_-]?me|your[_-][a-z0-9_-]+|example[_-]?[a-z0-9_-]*|dummy[_-]?[a-z0-9_-]*|"
    r"redacted|none|null|true|false|todo|tbd|test[_-]?only)$",
    re.IGNORECASE,
)

# Private key block markers (never echoed; split literals avoid SAST self-match).
_PEM_START = "-----BEG" + "IN "
_PRIVKEY_RE = re.compile(
    _PEM_START + r"[A-Z0-9 ]*PRIVATE KEY-----|"
    + _PEM_START + r"PGP PRIVATE KEY BLOCK-----|"
    + r"PuTTY-User-Key-File-\d+:"
)

# High-confidence hardcoded hex/base64 symmetric key/IV/secret assignments in code/configs.
_HARDCODED_KEY_RE = re.compile(
    r"(?i)\b(?:aes|hmac|jwt|signing|enc(?:ryption)?|master|secret|private)[_-]?"
    r"(?:key|secret|iv|nonce)\s*[:=]\s*['\"]([A-Fa-f0-9]{32,}|[A-Za-z0-9+/=_-]{32,})['\"]"
)

# Reusable guidance constants.
_QV = "Quantum-vulnerable public-key crypto. Inventory it and plan the move to ML-KEM / ML-DSA (M-26-15 App. A Sec. 4-5)."
_SIGN = "Classical signature. Plan ML-DSA-87 (CNSA 2.0) or a hybrid while ecosystems catch up."
_WEAK = "Weak today, quantum or not. Replace it immediately."
_CBC = "Unauthenticated CBC mode is susceptible to padding-oracle attacks if not paired with Encrypt-then-MAC. Prefer AES-256-GCM."
_TLS_OLD = "Legacy SSL/TLS protocol disallowed by NIST SP 800-52r2 and EO 14306. Enforce TLS 1.3 (minimum) with ML-KEM groups."
_TLS_12 = "TLS 1.2 offers classical-only key exchange (HNDL-exposed). Enable TLS 1.3 (EO 14306 deadline Jan 2, 2030) with ML-KEM."
_TLS_NOVERIFY = "TLS certificate verification is disabled, exposing connections to MITM interception."
_JWT_NONE = "JWT 'none' algorithm or disabled signature verification allows trivial token forgery."


@dataclass(frozen=True)
class Rule:
    id: str
    langs: tuple[str, ...]          # () = every source language
    pattern: re.Pattern[str]
    category: str                   # quantum-vulnerable | weak | cnsa-gap | pqc-ready | agility
    algorithm: str                  # catalogue name when one fits, else a plain label
    severity: str                   # high | medium | low | info
    advice: str
    cwe: str = ""
    fact_id: str = ""
    profile_s_severity: str = ""    # optional stricter severity under Profile S


def _r(
    id_: str,
    langs: list[str],
    pat: str,
    cat: str,
    alg: str,
    sev: str,
    advice: str,
    *,
    cwe: str = "",
    fact_id: str = "",
    profile_s_severity: str = "",
) -> Rule:
    return Rule(
        id_, tuple(langs), re.compile(pat), cat, alg, sev, advice,
        cwe=cwe, fact_id=fact_id, profile_s_severity=profile_s_severity,
    )


def effective_severity(base: str, profile: str, profile_s_override: str = "") -> str:
    if profile == "S" and profile_s_override:
        return profile_s_override
    return base


def is_placeholder_value(val: str) -> bool:
    s = (val or "").strip().strip("'\"")
    if not s:
        return True
    if _PLACEHOLDER_RE.match(s):
        return True
    if "${" in s or "{{" in s:
        return True
    return False


def safe_excerpt(line: str) -> str:
    """Return a bounded excerpt of `line`, redacting anything that looks like a secret."""
    if contains_secret(line) or _PRIVKEY_RE.search(line) or _HARDCODED_KEY_RE.search(line):
        return "[line hidden: looks like a secret]"
    s = line.strip()
    return s[:160] + ("..." if len(s) > 160 else "")


_SECRET_RULE_DEF_RE = re.compile(
    r"(?:re\.compile\(|_RE\s*=|regexes\s*=|\(\?:|\[A-Z|in\s+line\b|startswith\(|endswith\(|'''\s*-----BEG)"
)


def detect_line_secret(line: str) -> str | None:
    """Return a secret kind label if `line` contains private key material or hardcoded key literals."""
    if _PRIVKEY_RE.search(line) and not _SECRET_RULE_DEF_RE.search(line):
        return "private key block"
    m = _HARDCODED_KEY_RE.search(line)
    if m and not is_placeholder_value(m.group(1)):
        return "hardcoded cryptographic key/secret"
    return None


def classify_context(path: str, default: str = "code") -> str:
    norm = path.replace("\\", "/")
    if _TEST_PATH_RE.search(norm):
        return "test"
    return default


def parse_inline_suppression(line: str) -> set[str] | None:
    """Return set of suppressed rule IDs (empty set = bare directive), or None if no directive."""
    m = _SUPPRESS_RE.search(line)
    if not m:
        return None
    raw = m.group(1)
    if not raw:
        return set()
    return {tok.strip().lower() for tok in raw.split(",") if tok.strip()}


# Suppression policy for the current scan (set by `codescan.scan_files`, read by every parser).
# A bare `pqc-scan: ignore` (no rule IDs) no longer hides findings unless the operator opts in,
# and a CI gate can turn off in-tree inline ignores entirely so a PR author cannot hide findings.
_INLINE_IGNORES: ContextVar[bool] = ContextVar("pqc_inline_ignores", default=True)
_ALLOW_BARE_IGNORE: ContextVar[bool] = ContextVar("pqc_allow_bare_ignore", default=False)


@contextmanager
def suppression_policy(*, inline_ignores: bool = True, allow_bare: bool = False) -> Iterator[None]:
    """Scope the inline-suppression policy for one scan."""
    t1 = _INLINE_IGNORES.set(bool(inline_ignores))
    t2 = _ALLOW_BARE_IGNORE.set(bool(allow_bare))
    try:
        yield
    finally:
        _INLINE_IGNORES.reset(t1)
        _ALLOW_BARE_IGNORE.reset(t2)


def is_rule_suppressed(suppressed: set[str] | None, rule_id: str) -> bool:
    """True only for an inline directive that names this rule (or a bare one when allowed)."""
    if suppressed is None or not _INLINE_IGNORES.get():
        return False
    if len(suppressed) == 0:
        return _ALLOW_BARE_IGNORE.get()
    return rule_id.lower() in suppressed


def bare_ignore_lines(text: str) -> list[int]:
    """Line numbers carrying a bare `pqc-scan: ignore` with no rule IDs (reported as warnings)."""
    out: list[int] = []
    if "pqc-scan" not in text.lower():
        return out
    for i, ln in enumerate(text.splitlines(), 1):
        if parse_inline_suppression(ln) == set():
            out.append(i)
    return out


def make_finding(
    *,
    file: str,
    line: int,
    language: str,
    rule: str,
    category: str,
    algorithm: str,
    severity: str,
    excerpt: str,
    advice: str,
    parser: str,
    context: str,
    parameter_set: str | None = None,
    cwe: str = "",
    fact_id: str = "",
) -> dict:
    row: dict = {
        "file": file,
        "line": line,
        "language": language,
        "rule": rule,
        "category": category,
        "algorithm": algorithm,
        "severity": severity,
        "excerpt": safe_excerpt(excerpt),
        "advice": advice,
        "parser": parser,
        "context": context,
    }
    if parameter_set:
        row["parameter_set"] = parameter_set
    if cwe:
        row["cwe"] = cwe
    if fact_id:
        row["fact_id"] = fact_id
    return row


def is_manifest_file(path: str) -> bool:
    p = Path(path)
    base = p.name.lower()
    if base in MANIFESTS:
        return True
    if base.endswith(".csproj"):
        return True
    if re.match(r"^(?:requirements|constraints)[\w.-]*\.(?:txt|in)$", base):
        return True
    if "requirements" in [part.lower() for part in p.parts[:-1]] and base.endswith((".txt", ".in")):
        return True
    return False


def is_env_file(path: str) -> bool:
    base = Path(path).name.lower()
    return base == ".env" or base.startswith(".env.") or base.endswith(".env")


def is_dockerfile(path: str) -> bool:
    base = Path(path).name.lower()
    return (
        base in ("dockerfile", "containerfile")
        or base.startswith(("dockerfile.", "containerfile."))
        or base.endswith(".dockerfile")
    )


def is_private_key_filename(path: str) -> bool:
    p = Path(path)
    base = p.name.lower()
    if p.suffix.lower() in SENSITIVE_KEY_EXTS:
        return True
    return base in ("id_rsa", "id_dsa", "id_ecdsa", "id_ed25519")


def classify_file(path: str) -> tuple[str, str] | None:
    """Return (kind, language) for supported files, or None if unrecognized.

    Kinds: 'manifest', 'python', 'source', 'yaml', 'json', 'toml', 'hcl',
           'dockerfile', 'config', 'env', 'pem', 'markdown', 'notebook'.
    """
    p = Path(path)
    base = p.name.lower()
    ext = p.suffix.lower()

    if is_dockerfile(path):
        return ("dockerfile", "dockerfile")
    if is_env_file(path):
        return ("env", "dotenv")
    if base in NAMED_CONFIGS:
        return ("config", NAMED_CONFIGS[base])
    if is_manifest_file(path):
        # pyproject.toml, Cargo.toml, package.json, composer.json also carry structured config;
        # the orchestrator handles both dependency extraction and config checks where applicable.
        return ("manifest", ext.lstrip(".") or base)
    if ext == ".py" or ext == ".pyi":
        return ("python", "python")
    if ext in LANG_BY_EXT:
        return ("source", LANG_BY_EXT[ext])
    if ext in YAML_EXTS:
        return ("yaml", "yaml")
    if ext in JSON_EXTS:
        return ("json", "json")
    if ext in TOML_EXTS:
        return ("toml", "toml")
    if ext in HCL_EXTS:
        return ("hcl", "terraform")
    if ext in CONFIG_EXTS:
        return ("config", ext.lstrip("."))
    if ext in PEM_EXTS:
        return ("pem", "pem")
    if ext in NOTEBOOK_EXTS:
        return ("notebook", "jupyter")
    if ext in DOC_EXTS:
        return ("markdown", "markdown")
    return None


def is_scannable_file(path: str) -> bool:
    return classify_file(path) is not None


_REGEX_PREFIX_CHARS = frozenset("(,=:[!&|?{};+-*%<>~^")
_REGEX_PREFIX_WORDS = ("return", "typeof", "case", "in", "of", "delete", "void", "throw", "new", "yield", "await")


def _js_regex_end(raw: str, i: int, buf: list[str]) -> int:
    """If raw[i] == '/' opens a JS regex literal, return the index after its closing '/', else -1."""
    prev = "".join(buf).rstrip()
    if prev:
        last = prev[-1]
        if last not in _REGEX_PREFIX_CHARS:
            word = re.search(r"[A-Za-z_$][A-Za-z0-9_$]*$", prev)
            if not (word and word.group(0) in _REGEX_PREFIX_WORDS):
                return -1
    n = len(raw)
    j = i + 1
    if j >= n or raw[j] in "/*":
        return -1
    in_class = False
    while j < n:
        c = raw[j]
        if c == "\\":
            j += 2
            continue
        if in_class:
            if c == "]":
                in_class = False
        elif c == "[":
            in_class = True
        elif c == "/":
            j += 1
            while j < n and (raw[j].isalnum() or raw[j] in "_$"):
                j += 1  # flags
            return j
        j += 1
    return -1


def strip_comments_for_lang(text: str, lang: str) -> list[tuple[int, str, str]]:
    """Return [(line_no, code_only_line, raw_line)] with comments stripped for algorithm matching.

    Secrets are still checked against `raw_line` by callers. Linear-time single pass.
    JS regex literals (e.g. `/\\/*/`) and strings never open a comment, JS/Go backtick strings may
    span lines, and an unterminated `/*` never hides the rest of the file: from the unmatched
    opener to EOF the raw lines are scanned instead (fail open toward detection).
    """
    c_style = lang in {"java", "go", "js", "c", "rust", "csharp", "swift", "php"}
    hash_style = lang in {"python", "ruby", "shell", "php", "yaml", "toml", "terraform", "dockerfile"}
    multiline_backtick = lang in {"js", "go"}
    out: list[tuple[int, str, str]] = []
    in_block = False
    block_open_idx = -1
    in_str: str | None = None

    for lineno, raw in enumerate(text.splitlines(), 1):
        if not c_style and not hash_style:
            out.append((lineno, raw, raw))
            continue
        buf: list[str] = []
        i = 0
        n = len(raw)
        if in_str is not None and in_str != "`":
            in_str = None
        while i < n:
            ch = raw[i]
            nxt = raw[i + 1] if i + 1 < n else ""
            if in_block:
                if ch == "*" and nxt == "/":
                    in_block = False
                    i += 2
                    continue
                i += 1
                continue
            if in_str is not None:
                buf.append(ch)
                if ch == "\\" and i + 1 < n:
                    buf.append(raw[i + 1])
                    i += 2
                    continue
                if ch == in_str:
                    in_str = None
                i += 1
                continue
            if ch in ("'", '"', "`"):
                if ch == "'" and lang == "rust" and re.match(r"'[A-Za-z_][A-Za-z0-9_]*(?!')", raw[i:]):
                    buf.append(ch)  # Rust lifetime / label, not a char literal
                    i += 1
                    continue
                in_str = ch
                buf.append(ch)
                i += 1
                continue
            if lang == "js" and ch == "/" and nxt not in ("/", "*"):
                end = _js_regex_end(raw, i, buf)
                if end > 0:
                    buf.append(raw[i:end])
                    i = end
                    continue
            if c_style and ch == "/" and nxt == "/":
                break
            if c_style and ch == "/" and nxt == "*":
                in_block = True
                block_open_idx = len(out)
                i += 2
                continue
            if hash_style and ch == "#":
                break
            buf.append(ch)
            i += 1
        if in_str == "`" and not multiline_backtick:
            in_str = None
        out.append((lineno, "".join(buf), raw))
    if in_block and block_open_idx >= 0:
        # Unterminated block comment: do not let it blind the scanner for the rest of the file.
        for k in range(block_open_idx, len(out)):
            ln, _code, raw_ln = out[k]
            out[k] = (ln, raw_ln, raw_ln)
    return out


# ---------------------------------------------------------------------------
# Multi-language cryptographic rules (used for non-Python source files and
# Python fallback when AST parsing fails on partial snippets).
# ---------------------------------------------------------------------------
RULES: tuple[Rule, ...] = (
    # --- Quantum-vulnerable key establishment and signatures (Python fallback + multi-lang)
    _r("py-rsa", ["python"], r"\brsa\.generate_private_key\b|\bRSA\.generate\(|\bpadding\.OAEP\b|PKCS1_OAEP", "quantum-vulnerable", "RSA", "high", _QV, cwe="CWE-327", fact_id="omb-m2615"),
    _r("py-ec", ["python"], r"\bec\.generate_private_key\b|\bec\.(SECP\d+R1|ECDH)\b|\bECC\.generate\(", "quantum-vulnerable", "ECC", "high", _QV, cwe="CWE-327", fact_id="omb-m2615"),
    _r("py-x25519", ["python"], r"\bX25519PrivateKey\b|\bX448PrivateKey\b", "quantum-vulnerable", "X25519", "high", _QV, cwe="CWE-327", fact_id="omb-m2615"),
    _r("py-ed25519", ["python"], r"\bEd25519PrivateKey\b|\bEd448PrivateKey\b", "quantum-vulnerable", "Ed25519", "medium", _SIGN, cwe="CWE-327", fact_id="eo14412"),
    _r("py-dh", ["python"], r"\bdh\.generate_parameters\b|\bdsa\.generate_private_key\b", "quantum-vulnerable", "DH/DSA", "high", _QV, cwe="CWE-327", fact_id="omb-m2615"),

    # Java / Kotlin / Scala
    _r("java-kpg", ["java"], r"KeyPairGenerator\.getInstance\(\s*\"(RSA|EC|DSA|DH|X25519|X448|Ed25519|Ed448|XDH|EdDSA)\"", "quantum-vulnerable", "RSA/ECC", "high", _QV, cwe="CWE-327", fact_id="omb-m2615"),
    _r("java-ka", ["java"], r"KeyAgreement\.getInstance\(\s*\"(ECDH|DH|XDH|X25519)\"", "quantum-vulnerable", "ECDH", "high", _QV, cwe="CWE-327", fact_id="omb-m2615"),
    _r("java-sig", ["java"], r"Signature\.getInstance\(\s*\"[A-Za-z0-9]*with(RSA|ECDSA|DSA)", "quantum-vulnerable", "RSA/ECDSA", "medium", _SIGN, cwe="CWE-327", fact_id="eo14412"),
    _r("java-cipher-rsa", ["java"], r"Cipher\.getInstance\(\s*\"RSA", "quantum-vulnerable", "RSA", "high", _QV, cwe="CWE-327", fact_id="omb-m2615"),
    _r("java-weak-hash", ["java"], r"MessageDigest\.getInstance\(\s*\"(MD5|MD4|SHA-?1)\"", "weak", "MD5/SHA-1", "high", _WEAK, cwe="CWE-328"),
    _r("java-weak-tls", ["java"], r"SSLContext\.getInstance\(\s*\"(SSLv[23]|TLSv1(\.1)?)\"", "weak", "Legacy TLS", "high", _TLS_OLD, cwe="CWE-327", fact_id="nist-sp800-52r2"),
    _r("java-cbc", ["java"], r"Cipher\.getInstance\(\s*\"AES/CBC/", "weak", "AES-CBC", "medium", _CBC, cwe="CWE-327"),
    _r("java-cipher-default-ecb", ["java"], r"Cipher\.getInstance\(\s*\"(AES|DES|DESede|Blowfish|RC2)\"\s*[,)]", "weak", "ECB mode (provider default)", "high",
       "A bare cipher name (no /mode/padding) defaults to ECB in the JCE. Use \"AES/GCM/NoPadding\" with a 256-bit key.", cwe="CWE-327"),

    # Go
    _r("go-rsa", ["go"], r"\brsa\.(GenerateKey|EncryptOAEP|EncryptPKCS1v15|SignPKCS1v15|SignPSS)\b", "quantum-vulnerable", "RSA", "high", _QV, cwe="CWE-327", fact_id="omb-m2615"),
    _r("go-ecdsa", ["go"], r"\becdsa\.(GenerateKey|Sign|SignASN1)\b", "quantum-vulnerable", "ECDSA", "medium", _SIGN, cwe="CWE-327", fact_id="eo14412"),
    _r("go-ecdh", ["go"], r"\becdh\.(P256|P384|P521|X25519)\(\)|\bcurve25519\.X25519\b", "quantum-vulnerable", "ECDH", "high", _QV, cwe="CWE-327", fact_id="omb-m2615"),
    _r("go-ed25519", ["go"], r"\bed25519\.(GenerateKey|Sign)\b", "quantum-vulnerable", "Ed25519", "medium", _SIGN, cwe="CWE-327", fact_id="eo14412"),
    _r("go-weak-hash", ["go"], r"\"crypto/(md5|sha1)\"|\b(md5|sha1)\.(New|Sum)\b", "weak", "MD5/SHA-1", "high", _WEAK, cwe="CWE-328"),
    _r("go-weak-cipher", ["go"], r"\"crypto/(des|rc4)\"|\b(des|rc4)\.(NewCipher|NewTripleDESCipher)\b", "weak", "DES/RC4", "high", _WEAK, cwe="CWE-327"),
    _r("go-cbc", ["go"], r"\bcipher\.NewCBC(Encrypter|Decrypter)\b", "weak", "CBC mode", "medium", _CBC, cwe="CWE-327"),
    _r("go-tls-legacy", ["go"], r"MinVersion\s*:\s*tls\.Version(SSL30|TLS10|TLS11)\b", "weak", "Legacy TLS", "high", _TLS_OLD, cwe="CWE-327", fact_id="nist-sp800-52r2"),
    _r("go-tls-12-floor", ["go"], r"MinVersion\s*:\s*tls\.VersionTLS12\b", "cnsa-gap", "TLS 1.2", "medium", _TLS_12, cwe="CWE-327", fact_id="eo14306"),
    _r("go-tls-noverify", ["go"], r"InsecureSkipVerify\s*:\s*true\b", "weak", "TLS verify disabled", "high", _TLS_NOVERIFY, cwe="CWE-295"),
    _r("go-tls-classical-curves", ["go"], r"CurvePreferences\s*:\s*\[\]tls\.CurveID\s*\{(?![^}]*MLKEM)[^}]*\}", "quantum-vulnerable", "Classical TLS groups", "high",
       "CurvePreferences lists only classical groups (X25519/P-256/...). Add tls.X25519MLKEM768 or an ML-KEM-1024 group (Go 1.24+).", cwe="CWE-327", fact_id="rfc10024"),
    _r("go-x509-classical-sig", ["go"], r"\bx509\.CreateCertificate(?:Request)?\(", "quantum-vulnerable", "X.509 classical signature", "medium",
       "Certificate issued with the signer's classical key (RSA/ECDSA/Ed25519). Plan an ML-DSA-87 CA hierarchy (FIPS 204).", cwe="CWE-327", fact_id="eo14412"),

    # JavaScript / TypeScript / Node
    _r("node-kp", ["js"], r"generateKeyPair(Sync)?\(\s*['\"](rsa|rsa-pss|ec|ed25519|ed448|x25519|x448|dsa|dh)['\"]", "quantum-vulnerable", "RSA/ECC", "high", _QV, cwe="CWE-327", fact_id="omb-m2615"),
    _r("node-ecdh", ["js"], r"\bcreateECDH\(|\bcreateDiffieHellman\(|\bpublicEncrypt\(", "quantum-vulnerable", "ECDH/RSA", "high", _QV, cwe="CWE-327", fact_id="omb-m2615"),
    _r("webcrypto", ["js"], r"name\s*:\s*['\"](RSA-OAEP|RSA-PSS|RSASSA-PKCS1-v1_5|ECDSA|ECDH|Ed25519|X25519)['\"]", "quantum-vulnerable", "RSA/ECC", "high", _QV, cwe="CWE-327", fact_id="omb-m2615"),
    _r("node-weak-hash", ["js"], r"\bcreate(?:Hash|Hmac)\(\s*['\"](md4|md5|sha1|sha-1|ripemd160)['\"]", "weak", "MD5/SHA-1", "high", _WEAK, cwe="CWE-328"),
    _r("node-weak-cipher", ["js"], r"\bcreate(?:Cipher|Cipheriv|Decipheriv)\(\s*['\"](des|des-ede3|rc4|bf|blowfish|aes-\d+-ecb)['\"]", "weak", "Weak cipher/ECB", "high", _WEAK, cwe="CWE-327"),
    _r("node-cbc", ["js"], r"\bcreate(?:Cipheriv|Decipheriv)\(\s*['\"]aes-\d+-cbc['\"]", "weak", "AES-CBC", "medium", _CBC, cwe="CWE-327"),
    _r("node-tls-noverify", ["js"], r"rejectUnauthorized\s*:\s*false\b|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0", "weak", "TLS verify disabled", "high", _TLS_NOVERIFY, cwe="CWE-295"),
    _r("node-tls-legacy", ["js"], r"(?:minVersion|secureProtocol)\s*:\s*['\"](SSLv[23]|TLSv1(\.1)?|TLSv1_method|TLSv1_1_method)['\"]", "weak", "Legacy TLS", "high", _TLS_OLD, cwe="CWE-327", fact_id="nist-sp800-52r2"),

    # C / C++
    _r("c-openssl", ["c"], r"\b(RSA_generate_key(_ex)?|EC_KEY_new_by_curve_name|ECDH_compute_key|DH_generate_key|EVP_PKEY_(RSA|EC|X25519|ED25519)\b)", "quantum-vulnerable", "RSA/ECC", "high", _QV, cwe="CWE-327", fact_id="omb-m2615"),
    _r("c-weak-hash", ["c"], r"\b(MD5_Init|MD5_Update|SHA1_Init|SHA1_Update|EVP_md5|EVP_sha1)\b", "weak", "MD5/SHA-1", "high", _WEAK, cwe="CWE-328"),
    _r("c-weak-cipher", ["c"], r"\b(EVP_des_ede3|EVP_des_cbc|EVP_rc4|EVP_bf_cbc|EVP_aes_\d+_ecb)\b", "weak", "Weak cipher/ECB", "high", _WEAK, cwe="CWE-327"),
    _r("c-tls-legacy", ["c"], r"\b(SSLv3_method|TLSv1_method|TLSv1_1_method|TLS1_VERSION|TLS1_1_VERSION)\b", "weak", "Legacy TLS", "high", _TLS_OLD, cwe="CWE-327", fact_id="nist-sp800-52r2"),

    # Rust
    _r("rust-crypto", ["rust"], r"\b(rsa::RsaPrivateKey|p256::|p384::|x25519_dalek|ed25519_dalek|ring::(agreement|signature)::(ECDH|ECDSA|ED25519|RSA|X25519))", "quantum-vulnerable", "RSA/ECC", "high", _QV, cwe="CWE-327", fact_id="omb-m2615"),
    _r("rust-weak-hash", ["rust"], r"\b(md5::Md5|md5::compute|sha1::Sha1)\b", "weak", "MD5/SHA-1", "high", _WEAK, cwe="CWE-328"),

    # C# / .NET
    _r("cs-crypto", ["csharp"], r"\b(RSA\.Create|ECDsa\.Create|ECDiffieHellman\.Create|RSACryptoServiceProvider|DSA\.Create)\b", "quantum-vulnerable", "RSA/ECC", "high", _QV, cwe="CWE-327", fact_id="omb-m2615"),
    _r("cs-weak", ["csharp"], r"\b(MD5\.Create|SHA1\.Create|DES\.Create|TripleDES\.Create|RC2\.Create|CipherMode\.ECB|MD5CryptoServiceProvider|SHA1CryptoServiceProvider)\b", "weak", "Weak crypto", "high", _WEAK, cwe="CWE-327"),
    _r("cs-tls-legacy", ["csharp"], r"SecurityProtocolType\.(Ssl3|Tls|Tls11)\b", "weak", "Legacy TLS", "high", _TLS_OLD, cwe="CWE-327", fact_id="nist-sp800-52r2"),

    # Ruby / PHP / Swift
    _r("ruby-crypto", ["ruby"], r"\bOpenSSL::PKey::(RSA|EC|DSA|DH)\b|\bDigest::(MD5|SHA1)\b", "quantum-vulnerable", "RSA/ECC", "high", _QV, cwe="CWE-327"),
    _r("php-crypto", ["php"], r"\bopenssl_pkey_new\b|\b(md5|sha1)\s*\(|\bMCRYPT_(DES|3DES|RIJNDAEL|RC4)\b", "weak", "Weak/Classical PHP crypto", "high", _WEAK, cwe="CWE-327"),

    # Shell / CLI crypto invocations
    _r("cli-openssl-classical", ["shell"], r"\bopenssl\s+(?:genrsa|ecparam|gendsa|dhparam)\b|\bssh-keygen\b[^\n]*-t\s+(?:rsa|dsa|ecdsa|ed25519)\b", "quantum-vulnerable", "RSA/ECC", "medium", _QV, cwe="CWE-327", fact_id="omb-m2615"),
    _r("cli-weak-hash-or-tls", ["shell"], r"\b(?:md5sum|sha1sum)\b|\bcurl\b[^\n]*(?:\s-k\b|--insecure|--tlsv1\.[01]|--sslv[23])", "weak", "Weak hash/TLS CLI", "high", _WEAK, cwe="CWE-327"),

    # --- Cross-language JWT weaknesses
    _r("jwt-alg-none", [], r"(?i)(?:alg(?:orithm)?s?\s*[:=]\s*\[?\s*['\"]none['\"]|verify_signature['\"]?\s*[:=]\s*False\b)", "weak", "JWT none/unverified", "high", _JWT_NONE, cwe="CWE-347"),
    _r("jwt-alg", [], r"['\"](RS|PS|ES)(256|384|512)['\"]|\bEdDSA['\"]", "quantum-vulnerable", "JWT RSA/ECDSA", "medium",
       "Token signed with a classical algorithm. M-26-15 App. A Sec. 7 names PQC-signed tokens as a Zero Trust touchpoint.", cwe="CWE-327", fact_id="omb-m2615"),

    # --- Cross-language weak primitives
    _r("weak-md5", [], r"(?i)\bmd5\b", "weak", "MD5", "high", _WEAK, cwe="CWE-328"),
    _r("weak-sha1", [], r"(?i)\bsha-?1\b(?!\d)|\bsha1\(|SHA1withRSA", "weak", "SHA-1", "high", _WEAK, cwe="CWE-328"),
    _r("weak-des", [], r"(?i)\b(3des|desede|tripledes|des-ede3(?:-cbc)?|des-cbc)\b|\bDES3?\.new\(|['\"]DES(?:ede)?/", "weak", "DES/3DES", "high", _WEAK, cwe="CWE-327"),
    _r("weak-rc4", [], r"(?i)\b(rc4|arcfour|rc2)\b", "weak", "RC4", "high", _WEAK, cwe="CWE-327"),
    _r("weak-blowfish", [], r"(?i)\b(blowfish|cast5|idea)\b", "weak", "Blowfish", "medium", _WEAK, cwe="CWE-327"),
    _r("weak-ecb", [], r"(?i)\b(MODE_ECB|modes\.ECB|/ECB/|aes-\d+-ecb)\b", "weak", "ECB mode", "high", "ECB leaks plaintext patterns. Use AES-256-GCM.", cwe="CWE-327"),
    _r("weak-cbc", [], r"(?i)\b(MODE_CBC|modes\.CBC|/CBC/|aes-\d+-cbc)\b", "weak", "CBC mode", "medium", _CBC, cwe="CWE-327"),
    _r("weak-pkcs1v15", [], r"\b(PKCS1v15|PKCS1_v1_5|RSA/ECB/PKCS1Padding)\b", "weak", "RSA PKCS#1 v1.5", "high",
       "PKCS#1 v1.5 encryption padding is vulnerable to Bleichenbacher oracle attacks. Use OAEP now and migrate to ML-KEM.", cwe="CWE-780"),
    _r("weak-prng", ["js", "go", "java", "c", "csharp", "ruby", "php"],
       r"(?i)(?:key|iv|nonce|salt|token|secret)\s*[:=][^\n]{0,40}\b(?:Math\.random|math/rand|java\.util\.Random|\brand\s*\()",
       "weak", "Non-CSPRNG", "high", "Non-cryptographic PRNG used in key/nonce/token context. Use OS CSPRNG (crypto.randomBytes, crypto/rand, SecureRandom).", cwe="CWE-338"),

    # --- CNSA 2.0 gaps
    _r("cnsa-aes128", [], r"(?i)\baes[-_]?128\b|aes-128-gcm", "cnsa-gap", "AES-128-GCM", "low",
       "AES-128 is short of CNSA 2.0, which requires AES-256.", fact_id="cnsa2-algorithms", profile_s_severity="medium"),

    # --- PQC-ready, pre-standard, withdrawn, and CNSA 2.0 parameter-set precision
    _r("pqc-mlkem-512-gap", [], r"(?i)\bml[-_]?kem[-_]?512\b|\bmlkem512\b", "cnsa-gap", "ML-KEM-512", "medium",
       "ML-KEM-512 (NIST Category 1) is below the reference profile floor (ML-KEM-768 transition, ML-KEM-1024 CNSA 2.0).", fact_id="nist-fips203", profile_s_severity="high"),
    _r("pqc-mlkem", [], r"(?i)\bml[-_]?kem[-_]?(512|768|1024)?\b|\bmlkem(512|768|1024)\b|crypto/mlkem", "pqc-ready", "ML-KEM", "info",
       "PQC key establishment found. Verify parameter set (ML-KEM-1024 required for CNSA 2.0).", fact_id="nist-fips203"),
    _r("pqc-hashmldsa-cnsa", [], r"(?i)\bhash[-_]?ml[-_]?dsa(?:[-_]?(44|65|87))?\b", "cnsa-gap", "HashML-DSA", "medium",
       "HashML-DSA is explicitly disallowed under NSA CNSA 2.0 (pure ML-DSA-87 only).", fact_id="cnsa2-algorithms", profile_s_severity="high"),
    _r("pqc-mldsa", [], r"(?i)\bml[-_]?dsa[-_]?(44|65|87)?\b", "pqc-ready", "ML-DSA", "info",
       "PQC signature found. Pure ML-DSA-87 is required for CNSA 2.0.", fact_id="nist-fips204-205"),
    _r("pqc-slhdsa", [], r"(?i)\bslh[-_]?dsa\b|\bsphincs\+?", "pqc-ready", "SLH-DSA", "info",
       "Hash-based PQC signature found (FIPS 205). Note: SLH-DSA is NOT approved for NSS under CNSA 2.0.", fact_id="cnsa2-algorithms"),
    _r("pqc-lms-xmss", [], r"(?i)\b(hss/lms|xmss\^?mt|xmss)\b", "pqc-ready", "LMS/XMSS", "info",
       "Stateful hash-based signature found (SP 800-208). Never reuse state; CNSA 2.0 allows single-tree LMS/XMSS for firmware/software signing.", fact_id="nist-sp800-208"),
    _r("pqc-withdrawn-broken", [], r"(?i)\b(sike(?:p\d+)?|sidh|rainbow[-_]?(?:i|iii|v)|hawk[-_]?(?:256|512|1024)?)\b", "weak", "Broken/Withdrawn PQC", "high",
       "Broken or withdrawn PQC candidate (SIKE/SIDH and Rainbow are broken; HAWK was withdrawn July 2026). Migrate to FIPS 203 ML-KEM / FIPS 204 ML-DSA.", cwe="CWE-327", fact_id="nist-hawk"),
    _r("pqc-unapproved-draft", [], r"(?i)\b(fn[-_]?dsa|falcon[-_]?(?:512|1024))\b", "cnsa-gap", "FN-DSA (unapproved draft)", "medium",
       "FIPS 206 FN-DSA has no final standard and is not expected in CNSA 2.0. Do not deploy in production.", fact_id="nist-fips206"),
    _r("pqc-legacy-names", [], r"(?i)\b(kyber(512|768|1024)?|dilithium[235]?)\b", "pqc-ready", "Kyber/Dilithium (pre-standard)", "medium",
       "Pre-standard draft name. Kyber and Dilithium drafts are not wire-compatible with FIPS 203/204; move to ML-KEM / ML-DSA.", fact_id="nist-fips203"),
    _r("pqc-liboqs", [], r"(?i)\bliboqs\b|\boqs\.(KeyEncapsulation|Signature)\b|oqsprovider", "pqc-ready", "liboqs", "low",
       "liboqs is a research library; its own docs advise against production use. Prefer a FIPS 140-3 validated module.", fact_id="cmvp-pqc"),
    _r("pqc-hybrid", [], r"(?i)X25519MLKEM768|SecP384r1MLKEM1024|SecP256r1MLKEM768|mlkem768x25519|mlkem1024nistp384|x-?wing", "pqc-ready", "Hybrid ML-KEM", "info",
       "Hybrid PQC key exchange found. Note: hybrid TLS/SSH groups require a recorded exception under strict CNSA 2.0 Profile S.", fact_id="rfc10024"),
    _r("pqc-x25519-fips-caveat", [], r"(?i)\bX25519MLKEM768\b", "cnsa-gap", "X25519MLKEM768 (FIPS IG D.S caveat)", "low",
       "Under FIPS 140-3 IG D.S, X25519 is non-approved (MIS Table 8 'no security claimed'); for FedRAMP/CNSA 2.0 hybrid legs prefer SecP384r1MLKEM1024 or pure MLKEM1024.", fact_id="fips140-3-ig-ds"),
    _r("pqc-naive-combiner", [], r"(?i)(hkdf|kdf|sha384|sha512)\s*\([^)\n]{0,80}(mlkem|kyber|pq_?secret|kem_?ss)[^)\n]{0,40}\+[^)\n]{0,40}(ecdh|x25519|classical|ecc)[A-Za-z0-9_]*\s*\)", "weak", "Non-bound hybrid KEM combiner", "high",
       "Naive KDF(K1 || K2) concatenation does not preserve IND-CCA2 security. Bind ciphertexts and public keys per NIST SP 800-227 Sec. 4.6.2 (or use TLS 1.3 / RFC 9370 / X-Wing).", cwe="CWE-327", fact_id="nist-sp800-227"),

    # --- Agility hint: algorithm fixed in code rather than config
    _r("agility-hardcoded", [], r"(?i)(algorithm|alg|cipher|curve|kex)\s*[:=]\s*['\"](RSA|EC|ECDH|ECDSA|P-?256|P-?384|secp\d+r1|x25519|RS256|ES256|ES384)['\"]", "agility", "hard-coded choice", "low",
       "Algorithm chosen in code. Move it to config so a PQC swap is a config change (M-26-15 App. A Sec. 5).", fact_id="omb-m2615"),
)

# Dependency names: (pattern on the dependency name, label, category, note). No version thresholds are claimed.
DEP_RULES: tuple[tuple[re.Pattern[str], str, str, str], ...] = (
    (re.compile(r"(?i)^(cryptography)$"), "pyca/cryptography", "crypto-lib", "ML-KEM/ML-DSA need a recent release; check the installed version against its changelog."),
    (re.compile(r"(?i)^(pycryptodome|pycryptodomex|pycrypto)$"), "PyCryptodome", "crypto-lib", "No FIPS 203/204 support known; pycrypto is unmaintained."),
    (re.compile(r"(?i)^(pyopenssl|m2crypto)$"), "OpenSSL binding", "crypto-lib", "PQC depends on the linked OpenSSL (3.5+ ships ML-KEM/ML-DSA)."),
    (re.compile(r"(?i)^(pyjwt|python-jose|authlib|jwcrypto|joserfc)$"), "Python JWT/JOSE", "crypto-lib", "Classical JWS algorithms unless RFC 9964 ML-DSA support is confirmed."),
    (re.compile(r"(?i)^(paramiko|asyncssh|pynacl|ecdsa|rsa)$"), "Python SSH/Asym", "crypto-lib", "Verify ML-KEM/ML-DSA support; legacy RSA/ECDSA packages are quantum-vulnerable."),
    (re.compile(r"(?i)^(liboqs-python|oqs|kyber-py|dilithium-py)$"), "Python PQC (research)", "pqc-lib", "Research/non-validated library; prefer a FIPS 140-3 validated module for production."),
    (re.compile(r"(?i)^(node-forge|jsrsasign|elliptic|tweetnacl|jose|jsonwebtoken|@panva/jose|crypto-js|node-rsa|openpgp)$"), "JS crypto/JWT", "crypto-lib", "Classical algorithms only unless the release notes confirm FIPS 203/204."),
    (re.compile(r"(?i)^@noble/(post-quantum|curves|ciphers)$"), "@noble", "crypto-lib", "@noble/post-quantum implements ML-KEM/ML-DSA/SLH-DSA."),
    (re.compile(r"(?i)^(golang\.org/x/crypto|github\.com/cloudflare/circl|github\.com/golang-jwt/jwt|filippo\.io/mlkem768)$"), "Go crypto", "crypto-lib", "circl and Go 1.24+ crypto/mlkem carry ML-KEM."),
    (re.compile(r"(?i)^(org\.bouncycastle:.*|bouncycastle|com\.nimbusds:nimbus-jose-jwt|io\.jsonwebtoken:jjwt.*)$"), "Java crypto/JWT", "crypto-lib", "Recent Bouncy Castle releases carry ML-KEM/ML-DSA; verify version."),
    (re.compile(r"(?i)^(ring|rsa|p256|p384|x25519-dalek|ed25519-dalek|openssl|rustls|rustls-post-quantum|aws-lc-rs|jsonwebtoken)$"), "Rust crypto", "crypto-lib", "aws-lc-rs and rustls carry ML-KEM hybrids in recent releases."),
    (re.compile(r"(?i)^(pqcrypto.*|ml-kem|ml-dsa|slh-dsa|oqs-sys)$"), "PQC library", "pqc-lib", "PQC implementation; check FIPS 140-3 validation status."),
    (re.compile(r"(?i)^(BouncyCastle\.Cryptography|Microsoft\.IdentityModel\.Tokens|System\.IdentityModel\.Tokens\.Jwt)$"), ".NET crypto/JWT", "crypto-lib", "Verify PQC ML-KEM/ML-DSA support in the pinned package version."),
)

# Families whose name fixes the catalogue entry. Others need a parameter set read from AST/code/config.
FIXED_CATALOGUE: dict[str, str] = {
    "Ed25519": "Ed25519",
    "Ed448": "Ed448",
    "X25519": "X25519",
    "X448": "X448",
    "AES-128-GCM": "AES-128-GCM",
    "AES-256-GCM": "AES-256-GCM",
    "MD5": "MD5",
    "SHA-1": "SHA-1",
    "RC4": "RC4",
    "Blowfish": "Blowfish",
    "DES/3DES": "3DES",
    "3DES": "3DES",
    "DES": "DES",
    "X25519MLKEM768": "X25519MLKEM768",
    "SecP384r1MLKEM1024": "SecP384r1MLKEM1024",
    "SecP256r1MLKEM768": "SecP256r1MLKEM768",
    "ML-KEM-1024": "ML-KEM-1024",
    "ML-KEM-768": "ML-KEM-768",
    "ML-KEM-512": "ML-KEM-512",
    "ML-DSA-87": "ML-DSA-87",
    "ML-DSA-65": "ML-DSA-65",
    "ML-DSA-44": "ML-DSA-44",
    "RSA-1024": "RSA-1024",
    "RSA-2048": "RSA-2048",
    "RSA-3072": "RSA-3072",
    "RSA-4096": "RSA-4096",
}

# (family, pattern, catalogue name). A CBOM candidate names an algorithm only when the
# code/AST/config states its parameter set; it never substitutes the CNSA 2.0 target.
_PARAM_RULES: list[tuple[str, re.Pattern[str], str]] = [
    ("ML-KEM", re.compile(r"(?i)(?:ml[-_]?kem|kyber)[\w.]{0,20}?1024"), "ML-KEM-1024"),
    ("ML-KEM", re.compile(r"(?i)(?:ml[-_]?kem|kyber)[\w.]{0,20}?768"), "ML-KEM-768"),
    ("ML-KEM", re.compile(r"(?i)(?:ml[-_]?kem|kyber)[\w.]{0,20}?512"), "ML-KEM-512"),
    ("ML-DSA", re.compile(r"(?i)ml[-_]?dsa[\w.]{0,20}?87|dilithium[-_]?5"), "ML-DSA-87"),
    ("ML-DSA", re.compile(r"(?i)ml[-_]?dsa[\w.]{0,20}?65|dilithium[-_]?3"), "ML-DSA-65"),
    ("ML-DSA", re.compile(r"(?i)ml[-_]?dsa[\w.]{0,20}?44|dilithium[-_]?2"), "ML-DSA-44"),
    ("ECDSA", re.compile(r"(?i)p[-_]?521|secp521r1|ES512"), "ECDSA-P521-SHA512"),
    ("ECDSA", re.compile(r"(?i)p[-_]?384|secp384r1|ES384"), "ECDSA-P384-SHA384"),
    ("ECDSA", re.compile(r"(?i)p[-_]?256|secp256r1|prime256v1|ES256"), "ECDSA-P256-SHA256"),
    ("ECDH", re.compile(r"(?i)p[-_]?521|secp521r1"), "ECDH-P521"),
    ("ECDH", re.compile(r"(?i)p[-_]?384|secp384r1"), "ECDH-P384"),
    ("ECDH", re.compile(r"(?i)p[-_]?256|secp256r1|prime256v1"), "ECDH-P256"),
    ("ECC", re.compile(r"(?i)p[-_]?521|secp521r1"), "ECDH-P521"),
    ("ECC", re.compile(r"(?i)p[-_]?384|secp384r1"), "ECDH-P384"),
    ("ECC", re.compile(r"(?i)p[-_]?256|secp256r1|prime256v1"), "ECDH-P256"),
    ("RSA", re.compile(r"\b4096\b"), "RSA-4096"),
    ("RSA", re.compile(r"\b3072\b"), "RSA-3072"),
    ("RSA", re.compile(r"\b2048\b"), "RSA-2048"),
    ("RSA", re.compile(r"\b1024\b"), "RSA-1024"),
]


def catalogue_name(family: str, excerpt: str, explicit_param: str | None = None) -> str | None:
    """Catalogue name supported by the code/config/AST, or None when parameter set is not stated."""
    if explicit_param and explicit_param in FIXED_CATALOGUE:
        return FIXED_CATALOGUE[explicit_param]
    if family in FIXED_CATALOGUE:
        return FIXED_CATALOGUE[family]
    hay = f"{explicit_param or ''} {excerpt or ''}"
    for fam, rx, name in _PARAM_RULES:
        if fam == family and rx.search(hay):
            return name
    return None
