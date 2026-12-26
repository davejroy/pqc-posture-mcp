# Copyright 2026 Tyrvant Technologies LLC / The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Read-only CNSA 2.0 remediation diff generator for configs, IaC, Dockerfiles, and Python code.

Proposes minimal, reviewable unified diffs alongside rollback steps and verification commands.
Never modifies files on disk, never executes shell commands, and refuses inputs containing secrets.

Standards References (see docs/MATHEMATICAL-FOUNDATIONS.md):
  - NSA CNSA 2.0 (ML-KEM-1024, ML-DSA-87, AES-256, SHA-384/512), NIST FIPS 203/204,
    NIST SP 800-52r2 (DOI:10.6028/NIST.SP.800-52r2), RFC 10024 (TLS hybrid groups),
    RFC 10042 (SSH hybrid KEX), and RFC 9370 (IKEv2 ADDKE1).
"""

from __future__ import annotations

import ast
import difflib
import io
import re
import tokenize
from collections.abc import Callable
from typing import Any

import yaml

from pqc_mcp_common.secrets import contains_secret

SUPPORTED_KINDS = (
    "openssl", "traefik", "nginx", "postgres", "sshd", "swanctl",
    "dockerfile", "terraform", "python",
)


class RemediationError(ValueError):
    pass


def _diff(kind: str, before: str, after: str) -> str:
    return "".join(
        difflib.unified_diff(
            before.splitlines(keepends=True),
            after.splitlines(keepends=True),
            fromfile=f"a/{kind}",
            tofile=f"b/{kind}",
            n=3,
        )
    )


FixResult = tuple[str, list[str], str, list[str]]

_NOTE = "pqc-remediate"


def _groups(profile: str) -> str:
    return "MLKEM1024:SecP384r1MLKEM1024" if profile == "S" else "SecP384r1MLKEM1024:X25519MLKEM768"


def _group_hazard(profile: str) -> str:
    if profile == "S":
        return ("Profile S offers only MLKEM1024 / SecP384r1MLKEM1024: clients that only support X25519MLKEM768 "
                "(most browsers) or classical groups cannot complete a handshake. Confirm every client first, or use profile T.")
    return "Clients without hybrid ML-KEM support fall back to no shared group and fail; confirm client support first."


def _insert_after_line(text: str, pattern: str, new_line: str) -> str | None:
    """Insert `new_line` right after the first line matching `pattern`; None if no line matches."""
    m = re.search(pattern, text)
    if not m:
        return None
    eol = text.find("\n", m.end())
    if eol == -1:
        return text + "\n" + new_line + "\n"
    return text[: eol + 1] + new_line + "\n" + text[eol + 1 :]


def _fix_openssl(text: str, profile: str) -> FixResult:
    groups = _groups(profile)
    out = text
    changes: list[str] = []
    hazards = [_group_hazard(profile), "TLS 1.3 only: TLS 1.2-only clients and libraries stop connecting."]
    for key, val in (("MinProtocol", "TLSv1.3"), ("Groups", groups)):
        if re.search(rf"(?im)^[ \t]*{key}[ \t]*=", out):
            out = re.sub(rf"(?im)^([ \t]*{key}[ \t]*=[ \t]*)[^\n]*", rf"\g<1>{val}", out)
        else:
            inserted = _insert_after_line(out, r"(?im)^[ \t]*\[[ \t]*system_default_sect[ \t]*\][ \t]*$", f"{key} = {val}")
            if inserted is None:
                out = out.rstrip("\n") + f"\n{key} = {val}\n"
                hazards.append(f"No [system_default_sect] found: '{key} = {val}' was appended at the end of the file, "
                               "which belongs to the last section. Move it under the section your ssl_conf points to.")
            else:
                out = inserted
        changes.append(f"Set {key} = {val}")
    return out, changes, "openssl s_client -connect <host>:443 -groups MLKEM1024 -tls1_3 </dev/null", hazards




def _nginx_set(out: str, name_re: str, replacement: str, anchor_hazards: list[str]) -> tuple[str, bool]:
    """Replace a directive (even mid-line after `;`/`{`); return (text, found)."""
    pat = re.compile(r"(?i)(^|[;{])([ \t]*)" + name_re + r"[ \t][^;\n]+;")
    found = False
    lines = out.split("\n")
    for i, line in enumerate(lines):
        # A directive ends at `;`, so text after the last one cannot match; leaving it out keeps this linear.
        stop = line.rfind(";") + 1
        head, count = pat.subn(lambda m: f"{m.group(1)}{m.group(2)}{replacement}", line[:stop])
        if count:
            lines[i] = head + line[stop:]
            found = True
    return "\n".join(lines), found


_LISTEN_LINE_RE = re.compile(r"(?i)[ \t]*listen[ \t]")
_LISTEN_INLINE_RE = re.compile(r"(?i)[;{][ \t]*listen[ \t]")
_TLS_PARAM_RE = re.compile(r"(?i)\b(?:ssl|quic)\b")


def _tls_listen(line: str) -> int | None:
    """End offset of the first TLS ``listen ...;`` statement in one line; one after `;` or `{` beats one that starts the line.

    Walks the line one `;`-terminated statement at a time, so the cost stays linear in its length.
    """
    at_line_start = None
    start = 0
    while (end := line.find(";", start)) != -1:
        m = _LISTEN_INLINE_RE.search(line, max(start - 1, 0), end)
        if m and _TLS_PARAM_RE.search(line, m.end(), end):
            return end + 1
        if start == 0:
            m = _LISTEN_LINE_RE.match(line, 0, end)
            if m and _TLS_PARAM_RE.search(line, m.end(), end):
                at_line_start = end + 1
        start = end + 1
    return at_line_start


def _nginx_insert(out: str, directive: str, hazards: list[str]) -> str:
    """Insert a directive inside the first TLS `server` block (after its `listen ... ssl;` statement), else `http {`."""
    offset = 0
    for line in out.split("\n"):
        end = _tls_listen(line)
        if end is not None:
            indent = line[: len(line) - len(line.lstrip(" \t"))]
            return out[: offset + end] + f"\n{indent}{directive}" + out[offset + end:]
        offset += len(line) + 1
    m = re.search(r"(?im)^([ \t]*)http[ \t]*\{[^\n]*$", out)
    if m:
        return out[: m.end()] + f"\n{m.group(1)}    {directive}" + out[m.end():]
    hazards.append(f"No TLS server block found: '{directive}' was appended at the end; place it inside the right server/http block.")
    return out.rstrip("\n") + f"\n{directive}\n"


def _fix_nginx(text: str, profile: str) -> FixResult:
    groups = _groups(profile)
    changes: list[str] = []
    hazards = [_group_hazard(profile), "TLS 1.3 only: TLS 1.2-only clients stop connecting.",
               "ssl_conf_command needs nginx 1.19.4+ built against OpenSSL 3.5+ for ML-KEM groups."]
    out, found = _nginx_set(text, "ssl_protocols", "ssl_protocols TLSv1.3;", hazards)
    if not found:
        out = _nginx_insert(out, "ssl_protocols TLSv1.3;", hazards)
    changes.append("Restrict ssl_protocols to TLSv1.3")

    out, found = _nginx_set(out, "ssl_ciphers", "ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384;", hazards)
    if found:
        changes.append("Replace legacy ssl_ciphers with TLS 1.3 TLS_AES_256_GCM_SHA384")

    out, found = _nginx_set(out, r"(?:ssl_ecdh_curve|ssl_conf_command[ \t]+Groups)", f"ssl_conf_command Groups {groups};", hazards)
    if not found:
        out = _nginx_insert(out, f"ssl_conf_command Groups {groups};", hazards)
    changes.append(f"Set ssl_conf_command Groups {groups}")
    return out, changes, "nginx -t && pqc_probe_network(target='<host>', protocol='tls', port=443, authorized_to_scan=True)", hazards


def _fix_traefik(text: str, profile: str) -> FixResult:
    curves = "        - SecP384r1MLKEM1024" if profile == "S" else "        - SecP384r1MLKEM1024\n        - X25519MLKEM768"
    out = text
    changes: list[str] = []
    hazards = [_group_hazard(profile), "Traefik v3.7+ is required for ML-KEM curvePreferences names."]
    if re.search(r"(?im)^[ \t]*minVersion[ \t]*:", out):
        out = re.sub(r"(?im)^([ \t]*minVersion[ \t]*:[ \t]*)[^\n]*", r"\1VersionTLS13", out)
    else:
        out = out.rstrip("\n") + "\n      minVersion: VersionTLS13\n"
        hazards.append("minVersion was appended with assumed indentation (tls.options.<name>); check it lands under your TLS option.")
    changes.append("Enforce minVersion: VersionTLS13")

    if re.search(r"(?im)^[ \t]*curvePreferences[ \t]*:", out):
        out = re.sub(
            r"(?im)^([ \t]*)curvePreferences[ \t]*:(?:[^\n]*\n(?:\1[ \t]+-[^\n]*\n)*|[^\n]*)",
            rf"\1curvePreferences:\n{curves}\n",
            out,
        )
    else:
        out = out.rstrip("\n") + f"\n      curvePreferences:\n{curves}\n"
    changes.append("Set PQC curvePreferences (note: Traefik v3.7 ceiling is H1024 under exception E-15)")
    return out, changes, "pqc_lint_configuration(kind='traefik', text=<redacted>, profile='S')", hazards


def _fix_postgres(text: str, profile: str) -> FixResult:
    groups = _groups(profile)
    out = text
    changes: list[str] = []
    hazards = [_group_hazard(profile),
               "ssl = on needs ssl_cert_file/ssl_key_file present; ssl_groups needs PostgreSQL 18+ built with OpenSSL 3.5+.",
               "Clients (libpq, JDBC, drivers) must support TLS 1.3 and the configured groups; reload, then test a client connection."]
    for key, val in (("ssl", "on"), ("ssl_min_protocol_version", "'TLSv1.3'"), ("ssl_groups", f"'{groups}'")):
        if re.search(rf"(?im)^[ \t]*{key}[ \t]*=", out):
            out = re.sub(rf"(?im)^([ \t]*{key}[ \t]*=[ \t]*)[^\n]*", rf"\g<1>{val}", out)
        else:
            out = out.rstrip("\n") + f"\n{key} = {val}\n"
        changes.append(f"Set {key} = {val}")
    return out, changes, "pqc_probe_network(target='<host>', protocol='tls', port=5432, starttls='postgres', authorized_to_scan=True)", hazards


# OpenSSH: mlkem768x25519-sha256 needs OpenSSH 9.9+; sntrup761x25519-sha512@openssh.com 8.5+ (the un-suffixed alias 9.9+).
_SSHD_KEX = "mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com"
_SSHD_CIPHERS = "aes256-gcm@openssh.com,aes256-ctr"
_SSHD_MACS = "hmac-sha2-512-etm@openssh.com"
_SSHD_HOSTKEY_ALGS = "ssh-ed25519,rsa-sha2-512"
_SSHD_SHA1_SIGS = ("ssh-rsa", "ssh-dss", "ssh-rsa-cert-v01@openssh.com", "ssh-dss-cert-v01@openssh.com")


def _sshd_set(out: str, key: str, value: str) -> str:
    """Set a global sshd keyword: replace every occurrence, or insert before the first `Match` block."""
    pat = rf"(?im)^([ \t]*{key})(?:[ \t]*=[ \t]*|[ \t]+)[^\n]*"
    if re.search(pat, out):
        return re.sub(pat, lambda m: f"{m.group(1)} {value}", out)
    m = re.search(r"(?im)^[ \t]*Match[ \t]", out)
    if m:  # keywords after a Match line would belong to the Match block (and KexAlgorithms is not allowed there)
        return out[: m.start()] + f"{key} {value}\n" + out[m.start():]
    return out.rstrip("\n") + f"\n{key} {value}\n"


def _sshd_drop_sha1(out: str, key: str, changes: list[str]) -> str:
    pat = re.compile(rf"(?im)^([ \t]*)({key})(?:[ \t]*=[ \t]*|[ \t]+)([^\n#]*)([^\n]*)$")

    def repl(m: re.Match[str]) -> str:
        raw = m.group(3).strip().strip('"')
        prefix = raw[:1] if raw[:1] in "+-^" else ""
        if prefix == "-":
            return m.group(0)
        algs = [a.strip() for a in raw[len(prefix):].split(",") if a.strip()]
        kept = [a for a in algs if a.lower() not in _SSHD_SHA1_SIGS]
        if kept == algs:
            return m.group(0)
        changes.append(f"Remove SHA-1 signature algorithms (ssh-rsa/ssh-dss) from {m.group(2)}")
        if not kept and prefix == "+":
            return f"{m.group(1)}# {m.group(0).strip()}  # disabled by {_NOTE}: SHA-1 signatures"
        if not kept:
            return f"{m.group(1)}{m.group(2)} {_SSHD_HOSTKEY_ALGS}"
        return f"{m.group(1)}{m.group(2)} {prefix}{','.join(kept)}"

    return pat.sub(repl, out)


def _fix_sshd(text: str, profile: str) -> FixResult:
    changes: list[str] = []
    out = _sshd_set(text, "KexAlgorithms", _SSHD_KEX)
    changes.append(f"Set KexAlgorithms {_SSHD_KEX} (keep SSH inside IPsec core per exception E-04)")
    out = _sshd_set(out, "Ciphers", _SSHD_CIPHERS)
    changes.append(f"Set Ciphers {_SSHD_CIPHERS} (AES-256 only)")
    out = _sshd_set(out, "MACs", _SSHD_MACS)
    changes.append(f"Set MACs {_SSHD_MACS} (SHA-512, encrypt-then-MAC)")
    for key in ("HostKeyAlgorithms", "PubkeyAcceptedAlgorithms", "PubkeyAcceptedKeyTypes", "CASignatureAlgorithms"):
        out = _sshd_drop_sha1(out, key, changes)
    hazards = [
        "Compatibility: mlkem768x25519-sha256 needs OpenSSH 9.9+, sntrup761x25519-sha512@openssh.com needs 8.5+. "
        "Clients older than OpenSSH 8.5 (and many embedded/Java/Go libraries) get no common KEX and are locked out; "
        "a server older than 9.9 rejects the unknown names and sshd will not start. Check `ssh -Q kex` on both sides.",
        "Ciphers/MACs are restricted to AES-256 and HMAC-SHA-512-ETM; clients lacking them cannot connect.",
        "Validate with `sshd -t` and keep an existing session open until a new login succeeds (lockout risk).",
        "On Debian/Ubuntu, `Include /etc/ssh/sshd_config.d/*.conf` is read first and its values win; confirm with `sshd -T`.",
    ]
    return out, changes, "sshd -t && sshd -T | grep -Ei '^(kexalgorithms|ciphers|macs)' && pqc_probe_network(target='<host>', protocol='ssh', port=22, authorized_to_scan=True)", hazards


def _swanctl_connections(lines: list[str]) -> list[tuple[int, int, str]]:
    """Return (open_line_index, close_line_index, indent) for each `connections { <name> { ... } }` block."""
    stack: list[str] = []
    conns: list[tuple[int, int, str]] = []
    open_idx: list[int] = []
    for idx, ln in enumerate(lines):
        code = ln.split("#", 1)[0].strip()
        m = re.match(r"^([\w.\-]+)[ \t]*\{$", code)
        if m:
            stack.append(m.group(1))
            open_idx.append(idx)
        elif code == "}" and stack:
            stack.pop()
            start = open_idx.pop()
            if stack == ["connections"]:
                indent = re.match(r"^[ \t]*", lines[start]).group(0)  # type: ignore[union-attr]
                conns.append((start, idx, indent))
    return conns


def _fix_swanctl(text: str, profile: str) -> FixResult:
    out = text
    changes: list[str] = []
    hazards = [
        "Both peers must run strongSwan 6.0.2+ (or another IKEv2 stack with RFC 9370 ke1_mlkem1024); "
        "a peer without it fails proposal negotiation and the tunnel stays down.",
        "Existing proposals are replaced, not extended: roll out to both peers in one change window.",
    ]
    if re.search(r"(?im)^[ \t]*proposals[ \t]*=", out):
        out = re.sub(r"(?im)^([ \t]*proposals[ \t]*=[ \t]*)[^\n]*", r"\1aes256gcm16-prfsha384-ecp384-ke1_mlkem1024", out)
        changes.append("Set IKE proposals = aes256gcm16-prfsha384-ecp384-ke1_mlkem1024")
    if re.search(r"(?im)^[ \t]*esp_proposals[ \t]*=", out):
        out = re.sub(r"(?im)^([ \t]*esp_proposals[ \t]*=[ \t]*)[^\n]*", r"\1aes256gcm16-ecp384-ke1_mlkem1024", out)
        changes.append("Set ESP esp_proposals = aes256gcm16-ecp384-ke1_mlkem1024")
    if re.search(r"(?im)^[ \t]*version[ \t]*=[ \t]*1\b", out):
        out = re.sub(r"(?im)^([ \t]*version[ \t]*=[ \t]*)1\b", r"\g<1>2", out)
        changes.append("Switch IKEv1 to IKEv2 (version = 2)")
        hazards.append("IKEv1-only peers cannot connect after version = 2.")

    lines = out.split("\n")
    inserts: list[tuple[int, str]] = []
    for start, end, indent in _swanctl_connections(lines):
        body = lines[start + 1 : end]
        child_indent = indent + "  "
        for ln in body:
            mi = re.match(r"^([ \t]+)\S", ln)
            if mi:
                child_indent = mi.group(1)
                break
        conn_name = lines[start].strip().split()[0]
        if not any(re.match(r"^[ \t]*fragmentation[ \t]*=", ln) for ln in body):
            inserts.append((start + 1, f"{child_indent}fragmentation = yes"))
            changes.append(f"Add fragmentation = yes to connection '{conn_name}' (ML-KEM-1024 KE payloads exceed typical MTU)")
        has_ppk_id = any(re.match(r"^[ \t]*ppk_id[ \t]*=", ln) for ln in body)
        has_ppk_req = any(re.match(r"^[ \t]*ppk_required[ \t]*=", ln) for ln in body)
        if has_ppk_id and not has_ppk_req:
            inserts.append((start + 1, f"{child_indent}ppk_required = yes"))
            changes.append(f"Add ppk_required = yes to connection '{conn_name}' (ppk_id already configured)")
            hazards.append(f"'{conn_name}': ppk_required = yes rejects the peer unless it has the same PPK in secrets {{ ppk... }}.")
        elif not has_ppk_id:
            hazards.append(
                f"'{conn_name}': RFC 8784 PPK not configured, so ppk_required was NOT added. Setting ppk_required = yes "
                "without ppk_id and a matching secrets { ppk<name> { id, secret } } on both peers takes the tunnel down."
            )
    for at, new in sorted(inserts, key=lambda t: t[0], reverse=True):
        lines.insert(at, new)
    out = "\n".join(lines)
    return out, changes, "swanctl --load-all --noprompt && pqc_probe_network(target='<host>', protocol='ike', authorized_to_scan=True)", hazards


_FROM_RE = re.compile(r"(?im)^(?P<indent>[ \t]*)FROM(?P<flags>(?:[ \t]+--\S+)*)[ \t]+(?P<image>\S+)(?P<rest>[^\n]*)")
_IMAGE_UPGRADES: tuple[tuple[re.Pattern[str], str, str], ...] = (
    (re.compile(r"(?i)^(?P<reg>(?:docker\.io/)?(?:library/)?)ubuntu:(?:20\.04|22\.04|24\.04|focal|jammy|noble)\S*$"),
     "ubuntu:26.04", "Ubuntu 26.04 (OpenSSL 3.5+)"),
    (re.compile(r"(?i)^(?P<reg>(?:docker\.io/)?(?:library/)?)debian:(?:11|12|bullseye|bookworm)\S*$"),
     "debian:13-slim", "Debian 13 (Trixie, OpenSSL 3.5+)"),
)


_CURL_TOKEN_RE = re.compile(r"\bcurl\b|(?<=[ \t])(?:-k|--insecure)\b")


def _curl_verify_tls(text: str) -> str:
    """Replace the first -k/--insecure after each `curl` on a line with --tlsv1.3."""
    lines = text.split("\n")
    for i, line in enumerate(lines):
        parts: list[str] = []
        pos = 0
        after_curl = False
        for m in _CURL_TOKEN_RE.finditer(line):
            if m.group() == "curl":
                after_curl = True
            elif after_curl:
                parts += [line[pos:m.start()].rstrip(" \t"), " --tlsv1.3"]
                pos = m.end()
                after_curl = False
        lines[i] = "".join(parts) + line[pos:]
    return "\n".join(lines)


def _fix_dockerfile(text: str, profile: str) -> FixResult:
    changes: list[str] = []
    hazards: list[str] = []

    def from_repl(m: re.Match[str]) -> str:
        image = m.group("image")
        for pat, new_tag, label in _IMAGE_UPGRADES:
            im = pat.match(image)
            if not im:
                continue
            new_image = im.group("reg") + new_tag
            had_digest = "@sha256:" in image.lower()
            note = (f"{m.group('indent')}# NOTE({_NOTE}): base image changed from {image}; "
                    + ("the previous @sha256 digest pin was removed - re-pin" if had_digest else "pin")
                    + f" by digest: {new_image}@sha256:<digest>")
            changes.append(f"Upgrade base image {image} -> {new_image} ({label})"
                           + ("; previous @sha256 digest pin removed, re-pin required" if had_digest else ""))
            if had_digest:
                hazards.append(f"The @sha256 digest pin on {image} was removed (it pinned the old image); re-pin {new_image} by digest before merging.")
            return f"{note}\n{m.group('indent')}FROM{m.group('flags')} {new_image}{m.group('rest')}"
        return m.group(0)

    out = _FROM_RE.sub(from_repl, text)
    if out != text:
        hazards.append("Base image major upgrade changes glibc, package names (e.g. t64 suffixes) and OpenSSL ABI; rebuild and run the test suite.")

    env_pat = re.compile(r"(?im)^[ \t]*ENV[ \t]+NODE_TLS_REJECT_UNAUTHORIZED(?:[ \t]*=[ \t]*|[ \t]+)['\"]?0['\"]?[ \t]*(?:\r?\n|$)")
    if env_pat.search(out):
        out = env_pat.sub("", out)
        changes.append("Remove insecure ENV NODE_TLS_REJECT_UNAUTHORIZED=0")
        hazards.append("TLS verification is re-enabled for Node: services using private CAs need NODE_EXTRA_CA_CERTS.")
    if re.search(r"(?i)NODE_TLS_REJECT_UNAUTHORIZED\s*(?:=\s*)?['\"]?0", out):
        hazards.append("NODE_TLS_REJECT_UNAUTHORIZED=0 also appears inside a multi-variable ENV or RUN line; remove it manually.")

    curl_fixed = _curl_verify_tls(out)
    if curl_fixed != out:
        out = curl_fixed
        changes.append("Replace curl -k/--insecure with --tlsv1.3")
        hazards.append("curl now verifies certificates: downloads from hosts with private or broken certificates fail until the CA is trusted.")
    return out, changes, "docker build . && docker run --rm <image> openssl version", hazards


def _fix_terraform(text: str, profile: str) -> FixResult:
    out = text
    changes: list[str] = []
    hazards: list[str] = []
    if re.search(r'(?i)ssl_policy[ \t]*=[ \t]*"[^"]*(?:TLS-1-[012]|2015|2016)[^"]*"', out):  # NOSONAR - bounded HCL attribute
        out = re.sub(r'(?i)(ssl_policy\s*=\s*)"[^"]*"', r'\1"ELBSecurityPolicy-TLS13-1-3-2021-06"', out)
        changes.append("Upgrade ALB/ELB ssl_policy to TLS 1.3-only policy")
        hazards.append("TLS 1.3-only listener policy: TLS 1.2 clients fail. The policy name is valid for aws_lb_listener (ALB/NLB), not classic aws_elb.")
    sf = re.compile(r"(?im)^([ \t]*)(storage_encrypted[ \t]*=[ \t]*)false\b")
    if sf.search(out):
        out = sf.sub(
            lambda m: (f"{m.group(1)}# WARNING({_NOTE}): changing storage_encrypted forces REPLACEMENT of the DB "
                       f"(destroy + create = data loss). Migrate via an encrypted snapshot copy instead.\n"
                       f"{m.group(1)}{m.group(2)}true"),
            out,
        )
        changes.append("Enable storage_encrypted = true (AES-256)")
        hazards.append(
            "DATA LOSS RISK: flipping storage_encrypted on an existing aws_db_instance/aws_rds_cluster forces replacement. "
            "Do NOT apply directly: snapshot -> copy snapshot with kms_key_id -> restore encrypted -> cut over, or set "
            "lifecycle { prevent_destroy = true } and review `terraform plan` for 'must be replaced'."
        )
    kp = re.compile(r'(?i)((?:customer_master_key_spec|key_spec)\s*=\s*)"RSA_\d+"')
    if kp.search(out):
        out, upgraded, skipped = _upgrade_tf_kms_blocks(out, kp)
        if upgraded:
            changes.append("Upgrade AWS KMS key_spec from RSA to CNSA 2.0 ML_DSA_87 (signing)")
            hazards.append("Changing key_spec forces a NEW KMS key: keep the old key (do not schedule deletion) until all "
                           "signatures are re-issued; ML_DSA_87 needs key_usage = SIGN_VERIFY and verifiers that accept ML-DSA.")
        if skipped:
            hazards.append("RSA KMS key left unchanged (AWS KMS defaults key_usage to ENCRYPT_DECRYPT when omitted, and ML_DSA_87 is signing-only): "
                           "set key_usage = SIGN_VERIFY for signing keys, or use SYMMETRIC_DEFAULT (AES-256-GCM) / hybrid KEM for encryption.")
    return out, changes, "terraform plan && pqc_audit_codebase(mode='files', files=[...], profile='S')", hazards


def _upgrade_tf_kms_blocks(text: str, kp: re.Pattern[str]) -> tuple[str, bool, bool]:
    """Upgrade RSA KMS key_spec to ML_DSA_87 per resource block only when that block sets SIGN_VERIFY."""
    sign_re = re.compile(r'(?i)key_usage\s*=\s*"SIGN_VERIFY"')
    enc_re = re.compile(r'(?i)key_usage\s*=\s*"ENCRYPT_DECRYPT"')
    block_hdr = re.compile(r'(?m)^[ \t]*resource[ \t]+"aws_kms_key"[ \t]+"[^"]+"[ \t]*\{')
    matches = list(block_hdr.finditer(text))
    if not matches:
        if sign_re.search(text) and not enc_re.search(text):
            return kp.sub(r'\1"ML_DSA_87"', text), True, False
        return text, False, True
    parts: list[str] = []
    pos = 0
    upgraded = False
    skipped = False
    n = len(text)
    for m in matches:
        if m.start() < pos:
            continue
        depth = 0
        in_str = False
        esc = False
        end = m.end() - 1
        i = m.end() - 1
        while i < n:
            ch = text[i]
            if in_str:
                if esc:
                    esc = False
                elif ch == "\\":
                    esc = True
                elif ch == '"':
                    in_str = False
            else:
                if ch == '"':
                    in_str = True
                elif ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
                    if depth == 0:
                        end = i + 1
                        break
            i += 1
        else:
            end = n
        parts.append(text[pos:m.start()])
        block = text[m.start():end]
        if kp.search(block):
            if sign_re.search(block) and not enc_re.search(block):
                block = kp.sub(r'\1"ML_DSA_87"', block)
                upgraded = True
            else:
                skipped = True
        parts.append(block)
        pos = end
    parts.append(text[pos:])
    return "".join(parts), upgraded, skipped


def _py_string_interior_lines(text: str) -> set[int]:
    """1-based line numbers that start inside a multi-line string or f-string (a comment inserted there would change data)."""
    inside: set[int] = set()
    fstring_start = getattr(tokenize, "FSTRING_START", None)
    fstring_end = getattr(tokenize, "FSTRING_END", None)
    fstack: list[int] = []
    try:
        for tok in tokenize.generate_tokens(io.StringIO(text).readline):
            if tok.type == tokenize.STRING and tok.end[0] > tok.start[0]:
                inside.update(range(tok.start[0] + 1, tok.end[0] + 1))
            elif fstring_start is not None and tok.type == fstring_start:
                fstack.append(tok.start[0])
            elif fstring_end is not None and tok.type == fstring_end and fstack:
                start_line = fstack.pop()
                if tok.end[0] > start_line:
                    inside.update(range(start_line + 1, tok.end[0] + 1))
    except (tokenize.TokenError, IndentationError, SyntaxError):
        pass
    return inside


def _fix_python(text: str, profile: str) -> FixResult:
    out = text
    changes: list[str] = []
    hazards: list[str] = []
    if re.search(r"\bhashlib\.(?:md5|sha1)\b", out):
        out = re.sub(r"\bhashlib\.(?:md5|sha1)\b", "hashlib.sha512", out)
        changes.append("Replace hashlib.md5/sha1 with CNSA 2.0 hashlib.sha512")
        hazards.append("Digest values and lengths change: stored hashes, cache keys, ETags and DB columns sized for MD5/SHA-1 must be migrated.")
    if re.search(r"\bmodes\.(?:ECB|CBC)\(", out):
        # Never rewrite mid-expression: GCM needs a nonce and tag handling, so flag the statement with a whole-line comment.
        lines = out.split("\n")
        skip = _py_string_interior_lines(out)
        for idx in range(len(lines) - 1, -1, -1):
            if re.search(r"\bmodes\.(?:ECB|CBC)\(", lines[idx]) and (idx + 1) not in skip:
                indent = re.match(r"^[ \t]*", lines[idx]).group(0)  # type: ignore[union-attr]
                lines.insert(idx, f"{indent}# TODO({_NOTE}): replace ECB/CBC with AES-256-GCM: modes.GCM(nonce) "
                                  "with nonce = secrets.token_bytes(12), unique per key; store nonce + tag with the ciphertext.")
        out = "\n".join(lines)
        changes.append("Flag ECB/CBC cipher modes for migration to authenticated AES-256-GCM (manual change)")
        hazards.append("ECB/CBC -> GCM changes the ciphertext format (nonce + 16-byte tag); existing ciphertexts need a decrypt-and-re-encrypt migration.")
    if re.search(r"\bTLSVersion\.(?:TLSv1|TLSv1_1|TLSv1_2)\b", out):
        out = re.sub(r"\bTLSVersion\.(?:TLSv1|TLSv1_1|TLSv1_2)\b", "TLSVersion.TLSv1_3", out)
        changes.append("Raise SSLContext minimum_version floor to TLSVersion.TLSv1_3")
        hazards.append("TLS 1.3 floor: peers that only speak TLS 1.2 will fail to connect.")
    if re.search(r"\bverify\s*=\s*False\b", out):
        out = re.sub(r"\bverify\s*=\s*False\b", "verify=True", out)
        changes.append("Re-enable TLS certificate verification (verify=True)")
        hazards.append("Certificate verification re-enabled: endpoints with private CAs need verify='<ca-bundle.pem>' instead.")
    if re.search(r"""['"]verify_signature['"]\s*:\s*False\b""", out):
        out = re.sub(r"""(['"]verify_signature['"]\s*:\s*)False\b""", r"\1True", out)
        changes.append("Re-enable JWT signature verification")
        hazards.append("JWT signatures are verified again: callers must pass the correct key and algorithms list.")
    return out, changes, "pytest && pqc_audit_codebase(mode='files', files=[...], profile='S')", hazards


# --- Structural validation of generated output (best effort, offline, no shell) ---


def _validate_python(before: str, after: str) -> list[str]:
    try:
        ast.parse(before)
    except SyntaxError:
        return []  # input was not valid Python; nothing to compare against
    try:
        ast.parse(after)
    except SyntaxError as exc:
        return [f"patched Python does not parse: {exc.msg} (line {exc.lineno})"]
    return []


def _validate_dockerfile(before: str, after: str) -> list[str]:
    errs = []
    for m in _FROM_RE.finditer(after):
        rest = m.group("rest").strip()
        if rest and not re.fullmatch(r"(?i)AS[ \t]+[A-Za-z0-9_.\-]+", rest):
            errs.append(f"FROM line has unexpected trailing text: {m.group(0).strip()!r}")
        if "#" in m.group(0):
            errs.append(f"FROM line contains '#', which Dockerfiles do not treat as an inline comment: {m.group(0).strip()!r}")
    return errs


def _validate_sshd(before: str, after: str) -> list[str]:
    errs = []
    seen_match = False
    for ln in after.splitlines():
        code = ln.strip()
        if not code or code.startswith("#"):
            continue
        if not re.match(r"^[A-Za-z][A-Za-z0-9]*(?:[ \t]*=[ \t]*|[ \t]+)\S", code):
            errs.append(f"not a 'Keyword value' line: {code!r}")
        if code.lower().startswith("match"):
            seen_match = True
        elif seen_match and re.match(r"(?i)^(kexalgorithms|ciphers|macs|hostkeyalgorithms)\b", code):
            errs.append(f"{code.split()[0]} appears inside a Match block, where it is not allowed")
    return errs


def _validate_braces(after: str, kind: str) -> list[str]:
    depth = 0
    for ln in after.splitlines():
        code = ln.split("#", 1)[0]
        depth += code.count("{") - code.count("}")
        if depth < 0:
            return [f"{kind}: unbalanced '}}'"]
    return [f"{kind}: unbalanced braces"] if depth else []


def _validate_swanctl(before: str, after: str) -> list[str]:
    errs = _validate_braces(after, "swanctl")
    for ln in after.splitlines():
        code = ln.split("#", 1)[0].strip()
        if code and not (code == "}" or re.match(r"^[\w.\-]+[ \t]*\{$", code) or re.match(r"^[\w.\-]+[ \t]*=[^=]*$", code)):
            errs.append(f"swanctl: malformed line {code!r}")
    return errs


def _validate_nginx(before: str, after: str) -> list[str]:
    errs = _validate_braces(after, "nginx")
    for ln in after.splitlines():
        code = ln.split("#", 1)[0].strip()
        if code and not code.endswith((";", "{", "}")):
            errs.append(f"nginx: directive without ';' {code!r}")
    return errs


def _validate_yaml(before: str, after: str) -> list[str]:
    try:
        yaml.safe_load(before)
    except yaml.YAMLError:
        return []
    try:
        yaml.safe_load(after)
    except yaml.YAMLError as exc:
        return [f"patched YAML does not parse: {exc}"]
    return []


_VALIDATORS: dict[str, Callable[[str, str], list[str]]] = {
    "python": _validate_python,
    "dockerfile": _validate_dockerfile,
    "sshd": _validate_sshd,
    "swanctl": _validate_swanctl,
    "nginx": _validate_nginx,
    "traefik": _validate_yaml,
}


_FIXERS: dict[str, Callable[[str, str], FixResult]] = {
    "openssl": _fix_openssl,
    "traefik": _fix_traefik,
    "nginx": _fix_nginx,
    "postgres": _fix_postgres,
    "sshd": _fix_sshd,
    "swanctl": _fix_swanctl,
    "dockerfile": _fix_dockerfile,
    "terraform": _fix_terraform,
    "python": _fix_python,
}


def generate_fix(kind: str, text: str, *, profile: str = "S") -> dict[str, Any]:
    """Generate a read-only CNSA 2.0 remediation unified diff, change list, and rollback plan."""
    k = (kind or "").strip().lower()
    if k not in _FIXERS:
        raise RemediationError(f"Unknown kind '{kind}'; choose one of: {', '.join(SUPPORTED_KINDS)}")
    if profile not in ("S", "T"):
        raise RemediationError("profile must be 'S' or 'T'")
    if not isinstance(text, str) or not text.strip():
        raise RemediationError("text must be non-empty")
    if len(text) > 100_000:
        raise RemediationError("text exceeds 100,000 character safety cap")
    if contains_secret(text) or "PRIVATE KEY-----" in text:
        raise RemediationError("Secret or private key material detected in input; redact secrets before generating fixes and rotate exposed keys")

    patched, changes, verify_cmd, hazards = _FIXERS[k](text, profile)
    validator = _VALIDATORS.get(k)
    errors = validator(text, patched) if validator else []
    if errors and k == "python":
        # Never hand back Python that no longer parses: fall back to the original text.
        patched, changes = text, []
        hazards = [*hazards, "Automatic Python rewrite was withheld because the result did not parse; apply the fixes manually."]
    diff_str = _diff(k, text, patched)
    return {
        "kind": k,
        "profile": profile,
        "changed": patched != text,
        "changes": changes,
        "hazards": hazards,
        "validation": {
            "checked": validator is not None,
            "ok": not errors,
            "errors": errors,
            "note": "Offline structural check only; always run verify_command in staging before rollout.",
        },
        "unified_diff": diff_str,
        "patched_text": patched,
        "verify_command": verify_cmd,
        "rollback_steps": [
            f"Back up the original {k} file before applying this patch.",
            "Apply in a staging/canary environment first with a verified break-glass path.",
            "If clients fail to negotiate TLS 1.3 / ML-KEM, restore the backup and record a dated exception (pqc_verify_compliance(check='exceptions')).",
        ],
        "fact_ids": ["cnsa2-algorithms", "cnsa2-profiles", "omb-m2615"],
    }
