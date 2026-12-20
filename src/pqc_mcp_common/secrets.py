# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Secret-material detection shared by both servers. Values are never returned.

Line-start patterns match spaces and tabs only. In multiline mode the whitespace class also matches
newlines, which made scanning quadratic in the number of blank lines: a 100,000-character input
stalled the server for minutes.

A value that is a reference, not the secret itself, is skipped: a config variable (${VAR}, OpenSSL $section::name) or an
OpenSSL passphrase source that points elsewhere (env:NAME, file:/path, fd:N, stdin). A reference is skipped only when
it is the whole value, so a literal secret that merely starts with one of those prefixes is still flagged. A literal pass:<value> is
judged on the value alone, so the stock openssl.cnf CMP demo line (secret = pass:insta) is not flagged. A value with a
backslash is never treated as short: OpenSSL reads an escaped space or # as part of the passphrase.
"""

from __future__ import annotations

import re

SECRET_PATTERNS = [
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"^[ \t]*(PrivateKey|PresharedKey)[ \t]*=[ \t]*[A-Za-z0-9+/]{42,44}=", re.M),
    re.compile(r"^[ \t]*secret[ \t]*=[ \t]*(0x[0-9a-fA-F]{16,}|0s[A-Za-z0-9+/=]{16,})", re.M),
    re.compile(r"(?i)^[ \t]*(password|passwd|api[_-]?key|token|secret)[ \t]*[:=][ \t]*(?!\$\{|\*{3}|\"?(?:redacted|<)|(?:\$\w+::\w+|env:\w+|fd:\d+|file:(?:~|\.{1,2})?/[\w./~-]*|stdin)[ \t\r]*(?:#[^\n]*)?$|pass:[^\s\\]{0,7}(?:[ \t#\r]|$))\S{8,}", re.M),
    re.compile(r"\b(sk-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{30,}|xox[abp]-[A-Za-z0-9-]{20,}|AKIA[0-9A-Z]{16})\b"),
]


def contains_secret(text: str) -> bool:
    return any(p.search(text or "") for p in SECRET_PATTERNS)
