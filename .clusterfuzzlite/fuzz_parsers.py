#!/usr/bin/env python3
# Copyright 2026 Tyrvant Technologies LLC / The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""ClusterFuzzLite / Atheris fuzzer for untrusted-input parsers in pqc-posture-mcp."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT_SRC = Path(__file__).resolve().parent.parent / "src"
if str(ROOT_SRC) not in sys.path:
    sys.path.insert(0, str(ROOT_SRC))

import atheris  # type: ignore[import-not-found]

with atheris.instrument_imports():
    from pqc_posture_mcp import fw_verify, lint, scope, untrusted


def TestOneInput(data: bytes) -> None:
    fdp = atheris.FuzzedDataProvider(data)
    target = fdp.ConsumeIntInRange(0, 3)
    text = fdp.ConsumeUnicodeNoSurrogates(512)

    if target == 0:
        # Scope & IPv4/IPv6/CIDR parser must never raise unexpected crashes
        try:
            scope.parse_ipv4_literal(text)
            scope.load_scope(text)
        except ValueError:
            pass
    elif target == 1:
        # Config linter across all supported formats
        kind = fdp.PickValueInList(["sshd", "openssl", "traefik", "postgres", "swanctl", "wireguard"])
        try:
            lint.lint_config(kind, text, profile="S")
        except ValueError:
            pass
    elif target == 2:
        # Prompt-injection fence neutralization must be total and linear
        untrusted.neutralize_fences(text)
        untrusted.wrap_untrusted(text, kind="fuzz")
    else:
        # Firewall rule parser & verifier
        try:
            fw_verify.verify_firewall_rules(
                [
                    {
                        "id": "F1",
                        "action": fdp.PickValueInList(["allow", "deny"]),
                        "src": text[:64],
                        "dst": "192.0.2.0/24",
                        "proto": fdp.PickValueInList(["tcp", "udp", "any"]),
                        "port": "443",
                    }
                ]
            )
        except (ValueError, TypeError):
            pass


def main() -> None:
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
