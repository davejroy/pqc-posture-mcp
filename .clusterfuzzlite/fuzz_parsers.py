#!/usr/bin/env python3
# Copyright 2026 Tyrvant Technologies LLC / The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""ClusterFuzzLite / Atheris fuzzer for untrusted-input parsers and math solvers in pqc-posture-mcp."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT_SRC = Path(__file__).resolve().parent.parent / "src"
if str(ROOT_SRC) not in sys.path:
    sys.path.insert(0, str(ROOT_SRC))

import atheris  # type: ignore[import-not-found]

with atheris.instrument_imports():
    from pqc_posture_mcp import codescan, fw_verify, scope, untrusted, zt_graph


def TestOneInput(data: bytes) -> None:
    fdp = atheris.FuzzedDataProvider(data)
    target = fdp.ConsumeIntInRange(0, 4)
    text = fdp.ConsumeUnicodeNoSurrogates(512)

    if target == 0:
        # Scope & IPv4/IPv6/CIDR parser must never raise unexpected crashes
        try:
            scope.parse_ipv4_literal(text)
            scope.load_scope(text)
        except ValueError:
            pass
    elif target == 1:
        # Prompt-injection fence neutralization must be total and linear
        untrusted.neutralize_fences(text)
        untrusted.wrap_untrusted(text, kind="fuzz")
    elif target == 2:
        # Firewall rule parser & formal 4D hyper-rectangle verifier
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
    elif target == 3:
        # Zero-Trust topology tropical semiring analyzer
        try:
            zt_graph.analyze_topology(
                nodes=[
                    {"id": "a", "zone": text[:32] or "z1", "plane": "data"},
                    {"id": "b", "zone": "z2", "plane": "control"},
                ],
                edges=[
                    {
                        "src": "a",
                        "dst": "b",
                        "grade": fdp.PickValueInList(["S", "H1024", "H768", "C"]),
                        "aal": fdp.ConsumeIntInRange(1, 3),
                        "p_compromise": 0.1,
                    }
                ],
            )
        except (ValueError, TypeError, KeyError):
            pass
    else:
        # Multi-language & multi-format codescan parsers must never raise unexpected crashes
        fn = fdp.PickValueInList([
            "a.py", "a.go", "a.yaml", "a.json", "a.toml", "a.tf",
            "Dockerfile", "nginx.conf", ".env.example", "a.md", "a.ipynb",
        ])
        try:
            res = codescan.scan_files([{"path": fn, "content": text}])
            codescan.summarize(res)
        except codescan.CodeScanError:
            pass


def main() -> None:
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
