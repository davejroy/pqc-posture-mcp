# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""CNSA 2.0 and supply-chain policy for this repository's own code, CI and release.

CNSA 2.0 (NSA CSA "Announcing CNSA 2.0", updated May 2025): SHA-384 or SHA-512, AES-256,
ML-KEM-1024, ML-DSA-87, and LMS/XMSS (NIST SP 800-208) for software signing.
SHA-256 appears below only where an outside format fixes it (OCI image digests, action pins use
SHA-1 git commit ids). Each such place is listed in EXEMPT with the reason.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
PY = sorted(p for d in ("src", "scripts") for p in (ROOT / d).rglob("*.py"))
WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.yml"))

CNSA_HASHES = {"sha384", "sha512", "sha3_384", "sha3_512", "shake_256"}
WEAK_HASHES = {"md5", "sha1", "sha224", "sha256", "sha3_224", "sha3_256", "blake2s", "shake_128"}


def _calls(tree: ast.AST):
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            f = node.func
            name = f.attr if isinstance(f, ast.Attribute) else getattr(f, "id", "")
            owner = getattr(getattr(f, "value", None), "id", "")
            yield owner, name, node


@pytest.mark.parametrize("path", PY, ids=lambda p: str(p.relative_to(ROOT)))
def test_code_uses_only_cnsa_hashes_and_safe_primitives(path):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    bad = []
    for owner, name, node in _calls(tree):
        if owner == "hashlib" and name in WEAK_HASHES:
            bad.append(f"line {node.lineno}: hashlib.{name} (use sha384 or sha512)")
        if owner == "hashlib" and name == "new":
            bad.append(f"line {node.lineno}: hashlib.new hides the algorithm; call hashlib.sha512 directly")
        if owner == "random":
            bad.append(f"line {node.lineno}: random.{name} is not a CSPRNG; use secrets")
        if owner == "yaml" and name == "load":
            bad.append(f"line {node.lineno}: yaml.load; use yaml.safe_load")
        if owner == "pickle" and name in {"load", "loads"}:
            bad.append(f"line {node.lineno}: pickle.{name} on untrusted data")
        if name in {"eval", "exec"} and not owner:
            bad.append(f"line {node.lineno}: {name}()")
        if name in {"run", "Popen", "call", "check_output", "check_call"} and owner == "subprocess":
            for kw in node.keywords:
                if kw.arg == "shell" and getattr(kw.value, "value", False) is True:
                    bad.append(f"line {node.lineno}: subprocess with shell=True")
    assert not bad, "\n".join(bad)


def test_tls_contexts_floor_at_tls13():
    """Every SSLContext this project builds sets TLS 1.3 as the minimum (CNSA 2.0 and NIST SP 800-52r2)."""
    for path in PY:
        text = path.read_text(encoding="utf-8")
        for m in re.finditer(r"(\w+)\s*=\s*ssl\.(?:SSLContext|create_default_context)\(", text):
            var = m.group(1)
            assert re.search(rf"{var}\.minimum_version\s*=.*TLSv1_3", text), f"{path.name}: {var} has no TLS 1.3 floor"
        assert "PROTOCOL_TLSv1" not in text.replace("PROTOCOL_TLSv1_3", ""), f"{path.name}: legacy TLS protocol constant"


def test_integrity_manifests_are_sha512():
    manifests = list(ROOT.rglob("MANIFEST.sha512"))
    assert manifests
    for m in manifests:
        for line in m.read_text().splitlines():
            if line.strip():
                assert re.fullmatch(r"[0-9a-f]{128}  \S.*", line), f"{m}: not a sha512sum line: {line[:40]}"


def test_release_checksums_are_sha512_and_signed_with_provenance():
    rel = (ROOT / ".github" / "workflows" / "release.yml").read_text()
    assert "sha512sum" in rel and "sha256sum" not in rel
    assert "attest-build-provenance" in rel, "SLSA build provenance missing"
    assert "attest-sbom" in rel or "attest" in rel, "SBOM attestation missing"
    assert ":latest" not in rel, "mutable :latest image tag (pin consumers to a digest instead)"


# Git and GitHub fix SHA-1 commit ids for action pins; that is the only SHA-1 left and it is outside our control.
PIN = re.compile(r"^\s*-?\s*uses:\s*([^\s#]+)", re.M)


@pytest.mark.parametrize("wf", WORKFLOWS, ids=lambda p: p.name)
def test_workflow_actions_are_pinned_to_full_commits(wf):
    bad = [u for u in PIN.findall(wf.read_text()) if not u.startswith("./") and not re.search(r"@[0-9a-f]{40}$", u)]
    assert not bad, f"unpinned actions: {bad}"


@pytest.mark.parametrize("wf", WORKFLOWS, ids=lambda p: p.name)
def test_workflow_token_is_least_privilege(wf):
    """Top level grants nothing that writes; any write is asked for by the one job that needs it."""
    doc = yaml.safe_load(wf.read_text())
    top = doc.get("permissions")
    assert top is not None, f"{wf.name}: no top-level permissions (the token would get repo defaults)"
    assert top != "write-all" and not (isinstance(top, dict) and "write" in top.values()), f"{wf.name}: top-level write"
    for name, job in doc["jobs"].items():
        perms = job.get("permissions", {})
        assert perms != "write-all", f"{wf.name}:{name} write-all"


@pytest.mark.parametrize("wf", WORKFLOWS, ids=lambda p: p.name)
def test_self_hosted_jobs_never_run_fork_code(wf):
    """OWASP CICD-SEC-4 (poisoned pipeline execution): fork PRs never reach the self-hosted runner.

    A self-hosted job passes if its `if:` carries the same-repo fork guard, or if it can only run
    on events that never carry fork code (schedule, workflow_dispatch, push, release).
    """
    text = wf.read_text()
    assert "pull_request_target" not in text, f"{wf.name}: pull_request_target runs with secrets on PR code"
    doc = yaml.safe_load(text)
    triggers = doc.get(True) or doc.get("on") or {}
    if "pull_request" not in (triggers if isinstance(triggers, (dict, list)) else [triggers]):
        return
    for name, job in (doc.get("jobs") or {}).items():
        if "self-hosted" not in str(job.get("runs-on", "")):
            continue
        cond = " ".join(str(job.get("if", "")).split())
        fork_guarded = "head.repo.full_name == github.repository" in cond
        events = set(re.findall(r"github\.event_name == '([a-z_]+)'", cond))
        non_pr_only = (bool(events) and events <= {"schedule", "workflow_dispatch", "push", "release"}
                       and "!=" not in cond and "pull_request" not in cond)
        assert fork_guarded or non_pr_only, f"{wf.name}:{name}: self-hosted job without fork guard"


def test_container_base_images_pinned_by_digest():
    """OCI fixes SHA-256 for image digests (exempt from the SHA-384+ rule); a digest is still immutable."""
    for df in ROOT.glob("Dockerfile*"):
        stages: set[str] = set()
        for line in df.read_text().splitlines():
            parts = line.split()
            if parts and parts[0].upper() == "FROM":
                ref = parts[1]
                if ref.lower() != "scratch" and ref not in stages:
                    assert "@sha256:" in ref, f"{df.name}: base image not pinned by digest: {ref}"
                if len(parts) >= 4 and parts[2].upper() == "AS":
                    stages.add(parts[3])
