# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Build, release and deployment invariants: locked container deps, draft-then-sign releases, signed images."""

from __future__ import annotations

import os
import re
import tomllib
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
VERSION = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["version"]


def _wf(name: str) -> dict:
    return yaml.safe_load((ROOT / ".github" / "workflows" / name).read_text())


def test_release_is_created_as_draft_for_offline_mldsa_signature():
    rel = (ROOT / ".github" / "workflows" / "release.yml").read_text()
    creates = [ln for ln in rel.splitlines() if "gh release create" in ln]
    assert creates and all("--draft" in ln for ln in creates)
    assert (ROOT / "scripts" / "release_sign_publish.sh").is_file()
    assert (ROOT / "keys" / "README.md").is_file()
    assert "keys/pqc-release-mldsa87.pub" in (ROOT / "scripts" / "release_sign_publish.sh").read_text()


def test_every_publish_job_is_gated_on_full_ci():
    rel = _wf("release.yml")
    assert rel["jobs"]["ci"]["uses"] == "./.github/workflows/ci.yml"
    assert "workflow_call" in (_wf("ci.yml").get(True) or _wf("ci.yml").get("on"))

    def needs(job: str) -> set[str]:
        n = rel["jobs"][job].get("needs", [])
        return {n} if isinstance(n, str) else set(n)

    assert "ci" in needs("build")
    for job in ("github-release", "pypi", "docker"):
        assert "build" in needs(job), job


def test_ghcr_image_is_cosign_signed_by_digest():
    steps = _wf("release.yml")["jobs"]["docker"]["steps"]
    text = yaml.safe_dump(steps)
    assert "cosign sign --yes" in text and "@${DIGEST}" in text
    assert "cosign attest" in text and "attest-sbom" in text
    assert ":latest" not in text


def test_ci_runs_supply_chain_tools_it_lists():
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text()
    tools = (ROOT / "requirements" / "ci-tools.in").read_text()
    for tool, cmd in (("pip-audit", "pip-audit "), ("actionlint-py", "actionlint"), ("shellcheck-py", "shellcheck ")):
        assert tool in tools and cmd in ci, tool
    assert "--require-hashes" in ci
    assert "uv run mypy" in ci


def test_containers_install_only_locked_hashed_dependencies():
    for df in (ROOT / "Dockerfile", ROOT / "deploy" / "fips" / "Dockerfile.fips"):
        text = df.read_text()
        assert "uv export --frozen --no-dev" in text, df
        assert "--require-hashes" in text and "--no-deps" in text, df
        assert "--build-constraints requirements/build-backend.txt" in text, df
        assert "pip wheel" not in text, df
        assert "HEALTHCHECK" in text, df
    main = (ROOT / "Dockerfile").read_text()
    assert "openssh-client" in main and "openssl version" in main
    hashed = (ROOT / "requirements" / "build-backend.txt").read_text()
    assert re.search(r"^hatchling==", hashed, re.M) and "--hash=sha256:" in hashed


def test_deploy_manifests_track_current_version_and_are_pinned():
    compose = (ROOT / "compose.yaml").read_text()
    assert f"pqc-posture-mcp:{VERSION}" in compose and "0.3.0" not in compose
    assert "MCP_FORWARDED_ALLOW_IPS" in compose and "pqc-remote-mcp" in compose
    k8s = list(yaml.safe_load_all((ROOT / "deploy" / "kubernetes" / "pqc-mcp.yaml").read_text()))
    container = k8s[0]["spec"]["template"]["spec"]["containers"][0]
    assert container["image"].startswith(f"ghcr.io/davejroy/pqc-posture-mcp:v{VERSION}@sha256:")
    for probe in ("livenessProbe", "readinessProbe", "startupProbe"):
        assert probe in container
    dns = [r for r in k8s[1]["spec"]["egress"] if any(p.get("port") == 53 for p in r.get("ports", []))]
    assert dns and all(r.get("to") for r in dns), "DNS egress must be restricted to cluster DNS"


def test_sonar_version_and_coverage():
    props = (ROOT / "sonar-project.properties").read_text()
    assert f"sonar.projectVersion={VERSION}" in props
    assert "sonar.python.coverage.reportPaths=coverage.xml" in props


def test_dependency_floors():
    deps = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["dependencies"]
    crypto = next(d for d in deps if d.startswith("cryptography"))
    assert ">=44.0.1" in crypto  # CVE-2024-26130 (fixed 42.0.4), CVE-2024-12797 (fixed 44.0.1)


def test_installers_pin_uv_bootstrap_and_https_only():
    sh = (ROOT / "installers" / "install.sh").read_text()
    ps = (ROOT / "installers" / "install.ps1").read_text()
    assert re.search(r'^UV_BOOTSTRAP_SHA512="[0-9a-f]{128}"$', sh, re.M)
    assert re.search(r"^\$UvBootstrapSha512 = '[0-9a-f]{128}'$", ps, re.M)
    assert "astral.sh/uv/install" not in sh + ps
    assert "--proto-redir '=https'" in sh and "--https-only" in sh
    assert "Trust:" in sh and "Trust:" in ps


def test_ghcr_push_step_passes_its_tag_as_an_action_input():
    """tags must sit under `with:`; under `env:` build-push-action pushes with no tag and the job fails."""
    push = next(s for s in _wf("release.yml")["jobs"]["docker"]["steps"] if s.get("id") == "push")
    assert push["with"]["tags"] == "ghcr.io/${{ github.repository }}:${{ github.ref_name }}"
    assert "tags" not in push.get("env", {})


def test_publish_jobs_wait_on_an_approval_environment():
    jobs = _wf("release.yml")["jobs"]
    assert jobs["pypi"].get("environment") == "pypi"
    assert jobs["docker"].get("environment") == "ghcr"


def test_one_uv_version_everywhere():
    """Dockerfiles, both installers and every setup-uv step use the same uv release."""
    versions = set()
    for f in ("Dockerfile", "deploy/fips/Dockerfile.fips"):
        versions |= set(re.findall(r"ghcr\.io/astral-sh/uv:([0-9.]+)@sha256:[0-9a-f]{64}", (ROOT / f).read_text()))
    versions |= set(re.findall(r'^UV_BOOTSTRAP_VERSION="([0-9.]+)"$', (ROOT / "installers/install.sh").read_text(), re.M))
    versions |= set(re.findall(r"^\$UvBootstrapVersion = '([0-9.]+)'$", (ROOT / "installers/install.ps1").read_text(), re.M))
    for wf in ("ci.yml", "release.yml"):
        for job in _wf(wf)["jobs"].values():
            for step in job.get("steps", []):
                if str(step.get("uses", "")).startswith("astral-sh/setup-uv@"):
                    versions.add(str((step.get("with") or {}).get("version")))
    assert len(versions) == 1, versions


def test_powershell_installer_keeps_tls12_floor():
    ps = (ROOT / "installers" / "install.ps1").read_text()
    assert "SecurityProtocol = [Net.SecurityProtocolType]::Tls13" not in ps  # 1.3 alone breaks Windows 10
    assert "[Net.SecurityProtocolType]::Tls12" in ps and "-SslProtocol $TlsProtocols" in ps
    assert "Invoke-WebRequest" not in ps.replace("Invoke-WebRequest -UseBasicParsing -Uri $Uri", "")


def test_release_signing_requires_cosign():
    sh = (ROOT / "scripts" / "release_sign_publish.sh").read_text()
    assert 'command -v cosign >/dev/null || die' in sh
    assert "skipping Sigstore check" not in sh


def test_compose_trusts_one_proxy_address_not_a_network():
    compose = (ROOT / "compose.yaml").read_text()
    env = (ROOT / ".env.example").read_text()
    assert "PROXY_SUBNET" not in compose + env
    assert compose.count("MCP_FORWARDED_ALLOW_IPS: ${PROXY_TRUSTED_IP:-127.0.0.1}") == 3
    value = re.search(r"^PROXY_TRUSTED_IP=(\S+)$", env, re.M)
    assert value and "/" not in value.group(1)


def test_tests_never_touch_the_real_cbom_store(tmp_path_factory):
    """conftest points PQC_DATA_DIR at a per-test temp dir, so stored scans on the
    maintainer's machine cannot change tool results (test_cnsa_platform scored 80, not 100)."""
    from pqc_posture_mcp import store

    data = Path(os.environ["PQC_DATA_DIR"])
    assert data.is_relative_to(tmp_path_factory.getbasetemp())
    assert store.default_dir() == data
