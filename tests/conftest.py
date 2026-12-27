# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Shared fixtures.

Live TLS tests need a Python linked to OpenSSL 3.5+ (for ML-KEM groups):
set PQC_TEST_PYTHON=/path/to/python3.15 or have `python3.15` on PATH.
Go tests (Go 1.26+ crypto/tls defaults, including SecP384r1MLKEM1024) run when `go` is installed.
A pure-Python fake SSH server covers every SSH grade, so OpenSSH is optional.
"""

from __future__ import annotations

import ipaddress
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

HERE = Path(__file__).parent

# Prevent corporate/local HTTP proxies from hijacking loopback 127.0.0.1 test servers
for _proxy_var in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"):
    os.environ.pop(_proxy_var, None)
os.environ["NO_PROXY"] = "127.0.0.1,localhost,::1"
os.environ["no_proxy"] = "127.0.0.1,localhost,::1"
# Fake servers listen on ephemeral ports: lift the default probe port allowlist for the suite.
# Tests of the allowlist itself set PQC_ALLOWED_PORTS explicitly (monkeypatch).
os.environ.setdefault("PQC_ALLOWED_PORTS", "*")


@pytest.fixture(autouse=True)
def _reset_probe_budget():
    """Each test starts with a fresh per-process probe budget."""
    from pqc_posture_mcp.scope import PROBE_BUDGET
    from pqc_posture_mcp.tls_handshake import clear_capability_cache
    PROBE_BUDGET.reset()
    clear_capability_cache()
    yield


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _wait_port(port: int, timeout: float = 15.0) -> bool:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return True
        except OSError:
            time.sleep(0.1)
    return False


def _openssl35_python() -> str | None:
    cands = [os.environ.get("PQC_TEST_PYTHON"), shutil.which("python3.15"), sys.executable]
    probe = "import ssl,sys; sys.exit(0 if ssl.OPENSSL_VERSION_INFO >= (3,5) and hasattr(ssl.SSLContext,'set_groups') else 1)"
    for c in cands:
        if not c:
            continue
        try:
            if subprocess.run([c, "-c", probe], check=False, capture_output=True, timeout=10).returncode == 0:
                return c
        except (OSError, subprocess.TimeoutExpired):
            continue
    return None


def _openssl35_cli() -> str | None:
    openssl = shutil.which("openssl")
    if not openssl:
        return None
    try:
        out = subprocess.run([openssl, "version"], capture_output=True, text=True, timeout=5, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    parts = (out.stdout or "").split()
    if len(parts) < 2:
        return None
    nums = []
    for p in parts[1].split("-")[0].split("."):
        try:
            nums.append(int(p))
        except ValueError:
            break
    if len(nums) >= 2 and (nums[0] > 3 or (nums[0] == 3 and nums[1] >= 5)):
        return openssl
    return None


@pytest.fixture(autouse=True)
def _isolated_data_dir(tmp_path_factory, monkeypatch):
    """Keep every test off the real CBOM store (~/.local/share/pqc-posture-mcp or $PQC_DATA_DIR).
    Tools such as pqc_score_readiness merge stored scans by default, so a maintainer's own data would
    change results (a score of 80 instead of 100). Tests that need a store set PQC_DATA_DIR themselves."""
    monkeypatch.setenv("PQC_DATA_DIR", str(tmp_path_factory.mktemp("pqc-data", numbered=True) / "store"))


@pytest.fixture(scope="session", autouse=True)
def _handshake_python():
    """Grades S and H1024 need a completed handshake. Point the probe at the OpenSSL 3.5 Python
    the live tests use, when the test runner itself is not linked to OpenSSL 3.5+."""
    py = _openssl35_python()
    old = os.environ.get("PQC_HANDSHAKE_PYTHON")
    if py and py != sys.executable and os.path.isabs(py) and not old:
        os.environ["PQC_HANDSHAKE_PYTHON"] = py
    yield
    if old is None:
        os.environ.pop("PQC_HANDSHAKE_PYTHON", None)


@pytest.fixture(scope="session")
def test_cert(tmp_path_factory):
    """Throwaway ECDSA P-384 cert + key generated per test run (no key material in the repo)."""
    import datetime as dt

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    d = tmp_path_factory.mktemp("cert")
    key = ec.generate_private_key(ec.SECP384R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "pqc-test.local")])
    now = dt.datetime.now(dt.UTC)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(minutes=5))
            .not_valid_after(now + dt.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("pqc-test.local"),
                                                        x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False)
            .sign(key, hashes.SHA384()))
    (d / "cert.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (d / "key.pem").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                  serialization.NoEncryption()))
    return str(d / "cert.pem"), str(d / "key.pem")


@pytest.fixture(scope="session")
def tls_servers(test_cert):
    """{label: port} for OpenSSL 3.5+ servers with known group sets."""
    py = _openssl35_python()
    openssl = None if py else _openssl35_cli()
    if not py and not openssl:
        pytest.skip("no Python 3.15+ or OpenSSL 3.5+ CLI available (set PQC_TEST_PYTHON)")
    specs = {
        "S": "MLKEM1024:SecP384r1MLKEM1024",
        "H1024": "SecP384r1MLKEM1024",
        "H768": "X25519MLKEM768:x25519",
        "C": "x25519:secp384r1",
    }
    procs, ports = [], {}
    cert, key = test_cert

    def launch(port: int, groups: str) -> subprocess.Popen:
        if py:
            return subprocess.Popen([py, str(HERE / "tls_test_server.py"), str(port), groups, cert, key],
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return subprocess.Popen(
            [openssl, "s_server", "-accept", f"127.0.0.1:{port}", "-cert", cert, "-key", key,
             "-tls1_3", "-groups", groups, "-quiet"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL,
        )

    try:
        # Start servers one at a time and wait for each to bind before picking
        # the next port. free_port() releases its socket, so picking every port
        # up front can hand two servers the same port; the loser exits, and its
        # label then probes the winner (seen in CI: H1024 graded as S).
        for label, groups in specs.items():
            for _attempt in range(5):
                port = free_port()
                p = launch(port, groups)
                procs.append(p)
                if _wait_port(port):
                    # A connect can reach another process that took the port first, before
                    # this server hits its bind error. Give a loser time to exit.
                    time.sleep(0.2)
                    if p.poll() is None:
                        ports[label] = port
                        break
                p.terminate()
                try:
                    p.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    p.kill()
            else:
                pytest.fail(f"test TLS server {label} did not start")
        yield ports
    finally:
        for p in procs:
            p.terminate()


@pytest.fixture(scope="session")
def go_server(tmp_path_factory, test_cert):
    go = shutil.which("go")
    if not go:
        pytest.skip("go not installed")
    out = tmp_path_factory.mktemp("go") / "gosrv"
    build = subprocess.run([go, "build", "-o", str(out), "."], check=False, cwd=HERE / "go_tls_server",
                           capture_output=True, env={**os.environ, "GOTOOLCHAIN": "local"})
    if build.returncode != 0:
        pytest.skip("go build failed")
    port = free_port()
    p = subprocess.Popen([str(out), str(port), *test_cert],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        assert _wait_port(port)
        yield port
    finally:
        p.terminate()


def _name_list(names: list[str]) -> bytes:
    raw = ",".join(names).encode()
    return struct.pack("!I", len(raw)) + raw


def kexinit_packet(kex: list[str], hostkeys: list[str], ciphers: list[str],
                   languages: list[str] | None = None) -> bytes:
    langs = languages or []
    payload = bytes([20]) + os.urandom(16)
    for lst in (kex, hostkeys, ciphers, ciphers, ["hmac-sha2-512"], ["hmac-sha2-512"],
                ["none"], ["none"], langs, langs):
        payload += _name_list(lst)
    payload += b"\x00" + b"\x00\x00\x00\x00"
    pad = 8 - ((len(payload) + 5) % 8)
    pad = pad + 8 if pad < 4 else pad
    body = bytes([pad]) + payload + b"\x00" * pad
    return struct.pack("!I", len(body)) + body


@pytest.fixture
def fake_ssh():
    """Factory: start a fake SSH server advertising the given KEX names; returns its port."""
    servers = []

    def start(kex: list[str], hostkeys: list[str] | None = None, ciphers: list[str] | None = None,
              banner: bytes = b"SSH-2.0-FakeSSH_1.0\r\n") -> int:
        srv = socket.create_server(("127.0.0.1", 0))
        port = srv.getsockname()[1]
        pkt = kexinit_packet(kex, hostkeys or ["ssh-ed25519"], ciphers or ["aes256-gcm@openssh.com"])

        def loop():
            while True:
                try:
                    c, _ = srv.accept()
                except OSError:
                    return
                with c:
                    try:
                        c.sendall(banner)
                        c.recv(64)
                        c.sendall(pkt)
                        time.sleep(0.05)
                    except OSError:
                        pass

        threading.Thread(target=loop, daemon=True).start()
        servers.append(srv)
        return port

    yield start
    for s in servers:
        s.close()


@pytest.fixture
def ssh_negotiated(monkeypatch):
    """Stand in for PQC_SSH_NEGOTIATE=1 with a capable ssh client: the strongest advertised PQ KEX
    completes. Fake KEXINIT servers cannot finish a real key exchange, and an unverified PQ
    advertisement is not graded (grade FAIL), so grade-path tests opt in to negotiation here."""
    from pqc_posture_mcp import ssh_probe

    def fake(host, port, kex, deadline):
        pq = ssh_probe.advertised_pq_kex(kex)
        return (pq[0], "negotiated") if pq else (None, "advertised_unverified")

    monkeypatch.setattr(ssh_probe, "_try_negotiate", fake)
    return fake


@pytest.fixture
def store(tmp_path):
    from pqc_posture_mcp.store import Store
    return Store(tmp_path / "pqc")


# --- Outcome log for CI's skip audit (scripts/check_skips.py) -----------------
# Schema v1 records each collected node as not executed until a call-phase report arrives.

_OUTCOMES: dict[str, dict[str, object]] = {}
_DESELECTED_IDS: set[str] = set()
_MODULE_SKIP_IDS: set[str] = set()


def pytest_addoption(parser):
    parser.addoption("--outcome-log", default=None,
                     help="write test execution outcomes as JSON for scripts/check_skips.py")
    parser.addoption("--outcome-job-id", default="local",
                     help="stable CI job identity included in the outcome log")
    parser.addoption("--collection-manifest", default=None,
                     help="write run-bound collection evidence JSON")
    parser.addoption("--collection-run-id", default=None)
    parser.addoption("--collection-run-attempt", default=None)
    parser.addoption("--collection-workflow-ref", default=None)
    parser.addoption("--collection-event-sha", default=None)
    parser.addoption("--collection-head-sha", default=None)
    parser.addoption("--collection-inventory-sha512", default=None)


def _skip_reason(report) -> str:
    if isinstance(report.longrepr, tuple) and len(report.longrepr) == 3:
        return str(report.longrepr[2]).removeprefix("Skipped: ")
    return ""


def pytest_collection_finish(session):
    # Collection alone does not mean the test body ran. Missing call reports stay false.
    for item in session.items:
        _OUTCOMES.setdefault(item.nodeid, {"ran": False, "reason": "no call-phase execution"})


def pytest_runtest_logreport(report):
    if report.when == "setup" and (report.skipped or report.failed):
        # Includes xfail(run=False), which carries wasxfail but never reaches the call phase.
        reason = _skip_reason(report) if report.skipped else "setup failed before call phase"
        _OUTCOMES[report.nodeid] = {"ran": False, "reason": reason}
    elif report.when == "call":
        # A call-phase xfail ran its body. A runtime skip did not complete the test.
        skipped = report.skipped and not hasattr(report, "wasxfail")
        _OUTCOMES[report.nodeid] = {"ran": not skipped, "reason": _skip_reason(report) if skipped else ""}


def pytest_deselected(items):
    _DESELECTED_IDS.update(item.nodeid for item in items)


def pytest_collectreport(report):
    # Module-level skips have no item reports, so retain the module ID as the audit unit.
    if report.skipped and report.nodeid and "::" not in report.nodeid:
        _MODULE_SKIP_IDS.add(report.nodeid)
        _OUTCOMES.setdefault(report.nodeid, {"ran": False, "reason": _skip_reason(report)})


def pytest_sessionfinish(session):
    path = session.config.getoption("--outcome-log")
    if path:
        payload = {
            "schema_version": 1,
            "job_id": session.config.getoption("--outcome-job-id"),
            "outcomes": _OUTCOMES,
        }
        Path(path).write_text(json.dumps(payload, indent=0, sort_keys=True), encoding="utf-8")

    manifest_path = session.config.getoption("--collection-manifest")
    if manifest_path:
        import re

        options = {
            "run_id": session.config.getoption("--collection-run-id"),
            "run_attempt": session.config.getoption("--collection-run-attempt"),
            "workflow_ref": session.config.getoption("--collection-workflow-ref"),
            "event_sha": session.config.getoption("--collection-event-sha"),
            "head_sha": session.config.getoption("--collection-head-sha"),
            "inventory_sha512": session.config.getoption("--collection-inventory-sha512"),
        }
        missing = [key for key, value in options.items() if not value]
        try:
            if missing:
                raise ValueError(f"missing collection metadata: {sorted(missing)}")
            attempt = int(options["run_attempt"])
            if attempt < 1:
                raise ValueError("run_attempt must be positive")
            for key in ("event_sha", "head_sha"):
                if not re.fullmatch(r"[0-9a-f]{40}", options[key]):
                    raise ValueError(f"{key} must be a lowercase 40-character commit SHA")
            if not re.fullmatch(r"[0-9a-f]{128}", options["inventory_sha512"]):
                raise ValueError("inventory_sha512 must be a lowercase 128-character digest")
            collected = sorted(item.nodeid for item in session.items)
            module_skips = sorted(_MODULE_SKIP_IDS)
            outcome_ids = set(collected) | set(module_skips)
            outcomes = {
                nodeid: _OUTCOMES.get(nodeid, {"ran": False, "reason": "no call-phase execution"})
                for nodeid in sorted(outcome_ids)
            }
            manifest = {
                "schema_version": 1,
                **options,
                "run_attempt": attempt,
                "job_id": session.config.getoption("--outcome-job-id"),
                "collected_test_ids": collected,
                "module_skip_ids": module_skips,
                "deselected_test_ids": sorted(_DESELECTED_IDS),
                "outcomes": outcomes,
            }
            Path(manifest_path).write_text(json.dumps(manifest, indent=0, sort_keys=True), encoding="utf-8")
        except (OSError, TypeError, ValueError) as exc:
            print(f"collection manifest error: {exc}", file=sys.stderr)
            session.exitstatus = pytest.ExitCode.USAGE_ERROR
