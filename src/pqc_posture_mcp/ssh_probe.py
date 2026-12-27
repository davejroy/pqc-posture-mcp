# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""SSH algorithm probe (pure Python advertisement + optional negotiated KEX).

Reads the server's identification string and its SSH_MSG_KEXINIT packet, which
every SSH-2 server sends in clear text before any authentication (RFC 4253
Sec. 7.1). Advertised names are sanitized and recorded as
`advertised_unverified`. Grade S is awarded only when a key exchange actually
completed: the probe relays ssh over a unix socket (SO_PEERCRED, no TCP
listen) and requires the client's own unencrypted SSH_MSG_NEWKEYS (msg 21)
after the server's KEX reply. Each direction stops being parsed at its own
NEWKEYS so post-NEWKEYS ciphertext is passed through opaquely.
OpenSSH sends NEWKEYS only after the host-key signature verifies. The
negotiated name is the RFC 4253 intersection of the two KEXINITs, not ssh
stderr (which interleaves unescaped server strings). Negotiation is off unless
PQC_SSH_NEGOTIATE=1. Off Linux (no SO_PEERCRED) every SSH probe stays
advertised_unverified.
"""

from __future__ import annotations

import os
import re
import select
import shlex
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

from pqc_posture_mcp.deadline import Deadline, DeadlineExceeded
from pqc_posture_mcp.untrusted import partition_alg_list, sanitize_text, wrap_untrusted

CLIENT_ID = b"SSH-2.0-pqc_probe_1.0\r\n"

KEX_GRADES = [
    ("mlkem1024-sha384", "S"),
    ("mlkem1024nistp384-sha384", "H1024"),
    ("mlkem768x25519-sha256", "H768"),
    ("mlkem768nistp256-sha256", "H768"),
    ("sntrup761x25519-sha512", "HX"),
    ("sntrup761x25519-sha512@openssh.com", "HX"),
]
GRADE_RANK = {"S": 0, "H1024": 1, "H768": 2, "HX": 3, "C": 4, "FAIL": 5, "UNVERIFIED": 5}

# Weak SSH algorithms (RFC 9142 / RFC 8758 / RFC 8332 deprecations, NIST SP 800-131A).
WEAK_KEX = {
    "diffie-hellman-group1-sha1": "1024-bit MODP group with SHA-1 (RFC 9142: MUST NOT)",
    "diffie-hellman-group14-sha1": "SHA-1 key exchange hash (RFC 9142: SHOULD NOT)",
    "diffie-hellman-group-exchange-sha1": "SHA-1 key exchange hash (RFC 9142: MUST NOT)",
    "gss-group1-sha1-": "GSS-API 1024-bit MODP with SHA-1",
    "gss-group14-sha1-": "GSS-API SHA-1 key exchange",
    "gss-gex-sha1-": "GSS-API SHA-1 group exchange",
    "rsa1024-sha1": "RSA-1024 key transport with SHA-1",
}
WEAK_CIPHERS = {
    "3des-cbc": "64-bit block 3DES (Sweet32)", "blowfish-cbc": "64-bit block Blowfish",
    "cast128-cbc": "64-bit block CAST-128", "des-cbc": "single DES", "idea-cbc": "64-bit block IDEA",
    "arcfour": "RC4 (RFC 8758: MUST NOT)", "arcfour128": "RC4 (RFC 8758: MUST NOT)",
    "arcfour256": "RC4 (RFC 8758: MUST NOT)", "none": "no encryption",
    "aes128-cbc": "CBC mode (Plaintext-recovery attacks; prefer GCM/CTR+EtM)",
    "aes192-cbc": "CBC mode (prefer GCM/CTR+EtM)", "aes256-cbc": "CBC mode (prefer GCM/CTR+EtM)",
}
WEAK_MACS = {
    "hmac-md5": "MD5 MAC", "hmac-md5-96": "MD5 MAC (truncated)", "hmac-md5-etm@openssh.com": "MD5 MAC",
    "hmac-md5-96-etm@openssh.com": "MD5 MAC (truncated)", "hmac-sha1": "SHA-1 MAC",
    "hmac-sha1-96": "SHA-1 MAC (truncated)", "hmac-sha1-etm@openssh.com": "SHA-1 MAC",
    "hmac-sha1-96-etm@openssh.com": "SHA-1 MAC (truncated)", "hmac-ripemd160": "RIPEMD-160 MAC",
    "hmac-ripemd160@openssh.com": "RIPEMD-160 MAC", "umac-64@openssh.com": "64-bit MAC tag",
    "umac-64-etm@openssh.com": "64-bit MAC tag", "none": "no integrity protection",
}
WEAK_HOSTKEYS = {
    "ssh-rsa": "RSA with SHA-1 signatures (RFC 8332; disabled by default since OpenSSH 8.8)",
    "ssh-rsa-cert-v01@openssh.com": "RSA certificate with SHA-1 signatures",
    "ssh-dss": "DSA-1024 (removed in OpenSSH 10)", "ssh-dss-cert-v01@openssh.com": "DSA-1024 certificate",
}

PQ_HOSTKEY_PREFIXES = ("ssh-mldsa", "mldsa")
_ALG_TOKEN = re.compile(r"^[A-Za-z0-9@._+-]+$")
_DEFAULT_NEGOTIATE_TIMEOUT = 5.0
SSH_MSG_KEXINIT = 20
SSH_MSG_NEWKEYS = 21
SSH_KEX_MSG_MIN, SSH_KEX_MSG_MAX = 30, 49


class SshProbeError(Exception):
    pass


@dataclass
class SshProbeResult:
    host: str
    port: int
    server_id: str
    grade: str
    advertised_grade: str
    kex_verification: str
    pq_kex: list[str]
    kex_algorithms: list[str]
    host_key_algorithms: list[str]
    ciphers_s2c: list[str]
    macs_s2c: list[str]
    pq_host_keys: list[str]
    aes256_gcm: bool
    notes: list[str] = field(default_factory=list)
    negotiated_kex: str | None = None
    unrecognized_names: str | None = None
    elapsed_ms: int = 0
    unknown_by_list: dict[str, list[str]] = field(default_factory=dict)
    # verified: grade from a completed key exchange; upper_bound: only classical KEX is advertised, so
    # the server cannot negotiate PQ (RFC 4253 picks from its own list); unverified: PQ is advertised
    # but no key exchange completed, so no PQ grade is awarded (advertisement is never a grade).
    grade_status: str = "verified"
    errors: list[str] = field(default_factory=list)
    findings: list[dict] = field(default_factory=list)


def _recv_exact(sock: socket.socket, n: int, deadline: Deadline) -> bytes:
    buf = b""
    while len(buf) < n:
        sock.settimeout(deadline.remaining())
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise SshProbeError("connection closed before KEXINIT")
        buf += chunk
    return buf


def _read_line(sock: socket.socket, deadline: Deadline, limit: int = 255) -> bytes:
    buf = b""
    while not buf.endswith(b"\n"):
        sock.settimeout(deadline.remaining())
        ch = sock.recv(1)
        if not ch:
            raise SshProbeError("connection closed during banner")
        buf += ch
        if len(buf) > limit:
            raise SshProbeError("banner line too long (not SSH?)")
    return buf


def _raw_namelist(raw: bytes) -> list[str]:
    return [p for p in raw.decode("ascii", "replace").split(",") if p]


def parse_kexinit(payload: bytes) -> dict[str, tuple[list[str], list[str]]]:
    if not payload or payload[0] != SSH_MSG_KEXINIT:
        raise SshProbeError("first packet is not SSH_MSG_KEXINIT")
    p = 17
    names = [
        "kex_algorithms", "server_host_key_algorithms",
        "encryption_c2s", "encryption_s2c", "mac_c2s", "mac_s2c",
        "compression_c2s", "compression_s2c", "languages_c2s", "languages_s2c",
    ]
    out: dict[str, tuple[list[str], list[str]]] = {}
    for n in names:
        if p + 4 > len(payload):
            raise SshProbeError("truncated KEXINIT")
        (ln,) = struct.unpack("!I", payload[p:p + 4])
        p += 4
        if ln > 35_000:
            raise SshProbeError("implausible KEXINIT name-list")
        raw = payload[p:p + ln]
        if len(raw) != ln:
            raise SshProbeError("truncated KEXINIT name-list")
        known, unknown = partition_alg_list(_raw_namelist(raw), cap=None)
        out[n] = (known, unknown)
        p += ln
    return out


def kexinit_kex_names(payload: bytes) -> list[str]:
    """Raw kex name-list from a KEXINIT payload; empty if the packet is not KEXINIT."""
    try:
        lists = parse_kexinit(payload)
    except SshProbeError:
        return []
    known, unknown = lists["kex_algorithms"]
    return known + unknown


def _is_kex_ext(name: str) -> bool:
    return name.startswith("ext-info-") or name.startswith("kex-strict-")


def advertised_pq_kex(kex: list[str]) -> list[str]:
    """Every advertised PQ KEX, strongest first — not only the first name."""
    return [name for name, _ in KEX_GRADES if name in kex]


def negotiated_from_kexinits(client_names: list[str] | None, server_names: list[str] | None,
                             allowed: list[str] | None = None) -> str | None:
    """RFC 4253: first client name also on the server (skip ext-info / kex-strict)."""
    if not client_names or not server_names:
        return None
    allow = set(allowed) if allowed else None
    server_ok = {n for n in server_names if _ALG_TOKEN.fullmatch(n) and not _is_kex_ext(n)}
    for n in client_names:
        if _is_kex_ext(n) or not _ALG_TOKEN.fullmatch(n) or n not in server_ok:
            continue
        if allow is not None and n not in allow:
            continue
        return n
    return None


def grade_kex(kex: list[str]) -> tuple[str, list[str]]:
    pq = [name for name, _ in KEX_GRADES if name in kex]
    best = "C"
    for name, grade in KEX_GRADES:
        if name in kex and GRADE_RANK[grade] < GRADE_RANK[best]:
            best = grade
    return best, pq


def _grade_from_names(kex: list[str], *, negotiated: str | None) -> tuple[str, str]:
    """Return (grade, advertised_grade). Only a completed key exchange earns a PQ grade.

    Without negotiation the KEXINIT is a claim: a server can list mlkem names it cannot complete.
    If it lists only classical KEX the grade is C (the server picks from its own list, so it cannot
    do better); if it lists PQ KEX the grade is UNVERIFIED (no verdict, ranked like FAIL) and
    `advertised_grade` carries the claim, matching TLS where an advertised-only group is never credited.
    """
    advertised, pq = grade_kex(kex)
    if negotiated:
        neg_grade, _ = grade_kex([negotiated])
        return neg_grade, advertised
    if pq:
        return "UNVERIFIED", advertised
    return advertised, advertised


def grade_status_for(kex: list[str], *, negotiated: str | None) -> str:
    if negotiated:
        return "verified"
    return "unverified" if advertised_pq_kex(kex) else "upper_bound"


def weak_algorithm_findings(kex: list[str], hostkeys: list[str], ciphers: list[str],
                            macs: list[str]) -> list[dict]:
    """Findings for deprecated/weak SSH algorithms the server still offers (names from fixed tables)."""
    out: list[dict] = []

    def add(rule: str, sev: str, what: str, name: str, why: str, fix: str) -> None:
        if not _ALG_TOKEN.fullmatch(name) or len(name) > 64:
            return
        out.append({"severity": sev, "rule": rule, "algorithm": name,
                    "message": f"{what} {name} is offered: {why}.", "fix": fix})

    for n in dict.fromkeys(kex):
        why = WEAK_KEX.get(n) or next((v for k, v in WEAK_KEX.items() if k.endswith("-") and n.startswith(k)), None)
        if why:
            add("SSH-WEAK-KEX", "high", "Key exchange", n, why, "Remove it from KexAlgorithms.")
    for n in dict.fromkeys(ciphers):
        why = WEAK_CIPHERS.get(n) or ("CBC mode (legacy alias)" if n.startswith("rijndael-cbc") else None)
        if why:
            sev = "medium" if "-cbc" in n and n.startswith(("aes", "rijndael")) else "high"
            add("SSH-WEAK-CIPHER", sev, "Cipher", n, why,
                "Remove it from Ciphers; keep aes256-gcm@openssh.com / aes256-ctr.")
    for n in dict.fromkeys(macs):
        if n in WEAK_MACS:
            add("SSH-WEAK-MAC", "high" if "md5" in n or n == "none" else "medium", "MAC", n, WEAK_MACS[n],
                "Remove it from MACs; keep hmac-sha2-512-etm@openssh.com / hmac-sha2-256-etm@openssh.com.")
    for n in dict.fromkeys(hostkeys):
        if n in WEAK_HOSTKEYS:
            add("SSH-WEAK-HOSTKEY", "medium", "Host key algorithm", n, WEAK_HOSTKEYS[n],
                "Remove it from HostKeyAlgorithms; use rsa-sha2-512, ecdsa-sha2-nistp384 or ssh-ed25519.")
    return out


def negotiate_status(_log_text: str, _want: str = "") -> str:
    """Deprecated: ssh stderr interleaves unescaped server strings. Always unverified."""
    return "advertised_unverified"


def _ssh_ident(buf: bytearray) -> tuple[bytes | None, int]:
    """One identification or pre-banner line. (banner, consumed); consumed -1 if invalid."""
    if b"\n" not in buf:
        return None, -1 if len(buf) > 255 else 0
    line, rest = buf.split(b"\n", 1)
    n = len(buf) - len(rest)
    raw = bytes(line[:-1] if line.endswith(b"\r") else line)
    if raw.startswith(b"SSH-"):
        return raw, n
    return b"", n


def _ssh_bin_packet(buf: bytearray) -> tuple[bytes | None, int]:
    """RFC 4253 binary packet payload. consumed -1 if the length/padding is illegal."""
    if len(buf) < 5:
        return None, 0
    plen = struct.unpack("!I", buf[:4])[0]
    if plen < 1 or plen > 256 * 1024:
        return None, -1
    total = 4 + plen
    if len(buf) < total:
        return None, 0
    pad = buf[4]
    if pad < 4 or 1 + pad > plen:
        return None, -1
    return bytes(buf[5:total - pad]), total


class WireProof:
    """Parse both directions of an unencrypted SSH handshake on a relay.

    Completes only when the client sends SSH_MSG_NEWKEYS (21) after the server
    has sent a KEX reply (msg 30–49). The negotiated name is the RFC 4253
    intersection of the two KEXINITs, restricted to `allowed`.
    """

    def __init__(self, allowed: list[str]) -> None:
        self.allowed = list(allowed)
        self.client_kex: list[str] | None = None
        self.server_kex: list[str] | None = None
        self.server_kex_reply = False
        self.client_newkeys = False
        self.broken = False
        self._cbuf = bytearray()
        self._sbuf = bytearray()
        self._cbanner = False
        self._sbanner = False
        self._c_done = False
        self._s_done = False

    def feed_client(self, data: bytes) -> None:
        self._feed(data, client=True)

    def feed_server(self, data: bytes) -> None:
        self._feed(data, client=False)

    @property
    def complete(self) -> bool:
        return (
            not self.broken
            and self.client_newkeys
            and self.server_kex_reply
            and self.negotiated is not None
        )

    @property
    def negotiated(self) -> str | None:
        return negotiated_from_kexinits(self.client_kex, self.server_kex, self.allowed)

    def _feed(self, data: bytes, *, client: bool) -> None:
        if self.broken or not data:
            return
        if (client and self._c_done) or ((not client) and self._s_done):
            return
        buf = self._cbuf if client else self._sbuf
        buf.extend(data)
        banner_done = self._cbanner if client else self._sbanner
        while not banner_done:
            ident, n = _ssh_ident(buf)
            if n < 0:
                self.broken = True
                return
            if n == 0:
                return
            del buf[:n]
            if ident:
                if client:
                    self._cbanner = True
                else:
                    self._sbanner = True
                banner_done = True
        while True:
            payload, n = _ssh_bin_packet(buf)
            if n < 0:
                self.broken = True
                return
            if payload is None:
                return
            del buf[:n]
            if not payload:
                continue
            msg = payload[0]
            if msg == SSH_MSG_KEXINIT:
                names = kexinit_kex_names(payload)
                if client:
                    self.client_kex = names
                else:
                    self.server_kex = names
            elif (not client) and SSH_KEX_MSG_MIN <= msg <= SSH_KEX_MSG_MAX:
                self.server_kex_reply = True
            if msg == SSH_MSG_NEWKEYS:
                if client:
                    if not self.server_kex_reply:
                        continue
                    self.client_newkeys = True
                    self._c_done = True
                else:
                    self._s_done = True
                buf.clear()
                return


_SPLICE_SRC = r"""
import os, select, socket, sys
path = sys.argv[1]
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(15)
s.connect(path)
net = s.fileno()
for fd in (0, 1, net):
    try:
        os.set_blocking(fd, False)
    except OSError:
        pass
fds = [0, net]
while fds:
    r, _, _ = select.select(fds, [], [], 15)
    if not r:
        break
    for fd in r:
        try:
            data = os.read(fd, 65536)
        except OSError:
            data = b""
        if not data:
            fds = [x for x in fds if x != fd]
            continue
        dest = net if fd == 0 else 1
        try:
            os.write(dest, data)
        except OSError:
            sys.exit(0)
"""


def _ssh_negotiate_enabled() -> bool:
    return os.environ.get("PQC_SSH_NEGOTIATE", "0").strip().lower() in {"1", "true", "yes", "on"}


def _ssh_supported_kex(ssh: str) -> set[str] | None:
    """Names this ssh client can offer (`ssh -Q kex`). None = unknown, try advertised."""
    try:
        proc = subprocess.run(
            [ssh, "-Q", "kex"], capture_output=True, text=True, timeout=2, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    names = {ln.strip() for ln in (proc.stdout or "").splitlines() if ln.strip()}
    return names or None


_SO_PEERPIDFD = getattr(socket, "SO_PEERPIDFD", 77)  # Linux SO_PEERPIDFD; 76 is SO_PASSPIDFD


def _ssh_negotiate_supported() -> bool:
    """Unix-socket peer auth is Linux SO_PEERCRED; anywhere else fail safe."""
    return sys.platform == "linux"


def _peer_cred(sock: socket.socket) -> tuple[int | None, int | None]:
    try:
        raw = sock.getsockopt(socket.SOL_SOCKET, getattr(socket, "SO_PEERCRED", 17), 12)
        pid, uid, _gid = struct.unpack("3i", raw)
    except (OSError, struct.error, ValueError):
        return None, None
    return (pid if pid > 0 else None), uid


def _peer_pid(sock: socket.socket) -> int | None:
    pid, _uid = _peer_cred(sock)
    return pid


def _pid_from_pidfd(pidfd: int) -> int | None:
    try:
        text = Path(f"/proc/self/fdinfo/{pidfd}").read_text()
    except OSError:
        return None
    for line in text.splitlines():
        if line.lower().startswith("pid:"):
            try:
                return int(line.split(":", 1)[1].strip())
            except ValueError:
                return None
    return None


def _peer_pidfd(sock: socket.socket) -> int | None:
    try:
        fd = sock.getsockopt(socket.SOL_SOCKET, _SO_PEERPIDFD)
    except (OSError, OverflowError, TypeError):
        return None
    return fd if isinstance(fd, int) and fd > 0 else None


def _peer_is_ssh_child(sock: socket.socket, ssh_pid: int) -> bool:
    pid, uid = _peer_cred(sock)
    get_uid = getattr(os, "getuid", None)
    if uid is None or not callable(get_uid) or uid != get_uid():
        return False
    pidfd = _peer_pidfd(sock)
    if pidfd is not None:
        try:
            fd_pid = _pid_from_pidfd(pidfd)
            if fd_pid is not None:
                pid = fd_pid
        finally:
            if pidfd > 2:
                try:
                    os.close(pidfd)
                except OSError:
                    pass
    if pid is None:
        return False
    return _is_descendant(pid, ssh_pid)


def _is_descendant(pid: int, root: int) -> bool:
    seen: set[int] = set()
    cur = pid
    while cur > 0 and cur not in seen:
        if cur == root:
            return True
        seen.add(cur)
        try:
            stat = Path(f"/proc/{cur}/stat").read_text()
            cur = int(stat.rsplit(") ", 1)[1].split()[1])
        except (OSError, IndexError, ValueError):
            return False
    return False


def _negotiate_subprocess_timeout(deadline: Deadline) -> float:
    """Seconds for the ssh child. Default 5s, capped by the remaining deadline.

    A hard 0.8s cap made negotiated unreachable past ~100ms RTT. On timeout we
    fail safe (do not report negotiated).
    """
    raw = os.environ.get("PQC_SSH_NEGOTIATE_TIMEOUT", str(_DEFAULT_NEGOTIATE_TIMEOUT))
    try:
        cap = float(raw)
    except (TypeError, ValueError):
        cap = _DEFAULT_NEGOTIATE_TIMEOUT
    cap = min(max(cap, 0.5), 15.0)
    remain = deadline.remaining()
    if remain <= 0:
        return 0.2
    return min(remain, cap)


def _relay_until(client: socket.socket, backend: socket.socket, proof: WireProof,
                 timeout: float) -> None:
    client.setblocking(False)
    backend.setblocking(False)
    sockets = [client, backend]
    end = time.monotonic() + timeout
    while sockets and not proof.complete and not proof.broken:
        remaining = end - time.monotonic()
        if remaining <= 0:
            break
        r, _, _ = select.select(sockets, [], [], remaining)
        for s in r:
            try:
                chunk = s.recv(65536)
            except OSError:
                return
            if not chunk:
                if s in sockets:
                    sockets.remove(s)
                continue
            peer = backend if s is client else client
            if s is client:
                proof.feed_client(chunk)
            else:
                proof.feed_server(chunk)
            try:
                peer.setblocking(True)
                peer.sendall(chunk)
                peer.setblocking(False)
            except OSError:
                return


def _negotiate_one(ssh: str, host: str, port: int, kex_name: str,
                   timeout: float) -> tuple[str | None, str]:
    """Relay ssh over a unix socket; accept only the ssh child's pid (SO_PEERCRED)."""
    unix_family = getattr(socket, "AF_UNIX", None)
    if not isinstance(unix_family, int):
        return None, "unsupported_platform"
    tmp = tempfile.mkdtemp(prefix="pqc-ssh-relay-")
    path = os.path.join(tmp, "s")
    listen = socket.socket(unix_family, socket.SOCK_STREAM)
    proof = WireProof([kex_name])
    proc: subprocess.Popen[bytes] | None = None
    accepted = backend = None
    try:
        os.chmod(tmp, 0o700)  # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions (strictest owner-only POSIX directory mode)
        listen.bind(path)
        os.chmod(path, 0o600)
        listen.listen(16)
        ident = f"[pqc-probe-{os.getpid()}-{kex_name}]"
        proxy = f"{shlex.quote(sys.executable)} -c {shlex.quote(_SPLICE_SRC)} {shlex.quote(path)}"
        argv = [
            ssh,
            "-F", "/dev/null",
            "-o", "BatchMode=yes",
            "-o", "StrictHostKeyChecking=no",
            "-o", "UserKnownHostsFile=/dev/null",
            "-o", "GlobalKnownHostsFile=/dev/null",
            "-o", f"ProxyCommand={proxy}",
            "-o", "ProxyJump=none",
            "-o", "ControlMaster=no",
            "-o", "ControlPath=none",
            "-o", "ControlPersist=no",
            "-o", "PreferredAuthentications=none",
            "-o", "PubkeyAuthentication=no",
            "-o", "PasswordAuthentication=no",
            "-o", "KbdInteractiveAuthentication=no",
            "-o", f"KexAlgorithms={kex_name}",
            "-o", "UpdateHostKeys=no",
            "-o", "CanonicalizeHostname=no",
            "-o", f"HostKeyAlias={ident}",
            "-o", f"ConnectTimeout={max(int(timeout), 1)}",
            "-o", "RequestTTY=no",
            "pqc-probe@127.0.0.1",
        ]
        proc = subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        end = time.monotonic() + timeout
        while time.monotonic() < end and accepted is None:
            if proc.poll() is not None:
                break
            listen.settimeout(min(0.2, max(end - time.monotonic(), 0.05)))
            try:
                cand, _ = listen.accept()
            except (OSError, TimeoutError, socket.timeout):
                continue
            if not _peer_is_ssh_child(cand, proc.pid):
                try:
                    cand.close()
                except OSError:
                    pass
                continue
            accepted = cand
        if accepted is not None and proc.poll() is None:
            accepted.settimeout(timeout)
            backend = socket.create_connection((host, port), timeout=max(end - time.monotonic(), 0.2))
            _relay_until(accepted, backend, proof, max(end - time.monotonic(), 0.2))
        if proc.poll() is None:
            if proof.complete:
                proc.kill()
                try:
                    proc.wait(timeout=1)
                except subprocess.TimeoutExpired:
                    pass
            else:
                try:
                    proc.wait(timeout=max(end - time.monotonic(), 0.1))
                except subprocess.TimeoutExpired:
                    proc.kill()
                    try:
                        proc.wait(timeout=1)
                    except subprocess.TimeoutExpired:
                        pass
    except (DeadlineExceeded, OSError, TimeoutError):
        if proc is not None and proc.poll() is None:
            proc.kill()
            try:
                proc.wait(timeout=1)
            except subprocess.TimeoutExpired:
                pass
    finally:
        for s in (accepted, backend, listen):
            if s is not None:
                try:
                    s.close()
                except OSError:
                    pass
        shutil.rmtree(tmp, ignore_errors=True)
    if proof.complete:
        return proof.negotiated, "negotiated"
    if proof.negotiated is not None:
        return None, "offered_only"
    return None, "advertised_unverified"


def _try_negotiate(host: str, port: int, kex: list[str], deadline: Deadline) -> tuple[str | None, str]:
    """Ask OpenSSH to complete KEX. Off unless PQC_SSH_NEGOTIATE=1.

    Completion is the client's unencrypted SSH_MSG_NEWKEYS on a unix-socket
    relay after the server's KEX reply — not ssh stderr. Names this ssh cannot
    offer (`ssh -Q kex`) are skipped so an unsupported first name cannot burn
    the deadline.
    """
    if not _ssh_negotiate_enabled() or not _ssh_negotiate_supported():
        return None, "advertised_unverified"
    ssh = shutil.which("ssh")
    if not ssh or deadline.expired() or deadline.remaining() < 0.3:
        return None, "advertised_unverified"
    want = advertised_pq_kex(kex)
    supported = _ssh_supported_kex(ssh)
    if supported is not None:
        want = [n for n in want if n in supported]
    if not want:
        return None, "advertised_unverified"
    best_status = "advertised_unverified"
    for name in want:
        if deadline.expired():
            break
        timeout = _negotiate_subprocess_timeout(deadline)
        _got, status = _negotiate_one(ssh, host, port, name, timeout)
        if status == "negotiated":
            return _got, "negotiated"
        if status == "offered_only":
            best_status = "offered_only"
    return None, best_status


def probe_ssh(host: str, port: int = 22, timeout: float = 5.0) -> SshProbeResult:
    start = time.monotonic()
    deadline = Deadline.after(timeout)
    try:
        with socket.create_connection((host, port), timeout=deadline.remaining()) as sock:
            sock.settimeout(deadline.remaining())
            server_id = b""
            for _ in range(20):
                line = _read_line(sock, deadline)
                if line.startswith(b"SSH-"):
                    server_id = line.strip()
                    break
            if not server_id:
                raise SshProbeError("no SSH identification string")
            sock.sendall(CLIENT_ID)
            (pkt_len,) = struct.unpack("!I", _recv_exact(sock, 4, deadline))
            if pkt_len > 35000 or pkt_len < 5:
                raise SshProbeError("implausible packet length")
            pkt = _recv_exact(sock, pkt_len, deadline)
            pad = pkt[0]
            if pad >= pkt_len:
                raise SshProbeError("implausible padding")
            payload = pkt[1:pkt_len - pad]
    except (DeadlineExceeded, TimeoutError, socket.timeout) as exc:
        raise SshProbeError("timeout") from exc
    except OSError as exc:
        raise SshProbeError(f"cannot connect to {host}:{port}: {exc.strerror or exc}") from exc
    lists = parse_kexinit(payload)
    kex, kex_unknown = lists["kex_algorithms"]
    hostkeys, hk_unknown = lists["server_host_key_algorithms"]
    ciphers, ciph_unknown = lists["encryption_s2c"]
    macs, mac_unknown = lists["mac_s2c"]
    c2s_ciphers = lists["encryption_c2s"][0] + lists["encryption_c2s"][1]
    c2s_macs = lists["mac_c2s"][0] + lists["mac_c2s"][1]
    leftover = kex_unknown + hk_unknown + ciph_unknown + mac_unknown
    unknown_by_list = {
        "kex_algorithms": kex_unknown,
        "host_key_algorithms": hk_unknown,
        "ciphers_s2c": ciph_unknown,
        "macs_s2c": mac_unknown,
    }
    negotiated, verification = _try_negotiate(host, port, kex, deadline)
    grade, advertised_grade = _grade_from_names(kex, negotiated=negotiated)
    status = grade_status_for(kex, negotiated=negotiated)
    _, pq = grade_kex(kex)
    pq_hk = [h for h in hostkeys if h.startswith(PQ_HOSTKEY_PREFIXES)]
    notes: list[str] = []
    errors: list[str] = []
    if verification == "advertised_unverified":
        notes.append("kex names are advertised, unverified; no post-quantum grade is awarded without a "
                     "completed key exchange")
    elif verification == "offered_only":
        notes.append("OpenSSH agreed a KEX name but NEWKEYS/host-key verification did not complete (offered_only)")
    if status == "unverified":
        errors.append(
            f"post-quantum key exchange advertised (would grade {advertised_grade}) but not verified: no key "
            "exchange completed. Set PQC_SSH_NEGOTIATE=1 on a probe host with an OpenSSH client that supports "
            "the advertised KEX (see pqc_check_health), then retry")
    elif status == "upper_bound":
        notes.append("only classical key exchange is advertised; the server cannot negotiate a post-quantum "
                     "KEX it does not list, so C is an upper bound")
    if advertised_grade == "S" and verification != "negotiated":
        notes.append("server advertised mlkem1024-sha384 but it was not negotiated")
    if negotiated and grade_kex([negotiated])[1]:
        classical = [n for n in kex if not _is_kex_ext(n) and n not in dict(KEX_GRADES)]
        if classical:
            notes.append("classical fallback still accepted (" + ", ".join(classical[:6])
                         + "): clients can negotiate a non-PQ key exchange; grade is unchanged")
    findings = weak_algorithm_findings(kex + kex_unknown, hostkeys + hk_unknown,
                                       list(dict.fromkeys(ciphers + ciph_unknown + c2s_ciphers)),
                                       list(dict.fromkeys(macs + mac_unknown + c2s_macs)))
    if findings:
        notes.append(f"{len(findings)} weak or deprecated SSH algorithm(s) offered: see findings")
    if grade == "HX":
        notes.append("sntrup761 hybrid is post-quantum but not a NIST/CNSA algorithm")
    if grade in ("H768", "HX"):
        notes.append("OpenSSH has no ML-KEM-1024 KEX yet: keep SSH inside the IPsec ML-KEM-1024 core (exception E-04)")
    if not pq_hk:
        notes.append("host keys are classical; ML-DSA host keys need OpenSSH 10.6+ (ssh-mldsa44-ed25519)")
    unrecognized = wrap_untrusted(", ".join(leftover), kind="ssh-unrecognized-algs", max_len=400) if leftover else None
    return SshProbeResult(
        host=host, port=port,
        server_id=sanitize_text(server_id.decode("ascii", "replace"), max_len=120),
        grade=grade, advertised_grade=advertised_grade, kex_verification=verification,
        pq_kex=pq, kex_algorithms=kex,
        host_key_algorithms=hostkeys, ciphers_s2c=ciphers,
        macs_s2c=macs, pq_host_keys=pq_hk,
        aes256_gcm="aes256-gcm@openssh.com" in ciphers,
        notes=notes, negotiated_kex=negotiated,
        unrecognized_names=unrecognized,
        elapsed_ms=int((time.monotonic() - start) * 1000),
        unknown_by_list=unknown_by_list,
        grade_status=status, errors=errors, findings=findings,
    )
