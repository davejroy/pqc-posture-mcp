# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Small JSON store for CBOM assets and probe history.

Location: PQC_DATA_DIR (default ~/.local/share/pqc-posture-mcp; /data in the container).
Writes are atomic (temp file + os.replace) and serialised with a lock. Holds no
secrets: assets describe algorithms and endpoints, never key material.

DNS is never performed under the store lock. Callers pass `resolved_locations`
and `probe_host` from a probe result or from a lookup they already did.

High-water groups are tombstones: they are never deleted. Lookups are indexed
by canonical address and hostname. Each write still rewrites the JSON file, so
cost grows with the number of groups and assets (O(n) per write). There is no
persistent read cache: every locked section re-reads the file (ext4 can reuse
inodes). Concurrent writers take an advisory lock on a sidecar lock file
(`flock` on POSIX and `msvcrt.locking` on Windows). Shared reader locks
are not FIFO: a stream of readers can delay a writer until the lock timeout.
The data directory itself must not be a symlink (re-checked on every lock).
Every path component is resolved and verified on each lock: components are
opened with a traversal-only dirfd (O_PATH|O_NOFOLLOW|O_DIRECTORY on Linux so
execute-only 0711/0111 ancestors work; O_RDONLY|O_NOFOLLOW elsewhere).
Root-owned system symlinks such as /var/run or /tmp may be followed;
attacker-controllable ones are refused. A parent
directory swapped for a symlink after startup is not followed. After mkdir the
path is realpath'd. A pre-existing
directory is chmod 0700 only when group- or world-writable (mode & 0022) and
owned by this uid; 0755/0750 stay. Root-owned 0777 is refused with a clear
error. Lock, store and temp files are opened with O_NOFOLLOW and O_NONBLOCK
(so a FIFO cannot hang) and must be regular files owned by this uid. Lock wait
is capped (default 10s) and fails closed. Legacy rows whose location no longer
parses are kept on read, marked identity_unparsed, and still grouped.
A store-level ack that matches more than one high-water group is refused
(ambiguous; give a single IP:port). Probe-confirmed certificate downgrades
(weaker leaf key/signature, or unparseable cert after a known one) and a
classical key-exchange fallback on a PQ-only high-water are flagged as
backslides even when the grade letter is unchanged.
"""

from __future__ import annotations

import errno
import json
import os
import stat
import threading
import time
import uuid
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import NoReturn, Protocol, cast

from pqc_posture_mcp.cert_strength import (
    cert_downgrade_note, fallback_note, groups_are_pq_only,
)
from pqc_posture_mcp.integrity import attach_integrity
from pqc_posture_mcp.lint import GRADE_RANK
from pqc_posture_mcp.scope import (
    ScopeError,
    canonical_address,
    canonical_location,
    format_endpoint,
    iter_embedded_ips,
    leading_hostname,
    normalize_hostname,
    parse_ip_literal,
    parse_location,
)

_fcntl_module: object | None
try:
    import fcntl as _fcntl_import
except ImportError:  # pragma: no cover - Windows uses msvcrt
    _fcntl_module = None
else:
    _fcntl_module = _fcntl_import

_msvcrt_module: object | None
try:
    import msvcrt as _msvcrt_import
except ImportError:  # pragma: no cover - POSIX uses fcntl
    _msvcrt_module = None
else:
    _msvcrt_module = _msvcrt_import


class _FcntlBackend(Protocol):
    F_GETFL: int
    F_SETFL: int
    LOCK_EX: int
    LOCK_SH: int
    LOCK_NB: int
    LOCK_UN: int

    def fcntl(self, fd: int, command: int, argument: int | None = None) -> int: ...
    def flock(self, fd: int, operation: int) -> None: ...


class _MsvcrtBackend(Protocol):
    LK_NBLCK: int
    LK_UNLCK: int

    def locking(self, fd: int, mode: int, nbytes: int) -> None: ...


def _load_fcntl_backend(module: object) -> _FcntlBackend | None:
    constants = ("F_GETFL", "F_SETFL", "LOCK_EX", "LOCK_SH", "LOCK_NB", "LOCK_UN")
    if not all(isinstance(getattr(module, name, None), int) for name in constants):
        return None
    if not all(callable(getattr(module, name, None)) for name in ("fcntl", "flock")):
        return None
    return cast(_FcntlBackend, module)


def _load_msvcrt_backend(module: object) -> _MsvcrtBackend | None:
    constants = ("LK_NBLCK", "LK_UNLCK")
    if not all(isinstance(getattr(module, name, None), int) for name in constants):
        return None
    if not callable(getattr(module, "locking", None)):
        return None
    return cast(_MsvcrtBackend, module)


fcntl: _FcntlBackend | None = _load_fcntl_backend(_fcntl_module)
msvcrt: _MsvcrtBackend | None = _load_msvcrt_backend(_msvcrt_module)

HISTORY_LIMIT = 500
ACK_LIMIT = 10_000
LOCK_TIMEOUT_S = 10.0
_STORE_FILE = "pqc-store.json"
_LOCK_FILE = "pqc-store.lock"


class StoreError(ValueError):
    """The store path is unsafe, the lock cannot be taken, or a write failed closed."""


def _now() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _grade_worse(candidate: str | None, baseline: str | None) -> bool:
    """True if candidate is a lower (worse) grade than baseline."""
    if candidate not in GRADE_RANK or baseline not in GRADE_RANK:
        return False
    return GRADE_RANK[candidate] > GRADE_RANK[baseline]


def _better_grade(a: str | None, b: str | None) -> str | None:
    if a not in GRADE_RANK:
        return b if b in GRADE_RANK else None
    if b not in GRADE_RANK or GRADE_RANK[a] <= GRADE_RANK[b]:
        return a
    return b


def _worse_grade(a: str | None, b: str | None) -> str | None:
    if a not in GRADE_RANK:
        return b if b in GRADE_RANK else None
    if b not in GRADE_RANK or GRADE_RANK[a] >= GRADE_RANK[b]:
        return a
    return b


def _row_kind(asset: dict) -> str:
    return "probe" if asset.get("source") == "probe" else "manual"


def _canon_loc(location: str) -> str:
    try:
        out = canonical_location(location)
    except (ValueError, ScopeError):
        return (location or "").strip()
    return out or (location or "").strip()


def _add_address(addresses: list[str], host: str, port: int | None, raw: str) -> None:
    lit = parse_ip_literal(host)
    if lit is None:
        return
    try:
        loc = format_endpoint(str(lit), port) if port is not None else canonical_address(str(lit))
    except (ValueError, ScopeError):
        try:
            loc = canonical_address(str(lit))
        except ScopeError:
            loc = str(raw).strip()
    if loc not in addresses:
        addresses.append(loc)


def _hostname_ident(name: str | None) -> tuple[str, int | None] | None:
    """Bare hostname plus optional port. None when empty or the token is an IP."""
    text = str(name or "").strip()
    if not text:
        return None
    parsed = parse_location(text, strict=False)
    if parsed is not None:
        host, port = parsed
        if parse_ip_literal(host) is not None:
            return None
        hn = normalize_hostname(host)
        return (hn, port) if hn else None
    hn = normalize_hostname(text)
    return (hn, None) if hn else None


def _hostname_key(name: str, port: int | None) -> str:
    return f"{name}:{port}" if port is not None else name


def _hostname_index_keys(name: str | None) -> list[str]:
    """Index keys: bare hostname, and hostname:port when a port is known."""
    ident = _hostname_ident(name)
    if ident is None:
        text = str(name or "").strip().lower().rstrip(".")
        return [text] if text else []
    hn, port = ident
    keys = [hn]
    if port is not None:
        keys.append(_hostname_key(hn, port))
    return keys


def _hostnames_overlap(stored: list[str] | None, incoming: list[str] | None) -> bool:
    """True when a hostname matches and ports agree (missing port matches any)."""
    a = [_hostname_ident(n) for n in (stored or [])]
    b = [_hostname_ident(n) for n in (incoming or [])]
    for left in a:
        if left is None:
            continue
        na, pa = left
        for right in b:
            if right is None:
                continue
            nb, pb = right
            if na != nb:
                continue
            if pa is None or pb is None or pa == pb:
                return True
    return False


def _split_identity(location: str | None, extra: list | None, probe_host: str | None) -> tuple[list[str], list[str], bool]:
    """IP locations and hostnames from stored fields. No DNS. Never raises.

    Hostname identity includes the port when one is known (`host.example:443`), so
    two services on the same name at different ports keep separate high-water
    groups. A hostname with no port still matches any port (legacy rows).
    """
    addresses: list[str] = []
    hostnames: list[str] = []
    unparsed = False

    def add_hostname(name: str | None, port: int | None = None) -> None:
        ident = _hostname_ident(name)
        if ident is None:
            return
        hn, parsed_port = ident
        use_port = parsed_port if parsed_port is not None else port
        key = _hostname_key(hn, use_port)
        if key not in hostnames:
            hostnames.append(key)

    def add_raw(raw: object) -> None:
        nonlocal unparsed
        if not raw:
            return
        text = str(raw)
        parsed = None
        try:
            parsed = parse_location(text, strict=True)
        except ScopeError:
            unparsed = True
            parsed = None
        if parsed is not None:
            host, port = parsed
            if parse_ip_literal(host) is not None:
                _add_address(addresses, host, port, text)
                return
            add_hostname(host, port)
            return
        for host, port in iter_embedded_ips(text):
            _add_address(addresses, host, port, text)
        add_hostname(leading_hostname(text))
        if not addresses:
            add_hostname(text)

    add_raw(location)
    for item in extra or []:
        add_raw(item)
    loc_port = None
    if location:
        parsed_loc = parse_location(str(location), strict=False)
        if parsed_loc is not None:
            loc_port = parsed_loc[1]
    add_hostname(probe_host, loc_port)
    return addresses, hostnames, unparsed


def _ips_of(addresses: list[str] | None) -> set[str]:
    ips: set[str] = set()
    for loc in addresses or []:
        if not loc:
            continue
        parsed = parse_location(str(loc), strict=False)
        host = parsed[0] if parsed else str(loc)
        lit = parse_ip_literal(host)
        if lit is None:
            continue
        try:
            ips.add(canonical_address(str(lit)))
        except ScopeError:
            ips.add(str(lit))
    return ips


def _has_bare_ip(addresses: list[str] | None) -> bool:
    for loc in addresses or []:
        if not loc:
            continue
        parsed = parse_location(str(loc), strict=False)
        if parsed is None:
            if parse_ip_literal(str(loc)) is not None:
                return True
            continue
        host, port = parsed
        if port is None and parse_ip_literal(host) is not None:
            return True
    return False


def _address_keys(addresses: list[str] | None, *, for_index: bool = False) -> set[str]:
    keys: set[str] = set()
    for loc in addresses or []:
        if not loc:
            continue
        parsed = parse_location(str(loc), strict=False)
        if parsed is None:
            keys.add(_canon_loc(str(loc)))
            continue
        host, port = parsed
        lit = parse_ip_literal(host)
        if lit is None:
            keys.add(_canon_loc(str(loc)))
            continue
        try:
            canon = canonical_address(str(lit))
        except ScopeError:
            canon = str(lit)
        if port is not None:
            try:
                keys.add(format_endpoint(canon, port))
            except (ValueError, ScopeError):
                keys.add(f"{canon}:{port}")
            if for_index:
                keys.add(f"ip:{canon}")
            if lit.is_loopback:
                keys.add(f"loopback:{port}")
                if for_index:
                    keys.add("loopback:*")
        else:
            keys.add(f"ip:{canon}")
            if lit.is_loopback:
                keys.add("loopback:*")
    return keys


def _hw_match(group: dict, addresses: list[str], hostnames: list[str]) -> bool:
    if _address_keys(group.get("addresses")) & _address_keys(addresses):
        return True
    if _ips_of(group.get("addresses")) & _ips_of(addresses) and (
        _has_bare_ip(addresses) or _has_bare_ip(group.get("addresses"))
    ):
        return True
    return _hostnames_overlap(group.get("hostnames"), hostnames)


def _union(dst: list[str], extras: list[str]) -> list[str]:
    out = list(dst)
    for item in extras:
        if item and item not in out:
            out.append(item)
    return out


def _ensure_ack_id(ack: dict) -> dict:
    item = dict(ack)
    if not item.get("id"):
        item["id"] = str(uuid.uuid4())
    return item


def _union_acks(dst: list, src: list) -> list:
    """Keep every ack. Never evict. Dedup only by ack id (never by content)."""
    seen: set[str] = set()
    out: list = []
    for ack in list(dst or []) + list(src or []):
        if not isinstance(ack, dict):
            continue
        item = _ensure_ack_id(ack)
        key = str(item["id"])
        if key in seen:
            continue
        seen.add(key)
        out.append(item)
    return out


def _empty_group(protocol: str) -> dict:
    return {
        "protocol": protocol,
        "best_grade": None,
        "best_at": None,
        "last_probe_grade": None,
        "last_probe_at": None,
        "best_cert_rank": None,
        "best_cert_label": None,
        "saw_pq_only": False,
        "addresses": [],
        "hostnames": [],
        "acks": [],
    }


def _merge_group(dst: dict, src: dict) -> None:
    better = _better_grade(dst.get("best_grade"), src.get("best_grade"))
    if better != dst.get("best_grade"):
        dst["best_grade"] = better
        dst["best_at"] = src.get("best_at") or dst.get("best_at")
    elif better is not None:
        dst["best_grade"] = better
        dst["best_at"] = dst.get("best_at") or src.get("best_at")
    dst["addresses"] = _union(list(dst.get("addresses") or []), list(src.get("addresses") or []))
    dst["hostnames"] = _union(list(dst.get("hostnames") or []), list(src.get("hostnames") or []))
    dst["acks"] = _union_acks(list(dst.get("acks") or []), list(src.get("acks") or []))
    if src.get("last_probe_at") and (
        not dst.get("last_probe_at") or str(src["last_probe_at"]) >= str(dst.get("last_probe_at"))
    ):
        dst["last_probe_grade"] = src.get("last_probe_grade")
        dst["last_probe_at"] = src.get("last_probe_at")
    _merge_cert_hw(dst, src)
    if src.get("saw_pq_only"):
        dst["saw_pq_only"] = True


def _merge_cert_hw(dst: dict, src: dict) -> None:
    src_rank = src.get("best_cert_rank")
    dst_rank = dst.get("best_cert_rank")
    if src_rank is None:
        return
    if dst_rank is None or (isinstance(src_rank, int) and src_rank > dst_rank):
        dst["best_cert_rank"] = src_rank
        dst["best_cert_label"] = src.get("best_cert_label")


def _as_hw_groups(hw: object) -> list[dict]:
    """Migrate the R5 `protocol|ip:port` dict into address-set groups."""
    if isinstance(hw, list):
        out = []
        for item in hw:
            if not isinstance(item, dict):
                continue
            g = _empty_group(str(item.get("protocol") or ""))
            g.update({k: item[k] for k in item if k in g or k in ("best_grade", "best_at",
                                                                  "last_probe_grade", "last_probe_at")})
            g["addresses"] = list(item.get("addresses") or [])
            g["hostnames"] = list(item.get("hostnames") or [])
            g["acks"] = list(item.get("acks") or [])
            if g.get("protocol"):
                out.append(g)
        return out
    groups: list[dict] = []
    if isinstance(hw, dict):
        for key, entry in hw.items():
            proto, _, loc = str(key).partition("|")
            if not proto or not isinstance(entry, dict):
                continue
            g = _empty_group(proto)
            g["best_grade"] = entry.get("best_grade")
            g["best_at"] = entry.get("best_at")
            g["last_probe_grade"] = entry.get("last_probe_grade")
            g["last_probe_at"] = entry.get("last_probe_at")
            g["acks"] = list(entry.get("acks") or [])
            addrs, names, _unparsed = _split_identity(loc, None, None)
            g["addresses"] = addrs
            g["hostnames"] = names
            groups.append(g)
    return groups


def _flag_decision(grade: str | None, matched: list[dict]) -> tuple[bool, str | None, str | None]:
    """Return (should_flag, previous_grade, note). Protocol-less rows still match."""
    best = None
    last = None
    for g in matched:
        best = _better_grade(best, g.get("best_grade"))
        last = _worse_grade(last, g.get("last_probe_grade"))
    if best not in GRADE_RANK and last not in GRADE_RANK:
        return False, None, None
    shown = grade or "unset"
    if grade in GRADE_RANK and last in GRADE_RANK and GRADE_RANK[grade] < GRADE_RANK[last]:
        prev = best if best in GRADE_RANK else last
        return True, prev, f"PQ backslide: last probe {last} vs claimed {shown} (no-regression)"
    if best in GRADE_RANK:
        if grade not in GRADE_RANK or _grade_worse(grade, best):
            return True, best, f"PQ backslide: {best} -> {shown} (no-regression)"
    return False, None, None


def _asset_groups(asset: dict) -> list[str]:
    groups = asset.get("accepted_groups")
    if isinstance(groups, list) and groups:
        return [str(g) for g in groups if g]
    algs = asset.get("algorithms") or []
    return [str(a) for a in algs if a]


def _asset_has_cert_observation(asset: dict) -> bool:
    return any(k in asset for k in ("cert_rank", "cert_label", "leaf_cert", "cert_downgrade_notes", "certificates"))


def _flag_cert_and_fallback(asset: dict, matched: list[dict]) -> list[str]:
    """Extra no-backsliding notes (cert drop, classical fallback). Same-grade still flags."""
    notes: list[str] = []
    if not matched:
        return notes
    if _asset_has_cert_observation(asset):
        cur_rank = asset.get("cert_rank")
        cur_label = str(asset.get("cert_label") or "unknown")
        best_rank = None
        best_label = None
        for g in matched:
            rank = g.get("best_cert_rank")
            if rank is None:
                continue
            if best_rank is None or rank > best_rank:
                best_rank = rank
                best_label = g.get("best_cert_label")
        if cur_rank is None:
            if best_rank is not None:
                notes.append(cert_downgrade_note(best_label or "known", cur_label))
        elif best_rank is not None and isinstance(cur_rank, int) and cur_rank < best_rank:
            notes.append(cert_downgrade_note(best_label, cur_label))
    groups = _asset_groups(asset)
    pq_only = groups_are_pq_only(groups)
    if any(g.get("saw_pq_only") for g in matched):
        if pq_only is False:
            notes.append(fallback_note(groups))
        elif pq_only is None and asset.get("source") == "probe":
            notes.append(fallback_note())
    return notes


def default_dir() -> Path:
    env = os.environ.get("PQC_DATA_DIR")
    if env:
        return Path(env)
    return Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share")) / "pqc-posture-mcp"


def _nofollow_flags(*bits: int) -> int:
    flags = 0
    for b in bits:
        flags |= b
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    return flags


def _check_owned_regular(st: os.stat_result, what: str) -> None:
    if not stat.S_ISREG(st.st_mode):
        raise StoreError(f"{what} must be a regular file")
    if os.name == "posix" and not hasattr(os, "getuid"):
        raise StoreError(f"cannot verify {what} ownership without getuid")
    if hasattr(os, "getuid") and st.st_uid != os.getuid():
        raise StoreError(f"{what} must be owned by the current user")


def _lstat_regular(path: str, what: str, *, dir_fd: int | None = None) -> os.stat_result:
    if dir_fd is None:
        st = os.lstat(path)
    else:
        st = os.stat(path, dir_fd=dir_fd, follow_symlinks=False)
    if stat.S_ISLNK(st.st_mode):
        raise StoreError(f"{what} must not be a symlink")
    if not stat.S_ISREG(st.st_mode):
        raise StoreError(f"{what} must be a regular file")
    return st


def _supports_dir_fd() -> bool:
    return os.open in getattr(os, "supports_dir_fd", ())


def _clear_nonblock(fd: int) -> None:
    if fcntl is None or not hasattr(fcntl, "F_GETFL"):
        return
    try:
        cur = fcntl.fcntl(fd, fcntl.F_GETFL)
        fcntl.fcntl(fd, fcntl.F_SETFL, cur & ~getattr(os, "O_NONBLOCK", 0))
    except OSError:
        pass


def _raise_open_error(exc: OSError, what: str) -> NoReturn:
    if exc.errno in {errno.ELOOP, getattr(errno, "EMLINK", errno.ELOOP)}:
        raise StoreError(f"{what} must not be a symlink") from exc
    if exc.errno == errno.EISDIR:
        raise StoreError(f"{what} must be a regular file") from exc
    if exc.errno == errno.ENOTDIR or isinstance(exc, NotADirectoryError):
        raise StoreError(f"{what} path is not a directory") from exc
    if exc.errno in {errno.EACCES, errno.EPERM, errno.EROFS}:
        raise StoreError(f"{what} is not writable") from exc
    raise StoreError(f"{what} could not be opened: {exc}") from exc


def _uncollapsed_parts(path: str) -> tuple[str, list[str]]:
    """Absolute components without collapsing `..`, so `lnk/../dir` still sees `lnk`."""
    text = os.path.expanduser(os.fspath(path))
    if not os.path.isabs(text):
        text = os.path.join(os.getcwd(), text)
    drive, rest = os.path.splitdrive(text)
    parts = [p for p in rest.split(os.sep) if p and p != "."]
    root = drive + os.sep
    return root, parts


def _symlink_ok(st: os.stat_result) -> bool:
    """Allow root-owned system path symlinks only (/var/run, macOS /tmp)."""
    return st.st_uid == 0


def _reject_symlink_components(path: str) -> None:
    """Refuse attacker-controllable symlink components; do not skip `lnk` via `..`."""
    root, parts = _uncollapsed_parts(path)
    acc = root
    for name in parts:
        acc = os.path.join(acc, name)
        try:
            st = os.lstat(acc)
        except FileNotFoundError:
            continue
        except NotADirectoryError as exc:
            raise StoreError(f"store directory path is not a directory: {acc}") from exc
        except OSError as exc:
            if exc.errno == errno.ENOTDIR:
                raise StoreError(f"store directory path is not a directory: {acc}") from exc
            raise StoreError(f"store directory could not be opened: {acc}") from exc
        if stat.S_ISLNK(st.st_mode) and not _symlink_ok(st):
            raise StoreError(
                "store directory path must not contain a non-root symlink "
                "(root-owned components such as /var/run or /tmp are allowed)"
            )


def _dir_walk_flags(*, follow: bool = False) -> int:
    """Flags for a directory walk handle.

    Prefer O_PATH (Linux) so execute/search-only ancestors (0711/0111) work.
    O_RDONLY requires directory-listing permission and rejects that layout.
    """
    flags = os.O_RDONLY
    if hasattr(os, "O_PATH"):
        flags = os.O_PATH
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    if hasattr(os, "O_DIRECTORY"):
        flags |= os.O_DIRECTORY
    if not follow and hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    return flags


def _open_dir_component(dir_fd: int | None, name: str) -> int:
    """Open one directory component. O_NOFOLLOW unless the symlink is root-owned."""
    flags = _dir_walk_flags(follow=True)
    nofollow = _dir_walk_flags(follow=False)
    try:
        if dir_fd is None:
            return os.open(name, nofollow)
        return os.open(name, nofollow, dir_fd=dir_fd)
    except NotADirectoryError as exc:
        raise StoreError("store directory path is not a directory") from exc
    except OSError as exc:
        if exc.errno == errno.ENOTDIR:
            raise StoreError("store directory path is not a directory") from exc
        if exc.errno not in {errno.ELOOP, getattr(errno, "EMLINK", errno.ELOOP)}:
            raise StoreError(f"store directory could not be opened: {exc}") from exc
        try:
            st = os.lstat(name) if dir_fd is None else os.stat(
                name, dir_fd=dir_fd, follow_symlinks=False)
        except OSError as st_exc:
            raise StoreError(f"store directory could not be opened: {st_exc}") from st_exc
        if not stat.S_ISLNK(st.st_mode) or not _symlink_ok(st):
            raise StoreError(
                "store directory path must not contain a non-root symlink "
                "(root-owned components such as /var/run or /tmp are allowed)"
            )
        try:
            if dir_fd is None:
                return os.open(name, flags)
            return os.open(name, flags, dir_fd=dir_fd)
        except OSError as follow_exc:
            raise StoreError(f"store directory could not be opened: {follow_exc}") from follow_exc


def _open_verified_dir(path: str) -> int | None:
    """Walk every component with O_NOFOLLOW (O_PATH when available). Returns a dir fd, or None without dir_fd."""
    _reject_symlink_components(path)
    if not _supports_dir_fd():
        try:
            st = os.lstat(path)
        except NotADirectoryError as exc:
            raise StoreError(f"store directory path is not a directory: {path}") from exc
        except OSError as exc:
            if exc.errno == errno.ENOTDIR:
                raise StoreError(f"store directory path is not a directory: {path}") from exc
            raise StoreError(f"store directory is not readable: {path}") from exc
        if stat.S_ISLNK(st.st_mode):
            raise StoreError("store directory must not be a symlink")
        if not stat.S_ISDIR(st.st_mode):
            raise StoreError("store directory must be a directory")
        return None
    root, parts = _uncollapsed_parts(path)
    fd = _open_dir_component(None, root)
    try:
        for name in parts:
            nxt = _open_dir_component(fd, name)
            os.close(fd)
            fd = nxt
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode):
            raise StoreError("store directory must be a directory")
        return fd
    except Exception:
        os.close(fd)
        raise


def _tighten_dir_mode(path: str) -> None:
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode):
        raise StoreError("store directory must not be a symlink")
    # Windows junctions/symlinks appear as reparse points even when S_ISLNK is false
    reparse = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    if reparse and (getattr(st, "st_file_attributes", 0) & reparse):
        raise StoreError("store directory must not be a symlink or junction")
    if not stat.S_ISDIR(st.st_mode):
        raise StoreError("store directory must be a directory")
    # POSIX group/world-write bits are meaningless on Windows (os.lstat always reports 0o777).
    if os.name == "nt":
        return
    if not hasattr(os, "getuid"):
        raise StoreError("cannot verify store directory ownership without getuid")
    mode = stat.S_IMODE(st.st_mode)
    if mode & 0o022:
        if st.st_uid == os.getuid():
            os.chmod(path, 0o700)  # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions (strictest owner-only POSIX directory mode)
            st = os.lstat(path)
            mode = stat.S_IMODE(st.st_mode)
        if mode & 0o022:
            owner = "root-owned " if st.st_uid == 0 else ""
            raise StoreError(
                f"store directory must not be group- or world-writable "
                f"({owner}0755 is allowed; chmod 0700 only when writable by others)"
            )


class Store:
    def __init__(self, directory: str | os.PathLike[str] | None = None) -> None:
        self.dir = Path(directory) if directory else default_dir()
        path = os.fspath(self.dir)
        _reject_symlink_components(path)
        if os.path.lexists(path) and stat.S_ISLNK(os.lstat(path).st_mode):
            raise StoreError("store directory must not be a symlink")
        try:
            self.dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        except FileExistsError as exc:
            raise StoreError(f"store directory path exists and is not a directory: {path}") from exc
        except NotADirectoryError as exc:
            raise StoreError(f"store directory path is not a directory: {path}") from exc
        except PermissionError as exc:
            raise StoreError(f"store directory is not writable: {path}") from exc
        except OSError as exc:
            if exc.errno == errno.ENOTDIR:
                raise StoreError(f"store directory path is not a directory: {path}") from exc
            raise StoreError(f"store directory could not be created: {path}") from exc
        real = os.path.realpath(path)
        _reject_symlink_components(path)
        _reject_symlink_components(real)
        if stat.S_ISLNK(os.lstat(real).st_mode):
            raise StoreError("store directory must not be a symlink")
        _tighten_dir_mode(real)
        self.dir = Path(real)
        path = real
        self.file = self.dir / _STORE_FILE
        self._lock_path = self.dir / _LOCK_FILE
        self._lock = threading.Lock()
        self._hw_by_addr: dict[str, list[int]] = {}
        self._hw_by_host: dict[str, list[int]] = {}
        self._active_dir_fd: int | None = None
        dir_fd = _open_verified_dir(path)
        try:
            st = os.fstat(dir_fd) if dir_fd is not None else os.lstat(path)
            self._dir_id = (st.st_dev, st.st_ino)
        finally:
            if dir_fd is not None:
                os.close(dir_fd)

    def _open_in_dir(self, name: str, flags: int, mode: int = 0o600) -> int:
        dir_fd = self._active_dir_fd
        if dir_fd is None:
            return os.open(os.path.join(os.fspath(self.dir), name), flags, mode)
        return os.open(name, flags, mode, dir_fd=dir_fd)

    def _lstat_in_dir(self, name: str, what: str) -> os.stat_result:
        dir_fd = self._active_dir_fd
        if dir_fd is None:
            return _lstat_regular(os.path.join(os.fspath(self.dir), name), what)
        return _lstat_regular(name, what, dir_fd=dir_fd)

    def _open_lock(self) -> int:
        try:
            self._lstat_in_dir(_LOCK_FILE, "store lock")
        except FileNotFoundError:
            pass
        flags = _nofollow_flags(os.O_RDWR, os.O_CREAT)
        if hasattr(os, "O_NONBLOCK"):
            flags |= os.O_NONBLOCK
        try:
            fd = self._open_in_dir(_LOCK_FILE, flags, 0o600)
        except OSError as exc:
            _raise_open_error(exc, "store lock")
        try:
            _check_owned_regular(os.fstat(fd), "store lock")
            _clear_nonblock(fd)
        except StoreError:
            os.close(fd)
            raise
        return fd

    def _flock(self, fd: int, exclusive: bool) -> None:
        if fcntl is not None:
            how = fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH
            deadline = time.monotonic() + LOCK_TIMEOUT_S
            while True:
                try:
                    fcntl.flock(fd, how | fcntl.LOCK_NB)
                    return
                except OSError as exc:
                    if exc.errno not in {errno.EAGAIN, errno.EACCES, errno.EWOULDBLOCK}:
                        raise StoreError(f"store lock failed: {exc}") from exc
                    if time.monotonic() >= deadline:
                        raise StoreError(f"store lock timed out after {LOCK_TIMEOUT_S:.0f}s") from None
                    time.sleep(0.02)
        elif msvcrt is not None:
            deadline = time.monotonic() + LOCK_TIMEOUT_S
            while True:
                try:
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                    return
                except OSError as exc:
                    if time.monotonic() >= deadline:
                        raise StoreError(f"store lock timed out after {LOCK_TIMEOUT_S:.0f}s") from exc
                    time.sleep(0.02)
        else:
            raise StoreError("store locking is unsupported on this platform")

    def _funlock(self, fd: int) -> None:
        if fcntl is not None:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
        elif msvcrt is not None:
            try:
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
            except OSError:
                pass

    def _open_store_dir(self) -> int | None:
        """Walk every component with O_NOFOLLOW (O_PATH when available) and confirm the directory inode."""
        path = os.fspath(self.dir)
        fd = _open_verified_dir(path)
        try:
            st = os.fstat(fd) if fd is not None else os.lstat(path)
        except OSError as exc:
            if fd is not None:
                os.close(fd)
            raise StoreError(f"store directory is not readable: {path}") from exc
        if stat.S_ISLNK(st.st_mode):
            if fd is not None:
                os.close(fd)
            raise StoreError("store directory must not be a symlink")
        if not stat.S_ISDIR(st.st_mode):
            if fd is not None:
                os.close(fd)
            raise StoreError("store directory must be a directory")
        ident = (st.st_dev, st.st_ino)
        if ident != self._dir_id:
            if fd is not None:
                os.close(fd)
            raise StoreError("store directory was replaced")
        return fd

    @contextmanager
    def _locked(self, *, exclusive: bool = True):
        """Thread lock plus cross-process flock. Always re-read inside the section."""
        if not self._lock.acquire(timeout=LOCK_TIMEOUT_S):
            raise StoreError(f"store lock timed out after {LOCK_TIMEOUT_S:.0f}s")
        fd: int | None = None
        dir_fd: int | None = None
        try:
            dir_fd = self._open_store_dir()
            self._active_dir_fd = dir_fd
            fd = self._open_lock()
            self._flock(fd, exclusive)
            try:
                yield
            finally:
                self._funlock(fd)
        finally:
            self._active_dir_fd = None
            if fd is not None:
                os.close(fd)
            if dir_fd is not None:
                os.close(dir_fd)
            self._lock.release()

    def _index_hw(self, hw: list[dict]) -> None:
        by_addr: dict[str, list[int]] = {}
        by_host: dict[str, list[int]] = {}
        for i, g in enumerate(hw):
            for k in _address_keys(g.get("addresses"), for_index=True):
                by_addr.setdefault(k, []).append(i)
            for n in g.get("hostnames") or []:
                for k in _hostname_index_keys(n):
                    by_host.setdefault(k, []).append(i)
        self._hw_by_addr = by_addr
        self._hw_by_host = by_host

    def _read(self) -> dict:
        """Always load from disk. Safe only while holding `_locked`."""
        fd: int | None = None
        try:
            self._lstat_in_dir(_STORE_FILE, "store file")
        except FileNotFoundError:
            data: dict = {"version": 1, "assets": [], "history": [], "high_water": []}
            self._index_hw([])
            return data
        flags = _nofollow_flags(os.O_RDONLY)
        if hasattr(os, "O_NONBLOCK"):
            flags |= os.O_NONBLOCK
        try:
            opened_fd = self._open_in_dir(_STORE_FILE, flags)
            fd = opened_fd
        except FileNotFoundError:
            data = {"version": 1, "assets": [], "history": [], "high_water": []}
            self._index_hw([])
            return data
        except OSError as exc:
            _raise_open_error(exc, "store file")
        try:
            _check_owned_regular(os.fstat(opened_fd), "store file")
            _clear_nonblock(opened_fd)
            with os.fdopen(opened_fd, "r", encoding="utf-8") as fh:
                fd = None
                data = json.load(fh)
        finally:
            if fd is not None:
                os.close(fd)
        data["high_water"] = _as_hw_groups(data.get("high_water", []))
        self._index_hw(data.get("high_water") or [])
        return data

    def _write(self, data: dict) -> None:
        flags = _nofollow_flags(os.O_RDWR, os.O_CREAT, os.O_EXCL)
        if hasattr(os, "O_NONBLOCK"):
            flags |= os.O_NONBLOCK
        tmp_name = ""
        fd: int | None = None
        dir_fd = self._active_dir_fd
        for _ in range(32):
            tmp_name = f".pqc-{uuid.uuid4().hex}.json"
            try:
                fd = self._open_in_dir(tmp_name, flags, 0o600)
                break
            except FileExistsError:
                continue
            except OSError as exc:
                _raise_open_error(exc, "temp store file")
        if fd is None:
            raise StoreError("could not create a temp store file")
        try:
            _check_owned_regular(os.fstat(fd), "temp store file")
            _clear_nonblock(fd)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fd = None
                json.dump(data, fh, indent=2, sort_keys=True)
                fh.flush()
                os.fsync(fh.fileno())
            try:
                st = self._lstat_in_dir(_STORE_FILE, "store file")
            except FileNotFoundError:
                st = None
            if st is not None:
                if stat.S_ISLNK(st.st_mode):
                    raise StoreError("store file must not be a symlink")
                if not stat.S_ISREG(st.st_mode):
                    raise StoreError("store file must be a regular file")
            if dir_fd is None:
                os.replace(os.path.join(os.fspath(self.dir), tmp_name), os.fspath(self.file))
            else:
                os.rename(tmp_name, _STORE_FILE, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            tmp_name = ""
        except BaseException:
            if fd is not None:
                os.close(fd)
            if tmp_name:
                try:
                    if dir_fd is None:
                        Path(self.dir, tmp_name).unlink(missing_ok=True)
                    else:
                        os.unlink(tmp_name, dir_fd=dir_fd)
                except OSError:
                    Path(self.dir, tmp_name).unlink(missing_ok=True)
            raise
        self._index_hw(data.get("high_water") or [])

    def _identity_of(self, asset: dict) -> tuple[list[str], list[str], bool]:
        extra = asset.get("resolved_locations")
        extra_list = extra if isinstance(extra, list) else None
        return _split_identity(asset.get("location"), extra_list, asset.get("probe_host"))

    def _matching_groups(self, hw: list[dict], protocol: str | None, addresses: list[str],
                         hostnames: list[str]) -> list[dict]:
        idxs: set[int] = set()
        for k in _address_keys(addresses, for_index=_has_bare_ip(addresses)):
            idxs.update(self._hw_by_addr.get(k, ()))
        for n in hostnames:
            for k in _hostname_index_keys(n):
                idxs.update(self._hw_by_host.get(k, ()))
        if not idxs:
            return []
        found = []
        for i in idxs:
            if i < 0 or i >= len(hw):
                continue
            g = hw[i]
            if protocol and g.get("protocol") != protocol:
                continue
            if _hw_match(g, addresses, hostnames):
                found.append(g)
        return found

    def _annotate(self, asset: dict, hw: list[dict]) -> dict:
        item = dict(asset)
        addrs, names, unparsed = self._identity_of(item)
        if unparsed:
            item["identity_unparsed"] = True
            item["legacy_location"] = True
        matched = self._matching_groups(hw, None, addrs, names)
        acks: list[dict] = []
        for g in matched:
            acks.extend(list(g.get("acks") or []))
        if acks:
            item["backslide_acks"] = acks
        should, prev, note = _flag_decision(item.get("grade"), matched)
        extra = _flag_cert_and_fallback(item, matched)
        if should or extra:
            item["backslide"] = True
            if prev:
                item["previous_grade"] = prev
            bits = [n for n in (note, *extra) if n]
            if bits:
                notes = item.get("notes") or ""
                for bit in bits:
                    if bit not in notes:
                        notes = "; ".join(x for x in (notes, bit) if x)
                item["notes"] = notes[:1000]
        return item

    def _record_cert_and_fallback_hw(self, matched: list[dict], asset: dict) -> None:
        if not matched:
            return
        pq_only = groups_are_pq_only(_asset_groups(asset))
        cur_rank = asset.get("cert_rank") if _asset_has_cert_observation(asset) else None
        cur_label = asset.get("cert_label") if _asset_has_cert_observation(asset) else None
        for g in matched:
            if pq_only is True:
                g["saw_pq_only"] = True
            if cur_label and not g.get("best_cert_label"):
                g["best_cert_label"] = cur_label
            if cur_rank is None:
                continue
            prev = g.get("best_cert_rank")
            if prev is None or cur_rank > prev:
                g["best_cert_rank"] = cur_rank
                g["best_cert_label"] = cur_label or g.get("best_cert_label")

    def _apply_high_water(self, data: dict, asset: dict) -> None:
        """Flag grades below the best probe-confirmed grade for this endpoint group.

        A group is the S probe's address set plus hostnames, with loopback v4/v6
        at the same port treated as one logical endpoint. Removing an asset
        leaves this tombstone in place. Missing protocol still matches by
        address/hostname.
        """
        addresses, hostnames, _unparsed = self._identity_of(asset)
        if not addresses and not hostnames:
            return
        hw = data.setdefault("high_water", [])
        if not isinstance(hw, list):
            hw = _as_hw_groups(hw)
            data["high_water"] = hw
            self._index_hw(hw)
        proto = asset.get("protocol") or None
        grade = asset.get("grade")
        if asset.get("source") == "probe" and grade in GRADE_RANK and proto:
            matched = self._matching_groups(hw, proto, addresses, hostnames)
            if not matched:
                entry = _empty_group(str(proto))
                entry["best_grade"] = grade
                entry["best_at"] = _now()
                entry["last_probe_grade"] = grade
                entry["last_probe_at"] = _now()
                entry["addresses"] = list(addresses)
                entry["hostnames"] = list(hostnames)
                hw.append(entry)
            else:
                primary = matched[0]
                for other_group in matched[1:]:
                    _merge_group(primary, other_group)
                    hw.remove(other_group)
                primary["addresses"] = _union(list(primary.get("addresses") or []), addresses)
                primary["hostnames"] = _union(list(primary.get("hostnames") or []), hostnames)
                if _better_grade(grade, primary.get("best_grade")) == grade and grade != primary.get("best_grade"):
                    primary["best_grade"] = grade
                    primary["best_at"] = _now()
                elif primary.get("best_grade") not in GRADE_RANK:
                    primary["best_grade"] = grade
                    primary["best_at"] = _now()
                primary["last_probe_grade"] = grade
                primary["last_probe_at"] = _now()
            self._index_hw(hw)
        # Flag against every group that shares this endpoint, even if protocol is
        # omitted or set to 'other' so a manual row cannot skip the check.
        matched = self._matching_groups(hw, None, addresses, hostnames)
        should, prev, note = _flag_decision(grade, matched)
        extra = _flag_cert_and_fallback(asset, matched)
        if should or extra:
            asset["backslide"] = True
            if prev:
                asset["previous_grade"] = prev
            bits = [n for n in (note, *extra) if n]
            if bits:
                notes = asset.get("notes") or ""
                for bit in bits:
                    if bit not in notes:
                        notes = "; ".join(x for x in (notes, bit) if x)
                asset["notes"] = notes[:1000]
        else:
            asset.pop("backslide", None)
            asset.pop("previous_grade", None)
        if asset.get("source") == "probe" and proto:
            self._record_cert_and_fallback_hw(
                self._matching_groups(hw, proto, addresses, hostnames), asset,
            )

    # assets ---------------------------------------------------------------
    def list_assets(self) -> list[dict]:
        with self._locked(exclusive=False):
            data = self._read()
            hw = data.get("high_water") or []
            return [self._annotate(a, hw) for a in data["assets"]]

    def high_water(self) -> list[dict]:
        with self._locked(exclusive=False):
            return list(self._read().get("high_water") or [])

    def get_asset(self, asset_id: str) -> dict | None:
        return next((a for a in self.list_assets() if a["id"] == asset_id), None)

    def upsert_asset(self, asset: dict) -> dict:
        """Insert, or replace the asset with the same name + location + kind.

        A manual row never replaces a probe-sourced row (raise ValueError).
        A later probe may take over a manual row of the same name+location.
        """
        with self._locked():
            data = self._read()
            loc = asset.get("location")
            if loc:
                original = str(loc).strip()
                asset["location"] = original
                try:
                    ident = canonical_location(original)
                except ScopeError:
                    ident = None
                if ident and ident != original:
                    extra_ids = list(asset.get("resolved_locations") or [])
                    if ident not in extra_ids:
                        extra_ids.insert(0, ident)
                    asset["resolved_locations"] = extra_ids
            extra = asset.get("resolved_locations")
            if isinstance(extra, list):
                asset["resolved_locations"] = [
                    canonical_location(x) or x for x in extra
                ]
            self._apply_high_water(data, asset)
            key = (asset.get("name"), asset.get("location"))
            kind = _row_kind(asset)
            existing_probe = next(
                (a for a in data["assets"]
                 if (a.get("name"), a.get("location")) == key and _row_kind(a) == "probe"),
                None,
            )
            existing_manual = next(
                (a for a in data["assets"]
                 if (a.get("name"), a.get("location")) == key and _row_kind(a) != "probe"),
                None,
            )
            if kind == "probe":
                existing = existing_probe or existing_manual
            elif existing_probe:
                raise ValueError(
                    "cannot overwrite a probe-sourced CBOM asset with a manual row; "
                    "use a different name or pqc_cbom_remove_asset")
            else:
                existing = existing_manual
            if existing:
                asset = {**asset, "id": existing["id"], "created": existing["created"], "updated": _now()}
                data["assets"] = [asset if a["id"] == existing["id"] else a for a in data["assets"]]
            else:
                asset = {**asset, "id": str(uuid.uuid4()), "created": _now(), "updated": _now()}
                data["assets"].append(asset)
            self._write(data)
            return self._annotate(asset, data.get("high_water") or [])

    # Fields an operator may edit in place. Grade, location, protocol and source stay
    # out: they carry probe evidence and backslide identity, so changing them would
    # rewrite measured history. Probe rows accept only descriptive fields.
    EDITABLE_FIELDS = frozenset({
        "name", "owner", "notes", "exception_id", "algorithms", "unknown_algorithms",
        "cipher_suites", "subject", "issuer", "not_after", "sha512_fingerprint",
        "material_type", "size_bits", "storage",
    })
    PROBE_EDITABLE_FIELDS = frozenset({"name", "owner", "notes", "exception_id"})

    def update_asset(self, asset_id: str, changes: dict, clear: list[str] | None = None) -> dict | None:
        """Edit metadata of one asset in place, keeping its id, created time and history.

        ``changes`` sets fields; ``clear`` removes optional fields. Returns the updated
        asset, or None if ``asset_id`` does not exist. Raises ValueError on a field that
        cannot be edited, an edit to measured data on a probe row, an empty edit, or a
        rename that collides with another row at the same location.
        """
        clear = list(clear or [])
        fields = set(changes) | set(clear)
        if not fields:
            raise ValueError("nothing to update; pass at least one field to set or clear")
        bad = sorted(fields - self.EDITABLE_FIELDS)
        if bad:
            raise ValueError(f"field(s) not editable in place: {', '.join(bad)}")
        if "name" in clear:
            raise ValueError("name cannot be cleared")
        both = sorted(set(changes) & set(clear))
        if both:
            raise ValueError(f"cannot both set and clear: {', '.join(both)}")
        with self._locked():
            data = self._read()
            current = next((a for a in data["assets"] if a["id"] == asset_id), None)
            if current is None:
                return None
            if _row_kind(current) == "probe":
                measured = sorted(fields - self.PROBE_EDITABLE_FIELDS)
                if measured:
                    raise ValueError(
                        "probe-sourced assets keep their measured fields; re-run record_probe "
                        f"instead of editing: {', '.join(measured)}")
            new_name = changes.get("name", current.get("name"))
            if new_name != current.get("name") and any(
                    a["id"] != asset_id and (a.get("name"), a.get("location")) == (new_name, current.get("location"))
                    for a in data["assets"]):
                raise ValueError("another asset already has this name at this location")
            updated = {k: v for k, v in current.items() if k not in clear}
            updated.update(changes)
            updated["updated"] = _now()
            data["assets"] = [updated if a["id"] == asset_id else a for a in data["assets"]]
            self._write(data)
            return self._annotate(updated, data.get("high_water") or [])

    def ack_backslide(self, location: str, protocol: str, grade: str,
                      *, actor: str, reason: str,
                      resolved_locations: list[str] | None = None,
                      probe_host: str | None = None) -> dict:
        """Record a human acknowledgement of a pending probe-confirmed drop.

        Audit trail only: acks never suppress a flag, never clear high-water,
        and never expire. They are never dropped; a full log refuses further
        acks rather than evicting. Merging groups unions acks. A location that
        matches more than one pending group is refused (ambiguous); give a
        single IP:port. The first matching group is never chosen silently.
        """
        if grade not in GRADE_RANK:
            raise ValueError("ack grade must be a known grade")
        reason = (reason or "").strip()
        if len(reason) < 3:
            raise ValueError("reason is required")
        actor = (actor or "").strip() or "local-stdio"
        addresses, hostnames, _unparsed = _split_identity(location, resolved_locations, probe_host)
        with self._locked():
            data = self._read()
            hw = data.setdefault("high_water", [])
            if not isinstance(hw, list):
                hw = _as_hw_groups(hw)
                data["high_water"] = hw
                self._index_hw(hw)
            pending = [
                g for g in self._matching_groups(hw, protocol, addresses, hostnames)
                if g.get("best_grade") in GRADE_RANK
                and g.get("last_probe_grade") in GRADE_RANK
                and _grade_worse(g.get("last_probe_grade"), g.get("best_grade"))
            ]
            if not pending:
                raise ValueError("no probe-confirmed drop is pending at this location")
            if len(pending) > 1:
                raise ValueError(
                    "ack location matches more than one high-water group; "
                    "give a single IP:port (ambiguous ack is refused)")
            currents = {e.get("last_probe_grade") for e in pending}
            if grade not in currents:
                raise ValueError(
                    "ack grade must be the current probed grade "
                    f"({', '.join(sorted(str(c) for c in currents if c))})")
            recorded = []
            for entry in pending:
                if entry.get("last_probe_grade") != grade:
                    continue
                acks = list(entry.get("acks") or [])
                if len(acks) >= ACK_LIMIT:
                    raise ValueError(
                        f"ack log is full ({ACK_LIMIT} retained); refuse rather than drop history")
                acks.append({
                    "id": str(uuid.uuid4()),
                    "at": _now(), "actor": actor, "reason": reason[:500], "grade": grade,
                })
                entry["acks"] = acks
                recorded.append(dict(entry))
            self._write(data)
            return {"acks": recorded, "grade": grade, "actor": actor}

    def remove_asset(self, asset_id: str) -> bool:
        """Delete one asset row. High-water groups (backslide history) stay."""
        with self._locked():
            data = self._read()
            before = len(data["assets"])
            data["assets"] = [a for a in data["assets"] if a["id"] != asset_id]
            if len(data["assets"]) == before:
                return False
            self._write(data)
            return True

    # probe history --------------------------------------------------------
    def add_history(self, entry: dict) -> None:
        """Store one history row. Integrity is attached after `at` is set.

        Callers often pass an already-signed `_summary` plus `target`. Those extra
        fields would otherwise invalidate the digest; we strip `integrity` /
        `signed_at` / `nonce`, add `at`, and re-hash/sign the complete row.
        """
        with self._locked():
            data = self._read()
            body = {k: v for k, v in entry.items() if k not in ("integrity", "signed_at", "nonce")}
            body["at"] = _now()
            data["history"].append(attach_integrity(body))
            data["history"] = data["history"][-HISTORY_LIMIT:]
            self._write(data)

    def history(self, limit: int = 50, target: str | None = None) -> list[dict]:
        with self._locked(exclusive=False):
            items = self._read()["history"]
        if target:
            items = [h for h in items if h.get("target") == target]
        return items[-limit:][::-1]

    # last probe run -------------------------------------------------------
    def set_last_run(self, results: list[dict]) -> None:
        with self._locked():
            data = self._read()
            data["last_run"] = {"at": _now(), "results": results}
            self._write(data)

    def last_run(self) -> dict | None:
        with self._locked(exclusive=False):
            return self._read().get("last_run")
