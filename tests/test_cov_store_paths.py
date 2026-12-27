# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Coverage for store.py helpers, path guards, lock handling and fail-closed write paths."""

from __future__ import annotations

import errno
import os
import stat
import types
from pathlib import Path

import pytest

import pqc_posture_mcp.store as sm
from pqc_posture_mcp.scope import ScopeError

needs_dir_fd = pytest.mark.skipif(
    not sm._supports_dir_fd(), reason="os.open has no dir_fd support on this platform (Windows)"
)
needs_fcntl = pytest.mark.skipif(sm.fcntl is None, reason="fcntl.flock is POSIX-only")
posix_modes = pytest.mark.skipif(os.name == "nt", reason="POSIX mode bits are not enforced on Windows")


def _fake_stat(mode: int, uid: int = 0) -> os.stat_result:
    return os.stat_result((mode, 1, 1, 1, uid, 0, 0, 0, 0, 0))


def _symlink_or_skip(target: Path, link: Path) -> None:
    try:
        os.symlink(target, link, target_is_directory=True)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"symlinks unavailable: {exc}")


def _temp_files(directory: Path) -> list[str]:
    return [p.name for p in directory.iterdir() if p.name.startswith(".pqc-")]


def _patch_one_path(monkeypatch, name: str, target: str, result) -> None:
    """Replace os.<name> for one path only; every other call goes to the real function."""
    real = getattr(os, name)

    def fake(path, *args, **kwargs):
        if os.fspath(path) == target:
            if isinstance(result, BaseException):
                raise result
            return result
        return real(path, *args, **kwargs)

    monkeypatch.setattr(os, name, fake)


@pytest.fixture
def st(tmp_path: Path) -> sm.Store:
    return sm.Store(tmp_path / "pqc")


# ---------------------------------------------------------------------------
# grade helpers
# ---------------------------------------------------------------------------


def test_grade_helpers_unknown_and_ordering():
    assert sm._grade_worse("BOGUS", "S") is False
    assert sm._grade_worse("C", None) is False
    assert sm._grade_worse("C", "S") is True
    assert sm._worse_grade("S", "C") == "C"
    assert sm._worse_grade("C", "S") == "C"
    assert sm._worse_grade("H768", None) == "H768"
    assert sm._worse_grade(None, "H768") == "H768"
    assert sm._worse_grade(None, "BOGUS") is None


def test_flag_decision_same_grade_is_not_a_backslide():
    group = {"best_grade": "H768", "last_probe_grade": "H768"}
    assert sm._flag_decision("H768", [group]) == (False, None, None)
    assert sm._flag_decision("C", [group])[0] is True
    # Only a last-probe grade is known (no best): a claim at that grade is not a backslide.
    assert sm._flag_decision("H768", [{"best_grade": None, "last_probe_grade": "H768"}]) == (False, None, None)


# ---------------------------------------------------------------------------
# identity helpers
# ---------------------------------------------------------------------------


def test_canon_loc_falls_back_on_scope_error():
    # Port 99999 is invalid, so canonical_location raises and the stripped text is kept.
    assert sm._canon_loc(" gw.example.com:99999 ") == "gw.example.com:99999"
    assert sm._canon_loc("0xc0000201:443") == "192.0.2.1:443"


def test_add_address_branches(monkeypatch):
    addresses: list[str] = []
    sm._add_address(addresses, "gw.example.com", 443, "gw.example.com:443")
    assert addresses == []  # not an IP literal
    sm._add_address(addresses, "192.0.2.1", 0, "192.0.2.1:0")
    assert addresses == ["192.0.2.1"]  # bad port: bare canonical address
    sm._add_address(addresses, "192.0.2.1", 0, "192.0.2.1:0")
    assert addresses == ["192.0.2.1"]  # no duplicate

    def refuse(_host):
        raise ScopeError("refused")

    monkeypatch.setattr(sm, "canonical_address", refuse)
    sm._add_address(addresses, "192.0.2.2", None, " raw-192.0.2.2 ")
    assert addresses == ["192.0.2.1", "raw-192.0.2.2"]


def test_hostname_ident_and_index_keys():
    assert sm._hostname_ident("") is None
    assert sm._hostname_ident("192.0.2.1:443") is None
    assert sm._hostname_ident("GW.Example.com:443") == ("gw.example.com", 443)
    assert sm._hostname_ident("host name with spaces") == ("host name with spaces", None)
    assert sm._hostname_ident(".") is None
    assert sm._hostname_index_keys("192.0.2.1:443") == ["192.0.2.1:443"]
    assert sm._hostname_index_keys("") == []
    assert sm._hostname_index_keys("gw.example.com:443") == ["gw.example.com", "gw.example.com:443"]


def test_hostnames_overlap_skips_ips_and_mismatches():
    stored = ["192.0.2.1:443", "a.example:443"]
    assert sm._hostnames_overlap(stored, ["192.0.2.9", "b.example", "a.example:80"]) is False
    assert sm._hostnames_overlap(stored, ["192.0.2.9", "a.example:80", "a.example"]) is True
    assert sm._hostnames_overlap(stored, ["a.example:443"]) is True
    assert sm._hostnames_overlap(None, ["a.example"]) is False


def test_split_identity_unparsed_embedded_and_probe_host():
    assert sm._split_identity("gw.example.com:99999", None, None) == ([], ["gw.example.com:99999"], True)
    assert sm._split_identity("1.2.3.4:0", None, None) == (["1.2.3.4"], [], True)
    assert sm._split_identity(None, ["", "192.0.2.9:22"], "gw.example.com") == (
        ["192.0.2.9:22"], ["gw.example.com"], False)
    assert sm._split_identity("host name with spaces", None, "gw.example.com") == (
        [], ["host name with spaces", "gw.example.com"], False)
    # A known location port is carried onto the probe hostname.
    assert sm._split_identity("192.0.2.9:22", None, "gw.example.com") == (
        ["192.0.2.9:22"], ["gw.example.com:22"], False)


def test_ips_and_address_keys_fall_back_when_canonicalisation_fails(monkeypatch):
    assert sm._has_bare_ip(["host name with spaces"]) is False
    keys = sm._address_keys(["host name with spaces", "gw.example.com:443", "127.0.0.1"])
    assert keys == {"host name with spaces", "gw.example.com:443", "ip:127.0.0.1", "loopback:*"}

    def refuse_address(_host):
        raise ScopeError("refused")

    def refuse_endpoint(_ip, _port):
        raise ValueError("refused")

    monkeypatch.setattr(sm, "canonical_address", refuse_address)
    monkeypatch.setattr(sm, "format_endpoint", refuse_endpoint)
    assert sm._ips_of(["192.0.2.1:443"]) == {"192.0.2.1"}
    assert sm._address_keys(["192.0.2.1:443", "192.0.2.2"]) == {"192.0.2.1:443", "ip:192.0.2.2"}


def test_has_bare_ip_when_location_parser_rejects_a_literal(monkeypatch):
    # Defensive branch: parse_location gives up but the text is still an IP literal.
    monkeypatch.setattr(sm, "parse_location", lambda _text, strict=False: None)
    assert sm._has_bare_ip(["192.0.2.1"]) is True
    assert sm._has_bare_ip(["not-an-ip"]) is False


def test_merge_group_keeps_newer_probe_and_better_cert():
    dst = sm._empty_group("tls")
    dst["last_probe_grade"] = "H768"
    dst["last_probe_at"] = "2026-05-01T00:00:00Z"
    dst["best_cert_rank"] = 3
    dst["best_cert_label"] = "ML-DSA-87"
    older = sm._empty_group("tls")
    older["last_probe_grade"] = "C"
    older["last_probe_at"] = "2026-01-01T00:00:00Z"
    older["best_cert_rank"] = 1
    older["best_cert_label"] = "RSA-2048"
    sm._merge_group(dst, older)
    assert dst["best_grade"] is None and dst["best_at"] is None
    assert dst["last_probe_grade"] == "H768"
    assert (dst["best_cert_rank"], dst["best_cert_label"]) == (3, "ML-DSA-87")
    sm._merge_group(dst, sm._empty_group("tls"))  # src without a probe time changes nothing
    assert dst["last_probe_at"] == "2026-05-01T00:00:00Z"
    assert dst["saw_pq_only"] is False


def test_as_hw_groups_skips_protocolless_rows_and_unknown_shapes():
    rows = [{"protocol": "", "best_grade": "S"}, {"protocol": "ssh", "addresses": ["192.0.2.1:22"]}]
    out = sm._as_hw_groups(rows)
    assert [g["protocol"] for g in out] == ["ssh"]
    assert out[0]["addresses"] == ["192.0.2.1:22"]
    assert sm._as_hw_groups(None) == []
    assert sm._as_hw_groups("garbage") == []


def test_cert_and_fallback_notes():
    groups = [
        {"best_cert_rank": 3, "best_cert_label": "ML-DSA-87", "saw_pq_only": False},
        {"best_cert_rank": 1, "best_cert_label": "RSA-2048", "saw_pq_only": True},
    ]
    notes = sm._flag_cert_and_fallback({"cert_rank": 2, "cert_label": "ECDSA-P256"}, groups)
    assert notes[0] == "PQ backslide: certificate ML-DSA-87 -> ECDSA-P256 (no-regression)"
    # No accepted groups on a probe row after a PQ-only high-water: plain fallback note.
    probe_notes = sm._flag_cert_and_fallback({"source": "probe"}, groups)
    assert probe_notes == [sm.fallback_note()]
    assert sm._flag_cert_and_fallback({"source": "manual"}, groups) == []
    assert sm._flag_cert_and_fallback({"source": "probe"}, []) == []


# ---------------------------------------------------------------------------
# flag and stat helpers
# ---------------------------------------------------------------------------


def test_nofollow_flags_without_optional_bits(monkeypatch):
    monkeypatch.delattr(os, "O_CLOEXEC", raising=False)
    monkeypatch.delattr(os, "O_NOFOLLOW", raising=False)
    assert sm._nofollow_flags(1, 2, 4) == 7


def test_dir_walk_flags_without_optional_bits(monkeypatch):
    for name in ("O_PATH", "O_CLOEXEC", "O_DIRECTORY", "O_NOFOLLOW"):
        monkeypatch.delattr(os, name, raising=False)
    assert sm._dir_walk_flags() == os.O_RDONLY
    assert sm._dir_walk_flags(follow=True) == os.O_RDONLY


def test_dir_walk_flags_follow_drops_nofollow():
    if not hasattr(os, "O_NOFOLLOW"):
        assert sm._dir_walk_flags() == sm._dir_walk_flags(follow=True)
    else:
        assert sm._dir_walk_flags() == sm._dir_walk_flags(follow=True) | os.O_NOFOLLOW


def test_check_owned_regular(monkeypatch):
    with pytest.raises(sm.StoreError, match="must be a regular file"):
        sm._check_owned_regular(_fake_stat(stat.S_IFDIR | 0o700), "store file")
    monkeypatch.setattr(os, "getuid", lambda: 4242, raising=False)
    with pytest.raises(sm.StoreError, match="owned by the current user"):
        sm._check_owned_regular(_fake_stat(stat.S_IFREG | 0o600, uid=0), "store file")
    sm._check_owned_regular(_fake_stat(stat.S_IFREG | 0o600, uid=4242), "store file")


def test_lstat_regular_by_path(tmp_path: Path, monkeypatch):
    regular = tmp_path / "f.json"
    regular.write_text("{}", encoding="utf-8")
    assert stat.S_ISREG(sm._lstat_regular(str(regular), "store file").st_mode)
    with pytest.raises(sm.StoreError, match="must be a regular file"):
        sm._lstat_regular(str(tmp_path), "store file")
    link = str(tmp_path / "link.json")
    _patch_one_path(monkeypatch, "lstat", link, _fake_stat(stat.S_IFLNK | 0o777))
    with pytest.raises(sm.StoreError, match="must not be a symlink"):
        sm._lstat_regular(link, "store file")


def test_clear_nonblock_without_fcntl_or_on_error(tmp_path: Path, monkeypatch):
    path = tmp_path / "x"
    path.write_text("x", encoding="utf-8")
    fd = os.open(path, os.O_RDONLY)
    try:
        monkeypatch.setattr(sm, "fcntl", None)
        assert sm._clear_nonblock(fd) is None
        monkeypatch.setattr(sm, "fcntl", types.SimpleNamespace(fcntl=lambda *a: 0))
        assert sm._clear_nonblock(fd) is None  # no F_GETFL: nothing to do

        calls = []

        def broken(*args):
            calls.append(args)
            raise OSError(errno.EBADF, "bad fd")

        monkeypatch.setattr(sm, "fcntl", types.SimpleNamespace(F_GETFL=3, F_SETFL=4, fcntl=broken))
        assert sm._clear_nonblock(fd) is None  # the error is swallowed
        assert calls == [(fd, 3)]
    finally:
        os.close(fd)


@needs_fcntl
def test_clear_nonblock_clears_the_flag(tmp_path: Path):
    path = tmp_path / "x"
    path.write_text("x", encoding="utf-8")
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    try:
        sm._clear_nonblock(fd)
        assert not sm.fcntl.fcntl(fd, sm.fcntl.F_GETFL) & os.O_NONBLOCK
    finally:
        os.close(fd)


def test_symlink_ok_only_for_root_owned():
    assert sm._symlink_ok(_fake_stat(stat.S_IFLNK | 0o777, uid=0)) is True
    assert sm._symlink_ok(_fake_stat(stat.S_IFLNK | 0o777, uid=1000)) is False


# ---------------------------------------------------------------------------
# path component guards
# ---------------------------------------------------------------------------


def test_reject_symlink_components(tmp_path: Path, monkeypatch):
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "lnk"
    _symlink_or_skip(real, link)
    monkeypatch.setattr(sm, "_symlink_ok", lambda _st: False)
    with pytest.raises(sm.StoreError, match="non-root symlink"):
        sm._reject_symlink_components(str(link / "pqc"))
    # `lnk/../real` must still see `lnk`.
    with pytest.raises(sm.StoreError, match="non-root symlink"):
        sm._reject_symlink_components(os.path.join(str(link), "..", "real"))
    monkeypatch.setattr(sm, "_symlink_ok", lambda _st: True)
    assert sm._reject_symlink_components(str(link / "pqc")) is None


def test_reject_symlink_components_unreadable_component(tmp_path: Path, monkeypatch):
    blocked = str(tmp_path / "blocked")
    _patch_one_path(monkeypatch, "lstat", blocked, PermissionError(errno.EACCES, "denied"))
    with pytest.raises(sm.StoreError, match="could not be opened"):
        sm._reject_symlink_components(os.path.join(blocked, "pqc"))


@needs_dir_fd
def test_open_dir_component_errors(tmp_path: Path):
    regular = tmp_path / "file"
    regular.write_text("x", encoding="utf-8")
    real = tmp_path / "real"
    real.mkdir()
    _symlink_or_skip(real, tmp_path / "lnk")
    parent = os.open(str(tmp_path), sm._dir_walk_flags())
    try:
        with pytest.raises(sm.StoreError, match="not a directory"):
            sm._open_dir_component(parent, "file")
        with pytest.raises(sm.StoreError, match="could not be opened"):
            sm._open_dir_component(parent, "missing")
        # A real symlink component always fails closed. Linux O_PATH|O_NOFOLLOW|O_DIRECTORY reports
        # ENOTDIR for a symlink; BSD/macOS O_NOFOLLOW reports ELOOP.
        with pytest.raises(sm.StoreError, match="not a directory|non-root symlink"):
            sm._open_dir_component(parent, "lnk")
    finally:
        os.close(parent)


@needs_dir_fd
def test_open_dir_component_eloop_symlink_policy(tmp_path: Path, monkeypatch):
    """ELOOP (BSD/macOS O_NOFOLLOW on a symlink): refuse non-root links, follow root-owned ones."""
    real = tmp_path / "real"
    real.mkdir()
    _symlink_or_skip(real, tmp_path / "lnk")
    _symlink_or_skip(tmp_path / "nowhere", tmp_path / "dangling")
    real_open = os.open
    nofollow = getattr(os, "O_NOFOLLOW", 0)

    def bsd_open(path, flags, *args, **kwargs):
        if os.path.basename(os.fspath(path)) in ("lnk", "dangling") and flags & nofollow:
            raise OSError(errno.ELOOP, "too many levels of symbolic links")
        return real_open(path, flags, *args, **kwargs)

    parent = real_open(str(tmp_path), sm._dir_walk_flags())
    try:
        monkeypatch.setattr(os, "open", bsd_open)
        monkeypatch.setattr(sm, "_symlink_ok", lambda _st: False)
        with pytest.raises(sm.StoreError, match="non-root symlink"):
            sm._open_dir_component(parent, "lnk")
        with pytest.raises(sm.StoreError, match="non-root symlink"):
            sm._open_dir_component(None, str(tmp_path / "lnk"))

        monkeypatch.setattr(sm, "_symlink_ok", lambda _st: True)
        want = os.stat(real)
        for fd in (sm._open_dir_component(parent, "lnk"), sm._open_dir_component(None, str(tmp_path / "lnk"))):
            try:
                got = os.fstat(fd)
                assert (got.st_dev, got.st_ino) == (want.st_dev, want.st_ino)
            finally:
                os.close(fd)
        with pytest.raises(sm.StoreError, match="could not be opened"):
            sm._open_dir_component(parent, "dangling")
        # ELOOP on something that is not a symlink at all is refused too.
        (tmp_path / "plain").mkdir()

        def eloop_plain(path, flags, *args, **kwargs):
            if path == "plain":
                raise OSError(errno.ELOOP, "loop")
            return real_open(path, flags, *args, **kwargs)

        monkeypatch.setattr(os, "open", eloop_plain)
        with pytest.raises(sm.StoreError, match="non-root symlink"):
            sm._open_dir_component(parent, "plain")
    finally:
        os.close(parent)


@needs_dir_fd
def test_open_dir_component_stat_fails_after_eloop(tmp_path: Path, monkeypatch):
    real_open = os.open

    def eloop_open(path, flags, *args, **kwargs):
        if path == "ghost":
            raise OSError(errno.ELOOP, "too many levels of symbolic links")
        return real_open(path, flags, *args, **kwargs)

    parent = real_open(str(tmp_path), sm._dir_walk_flags())
    try:
        monkeypatch.setattr(os, "open", eloop_open)
        # The entry vanished between open and stat: fail closed.
        with pytest.raises(sm.StoreError, match="could not be opened"):
            sm._open_dir_component(parent, "ghost")
    finally:
        os.close(parent)


def test_open_verified_dir_without_dir_fd(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(sm, "_supports_dir_fd", lambda: False)
    assert sm._open_verified_dir(str(tmp_path)) is None
    with pytest.raises(sm.StoreError, match="is not readable"):
        sm._open_verified_dir(str(tmp_path / "missing"))
    regular = tmp_path / "file"
    regular.write_text("x", encoding="utf-8")
    with pytest.raises(sm.StoreError, match="must be a directory"):
        sm._open_verified_dir(str(regular))
    # A root-owned symlink is allowed as an ancestor but never as the store directory itself.
    real = tmp_path / "real"
    real.mkdir()
    _symlink_or_skip(real, tmp_path / "lnk")
    monkeypatch.setattr(sm, "_symlink_ok", lambda _st: True)
    with pytest.raises(sm.StoreError, match="must not be a symlink"):
        sm._open_verified_dir(str(tmp_path / "lnk"))


@pytest.mark.skipif(os.name == "nt", reason="Windows reports a missing path, not ENOTDIR, under a file")
def test_open_verified_dir_without_dir_fd_under_a_file(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(sm, "_supports_dir_fd", lambda: False)
    monkeypatch.setattr(sm, "_reject_symlink_components", lambda _p: None)
    regular = tmp_path / "file"
    regular.write_text("x", encoding="utf-8")
    with pytest.raises(sm.StoreError, match="not a directory"):
        sm._open_verified_dir(str(regular / "child"))


@needs_dir_fd
def test_open_verified_dir_refuses_a_file_and_closes_the_walk(tmp_path: Path, monkeypatch):
    regular = tmp_path / "file"
    regular.write_text("x", encoding="utf-8")
    # Without O_DIRECTORY the walk can open a regular file; the final fstat must refuse it.
    monkeypatch.delattr(os, "O_DIRECTORY", raising=False)
    with pytest.raises(sm.StoreError, match="must be a directory"):
        sm._open_verified_dir(str(regular))
    monkeypatch.undo()
    with pytest.raises(sm.StoreError, match="not a directory"):
        sm._open_verified_dir(str(regular))
    fd = sm._open_verified_dir(str(tmp_path))
    try:
        assert stat.S_ISDIR(os.fstat(fd).st_mode)
    finally:
        os.close(fd)


# ---------------------------------------------------------------------------
# directory mode
# ---------------------------------------------------------------------------


def test_tighten_dir_mode_refuses_symlink_and_reparse_point(tmp_path: Path, monkeypatch):
    target = str(tmp_path / "d")
    _patch_one_path(monkeypatch, "lstat", target, _fake_stat(stat.S_IFLNK | 0o777))
    with pytest.raises(sm.StoreError, match="must not be a symlink"):
        sm._tighten_dir_mode(target)
    monkeypatch.undo()
    junction = types.SimpleNamespace(
        st_mode=stat.S_IFDIR | 0o700, st_uid=0, st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT)
    _patch_one_path(monkeypatch, "lstat", target, junction)
    with pytest.raises(sm.StoreError, match="symlink or junction"):
        sm._tighten_dir_mode(target)


@posix_modes
def test_tighten_dir_mode_chmods_own_writable_dir(tmp_path: Path):
    assert stat.S_IMODE(tmp_path.stat().st_mode) & 0o077 == 0
    d = tmp_path / "open"
    d.mkdir()
    os.chmod(d, 0o777)  # noqa: S103 - world-writable on purpose: the guard under test must tighten it
    sm._tighten_dir_mode(str(d))
    assert stat.S_IMODE(os.lstat(d).st_mode) == 0o700
    os.chmod(d, 0o750)  # noqa: S103 - 0750 is an accepted mode the guard must leave alone
    sm._tighten_dir_mode(str(d))
    assert stat.S_IMODE(os.lstat(d).st_mode) == 0o750


@posix_modes
def test_store_refuses_unverifiable_posix_ownership(tmp_path: Path, monkeypatch):
    assert stat.S_IMODE(tmp_path.stat().st_mode) & 0o077 == 0
    d = tmp_path / "open"
    d.mkdir()
    os.chmod(d, 0o777)  # noqa: S103 - world-writable on purpose for the guard under test
    monkeypatch.delattr(os, "getuid")
    with pytest.raises(sm.StoreError, match="without getuid"):
        sm.Store(d)
    with pytest.raises(sm.StoreError, match="without getuid"):
        sm._check_owned_regular(_fake_stat(stat.S_IFREG | 0o600), "store")
    assert not list(d.iterdir())
    assert stat.S_IMODE(os.lstat(d).st_mode) == 0o777


@posix_modes
def test_tighten_dir_mode_refuses_writable_dir_owned_by_others(tmp_path: Path, monkeypatch):
    target = str(tmp_path / "shared")
    monkeypatch.setattr(os, "getuid", lambda: 4242)
    _patch_one_path(monkeypatch, "lstat", target, _fake_stat(stat.S_IFDIR | 0o777, uid=0))
    with pytest.raises(sm.StoreError, match="root-owned 0755 is allowed") as root_exc:
        sm._tighten_dir_mode(target)
    assert "group- or world-writable" in str(root_exc.value)
    _patch_one_path(monkeypatch, "lstat", target, _fake_stat(stat.S_IFDIR | 0o775, uid=1000))
    with pytest.raises(sm.StoreError) as other_exc:
        sm._tighten_dir_mode(target)
    assert "root-owned" not in str(other_exc.value)


# ---------------------------------------------------------------------------
# Store construction
# ---------------------------------------------------------------------------


def test_store_refuses_root_owned_symlink_as_directory(tmp_path: Path, monkeypatch):
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "lnk"
    _symlink_or_skip(real, link)
    monkeypatch.setattr(sm, "_symlink_ok", lambda _st: True)
    with pytest.raises(sm.StoreError, match="must not be a symlink"):
        sm.Store(link)


def test_store_refuses_when_realpath_is_a_symlink(tmp_path: Path, monkeypatch):
    target = tmp_path / "target"
    target.mkdir()
    link = tmp_path / "lnk"
    _symlink_or_skip(target, link)
    wanted = tmp_path / "pqc"
    real_realpath = os.path.realpath
    monkeypatch.setattr(sm, "_symlink_ok", lambda _st: True)
    monkeypatch.setattr(
        os.path, "realpath",
        lambda p, *a, **k: str(link) if os.fspath(p) == str(wanted) else real_realpath(p, *a, **k))
    with pytest.raises(sm.StoreError, match="must not be a symlink"):
        sm.Store(wanted)


@pytest.mark.parametrize(("exc", "needle"), [
    (NotADirectoryError(errno.ENOTDIR, "not a dir"), "is not a directory"),
    (PermissionError(errno.EACCES, "denied"), "is not writable"),
    (OSError(errno.EIO, "io error"), "could not be created"),
])
def test_store_mkdir_errors_fail_closed(tmp_path: Path, monkeypatch, exc, needle):
    def broken_mkdir(self, *args, **kwargs):
        raise exc

    monkeypatch.setattr(Path, "mkdir", broken_mkdir)
    with pytest.raises(sm.StoreError, match=needle):
        sm.Store(tmp_path / "pqc")


def test_store_without_dir_fd_support_round_trips(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(sm, "_supports_dir_fd", lambda: False)
    s = sm.Store(tmp_path / "pqc")
    row = s.upsert_asset({"name": "gw", "location": "192.0.2.10:443", "protocol": "tls",
                          "source": "probe", "grade": "H768"})
    assert s.get_asset(row["id"])["grade"] == "H768"
    assert s.high_water()[0]["best_grade"] == "H768"
    assert (tmp_path / "pqc" / "pqc-store.json").is_file()
    assert _temp_files(tmp_path / "pqc") == []


def test_store_without_dir_fd_cleans_temp_on_failure(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(sm, "_supports_dir_fd", lambda: False)
    s = sm.Store(tmp_path / "pqc")
    real_check = sm._check_owned_regular

    def refuse_temp(st_res, what):
        if what == "temp store file":
            raise sm.StoreError("temp store file must be owned by the current user")
        real_check(st_res, what)

    monkeypatch.setattr(sm, "_check_owned_regular", refuse_temp)
    with pytest.raises(sm.StoreError, match="temp store file"):
        s.set_last_run([{"ok": True}])
    assert _temp_files(tmp_path / "pqc") == []
    assert not (tmp_path / "pqc" / "pqc-store.json").exists()


# ---------------------------------------------------------------------------
# lock file and locking
# ---------------------------------------------------------------------------


def test_open_lock_without_o_nonblock(st: sm.Store, monkeypatch):
    monkeypatch.delattr(os, "O_NONBLOCK", raising=False)
    row = st.upsert_asset({"name": "gw", "location": "192.0.2.11:443", "protocol": "tls",
                           "source": "probe", "grade": "S"})
    assert st.list_assets()[0]["id"] == row["id"]


def test_open_lock_open_error_is_store_error(st: sm.Store, monkeypatch):
    def denied(self, name, flags, mode=0o600):
        raise PermissionError(errno.EACCES, "denied")

    monkeypatch.setattr(sm.Store, "_open_in_dir", denied)
    with pytest.raises(sm.StoreError, match="store lock is not writable"):
        st.list_assets()
    assert st._lock.acquire(blocking=False)  # the thread lock was released
    st._lock.release()


def test_open_lock_refuses_foreign_owner(st: sm.Store, monkeypatch):
    monkeypatch.setattr(os, "getuid", lambda: 4242, raising=False)
    with pytest.raises(sm.StoreError, match="store lock must be owned by the current user"):
        st.list_assets()


def test_thread_lock_timeout(st: sm.Store, monkeypatch):
    monkeypatch.setattr(sm, "LOCK_TIMEOUT_S", 0)
    assert st._lock.acquire()
    try:
        with pytest.raises(sm.StoreError, match="timed out"):
            st.list_assets()
    finally:
        st._lock.release()


@needs_fcntl
def test_flock_contention_times_out(st: sm.Store, monkeypatch):
    st.list_assets()  # creates the lock file
    holder = os.open(st._lock_path, os.O_RDWR)
    try:
        sm.fcntl.flock(holder, sm.fcntl.LOCK_EX | sm.fcntl.LOCK_NB)
        monkeypatch.setattr(sm, "LOCK_TIMEOUT_S", 0)
        with pytest.raises(sm.StoreError, match="store lock timed out"):
            st.list_assets()
    finally:
        os.close(holder)
    assert st.list_assets() == []


class _Clock:
    """Deterministic monotonic clock; sleep advances it."""

    def __init__(self) -> None:
        self.now = 100.0
        self.sleeps: list[float] = []

    def monotonic(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


def _fake_fcntl(flock):
    return types.SimpleNamespace(LOCK_SH=1, LOCK_EX=2, LOCK_NB=4, LOCK_UN=8, flock=flock)


def test_lock_backend_loaders_require_the_complete_api():
    complete_fcntl = types.SimpleNamespace(
        F_GETFL=1, F_SETFL=2, LOCK_EX=4, LOCK_SH=8, LOCK_NB=16, LOCK_UN=32,
        fcntl=lambda fd, command, argument=None: 0, flock=lambda fd, operation: None,
    )
    complete_msvcrt = types.SimpleNamespace(
        LK_NBLCK=1, LK_UNLCK=2, locking=lambda fd, mode, nbytes: None,
    )
    partial_fcntl = types.SimpleNamespace(LOCK_EX=1, flock=lambda fd, operation: None)
    partial_msvcrt = types.SimpleNamespace(LK_NBLCK=1)
    assert sm._load_fcntl_backend(complete_fcntl) is complete_fcntl
    assert sm._load_msvcrt_backend(complete_msvcrt) is complete_msvcrt
    assert sm._load_fcntl_backend(partial_fcntl) is None
    assert sm._load_msvcrt_backend(partial_msvcrt) is None


def test_flock_retries_then_succeeds(st: sm.Store, monkeypatch):
    clock = _Clock()
    attempts = []

    def flock(fd, how):
        attempts.append(how)
        if len(attempts) == 1:
            raise BlockingIOError(errno.EAGAIN, "busy")

    monkeypatch.setattr(sm, "time", clock)
    monkeypatch.setattr(sm, "fcntl", _fake_fcntl(flock))
    st._flock(7, exclusive=True)
    assert attempts == [2 | 4, 2 | 4]
    assert clock.sleeps == [0.02]


def test_flock_times_out_and_hard_errors(st: sm.Store, monkeypatch):
    clock = _Clock()

    def busy(fd, how):
        clock.now += 1.0
        raise BlockingIOError(errno.EWOULDBLOCK, "busy")

    monkeypatch.setattr(sm, "time", clock)
    monkeypatch.setattr(sm, "fcntl", _fake_fcntl(busy))
    with pytest.raises(sm.StoreError, match=r"timed out after 10s"):
        st._flock(7, exclusive=False)

    def bad(fd, how):
        raise OSError(errno.EBADF, "bad fd")

    monkeypatch.setattr(sm, "fcntl", _fake_fcntl(bad))
    with pytest.raises(sm.StoreError, match="store lock failed"):
        st._flock(7, exclusive=True)


def test_funlock_swallows_errors(st: sm.Store, monkeypatch):
    calls = []

    def bad(fd, how):
        calls.append(how)
        raise OSError(errno.EBADF, "bad fd")

    monkeypatch.setattr(sm, "fcntl", _fake_fcntl(bad))
    assert st._funlock(7) is None
    assert calls == [8]


def _fake_msvcrt(locking):
    return types.SimpleNamespace(LK_NBLCK=2, LK_UNLCK=0, locking=locking)


def test_msvcrt_lock_retry_timeout_and_unlock(st: sm.Store, tmp_path: Path, monkeypatch):
    path = tmp_path / "lockfile"
    path.write_bytes(b"\0")
    fd = os.open(path, os.O_RDWR)
    try:
        clock = _Clock()
        calls = []

        def locking(lfd, mode, nbytes):
            calls.append((lfd, mode, nbytes))
            if len(calls) == 1:
                raise OSError(errno.EACCES, "locked")

        monkeypatch.setattr(sm, "fcntl", None)
        monkeypatch.setattr(sm, "msvcrt", _fake_msvcrt(locking))
        monkeypatch.setattr(sm, "time", clock)
        st._flock(fd, exclusive=True)
        assert calls == [(fd, 2, 1), (fd, 2, 1)]
        assert clock.sleeps == [0.02]
        st._funlock(fd)
        assert calls[-1] == (fd, 0, 1)

        def always_locked(lfd, mode, nbytes):
            clock.now += 5.0
            raise OSError(errno.EACCES, "locked")

        monkeypatch.setattr(sm, "msvcrt", _fake_msvcrt(always_locked))
        with pytest.raises(sm.StoreError, match="timed out"):
            st._flock(fd, exclusive=False)
        assert st._funlock(fd) is None  # unlock errors are swallowed
    finally:
        os.close(fd)


def test_no_lock_backend_fails_closed(st: sm.Store, monkeypatch):
    st.set_last_run(["before"])
    store_before = st.file.read_bytes()
    monkeypatch.setattr(sm, "fcntl", None)
    monkeypatch.setattr(sm, "msvcrt", None)
    with pytest.raises(sm.StoreError, match="locking is unsupported"):
        st.last_run()
    with pytest.raises(sm.StoreError, match="locking is unsupported"):
        st.set_last_run(["after"])
    assert st.file.read_bytes() == store_before


# ---------------------------------------------------------------------------
# store directory re-verification
# ---------------------------------------------------------------------------


def test_replaced_store_directory_is_refused(st: sm.Store, tmp_path: Path):
    st.set_last_run([])
    os.rename(st.dir, tmp_path / "moved")
    os.mkdir(st.dir)
    with pytest.raises(sm.StoreError, match="was replaced"):
        st.last_run()
    assert st._lock.acquire(blocking=False)
    st._lock.release()


@pytest.mark.parametrize(("mode", "needle"), [
    (stat.S_IFLNK | 0o777, "must not be a symlink"),
    (stat.S_IFREG | 0o600, "must be a directory"),
])
def test_open_store_dir_by_path_refuses_swapped_entry(st: sm.Store, monkeypatch, mode, needle):
    monkeypatch.setattr(sm, "_open_verified_dir", lambda _p: None)
    _patch_one_path(monkeypatch, "lstat", os.fspath(st.dir), _fake_stat(mode))
    with pytest.raises(sm.StoreError, match=needle):
        st._open_store_dir()


def test_open_store_dir_by_path_missing_and_replaced(st: sm.Store, monkeypatch):
    monkeypatch.setattr(sm, "_open_verified_dir", lambda _p: None)
    assert st._open_store_dir() is None
    st._dir_id = (-1, -1)
    with pytest.raises(sm.StoreError, match="was replaced"):
        st._open_store_dir()
    os.rmdir(st.dir)
    with pytest.raises(sm.StoreError, match="is not readable"):
        st._open_store_dir()


@needs_dir_fd
@pytest.mark.parametrize(("fake", "needle"), [
    (OSError(errno.EIO, "io"), "is not readable"),
    (_fake_stat(stat.S_IFLNK | 0o777), "must not be a symlink"),
    (_fake_stat(stat.S_IFREG | 0o600), "must be a directory"),
])
def test_open_store_dir_by_fd_closes_on_refusal(st: sm.Store, monkeypatch, fake, needle):
    opened = []
    real_verified = sm._open_verified_dir
    real_fstat = os.fstat

    def verified(path):
        fd = real_verified(path)
        opened.append(fd)
        return fd

    def fstat(fd):
        if opened and fd == opened[0]:
            if isinstance(fake, BaseException):
                raise fake
            return fake
        return real_fstat(fd)

    monkeypatch.setattr(sm, "_open_verified_dir", verified)
    monkeypatch.setattr(os, "fstat", fstat)
    with pytest.raises(sm.StoreError, match=needle):
        st._open_store_dir()
    monkeypatch.undo()
    with pytest.raises(OSError):
        os.fstat(opened[0])  # the directory fd was closed


# ---------------------------------------------------------------------------
# read and write paths
# ---------------------------------------------------------------------------


def test_read_and_write_without_o_nonblock(st: sm.Store, monkeypatch):
    st.add_history({"target": "gw"})
    monkeypatch.delattr(os, "O_NONBLOCK", raising=False)
    st.add_history({"target": "gw"})
    assert len(st.history(target="gw")) == 2


def test_read_treats_vanished_store_file_as_empty(st: sm.Store, monkeypatch):
    st.set_last_run([{"ok": True}])
    real_open = sm.Store._open_in_dir

    def vanish(self, name, flags, mode=0o600):
        if name == sm._STORE_FILE:
            raise FileNotFoundError(errno.ENOENT, "gone")
        return real_open(self, name, flags, mode)

    monkeypatch.setattr(sm.Store, "_open_in_dir", vanish)
    assert st.last_run() is None
    assert st.list_assets() == []


def test_read_open_error_is_store_error(st: sm.Store, monkeypatch):
    st.set_last_run([])
    real_open = sm.Store._open_in_dir

    def denied(self, name, flags, mode=0o600):
        if name == sm._STORE_FILE:
            raise PermissionError(errno.EACCES, "denied")
        return real_open(self, name, flags, mode)

    monkeypatch.setattr(sm.Store, "_open_in_dir", denied)
    with pytest.raises(sm.StoreError, match="store file is not writable"):
        st.last_run()


def test_read_refuses_foreign_store_file(st: sm.Store, monkeypatch):
    st.set_last_run([{"ok": True}])
    real_check = sm._check_owned_regular

    def refuse_store(st_res, what):
        if what == "store file":
            raise sm.StoreError("store file must be owned by the current user")
        real_check(st_res, what)

    monkeypatch.setattr(sm, "_check_owned_regular", refuse_store)
    with pytest.raises(sm.StoreError, match="store file must be owned"):
        st.last_run()
    monkeypatch.undo()
    assert st.last_run()["results"] == [{"ok": True}]


def test_write_gives_up_after_temp_name_collisions(st: sm.Store, monkeypatch):
    attempts = []
    real_open = sm.Store._open_in_dir

    def collide(self, name, flags, mode=0o600):
        if name.startswith(".pqc-"):
            attempts.append(name)
            raise FileExistsError(errno.EEXIST, "exists")
        return real_open(self, name, flags, mode)

    monkeypatch.setattr(sm.Store, "_open_in_dir", collide)
    with pytest.raises(sm.StoreError, match="could not create a temp store file"):
        st.set_last_run([])
    assert len(attempts) == 32
    assert len(set(attempts)) == 32


def test_write_temp_open_error_is_store_error(st: sm.Store, monkeypatch):
    real_open = sm.Store._open_in_dir

    def readonly(self, name, flags, mode=0o600):
        if name.startswith(".pqc-"):
            raise OSError(errno.EROFS, "read-only file system")
        return real_open(self, name, flags, mode)

    monkeypatch.setattr(sm.Store, "_open_in_dir", readonly)
    with pytest.raises(sm.StoreError, match="temp store file is not writable"):
        st.set_last_run([])


def test_write_failure_removes_temp_file(st: sm.Store, monkeypatch):
    st.set_last_run([{"run": 1}])
    real_check = sm._check_owned_regular

    def refuse_temp(st_res, what):
        if what == "temp store file":
            raise sm.StoreError("temp store file must be owned by the current user")
        real_check(st_res, what)

    monkeypatch.setattr(sm, "_check_owned_regular", refuse_temp)
    with pytest.raises(sm.StoreError, match="temp store file"):
        st.set_last_run([{"run": 2}])
    assert _temp_files(st.dir) == []
    monkeypatch.undo()
    assert st.last_run()["results"] == [{"run": 1}]


@needs_dir_fd
def test_write_failure_falls_back_to_path_unlink(st: sm.Store, monkeypatch):
    st.set_last_run([{"run": 1}])
    real_check = sm._check_owned_regular
    real_unlink = os.unlink
    fd_unlinks = []

    def refuse_temp(st_res, what):
        if what == "temp store file":
            raise sm.StoreError("temp store file must be owned by the current user")
        real_check(st_res, what)

    def unlink(path, *, dir_fd=None):
        if dir_fd is not None:
            fd_unlinks.append(path)
            raise OSError(errno.EBUSY, "busy")
        return real_unlink(path)

    monkeypatch.setattr(sm, "_check_owned_regular", refuse_temp)
    monkeypatch.setattr(os, "unlink", unlink)
    with pytest.raises(sm.StoreError, match="temp store file"):
        st.set_last_run([{"run": 2}])
    assert len(fd_unlinks) == 1
    assert _temp_files(st.dir) == []


def test_write_refuses_store_file_swapped_for_directory(st: sm.Store):
    st.set_last_run([{"run": 1}])
    with st._locked():
        data = st._read()
        os.remove(st.file)
        os.mkdir(st.file)
        data["last_run"] = {"run": 2}
        with pytest.raises(sm.StoreError, match="store file must be a regular file"):
            st._write(data)
    assert _temp_files(st.dir) == []
    assert st.file.is_dir()


# ---------------------------------------------------------------------------
# high-water matching and annotation
# ---------------------------------------------------------------------------


def test_matching_groups_ignores_stale_index_protocol_and_non_matches(st: sm.Store):
    hw = [sm._empty_group("tls")]
    hw[0]["addresses"] = ["127.0.0.1:443"]
    st._index_hw(hw)
    # Loopback:* is indexed, but a different loopback IP with no port is not the same endpoint.
    assert st._matching_groups(hw, None, ["127.0.0.2"], []) == []
    assert st._matching_groups(hw, "ssh", ["127.0.0.1:443"], []) == []
    assert st._matching_groups(hw, "tls", ["127.0.0.1:443"], []) == [hw[0]]
    st._hw_by_addr["ip:192.0.2.77"] = [5, -1]
    assert st._matching_groups(hw, None, ["192.0.2.77"], []) == []


def test_unparsed_location_is_kept_and_marked(st: sm.Store):
    row = st.upsert_asset({"name": "legacy", "location": "gw.example.com:99999", "source": "manual",
                           "grade": "C"})
    assert row["location"] == "gw.example.com:99999"
    assert "resolved_locations" not in row
    listed = st.list_assets()[0]
    assert listed["identity_unparsed"] is True
    assert listed["legacy_location"] is True


def test_list_assets_flags_older_manual_row_against_new_probe(st: sm.Store):
    st.upsert_asset({"name": "manual", "location": "192.0.2.30:443", "protocol": "tls",
                     "source": "manual", "grade": "C", "notes": "entered by hand"})
    st.upsert_asset({"name": "probe", "location": "192.0.2.30:443", "protocol": "tls",
                     "source": "probe", "grade": "S"})
    manual = next(a for a in st.list_assets() if a["name"] == "manual")
    assert manual["backslide"] is True
    assert manual["previous_grade"] == "S"
    assert manual["notes"] == "entered by hand; PQ backslide: S -> C (no-regression)"


def test_probe_without_known_grade_creates_no_high_water(st: sm.Store):
    row = st.upsert_asset({"name": "gw", "location": "192.0.2.31:443", "protocol": "tls",
                           "source": "probe", "grade": None})
    assert "backslide" not in row
    assert st.high_water() == []


def test_asset_without_identity_skips_high_water(st: sm.Store):
    row = st.upsert_asset({"name": "inventory-only", "source": "probe", "protocol": "tls", "grade": "S"})
    assert st.high_water() == []
    assert row["created"] and row["id"]


def test_apply_high_water_migrates_legacy_dict(st: sm.Store):
    data = {"high_water": {"tls|192.0.2.40:443": {"best_grade": "S", "last_probe_grade": "S"}}}
    asset = {"name": "gw", "location": "192.0.2.40:443", "protocol": "tls", "source": "probe", "grade": "C"}
    st._apply_high_water(data, asset)
    assert isinstance(data["high_water"], list)
    assert data["high_water"][0]["best_grade"] == "S"
    assert data["high_water"][0]["last_probe_grade"] == "C"
    assert asset["backslide"] is True
    assert asset["previous_grade"] == "S"


def test_repeated_backslide_does_not_duplicate_note(st: sm.Store):
    base = {"name": "gw", "location": "192.0.2.41:443", "protocol": "tls", "source": "probe"}
    st.upsert_asset({**base, "grade": "S"})
    first = st.upsert_asset({**base, "grade": "C"})
    again = st.upsert_asset({**base, "grade": "C", "notes": first["notes"]})
    assert again["notes"] == first["notes"]
    assert again["notes"].count("PQ backslide") == 1


def test_upsert_canonicalises_locations(st: sm.Store):
    row = st.upsert_asset({"name": "octal", "location": "0xc0000201:443", "source": "manual",
                           "resolved_locations": ["192.0.2.1:443"]})
    assert row["location"] == "0xc0000201:443"
    assert row["resolved_locations"] == ["192.0.2.1:443"]
    mixed = st.upsert_asset({"name": "mixed", "location": " GW.Example.com:443 ", "source": "manual"})
    assert mixed["location"] == "GW.Example.com:443"
    assert mixed["resolved_locations"] == ["gw.example.com:443"]
    noloc = st.upsert_asset({"name": "noloc", "source": "manual", "resolved_locations": ["0xc0000202:22"]})
    assert noloc["resolved_locations"] == ["192.0.2.2:22"]


def test_ack_refuses_ambiguous_location(st: sm.Store):
    ip = {"name": "by-ip", "location": "192.0.2.50:443", "protocol": "tls", "source": "probe"}
    host = {"name": "by-host", "location": "gw.example.com:443", "protocol": "tls", "source": "probe"}
    for row in (ip, host):
        st.upsert_asset({**row, "grade": "S"})
        st.upsert_asset({**row, "grade": "C"})
    assert len(st.high_water()) == 2
    with pytest.raises(ValueError, match="more than one high-water group"):
        st.ack_backslide("192.0.2.50:443", "tls", "C", actor="ops", reason="change window",
                         probe_host="gw.example.com")
    res = st.ack_backslide("192.0.2.50:443", "tls", "C", actor="", reason="change window")
    assert res["actor"] == "local-stdio"
    assert len(res["acks"]) == 1


def test_ack_log_full_is_refused(st: sm.Store, monkeypatch):
    base = {"name": "gw", "location": "192.0.2.51:443", "protocol": "tls", "source": "probe"}
    st.upsert_asset({**base, "grade": "S"})
    st.upsert_asset({**base, "grade": "C"})
    monkeypatch.setattr(sm, "ACK_LIMIT", 1)
    st.ack_backslide("192.0.2.51:443", "tls", "C", actor="ops", reason="first ack")
    with pytest.raises(ValueError, match="ack log is full"):
        st.ack_backslide("192.0.2.51:443", "tls", "C", actor="ops", reason="second ack")
    assert len(st.high_water()[0]["acks"]) == 1
