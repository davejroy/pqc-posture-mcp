# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Deadline.remaining() never reports more time than the budget it was given."""

import subprocess

import pytest

from pqc_posture_mcp import deadline as deadline_mod
from pqc_posture_mcp import tls_handshake
from pqc_posture_mcp.deadline import Deadline

# At these clock readings (t + 0.4) - t rounds to slightly MORE than 0.4 in IEEE 754 doubles.
# A coarse clock (Windows ticks about every 15.6 ms) returns the same reading for after() and
# remaining(), so the rounding shows up there; fine-grained clocks hide it.
OVERSHOOT_TICKS = [10.0, 100.0, 3600.0, 50000.5]


@pytest.mark.parametrize("tick", OVERSHOOT_TICKS)
def test_rounding_overshoots_at_these_ticks(tick):
    assert (tick + 0.4) - tick > 0.4  # the float fact the fix guards against


@pytest.mark.parametrize("tick", OVERSHOOT_TICKS)
def test_remaining_never_exceeds_budget_on_a_frozen_clock(monkeypatch, tick):
    monkeypatch.setattr(deadline_mod.time, "monotonic", lambda: tick)
    d = Deadline.after(0.4)
    assert d.remaining() <= 0.4


def test_capability_probe_timeout_stays_within_budget_on_a_frozen_clock(monkeypatch):
    """Reproduces, with a frozen clock, the assertion that test_capability_checks_are_cached_and_deadline_bound makes."""
    monkeypatch.setattr(deadline_mod.time, "monotonic", lambda: 100.0)
    tls_handshake.clear_capability_cache()
    seen: list[float | None] = []

    def fake_run(cmd, *a, **kw):
        seen.append(kw.get("timeout"))
        return subprocess.CompletedProcess(cmd, 1, b"", b"")

    monkeypatch.setattr(tls_handshake.subprocess, "run", fake_run)
    tls_handshake._openssl35_python(Deadline.after(0.4))
    tls_handshake.clear_capability_cache()
    assert seen, "expected at least one capability probe"
    assert all(t is not None and t <= 0.4 for t in seen), seen


def test_remaining_still_counts_down_and_expires(monkeypatch):
    now = [50.0]
    monkeypatch.setattr(deadline_mod.time, "monotonic", lambda: now[0])
    d = Deadline.after(1.0)
    now[0] = 50.25
    assert d.remaining() == pytest.approx(0.75)
    assert not d.expired()
    now[0] = 51.0
    assert d.expired()
    with pytest.raises(deadline_mod.DeadlineExceeded):
        d.remaining()


def test_direct_construction_keeps_working():
    d = Deadline(float("inf"))
    assert d.remaining() == float("inf")
