# Copyright 2026 Tyrvant Technologies LLC / The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Learning-Augmented Gittins / SRPT Probe Scheduler with AIMD Concurrency Control.

Mathematical design:
- **Learning-Augmented SRPT / Gittins Index Priority:** Each probe job is assigned a
  priority index combining an empirical latency prior ``E[T_i]`` (from probe history or
  protocol baseline) with a worst-case robustness bound ``T_max`` so fast LAN endpoints
  never suffer Head-of-Line (HoL) blocking behind firewalled/blackholed hosts, while
  mispredictions degrade gracefully with bounded competitive ratio.
- **Per-Subnet AIMD / Little's Law Concurrency Governor (L = lambda * W):** Tracks
  moving timeout/loss ratio per /24 (or /64) prefix. Additive-increase ramps concurrency
  on clean LANs; multiplicative-decrease backs off automatically if timeouts spike,
  preventing IDS/IPS rate-limit trips during large sweeps.
"""

from __future__ import annotations

import asyncio
import contextlib
from contextvars import ContextVar
import ipaddress
import math
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

# Default empirical service-time priors (ms) when no history exists
DEFAULT_PRIOR_MS: dict[str, float] = {
    "ssh": 80.0,
    "tls": 250.0,
    "postgres": 280.0,
    "ike": 350.0,
}


def _subnet_key(host: str) -> str:
    """Group targets into /24 (IPv4), /64 (IPv6), or parent domain for fair pacing."""
    raw = (host or "").strip().strip("[]")
    try:
        ip = ipaddress.ip_address(raw)
        if isinstance(ip, ipaddress.IPv4Address):
            return str(ipaddress.ip_network(f"{ip}/24", strict=False))
        return str(ipaddress.ip_network(f"{ip}/64", strict=False))
    except ValueError:
        parts = raw.lower().rstrip(".").split(".")
        return ".".join(parts[-2:]) if len(parts) >= 2 else (raw.lower() or "default")


@dataclass(frozen=True)
class ScheduledJob:
    index: int
    target: dict[str, Any]
    subnet: str
    predicted_ms: float
    gittins_index: float


def compute_gittins_index(predicted_ms: float, *, timeout_ms: float = 5000.0,
                          failure_prob: float = 0.05) -> float:
    """Compute a Gittins / learning-augmented SRPT index (higher = schedule sooner).

    For a job with expected completion time ``mu`` and timeout hazard ``p_fail``,
    the expected reward-per-unit-expected-work ratio is:
        G = (1 - p_fail) / ((1 - p_fail) * mu + p_fail * timeout_ms)
    Clamped with a robustness floor so mispredictions cannot starve slow hosts.
    """
    mu = max(10.0, min(predicted_ms, timeout_ms))
    p = max(0.0, min(failure_prob, 0.95))
    expected_work = (1.0 - p) * mu + p * timeout_ms
    return round((1.0 - p) / max(expected_work, 1.0) * 1000.0, 6)


def plan_probe_order(
    targets: list[dict[str, Any]],
    *,
    history: list[dict[str, Any]] | None = None,
    timeout_s: float = 4.0,
) -> list[ScheduledJob]:
    """Order targets by descending Gittins/SRPT index using probe history priors."""
    priors: dict[str, list[float]] = {}
    fail_counts: dict[str, tuple[int, int]] = {}
    for item in history or []:
        tgt = str(item.get("target") or "")
        if not tgt:
            continue
        ms = item.get("elapsed_ms")
        if isinstance(ms, (int, float)) and ms > 0:
            priors.setdefault(tgt, []).append(float(ms))
        ok, tot = fail_counts.get(tgt, (0, 0))
        fail_counts[tgt] = (ok + (0 if item.get("grade") == "FAIL" else 1), tot + 1)

    timeout_ms = max(500.0, timeout_s * 1000.0)
    jobs: list[ScheduledJob] = []
    for idx, t in enumerate(targets):
        if not isinstance(t, dict):
            jobs.append(ScheduledJob(idx, {}, "invalid", timeout_ms, 0.0))
            continue
        host = str(t.get("host", ""))
        proto = str(t.get("protocol", "tls")).lower()
        default_port = 22 if proto == "ssh" else (5432 if proto == "postgres" else (500 if proto == "ike" else 443))
        port = t.get("port", default_port)
        key = f"{host}:{port}"
        hist_ms = priors.get(key)
        if hist_ms:
            # Exponentially weighted moving average (recent observations weigh higher)
            est_ms = hist_ms[-1] * 0.6 + (sum(hist_ms) / len(hist_ms)) * 0.4
        else:
            est_ms = DEFAULT_PRIOR_MS.get(proto, 250.0)
        ok, tot = fail_counts.get(key, (0, 0))
        # Laplace-smoothed empirical failure probability
        p_fail = (tot - ok + 0.5) / (tot + 10.0)
        g_idx = compute_gittins_index(est_ms, timeout_ms=timeout_ms, failure_prob=p_fail)
        jobs.append(ScheduledJob(idx, t, _subnet_key(host), round(est_ms, 1), g_idx))

    jobs.sort(key=lambda j: (-j.gittins_index, j.index))
    return jobs


class AimdConcurrencyGovernor:
    """Per-subnet AIMD concurrency controller governed by Little's Law (L = lambda * W)."""

    def __init__(self, *, initial: int = 4, minimum: int = 1, maximum: int = 12) -> None:
        self.initial = max(minimum, min(initial, maximum))
        self.minimum = minimum
        self.maximum = maximum
        self._limits: dict[str, float] = {}
        self._inflight: dict[str, int] = {}
        self._events: dict[str, list[bool]] = {}

    def limit_for(self, subnet: str) -> int:
        return max(self.minimum, min(self.maximum, int(math.floor(self._limits.get(subnet, float(self.initial))))))

    def can_admit(self, subnet: str) -> bool:
        return self._inflight.get(subnet, 0) < self.limit_for(subnet)

    def acquire(self, subnet: str) -> None:
        self._inflight[subnet] = self._inflight.get(subnet, 0) + 1

    def release(self, subnet: str, *, timed_out: bool) -> None:
        self._inflight[subnet] = max(0, self._inflight.get(subnet, 1) - 1)
        cur = self._limits.get(subnet, float(self.initial))
        if timed_out:
            # Multiplicative decrease on congestion/filtering signal
            cur = max(float(self.minimum), cur * 0.5)
        else:
            # Additive increase on healthy probe completion
            cur = min(float(self.maximum), cur + 0.5)
        self._limits[subnet] = cur
        ev = self._events.setdefault(subnet, [])
        ev.append(timed_out)
        if len(ev) > 32:
            del ev[:-32]

    def summary(self) -> dict[str, dict[str, Any]]:
        out: dict[str, dict[str, Any]] = {}
        for subnet, lim in sorted(self._limits.items()):
            ev = self._events.get(subnet, [])
            timeouts = sum(1 for x in ev if x)
            out[subnet] = {
                "final_concurrency": self.limit_for(subnet),
                "probes": len(ev),
                "timeouts": timeouts,
                "loss_rate": round(timeouts / len(ev), 3) if ev else 0.0,
            }
        return out


SHARED_PROBE_SEMAPHORE: ContextVar[asyncio.Semaphore | None] = ContextVar(
    "pqc_shared_probe_semaphore", default=None
)


async def run_scheduled_batch_async(
    targets: list[Any],
    worker: Callable[[Any], dict[str, Any]],
    *,
    history: list[dict[str, Any]] | None = None,
    max_workers: int = 16,
    per_subnet_max: int = 6,
    timeout_s: float = 4.0,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Run ``worker`` over ``targets`` using Gittins/SRPT ordering + AIMD subnet governance.

    Returns ``(results_in_input_order, telemetry)`` where results preserve the caller's
    original indexing so reports and tests remain deterministic.
    """
    t0 = time.monotonic()
    jobs = plan_probe_order(targets, history=history, timeout_s=timeout_s)
    gov = AimdConcurrencyGovernor(initial=min(4, per_subnet_max), minimum=1, maximum=per_subnet_max)
    sem = asyncio.Semaphore(max(1, min(max_workers, max(1, len(targets)))))
    slot_ready = asyncio.Condition()
    results: list[dict[str, Any] | None] = [None] * len(targets)

    shared_sem = SHARED_PROBE_SEMAPHORE.get()

    async def _run_one(job: ScheduledJob) -> None:
        async with slot_ready:
            await slot_ready.wait_for(lambda: gov.can_admit(job.subnet))
            gov.acquire(job.subnet)
        async with sem:
            timed_out = False
            try:
                async with (shared_sem if shared_sem is not None else contextlib.nullcontext()):
                    res = await asyncio.to_thread(worker, targets[job.index])
                explicit_timeout = res.pop("_timed_out", None) if isinstance(res, dict) else None
                if explicit_timeout is not None:
                    timed_out = bool(explicit_timeout)
                else:
                    errs = " ".join(str(e).lower() for e in (res.get("errors") or []))
                    timed_out = res.get("grade") == "FAIL" and ("timeout" in errs or "timed out" in errs)
                results[job.index] = res
            finally:
                async with slot_ready:
                    gov.release(job.subnet, timed_out=timed_out)
                    slot_ready.notify_all()

    await asyncio.gather(*(_run_one(j) for j in jobs))
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    telemetry = {
        "scheduler": "learning-augmented-gittins-srpt",
        "max_workers": max_workers,
        "elapsed_ms": elapsed_ms,
        "scheduled_order": [j.index for j in jobs],
        "subnets": gov.summary(),
    }
    return [r if r is not None else {"grade": "FAIL", "errors": ["scheduler error"]} for r in results], telemetry


def run_scheduled_batch(
    targets: list[Any],
    worker: Callable[[Any], dict[str, Any]],
    *,
    history: list[dict[str, Any]] | None = None,
    max_workers: int = 16,
    per_subnet_max: int = 6,
    timeout_s: float = 4.0,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Synchronous wrapper around ``run_scheduled_batch_async`` for code with no running event loop.

    Async code (MCP tool handlers) must ``await run_scheduled_batch_async(...)`` instead: calling this
    wrapper from inside a running loop would block that loop for the whole batch, so it raises.
    """
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(
            run_scheduled_batch_async(
                targets,
                worker,
                history=history,
                max_workers=max_workers,
                per_subnet_max=per_subnet_max,
                timeout_s=timeout_s,
            )
        )
    raise RuntimeError("run_scheduled_batch() called from a running event loop; "
                       "await run_scheduled_batch_async() instead so the loop is not blocked")
