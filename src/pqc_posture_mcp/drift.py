# Copyright 2026 Tyrvant Technologies LLC / The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Anytime-Valid Sequential E-Process & Page E-Detector for Cryptographic Drift.

Mathematical foundations (Ramdas et al. 2023; Shin, Ramdas, Rinaldo 2024):
Monitors a chronological stream of binary non-compliance indicators ``X_t in {0, 1}``
against composite null ``H_0: p <= p_0`` (baseline flake rate) over a mixture grid
``P_1 = (0.15, 0.30, 0.50, 0.75)``.

Maintains TWO distinct, mathematically exact processes side-by-side:
1. **True Non-Resetting Mixture E-Process** (genuine non-negative supermartingale):
       E_t^{(j)} = prod_{s=1..t} e_{p_1}^{(j)}(X_s),   E_t = mean_j(E_t^{(j)})
   Because ``E_{H_0}[E_t] <= 1`` without resetting, **Ville's Inequality** guarantees:
       P_{H_0}(exists t >= 1 : E_t >= 1/alpha) <= alpha
   yielding an exact **anytime-valid p-value** ``p_t = min(1, 1 / max_{s <= t} E_s)``.
2. **Page / CUSUM Change-Point E-Detector** (Shin, Ramdas, Rinaldo 2024):
       M_t^{(j)} = max(1, M_{t-1}^{(j)}) * e_{p_1}^{(j)}(X_t),   D_t = mean_j(M_t^{(j)})
   Notice the restart ``max(1, M_{t-1})`` occurs *before* multiplying by ``e_t``.
   Stopping at ``tau = inf{t : D_t >= 1/alpha}`` guarantees Average Run Length:
       E_{H_0}[tau] >= 1 / alpha
   even when an endpoint was compliant for months before silently regressing.

Scholarly References (see docs/MATHEMATICAL-FOUNDATIONS.md Sec. 5):
  - Ramdas, Grunwald, Vovk & Shafer (2023), Statistical Science 38(4):576-601,
    DOI:10.1214/23-STS894 (Game-Theoretic Statistics and Safe Anytime-Valid Inference)
  - Shin, Ramdas & Rinaldo (2024), New England Journal of Statistics in Data Science
    2(2):215-228, DOI:10.51387/23-NEJSDS51 (E-detectors: sequential changepoint detection).
"""

from __future__ import annotations

import math
from typing import Any

from pqc_posture_mcp.lint import GRADE_RANK


def evaluate_drift_stream(
    observations: list[dict[str, Any]],
    *,
    min_grade: str = "H768",
    p0: float = 0.02,
    alpha: float = 0.01,
    alternatives: tuple[float, ...] = (0.15, 0.30, 0.50, 0.75),
) -> dict[str, Any]:
    """Run both a true mixture e-process (Ville) and a Page e-detector (ARL >= 1/alpha)."""
    if min_grade not in GRADE_RANK:
        raise ValueError(f"unknown min_grade '{min_grade}'; valid: {', '.join(GRADE_RANK)}")
    if not (0.001 <= p0 <= 0.5):
        raise ValueError("p0 must be in [0.001, 0.5]")
    if not (1e-6 <= alpha <= 0.25):
        raise ValueError("alpha must be in [1e-6, 0.25]")

    alts = [p1 for p1 in alternatives if p1 > p0] or [min(0.95, p0 * 3.0)]
    min_rank = GRADE_RANK[min_grade]
    threshold = 1.0 / alpha
    watch_threshold = math.sqrt(threshold)
    cap = threshold * 1e6

    # 1. Exact Page e-detector components: M_t = max(1, M_{t-1}) * e_t
    detector_wealths = [1.0 for _ in alts]
    max_detector = 1.0

    # 2. Exact non-resetting supermartingale e-process: E_t = E_{t-1} * e_t
    eproc_wealths = [1.0 for _ in alts]
    max_eproc = 1.0

    non_compliant = 0
    first_alarm_idx: int | None = None
    first_alarm_at: str | None = None

    for idx, obs in enumerate(observations, 1):
        g = str(obs.get("grade") or "FAIL").upper()
        bad = GRADE_RANK.get(g, 99) > min_rank
        if bad:
            non_compliant += 1
        for j, p1 in enumerate(alts):
            factor = (p1 / p0) if bad else ((1.0 - p1) / (1.0 - p0))
            # Page e-detector: reset BEFORE multiplying by e_t
            detector_wealths[j] = min(max(1.0, detector_wealths[j]) * factor, cap)
            # True supermartingale e-process: never resets to 1
            eproc_wealths[j] = min(eproc_wealths[j] * factor, cap)
        mix_det = sum(detector_wealths) / len(detector_wealths)
        mix_eproc = sum(eproc_wealths) / len(eproc_wealths)
        if mix_det > max_detector:
            max_detector = mix_det
        if mix_eproc > max_eproc:
            max_eproc = mix_eproc
        if first_alarm_idx is None and mix_det >= threshold:
            first_alarm_idx = idx
            first_alarm_at = obs.get("at")

    current_det = sum(detector_wealths) / len(detector_wealths)
    current_eproc = sum(eproc_wealths) / len(eproc_wealths)
    n = len(observations)
    if max_detector >= threshold:
        status = "alarm"
    elif max_detector >= watch_threshold:
        status = "watch"
    else:
        status = "normal"

    return {
        "status": status,
        "observations": n,
        "non_compliant_count": non_compliant,
        "empirical_non_compliant_rate": round(non_compliant / n, 4) if n else 0.0,
        "min_grade": min_grade,
        "null_flake_rate_p0": p0,
        "alpha": alpha,
        "alarm_threshold": round(threshold, 2),
        "guaranteed_min_arl": round(threshold, 1),
        "current_e_wealth": round(current_det, 4),
        "max_e_wealth": round(max_detector, 4),
        "e_process_current": round(current_eproc, 4),
        "e_process_max": round(max_eproc, 4),
        # Exact Ville's inequality anytime-valid p-value comes strictly from the non-resetting e-process
        "anytime_valid_p_value": round(min(1.0, 1.0 / max(1.0, max_eproc)), 6),
        "first_alarm_index": first_alarm_idx,
        "first_alarm_at": first_alarm_at,
        "math_method": (
            "Exact Page mixture e-detector (M_t = max(1, M_{t-1})*e_t, ARL >= 1/alpha) "
            "+ non-resetting supermartingale e-process (exact Ville anytime-valid p-value)"
        ),
    }


def evaluate_history_by_target(
    history_newest_first: list[dict[str, Any]],
    *,
    min_grade: str = "H768",
    p0: float = 0.02,
    alpha: float = 0.01,
) -> dict[str, Any]:
    """Group probe history by target (chronological order) and run an e-detector per target."""
    by_target: dict[str, list[dict[str, Any]]] = {}
    for entry in reversed(history_newest_first):
        tgt = str(entry.get("target") or f"{entry.get('host', '?')}:{entry.get('port', '')}")
        by_target.setdefault(tgt, []).append(entry)

    per_target: dict[str, dict[str, Any]] = {}
    alarms: list[str] = []
    watches: list[str] = []
    for tgt, stream in sorted(by_target.items()):
        res = evaluate_drift_stream(stream, min_grade=min_grade, p0=p0, alpha=alpha)
        per_target[tgt] = res
        if res["status"] == "alarm":
            alarms.append(tgt)
        elif res["status"] == "watch":
            watches.append(tgt)

    return {
        "targets_evaluated": len(per_target),
        "alarm_targets": alarms,
        "watch_targets": watches,
        "per_target": per_target,
        "min_grade": min_grade,
        "alpha": alpha,
    }
