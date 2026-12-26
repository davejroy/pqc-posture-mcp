# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Absolute deadlines for network probes (not per-recv timeouts)."""

from __future__ import annotations

import math
import time
from dataclasses import dataclass


class DeadlineExceeded(TimeoutError):
    """The whole probe used up its budget."""


@dataclass(frozen=True)
class Deadline:
    end: float
    # The budget after() was given. remaining() never reports more than this: with a coarse
    # clock (Windows ticks about every 15.6 ms) after() and remaining() can read the same tick,
    # and (t + b) - t rounds to slightly more than b for about half of all t values.
    budget: float = math.inf

    @classmethod
    def after(cls, seconds: float) -> Deadline:
        budget = max(float(seconds), 0.05)
        return cls(time.monotonic() + budget, budget)

    def remaining(self) -> float:
        left = self.end - time.monotonic()
        if left <= 0:
            raise DeadlineExceeded("probe deadline exceeded")
        return min(left, self.budget)

    def expired(self) -> bool:
        return time.monotonic() >= self.end
