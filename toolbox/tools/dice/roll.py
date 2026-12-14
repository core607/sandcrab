"""Minimal dice example for Sandcrab toolbox discovery."""

from __future__ import annotations

import json
import random


def roll(sides: int = 6, count: int = 1, seed: int = -1, total_only: bool = False) -> str:
    """Roll one or more N-sided dice and return the results.

    Provide a non-negative seed for deterministic output.
    """
    if sides < 2 or sides > 1000:
        raise ValueError("sides must be between 2 and 1000")
    if count < 1 or count > 100:
        raise ValueError("count must be between 1 and 100")
    rng = random.Random(seed) if seed >= 0 else random.Random()
    rolls = [rng.randint(1, sides) for _ in range(count)]
    total = sum(rolls)
    if total_only:
        return str(total)
    return json.dumps({"count": count, "rolls": rolls, "sides": sides, "total": total}, sort_keys=True)
