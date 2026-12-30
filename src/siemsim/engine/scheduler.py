"""Fill a shift with incidents: how many, which are real and which are harmless twins, when each starts, and
where. Ids like inc-2b-0 stay inside the simulator."""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timedelta
from random import Random
from typing import Sequence

from siemsim.engine.family import Family, IncidentPlan, plan_incident
from siemsim.settings import SHIFT_LENGTHS
from siemsim.world.model import World

INCIDENTS_PER_HOUR = {1: 2.0, 2: 1.5}
REAL_SHARE = {1: 0.5, 2: 0.6}  # the rest are harmless twins
EARLIEST_START = timedelta(minutes=5)  # after the shift starts
LATEST_START = timedelta(minutes=25)  # before the shift ends
FINISH_BY = timedelta(minutes=10)  # before the shift ends, so every incident is over inside it
MAX_PER_CLIENT = 2
ATTEMPTS = 50  # plans to try for an incident before giving up on the per-client limit


@dataclass(frozen=True)
class ShiftSpec:
    start: datetime
    length_min: int
    tier: int
    seed: int


def plan_shift(world: World, spec: ShiftSpec, families: Sequence[Family], *,
               first_offset: timedelta | None = None) -> list[IncidentPlan]:
    """The shift's incidents, in start order. first_offset (for tests) starts the first one exactly that long
    after the shift does."""
    if spec.tier not in INCIDENTS_PER_HOUR:
        raise ValueError(f"tier {spec.tier} isn't a shift tier (1 or 2)")
    if spec.length_min not in SHIFT_LENGTHS:
        raise ValueError(f"a shift lasts 60, 90 or 120 minutes, not {spec.length_min}")
    if spec.start.tzinfo is None:
        raise ValueError("a shift's start needs a time zone")
    eligible = sorted((f for f in families if spec.tier in f.tiers), key=lambda f: f.family_id)
    if not eligible:
        raise ValueError(f"no incident family supports tier {spec.tier}")
    length = timedelta(minutes=spec.length_min)
    if first_offset is not None and not timedelta(0) <= first_offset <= length - LATEST_START:
        raise ValueError(f"first_offset must fall in the first {length - LATEST_START} of the shift")
    rng = Random(f"shift:{spec.seed}")
    count = max(1, round(INCIDENTS_PER_HOUR[spec.tier] * spec.length_min / 60))
    real = [rng.random() < REAL_SHARE[spec.tier] for _ in range(count)]
    if not any(real):
        real[rng.randrange(count)] = True
    room = (length - LATEST_START - EARLIEST_START).total_seconds()
    starts = sorted(spec.start + EARLIEST_START + timedelta(seconds=rng.uniform(0, room)) for _ in range(count))
    if first_offset is not None:
        starts[0] = spec.start + first_offset
    latest_end = spec.start + length - FINISH_BY
    per_client: Counter[str] = Counter()
    plans = []
    for n, (start, is_real) in enumerate(zip(starts, real)):
        for _ in range(ATTEMPTS):
            family = rng.choice(eligible)
            plan = plan_incident(family, world, rng.getrandbits(48), start, latest_end, spec.tier, not is_real,
                                 f"inc-{spec.seed:x}-{n}")
            if per_client[plan.client] < MAX_PER_CLIENT:
                break
        else:
            raise RuntimeError(f"couldn't place incident {n + 1} of {count}: the families allow at most "
                               f"{MAX_PER_CLIENT} incidents per client and target too few clients")
        per_client[plan.client] += 1
        plans.append(plan)
    return plans
