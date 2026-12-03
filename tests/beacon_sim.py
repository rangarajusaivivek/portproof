#!/usr/bin/env python3
"""Monte Carlo check of portproof's beacon scoring: detection rate on beacons with growing jitter,
false-positive rate on non-beacon timing. Synthetic timings only; prints a table.
Run: python3 -I tests/beacon_sim.py"""
import os
import random
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tool"))
from portproof import beacon_stats  # noqa: E402

TRIALS, DURATION = 1000, 7200.0   # two hours, like the Lucky Turkey C2 window


def series(gap_fn):
    t, out = 0.0, [0.0]
    while t < DURATION:
        t += gap_fn()
        out.append(t)
    return out


def rate(gap_fn, rng):
    hits = 0
    for _ in range(TRIALS):
        b = beacon_stats(series(lambda: gap_fn(rng)))
        hits += b is not None
    return hits / TRIALS


def main():
    rng = random.Random(7)
    rows = []
    for j in (0.0, 0.1, 0.2, 0.3, 0.35, 0.4, 0.5):
        rows.append((f"beacon 60 s +/- {int(j * 100)}%", "detect",
                     rate(lambda r, j=j: 60 * r.uniform(1 - j, 1 + j), rng)))
    rows.append(("beacon 60 s +/- 30%, 10% missed", "detect",
                 rate(lambda r: 60 * r.uniform(0.7, 1.3) * (2 if r.random() < 0.1 else 1), rng)))
    rows.append(("random (Poisson, mean 60 s)", "false positive", rate(lambda r: r.expovariate(1 / 60), rng)))
    rows.append(("bursty telemetry mix", "false positive",
                 rate(lambda r: r.choice([5, 12, 30, 45, 45, 90, 180, 240]) + r.uniform(0, 20), rng)))
    rows.append(("human browsing (lognormal)", "false positive", rate(lambda r: r.lognormvariate(3.5, 1.2) + 2, rng)))
    rows.append(("semi-regular random (gamma k=4)", "false positive", rate(lambda r: r.gammavariate(4, 15), rng)))
    print(f"{'scenario':36} {'measure':15} rate   (n={TRIALS} two-hour hosts each)")
    for name, what, r in rows:
        print(f"{name:36} {what:15} {r:6.1%}")


if __name__ == "__main__":
    main()
