# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 David Piegdon <dgit@piegdon.de>
# Part of tomu-fido2, a FIDO2 / U2F firmware for the Tomu.
"""The model-based store check (storecheck.c), a bounded run: random
power losses in all four fail modes, worn flash in all three wear modes
(all of it or a single page), boots on worn flash and cut again,
every cut point of short sequences, and every second cut during the boot
and the operation after a first one.  Deterministic seeds; a failure
prints the seed and the history.  "make stress" runs much longer."""
import os
import subprocess

import pytest

from harness import BUILD

SC = os.environ.get("STORECHECK", os.path.join(BUILD, "storecheck"))
ACCOUNTS = dict(USERS="12", RPS="3", PDEL="35")

RUNS = [
    # pages, seeds, length, cuts, modes, first seed, extra environment
    (2, 60, 300, 0, "0123", 0, {}),
    (3, 60, 300, 0, "0123", 100, {}),
    (8, 60, 300, 0, "0123", 200, {}),
    (3, 40, 300, 0, "0123", 300, {"PRESET": "2"}),
    (2, 300, 300, 0, "0123", 400, {"PWORN": "10", "WORNMODE": "1"}),
    (3, 300, 300, 0, "0123", 500, {"PWORN": "10", "WORNMODE": "2"}),
    (2, 300, 300, 0, "0123", 40000, {"PWORN": "10", "WORNMODE": "3"}),
    (8, 300, 300, 0, "0123", 600, {"PWORN": "10", "WORNMODE": "3"}),
    # boots on worn flash (all of it or one page), cut again, per-page wear
    (2, 80, 300, 0, "0123", 9000, {"PBOOT": "50", "WORNPAGE": "1",
                                   "PWORN": "5", "WORNMODE": "3"}),
    (3, 80, 300, 0, "0123", 9000, {"PBOOT": "50", "WORNPAGE": "1",
                                   "PWORN": "5", "WORNMODE": "3"}),
    (3, 60, 300, 0, "0123", 9250, {"PBOOT": "50", "WORNPAGE": "1",
                                   "PWORN": "5", "WORNMODE": "2"}),
    (8, 40, 300, 0, "0123", 9200, {"PBOOT": "50", "WORNPAGE": "1",
                                   "PWORN": "5", "WORNMODE": "1"}),
    (8, 20, 300, 0, "0123", 70550, {"PBOOT": "50", "WORNPAGE": "1",
                                    "PWORN": "5", "WORNMODE": "1"}),
    (2, 2, 20, 1, "0123", 700, {}),
    (3, 2, 20, 1, "0123", 800, {}),
    (2, 1, 8, 2, "0123", 900, {"USERS": "8", "RPS": "2"}),
    (3, 1, 8, 2, "0123", 1000, {"USERS": "8", "RPS": "2"}),
]


@pytest.mark.parametrize("run", RUNS, ids=lambda r: "p%d-c%d-s%d" % (
    r[0], r[3], r[5]))
def test_storecheck(run):
    pages, seeds, length, cuts, modes, seed0, extra = run
    env = dict(os.environ, **ACCOUNTS)
    env.update(extra)
    r = subprocess.run([SC, str(pages), str(seeds), str(length), str(cuts),
                        modes, str(seed0)], env=env, capture_output=True,
                       text=True, timeout=600)
    print(r.stdout[-3000:])
    assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-2000:]
