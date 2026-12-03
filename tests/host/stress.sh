#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 David Piegdon <dgit@piegdon.de>
# Part of tomu-fido2, a FIDO2 / U2F firmware for the Tomu.
# "make stress": a long run of the model-based store check (storecheck.c),
# runs in parallel, one line per run; non-zero exit on any failure.
cd "$(dirname "$0")" || exit 1
SC=build/storecheck
export USERS=12 RPS=3 PDEL=35
rc=0
run () {
  out=$("$@" 2>&1 | tail -n 1)
  case "$out" in *": ok") echo "ok    $*";; *) echo "FAIL  $*: $out"; return 1;; esac
}
pids=""
for p in 2 3 8; do
  ( run $SC $p 2000 500 0 0123 0 &&
    PRESET=2 run $SC $p 1000 500 0 0123 10000 &&
    PWORN=10 WORNMODE=1 run $SC $p 1000 500 0 0123 20000 &&
    PWORN=10 WORNMODE=2 run $SC $p 1000 500 0 0123 30000 &&
    PWORN=10 WORNMODE=3 run $SC $p 1000 500 0 0123 40000 &&
    PBOOT=50 WORNPAGE=1 PWORN=5 WORNMODE=1 run $SC $p 1000 300 0 0123 70000 &&
    PBOOT=50 WORNPAGE=1 PWORN=5 WORNMODE=2 run $SC $p 1000 300 0 0123 80000 &&
    PBOOT=50 WORNPAGE=1 PWORN=5 WORNMODE=3 run $SC $p 1000 300 0 0123 90000 &&
    run $SC $p 40 30 1 0123 50000 &&
    USERS=8 RPS=2 run $SC $p 4 15 2 0123 60000 ) &
  pids="$pids $!"
done
for pid in $pids; do wait "$pid" || rc=1; done
exit $rc
