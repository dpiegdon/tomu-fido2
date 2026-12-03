#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 David Piegdon <dgit@piegdon.de>
# Part of tomu-fido2, a FIDO2 / U2F firmware for the Tomu.
# Run every test file in its own pytest process, in parallel (each test
# starts its own simulator processes, so files are independent).
#   ./run_tests.sh            all files
#   FUZZ_ITERS=300000 ./run_tests.sh
cd "$(dirname "$0")" || exit 1
make -s all || exit 1
mkdir -p build/logs
pids=""
for f in tests/test_*.py; do
  n=$(basename "$f" .py)
  python3 -m pytest -q -rs -p no:warnings "$f" > "build/logs/$n.log" 2>&1 &
  pids="$pids $!:$n"
done
rc=0
for p in $pids; do
  pid=${p%%:*}; n=${p#*:}
  if wait "$pid"; then s=PASS; else s=FAIL; rc=1; fi
  printf '%-22s %s  %s\n' "$n" "$s" "$(tail -n 1 "build/logs/$n.log")"
done
[ $rc -eq 0 ] || echo "see tests/host/build/logs/*.log for details"
exit $rc
