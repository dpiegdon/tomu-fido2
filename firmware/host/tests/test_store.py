# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 David Piegdon <dgit@piegdon.de>
# Part of tomu-fido2, a FIDO2 / U2F firmware for the Tomu.
"""State log and resident key store: wear, page switches, power loss at
every flash operation (flash semantics are asserted by hostlib.c)."""
import hashlib
import os
import random
import struct

import pytest

from harness import Direct, PowerLoss, TOUCH
from util import *

RK_VALID = 0x32464B52


def test_counter_many_page_switches(dev):
    s0 = dev.state()
    dev.inc(5000)
    s = dev.state()
    assert s["ctr"] == 5000
    # 32-byte records, 32 per page: one erase per 32 saves
    assert s["erases"] - s0["erases"] >= 5000 // 32 - 1
    dev.restart()
    assert dev.state()["ctr"] == 5000
    dev.inc(37)
    dev.reboot()
    assert dev.state()["ctr"] == 5037


def test_state_log_keeps_pin(dev):
    ph = h("1234")[:16]
    dev.set_pin_state(ph, 6, 1)
    dev.inc(1000)
    dev.restart()
    s = dev.state()
    assert s["pin_hash"] == ph and s["retries"] == 6 and s["pin_set"] == 1
    assert s["ctr"] == 1000


@pytest.mark.parametrize("mode", [0, 1])
def test_power_loss_counter_and_pin(tmp_path, mode):
    """Power loss at every op of state_save across many page switches."""
    d = Direct(rk_pages=1, tmpdir=str(tmp_path))
    try:
        ph = h("1234")[:16]
        d.set_pin_state(ph, 8, 1)
        retries = 8
        confirmed = d.state()["ctr"]
        losses = 0
        rng = random.Random(1234 + mode)
        for trial in range(1500):
            n = trial % 23
            d.powerfail(n, mode)
            try:
                for _ in range(4):
                    if rng.random() < 0.15:
                        # PIN retry bookkeeping goes through the same log
                        nr = retries - 1 if retries > 1 else 8
                        d.set_pin_state(ph, nr, 1)
                        retries = nr
                    else:
                        d.inc(1)
                        confirmed += 1
                d.powerfail(-1)
                in_flight = None
            except PowerLoss:
                losses += 1
                in_flight = True
            s = d.state()
            if in_flight:
                # The interrupted op is either fully there or not at all.
                assert s["ctr"] in (confirmed, confirmed + 1), (trial, s)
                assert s["pin_set"] == 1 and s["pin_hash"] == ph, trial
                assert s["retries"] in (retries, retries - 1, 8), trial
                confirmed = s["ctr"]
                retries = s["retries"]
            else:
                assert s["ctr"] == confirmed and s["retries"] == retries
            if trial % 300 == 299:
                d.restart()
                s2 = d.state()
                assert s2["ctr"] == confirmed and s2["retries"] == retries
        assert losses > 1000
    finally:
        d.stop()


def test_power_loss_retries_never_increase(tmp_path):
    """Wrong PIN through ctap2: power loss anywhere never restores a try
    and never unsets the PIN."""
    for mode in (0, 1):
        d = Direct(rk_pages=1, tmpdir=str(tmp_path))
        try:
            assert set_pin(d, "1234") == OK
            r = retries(d)
            for n in range(0, 40):
                if r <= 1:
                    break
                ka, s = shared(d)
                req = {1: 1, 2: 5, 3: ka, 6: pin_hash_enc(s, "9999")}
                d.powerfail(n, mode)
                try:
                    st, _ = d.cbor(CPIN, req)
                    d.powerfail(-1)
                    assert st in (PIN_INVALID, PIN_AUTH_BLOCKED)
                    if st == PIN_AUTH_BLOCKED:
                        d.reboot()
                except PowerLoss:
                    pass
                st = d.state()
                assert st["pin_set"] == 1
                assert st["retries"] <= r
                r = st["retries"]
            # Correct PIN still works if not blocked
            if r > 0:
                d.reboot()
                assert get_token(d, "1234")[0] == OK
        finally:
            d.stop()


def test_power_loss_assertions(tmp_path):
    """Signature counter seen by an RP never goes backwards."""
    d = Direct(rk_pages=1, tmpdir=str(tmp_path))
    try:
        p = mc_params()
        st, r = d.cbor(MC, p)
        cid, pub, _ = check_mc(r, "example.com", p[1])
        last = -1
        for n in range(300):
            d.powerfail(n % 11, n & 1)
            try:
                cdh = rand()
                st, r = d.cbor(GA, ga_params(allow=[cid], cdh=cdh))
                d.powerfail(-1)
                ad = check_ga(r, "example.com", cdh, pub, UP)
                assert ad.counter > last
                last = ad.counter
            except PowerLoss:
                pass
            assert d.state()["ctr"] >= last
    finally:
        d.stop()


def test_power_loss_set_pin_and_reset(tmp_path):
    for mode in (0, 1):
        for n in range(0, 60, 1):
            d = Direct(rk_pages=2, tmpdir=str(tmp_path))
            try:
                ka, s = shared(d)
                enc = PP.encrypt(s, pad_pin("1234"))
                req = {1: 1, 2: 3, 3: ka, 4: PP.authenticate(s, enc), 5: enc}
                d.powerfail(n, mode)
                try:
                    st, _ = d.cbor(CPIN, req)
                    assert st == OK
                except PowerLoss:
                    pass
                d.powerfail(-1)
                pin = d.cbor(INFO)[1][4]["clientPin"]
                if pin:
                    assert get_token(d, "1234")[0] == OK
                else:
                    assert set_pin(d, "1234") == OK
                # Now with credentials + PIN: interrupted reset
                p = mc_params(rk=True)
                _, tok = get_token(d, "1234")
                p[8] = pin_auth(tok, p[1])
                p[9] = 1
                st, r = d.cbor(MC, p)
                assert st == OK
                cid = r[2][55:55 + 64]
                d.powerfail(n, mode)
                try:
                    assert d.cbor(RESET)[0] == OK
                    reset_done = True
                except PowerLoss:
                    reset_done = False
                d.powerfail(-1)
                d.restart()
                has_pin = d.cbor(INFO)[1][4]["clientPin"]
                cred_ok = d.cbor(GA, ga_params(allow=[cid]))[0] == OK
                if reset_done:
                    assert not has_pin and not cred_ok
                # Never a half reset: PIN gone but credentials kept
                assert has_pin == cred_ok, (n, mode, has_pin, cred_ok)
                # Device is usable either way
                if has_pin:
                    assert get_token(d, "1234")[0] == OK
                else:
                    st, r = d.cbor(MC, mc_params())
                    assert st == OK
            finally:
                d.stop()


# ---------------------------------------------------------------------------
# Resident key store at the store level

def slot_bytes(rp, uid, cid):
    """struct rk as store.h lays it out (the guard word sits at 0x94)."""
    b = struct.pack("<I", RK_VALID) + rp + cid
    b += bytes([len(uid), 4, 0, 0])
    b += b"name".ljust(44, b"\0")
    b += b"\0" * 4                      # guard
    b += uid.ljust(64, b"\0") + b"\0" * 40
    assert len(b) == 256 and b[0x94:0x98] == b"\0" * 4
    return b


def check_slots(d, attempted):
    """Every valid slot is a complete, known record."""
    seen = []
    for idx, marker, raw in d.rk_slots():
        if marker == RK_VALID:
            assert raw in attempted, "torn or unknown slot %d valid" % idx
            seen.append(raw)
    return seen


def test_rk_store_level_basic(tmp_path):
    for pages in (1, 2, 4):
        d = Direct(rk_pages=pages, tmpdir=str(tmp_path))
        try:
            rp = h("rp")
            cap = 4 * pages
            for i in range(cap):
                assert d.rk_store(rp, b"u%d" % i, h(b"%d" % i) * 2) == 0
            assert d.rk_store(rp, b"x", rand(64)) == -1
            assert len(d.rk_valid()) == cap
        finally:
            d.stop()


@pytest.mark.parametrize("pages", [1, 2, 3])
@pytest.mark.parametrize("mode", [0, 1])
def test_power_loss_rk(tmp_path, pages, mode):
    """rk_store (with replacement and garbage collection) and store_reset
    interrupted at random flash operations."""
    d = Direct(rk_pages=pages, tmpdir=str(tmp_path))
    rng = random.Random(pages * 10 + mode)
    rp = h("rp.example")
    cap = 4 * pages
    # Leave a page of room when there are several pages, so that
    # replacements keep working (see report: near-full store limitation).
    users = [b"user%d" % i for i in range(max(2, cap - 4))]
    attempted = set()
    confirmed = {}               # uid -> slot bytes
    # An interrupted replacement can leave the old and the new record both
    # valid (never neither); the old one stays until the account is next
    # stored successfully.  Reported as a known limitation.
    stale = {}                   # uid -> old slot bytes still allowed
    dups = 0
    gen = 0
    losses = full = resets = 0
    try:
        for trial in range(1500):
            if full >= 3:
                # Wipe the store, possibly interrupted
                d.powerfail(rng.randrange(0, 12), mode)
                try:
                    d.store_reset()
                    d.powerfail(-1)
                    done = True
                except PowerLoss:
                    done = False
                    losses += 1
                seen = check_slots(d, attempted)
                if done:
                    assert not seen
                # all or nothing
                assert not seen or len(seen) == sum(
                    1 for _ in confirmed), (done, len(seen))
                if not seen:
                    confirmed = {}
                    stale = {}
                full = 0
                resets += 1
                continue
            uid = rng.choice(users)
            gen += 1
            cid = h(b"%s/%d" % (uid, gen)) * 2
            sb = slot_bytes(rp, uid, cid)
            attempted.add(sb)
            d.powerfail(rng.randrange(0, 90), mode)
            try:
                r = d.rk_store(rp, uid, cid)
                d.powerfail(-1)
                lost = False
            except PowerLoss:
                lost = True
                losses += 1
            seen = check_slots(d, attempted)
            by_uid = {}
            for raw in seen:
                u = raw[152:152 + raw[100]]
                by_uid.setdefault(u, set()).add(raw)
            if not lost:
                if r == 0:
                    confirmed[uid] = sb
                    stale.pop(uid, None)
                    assert by_uid[uid] == {sb}, "old copy not replaced"
                else:
                    full += 1
            else:
                # The interrupted store: old or new (or both, transiently)
                got = by_uid.get(uid, set())
                old = confirmed.get(uid)
                assert got <= {sb, old, stale.get(uid)}
                if old:
                    assert got, "credential for %r lost" % uid
                if sb in got:
                    if old in got:
                        stale[uid] = old
                        dups += 1
                    elif stale.get(uid) not in got:
                        stale.pop(uid, None)
                    confirmed[uid] = sb
            # Nothing else is ever lost or altered
            for u, raw in confirmed.items():
                if u == uid and lost:
                    continue
                allowed = {raw, stale.get(u)}
                assert raw in by_uid.get(u, ()), "lost %r" % u
                assert by_uid[u] <= allowed, "altered %r" % u
            if trial % 200 == 199:
                d.restart()
                check_slots(d, attempted)
        print("pages %d mode %d: %d losses, %d resets, %d duplicates" % (
            pages, mode, losses, resets, dups))
        assert losses > 100
    finally:
        d.stop()
