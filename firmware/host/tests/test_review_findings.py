# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 David Piegdon <dgit@piegdon.de>
# Part of tomu-fido2, a FIDO2 / U2F firmware for the Tomu.
"""Regression tests for the findings of the independent reviews of the
credential management / credProtect change (named after them: P = protocol,
S = storage).  Each failed on the code before its fix."""
import random

import pytest

from harness import Direct, PowerLoss, TOUCH, TIMEOUT, CANCEL, capacity, rk_fields
from util import *
from test_credprotect import mk, ga, PIN

RK_VALID = 0x32464B52


def gna_ids(d, st, r):
    if st:
        return []
    out = [r[1]["id"]]
    for _ in range(r.get(5, 1) - 1):
        s, q = d.cbor(GNA)
        assert s == OK, hex(s)
        out.append(q[1]["id"])
    return out


# ---------------------------------------------------------------------------
# P1: getNextAssertion must hide what getAssertion hides

@pytest.mark.parametrize("order", [(1, 3, 1, 2, 1), (3, 1, 2, 1, 3, 1),
                                   (2, 1, 1, 3)])
def test_P1_get_next_assertion_hides_protected(dev, order):
    made = {}
    for i, prot in enumerate(order):
        st, cid, _ = mk(dev, True, prot, user=b"u%d" % i)
        made[cid] = prot
    st, r = ga(dev)                     # no PIN: no UV
    got = gna_ids(dev, st, r)
    assert sorted(got) == sorted(c for c, p in made.items() if p == 1)
    assert r.get(5, 1) == len(got)


# ---------------------------------------------------------------------------
# P2: without a touch, a (replayable) pinAuth verifies nobody

def test_P2_replayed_pin_auth_without_touch(dev):
    assert set_pin(dev, PIN) == OK
    _, tok = get_token(dev, PIN)
    st, c3, _ = mk(dev, True, 3, tok, rp="bank.example", user=b"alice",
                   name="alice@bank")
    st, n3, _ = mk(dev, False, 3, tok, rp="bank.example", user=b"x")
    # a request someone saw: a clientDataHash and its pinAuth
    cdh = rand()
    pa = pin_auth(tok, cdh)
    dev.touch(TIMEOUT)
    w0 = dev.state()["upcalls"]
    for allow in (None, [c3], [n3]):
        p = ga_params(rp="bank.example", cdh=cdh, up=False, pin_auth=pa,
                      allow=allow)
        assert dev.cbor(GA, p)[0] == NO_CREDENTIALS, allow
    assert dev.state()["upcalls"] == w0
    dev.touch(TOUCH)
    # with a touch the same pinAuth does verify (as CTAP 2.0 has it)
    st, r = dev.cbor(GA, ga_params(rp="bank.example", cdh=cdh, pin_auth=pa))
    assert st == OK and r[4]["name"] == "alice@bank"


# ---------------------------------------------------------------------------
# P3: the first PIN needs a touch

def test_P3_first_pin_needs_touch(dev):
    st, c3, _ = mk(dev, True, 3, rp="ssh:", user=bytes(32))
    for mode, err in ((TIMEOUT, USER_ACTION_TIMEOUT),
                      (CANCEL, KEEPALIVE_CANCEL)):
        dev.touch(mode)
        assert set_pin(dev, "attacker") == err
        assert dev.cbor(INFO)[1][4]["clientPin"] is False
        assert get_token(dev, "attacker")[0] == PIN_NOT_SET
    dev.touch(TOUCH)
    w0 = dev.state()["upcalls"]
    assert set_pin(dev, PIN) == OK
    assert dev.state()["upcalls"] == w0 + 1
    # changing it needs the old PIN, not a touch
    dev.touch(TIMEOUT)
    assert change_pin(dev, PIN, "5678") == OK
    # a policy violation is refused before the touch is asked for
    dev.reboot()
    dev.touch(TOUCH)
    d2 = Direct(rk_pages=2, tmpdir=None)
    try:
        d2.touch(TIMEOUT)
        w0 = d2.state()["upcalls"]
        assert set_pin(d2, "123") == PIN_POLICY_VIOLATION
        assert d2.state()["upcalls"] == w0
    finally:
        d2.stop()


# ---------------------------------------------------------------------------
# P4: the protection level is part of a resident credential's derivation

def test_P4_level_bound_into_resident_id(dev):
    assert set_pin(dev, PIN) == OK
    _, tok = get_token(dev, PIN)
    st, cid, _ = mk(dev, True, 3, tok, user=b"bound")
    idx, raw = next((i, s) for i, m, s in dev.rk_slots()
                    if m == RK_VALID and rk_fields(s)["nonce"] == cid[32:])
    assert raw[71] >> 6 == 3
    # damaged (or tampered) level bits: 3 -> 2 (only clearing bits)
    bad = bytearray(raw)
    bad[71] &= ~0x40
    dev.rk_write_raw(idx, bytes(bad))
    assert rk_fields(dev.rk_slots()[idx][2])["cred_protect"] == 2
    # the ID no longer verifies, with or without UV
    assert ga(dev, [cid])[0] == NO_CREDENTIALS
    assert ga(dev, [cid], tok=tok)[0] == NO_CREDENTIALS


# ---------------------------------------------------------------------------
# S1: worn flash during garbage collection must not lose credentials

@pytest.mark.parametrize("worn", [1, 2, 3])
def test_S1_worn_flash_during_collection(tmp_path, worn):
    d = Direct(rk_pages=2, tmpdir=str(tmp_path))
    try:
        a, b, c = rand(32), rand(32), rand(32)
        assert d.rk_store(h("rp"), b"alice", a) == 0
        assert d.rk_store(h("rp"), b"bob", b) == 0
        d.rk_delete_cred(a)             # a dead slot in page 0
        before = {n: s for i, _, _, n in d.rk_valid()
                  for j, m, s in d.rk_slots() if j == i}
        d.worn(worn)
        assert d.rk_store(h("rp"), b"carol", c) != 0
        d.worn(0)
        after = {n: s for i, _, _, n in d.rk_valid()
                 for j, m, s in d.rk_slots() if j == i}
        assert after == before          # bob intact, nothing new
        assert d.rk_store(h("rp"), b"carol", c) == 0
    finally:
        d.stop()


# ---------------------------------------------------------------------------
# S2: garbage collection must end when a page does not erase

def test_S2_collection_ends_on_flash_that_does_not_erase(tmp_path):
    d = Direct(rk_pages=2, tmpdir=str(tmp_path))
    try:
        a = rand(32)
        assert d.rk_store(h("rp"), b"a", a) == 0
        d.rk_delete_cred(a)
        d.worn(2)
        d.op_budget(10000)
        try:
            d.rk_gc()                   # used to loop for ever
        except PowerLoss:
            pytest.fail("garbage collection did not end")
        d.op_budget(-1)
        d.worn(0)
    finally:
        d.stop()


# ---------------------------------------------------------------------------
# S3: an erase cut early must not leave an altered credential behind

@pytest.mark.parametrize("mode", [2, 3])
def test_S3_early_cut_erase_never_alters(tmp_path, mode):
    """Cut every flash operation of a store that collects a page, in the
    fail modes where an erase has barely begun."""
    rng = random.Random(mode)
    for cut in range(0, 200):
        d = Direct(rk_pages=2, tmpdir=str(tmp_path))
        try:
            recs = {}
            for u in (b"a", b"b", b"c"):
                n = bytes(rng.randrange(256) for _ in range(32))
                assert d.rk_store(h("rp"), u, n) == 0
            for _, _, s in [x for x in d.rk_slots() if x[1] == RK_VALID]:
                recs[rk_fields(s)["nonce"]] = s
            victim = next(iter(recs))
            d.rk_delete_cred(victim)
            del recs[victim]
            new = bytes(rng.randrange(256) for _ in range(32))
            d.powerfail(cut, mode)
            try:
                d.rk_store(h("rp"), b"d", new)
                d.powerfail(-1)
            except PowerLoss:
                pass
            d.restart()                 # boot: collection again
            for _, m, s in d.rk_slots():
                if m == RK_VALID:
                    n = rk_fields(s)["nonce"]
                    assert n == new or recs.get(n) == s, \
                        "altered or resurrected credential (cut %d)" % cut
                    assert s[0x94:0x98] == bytes(4)
            assert set(recs) <= {n for _, _, _, n in d.rk_valid()}
        finally:
            d.stop()


# ---------------------------------------------------------------------------
# S4: a record that does not read back must not stay valid

def test_S4_failed_store_leaves_no_valid_record(dev):
    assert set_pin(dev, PIN) == OK
    _, tok = get_token(dev, PIN)
    dev.worn(3)                         # names take, user ID does not
    p = mc_params(rp="w.example", user=b"partial", rk=True)
    p[8], p[9] = pin_auth(tok, p[1]), 1
    assert dev.cbor(MC, p)[0] == ERR_OTHER
    dev.worn(0)
    assert dev.rk_valid() == []


# ---------------------------------------------------------------------------
# S5: an error in makeCredential leaves the store as it was

def test_S5_failed_make_credential_stores_nothing(dev):
    assert set_pin(dev, PIN) == OK
    _, tok = get_token(dev, PIN)
    st, old, _ = mk(dev, True, None, tok, user=b"acct")
    dev.resp_max(150)                   # the response can not be built
    p = mc_params(user=b"acct", rk=True)
    p[8], p[9] = pin_auth(tok, p[1]), 1
    assert dev.cbor(MC, p)[0] == ERR_OTHER
    dev.resp_max(1024)
    assert len(dev.rk_valid()) == 1
    assert ga(dev, [old])[0] == OK      # the old one was not replaced


# ---------------------------------------------------------------------------
# S6: duplicates an interrupted collection left are gone after a reboot

def test_S6_duplicates_cleared_at_boot(tmp_path):
    d = Direct(rk_pages=2, tmpdir=str(tmp_path))
    try:
        assert d.rk_store(h("rp"), b"dup", rand(32)) == 0
        idx, slot = next((i, s) for i, m, s in d.rk_slots()
                         if m == RK_VALID)
        d.rk_write_raw(4 + idx, slot)   # as an interrupted collection
        assert len(d.rk_valid()) == 2
        d.restart()
        assert len(d.rk_valid()) == 1
        d.restart()                     # nothing to do: no flash work
        assert d.state()["erases"] == 0 and d.state()["writes"] == 0
    finally:
        d.stop()


@pytest.mark.parametrize("worn", [1, 2, 3])
def test_S6_boot_on_worn_flash_terminates(tmp_path, worn):
    """The collection at boot on flash that does not program or erase:
    it ends, does little, loses nothing; on good flash it then finishes."""
    d = Direct(rk_pages=2, tmpdir=str(tmp_path))
    try:
        keep = rand(32)
        assert d.rk_store(h("rp"), b"keep", keep) == 0
        assert d.rk_store(h("rp"), b"gone", rand(32)) == 0
        d.rk_remove(next(i for i, _, u, _ in d.rk_valid() if u == b"gone"))
        d.worn(worn)
        e0 = d.state()["erases"]
        d.op_budget(10000)
        try:
            d.reboot()                  # boot: collection on worn flash
        except PowerLoss:
            pytest.fail("boot did not end")
        d.op_budget(-1)
        assert d.state()["erases"] - e0 <= 2
        d.worn(0)
        assert [n for _, _, _, n in d.rk_valid()] == [keep]
        d.reboot()
        assert [n for _, _, _, n in d.rk_valid()] == [keep]
        assert all(m in (RK_VALID, 0xFFFFFFFF) for _, m, _ in d.rk_slots())
    finally:
        d.stop()


# ---------------------------------------------------------------------------
# Final review: F4 (level bits 0) and the guard word, on damaged flash

def test_F4_level_zero_is_no_credential(dev):
    """Clearing bits (all damage can do without an erase) must not turn a
    hidden credProtect 2 passkey into a discoverable one."""
    st, c2, _ = mk(dev, True, 2, user=b"hidden", name="secret name")
    idx, raw = next((i, s) for i, m, s in dev.rk_slots()
                    if m == RK_VALID and rk_fields(s)["nonce"] == c2[32:])
    assert ga(dev)[0] == NO_CREDENTIALS          # hidden without UV
    bad = bytearray(raw)
    bad[71] &= 0x3F                              # level 2 -> 0
    dev.rk_write_raw(idx, bytes(bad))
    assert ga(dev)[0] == NO_CREDENTIALS          # still not discoverable
    assert ga(dev, [c2])[0] == NO_CREDENTIALS
    assert set_pin(dev, PIN) == OK
    _, tok = get_token(dev, PIN)
    st, r = dev.cbor(CM, cm_params(CM_META, token=tok))
    assert r[1] == 0


@pytest.mark.parametrize("guard", [0x00000001, 0x907070B2, 0xFFFFFFFF])
def test_guard_word_must_be_zero(tmp_path, guard):
    """A slot whose guard word (offset 0x94 of the page) is not zero is no
    credential: not counted, not listed, and never copied by a collection
    (so no such word is ever written).  Only damaged flash can make one:
    since markers are cleared before a page is erased, an interrupted erase
    can not; this check stays as defence in depth."""
    path = str(tmp_path / "f.bin")
    d = Direct(rk_pages=2, flash=path)
    try:
        assert d.rk_store(h("rp"), b"ok", rand(32)) == 0
        assert d.rk_store(h("rp"), b"bad", rand(32)) == 0
        bad = next(i for i, _, u, _ in d.rk_valid() if u == b"bad")
    finally:
        d.stop()
    img = bytearray(open(path, "rb").read())
    off = 3 * 1024 + bad * 256
    img[off + 0x94:off + 0x98] = guard.to_bytes(4, "little")
    open(path, "wb").write(bytes(img))
    d = Direct(rk_pages=2, flash=path)
    try:
        assert d.cbor(GA, ga_params(rp="x"))[0] == NO_CREDENTIALS
        assert set_pin(d, PIN) == OK
        _, tok = get_token(d, PIN)
        st, r = d.cbor(CM, cm_params(CM_META, token=tok))
        assert r[1] == 1                         # only "ok" counts
        # collections (a store, a boot) never carry the word elsewhere
        assert d.rk_store(h("rp"), b"new", rand(32)) == 0
        d.reboot()
        assert sorted(u for _, _, u, _ in d.rk_valid()) == [b"new", b"ok"]
        for i, m, s in d.rk_slots():
            if m == RK_VALID:
                assert s[0x94:0x98] == bytes(4)
    finally:
        d.stop()
