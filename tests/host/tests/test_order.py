# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 David Piegdon <dgit@piegdon.de>
# Part of tomu-fido2, a FIDO2 / U2F firmware for the Tomu.
"""Order of discoverable credentials: newest first (CTAP 2.1, 6.2.2 step
12 and 6.3), whatever garbage collection, deletions, replacements, power
cycles and power losses did to the slots; credential management lists
the credentials of an RP in the same order."""
import pytest

from harness import PowerLoss, TIMEOUT, TOUCH, capacity
from util import *

RP = "example.com"
PIN = "1234"


def mk(d, user, alg=-7, prot=None, tok=None, rp=RP):
    """A passkey for USER; returns (credential ID, public key)."""
    p = mc_params(rp=rp, user=user, rk=True,
                  ext={"credProtect": prot} if prot else None,
                  params=[{"type": "public-key", "alg": alg}])
    if tok is not None:
        p[8], p[9] = pin_auth(tok, p[1]), 1
    st, r = d.cbor(MC, p)
    assert st == OK, hex(st)
    flags = UP | AT | (UV if tok is not None else 0) | (ED if prot else 0)
    cid, pub, _ = check_mc(r, rp, p[1], flags,
                           {"credProtect": prot} if prot else None, alg)
    return cid, pub


def discover(d, made, tok=None, rp=RP, up=None):
    """getAssertion without allowList, then getNextAssertion as often as
    numberOfCredentials says: the user IDs in the order they came.  Each
    signature is checked with the public key in MADE ({cid: pub}, None:
    not checked), and the sequence must end exactly there."""
    cdh = rand()
    p = ga_params(rp=rp, cdh=cdh, up=up)
    if tok is not None:
        p[6], p[7] = pin_auth(tok, cdh), 1
    st, r = d.cbor(GA, p)
    if st == NO_CREDENTIALS:
        assert d.cbor(GNA)[0] == NOT_ALLOWED
        return []
    assert st == OK, hex(st)
    n = r.get(5, 1)
    assert n != 1 or 5 not in r         # omitted for a single one
    flags = (UP if up is not False else 0) | \
        (UV if tok is not None and up is not False else 0)
    out = []
    for i in range(n):
        if i:
            st, r = d.cbor(GNA)
            assert st == OK, hex(st)
            assert 5 not in r
        if made is not None:
            check_ga(r, rp, cdh, made[r[1]["id"]], flags)
        out.append(r[4]["id"])
    assert d.cbor(GNA)[0] == NOT_ALLOWED
    assert len(set(out)) == len(out)
    return out


def users(*n):
    return [b"u%d" % i for i in n]


def test_two_three_and_full(rkdev):
    d = rkdev
    cap = capacity(d.rk_pages)
    made = {}
    for i in range(cap):
        cid, pub = mk(d, b"u%d" % i)
        made[cid] = pub
        if i + 1 in (2, 3, cap):
            assert discover(d, made) == users(*range(i, -1, -1))
    # the other RP is not mixed in, and has its own order
    assert discover(d, made, rp="other.example") == []


def test_delete_in_the_middle(dev):
    made = {}
    cids = []
    for i in range(5):
        cid, pub = mk(dev, b"u%d" % i)
        made[cid] = pub
        cids.append(cid)
    assert set_pin(dev, PIN) == OK
    tok = Pin(dev, PIN)
    assert dev.cbor(CM, cm_params(CM_DELETE, {2: cred_desc(cids[2])},
                                  tok))[0] == OK
    assert discover(dev, made, tok) == users(4, 3, 1, 0)
    assert dev.cbor(CM, cm_params(CM_DELETE, {2: cred_desc(cids[4])},
                                  tok))[0] == OK
    assert discover(dev, made, tok) == users(3, 1, 0)
    # a new one is the newest, also after the newest was deleted
    cid, pub = mk(dev, b"u5", tok=tok)
    made[cid] = pub
    assert discover(dev, made, tok) == users(5, 3, 1, 0)


def test_replacement_is_newest(dev):
    """Registering an account again makes a new credential (a new key
    pair, CTAP 2.1 6.1.2 step 17): it comes first."""
    made = {}
    for u in (b"a", b"b", b"c"):
        cid, pub = mk(dev, u)
        made[cid] = pub
    old = next(c for c in made)
    cid, pub = mk(dev, b"a", alg=-8)
    made[cid] = pub
    assert discover(dev, made) == [b"a", b"c", b"b"]
    assert dev.cbor(GA, ga_params(allow=[old]))[0] == NO_CREDENTIALS
    cid, pub = mk(dev, b"c")
    made[cid] = pub
    assert discover(dev, made) == [b"c", b"a", b"b"]


def test_after_garbage_collection(dev):
    """Garbage collection moves credentials to other slots (here the
    oldest ones behind the newer, and a new one into the lowest slot):
    the order stays that of creation."""
    made = {}
    cids = {}
    for i in range(8):
        cid, pub = mk(dev, b"u%d" % i)
        made[cid] = pub
        cids[i] = cid
    slots = {u: idx for idx, _, u, _ in dev.rk_valid()}
    dev.rk_delete_cred(cids[1][32:])    # as deleteCredential does it
    cid, pub = mk(dev, b"u8")           # collects first
    made[cid] = pub
    now = {u: idx for idx, _, u, _ in dev.rk_valid()}
    assert now[b"u0"] != slots[b"u0"], "nothing moved"
    assert now[b"u8"] < now[b"u0"], "storage order would pass the test"
    assert discover(dev, made) == users(8, 7, 6, 5, 4, 3, 2, 0)
    # the same after a power cycle
    dev.restart()
    assert discover(dev, made) == users(8, 7, 6, 5, 4, 3, 2, 0)


def test_power_cycles(dev):
    made = {}
    for i in range(6):
        cid, pub = mk(dev, b"u%d" % i)
        made[cid] = pub
        if i % 2:
            dev.restart()
            assert discover(dev, made) == users(*range(i, -1, -1))
    dev.reboot()
    assert discover(dev, made) == users(5, 4, 3, 2, 1, 0)


def test_interrupted_replacement(dev):
    """A power loss between writing the new record and deleting the old
    one leaves both (see DESIGN.md): the new one comes first."""
    rp = h(RP)
    n_old, n_b, n_new = rand(), rand(), rand()
    for cut in range(400):
        # the same store every time, so that the cut points line up
        dev.store_reset()
        assert dev.rk_store(rp, b"a", n_old) == 0
        assert dev.rk_store(rp, b"b", n_b) == 0
        dev.powerfail(cut)
        try:
            dev.rk_store(rp, b"a", n_new)
        except PowerLoss:
            pass
        dev.powerfail(-1)
        valid = [n for _, _, _, n in dev.rk_valid()]
        if n_new in valid and n_old in valid:
            break
    else:
        pytest.fail("no cut left both records")
    st, r = dev.cbor(GA, ga_params())
    assert st == OK and r[5] == 3
    got = [r[1]["id"][32:]]
    for _ in range(2):
        st, r = dev.cbor(GNA)
        assert st == OK
        got.append(r[1]["id"][32:])
    assert got == [n_new, n_b, n_old]
    # storing the account again ends the stale one
    assert dev.rk_store(rp, b"a", rand()) == 0
    st, r = dev.cbor(GA, ga_params())
    assert st == OK and r[5] == 2


@pytest.mark.parametrize("pin", ["none", "given"])
def test_cred_protect_levels(dev, pin):
    """Hidden credentials are skipped, the rest keep their order; with
    the PIN all come, newest first.  numberOfCredentials always matches
    the sequence (checked by discover)."""
    levels = [1, 3, None, 2, 1, 3, 2, None]
    tok = None
    if pin == "given":
        assert set_pin(dev, PIN) == OK
        tok = Pin(dev, PIN)
    made = {}
    for i, prot in enumerate(levels):
        cid, pub = mk(dev, b"u%d" % i, prot=prot, tok=tok)
        made[cid] = pub
    everyone = users(*range(len(levels) - 1, -1, -1))
    visible = [u for u in everyone if levels[int(u[1:])] in (1, None)]
    if tok is None:
        assert discover(dev, made) == visible
        dev.touch(TIMEOUT)
        assert discover(dev, made, up=False) == visible
        dev.touch(TOUCH)
    else:
        assert discover(dev, made, tok) == everyone
        # PIN set but not given: nothing
        assert discover(dev, made) == []


def test_mixed_algorithms(dev):
    made = {}
    for i, alg in enumerate([-8, -7, -7, -8, -8, -7]):
        cid, pub = mk(dev, b"u%d" % i, alg=alg)
        made[cid] = pub
    assert discover(dev, made) == users(5, 4, 3, 2, 1, 0)


def creds_of(d, tok, rp):
    st, r = d.cbor(CM, cm_params(CM_CRED_BEGIN, {1: h(rp)}, tok))
    if st == NO_CREDENTIALS:
        return []
    assert st == OK, hex(st)
    out = [r[6]["id"]]
    for _ in range(r[9] - 1):
        st, q = d.cbor(CM, cm_params(CM_CRED_NEXT))
        assert st == OK, hex(st)
        out.append(q[6]["id"])
    assert d.cbor(CM, cm_params(CM_CRED_NEXT))[0] == NOT_ALLOWED
    return out


def rps_of(d, tok):
    st, r = d.cbor(CM, cm_params(CM_RP_BEGIN, None, tok))
    if st == NO_CREDENTIALS:
        return []
    assert st == OK, hex(st)
    out = [r[3]["id"]]
    for _ in range(r[5] - 1):
        st, q = d.cbor(CM, cm_params(CM_RP_NEXT))
        assert st == OK, hex(st)
        out.append(q[3]["id"])
    assert d.cbor(CM, cm_params(CM_RP_NEXT))[0] == NOT_ALLOWED
    return out


def test_credential_management_lists_everything(dev):
    """Every RP once; every credential of an RP once, newest first;
    the counts agree, also after a collection moved slots."""
    assert set_pin(dev, PIN) == OK
    tok = Pin(dev, PIN)
    made = {}
    plan = [("a.example", b"1"), ("b.example", b"1"), ("a.example", b"2"),
            ("c.example", b"1"), ("b.example", b"2"), ("a.example", b"3"),
            ("c.example", b"2"), ("a.example", b"4")]
    for rp, u in plan:
        made[(rp, u)] = mk(dev, u, rp=rp, tok=tok, prot=3)

    def check():
        want = {}
        for rp, u in plan:
            if (rp, u) in made:
                want.setdefault(rp, []).insert(0, u)
        assert sorted(rps_of(dev, tok)) == sorted(want)
        for rp, us in want.items():
            assert creds_of(dev, tok, rp) == us
            assert discover(dev, {c: p for c, p in made.values()}, tok,
                            rp=rp) == us
        st, r = dev.cbor(CM, cm_params(CM_META, None, tok))
        assert st == OK and r[1] == len(made)

    check()
    for key in (("b.example", b"1"), ("a.example", b"2")):
        cid, _ = made.pop(key)
        assert dev.cbor(CM, cm_params(CM_DELETE, {2: cred_desc(cid)},
                                      tok))[0] == OK
    plan.append(("b.example", b"3"))
    made[plan[-1]] = mk(dev, b"3", rp="b.example", tok=tok)
    check()
