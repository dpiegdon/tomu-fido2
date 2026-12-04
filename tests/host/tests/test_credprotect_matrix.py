# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 David Piegdon <dgit@piegdon.de>
# Part of tomu-fido2, a FIDO2 / U2F firmware for the Tomu.
"""credProtect against CTAP 2.1 (6.1.2, 6.2.2, 12.1) and this firmware's
own rules, for every combination: resident or not, credProtect absent /
1 / 2 / 3 (interleaved in storage), no PIN / PIN set but not given / PIN
given, allowList or discovery (with getNextAssertion), "up" true or
false, with and without hmac-secret; and the excludeList.  The
firmware's rules on top of CTAP: with a PIN set, discovery needs it;
without a touch, a pinAuth verifies nobody (it could be replayed).
(U2F: test_credman_hid.py::test_u2f_honours_kinds_and_revocation.)"""
import pytest

from util import *
from test_credprotect import mk, PIN

RP = "m.example"


def allow_ok(level, uv):
    return level < 3 or uv


def discover_ok(level, uv):
    return level == 1 or uv


def setup(dev, pin):
    tok = None
    if pin:
        assert set_pin(dev, PIN) == OK
        tok = Pin(dev, PIN)
    creds = {}
    for i in range(2):                  # two of each: getNextAssertion
        for rk in (True, False):
            for p in (3, 2, None, 1):   # interleaved storage order
                st, cid, pub = mk(dev, rk, p, tok, rp=RP,
                                  user=b"%d%s%d" % (rk, str(p).encode(), i))
                assert st == OK
                creds[cid] = (rk, p or 1, pub)
    return tok, creds


def ga_req(dev, tok, allow, up, hs, give_pin):
    cdh = rand()
    ext = None
    if hs:
        ext, _ = hmac_ext(dev, [rand()])
    p = ga_params(rp=RP, allow=allow, cdh=cdh, up=up, ext=ext)
    if give_pin:
        p[6], p[7] = pin_auth(tok, cdh), 1
    w0 = dev.state()["upcalls"]
    st, r = dev.cbor(GA, p)
    return st, r, cdh, dev.state()["upcalls"] - w0


@pytest.mark.parametrize("pinstate", ["none", "set", "given"])
def test_matrix(dev, pinstate):
    tok, creds = setup(dev, pinstate != "none")
    give = pinstate == "given"
    problems = []
    unknown = rand(64)
    for up in (True, False):
        uv = give and up
        for hs in (False, True):
            for cid in list(creds) + [unknown]:
                rk, level, pub = creds.get(cid, (None, 9, None))
                st, r, cdh, ups = ga_req(dev, tok, [cid], up, hs, give)
                if not up and hs:
                    exp = UNSUPPORTED_OPTION
                elif level == 9:
                    exp = NO_CREDENTIALS
                else:
                    # by ID the PIN token is enough, also without a touch
                    exp = OK if allow_ok(level, give) else NO_CREDENTIALS
                if st != exp:
                    problems.append(("allow", up, hs, rk, level, hex(st),
                                     hex(exp)))
                if st == NO_CREDENTIALS and ups:
                    problems.append(("touch before NO_CREDENTIALS", rk,
                                     level))
                if st == OK:
                    flags = r[2][32]
                    verify_sig(pub, r[2] + cdh, r[3])
                    if bool(flags & UP) != up or (ups > 0) != up:
                        problems.append(("UP flag or touch", up, flags, ups))
                    if bool(flags & UV) != uv:
                        problems.append(("UV flag", uv, flags))
                    if hs != bool(flags & ED):
                        problems.append(("hmac-secret output", hs, flags))
                    if 4 in r and ("name" in r[4]) != uv:
                        problems.append(("names", uv, r[4]))
            st, r, cdh, ups = ga_req(dev, tok, None, up, hs, give)
            got = []
            if st == OK:
                got.append((r[1]["id"], r[2][32], r[4]))
                for _ in range(r.get(5, 1) - 1):
                    s, q = dev.cbor(GNA)
                    assert s == OK, hex(s)
                    got.append((q[1]["id"], q[2][32], q[4]))
            if not up and hs:
                if st != UNSUPPORTED_OPTION:
                    problems.append(("discovery up=false hmac", hex(st)))
                continue
            if pinstate != "none" and not uv:
                want = set()            # with a PIN set, only with it
            else:
                want = {c for c, (rk, l, _) in creds.items()
                        if rk and discover_ok(l, uv)}
            ids = [g[0] for g in got]
            if sorted(ids) != sorted(want):
                problems.append(("discovery", pinstate, "up", up, "hs", hs,
                                 "levels returned",
                                 sorted(creds[c][1] for c in ids),
                                 "expected", len(want)))
            if not want and st != NO_CREDENTIALS:
                problems.append(("discovery status", hex(st)))
            for c, flags, user in got:
                if ("name" in user) != uv or bool(flags & UV) != uv:
                    problems.append(("names or UV in discovery", uv, user))
    for cid, (rk, level, pub) in creds.items():
        p = mc_params(rp=RP, user=b"new", exclude=[cid])
        if give:
            p[8], p[9] = pin_auth(tok, p[1]), 1
        st, r = dev.cbor(MC, p)
        # A PIN set but not given: the non-discoverable credential is made
        # without UV (makeCredUvNotRqd), so level 3 does not exclude.
        exp = CREDENTIAL_EXCLUDED if allow_ok(level, give) else OK
        if st != exp:
            problems.append(("exclude", rk, level, hex(st), hex(exp)))
        if pinstate == "set":
            # a discoverable one still needs the PIN, before the list
            st, r = dev.cbor(MC, mc_params(rp=RP, user=b"new", rk=True,
                                           exclude=[cid]))
            if st != PIN_REQUIRED:
                problems.append(("exclude rk", rk, level, hex(st)))
    for p in problems:
        print(p)
    assert not problems
