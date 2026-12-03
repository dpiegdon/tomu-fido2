# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 David Piegdon <dgit@piegdon.de>
# Part of tomu-fido2, a FIDO2 / U2F firmware for the Tomu.
"""credProtect (CTAP 2.1, 12.1), the kinds of credential in the key
derivation (plain, resident, credProtect 3) and revocation of deleted and
replaced passkeys, and getAssertion with "up": false."""
import hmac as _hmac

import pytest

from harness import Direct, TOUCH, TIMEOUT, rk_fields
from util import *

PIN = "1234"


def mk(d, rk, prot=None, tok=None, user=b"u", rp="example.com", hs=False,
       exclude=None, **kw):
    """makeCredential; returns (status, credential ID, public key)."""
    ext = {}
    if prot is not None:
        ext["credProtect"] = prot
    if hs:
        ext["hmac-secret"] = True
    p = mc_params(rp=rp, user=user, rk=rk, ext=ext or None, exclude=exclude,
                  **kw)
    if tok is not None:
        p[8], p[9] = pin_auth(tok, p[1]), 1
    st, r = d.cbor(MC, p)
    if st:
        return st, None, None
    flags = UP | AT | (UV if tok is not None else 0) | (ED if ext else 0)
    cid, pub, _ = check_mc(r, rp, p[1], flags, ext or None)
    return st, cid, pub


def ga(d, allow=None, tok=None, rp="example.com", up=None, ext=None):
    cdh = rand()
    p = ga_params(rp=rp, allow=allow, cdh=cdh, up=up, ext=ext)
    if tok is not None:
        p[6], p[7] = pin_auth(tok, cdh), 1
    return d.cbor(GA, p)


def ids_of(d, st, r):
    """All credential IDs of a discovery (with getNextAssertion)."""
    if st:
        return []
    out = [r[1]["id"]]
    for _ in range(r.get(5, 1) - 1):
        s, q = d.cbor(GNA)
        assert s == OK
        out.append(q[1]["id"])
    return out


def test_get_info_and_output(dev):
    st, r = dev.cbor(INFO)
    assert "credProtect" in r[2]
    for rk in (False, True):
        for prot in (1, 2, 3):
            assert mk(dev, rk, prot, user=b"%d%d" % (rk, prot))[0] == OK
        # no output unless asked (the helper checks the extensions)
        assert mk(dev, rk, None, user=b"%d" % rk)[0] == OK
        # with hmac-secret: both, in canonical order (checked by check_mc)
        assert mk(dev, rk, 2, hs=True, user=b"h%d" % rk)[0] == OK
    for bad in (0, 4, 255, -1, "x", True, b"\x01"):
        p = mc_params(rk=True, ext={"credProtect": bad})
        assert dev.cbor(MC, p)[0] == CBOR_UNEXPECTED_TYPE, bad
    # in getAssertion it is not an extension: ignored
    st, cid, _ = mk(dev, False, user=b"g")
    assert ga(dev, [cid], ext={"credProtect": 3})[0] == OK


def test_levels_without_and_with_uv(dev):
    """Discovery without UV shows level 1 only; an allowList also reaches
    level 2; level 3 needs UV for everything."""
    made = {}
    for prot in (None, 1, 2, 3):
        st, cid, _ = mk(dev, True, prot, user=b"r%s" % str(prot).encode())
        made[prot] = cid
    st, n3, _ = mk(dev, False, 3, user=b"n3")
    st, n2, _ = mk(dev, False, 2, user=b"n2")
    # no PIN at all: no UV possible
    st, r = ga(dev)
    assert set(ids_of(dev, st, r)) == {made[None], made[1]}
    for prot, cid in made.items():
        assert ga(dev, [cid])[0] == (NO_CREDENTIALS if prot == 3 else OK)
    assert ga(dev, [n3])[0] == NO_CREDENTIALS
    assert ga(dev, [n2])[0] == OK
    # excludeList: a level-3 credential is ignored without UV
    assert mk(dev, False, exclude=[n3], user=b"x1")[0] == OK
    assert mk(dev, False, exclude=[made[3]], user=b"x2")[0] == OK
    assert mk(dev, False, exclude=[made[2]], user=b"x3")[0] == \
        CREDENTIAL_EXCLUDED
    # with a PIN and UV: everything
    assert set_pin(dev, PIN) == OK
    _, tok = get_token(dev, PIN)
    st, r = ga(dev, tok=tok)
    assert set(ids_of(dev, st, r)) == set(made.values())
    for cid in list(made.values()) + [n3, n2]:
        assert ga(dev, [cid], tok=tok)[0] == OK
    assert mk(dev, False, exclude=[n3], tok=tok, user=b"x4")[0] == \
        CREDENTIAL_EXCLUDED
    # credential management reports the level (1 when none was asked)
    st, r = dev.cbor(CM, cm_params(CM_CRED_BEGIN, {1: h("example.com")},
                                   tok))
    levels = {r[6]["id"]: r[10]}
    for _ in range(r[9] - 1):
        s, q = dev.cbor(CM, cm_params(CM_CRED_NEXT))
        levels[q[6]["id"]] = q[10]
    assert levels == {b"rNone": 1, b"r1": 1, b"r2": 2, b"r3": 3}


def test_get_next_assertion_hides_as_well(dev):
    for i, prot in enumerate((1, 3, 1, 2, 1)):
        mk(dev, True, prot, user=b"u%d" % i)
    st, r = ga(dev)
    assert st == OK and r[5] == 3
    assert {q for q in ids_of(dev, st, r)} == \
        {c for c in ids_of(dev, *ga(dev))}
    assert len(set(ids_of(dev, *ga(dev)))) == 3


def test_up_false(dev):
    """No touch: discovery of visible credentials, never hmac-secret."""
    st, c1, _ = mk(dev, True, 1, user=b"one", hs=True)
    st, c2, _ = mk(dev, True, 2, user=b"two")
    dev.touch(TIMEOUT)                  # a touch would time out
    w0 = dev.state()["upcalls"]
    st, r = ga(dev, up=False)
    assert st == OK and r[1]["id"] == c1 and 5 not in r
    assert r[4] == {"id": b"one"} and r[2][32] == 0     # neither UP nor UV
    assert ga(dev, up=False, rp="other.example")[0] == NO_CREDENTIALS
    assert ga(dev, [c2], up=False)[0] == OK
    ext, _ = hmac_ext(dev, [rand()])
    assert ga(dev, up=False, ext=ext)[0] == UNSUPPORTED_OPTION
    assert ga(dev, [c1], up=False, ext=ext)[0] == UNSUPPORTED_OPTION
    assert dev.state()["upcalls"] == w0, "asked for a touch"
    # Once a PIN is set: no discovery without it (OpenSSH then gets
    # NO_CREDENTIALS, makeCredential answers PIN_REQUIRED, and ssh-keygen
    # asks for the PIN and starts over).  Without a touch a pinAuth
    # verifies nobody (it could be replayed), so nothing either.
    dev.touch(TOUCH)
    assert set_pin(dev, PIN) == OK
    dev.touch(TIMEOUT)
    assert ga(dev, up=False)[0] == NO_CREDENTIALS
    _, tok = get_token(dev, PIN)
    assert ga(dev, up=False, tok=tok)[0] == NO_CREDENTIALS
    # an invalid pinAuth is still an error
    cdh = rand()
    assert dev.cbor(GA, ga_params(cdh=cdh, up=False, pin_auth=rand(16)))[0] \
        == PIN_AUTH_INVALID
    # by ID: level 1 and 2 sign, without the UV flag
    st, r = ga(dev, [c2], up=False, tok=tok)
    assert st == OK and r[2][32] == 0 and 4 in r and "name" not in r[4]
    # by ID: level 3 is found with the PIN token only (Chromium probes
    # an account's credentials that way before the real request), and
    # signs without the UV flag and without names
    dev.touch(TOUCH)
    st, c3, _ = mk(dev, True, 3, user=b"three", tok=tok)
    assert st == OK
    dev.touch(TIMEOUT)
    assert ga(dev, [c3], up=False)[0] == NO_CREDENTIALS
    st, r = ga(dev, [c3], up=False, tok=tok)
    assert st == OK and r[1]["id"] == c3 and r[2][32] == 0
    assert "name" not in r[4]
    dev.touch(TOUCH)


# ---------------------------------------------------------------------------
# Revocation

def test_delete_and_replace_revoke(dev):
    assert set_pin(dev, PIN) == OK
    _, tok = get_token(dev, PIN)
    st, old, _ = mk(dev, True, 2, tok, user=b"acct", hs=True)
    st, other, _ = mk(dev, True, 2, tok, user=b"other", hs=True)
    salt = rand()
    ext, dec = hmac_ext(dev, [salt])
    st, r = ga(dev, [old], ext=ext)
    assert st == OK
    # replace: the old ID is dead everywhere, the new one works
    st, new, _ = mk(dev, True, 2, tok, user=b"acct")
    assert ga(dev, [old])[0] == NO_CREDENTIALS
    ext, _ = hmac_ext(dev, [salt])
    assert ga(dev, [old], ext=ext)[0] == NO_CREDENTIALS
    assert mk(dev, False, tok=tok, exclude=[old], user=b"e1")[0] == OK
    assert ga(dev, [new])[0] == OK
    assert mk(dev, False, tok=tok, exclude=[new], user=b"e2")[0] == \
        CREDENTIAL_EXCLUDED
    # delete: the same
    st, _ = dev.cbor(CM, cm_params(CM_DELETE, {2: cred_desc(new)}, tok))
    assert st == OK
    for cid in (old, new):
        assert ga(dev, [cid], tok=tok)[0] == NO_CREDENTIALS
        assert mk(dev, False, tok=tok, exclude=[cid], user=b"e3")[0] == OK
    assert ga(dev, [other])[0] == OK
    # and the record is gone from flash, not only marked
    for _, m, s in dev.rk_slots():
        if m != 0x32464B52:
            assert b"acct" not in s


def test_replaced_record_is_wiped(dev):
    st, old, _ = mk(dev, True, user=b"wipe", name="Secret Name")
    idx = next(i for i, m, s in dev.rk_slots()
               if rk_fields(s)["nonce"] == old[32:])
    mk(dev, True, user=b"wipe")
    assert dev.rk_slots()[idx][2] == bytes(256)


# ---------------------------------------------------------------------------
# The derivation of the new kinds, pinned like test_derivation_is_stable

def hm(key, *parts):
    return _hmac.new(key, b"".join(parts), "sha256").digest()


RK_ID_KATS = {
    1: ("f27f800fdf4754eebf8a0a5fb872f4fa5788f13ddbe0129a753477651d3e1ed3"
        "6465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f80818283"),
    2: ("5353c97b74beef1998eec3996f8f2235999b59add2ae33b0f1ccb9dafe196b47"
        "6465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f80818283"),
    3: ("2c1f992ae7dd3c2a6ebb0fe5d367033cf2c91185dbac0d47696c9cb4ee8b6a39"
        "6465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f80818283"),
}
UV_ID_KAT = ("6e3bad805ef22efacc891b563395bbf91cdf3b090b0b3aef1da45cfaf9e4099f"
             "6465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f80818283")


def test_derivation_of_resident_and_protected(tmp_path):
    dk = bytes(range(32))
    rp = "crede:"
    rph = h(rp)
    nonce = bytes(range(100, 132))
    # resident: domain byte 0x10 | credProtect level
    priv_rks = {l: hm(dk, rph, nonce, bytes([0x10 | l])) for l in (1, 2, 3)}
    rk_ids = {l: hm(dk, priv_rks[l], rph) + nonce for l in (1, 2, 3)}
    priv_rk, rk_id = priv_rks[1], rk_ids[1]
    priv_uv = hm(dk, rph, nonce, b"\x03")
    uv_id = hm(dk, priv_uv, rph) + nonce
    plain_id = hm(dk, hm(dk, rph, nonce), rph) + nonce
    assert len({uv_id, plain_id, *rk_ids.values()}) == 5

    path = str(tmp_path / "flash.bin")
    img = bytearray(b"\xff" * (7 * 1024))
    img[0:64] = dk + h(dk)
    open(path, "wb").write(img)
    d = Direct(rk_pages=4, flash=path)
    try:
        # a resident ID is only accepted while its slot exists
        assert ga(d, [rk_id], rp=rp)[0] == NO_CREDENTIALS
        slot = bytearray(256)
        slot[0:4] = (0x32464B52).to_bytes(4, "little")
        slot[4:36] = rph
        slot[36:68] = nonce
        slot[68] = 1
        slot[71] = 1 << 6               # credProtect 1, no RP ID stored
        slot[152] = 0x75
        d.rk_write_raw(0, bytes(slot))
        cdh = rand()
        st, r = d.cbor(GA, ga_params(rp=rp, allow=[rk_id], cdh=cdh))
        assert st == OK, hex(st)
        pub = ec.derive_private_key(int.from_bytes(priv_rk, "big"),
                                    ec.SECP256R1()).public_key()
        verify_sig(pub, r[2] + cdh, r[3])
        # the level is bound into the ID: the other levels' IDs for the
        # same slot are not accepted
        assert ga(d, [rk_ids[2]], rp=rp)[0] == NO_CREDENTIALS
        assert ga(d, [rk_ids[3]], rp=rp)[0] == NO_CREDENTIALS
        # the same nonce as a plain or level-3 ID is a different credential
        assert ga(d, [plain_id], rp=rp)[0] == OK
        assert ga(d, [uv_id], rp=rp)[0] == NO_CREDENTIALS      # needs UV
        assert set_pin(d, PIN) == OK
        _, tok = get_token(d, PIN)
        cdh = rand()
        st, r = d.cbor(GA, ga_params(rp=rp, allow=[uv_id], cdh=cdh,
                                     pin_auth=pin_auth(tok, cdh)))
        assert st == OK
        pub = ec.derive_private_key(int.from_bytes(priv_uv, "big"),
                                    ec.SECP256R1()).public_key()
        verify_sig(pub, r[2] + cdh, r[3])
        # IDs the firmware makes follow the same rules
        for prot in (None, 1, 2, 3):
            st, cid, cpub = mk(d, True, prot, tok, rp=rp,
                               user=b"k%s" % str(prot).encode())
            pr = hm(dk, rph, cid[32:], bytes([0x10 | (prot or 1)]))
            assert cid[:32] == hm(dk, pr, rph)
        st, cid, cpub = mk(d, False, 3, tok, rp=rp, user=b"l")
        pr = hm(dk, rph, cid[32:], b"\x03")
        assert cid[:32] == hm(dk, pr, rph)
        st, cid, cpub = mk(d, False, 2, tok, rp=rp, user=b"m")
        pr = hm(dk, rph, cid[32:])
        assert cid[:32] == hm(dk, pr, rph)      # level 2 is plain
        # constants, in case implementation and test change together
        for l in (1, 2, 3):
            assert rk_ids[l].hex() == RK_ID_KATS[l]
        assert uv_id.hex() == UV_ID_KAT
    finally:
        d.stop()
