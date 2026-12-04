# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 David Piegdon <dgit@piegdon.de>
# Part of tomu-fido2, a FIDO2 / U2F firmware for the Tomu.
"""Malformed input: errors only, never a crash (ASan/UBSan are the oracle;
a crash shows up as DeviceCrash)."""
import os
import struct

import pytest
from fido2 import cbor

from util import *


class Raw(bytes):
    """Pre-encoded CBOR inserted verbatim by enc()."""


def enc(o):
    if isinstance(o, Raw):
        return bytes(o)
    if isinstance(o, dict):
        out = head(5, len(o))
        for k, v in o.items():
            out += enc(k) + enc(v)
        return out
    if isinstance(o, list):
        return head(4, len(o)) + b"".join(enc(x) for x in o)
    return cbor.encode(o)


def head(major, n):
    if n < 24:
        return bytes([major << 5 | n])
    if n < 0x100:
        return bytes([major << 5 | 24, n])
    if n < 0x10000:
        return bytes([major << 5 | 25]) + struct.pack(">H", n)
    return bytes([major << 5 | 26]) + struct.pack(">I", n)


JUNK = [
    Raw(b"\x00"), Raw(b"\x20"), Raw(b"\x1b" + b"\xff" * 8),
    Raw(b"\x3b" + b"\xff" * 8), Raw(b"\x1a\xff\xff\xff\xff"),
    Raw(b"\x3a\x7f\xff\xff\xff"), Raw(b"\x40"), Raw(b"\x60"), Raw(b"\x80"),
    Raw(b"\xa0"), Raw(b"\xf4"), Raw(b"\xf5"), Raw(b"\xf6"), Raw(b"\xf7"),
    Raw(b"\xf9\x3c\x00"), Raw(b"\xfa\x3f\x80\x00\x00"),
    Raw(b"\xfb" + b"\0" * 8), Raw(b"\xc0\x60"), Raw(b"\xd8\x18\x40"),
    Raw(b"\x9f\xff"), Raw(b"\x5f\xff"), Raw(b"\x7f\xff"), Raw(b"\xbf\xff"),
    Raw(b"\xff"), Raw(b"\x1c"), Raw(b"\x5a\xff\xff\xff\xff"),
    Raw(b"\x7a\xff\xff\xff\xff"), Raw(b"\x9a\xff\xff\xff\xff"),
    Raw(b"\xba\xff\xff\xff\xff"), Raw(b"\x99\xff\xff"), Raw(b"\xb9\x10\x00"),
    Raw(b"\x58"), Raw(b"\x59\x01"), Raw(b"\xc6"),
]


def valid_requests(d):
    """A set of valid requests (bytes, command byte included)."""
    out = []
    st, r = d.cbor(MC, mc_params(rk=True, ext={"hmac-secret": True}))
    assert st == OK
    cid = r[2][55:55 + 64]
    out.append(bytes([MC]) + enc(mc_params(
        rk=True, ext={"hmac-secret": True}, exclude=[rand(64), cid])))
    out.append(bytes([MC]) + enc(mc_params(
        params=[EDDSA, ES256], uv=False, pin_auth=rand(16))))
    out.append(bytes([MC]) + enc(mc_params(
        rk=True, params=[EDDSA], ext={"hmac-secret": True, "credProtect": 2},
        user=b"ed")))
    out.append(bytes([GA]) + enc(ga_params(allow=[rand(16), cid], up=False)))
    ext, _ = hmac_ext(d, [rand(), rand()], {4: 1})
    out.append(bytes([GA]) + enc(ga_params(allow=[cid], ext=ext)))
    ext, _ = hmac_ext(d, [rand()])
    out.append(bytes([GA]) + enc(ga_params(ext=ext, pin_auth=rand(16))))
    ka, s = shared(d)
    penc = PP.encrypt(s, pad_pin("1234"))
    phe = pin_hash_enc(s, "1234")
    out.append(bytes([CPIN]) + enc({1: 1, 2: 1}))
    out.append(bytes([CPIN]) + enc({1: 1, 2: 2}))
    out.append(bytes([CPIN]) + enc({1: 1, 2: 3, 3: ka,
                                    4: PP.authenticate(s, penc), 5: penc}))
    out.append(bytes([CPIN]) + enc({1: 1, 2: 4, 3: ka, 4: rand(16),
                                    5: penc, 6: phe}))
    out.append(bytes([CPIN]) + enc({1: 1, 2: 5, 3: ka, 6: phe}))
    out.append(bytes([INFO]))
    out.append(bytes([GNA]))
    out.append(bytes([RESET]))
    # credential management (the MACs are random: parsing and the
    # unauthenticated paths)
    for sub, params in ((CM_META, None), (CM_RP_BEGIN, None),
                        (CM_CRED_BEGIN, {1: h("example.com"), 9: [b""]}),
                        (CM_DELETE, {2: cred_desc(cid)}),
                        (CM_DELETE, {2: {"id": cid, "x": {1: [2]}}})):
        out.append(bytes([CM]) + enc(cm_params(sub, params, auth=rand(16))))
    out.append(bytes([CM]) + enc({1: CM_RP_NEXT}))
    out.append(bytes([CM]) + enc({1: CM_CRED_NEXT, 2: {}, 3: 1}))
    return out


def test_truncation_every_length(dev):
    reqs = valid_requests(dev)
    for req in reqs:
        for n in range(len(req)):
            st = dev.raw(req[:n])[0]
            if req[0] not in (INFO, GNA, RESET, CM) and n > 1:
                assert st != OK, (req[0], n)
    # Trailing garbage after a complete request is ignored or rejected,
    # never crashes
    for req in reqs:
        dev.raw(req + b"\xff\x00")
    dev.cbor(INFO)


def test_wrong_types(dev):
    for cmd, base in ((MC, mc_params(rk=True)), (GA, ga_params()),
                      (CPIN, {1: 1, 2: 5}),
                      (CM, cm_params(CM_DELETE, {2: cred_desc(rand(64))},
                                     auth=rand(16)))):
        for k in list(base.keys()) + [3, 4, 5, 6, 7, 8, 9, 10, 0x20, -1]:
            for j in JUNK + [Raw(enc({"id": Raw(b"\xf6")})),
                             Raw(enc([{"id": 5}])),
                             Raw(enc([{"type": "public-key", "id": "x"}])),
                             Raw(enc([5])),
                             Raw(enc({"hmac-secret": Raw(b"\xf6")})),
                             Raw(enc({"rk": 1})), Raw(enc({1: 2})),
                             Raw(enc([{"alg": "x", "type": 1}]))]:
                p = dict(base)
                p[k] = j
                dev.raw(bytes([cmd]) + enc(p))
            # Non-text / non-int map keys
            for badkey in (Raw(b"\x40"), Raw(b"\xf5"), Raw(b"\x80"),
                           Raw(b"\x1b" + b"\0" * 8)):
                body = enc(base)[1:]
                req = bytes([cmd]) + head(5, len(base) + 1) + body + \
                    bytes(badkey) + b"\x00"
                assert dev.raw(req)[0] != OK
    # Top level not a map
    for cmd in (MC, GA, CPIN, CM):
        for j in JUNK:
            assert dev.raw(bytes([cmd]) + bytes(j))[0] != OK
    dev.cbor(INFO)


def test_huge_lengths(dev):
    big = [b"\x5a\xff\xff\xff\xff", b"\x7a\xff\xff\xff\xff",
           b"\x9a\xff\xff\xff\xff", b"\xba\xff\xff\xff\xff",
           b"\x9a\x7f\xff\xff\xff", b"\xba\x80\x00\x00\x00",
           b"\x59\xff\xff", b"\x99\x04\x00", b"\xb9\x02\x00"]
    for cmd in (MC, GA, CPIN, CM):
        for b in big:
            for pre in (b"", b"\xa1\x01", b"\xa1\x20", b"\xa1\x02",
                        b"\xa2\x01\x58\x20" + b"\0" * 32 + b"\x02",
                        b"\xa1\x03\x81", b"\xa1\x05\x81\xa1\x62id",
                        b"\xa1\x04\xa1\x6bhmac-secret",
                        b"\xa1\x06\xa1\x6bhmac-secret\xa1\x01"):
                for tail in (b"", b"\0" * 40):
                    st = dev.raw(bytes([cmd]) + pre + b + tail)[0]
                    assert st != OK
    dev.cbor(INFO)


@pytest.mark.parametrize("depth", [10, 1000, 20000])
def test_deep_nesting(dev, depth):
    for opener in (b"\x81", b"\xa1\x00", b"\xc6", b"\xa1\x81"):
        junk = opener * depth + b"\x00" * 2
        # Inside an unknown key (skipped), and where a value is expected
        for cmd in (MC, GA, CPIN, CM):
            dev.raw(bytes([cmd]) + b"\xa1\x18\x20" + junk)
            dev.raw(bytes([cmd]) + b"\xa1\x01" + junk)
        p = mc_params()
        req = bytes([MC]) + head(5, len(p) + 1) + enc(p)[1:] + \
            b"\x18\x20" + junk
        st = dev.raw(req)[0]
        if opener == b"\x81" or opener == b"\xc6":
            # well-formed (exactly one leaf) when depth items close
            pass
        # unknown extension holding deep junk
        p = mc_params(ext={"x": Raw(junk)})
        dev.raw(bytes([MC]) + enc(p))
    # A complete deep unknown value is skipped and the request succeeds.
    p = mc_params()
    req = bytes([MC]) + head(5, len(p) + 1) + enc(p)[1:] + b"\x18\x20" + \
        b"\x81" * depth + b"\x00"
    assert dev.raw(req)[0] == OK
    dev.cbor(INFO)


def test_unknown_keys_extensions(dev):
    p = mc_params(ext={"credProtect": 3, "credBlob": b"x", "largeBlobKey": True,
                       "minPinLength": True, "zzz": {1: [2, {3: b""}]}})
    # (0x0a is enterpriseAttestation since CTAP 2.1: test_fido21.py)
    for k in (0x0b, 0x0c, 0x20, 0x7f, 0x100, -5):
        p[k] = {"x": [1, b"2"]}
    p[6]["credProtect"] = 2
    st, r = dev.cbor(MC, p)
    assert st == OK
    check_mc(r, "example.com", p[1], UP | AT | ED, {"credProtect": 2})
    cid = r[2][55:55 + 64]
    q = ga_params(allow=[cid], ext={"credBlob": True, "zzz": 1,
                                    "credProtect": 3})
    for k in (8, 9, 0x20, -1):
        q[k] = [Raw(b"\xf6"), {"a": 1}]
    assert dev.raw(bytes([GA]) + enc(q))[0] == OK
    # (9, permissions, and 10, rpId, are clientPIN keys since CTAP 2.1)
    assert dev.cbor(CPIN, {1: 1, 2: 1, 0x0b: "x", 0x10: [1]})[0] == OK


def complete(j):
    """Is J exactly one complete, definite-length CBOR item?"""
    b = bytes(j)

    def item(i):
        if i >= len(b):
            raise ValueError
        major, ai = b[i] >> 5, b[i] & 0x1f
        i += 1
        if ai < 24:
            v = ai
        elif ai < 28:
            n = 1 << (ai - 24)
            if i + n > len(b):
                raise ValueError
            v = int.from_bytes(b[i:i + n], "big")
            i += n
        else:
            raise ValueError            # indefinite length, break, reserved
        if major in (2, 3):
            if i + v > len(b):
                raise ValueError
            return i + v
        if major in (4, 5):
            for _ in range(v * (2 if major == 5 else 1)):
                i = item(i)
            return i
        if major == 6:
            return item(i)
        return i

    try:
        return item(0) == len(b)
    except (ValueError, RecursionError):
        return False


def test_credman_wrong_types_authenticated(dev):
    """Junk in the sub-command parameters, with a MAC that is valid for
    exactly those bytes, so that requests get past the PIN check: never
    PIN_AUTH_INVALID, a type error where a known key holds junk, and a
    delete that reports OK really deleted."""
    assert set_pin(dev, "1234") == OK
    _, tok = get_token(dev, "1234")

    def new_cred():
        nonlocal tok
        p = mc_params(rk=True)
        p[8], p[9] = pin_auth(tok, p[1]), 1
        st, r = dev.cbor(MC, p)
        assert st == OK
        _, tok = get_token(dev, "1234")     # the touch used it up
        return r[2][55:55 + 64]

    def count():
        st, r = dev.cbor(CM, cm_params(CM_META, token=tok))
        return r[1]

    cid = new_cred()
    dup_id = Raw(b"\xa2\x62id" + cbor.encode(cid) + b"\x62id" +
                 cbor.encode(rand(64)))          # "id" twice (raw CBOR)
    seen = {}
    for sub in (CM_META, CM_RP_BEGIN, CM_CRED_BEGIN, CM_DELETE):
        for k in (1, 2, 3, -1, 0x20):
            for j in JUNK + [Raw(enc({"id": Raw(b"\xf6")})),
                             Raw(enc({"id": cid[:10]})),
                             Raw(enc({"id": cid + b"x"})), dup_id,
                             Raw(enc([cid])), Raw(enc({1: 2}))]:
                params = {1: h("example.com"), 2: cred_desc(cid)}
                params[k] = j
                body = enc(params)
                auth = PP.authenticate(tok, bytes([sub]) + body)
                req = enc({1: sub, 2: Raw(body), 3: 1, 4: auth})
                before = count()
                st = dev.raw(bytes([CM]) + req)[0]
                seen[st] = seen.get(st, 0) + 1
                if not complete(j):
                    # an incomplete item runs on into the bytes after the
                    # parameters: just never accepted
                    assert st != OK and count() == before
                    continue
                assert st != PIN_AUTH_INVALID
                if k == 1:
                    assert st == CBOR_UNEXPECTED_TYPE, (sub, j)
                elif k == 2:
                    assert st in (OK, CBOR_UNEXPECTED_TYPE, MISSING_PARAMETER,
                                  NO_CREDENTIALS), hex(st)
                else:
                    assert st in (OK, CBOR_UNEXPECTED_TYPE), hex(st)
                if sub == CM_DELETE and st == OK:
                    assert count() == before - 1
                    cid = new_cred()
                else:
                    assert count() == before
    assert seen.get(OK) and seen.get(CBOR_UNEXPECTED_TYPE)
    assert dev.cbor(INFO)[0] == OK


def test_resp_buffer_small(dev):
    """Response buffer too small: error, no overflow."""
    st, r = dev.cbor(MC, mc_params(rk=True, user=rand(64),
                                   ext={"hmac-secret": True}))
    cid = r[2][55:55 + 64]
    for n in (1, 2, 10, 50, 100, 200, 300):
        ext, _ = hmac_ext(dev, [rand(), rand()])
        dev.resp_max(n)
        dev.raw(bytes([MC]) + enc(mc_params()))
        dev.raw(bytes([GA]) + enc(ga_params(allow=[cid])))
        dev.raw(bytes([GA]) + enc(ga_params(ext=ext)))
        dev.raw(bytes([INFO]))
        dev.raw(bytes([CPIN]) + enc({1: 1, 2: 2}))
        dev.resp_max(1024)
    # credential management responses
    assert set_pin(dev, "1234") == OK
    _, tok = get_token(dev, "1234")
    for n in (1, 2, 10, 50, 100, 200):
        for sub, params in ((CM_META, None), (CM_RP_BEGIN, None),
                            (CM_CRED_BEGIN, {1: h("example.com")})):
            dev.resp_max(n)
            st = dev.raw(bytes([CM]) + enc(cm_params(sub, params, tok)))[0]
            assert st in (OK, ERR_OTHER), (n, sub, hex(st))
            assert st == ERR_OTHER or n > 2
            dev.resp_max(1024)
    assert dev.cbor(INFO)[0] == OK


def test_max_size_responses_fit(dev):
    """Largest responses fit in the 1024-byte message buffer."""
    name = "n" * 200
    st, r = dev.cbor(MC, mc_params(rk=True, user=rand(64), name=name,
                                   display=name, ext={"hmac-secret": True}))
    assert st == OK
    assert set_pin(dev, "1234") == OK
    _, tok = get_token(dev, "1234")
    ext, _ = hmac_ext(dev, [rand(), rand()])
    cdh = rand()
    resp = dev.raw(bytes([GA]) + enc(ga_params(
        cdh=cdh, ext=ext, pin_auth=pin_auth(tok, cdh))))
    assert resp[0] == OK
    assert len(resp) < 1024


def fuzz_corpus(dev):
    c = valid_requests(dev)
    # requests with a PIN-session flavour
    return [x for x in c if len(x) < 2000]


@pytest.mark.parametrize("with_pin", [False, True])
def test_fuzz(dev, with_pin):
    corpus = fuzz_corpus(dev)
    iters = int(os.environ.get("FUZZ_ITERS", "150000"))
    seed = int.from_bytes(os.urandom(8), "little")
    total, ok = 0, 0
    hist = {}
    chunk = 50000
    while total < iters:
        n = min(chunk, iters - total)
        it, k, h = dev.fuzz(corpus, n, seed + total, with_pin)
        assert it == n
        total += it
        ok += k
        for s, c in h.items():
            hist[s] = hist.get(s, 0) + c
    print("fuzz seed %#x: %d iterations, %d OK, statuses %s" % (
        seed, total, ok, {hex(k): v for k, v in sorted(hist.items())}))
    assert ok > 0
    dev.cbor(INFO)
