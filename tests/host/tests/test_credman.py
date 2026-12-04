# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 David Piegdon <dgit@piegdon.de>
# Part of tomu-fido2, a FIDO2 / U2F firmware for the Tomu.
"""authenticatorCredentialManagement, CTAP 2.1 prototype (command 0x41):
python-fido2's CredentialManagement against the firmware, every
sub-command, the error paths, RP ID truncation, the enumeration state,
and deletion with power loss and worn flash."""
import hmac as _hmac

import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from fido2.ctap import CtapError
from fido2.ctap2 import Ctap2
from fido2.ctap2.credman import CredentialManagement
from fido2.ctap2.pin import ClientPin

from harness import Direct, DirectDevice, PowerLoss, rk_fields, capacity
from util import *

RK_VALID = 0x32464B52
PIN = "1234"


def make_rk(d, rp="example.com", user=b"user1", tok=None, **kw):
    p = mc_params(rp=rp, user=user, rk=True, **kw)
    if tok is not None:
        p[8] = pin_auth(tok, p[1])
        p[9] = PP.VERSION
    st, r = d.cbor(MC, p)
    assert st == OK, hex(st)
    flags = UP | AT | (UV if tok is not None else 0)
    cid, pub, _ = check_mc(r, rp, p[1], flags)
    return cid, pub


def with_pin(d):
    """Set the PIN, return token (d)."""
    assert set_pin(d, PIN) == OK
    return token(d)


def token(d):
    """The PIN as a client uses it: a fresh token for every request
    (a token is used up by a touch, and replaced by the next one)."""
    return Pin(d, PIN)


def cm(d, sub, params=None, tok=None, **kw):
    return d.cbor(CM, cm_params(sub, params, tok, **kw))


def credman(d, tok):
    """python-fido2's CredentialManagement (command 0x0a), with a token
    with the cm permission if TOK is a Pin."""
    ctap = Ctap2(DirectDevice(d))
    if isinstance(tok, Pin):
        tok = Pin(tok.d, tok.pin, P_CM, tok.rp)
    return CredentialManagement(ctap, PP, tok() if callable(tok) else tok)


def all_rps(d, tok):
    """{rp id hash: rp entity} via the raw sub-commands"""
    st, r = cm(d, CM_RP_BEGIN, tok=tok)
    if st == NO_CREDENTIALS:
        return {}
    assert st == OK, hex(st)
    out = {r[4]: r[3]}
    for _ in range(r[5] - 1):
        st, q = cm(d, CM_RP_NEXT)
        assert st == OK, hex(st)
        assert set(q) == {3, 4}
        out[q[4]] = q[3]
    assert len(out) == r[5]
    return out


def creds_of(d, tok, rp):
    st, r = cm(d, CM_CRED_BEGIN, {1: h(rp)}, tok)
    if st == NO_CREDENTIALS:
        return []
    assert st == OK, hex(st)
    out = [r]
    for _ in range(r[9] - 1):
        st, q = cm(d, CM_CRED_NEXT)
        assert st == OK, hex(st)
        assert set(q) == {6, 7, 8, 10}
        out.append(q)
    return out


# ---------------------------------------------------------------------------
# Through python-fido2, as a host would

def test_python_fido2_credman(rkdev):
    d = rkdev
    cap = capacity(d.rk_pages)
    tok = with_pin(d)
    cm_ = credman(d, tok)
    assert CredentialManagement.is_supported(Ctap2(DirectDevice(d)).info)
    assert cm_.get_metadata() == {1: 0, 2: cap}
    assert cm_.enumerate_rps() == []
    assert cm_.enumerate_creds(h("example.com")) == []

    made = {}
    accounts = [("example.com", b"alice"), ("example.com", b"bob"),
                ("other.example", b"alice"), ("third.example", b"carol")]
    for rp, user in accounts[:cap]:
        cid, pub = make_rk(d, rp, user, tok, name=user.decode() + "@x",
                           display=user.decode().title())
        made[cid] = (rp, user, pub)
    cm_ = credman(d, tok)               # the registrations replaced its token
    meta = cm_.get_metadata()
    assert meta == {1: len(made), 2: cap - len(made)}

    rps = cm_.enumerate_rps()
    want_rps = {rp for rp, _, _ in made.values()}
    assert len(rps) == len(want_rps)
    assert rps[0][5] == len(want_rps)
    assert {r[3]["id"] for r in rps} == want_rps
    for r in rps:
        assert r[3] == {"id": r[3]["id"]}
        assert r[4] == h(r[3]["id"])

    seen = {}
    for rp in want_rps:
        creds = cm_.enumerate_creds(h(rp))
        n = sum(1 for v in made.values() if v[0] == rp)
        assert len(creds) == n and creds[0][9] == n
        for c in creds:
            cid = c[7]["id"]
            assert c[7] == {"id": cid, "type": "public-key"}
            rp_, user, pub = made[cid]
            assert rp_ == rp
            assert c[6] == {"id": user, "name": user.decode() + "@x",
                            "displayName": user.decode().title()}
            # The public key is the credential's: it verifies a signature.
            assert cose_pub(c[8]).public_numbers() == pub.public_numbers()
            seen[cid] = c
    assert set(seen) == set(made)

    # Delete one; the rest stays.
    victim = next(iter(made))
    rp, user, pub = made.pop(victim)
    cm_.delete_cred(cred_desc(victim))
    assert cm_.get_metadata() == {1: len(made), 2: cap - len(made)}
    assert victim not in {c[7]["id"] for c in cm_.enumerate_creds(h(rp))}
    with pytest.raises(CtapError) as e:
        cm_.delete_cred(cred_desc(victim))
    assert e.value.code == NO_CREDENTIALS
    # Discovery no longer offers it.
    cdh = rand()
    st, r = d.cbor(GA, ga_params(rp=rp, cdh=cdh, pin_auth=pin_auth(tok, cdh)))
    if st == OK:
        ids = [r[1]["id"]] + [d.cbor(GNA)[1][1]["id"]
                              for _ in range(r.get(5, 1) - 1)]
        assert victim not in ids
    else:
        assert st == NO_CREDENTIALS
    # Deleting revokes: the ID is no longer accepted either.
    st, r = d.cbor(GA, ga_params(rp=rp, allow=[victim]))
    assert st == NO_CREDENTIALS
    d.restart()
    tok = token(d)
    cm_ = credman(d, tok)
    assert cm_.get_metadata()[1] == len(made)
    # Everything can be deleted, after which the store is empty again.
    for cid in list(made):
        cm_.delete_cred(cred_desc(cid))
    assert cm_.get_metadata() == {1: 0, 2: cap}
    assert cm_.enumerate_rps() == []
    # and the freed slots can be used again
    for i in range(cap):
        make_rk(d, "example.com", b"u%d" % i, tok)
    cm_ = credman(d, tok)
    assert cm_.get_metadata() == {1: cap, 2: 0}


def test_public_key_and_id_follow_the_derivation(tmp_path):
    """With a known device key: the ID enumerated is tag || nonce as the
    derivation prescribes, the public key is that of the derived private
    key, and the private key appears nowhere in the responses."""
    dk = bytes(range(32))
    path = str(tmp_path / "flash.bin")
    img = bytearray(b"\xff" * (7 * 1024))
    img[0:64] = dk + h(dk)
    open(path, "wb").write(img)
    d = Direct(rk_pages=4, flash=path)
    try:
        tok = with_pin(d)
        cid, pub = make_rk(d, "crede:", b"u", tok)
        nonce = cid[32:]
        # the resident kind: domain byte 0x10 | level (here 1) after the
        # nonce
        priv = _hmac.new(dk, h("crede:") + nonce + b"\x11",
                         "sha256").digest()
        tag = _hmac.new(dk, priv + h("crede:"), "sha256").digest()
        assert cid == tag + nonce
        raw = d.raw(bytes([CM]) + cbor.encode(
            cm_params(CM_CRED_BEGIN, {1: h("crede:")}, tok)))
        assert raw[0] == OK and priv not in raw
        r = cbor.decode(raw[1:])
        assert r[7]["id"] == cid
        want = ec.derive_private_key(int.from_bytes(priv, "big"),
                                     ec.SECP256R1()).public_key()
        assert cose_pub(r[8]).public_numbers() == want.public_numbers()
        # the slot holds the nonce, never the tag or the key
        for _, marker, s in d.rk_slots():
            if marker == RK_VALID:
                assert rk_fields(s)["nonce"] == nonce
                assert tag not in s and priv not in s
    finally:
        d.stop()


def test_resident_credential_assertions_unchanged(dev):
    """Discovery gives the same credential ID, signature key and
    hmac-secret output as the allowList does (the tag is derived again
    instead of stored)."""
    p = mc_params(rp="crede:", user=b"u", rk=True,
                  ext={"hmac-secret": True})
    st, r = dev.cbor(MC, p)
    cid, pub, _ = check_mc(r, "crede:", p[1], UP | AT | ED,
                           {"hmac-secret": True})
    salt = rand()
    outs = []
    for allow in ([cid], None):
        ext, dec = hmac_ext(dev, [salt])
        cdh = rand()
        st, r = dev.cbor(GA, ga_params(rp="crede:", allow=allow, cdh=cdh,
                                       ext=ext))
        assert st == OK and r[1]["id"] == cid
        check_ga(r, "crede:", cdh, pub, UP | ED)
        outs.append(dec(AuthenticatorData(r[2]).extensions["hmac-secret"]))
    assert outs[0] == outs[1]


# ---------------------------------------------------------------------------
# Authorisation

def test_no_pin_no_information(dev):
    """Without a PIN the command is refused, and says nothing about what
    is stored, not even whether anything is."""
    for has_creds in (False, True):
        if has_creds:
            make_rk(dev)
        for sub, params in ((CM_META, None), (CM_RP_BEGIN, None),
                            (CM_CRED_BEGIN, {1: h("example.com")}),
                            (CM_DELETE, {2: cred_desc(rand(64))})):
            assert cm(dev, sub, params) == (PIN_REQUIRED, None)
            assert cm(dev, sub, params, auth=rand(16)) == (PIN_NOT_SET, None)
            assert cm(dev, sub, params, auth=b"") == (PIN_NOT_SET, None)
        for sub in (CM_RP_NEXT, CM_CRED_NEXT):
            assert cm(dev, sub) == (NOT_ALLOWED, None)
    # A token is never handed out without a PIN.
    ka, s = shared(dev)
    st, _ = dev.cbor(CPIN, {1: 1, 2: 5, 3: ka, 6: pin_hash_enc(s, "")})
    assert st == PIN_NOT_SET


def test_pin_auth_checked(dev, proto):
    tok = with_pin(dev)
    make_rk(dev, tok=tok)
    tok = tok()                         # one token for all the cases
    r0 = retries(dev)
    rph = {1: h("example.com")}
    cases = [
        cm_params(CM_META),                                 # no auth
        cm_params(CM_META, auth=rand(16)),                  # wrong MAC
        cm_params(CM_META, token=rand(32)),                 # wrong token
        cm_params(CM_META, token=tok, proto=3),
        cm_params(CM_META, token=tok, proto=None),
        cm_params(CM_META, auth=PP.authenticate(tok, b"\x01")[:-1]),
        cm_params(CM_META, auth=PP.authenticate(tok, b"\x02")),  # other sub
        cm_params(CM_META, auth=PP.authenticate(tok, b"")),
        cm_params(CM_RP_BEGIN, auth=PP.authenticate(tok, b"\x01")),
        # MAC over other parameters than those sent
        {**cm_params(CM_CRED_BEGIN, {1: h("other")}, tok), 2: rph},
        # MAC without the parameters
        cm_params(CM_CRED_BEGIN, rph, auth=PP.authenticate(tok, b"\x04")),
        cm_params(CM_DELETE, {2: cred_desc(rand(64))}, auth=rand(16)),
        cm_params(CM_META, token=tok, proto=0),
        # the token with the other protocol: it was handed out for PP's
        cm_params(CM_META, auth=PROTOCOLS[3 - PP.VERSION]().authenticate(
            tok, b"\x01"), proto=3 - PP.VERSION),
    ]
    want = [PIN_REQUIRED, PIN_AUTH_INVALID, PIN_AUTH_INVALID,
            INVALID_PARAMETER, MISSING_PARAMETER, PIN_AUTH_INVALID,
            PIN_AUTH_INVALID, PIN_AUTH_INVALID, PIN_AUTH_INVALID,
            PIN_AUTH_INVALID, PIN_AUTH_INVALID, PIN_AUTH_INVALID,
            INVALID_PARAMETER, PIN_AUTH_INVALID]
    if PP.VERSION == 2:
        # protocol 2 checks all 32 bytes, not the 16 of protocol 1
        cases.append(cm_params(CM_META,
                               auth=PP.authenticate(tok, b"\x01")[:16]))
        want.append(PIN_AUTH_INVALID)
    for _ in range(2):
        for p, w in zip(cases, want):
            assert dev.cbor(CM, p) == (w, None), (p, hex(w))
    # Wrong MACs, like everywhere else in this firmware, are not counted
    # as PIN attempts: the PIN still works and no retry was used.
    assert retries(dev) == r0
    assert cm(dev, CM_META, tok=tok)[0] == OK
    assert get_token(dev, PIN)[0] == OK


def test_token_dies_with_pin_change_and_power_cycle(dev):
    tok = with_pin(dev)()
    assert cm(dev, CM_META, tok=tok)[0] == OK
    assert change_pin(dev, PIN, "5678") == OK
    assert cm(dev, CM_META, tok=tok)[0] == PIN_AUTH_INVALID
    st, tok = get_token(dev, "5678")
    assert cm(dev, CM_META, tok=tok)[0] == OK
    dev.reboot()
    assert cm(dev, CM_META, tok=tok)[0] == PIN_AUTH_INVALID


def test_parameters(dev):
    tok = with_pin(dev)
    cid, _ = make_rk(dev, tok=tok)
    # sub-command
    assert dev.cbor(CM, {3: 1, 4: rand(16)}) == (MISSING_PARAMETER, None)
    for sub in (0, 8, 0x41, 0x101, 0xffffffff):     # 7: test_fido21_update
        assert dev.cbor(CM, cm_params(sub, auth=rand(16))) == \
            ((MISSING_PARAMETER if sub == 0 else INVALID_SUBCOMMAND), None)
    assert dev.cbor(CM, {1: -1})[0] == CBOR_UNEXPECTED_TYPE
    assert dev.cbor(CM, {1: "x"})[0] == CBOR_UNEXPECTED_TYPE
    assert dev.cbor(CM, [1])[0] == CBOR_UNEXPECTED_TYPE
    assert dev.raw(bytes([CM]))[0] == CBOR_UNEXPECTED_TYPE
    # required sub-command parameters
    assert cm(dev, CM_CRED_BEGIN, tok=tok) == (MISSING_PARAMETER, None)
    assert cm(dev, CM_CRED_BEGIN, {2: cred_desc(cid)}, tok) == \
        (MISSING_PARAMETER, None)
    assert cm(dev, CM_DELETE, tok=tok) == (MISSING_PARAMETER, None)
    assert cm(dev, CM_DELETE, {1: h("example.com")}, tok) == \
        (MISSING_PARAMETER, None)
    assert cm(dev, CM_DELETE, {2: {"type": "public-key"}}, tok) == \
        (MISSING_PARAMETER, None)
    for bad in (h("x")[:31], h("x") + b"\0", "example.com"):
        assert cm(dev, CM_CRED_BEGIN, {1: bad}, tok)[0] == \
            CBOR_UNEXPECTED_TYPE
    assert cm(dev, CM_DELETE, {2: cid}, tok)[0] == CBOR_UNEXPECTED_TYPE
    assert cm(dev, CM_DELETE, {2: {"id": "x"}}, tok)[0] == \
        CBOR_UNEXPECTED_TYPE
    # unknown keys are ignored (and covered by the MAC like the rest)
    assert cm(dev, CM_CRED_BEGIN, {1: h("example.com"), 7: [1, {}]},
              tok)[0] == OK
    st, r = dev.cbor(CM, {**cm_params(CM_META, token=tok),
                          5: "x", 0x20: {1: 2}})
    assert st == OK
    # an rpIDHash with getCredsMetadata / enumerateRPsBegin changes nothing
    st, r = cm(dev, CM_RP_BEGIN, {1: h("nothing")}, tok)
    assert st == OK and r[3] == {"id": "example.com"}

    # nothing there
    assert cm(dev, CM_CRED_BEGIN, {1: h("other")}, tok) == \
        (NO_CREDENTIALS, None)
    for bad in (rand(64), cid[:63], cid + b"\0", b"",
                rand(32) + cid[32:],            # right nonce, wrong tag
                cid[:32] + rand(32)):
        assert cm(dev, CM_DELETE, {2: cred_desc(bad)}, tok) == \
            (NO_CREDENTIALS, None), bad.hex()
    # a non-resident credential of this key is not in the store
    p = mc_params()
    st, r = dev.cbor(MC, {**p, 8: pin_auth(tok, p[1]), 9: 1})
    nrk = r[2][55:55 + 64]
    assert cm(dev, CM_DELETE, {2: cred_desc(nrk)}, tok) == \
        (NO_CREDENTIALS, None)
    assert cm(dev, CM_META, tok=tok)[1][1] == 1
    # the descriptor's "type" is not looked at
    assert cm(dev, CM_DELETE, {2: {"id": cid}}, tok) == (OK, None)
    assert cm(dev, CM_RP_BEGIN, tok=tok) == (NO_CREDENTIALS, None)
    assert cm(dev, CM_META, tok=tok)[1] == {1: 0, 2: 12}


# ---------------------------------------------------------------------------
# Enumeration state

def fill(d, tok, n_rps=3, per_rp=2):
    for i in range(n_rps):
        for j in range(per_rp):
            make_rk(d, "rp%d.example" % i, b"u%d" % j, tok)


def test_enumeration_order_and_end(dev):
    tok = with_pin(dev)
    fill(dev, tok)
    rps = all_rps(dev, tok)             # each once, in no particular order
    assert sorted(e["id"] for e in rps.values()) == \
        ["rp0.example", "rp1.example", "rp2.example"]
    assert cm(dev, CM_RP_NEXT) == (NOT_ALLOWED, None)      # past the end
    creds = creds_of(dev, tok, "rp1.example")
    assert [c[6]["id"] for c in creds] == [b"u1", b"u0"]   # newest first
    assert cm(dev, CM_CRED_NEXT) == (NOT_ALLOWED, None)
    # single result: nothing to continue
    make_rk(dev, "single.example", b"s", tok)
    st, r = cm(dev, CM_CRED_BEGIN, {1: h("single.example")}, tok)
    assert st == OK and r[9] == 1
    assert cm(dev, CM_CRED_NEXT) == (NOT_ALLOWED, None)


def test_enumeration_state_is_not_shared(dev):
    """Each enumeration can only be continued by its own GetNext, right
    after it; anything else in between ends it."""
    tok = with_pin(dev)
    fill(dev, tok)
    tok = tok()                         # no token request in between
    begin_rp = cm_params(CM_RP_BEGIN, token=tok)
    begin_cr = cm_params(CM_CRED_BEGIN, {1: h("rp0.example")}, tok)

    def started(p):
        st, r = dev.cbor(CM, p)
        assert st == OK

    # wrong continuation
    started(begin_rp)
    assert cm(dev, CM_CRED_NEXT) == (NOT_ALLOWED, None)
    assert cm(dev, CM_RP_NEXT) == (NOT_ALLOWED, None)     # and it is over
    started(begin_cr)
    assert cm(dev, CM_RP_NEXT) == (NOT_ALLOWED, None)
    started(begin_cr)
    assert dev.cbor(GNA) == (NOT_ALLOWED, None)
    assert cm(dev, CM_CRED_NEXT) == (NOT_ALLOWED, None)
    # getAssertion's state is not a credential enumeration
    cdh = rand()
    st, r = dev.cbor(GA, ga_params(rp="rp0.example", cdh=cdh,
                                   pin_auth=pin_auth(tok, cdh)))
    assert st == OK and r[5] == 2
    assert cm(dev, CM_CRED_NEXT) == (NOT_ALLOWED, None)
    assert dev.cbor(GNA) == (NOT_ALLOWED, None)
    # any other message in between
    tok = token(dev)()                  # the touch used the token up
    begin_rp = cm_params(CM_RP_BEGIN, token=tok)
    for other in (lambda: dev.cbor(INFO), lambda: retries(dev),
                  lambda: cm(dev, CM_META, tok=tok),
                  lambda: cm(dev, CM_DELETE, {2: cred_desc(rand(64))}, tok),
                  lambda: dev.raw(bytes([CM]) + b"\xff"),
                  lambda: cm(dev, 9),
                  lambda: dev.raw(b"\x09"), lambda: dev.raw(b""),
                  lambda: cm(dev, CM_RP_BEGIN, auth=rand(16)),
                  lambda: dev.reboot()):
        started(begin_rp)
        other()
        assert cm(dev, CM_RP_NEXT) == (NOT_ALLOWED, None)
    # undisturbed it works, and a GetNext keeps it going
    tok = token(dev)()                  # the reboot made a new one
    begin_rp = cm_params(CM_RP_BEGIN, token=tok)
    started(begin_rp)
    assert cm(dev, CM_RP_NEXT)[0] == OK
    assert cm(dev, CM_RP_NEXT)[0] == OK
    assert cm(dev, CM_RP_NEXT)[0] == NOT_ALLOWED


def test_enumeration_expires(dev):
    """30 s after it started (the main thread clears ctap_next_ttl), and
    for getNextAssertion as well."""
    tok = with_pin(dev)
    fill(dev, tok)
    t = tok()                           # each request is sent twice
    for p, nxt in ((cm_params(CM_RP_BEGIN, token=t), CM_RP_NEXT),
                   (cm_params(CM_CRED_BEGIN, {1: h("rp2.example")}, t),
                    CM_CRED_NEXT)):
        assert dev.cbor(CM, p)[0] == OK
        dev.next_ttl(1)                 # nearly over: still fine
        assert cm(dev, nxt)[0] == OK
        assert dev.cbor(CM, p)[0] == OK
        dev.next_ttl(0)
        assert cm(dev, nxt) == (NOT_ALLOWED, None)
        dev.next_ttl(60)                # and it does not come back
        assert cm(dev, nxt) == (NOT_ALLOWED, None)
    cdh = rand()
    assert dev.cbor(GA, ga_params(rp="rp0.example", cdh=cdh,
                                  pin_auth=pin_auth(tok, cdh)))[0] == OK
    dev.next_ttl(0)
    assert dev.cbor(GNA) == (NOT_ALLOWED, None)


def test_enumeration_after_delete_and_store(dev):
    """Credentials change only through other messages, which end an
    enumeration; a new one sees the new state."""
    tok = with_pin(dev)
    fill(dev, tok)
    creds = creds_of(dev, tok, "rp0.example")
    t = tok()                           # no token request in between
    assert [c[6]["id"] for c in creds] == [b"u1", b"u0"]
    assert cm(dev, CM_RP_BEGIN, tok=t)[0] == OK
    assert cm(dev, CM_DELETE, {2: creds[0][7]}, t) == (OK, None)
    assert cm(dev, CM_RP_NEXT) == (NOT_ALLOWED, None)
    assert len(creds_of(dev, tok, "rp0.example")) == 1
    t = tok()
    assert cm(dev, CM_CRED_BEGIN, {1: h("rp0.example")}, t)[0] == OK
    make_rk(dev, "rp0.example", b"new", t)
    assert cm(dev, CM_CRED_NEXT) == (NOT_ALLOWED, None)
    assert [c[6]["id"] for c in creds_of(dev, tok, "rp0.example")] == \
        [b"new", b"u0"]
    # deleting the last credential of an RP removes the RP
    for c in creds_of(dev, tok, "rp0.example"):
        assert cm(dev, CM_DELETE, {2: c[7]}, tok) == (OK, None)
    assert {e["id"] for e in all_rps(dev, tok).values()} == \
        {"rp1.example", "rp2.example"}


# ---------------------------------------------------------------------------
# RP ID truncation (CTAP 2.1, 6.8.7), with the examples given there

TRUNC = [
    ("example.com", "example.com"),
    ("myfidousingwebsite.hostingprovider.net",
     "\u2026ngwebsite.hostingprovider.net"),
    ("mygreatsite.hostingprovider.info", "mygreatsite.hostingprovider.info"),
    ("otherprotocol://myfidousingwebsite.hostingprovider.net",
     "otherprotocol:\u2026ingprovider.net"),
    ("veryexcessivelylargeprotocolname://example.com",
     "veryexcessivelylargeprotocolname"),
]


def spec_truncate(rpid):
    """The reference code of CTAP 2.1, 6.8.7, in Python."""
    MAX = 32
    if len(rpid) <= MAX:
        return rpid
    out = b""
    c = rpid.find(b":")
    if c >= 0:
        out = rpid[:min(c + 1, MAX)]
    if MAX - len(out) < 3:
        return out
    out += b"\xe2\x80\xa6"
    n = MAX - len(out)
    return out + rpid[len(rpid) - n:]


def test_spec_truncate_reference():
    for rp, want in TRUNC:
        assert spec_truncate(rp.encode()) == want.encode()


@pytest.mark.parametrize("rp,want", TRUNC + [
    ("a" * 33, "\u2026" + "a" * 29),
    ("x:" + "a" * 31, "x:\u2026" + "a" * 27),
    ("a" * 28 + ":bcde", "a" * 28 + ":\u2026"),   # room for "…" only
    ("a" * 30 + ":bcd", "a" * 30 + ":"),          # no room for "…"
    ("a" * 40 + ":", "a" * 32),
    (":" + "b" * 40, ":\u2026" + "b" * 28),
    ("a" * 500 + ".example", "\u2026" + ("a" * 500 + ".example")[-29:]),
    ("", ""),
    ("a" * 32, "a" * 32),
])
def test_rp_id_truncation(dev, rp, want):
    assert spec_truncate(rp.encode()) == want.encode()
    tok = with_pin(dev)
    make_rk(dev, rp, b"u", tok)
    st, r = cm(dev, CM_RP_BEGIN, tok=tok)
    assert st == OK
    assert r[3] == {"id": want}
    assert r[4] == h(rp)            # the hash is of the full RP ID
    # credentials are found by the full RP ID only
    assert len(creds_of(dev, tok, rp)) == 1
    if want != rp:
        assert creds_of(dev, tok, want) == []
    cdh = rand()
    st, r = dev.cbor(GA, ga_params(rp=rp, cdh=cdh,
                                   pin_auth=pin_auth(tok, cdh)))
    assert st == OK


def test_many_rps_fill_the_store(rkdev):
    d = rkdev
    cap = capacity(d.rk_pages)
    tok = with_pin(d)
    for i in range(cap):
        make_rk(d, "rp%02d." % i + "x" * 40, b"u", tok)
    rps = all_rps(d, tok)
    assert len(rps) == cap
    assert all(len(e["id"].encode()) == 32 for e in rps.values())
    assert set(rps) == {h("rp%02d." % i + "x" * 40) for i in range(cap)}
    assert cm(d, CM_META, tok=tok)[1] == {1: cap, 2: 0}


# ---------------------------------------------------------------------------
# Deletion: power loss, worn flash

def valid_nonces(d):
    return {n for _, _, _, n in d.rk_valid()}


@pytest.mark.parametrize("mode", [0, 1, 2, 3])
def test_delete_power_loss(tmp_path, mode):
    """Power lost while a delete is written (marker, then 63 words of
    zeros): the credential is either still there, complete, or gone;
    nothing else changes; and the store then takes exactly as many new
    credentials as its capacity allows (no spurious KEY_STORE_FULL)."""
    outcomes = set()
    cap = capacity(3)
    for trial, n in enumerate([0, 1, 2, 10, 31, 62, 63, 64, 100] * 2):
        d = Direct(rk_pages=3, tmpdir=str(tmp_path))
        try:
            tok = with_pin(d)
            cids = [make_rk(d, "rp.example", b"u%d" % i, tok)[0]
                    for i in range(5)]
            before = d.rk_slots()
            victim = cids[trial % 5]
            vslot = next(i for i, m, s in before
                         if rk_fields(s)["nonce"] == victim[32:])
            t = tok()                   # getting a token writes flash
            d.powerfail(n, mode)
            try:
                st, _ = cm(d, CM_DELETE, {2: cred_desc(victim)}, t)
                d.powerfail(-1)
                assert st == OK
                lost = False
            except PowerLoss:
                lost = True
            d.restart()
            tok = token(d)
            left = valid_nonces(d)
            others = {c[32:] for c in cids if c != victim}
            assert others <= left
            assert left <= others | {victim[32:]}
            gone = victim[32:] not in left
            outcomes.add((lost, gone))
            after = d.rk_slots()
            # every other credential is unchanged (garbage collection at
            # boot may have moved it to another slot)
            def records(slots):
                return {s for i, m, s in slots
                        if m == RK_VALID and rk_fields(s)["nonce"] != victim[32:]}
            assert records(before) == records(after)
            if not lost:
                assert all(rk_fields(s)["nonce"] != victim[32:]
                           for _, _, s in after), "record not wiped"
            listed = [c[7]["id"] for c in creds_of(d, tok, "rp.example")]
            assert set(listed) == {c for c in cids if c[32:] in left}
            if not gone:
                assert cm(d, CM_DELETE, {2: cred_desc(victim)}, tok) == \
                    (OK, None)
            # Exactly up to the capacity: garbage collection reclaims the
            # dead slot whatever state the delete left it in.
            for i in range(cap - 4):
                p = mc_params(rp="rp.example", user=b"n%d" % i, rk=True)
                p[8], p[9] = pin_auth(tok, p[1]), 1
                assert d.cbor(MC, p)[0] == OK, (n, i)
            assert cm(d, CM_META, tok=tok)[1] == {1: cap, 2: 0}
            p = mc_params(rp="rp.example", user=b"full", rk=True)
            p[8], p[9] = pin_auth(tok, p[1]), 1
            assert d.cbor(MC, p)[0] == KEY_STORE_FULL
            left = valid_nonces(d)
            assert victim[32:] not in left
            assert others <= left
        finally:
            d.stop()
    assert (False, True) in outcomes and (True, True) in outcomes
    if mode == 0:
        assert (True, False) in outcomes


def test_delete_on_worn_flash(dev):
    tok = with_pin(dev)
    cid, _ = make_rk(dev, tok=tok)
    tok = tok()                         # getting a token writes flash
    dev.worn(1)
    assert cm(dev, CM_DELETE, {2: cred_desc(cid)}, tok) == (ERR_OTHER, None)
    assert cm(dev, CM_META, tok=tok)[1][1] == 1
    dev.worn(0)
    assert cm(dev, CM_DELETE, {2: cred_desc(cid)}, tok) == (OK, None)
    assert cm(dev, CM_META, tok=tok)[1][1] == 0


def test_delete_removes_duplicates(tmp_path):
    """An interrupted garbage collection leaves a credential twice: the
    same slot (RP, user, nonce) in two pages.  Both copies are one
    credential: listed and counted as found, and deleted together."""
    d = Direct(rk_pages=2, tmpdir=str(tmp_path))
    try:
        tok = with_pin(d)
        cid, _ = make_rk(d, "rp.example", b"dup", tok)
        idx, slot = next((i, s) for i, m, s in d.rk_slots() if m == RK_VALID)
        d.rk_write_raw(4 + idx, slot)           # same record, other page
        assert len(d.rk_valid()) == 2
        assert len(valid_nonces(d)) == 1
        assert cm(d, CM_DELETE, {2: cred_desc(cid)}, tok) == (OK, None)
        assert d.rk_valid() == []
        assert d.cbor(GA, ga_params(rp="rp.example", allow=[cid]))[0] == \
            NO_CREDENTIALS
    finally:
        d.stop()


@pytest.mark.parametrize("pages", [2, 8])
def test_full_store_delete_one_register_one(tmp_path, pages):
    """Through the protocol: a full store, one passkey deleted, getCreds
    Metadata promises one slot, and a registration gets it."""
    d = Direct(rk_pages=pages, tmpdir=str(tmp_path))
    try:
        cap = capacity(pages)
        tok = with_pin(d)
        cids = [make_rk(d, "rp%d.example" % i, b"u", tok)[0]
                for i in range(cap)]
        assert cm(d, CM_META, tok=tok)[1] == {1: cap, 2: 0}
        p = mc_params(rp="new.example", user=b"n", rk=True)
        p[8], p[9] = pin_auth(tok, p[1]), 1
        assert d.cbor(MC, p)[0] == KEY_STORE_FULL
        for k in range(3):
            victim = cids.pop(k % len(cids))
            assert cm(d, CM_DELETE, {2: cred_desc(victim)}, tok) == (OK, None)
            assert cm(d, CM_META, tok=tok)[1] == {1: cap - 1, 2: 1}
            cids.append(make_rk(d, "new%d.example" % k, b"n", tok)[0])
            assert cm(d, CM_META, tok=tok)[1] == {1: cap, 2: 0}
    finally:
        d.stop()


# ---------------------------------------------------------------------------
# Stored text is valid UTF-8 without control characters

def raw_mc(rp_raw, name_raw=None, disp_raw=None, tok=None, rk=True):
    """makeCredential with RP ID / names as raw (possibly invalid) text."""
    def tstr(b):
        return bytes([0x78, len(b)]) + b if len(b) >= 24 else \
            bytes([0x60 | len(b)]) + b
    cdh = rand()
    user = b"\xa3" + tstr(b"id") + cbor.encode(b"u") + tstr(b"name") + \
        tstr(name_raw if name_raw is not None else b"n") + \
        tstr(b"displayName") + tstr(disp_raw if disp_raw is not None
                                    else b"d")
    body = {1: cdh, 2: None, 3: None, 4: [ES256], 7: {"rk": rk}}
    if tok is not None:
        body[8] = pin_auth(tok, cdh)
        body[9] = 1
    out = bytes([0xa0 | len(body)])
    for k, v in body.items():
        out += cbor.encode(k)
        if k == 2:
            out += b"\xa1" + tstr(b"id") + tstr(rp_raw)
        elif k == 3:
            out += user
        else:
            out += cbor.encode(v)
    return bytes([MC]) + out


BAD_TEXT = [b"\x1b[2Jx", b"a\x00b", b"tab\t", b"del\x7f", b"\xff",
            b"\xc0\xaf", b"\xe0\x80\xaf", b"\xed\xa0\x80",
            b"\xf4\x90\x80\x80", b"\xf8\x88\x80\x80\x80", b"\xc3",
            b"\xe2\x82", b"\x80abc", b"ok\xc3(", b"\xf0\x9f\x98",
            "a\u009b2Jb".encode(), "\u0080".encode(), "\u009f".encode(),
            "x\u202ey".encode(), "\u202a".encode(), "\u2066".encode(),
            "\u2069".encode()]
GOOD_TEXT = [b"example.com", "\u00e9t\u00e9.example".encode(),
             "\u20ac".encode(), "\U0001f600".encode(), b"ssh:",
             "\ud7ff".encode(), "\ue000".encode(), "\U0010ffff".encode(),
             "\u00a0".encode(), "\u2029\u202f\u2065\u206a".encode()]


def test_rp_id_text_checked(dev):
    tok = with_pin(dev)
    for t in BAD_TEXT:
        assert dev.raw(raw_mc(t, tok=tok))[0] == INVALID_PARAMETER, t
        # a non-resident credential stores nothing: no objection
        assert dev.raw(raw_mc(t, tok=tok, rk=False))[0] == OK, t
    for t in GOOD_TEXT:
        assert dev.raw(raw_mc(t, tok=tok))[0] == OK, t
    rps = all_rps(dev, tok)
    assert sorted(e["id"].encode() for e in rps.values()) == sorted(GOOD_TEXT)


def test_names_text_checked(dev):
    tok = with_pin(dev)
    for i, t in enumerate(BAD_TEXT):
        rp = "n%d.example" % i
        assert dev.raw(raw_mc(rp.encode(), t, t, tok))[0] == OK
        (c,) = creds_of(dev, tok, rp)
        assert c[6] == {"id": b"u"}, (t, c[6])     # names dropped
        assert cm(dev, CM_DELETE, {2: c[7]}, tok)[0] == OK
    long = "\u20ac" * 30                           # cut at a boundary
    make_rk(dev, "long.example", b"u", tok, name=long, display=long)
    (c,) = creds_of(dev, tok, "long.example")
    assert c[6]["name"] == "\u20ac" * 16 and c[6]["displayName"] == "\u20ac" * 12


@pytest.mark.parametrize("rp,want", [
    ("\u00e9" * 20, "\u2026" + "\u00e9" * 14),         # suffix: no half char
    ("\u00e9" * 17 + ":x", "\u00e9" * 16),               # prefix cut, no room
    ("\u00e9" * 15 + "a:" + "b" * 20, None),
    ("a" * 31 + "\u20ac:", "a" * 31),
    ("x:" + "\u20ac" * 20, "x:\u2026" + "\u20ac" * 9),
])
def test_rp_id_truncation_keeps_utf8(dev, rp, want):
    tok = with_pin(dev)
    make_rk(dev, rp, b"u", tok)
    st, r = cm(dev, CM_RP_BEGIN, tok=tok)
    assert st == OK                 # python-fido2 decoded it: valid UTF-8
    got = r[3]["id"]
    assert len(got.encode()) <= 32
    if want is not None:
        assert got == want
    # as close to the spec's result as UTF-8 allows
    ref = spec_truncate(rp.encode())
    assert ref.decode(errors="ignore").strip("\ufffd") == got or \
        len(ref) - len(got.encode()) <= 3


# ---------------------------------------------------------------------------
# Request and flash robustness

def test_repeated_top_level_key(dev):
    """The MAC covers the last subCommandParams; acting on an earlier one
    must be impossible: a repeated key is refused."""
    tok = with_pin(dev)
    victim, _ = make_rk(dev, "victim.example", b"v", tok)
    tok = tok()                         # one token for the MACs below
    for sub, first in ((6, {2: cred_desc(victim)}),
                       (4, {1: h("victim.example")})):
        mac = PP.authenticate(tok, bytes([sub]) + b"\xa0")
        req = (b"\xa5\x01" + bytes([sub]) + b"\x02" + cbor.encode(first) +
               b"\x02\xa0\x03\x01\x04" + cbor.encode(mac))
        assert dev.raw(bytes([CM]) + req) == bytes([CBOR_UNEXPECTED_TYPE])
        # the other keys as well
        for dup in (b"\x01\x01", b"\x03\x01", b"\x04" + cbor.encode(mac)):
            req = (b"\xa4\x01\x01" + dup + b"\x03\x01\x04" +
                   cbor.encode(PP.authenticate(tok, b"\x01")))
            assert dev.raw(bytes([CM]) + req)[0] == CBOR_UNEXPECTED_TYPE
    assert cm(dev, CM_META, tok=tok)[1][1] == 1     # nothing deleted


@pytest.mark.parametrize("pages", [2, 4])
@pytest.mark.parametrize("field,value", [("uid_len", 65), ("uid_len", 255),
                                         ("name_len", 49), ("disp_len", 255),
                                         ("rp_id_len", 33), ("rp_id_len", 63)])
def test_corrupt_lengths_are_dead(tmp_path, pages, field, value):
    """A slot with a valid marker but a length out of range (damaged
    flash) is not a credential: not counted, not listed, not used, not
    read past; and it is reclaimed.  Placed in the last slot of the last
    page, where reading past it would leave the storage."""
    path = str(tmp_path / "flash.bin")
    d = Direct(rk_pages=pages, flash=path)
    try:
        tok = with_pin(d)
        cid, _ = make_rk(d, "rp.example", b"u", tok)
        slot = next(s for _, m, s in d.rk_slots() if m == RK_VALID)
    finally:
        d.stop()
    bad = bytearray(slot)
    off = {"uid_len": 68, "name_len": 69, "disp_len": 70, "rp_id_len": 71}
    bad[off[field]] = value
    bad[36] ^= 1                    # another nonce: an extra credential
    img = bytearray(open(path, "rb").read())
    last = len(img) - 256
    assert img[last:] == b"\xff" * 256
    img[last:] = bad
    open(path, "wb").write(bytes(img))
    d = Direct(rk_pages=pages, flash=path)
    try:
        tok = token(d)
        assert cm(d, CM_META, tok=tok)[1] == {1: 1, 2: capacity(pages) - 1}
        assert len(creds_of(d, tok, "rp.example")) == 1
        assert len(all_rps(d, tok)) == 1
        cdh = rand()
        st, r = d.cbor(GA, ga_params(rp="rp.example", cdh=cdh,
                                     pin_auth=pin_auth(tok, cdh)))
        assert st == OK and 5 not in r and r[1]["id"] == cid
        bad_id = bytes(cid[:32]) + bytes(bad[36:68])
        assert d.cbor(GA, ga_params(rp="rp.example", allow=[bad_id]))[0] \
            == NO_CREDENTIALS
        if capacity(pages) > 1:
            make_rk(d, "rp2.example", b"u", tok)    # garbage collection
            assert cm(d, CM_META, tok=tok)[1][1] == 2
            last = d.rk_slots()[-1]
            assert last[2] == b"\xff" * 256, "damaged slot not reclaimed"
    finally:
        d.stop()


def test_client_pin_unknown_subcommand(dev):
    for sub in (6, 7, 8, 10, 0x100):
        assert dev.cbor(CPIN, {1: 1, 2: sub})[0] == INVALID_SUBCOMMAND
    # 9 is getPinUvAuthTokenUsingPinWithPermissions now (CTAP 2.1)
    assert dev.cbor(CPIN, {1: 1, 2: 9})[0] == MISSING_PARAMETER
    assert dev.cbor(CPIN, {1: 1})[0] == MISSING_PARAMETER


def test_resident_credential_on_worn_flash(dev):
    """A record that does not read back is not reported as made: its ID
    would not work anywhere (a resident ID needs its slot)."""
    tok = with_pin(dev)
    p = mc_params(rp="worn.example", user=b"w", rk=True)
    p[8], p[9] = pin_auth(tok, p[1]), 1     # getting a token writes flash
    dev.worn(1)
    assert dev.cbor(MC, p)[0] == ERR_OTHER
    dev.worn(0)
    assert cm(dev, CM_META, tok=tok)[1][1] == 0
    make_rk(dev, "worn.example", b"w", tok)     # the store recovers
    assert cm(dev, CM_META, tok=tok)[1][1] == 1
