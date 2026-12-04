# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 David Piegdon <dgit@piegdon.de>
# Part of tomu-fido2, a FIDO2 / U2F firmware for the Tomu.
"""PIN tokens as in CTAP 2.1 (6.5.2.1, 6.5.5.7): clientPIN
getPinUvAuthTokenUsingPinWithPermissions (subcommand 9) and getPINToken
(5), the permissions mc / ga / cm, the binding to an RP, the replacement
of a token by the next one, its end after a request with a touch, its
timers, and the clients' flows that use one token for several requests
(the silent probes of Chromium, Firefox and python-fido2)."""
import pytest
from fido2 import cbor
from fido2.client import Fido2Client, UserInteraction
from fido2.ctap import CtapError
from fido2.ctap2 import Ctap2
from fido2.ctap2.credman import CredentialManagement
from fido2.ctap2.pin import ClientPin
from fido2.webauthn import (PublicKeyCredentialCreationOptions,
                            PublicKeyCredentialRequestOptions)

from harness import DirectDevice, TOUCH, TIMEOUT
from util import *

# Every test runs with PIN protocol 1 and with 2 (for the helpers of
# util.py; python-fido2's own clients choose for themselves).
pytestmark = pytest.mark.usefixtures("proto")

PIN = "1234"
RP_A = "a.example"
RP_B = "b.example"
FIRST, TTL = 60, 1200           # half seconds: to the first use, in all


def with_pin(d):
    assert set_pin(d, PIN) == OK


def mc(d, tok, rp=RP_A, cdh=None, **kw):
    p = mc_params(rp=rp, cdh=cdh, **kw)
    if tok is not None:
        p[8], p[9] = pin_auth(tok, p[1]), PP.VERSION
    return d.cbor(MC, p)


def ga(d, tok, rp=RP_A, cdh=None, pa=None, **kw):
    """getAssertion; the pinAuth is PA, or made with TOK over CDH."""
    cdh = cdh or rand()
    p = ga_params(rp=rp, cdh=cdh, **kw)
    if tok is not None or pa is not None:
        p[6], p[7] = pa or pin_auth(tok, cdh), PP.VERSION
    return d.cbor(GA, p)


def probe(d, tok, rp=RP_A):
    """A getAssertion without touch that finds nothing: NO_CREDENTIALS if
    the token was accepted (no discovery without a touch, see
    test_credprotect), PIN_AUTH_INVALID if not.  Does not use it up."""
    return ga(d, tok, rp=rp, up=False)[0]


def meta(d, tok):
    return d.cbor(CM, cm_params(CM_META, token=tok))[0]


def can(d, tok, rp=RP_A):
    """(cm, ga, mc) accepted with TOK, in the order that keeps it usable:
    the getAssertion probe binds it to RP, the makeCredential uses it
    up."""
    return (meta(d, tok) == OK, probe(d, tok, rp) == NO_CREDENTIALS,
            mc(d, tok, rp)[0] == OK)


def token9(d, perm, rp=None, pin=PIN):
    st, tok = get_token(d, pin, perm, rp)
    assert st == OK, hex(st)
    return tok


def cpin(d, sub, pin=PIN, **fields):
    """clientPIN SUB with a correct key agreement and PIN hash, plus
    FIELDS (map key: value; key None removes)."""
    ka, s = shared(d)
    p = {1: PP.VERSION, 2: sub, 3: ka, 6: pin_hash_enc(s, pin)}
    for k, v in fields.items():
        k = int(k[1:])
        if v is None:
            del p[k]
        else:
            p[k] = v
    return d.cbor(CPIN, p)[0]


# ---------------------------------------------------------------------------
# getInfo

def test_get_info(dev):
    st, r = dev.cbor(INFO)
    assert st == OK
    assert r[4]["pinUvAuthToken"] is True
    assert "FIDO_2_1" in r[1] and r[4]["credMgmt"] is True
    assert r[6] == [2, 1]
    assert ClientPin.is_token_supported(Ctap2(DirectDevice(dev)).info)


# ---------------------------------------------------------------------------
# Subcommand 9: permissions

@pytest.mark.parametrize("perm", [P_MC, P_GA, P_CM, P_MC | P_GA,
                                  P_GA | P_CM, P_MC | P_CM,
                                  P_MC | P_GA | P_CM])
def test_each_permission(dev, perm):
    with_pin(dev)
    tok = token9(dev, perm)
    assert can(dev, tok) == (bool(perm & P_CM), bool(perm & P_GA),
                             bool(perm & P_MC))
    assert retries(dev) == 8


def test_permission_errors_before_the_pin(dev):
    """CTAP 2.1, 6.5.5.7.2 steps 4.1 to 4.4: checked before the PIN, so a
    wrong one costs no attempt; and a token that was valid stays so."""
    assert cpin(dev, 9, _9=P_MC) == PIN_NOT_SET
    with_pin(dev)
    tok = token9(dev, P_CM)
    for pin in (PIN, "9999"):
        assert cpin(dev, 9, pin) == MISSING_PARAMETER
        assert cpin(dev, 9, pin, _9=0) == INVALID_PARAMETER
        assert cpin(dev, 9, pin, _9=0, _10=RP_A) == INVALID_PARAMETER
        for bad in (P_BE, P_LBW, P_ACFG, 0x40, P_MC | P_BE,
                    P_MC | P_GA | P_CM | P_ACFG):
            assert cpin(dev, 9, pin, _9=bad) == UNAUTHORIZED_PERMISSION
        # getPINToken takes neither
        assert cpin(dev, 5, pin, _9=P_MC) == INVALID_PARAMETER
        assert cpin(dev, 5, pin, _10=RP_A) == INVALID_PARAMETER
        assert cpin(dev, 9, pin, _9="mc") == CBOR_UNEXPECTED_TYPE
        assert cpin(dev, 9, pin, _9=P_MC, _10=b"a") == CBOR_UNEXPECTED_TYPE
        assert cpin(dev, 9, pin, _9=P_MC, _3=None) == MISSING_PARAMETER
        assert cpin(dev, 9, pin, _9=P_MC, _6=None) == MISSING_PARAMETER
    assert retries(dev) == 8
    assert meta(dev, tok) == OK


def test_undefined_permissions_are_ignored(dev):
    with_pin(dev)
    assert can(dev, token9(dev, 0x80)) == (False, False, False)
    assert can(dev, token9(dev, 0x100 | P_MC)) == (False, False, True)


def test_wrong_pin_and_blocking(dev):
    with_pin(dev)
    tok = token9(dev, P_CM)
    assert cpin(dev, 9, "9999", _9=P_MC) == PIN_INVALID
    assert retries(dev) == 7
    assert meta(dev, tok) == OK         # a failed attempt replaces nothing
    assert cpin(dev, 9, "9999", _9=P_MC) == PIN_INVALID
    assert cpin(dev, 9, "9999", _9=P_MC) == PIN_AUTH_BLOCKED
    assert cpin(dev, 9, PIN, _9=P_MC) == PIN_AUTH_BLOCKED   # replug first
    assert retries(dev) == 5
    dev.reboot()
    assert meta(dev, tok) == PIN_AUTH_INVALID   # tokens end with power
    tok = token9(dev, P_CM)
    assert retries(dev) == 8 and meta(dev, tok) == OK
    s = dev.state()
    dev.set_pin_state(s["pin_hash"], 1, 1)
    assert cpin(dev, 9, "9999", _9=P_MC) == PIN_BLOCKED
    assert cpin(dev, 9, PIN, _9=P_MC) == PIN_BLOCKED
    assert cpin(dev, 5, PIN) == PIN_BLOCKED
    assert retries(dev) == 0


# ---------------------------------------------------------------------------
# Enforcement and binding to an RP

def test_bound_by_rp_id(dev):
    with_pin(dev)
    tok = token9(dev, P_MC | P_GA, RP_A)
    assert probe(dev, tok, RP_B) == PIN_AUTH_INVALID
    assert mc(dev, tok, RP_B)[0] == PIN_AUTH_INVALID
    assert probe(dev, tok, "A.example") == PIN_AUTH_INVALID
    assert retries(dev) == 8
    assert probe(dev, tok, RP_A) == NO_CREDENTIALS
    st, r = mc(dev, tok, RP_A)
    assert st == OK and r[2][32] == UP | UV | AT


@pytest.mark.parametrize("legacy", [False, True])
def test_bound_at_first_use(dev, legacy):
    """A token without rpId (and getPINToken's) is bound to the RP of the
    first makeCredential or getAssertion that uses it."""
    with_pin(dev)
    tok = get_token(dev, PIN)[1] if legacy else token9(dev, P_MC | P_GA)
    assert probe(dev, tok, RP_B) == NO_CREDENTIALS
    assert probe(dev, tok, RP_A) == PIN_AUTH_INVALID
    assert mc(dev, tok, RP_A)[0] == PIN_AUTH_INVALID
    assert probe(dev, tok, RP_B) == NO_CREDENTIALS
    assert mc(dev, tok, RP_B)[0] == OK
    # the same with a makeCredential first (which uses the token up)
    tok = get_token(dev, PIN)[1] if legacy else token9(dev, P_MC | P_GA)
    dev.touch(TIMEOUT)
    assert mc(dev, tok, RP_B)[0] == OPERATION_DENIED
    dev.touch(TOUCH)
    assert mc(dev, tok, RP_A)[0] == PIN_AUTH_INVALID
    assert mc(dev, tok, RP_B)[0] == OK
    assert retries(dev) == 8


def test_new_token_replaces_the_old(dev):
    with_pin(dev)
    t1 = get_token(dev, PIN)[1]
    t2 = token9(dev, P_MC | P_GA | P_CM)
    assert t2 != t1
    assert meta(dev, t1) == PIN_AUTH_INVALID
    assert probe(dev, t1) == PIN_AUTH_INVALID
    assert meta(dev, t2) == OK
    t3 = get_token(dev, PIN)[1]
    assert t3 not in (t1, t2)
    assert meta(dev, t2) == PIN_AUTH_INVALID
    assert meta(dev, t3) == OK


# ---------------------------------------------------------------------------
# A request with a touch uses the token up (CTAP 2.1, 6.1.2 step 14.4,
# 6.2.2 step 9.4)

@pytest.mark.parametrize("legacy", [False, True])
def test_used_up_by_make_credential(dev, legacy):
    with_pin(dev)
    tok = get_token(dev, PIN)[1] if legacy else token9(dev, P_MC | P_GA)
    st, r = mc(dev, tok)
    assert st == OK and r[2][32] == UP | UV | AT
    assert dev.token_ttl() == 0
    assert mc(dev, tok)[0] == PIN_AUTH_INVALID
    assert probe(dev, tok) == PIN_AUTH_INVALID
    if legacy:
        assert meta(dev, tok) == PIN_AUTH_INVALID
    assert retries(dev) == 8


def test_used_up_by_assertion_with_touch_only(dev):
    with_pin(dev)
    st, r = mc(dev, Pin(dev, PIN))
    cid = r[2][55:55 + 64]
    tok = token9(dev, P_GA, RP_A)
    cdh = rand()
    pa = pin_auth(tok, cdh)
    dev.touch(TIMEOUT)
    for _ in range(3):                  # probes without touch
        st, r = ga(dev, None, cdh=cdh, pa=pa, allow=[cid], up=False)
        assert st == OK and r[2][32] == 0
    assert ga(dev, None, cdh=cdh, pa=pa, allow=[rand(64)])[0] == \
        NO_CREDENTIALS
    assert ga(dev, None, cdh=cdh, pa=pa, allow=[cid])[0] == \
        OPERATION_DENIED
    dev.touch(TOUCH)
    st, r = ga(dev, None, cdh=cdh, pa=pa, allow=[cid])
    assert st == OK and r[2][32] == UP | UV
    assert dev.token_ttl() == 0
    # a replay of that request, with or without touch
    assert ga(dev, None, cdh=cdh, pa=pa, allow=[cid])[0] == PIN_AUTH_INVALID
    assert ga(dev, None, cdh=cdh, pa=pa, allow=[cid], up=False)[0] == \
        PIN_AUTH_INVALID
    assert ga(dev, tok, allow=[cid])[0] == PIN_AUTH_INVALID
    assert retries(dev) == 8


def test_not_used_up_by_exclusion(dev):
    """CTAP 2.1, 6.1.2 step 12: an excluded makeCredential ends before the
    step that uses the token up."""
    with_pin(dev)
    st, r = mc(dev, Pin(dev, PIN))
    cid = r[2][55:55 + 64]
    tok = token9(dev, P_MC | P_GA, RP_A)
    assert mc(dev, tok, exclude=[cid])[0] == CREDENTIAL_EXCLUDED
    assert mc(dev, tok)[0] == OK
    assert mc(dev, tok)[0] == PIN_AUTH_INVALID


# ---------------------------------------------------------------------------
# getPINToken (5) and credential management

def test_legacy_token(dev):
    """mc, ga and cm (credential management 0x41 asks for no permission in
    CTAP 2.1), bound to the RP of the first mc or ga."""
    with_pin(dev)
    tok = get_token(dev, PIN)[1]
    assert dev.token_ttl() == FIRST
    assert meta(dev, tok) == OK
    assert probe(dev, tok) == NO_CREDENTIALS
    # bound now: credential management only for that RP's credentials
    assert meta(dev, tok) == PIN_AUTH_INVALID
    assert dev.cbor(CM, cm_params(CM_RP_BEGIN, token=tok))[0] == \
        PIN_AUTH_INVALID
    assert dev.cbor(CM, cm_params(CM_CRED_BEGIN, {1: h(RP_A)}, tok))[0] == \
        NO_CREDENTIALS
    assert dev.cbor(CM, cm_params(CM_CRED_BEGIN, {1: h(RP_B)}, tok))[0] == \
        PIN_AUTH_INVALID
    assert mc(dev, tok, RP_B)[0] == PIN_AUTH_INVALID
    assert mc(dev, tok, RP_A)[0] == OK
    assert meta(dev, tok) == PIN_AUTH_INVALID
    assert retries(dev) == 8


def make_creds(dev):
    """Two passkeys of RP_A, one of RP_B: {rp: [credential IDs]}"""
    out = {RP_A: [], RP_B: []}
    for rp, user in ((RP_A, b"a1"), (RP_A, b"a2"), (RP_B, b"b1")):
        st, r = mc(dev, Pin(dev, PIN), rp, rk=True, user=user)
        assert st == OK, hex(st)
        out[rp].append(r[2][55:55 + 64])
    return out


def cm(dev, sub, params=None, tok=None):
    return dev.cbor(CM, cm_params(sub, params, tok))


@pytest.mark.parametrize("kind", ["cm", "cm+rp", "legacy", "mc|ga"])
def test_credential_management(dev, kind):
    with_pin(dev)
    creds = make_creds(dev)
    if kind == "legacy":
        tok = get_token(dev, PIN)[1]
    else:
        tok = token9(dev, P_MC | P_GA if kind == "mc|ga" else P_CM,
                     RP_A if kind == "cm+rp" else None)
    all_ok = kind in ("cm", "legacy")
    own_ok = kind != "mc|ga"
    want = lambda ok: OK if ok else PIN_AUTH_INVALID
    assert cm(dev, CM_META, tok=tok)[0] == want(all_ok)
    assert cm(dev, CM_RP_BEGIN, tok=tok)[0] == want(all_ok)
    st, r = cm(dev, CM_CRED_BEGIN, {1: h(RP_A)}, tok)
    assert st == want(own_ok)
    if own_ok:
        assert r[9] == 2
        assert cm(dev, CM_CRED_NEXT)[0] == OK
    assert cm(dev, CM_CRED_BEGIN, {1: h(RP_B)}, tok)[0] == want(all_ok)
    # a token bound to RP_A does not delete another RP's credential
    assert cm(dev, CM_DELETE, {2: cred_desc(creds[RP_B][0])}, tok)[0] == \
        want(all_ok)
    assert cm(dev, CM_DELETE, {2: cred_desc(rand(64))}, tok)[0] == \
        (NO_CREDENTIALS if own_ok else PIN_AUTH_INVALID)
    assert cm(dev, CM_DELETE, {2: cred_desc(creds[RP_A][0])}, tok)[0] == \
        want(own_ok)
    assert retries(dev) == 8
    # what is left, seen with a token of the PIN
    left = cm(dev, CM_META, tok=Pin(dev, PIN))[1][1]
    assert left == 3 - own_ok - all_ok


def test_credential_management_does_not_use_up(dev):
    with_pin(dev)
    make_creds(dev)
    tok = token9(dev, P_CM)
    for _ in range(3):
        assert cm(dev, CM_META, tok=tok)[0] == OK
        assert cm(dev, CM_RP_BEGIN, tok=tok)[0] == OK
        assert cm(dev, CM_RP_NEXT)[0] == OK


# ---------------------------------------------------------------------------
# Timers: 30 s to the first use, 10 minutes in all (CTAP 2.1, 6.5.2.1)

def test_timers(dev):
    with_pin(dev)
    make_creds(dev)
    tok = token9(dev, P_CM)
    assert dev.token_ttl() == FIRST
    assert meta(dev, tok) == OK
    assert dev.token_ttl() == TTL
    assert meta(dev, tok) == OK
    assert dev.token_ttl() == TTL       # only the first use extends
    # first use 25 s after it was handed out: 10 min from then
    tok = token9(dev, P_CM)
    dev.token_ttl(FIRST - 50)
    assert meta(dev, tok) == OK
    assert dev.token_ttl() == TTL - 50
    dev.token_ttl(1)
    assert meta(dev, tok) == OK
    dev.token_ttl(0)                    # what the main thread does
    assert meta(dev, tok) == PIN_AUTH_INVALID
    # not used within 30 s: dead, for everything
    for perm in (P_MC, P_GA, P_CM):
        tok = token9(dev, perm)
        dev.token_ttl(0)
        assert can(dev, tok) == (False, False, False)
    assert retries(dev) == 8


def test_enumeration_ends_with_its_token(dev):
    """CTAP 2.1, 6: the state of a stateful command goes with the token
    that started it."""
    with_pin(dev)
    make_creds(dev)
    for begin, nxt in ((CM_RP_BEGIN, CM_RP_NEXT),
                       (CM_CRED_BEGIN, CM_CRED_NEXT)):
        params = {1: h(RP_A)} if begin == CM_CRED_BEGIN else None
        tok = token9(dev, P_CM)
        assert cm(dev, begin, params, tok)[0] == OK
        assert cm(dev, nxt)[0] == OK
        assert cm(dev, begin, params, tok)[0] == OK
        dev.token_ttl(0)
        assert cm(dev, nxt)[0] == NOT_ALLOWED


def test_token_ends(dev):
    """With a PIN change, a reset, a power cycle."""
    with_pin(dev)
    tok = get_token(dev, PIN)[1]
    assert change_pin(dev, PIN, "5678") == OK
    assert dev.token_ttl() == 0 and meta(dev, tok) == PIN_AUTH_INVALID
    st, tok = get_token(dev, "5678")
    assert meta(dev, tok) == OK
    dev.reboot()
    assert meta(dev, tok) == PIN_AUTH_INVALID
    st, tok = get_token(dev, "5678")
    assert st == OK
    assert dev.cbor(RESET)[0] == OK
    assert dev.token_ttl() == 0


# ---------------------------------------------------------------------------
# Clients that use one token for several requests

def test_chromium_probes(dev):
    """Chromium (device/fido get_assertion_task.cc, make_credential_task.cc)
    asks, with the token of the request and without touch, which of an
    account's credentials are on the key (in batches of
    maxCredentialCountInList), then sends the real request with the same
    pinAuth.  For makeCredential its token has mc and ga, for the excludeList
    probes."""
    with_pin(dev)
    st, r = mc(dev, Pin(dev, PIN), ext={"credProtect": 3})
    assert st == OK
    c3 = r[2][55:55 + 64]
    tok = token9(dev, P_GA, RP_A)
    cdh = rand()
    pa = pin_auth(tok, cdh)
    dev.touch(TIMEOUT)
    w0 = dev.state()["upcalls"]
    assert ga(dev, None, cdh=cdh, pa=pa, up=False,
              allow=[rand(64) for _ in range(8)])[0] == NO_CREDENTIALS
    st, r = ga(dev, None, cdh=cdh, pa=pa, up=False, allow=[c3])
    assert st == OK and r[2][32] == 0
    assert dev.state()["upcalls"] == w0
    dev.touch(TOUCH)
    st, r = ga(dev, None, cdh=cdh, pa=pa, allow=[c3])
    assert st == OK and r[2][32] == UP | UV
    assert ga(dev, None, cdh=cdh, pa=pa, allow=[c3])[0] == PIN_AUTH_INVALID
    # makeCredential with an excludeList longer than one batch
    tok = token9(dev, P_MC | P_GA, RP_A)
    for batch in ([rand(64) for _ in range(8)], [rand(64)]):
        assert ga(dev, tok, up=False, allow=batch)[0] == NO_CREDENTIALS
    st, r = mc(dev, tok, exclude=[rand(64)])
    assert st == OK and r[2][32] == UP | UV | AT
    assert retries(dev) == 8


def test_firefox_preflight(dev):
    """authenticator-rs (ctap2/preflight.rs): a token with mc and ga; the
    probes of the excludeList are getAssertions without touch over
    SHA-256 (""), then makeCredential.  A refused probe would let it make
    a duplicate credential (it ignores the error)."""
    with_pin(dev)
    st, r = mc(dev, Pin(dev, PIN), rk=True)
    cid = r[2][55:55 + 64]
    tok = token9(dev, P_MC | P_GA, RP_A)
    st, r = ga(dev, tok, cdh=h(b""), up=False, allow=[cid])
    assert st == OK and r[1]["id"] == cid
    assert mc(dev, tok, exclude=[cid])[0] == CREDENTIAL_EXCLUDED


def test_hmac_secret(dev):
    """The UV secret comes with any token that verifies the PIN."""
    with_pin(dev)
    st, r = mc(dev, Pin(dev, PIN), ext={"hmac-secret": True})
    assert st == OK
    cid = r[2][55:55 + 64]
    salt = rand()
    out = {}
    for kind, tok in (("legacy", Pin(dev, PIN)),
                      ("ga", Pin(dev, PIN, P_GA, RP_A)),
                      ("ga, bound at use", Pin(dev, PIN, P_GA)),
                      ("none", None)):
        ext, dec = hmac_ext(dev, [salt])
        st, r = ga(dev, tok, allow=[cid], ext=ext)
        assert st == OK, (kind, hex(st))
        flags = r[2][32]
        assert flags == (UP | ED | (UV if tok else 0)), kind
        ad = AuthenticatorData(r[2])
        out[kind] = dec(ad.extensions["hmac-secret"])
    assert out["legacy"] == out["ga"] == out["ga, bound at use"]
    assert out["none"] != out["ga"]
    # a token without ga is refused, also with hmac-secret
    ext, dec = hmac_ext(dev, [salt])
    assert ga(dev, Pin(dev, PIN, P_MC | P_CM), allow=[cid], ext=ext)[0] == \
        PIN_AUTH_INVALID


class Recorder(DirectDevice):
    """Keeps the CTAP2 requests: [(command, parameters)]."""

    def __init__(self, d):
        super().__init__(d)
        self.log = []

    def call(self, cmd, data=b"", event=None, on_keepalive=None):
        data = bytes(data)
        self.log.append((data[0], cbor.decode(data[1:]) if data[1:] else {}))
        return super().call(cmd, data, event, on_keepalive)

    def take(self):
        log, self.log = self.log, []
        return log


class GivePin(UserInteraction):
    def request_pin(self, permissions, rp_id):
        return PIN


def pin_requests(log):
    return [(p[2], p.get(9), p.get(10)) for c, p in log
            if c == CPIN and p.get(2) in (5, 9)]


def test_python_fido2_uses_permissions(dev):
    """python-fido2's Fido2Client and ClientPin take the permissions path
    (they look for the option pinUvAuthToken): one token per request,
    with the probes of _filter_creds () before the real one."""
    with_pin(dev)
    rec = Recorder(dev)
    try:                                # python-fido2 2.x
        from fido2.client import DefaultClientDataCollector
        c = Fido2Client(rec, client_data_collector=DefaultClientDataCollector(
            "https://" + RP_A, verify=lambda r, o: True),
            user_interaction=GivePin())
    except ImportError:                 # python-fido2 1.x
        c = Fido2Client(rec, "https://" + RP_A, verify=lambda r, o: True,
                        user_interaction=GivePin())
    rec.take()
    opts = lambda exclude, user=b"u": \
        PublicKeyCredentialCreationOptions.from_dict({
        "rp": {"id": RP_A, "name": "A"},
        "user": {"id": user, "name": "u", "displayName": "U"},
        "challenge": rand(),
        "pubKeyCredParams": [{"type": "public-key", "alg": -7}],
        "authenticatorSelection": {"userVerification": "required",
                                   "residentKey": "required"},
        "excludeCredentials": exclude})
    res = c.make_credential(opts([]))
    assert res.attestation_object.auth_data.flags == UP | UV | AT
    cid = res.attestation_object.auth_data.credential_data.credential_id
    log = rec.take()
    assert pin_requests(log) == [(9, P_MC, RP_A)]
    # Fido2Client chooses PIN protocol 2, for the PIN and the pinUvAuthParam
    assert {p[1] for c, p in log if c == CPIN} == {2}
    assert [(len(p[8]), p[9]) for c, p in log if c == MC] == [(32, 2)]
    # an excludeList: mc and ga, a probe, then makeCredential
    res = c.make_credential(opts([{"type": "public-key", "id": rand(64)}],
                                 b"v"))
    log = rec.take()
    assert pin_requests(log) == [(9, P_MC | P_GA, RP_A)]
    assert [x[0] for x in log if x[0] in (MC, GA)] == [GA, MC]
    assert [x[1][5] for x in log if x[0] == GA] == [{"up": False}]
    sel = c.get_assertion(PublicKeyCredentialRequestOptions.from_dict({
        "challenge": rand(), "rpId": RP_A, "userVerification": "required",
        "allowCredentials": [{"type": "public-key", "id": cid}]}))
    assert sel.get_response(0).authenticator_data.flags == UP | UV
    log = rec.take()
    assert pin_requests(log) == [(9, P_GA, RP_A)]
    assert [x[0] for x in log if x[0] in (MC, GA)] == [GA, GA]
    assert dev.token_ttl() == 0
    # ClientPin: with permissions subcommand 9, without them 5
    cp = ClientPin(Ctap2(rec))
    rec.take()
    tok = cp.get_pin_token(PIN, ClientPin.PERMISSION.CREDENTIAL_MGMT)
    cm_ = CredentialManagement(Ctap2(rec), cp.protocol, tok)
    assert cm_.get_metadata()[1] == 2
    assert {r[3]["id"] for r in cm_.enumerate_rps()} == {RP_A}
    # getPINToken's token has mc and ga only (CTAP 2.1, 6.5.5.7), and
    # python-fido2 uses 0x0a, which wants cm
    tok = cp.get_pin_token(PIN)
    cm_ = CredentialManagement(Ctap2(rec), cp.protocol, tok)
    with pytest.raises(CtapError) as e:
        cm_.enumerate_creds(h(RP_A))
    assert e.value.code == PIN_AUTH_INVALID
    log = rec.take()
    assert pin_requests(log) == [(9, P_CM, None), (5, None, None)]
    assert {c for c, _ in log if c not in (CPIN, INFO)} == {0x0A}


def test_openssh_uses_permissions(tmp_path, monkeypatch):
    """ssh-keygen (libfido2) asks for a token with permissions for each
    request: for the lookup before it makes a resident key, for the key,
    for each step of -K (credential management) and for signing."""
    import hidlink
    import test_openssh as T
    if T.pytestmark.mark.args[0]:
        pytest.skip(T.pytestmark.mark.kwargs["reason"])
    subs = []
    protos = set()
    write = hidlink.HidSim.write_frame

    def rec(self, data):
        b = bytes(data)
        # the first frame of a CTAPHID_CBOR message with clientPIN {1:
        # protocol, 2: subcommand, ...}
        if b[4] == 0x90 and b[7] == CPIN and b[9] == 1 and b[11] == 2:
            protos.add(b[10])
            subs.append(b[12])
        return write(self, data)
    monkeypatch.setattr(hidlink.HidSim, "write_frame", rec)
    e = T.Env(str(tmp_path))
    try:
        ClientPin(e.ctap()).set_pin(PIN)
        subs.clear()
        r, key = e.keygen("k", "-O", "resident", "-O", "verify-required")
        assert r.returncode == 0, r.stderr
        assert subs == [2, 9, 2, 9]
        subs.clear()
        r = e.run(T.SSH_KEYGEN, "-K", cwd=str(tmp_path))
        assert r.returncode == 0, r.stderr
        assert subs == [2, 9] * 3
        subs.clear()
        assert e.sign(key)
        assert subs == [2, 9]
        # libfido2 takes PIN protocol 2 whenever getInfo lists it
        assert protos == {2}
    finally:
        e.stop()


def test_ended_token_stays_dead_if_the_countdown_writes_back(dev):
    """The main thread decrements the countdown; interrupted between its
    read and its write by the request that ends the token, it writes a
    value that is not 0.  The token must stay dead."""
    with_pin(dev)
    tok = token9(dev, P_MC | P_GA)
    assert mc(dev, tok)[0] == OK
    assert dev.token_ttl() == 0
    dev.token_ttl(FIRST)
    assert mc(dev, tok)[0] == PIN_AUTH_INVALID
    assert probe(dev, tok) == PIN_AUTH_INVALID
