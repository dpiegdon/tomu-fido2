# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 David Piegdon <dgit@piegdon.de>
# Part of tomu-fido2, a FIDO2 / U2F firmware for the Tomu.
"""CTAP 2.1 ("FIDO_2_1") at the command level (direct calls into
ctap2_process): getInfo, authenticatorCredentialManagement under its
final command number 0x0a next to the prototype 0x41, authenticator
Selection (0x0b), and what CTAP 2.1 specifies for makeCredential,
getAssertion, getNextAssertion and clientPIN.  Section and step numbers
are those of the CTAP 2.1 specification (errata edition).

updateUserInformation is in test_fido21_update.py, the transport level
in test_fido21_hid.py.  The deliberate deviations of this firmware stay
as they are (DESIGN.md): the first PIN needs a touch; a request without
touch never verifies anybody; with a PIN set nothing is discovered
without it; RP IDs are never cut inside a character."""
import os

import pytest
from fido2.ctap import CtapError
from fido2.ctap2 import Ctap2
from fido2.ctap2.credman import CredentialManagement

from harness import DirectDevice, TOUCH, TIMEOUT, CANCEL, capacity
from util21 import *


def upcalls(d):
    return d.state()["upcalls"]


def with_pin(d):
    assert set_pin(d, PIN) == OK


def mc(d, **kw):
    return d.cbor(MC, mc_params(**kw))[0]


# ---------------------------------------------------------------------------
# 1. getInfo (6.4)

def test_get_info(dev):
    st, r = dev.cbor(INFO)              # the harness checks: canonical CBOR
    assert st == OK
    # 6.4: "FIDO_2_1" for CTAP 2.1; the others stay for older platforms
    assert sorted(r[1]) == sorted(["U2F_V2", "FIDO_2_0", "FIDO_2_1_PRE",
                                   "FIDO_2_1"])
    o = r[4]
    # 6.8.1 / 6.13: credMgmt for 0x0a, credentialMgmtPreview for 0x41
    assert o["credMgmt"] is True and o["credentialMgmtPreview"] is True
    assert o["pinUvAuthToken"] is True and o["clientPin"] is False
    assert o["rk"] is True and o["up"] is True
    # makeCredUvNotRqd: "Authenticators SHOULD include this option with
    # the value true" (6.4; test_make_cred_uv_not_rqd)
    assert o["makeCredUvNotRqd"] is True
    # in canonical order (8: shorter keys first, then bytewise), which
    # the decoded map keeps
    assert list(o) == ["rk", "up", "credMgmt", "clientPin",
                       "pinUvAuthToken", "makeCredUvNotRqd",
                       "credentialMgmtPreview"]
    # no built-in user verification, no enterprise attestation: the
    # options that would announce them are absent (6.4 option table)
    for absent in ("uv", "ep", "bioEnroll", "userVerificationMgmtPreview",
                   "largeBlobs", "authnrCfg", "alwaysUv"):
        assert absent not in o, absent
    # minPINLength (0x0d): present when clientPIN is supported, in code
    # points, at least 4 (6.4, 6.5.1)
    assert r[13] == 4
    # firmwareVersion (0x0e): version.mk's major.minor.build as
    # 0x00MMmmbb, which grows with every release ("MUST increase")
    assert r[14] == FW_VERSION == \
        VERSION[0] * 0x10000 + VERSION[1] * 0x100 + VERSION[2]
    assert 0 < r[14] < 0x0a0000
    # the members in canonical order (8: integer keys ascending)
    assert list(r) == [1, 2, 3, 4, 5, 6, 7, 8, 10, 13, 14]
    # python-fido2's view
    info = Ctap2(DirectDevice(dev)).info
    assert "FIDO_2_1" in info.versions and info.min_pin_length == 4
    assert info.firmware_version == FW_VERSION
    assert CredentialManagement.is_update_supported(info)
    with_pin(dev)
    st, r = dev.cbor(INFO)
    assert r[4]["clientPin"] is True and r[4]["credMgmt"] is True
    assert r[4]["makeCredUvNotRqd"] is True
    assert r[13] == 4 and "FIDO_2_1" in r[1] and r[14] == FW_VERSION


def test_unknown_commands(dev):
    """8.1: a command code that is not implemented answers
    CTAP1_ERR_INVALID_COMMAND; 0x0a and 0x0b are implemented now."""
    for cmd in (0x00, 0x03, 0x05, 0x09, 0x0C, 0x0D, 0x40, 0x42, 0xBF, 0xFF):
        assert dev.raw(bytes([cmd])) == bytes([INVALID_COMMAND]), hex(cmd)
    assert dev.raw(bytes([SELECTION]))[0] == OK
    assert dev.raw(bytes([CM2]))[0] != INVALID_COMMAND


# ---------------------------------------------------------------------------
# 2. authenticatorCredentialManagement (0x0a), next to the prototype (0x41)

def setup_creds(d):
    """PIN set; passkeys of a.example (two, one EdDSA with credProtect 3)
    and b.example: {rp: [credential IDs]}"""
    with_pin(d)
    out = {"a.example": [], "b.example": []}
    for rp, uid, alg, prot in (("a.example", b"a1", -7, None),
                               ("a.example", b"a2", -8, 3),
                               ("b.example", b"b1", -7, 2)):
        cid, _ = make_rk(d, rp, uid, Pin(d, PIN), name=uid.decode(),
                         alg=alg, prot=prot)
        out[rp].append(cid)
    return out


def listing(d, cmd, tok):
    """Everything credential management shows: metadata, the RPs, and the
    credentials of each, through CMD."""
    st, meta = cmx(d, cmd, CM_META, tok=tok)
    assert st == OK, hex(st)
    st, r = cmx(d, cmd, CM_RP_BEGIN, tok=tok)
    assert st == OK, hex(st)
    rps = [r]
    for _ in range(r[5] - 1):
        st, q = cmx(d, cmd, CM_RP_NEXT)
        assert st == OK, hex(st)
        rps.append(q)
    out = {"meta": meta, "rps": rps}
    for e in rps:
        st, c = cmx(d, cmd, CM_CRED_BEGIN, {1: e[4]}, tok)
        assert st == OK, hex(st)
        cs = [c]
        for _ in range(c[9] - 1):
            st, q = cmx(d, cmd, CM_CRED_NEXT)
            assert st == OK, hex(st)
            cs.append(q)
        out[e[3]["id"]] = cs
    return out


def test_cm2_same_as_prototype(dev, proto):
    """6.8: the same subcommands and answers as the prototype 0x41 (6.13),
    with a token that has the cm permission."""
    made = setup_creds(dev)
    tok = cm_token(dev)
    new = listing(dev, CM2, tok)
    assert new == listing(dev, CM_PRE, tok)
    assert new["meta"] == {1: 3, 2: capacity(dev.rk_pages) - 3}
    assert {e[3]["id"] for e in new["rps"]} == {"a.example", "b.example"}
    assert {c[7]["id"] for c in new["a.example"]} == set(made["a.example"])
    assert {c[10] for c in new["a.example"]} == {1, 3}
    # the same errors on both
    for cmd in (CM2, CM_PRE):
        # unknown subcommand (8.1)
        assert cmx(dev, cmd, 8, tok=tok)[0] == INVALID_SUBCOMMAND
        assert cmx(dev, cmd, 0x40, tok=tok)[0] == INVALID_SUBCOMMAND
        assert dev.cbor(cmd, {})[0] == MISSING_PARAMETER
        # 6.8.2 step order: pinUvAuthParam missing, mandatory parameters,
        # protocol, MAC
        assert cmx(dev, cmd, CM_META)[0] == PUAT_REQUIRED
        assert cmx(dev, cmd, CM_CRED_BEGIN, auth=rand(16))[0] == \
            MISSING_PARAMETER
        assert cmx(dev, cmd, CM_META, tok=tok, proto=None)[0] == \
            MISSING_PARAMETER
        assert cmx(dev, cmd, CM_META, tok=tok, proto=3)[0] == \
            INVALID_PARAMETER
        assert cmx(dev, cmd, CM_META, auth=rand(16))[0] == PIN_AUTH_INVALID
        assert cmx(dev, cmd, CM_CRED_BEGIN, {1: h("c.example")}, tok)[0] == \
            NO_CREDENTIALS
        assert cmx(dev, cmd, CM_DELETE, {2: cred_desc(rand(64))}, tok)[0] \
            == NO_CREDENTIALS
        assert cmx(dev, cmd, CM_RP_NEXT)[0] == NOT_ALLOWED
    assert retries(dev) == 8
    # deleting through 0x0a revokes the passkey, as through 0x41
    victim = made["b.example"][0]
    assert cmx(dev, CM2, CM_DELETE, {2: cred_desc(victim)}, tok)[0] == OK
    assert cmx(dev, CM2, CM_DELETE, {2: cred_desc(victim)}, tok)[0] == \
        NO_CREDENTIALS
    assert dev.cbor(GA, ga_params(rp="b.example", allow=[victim]))[0] == \
        NO_CREDENTIALS
    assert listing(dev, CM2, tok)["meta"][1] == 2


def test_cm2_without_pin(dev):
    """Without a PIN 0x0a answers as 0x41 does: nothing."""
    make_rk(dev)
    for sub, params in ((CM_META, None), (CM_RP_BEGIN, None),
                        (CM_CRED_BEGIN, {1: h("example.com")})):
        for kw in ({}, {"auth": rand(16)}):
            got = cmx(dev, CM2, sub, params, **kw)
            assert got[0] != OK and got == cmx(dev, CM_PRE, sub, params,
                                                **kw), (sub, kw)


def test_cm2_needs_the_cm_permission(dev, proto):
    """6.5.5.7: getPinToken (subcommand 5) grants the default permissions
    mc and ga only, so 0x0a refuses its token (6.8.2 to 6.8.6: "verifies
    that the pinUvAuthToken has the cm permission"); the prototype 0x41
    asks for no permission (6.13) and keeps taking it."""
    made = setup_creds(dev)
    a1, b1 = made["a.example"][0], made["b.example"][0]
    tok = legacy_token(dev)
    requests = [(CM_META, None), (CM_RP_BEGIN, None),
                (CM_CRED_BEGIN, {1: h("a.example")}),
                (CM_UPDATE, {2: cred_desc(a1), 3: {"id": b"a1"}}),
                (CM_DELETE, {2: cred_desc(rand(64))})]
    for sub, params in requests:
        assert cmx(dev, CM2, sub, params, tok)[0] == PIN_AUTH_INVALID, sub
        assert cmx(dev, CM_PRE, sub, params, tok)[0] in (OK, NO_CREDENTIALS), \
            sub
    assert retries(dev) == 8
    # a token without cm is refused by both
    tok = Pin(dev, PIN, P_MC | P_GA)()
    for sub, params in requests:
        for cmd in (CM2, CM_PRE):
            assert cmx(dev, cmd, sub, params, tok)[0] == PIN_AUTH_INVALID
    # cm bound to an RP (6.8.2 to 6.8.6): only that RP's credentials; the
    # metadata and the RP list need a token without a permissions RP ID
    tok = cm_token(dev, rp="a.example")
    assert cmx(dev, CM2, CM_META, tok=tok)[0] == PIN_AUTH_INVALID
    assert cmx(dev, CM2, CM_RP_BEGIN, tok=tok)[0] == PIN_AUTH_INVALID
    assert cmx(dev, CM2, CM_CRED_BEGIN, {1: h("a.example")}, tok)[0] == OK
    assert cmx(dev, CM2, CM_CRED_BEGIN, {1: h("b.example")}, tok)[0] == \
        PIN_AUTH_INVALID
    assert cmx(dev, CM2, CM_DELETE, {2: cred_desc(b1)}, tok)[0] == \
        PIN_AUTH_INVALID
    assert cmx(dev, CM2, CM_DELETE, {2: cred_desc(a1)}, tok)[0] == OK
    # a token used up by a makeCredential has no permissions left
    # (6.1.2 step 14.4: clearPinUvAuthTokenPermissionsExceptLbw)
    tok = Pin(dev, PIN, P_MC | P_CM, "a.example")()
    assert cmx(dev, CM2, CM_CRED_BEGIN, {1: h("a.example")}, tok)[0] == OK
    p = mc_params(rp="a.example")
    p[8], p[9] = pin_auth(tok, p[1]), PP.VERSION
    assert dev.cbor(MC, p)[0] == OK
    assert cmx(dev, CM2, CM_CRED_BEGIN, {1: h("a.example")}, tok)[0] == \
        PIN_AUTH_INVALID
    assert retries(dev) == 8


class Recorder(DirectDevice):
    """Keeps the command bytes of the CTAP2 requests."""

    def __init__(self, d):
        super().__init__(d)
        self.cmds = []

    def call(self, cmd, data=b"", event=None, on_keepalive=None):
        self.cmds.append(bytes(data)[0])
        return super().call(cmd, data, event, on_keepalive)


def test_python_fido2_uses_0x0a(dev, proto):
    """python-fido2 picks 0x0a once getInfo has credMgmt: it works with a
    token with cm, and refuses a getPinToken token (6.5.5.7)."""
    made = setup_creds(dev)
    rec = Recorder(dev)
    ctap = Ctap2(rec)
    cm = CredentialManagement(ctap, PP, cm_token(dev))
    rec.cmds.clear()
    assert cm.get_metadata()[1] == 3
    assert {r[3]["id"] for r in cm.enumerate_rps()} == {"a.example",
                                                         "b.example"}
    assert len(cm.enumerate_creds(h("a.example"))) == 2
    cm.update_user_info(cred_desc(made["b.example"][0]),
                        {"id": b"b1", "name": "renamed"})
    (c,) = cm.enumerate_creds(h("b.example"))
    assert c[6] == {"id": b"b1", "name": "renamed"}
    cm.delete_cred(cred_desc(made["b.example"][0]))
    assert set(rec.cmds) == {CM2}
    cm = CredentialManagement(ctap, PP, legacy_token(dev))
    with pytest.raises(CtapError) as e:
        cm.get_metadata()
    assert e.value.code == PIN_AUTH_INVALID


# ---------------------------------------------------------------------------
# 4. authenticatorSelection (6.9), at the command level (the transport,
# keepalives and CTAPHID_CANCEL are in test_fido21_hid.py)

def test_selection(dev, proto):
    with_pin(dev)
    tok = cm_token(dev)
    before = upcalls(dev)
    # no parameters; CTAP2_OK on a touch, with no response data
    assert dev.raw(bytes([SELECTION])) == bytes([OK])
    assert upcalls(dev) == before + 1
    assert dev.state()["alert"] == 0, "an ordinary touch (green LED)"
    dev.touch(TIMEOUT)
    assert dev.raw(bytes([SELECTION])) == bytes([USER_ACTION_TIMEOUT])
    dev.touch(CANCEL)
    assert dev.raw(bytes([SELECTION])) == bytes([KEEPALIVE_CANCEL])
    dev.touch(TOUCH)
    # it neither uses up nor replaces the PIN token, nor costs a retry
    assert cmx(dev, CM2, CM_META, tok=tok)[0] == OK
    assert retries(dev) == 8
    # python-fido2
    Ctap2(DirectDevice(dev)).selection()


# ---------------------------------------------------------------------------
# 5. makeCredential (6.1.2)

def test_mc_pin_uv_auth_protocol(dev, proto):
    """6.1.2 step 2: pinUvAuthParam with an unsupported pinUvAuthProtocol
    is CTAP1_ERR_INVALID_PARAMETER, without one CTAP2_ERR_MISSING_PARAMETER;
    before anything else is looked at (no touch, the token stays usable).
    Step 1 (a zero-length pinUvAuthParam) comes first."""
    for pin_set in (False, True):
        tok = legacy_token(dev) if pin_set else rand(32)
        for proto, want in ((3, INVALID_PARAMETER), (0, INVALID_PARAMETER),
                            (None, MISSING_PARAMETER)):
            p = mc_params(rk=True)
            p[8] = pin_auth(tok, p[1])
            if proto is not None:
                p[9] = proto
            before = upcalls(dev)
            assert dev.cbor(MC, p)[0] == want, (pin_set, proto)
            assert upcalls(dev) == before
            # step 2 comes before step 3 (pubKeyCredParams)
            p[4] = [{"type": "public-key"}]
            assert dev.cbor(MC, p)[0] == want, (pin_set, proto)
        # step 1 first: a zero-length pinUvAuthParam asks for the touch
        p = mc_params()
        p[8], p[9] = b"", 3
        assert dev.cbor(MC, p)[0] == (PIN_INVALID if pin_set else
                                      PIN_NOT_SET)
        assert dev.rk_valid() == []
        if pin_set:
            p = mc_params(rk=True)
            p[8], p[9] = pin_auth(tok, p[1]), PP.VERSION
            assert dev.cbor(MC, p)[0] == OK
            assert retries(dev) == 8
        else:
            with_pin(dev)


# 6.1.2 step 3 says "return an error, for example CTAP2_ERR_INVALID_CBOR"
# for an element without a required member, and "for example
# CTAP2_ERR_CBOR_UNEXPECTED_TYPE" for one of the wrong type; 8 says an
# authenticator SHOULD return CTAP2_ERR_CBOR_UNEXPECTED_TYPE for both.
# Either is accepted, as is CTAP2_ERR_MISSING_PARAMETER (what the firmware
# answers for a user entity without its "id", and what OpenSK answers).
PARAM_ERRORS = (CBOR_UNEXPECTED_TYPE, INVALID_CBOR, MISSING_PARAMETER)


def test_mc_pub_key_cred_params(dev):
    """6.1.2 step 3: every element is validated, also those after the one
    chosen; unknown algorithms are skipped; none supported is
    CTAP2_ERR_UNSUPPORTED_ALGORITHM."""
    incomplete = [{"type": "public-key"}, {"alg": -7}, {"alg": -8}, {},
                  {"type": "foo"}]
    wrong_type = [{"type": "public-key", "alg": "-7"},
                  {"type": 1, "alg": -7},
                  {"type": b"public-key", "alg": -7},
                  {"type": "public-key", "alg": b"\x26"},
                  {"type": "public-key", "alg": True}, 5, "public-key",
                  [ES256]]
    before = upcalls(dev)
    for bad in incomplete + wrong_type:
        for params in ([bad], [bad, ES256], [ES256, bad],
                       [EDDSA, bad, ES256],
                       [{"type": "public-key", "alg": -257}, bad]):
            st = mc(dev, params=params, rk=True)
            assert st in PARAM_ERRORS, (bad, params, hex(st))
    assert upcalls(dev) == before
    assert dev.rk_valid() == []
    # unknown algorithms are skipped, members that are not known ignored
    for params, alg in (([{"type": "public-key", "alg": -257}, ES256], -7),
                        ([{"type": "public-key", "alg": -36}, EDDSA,
                          ES256], -8),
                        ([{"type": "public-key", "alg": -7, "x": [1]}], -7)):
        p = mc_params(params=params)
        st, r = dev.cbor(MC, p)
        assert st == OK, hex(st)
        check_mc(r, "example.com", p[1], alg=alg)
    for params in ([], [{"type": "public-key", "alg": -257}],
                   [{"type": "public-key", "alg": -35},
                    {"type": "public-key", "alg": -36}]):
        assert mc(dev, params=params) == UNSUPPORTED_ALGORITHM


def test_mc_options(dev, proto):
    """6.1.2 step 5: "uv" true without built-in user verification is
    CTAP2_ERR_INVALID_OPTION (unless a pinUvAuthParam is present: it takes
    precedence and "uv" counts as false); "up" false is
    CTAP2_ERR_INVALID_OPTION, "up" true is the default.  No touch is asked
    for an invalid option."""
    for pin_set in (False, True):
        if pin_set:
            with_pin(dev)
        before = upcalls(dev)
        assert mc(dev, uv=True) == INVALID_OPTION
        assert mc(dev, uv=True, rk=True) == INVALID_OPTION
        p = mc_params()
        p[7] = {"up": False}
        assert dev.cbor(MC, p)[0] == INVALID_OPTION
        p[7] = {"up": False, "uv": False, "rk": False}
        assert dev.cbor(MC, p)[0] == INVALID_OPTION
        assert upcalls(dev) == before
        tok = Pin(dev, PIN) if pin_set else None
        p = mc_params(rk=True)
        p[7]["up"] = True
        if tok:
            p[8], p[9] = pin_auth(tok, p[1]), PP.VERSION
        st, r = dev.cbor(MC, p)
        assert st == OK, hex(st)
        check_mc(r, "example.com", p[1], UP | AT | (UV if tok else 0))
        assert upcalls(dev) == before + 1
    # "uv" with a pinUvAuthParam: the pinUvAuthParam counts (step 5.2)
    p = mc_params(uv=True)
    p[8], p[9] = pin_auth(Pin(dev, PIN), p[1]), PP.VERSION
    st, r = dev.cbor(MC, p)
    assert st == OK, hex(st)
    check_mc(r, "example.com", p[1], UP | UV | AT)


def test_mc_enterprise_attestation(dev, proto):
    """6.1.2 step 9: enterpriseAttestation present while the authenticator
    is not enterprise attestation capable (no "ep" in getInfo) is
    CTAP1_ERR_INVALID_PARAMETER, whatever its value; before any touch,
    and a token stays usable."""
    assert "ep" not in dev.cbor(INFO)[1][4]
    before = upcalls(dev)
    for v in (1, 2, 0, 3):
        p = mc_params(rk=True)
        p[10] = v
        assert dev.cbor(MC, p)[0] == INVALID_PARAMETER, v
    p[10] = {"x": 1}
    assert dev.cbor(MC, p)[0] != OK
    assert upcalls(dev) == before and dev.rk_valid() == []
    with_pin(dev)
    tok = legacy_token(dev)
    p = mc_params(rk=True)
    p[8], p[9], p[10] = pin_auth(tok, p[1]), PP.VERSION, 1
    assert dev.cbor(MC, p)[0] == INVALID_PARAMETER
    del p[10]
    assert dev.cbor(MC, p)[0] == OK


def test_mc_ga_touch_timeout(dev, proto):
    """6.1.2 steps 1 and 14, 6.2.2 steps 1 and 9: "If the user declines
    permission, or the operation times out" the answer is
    CTAP2_ERR_OPERATION_DENIED.  A CTAPHID_CANCEL still ends a request
    with CTAP2_ERR_KEEPALIVE_CANCEL (11.2.9.1.5).  A timed-out request
    does not use the PIN token up (DESIGN.md)."""
    cid, _ = make_rk(dev, rk=False)
    make_rk(dev, uid=b"discoverable")
    for mode, err in ((TIMEOUT, OPERATION_DENIED), (CANCEL, KEEPALIVE_CANCEL)):
        dev.touch(mode)
        assert mc(dev) == err
        assert mc(dev, rk=True, user=b"new") == err
        assert dev.cbor(GA, ga_params(allow=[cid]))[0] == err
        assert dev.cbor(GA, ga_params())[0] == err
        # step 1: the zero-length pinUvAuthParam probe
        assert mc(dev, pin_auth=b"") == err
        assert dev.cbor(GA, ga_params(pin_auth=b""))[0] == err
        ext, _ = hmac_ext(dev, [rand()])
        assert dev.cbor(GA, ga_params(allow=[cid], ext=ext))[0] == err
    dev.touch(TOUCH)
    assert len(dev.rk_valid()) == 1
    with_pin(dev)
    tok = legacy_token(dev)
    dev.touch(TIMEOUT)
    for _ in range(2):
        cdh = rand()
        assert dev.cbor(GA, ga_params(allow=[cid], cdh=cdh,
                                      pin_auth=pin_auth(tok, cdh)))[0] == \
            OPERATION_DENIED
        assert mc(dev, cdh=cdh, pin_auth=pin_auth(tok, cdh)) == \
            OPERATION_DENIED
        assert mc(dev, pin_auth=b"") == OPERATION_DENIED
    dev.touch(TOUCH)
    cdh = rand()
    assert mc(dev, cdh=cdh, pin_auth=pin_auth(tok, cdh)) == OK


def test_other_touch_timeouts_unchanged(dev):
    """Where CTAP 2.1 keeps CTAP2_ERR_USER_ACTION_TIMEOUT: authenticator
    Reset (6.6) and authenticatorSelection (6.9, in test_selection); and
    the first PIN's touch, which is this firmware's own (DESIGN.md)."""
    dev.touch(TIMEOUT)
    assert set_pin(dev, PIN) == USER_ACTION_TIMEOUT
    assert dev.cbor(RESET)[0] == USER_ACTION_TIMEOUT
    dev.touch(TOUCH)


def test_exclude_list_timeout(dev):
    """6.1.2 step 13: a credential in the excludeList waits for user
    presence and, "regardless of whether user presence is obtained or the
    authenticator times out", answers CTAP2_ERR_CREDENTIAL_EXCLUDED."""
    cid, _ = make_rk(dev, rk=False)
    for mode in (TOUCH, TIMEOUT):
        dev.touch(mode)
        before = upcalls(dev)
        assert mc(dev, exclude=[cid]) == CREDENTIAL_EXCLUDED
        assert upcalls(dev) == before + 1
    dev.touch(CANCEL)
    assert mc(dev, exclude=[cid]) == KEEPALIVE_CANCEL
    dev.touch(TOUCH)


def hs_out(d, cid, tok=None):
    """getAssertion of CID with hmac-secret (one salt, fixed): (flags,
    output)."""
    ext, dec = hmac_ext(d, [b"\x5a" * 32])
    cdh = rand()
    st, r = d.cbor(GA, ga_params(allow=[cid], cdh=cdh, ext=ext,
                                 pin_auth=tok and pin_auth(tok, cdh)))
    assert st == OK, hex(st)
    ad = AuthenticatorData(r[2])
    return ad.flags, dec(ad.extensions["hmac-secret"])


def test_make_cred_uv_not_rqd(dev, proto):
    """makeCredUvNotRqd (6.4: "the authenticator allows creation of
    non-discoverable credentials without requiring any form of user
    verification").  With a PIN set, 6.1.2 step 7 refuses only a
    discoverable credential without it ("The "rk" option is present and
    set to true" ... CTAP2_ERR_PUAT_REQUIRED), and step 11 is skipped when
    ""rk" and "uv" options are both set to false or omitted" and "the
    pinUvAuthParam parameter is not present" ("Step 4 has already ensured
    that the "uv" bit is false").  A pinUvAuthParam that is present is
    verified as before.  Extensions are processed as always (step 15):
    credProtect is kept with the credential, which is then used as its
    level says (level 3 only with the PIN), and hmac-secret gives the
    secret without UV, or with UV after the PIN."""
    with_pin(dev)
    before = upcalls(dev)
    # discoverable: still the PIN, before any touch (step 7)
    for opts in ({"rk": True}, {"rk": True, "uv": False},
                 {"rk": True, "up": True}):
        p = mc_params()
        p[7] = opts
        assert dev.cbor(MC, p)[0] == PUAT_REQUIRED, opts
    # "uv" true: no built-in user verification (step 5), as before
    assert mc(dev, uv=True) == INVALID_OPTION
    assert mc(dev, uv=True, rk=False) == INVALID_OPTION
    assert upcalls(dev) == before
    # non-discoverable, without a pinUvAuthParam: made with a touch, UP
    # without UV; "rk" and "uv" false or omitted, both algorithms
    for alg in (-7, -8):
        for opts in (None, {"rk": False}, {"uv": False},
                     {"rk": False, "uv": False, "up": True}):
            p = mc_params(params=[{"type": "public-key", "alg": alg}])
            if opts:
                p[7] = opts
            n = upcalls(dev)
            st, r = dev.cbor(MC, p)
            assert st == OK, (alg, opts, hex(st))
            assert upcalls(dev) == n + 1
            cid, pub, _ = check_mc(r, "example.com", p[1], UP | AT, alg=alg)
            # usable by its ID, with and without the PIN (credProtect 1)
            cdh = rand()
            st, r = dev.cbor(GA, ga_params(allow=[cid], cdh=cdh))
            check_ga(r, "example.com", cdh, pub, UP)
            cdh = rand()
            st, r = dev.cbor(GA, ga_params(allow=[cid], cdh=cdh,
                                           pin_auth=pin_auth(Pin(dev, PIN),
                                                             cdh)))
            check_ga(r, "example.com", cdh, pub, UP | UV)
    assert dev.rk_valid() == []
    # credProtect and hmac-secret: the extension outputs as always
    for alg in (-7, -8):
        for prot in (None, 1, 2, 3):
            for hs in (False, True):
                cid, pub = make_rk(dev, rk=False, prot=prot, hmac=hs,
                                   alg=alg)
                # by ID without the PIN: levels 1 and 2 (12.1), not 3
                st, r = dev.cbor(GA, ga_params(allow=[cid]))
                assert st == (NO_CREDENTIALS if prot == 3 else OK), \
                    (alg, prot, hs)
                # with the PIN: every level, with UV
                cdh = rand()
                st, r = dev.cbor(GA, ga_params(
                    allow=[cid], cdh=cdh, pin_auth=pin_auth(Pin(dev, PIN),
                                                            cdh)))
                assert st == OK
                check_ga(r, "example.com", cdh, pub, UP | UV)
                if hs:
                    f1, s1 = hs_out(dev, cid, Pin(dev, PIN))
                    assert f1 == UP | UV | ED and len(s1) == 32
                    if prot != 3:
                        f0, s0 = hs_out(dev, cid)
                        assert f0 == UP | ED and len(s0) == 32
                        assert s0 != s1     # the secret without UV
    # excludeList (step 12): without UV a level 3 credential is "removed
    # from the excludeList", the others exclude
    c3, _ = make_rk(dev, rk=False, prot=3)
    c2, _ = make_rk(dev, rk=False, prot=2)
    assert mc(dev, exclude=[c3]) == OK
    assert mc(dev, exclude=[c2]) == CREDENTIAL_EXCLUDED
    cdh = rand()
    assert mc(dev, cdh=cdh, exclude=[c3],
              pin_auth=pin_auth(Pin(dev, PIN), cdh)) == CREDENTIAL_EXCLUDED
    # a pinUvAuthParam that is present is verified (step 11.1): valid,
    # UV; invalid, an error without a touch; a token without mc refused
    p = mc_params()
    p[8], p[9] = pin_auth(Pin(dev, PIN), p[1]), PP.VERSION
    st, r = dev.cbor(MC, p)
    assert st == OK
    check_mc(r, "example.com", p[1], UP | UV | AT)
    n = upcalls(dev)
    assert mc(dev, pin_auth=rand(PP.MAC_LEN)) == PIN_AUTH_INVALID
    assert mc(dev, rk=False, pin_auth=rand(PP.MAC_LEN)) == PIN_AUTH_INVALID
    tok = get_token(dev, PIN, P_GA)[1]
    cdh = rand()
    assert mc(dev, cdh=cdh, pin_auth=pin_auth(tok, cdh)) == PIN_AUTH_INVALID
    assert upcalls(dev) == n
    assert retries(dev) == 8
    # the touch uses the token up (step 14.4), also when it was not used
    tok = get_token(dev, PIN, P_MC | P_GA)[1]
    assert mc(dev) == OK
    cdh = rand()
    assert mc(dev, cdh=cdh, pin_auth=pin_auth(tok, cdh)) == PIN_AUTH_INVALID
    assert dev.rk_valid() == []


def test_make_cred_uv_not_rqd_without_pin(dev):
    """Without a PIN nothing changes: both kinds are made without UV."""
    cid, _ = make_rk(dev, rk=False)
    make_rk(dev, uid=b"disc")
    assert len(dev.rk_valid()) == 1
    assert dev.cbor(INFO)[1][4]["makeCredUvNotRqd"] is True


# ---------------------------------------------------------------------------
# 5. getAssertion (6.2.2) and getNextAssertion (6.3)

def test_ga_pin_uv_auth_protocol(dev, proto):
    """6.2.2 step 2, as for makeCredential."""
    cid, _ = make_rk(dev, rk=False)
    for pin_set in (False, True):
        tok = legacy_token(dev) if pin_set else rand(32)
        for up in (None, False):
            for proto, want in ((3, INVALID_PARAMETER),
                                (0, INVALID_PARAMETER),
                                (None, MISSING_PARAMETER)):
                for allow in ([cid], None):
                    cdh = rand()
                    p = ga_params(allow=allow, cdh=cdh, up=up)
                    p[6] = pin_auth(tok, cdh)
                    if proto is not None:
                        p[7] = proto
                    before = upcalls(dev)
                    assert dev.cbor(GA, p)[0] == want, (pin_set, proto)
                    assert upcalls(dev) == before
        p = ga_params(allow=[cid])
        p[6], p[7] = b"", 3
        assert dev.cbor(GA, p)[0] == (PIN_INVALID if pin_set else
                                      PIN_NOT_SET)
        if pin_set:
            cdh = rand()
            st, r = dev.cbor(GA, ga_params(allow=[cid], cdh=cdh,
                                           pin_auth=pin_auth(tok, cdh)))
            assert st == OK and r[2][32] == UP | UV
            assert retries(dev) == 8
        else:
            with_pin(dev)


def test_ga_options(dev, proto):
    """6.2.2 step 4: "uv" true without built-in user verification is
    CTAP2_ERR_INVALID_OPTION (a pinUvAuthParam takes precedence); an "rk"
    option, true or false, is CTAP2_ERR_UNSUPPORTED_OPTION.  No touch."""
    cid, pub = make_rk(dev, rk=False)
    make_rk(dev, uid=b"discoverable")
    before = upcalls(dev)
    for allow in ([cid], None):
        for up in (None, True, False):
            assert dev.cbor(GA, ga_params(allow=allow, uv=True, up=up))[0] \
                == INVALID_OPTION
            for rk in (True, False):
                p = ga_params(allow=allow, up=up)
                p[5] = dict(p.get(5, {}), rk=rk)
                assert dev.cbor(GA, p)[0] == UNSUPPORTED_OPTION, (allow, up)
    assert upcalls(dev) == before
    with_pin(dev)
    assert dev.cbor(GA, ga_params(allow=[cid], uv=True))[0] == INVALID_OPTION
    cdh = rand()
    st, r = dev.cbor(GA, ga_params(allow=[cid], uv=True, cdh=cdh,
                                   pin_auth=pin_auth(Pin(dev, PIN), cdh)))
    assert st == OK, hex(st)
    check_ga(r, "example.com", cdh, pub, UP | UV)


def test_any_touch_uses_the_token_up(dev, proto):
    """6.1.2 step 14 and 6.2.2 step 9: after the touch, the permissions of
    the pinUvAuthToken in use are cleared, whether the request used it or
    not.  A request without touch, an excluded credential and a touch that
    does not come leave it."""
    with_pin(dev)
    cid, _ = make_rk(dev, tok=Pin(dev, PIN))
    tok = Pin(dev, PIN, P_MC | P_CM)()

    def usable():
        return cmx(dev, CM2, CM_CRED_BEGIN, {1: h("example.com")},
                   tok)[0] == OK
    assert usable()
    assert dev.cbor(GA, ga_params(allow=[cid], up=False))[0] == OK
    assert usable()
    dev.touch(TIMEOUT)
    assert dev.cbor(GA, ga_params(allow=[cid]))[0] == OPERATION_DENIED
    dev.touch(TOUCH)
    assert usable()
    cdh = rand()
    assert mc(dev, cdh=cdh, exclude=[cid], pin_auth=pin_auth(tok, cdh)) == \
        CREDENTIAL_EXCLUDED
    assert usable()
    assert dev.cbor(GA, ga_params(allow=[cid]))[0] == OK
    assert not usable()
    assert retries(dev) == 8


def test_gna_timer_restarts(dev):
    """6.3: getNextAssertion fails once more than 30 s passed "since the
    last call to authenticatorGetAssertion/authenticatorGetNextAssertion",
    and each one resets the timer.  (ctap_next_ttl counts half seconds,
    as before.)"""
    for i in range(4):
        make_rk(dev, uid=b"u%d" % i)
    st, r = dev.cbor(GA, ga_params())
    assert st == OK and r[5] == 4
    assert dev.next_ttl() == 60
    for left in (30, 1, 1):
        dev.next_ttl(left)              # time passes, not quite 30 s
        assert dev.cbor(GNA)[0] == OK
        assert dev.next_ttl() == 60, "the timer restarts"
    assert dev.cbor(GNA)[0] == NOT_ALLOWED
    # and it still ends after 30 s without a request
    st, r = dev.cbor(GA, ga_params())
    assert dev.cbor(GNA)[0] == OK
    dev.next_ttl(0)
    assert dev.cbor(GNA)[0] == NOT_ALLOWED


# ---------------------------------------------------------------------------
# 5. clientPIN (6.5.5)

def bad_key_agreement(d):
    """A COSE key whose point is not on P-256: decapsulate fails."""
    ka = dict(key_agreement(d))
    y = bytearray(ka[-3])
    y[31] ^= 1
    ka[-3] = bytes(y)
    ka[1], ka[3], ka[-1] = 2, -25, 1
    return ka


def test_pin_blocked_before_key_agreement(dev, proto):
    """6.5.5.6 step 3, 6.5.5.7.1 step 5, 6.5.5.7.2 step 5: with the
    retries used up, changePIN, getPinToken and getPinUvAuthTokenUsingPin
    WithPermissions answer CTAP2_ERR_PIN_BLOCKED before the key agreement
    is decapsulated and the pinUvAuthParam verified; the parameter checks
    before that step keep their errors."""
    with_pin(dev)
    s = dev.state()
    dev.set_pin_state(s["pin_hash"], 0, 1)
    ka, sec = shared(dev)
    bad = bad_key_agreement(dev)
    phe = pin_hash_enc(sec, PIN)
    enc = PP.encrypt(sec, pad_pin("5678"))
    for k in (ka, bad):
        for h_ in (phe, rand(16)):
            assert dev.cbor(CPIN, {1: PP.VERSION, 2: 5, 3: k, 6: h_})[0] == \
                PIN_BLOCKED
            assert dev.cbor(CPIN, {1: PP.VERSION, 2: 9, 3: k, 6: h_,
                                   9: P_GA})[0] == \
                PIN_BLOCKED
            for auth in (PP.authenticate(sec, enc + h_), rand(16)):
                assert dev.cbor(CPIN, {1: PP.VERSION, 2: 4, 3: k, 4: auth,
                                       5: enc,
                                       6: h_})[0] == PIN_BLOCKED
    # the steps before it
    assert dev.cbor(CPIN, {1: PP.VERSION, 2: 5, 3: bad})[0] == MISSING_PARAMETER
    assert dev.cbor(CPIN, {1: 3, 2: 5, 3: bad, 6: phe})[0] == \
        INVALID_PARAMETER
    assert dev.cbor(CPIN, {1: PP.VERSION, 2: 5, 3: bad, 6: phe,
                           9: P_GA})[0] == \
        INVALID_PARAMETER
    assert dev.cbor(CPIN, {1: PP.VERSION, 2: 9, 3: bad, 6: phe,
                           9: 0})[0] == \
        INVALID_PARAMETER
    assert dev.cbor(CPIN, {1: PP.VERSION, 2: 9, 3: bad, 6: phe,
                           9: P_BE})[0] == \
        UNAUTHORIZED_PERMISSION
    assert retries(dev) == 0
    assert key_agreement(dev)               # getKeyAgreement still answers


def set_pin_enc(d, padded, pin_auth_ok=True):
    """setPIN with the plaintext PADDED (any length) as newPinEnc."""
    ka, s = shared(d)
    enc = PP.encrypt(s, padded) if len(padded) % 16 == 0 else padded
    auth = PP.authenticate(s, enc) if pin_auth_ok else rand(16)
    return d.cbor(CPIN, {1: PP.VERSION, 2: 3, 3: ka, 4: auth, 5: enc})[0]


def change_pin_enc(d, old, padded):
    ka, s = shared(d)
    enc = PP.encrypt(s, padded) if len(padded) % 16 == 0 else padded
    phe = pin_hash_enc(s, old)
    return d.cbor(CPIN, {1: PP.VERSION, 2: 4, 3: ka,
                         4: PP.authenticate(s, enc + phe),
                         5: enc, 6: phe})[0]


def test_new_pin_length(dev, proto):
    """6.5.5.5 and 6.5.5.6: paddedNewPin that is not 64 bytes long is
    CTAP1_ERR_INVALID_PARAMETER; a newPinEnc that does not decrypt (PIN
    protocol 1: not a multiple of 16 bytes, 6.5.6) is
    CTAP2_ERR_PIN_AUTH_INVALID.  Both after the pinUvAuthParam is
    verified, and for changePIN after the current PIN; no touch."""
    before = upcalls(dev)
    for n in (0, 16, 48, 80, 128):
        assert set_pin_enc(dev, pad_pin("1234", n) if n >= 4
                           else bytes(n)) == INVALID_PARAMETER, n
        assert set_pin_enc(dev, pad_pin("1234", n) if n >= 4 else bytes(n),
                           pin_auth_ok=False) == PIN_AUTH_INVALID, n
    for n in (1, 15, 63, 65):
        assert set_pin_enc(dev, rand(n)) == PIN_AUTH_INVALID, n
    assert upcalls(dev) == before
    assert dev.cbor(INFO)[1][4]["clientPin"] is False
    with_pin(dev)
    for n in (16, 48, 80):
        assert change_pin_enc(dev, PIN, pad_pin("5678", n)) == \
            INVALID_PARAMETER
        assert change_pin_enc(dev, "0000", pad_pin("5678", n)) == PIN_INVALID
        dev.reboot()                    # no PIN_AUTH_BLOCKED from that
    assert change_pin_enc(dev, PIN, rand(63)) == PIN_AUTH_INVALID
    assert get_token(dev, PIN)[0] == OK
    assert retries(dev) == 8


def test_new_pin_padding(dev, proto):
    """6.5.5.5: "drops all trailing 0x00 bytes from paddedNewPin"; the
    length is counted in code points (6.4 minPINLength, 6.5.1).  A zero
    byte inside the PIN is not padding: the PIN is either refused
    (CTAP2_ERR_PIN_POLICY_VIOLATION, an additional constraint the
    authenticator MAY impose) or kept whole, never cut at the zero."""
    for pin in ("€€€", "\U0001f600" * 3, "abc"):
        assert set_pin(dev, pin) == PIN_POLICY_VIOLATION, pin
    for pin in ("1234\x00567", "12\x0034", "\x001234"):
        st = set_pin(dev, pin)
        if st == OK:
            assert get_token(dev, pin)[0] == OK, repr(pin)
            for cut in {pin.split("\x00")[0], pin.replace("\x00", "")}:
                assert get_token(dev, cut)[0] == PIN_INVALID, repr(cut)
            dev.reboot()
            assert dev.cbor(RESET)[0] == OK
        else:
            assert st == PIN_POLICY_VIOLATION, (repr(pin), hex(st))
    with_pin(dev)
    st = change_pin(dev, PIN, "1234\x00567")
    if st == OK:
        assert get_token(dev, "1234")[0] == PIN_INVALID
        assert get_token(dev, "1234\x00567")[0] == OK
    else:
        assert st == PIN_POLICY_VIOLATION and get_token(dev, PIN)[0] == OK
    assert set_pin_enc(dev, pad_pin("\U0001f600" * 4)) == PIN_AUTH_INVALID


def test_new_pin_code_points(dev, proto):
    """Four code points, whatever their UTF-8 length; at most 63 bytes."""
    assert set_pin(dev, "\U0001f600" * 4) == OK
    assert change_pin(dev, "\U0001f600" * 4, "€" * 21) == OK
    # 64 bytes: no room for padding (6.5.1: at most 63 bytes)
    assert change_pin(dev, "€" * 21, "€" * 21 + "a") == \
        PIN_POLICY_VIOLATION
    assert get_token(dev, "€" * 21)[0] == OK


def test_get_retries_without_protocol(dev, proto):
    """6.5.5 table: pinUvAuthProtocol is optional; 6.5.5.2: the platform
    sends getPINRetries with the subCommand only."""
    st, r = dev.cbor(CPIN, {2: 1})
    assert st == OK and r == {3: 8}
    with_pin(dev)
    assert get_token(dev, "0000")[0] == PIN_INVALID
    st, r = dev.cbor(CPIN, {2: 1})
    assert st == OK and r[3] == 7
    # getKeyAgreement does need it (6.5.5.4)
    assert dev.cbor(CPIN, {2: 2})[0] == MISSING_PARAMETER


# ---------------------------------------------------------------------------
# Malformed input in the new commands: errors only, never a crash

@pytest.mark.parametrize("with_pin_", [False, True])
def test_fuzz_cm2_selection(dev, with_pin_):
    cid, _ = make_rk(dev)
    corpus = [bytes([SELECTION]), bytes([SELECTION]) + b"\xa0"]
    for cmd in (CM2, CM_PRE):
        for sub, params in ((CM_META, None), (CM_RP_BEGIN, None),
                            (CM_CRED_BEGIN, {1: h("example.com")}),
                            (CM_DELETE, {2: cred_desc(cid)}),
                            (CM_UPDATE, {2: cred_desc(cid),
                                         3: {"id": b"user1", "name": "n",
                                             "displayName": "d"}}),
                            (CM_UPDATE, {2: cred_desc(cid), 3: {"id": b""}})):
            corpus.append(bytes([cmd]) + cbor.encode(
                cm_params(sub, params, auth=rand(16))))
        corpus.append(bytes([cmd]) + cbor.encode({1: CM_RP_NEXT}))
        corpus.append(bytes([cmd]) + cbor.encode({1: CM_CRED_NEXT}))
    iters = int(os.environ.get("FUZZ_ITERS", "150000")) // 5
    it, ok, hist = dev.fuzz(corpus, iters, int.from_bytes(os.urandom(8),
                                                          "little"), with_pin_)
    assert it == iters and ok > 0
    print("statuses", {hex(k): v for k, v in sorted(hist.items())})
    dev.cbor(INFO)
