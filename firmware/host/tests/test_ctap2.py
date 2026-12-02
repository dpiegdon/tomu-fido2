# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 David Piegdon <dgit@piegdon.de>
# Part of tomu-fido2, a FIDO2 / U2F firmware for the Tomu.
"""CTAP2 command level tests (direct calls into ctap2_process)."""
import pytest
from fido2 import cbor
from fido2.ctap2 import Ctap2
from fido2.ctap2.pin import ClientPin
from fido2.ctap import CtapError

from harness import DirectDevice, TOUCH, TIMEOUT, CANCEL
from harness import Direct, capacity
from util import *


def make(d, **kw):
    p = mc_params(**kw)
    st, r = d.cbor(MC, p)
    return st, r, p


def make_ok(d, flags=UP | AT, ext=None, **kw):
    st, r, p = make(d, **kw)
    assert st == OK, hex(st)
    cid, pub, ad = check_mc(r, p[2]["id"], p[1], flags, ext)
    return cid, pub, ad


def upcalls(d):
    return d.state()["upcalls"]


# ---------------------------------------------------------------------------
# getInfo

def test_get_info(dev):
    st, r = dev.cbor(INFO)
    assert st == OK
    assert set(r.keys()) == {1, 2, 3, 4, 5, 6}
    assert r[1] == ["U2F_V2", "FIDO_2_0", "FIDO_2_1_PRE"]
    assert r[2] == ["credProtect", "hmac-secret"]
    assert isinstance(r[3], bytes) and len(r[3]) == 16
    assert r[4] == {"rk": True, "up": True, "clientPin": False,
                    "credentialMgmtPreview": True}
    assert r[5] == 1024
    assert r[6] == [1]
    # fido2 parses it in strict (canonical) mode
    info = Ctap2(DirectDevice(dev)).info
    assert info.options["clientPin"] is False
    assert set_pin(dev, "1234") == OK
    st, r = dev.cbor(INFO)
    assert r[4]["clientPin"] is True
    dev.restart()
    st, r = dev.cbor(INFO)
    assert r[4]["clientPin"] is True


def test_unknown_command_and_empty(dev):
    assert dev.raw(b"") == bytes([INVALID_LENGTH])
    # 0x0a is CTAP 2.1 credential management: only the 0x41 prototype
    for cmd in (0, 3, 5, 9, 0x0a, 0x40, 0x42, 0xff):
        assert dev.raw(bytes([cmd])) == bytes([INVALID_COMMAND])


# ---------------------------------------------------------------------------
# makeCredential

def test_make_credential_basic(dev):
    before = upcalls(dev)
    cid, pub, ad = make_ok(dev)
    assert upcalls(dev) == before + 1, "makeCredential must ask for a touch"
    # Also through fido2's Ctap2 object (strict CBOR parsing).
    ctap = Ctap2(DirectDevice(dev))
    cdh = rand()
    att = ctap.make_credential(cdh, {"id": "fido2.example", "name": "x"},
                               {"id": b"abc", "name": "a"}, [ES256])
    att.verify if hasattr(att, "verify") else None
    from fido2.attestation import PackedAttestation
    PackedAttestation().verify(att.att_stmt, att.auth_data, cdh)


def test_make_credential_ids_unique(dev):
    a, _, _ = make_ok(dev)
    b, _, _ = make_ok(dev)
    assert a != b


def test_make_credential_algs(dev):
    st, _, _ = make(dev, params=[{"type": "public-key", "alg": -257}])
    assert st == UNSUPPORTED_ALGORITHM
    st, _, _ = make(dev, params=[EDDSA, {"type": "public-key", "alg": -35}])
    assert st == UNSUPPORTED_ALGORITHM
    st, _, _ = make(dev, params=[{"type": "foo", "alg": -7}])
    assert st == UNSUPPORTED_ALGORITHM
    # ES256 later in the list is found
    make_ok(dev, params=[EDDSA, {"type": "public-key", "alg": -257}, ES256])


@pytest.mark.parametrize("drop", [1, 2, 3, 4])
def test_make_credential_missing(dev, drop):
    p = mc_params()
    del p[drop]
    st, _ = dev.cbor(MC, p)
    assert st == MISSING_PARAMETER, hex(st)


def test_make_credential_bad_fields(dev):
    p = mc_params()
    p[3] = {"name": "no id"}
    assert dev.cbor(MC, p)[0] == MISSING_PARAMETER
    p = mc_params()
    p[2] = {"name": "no id"}
    assert dev.cbor(MC, p)[0] == MISSING_PARAMETER
    p = mc_params()
    p[1] = rand(31)
    assert dev.cbor(MC, p)[0] != OK
    p = mc_params()
    p[1] = "text"
    assert dev.cbor(MC, p)[0] == CBOR_UNEXPECTED_TYPE
    p = mc_params(user=rand(65))
    assert dev.cbor(MC, p)[0] != OK
    # 64-byte user id is the maximum and fine
    make_ok(dev, user=rand(64), rk=True)


def test_make_credential_uv_option(dev):
    st, _, _ = make(dev, uv=True)
    assert st == UNSUPPORTED_OPTION
    make_ok(dev, uv=False)
    make_ok(dev, rk=False)


def test_make_credential_unknown_keys_ext(dev):
    p = mc_params(ext={"credProtect": 2, "unknown": {"a": [1, 2, {3: 4}]}})
    p[0x20] = "ignored"
    p[7] = {"foo": True, "rk": False}
    st, r = dev.cbor(MC, p)
    assert st == OK
    check_mc(r, "example.com", p[1], UP | AT | ED, {"credProtect": 2})


def test_exclude_list(dev):
    c1, _, _ = make_ok(dev)
    c_other, _, _ = make_ok(dev, rp="other.example")
    before = upcalls(dev)
    st, _, _ = make(dev, exclude=[b"\0" * 10, rand(64), c_other, c1])
    assert st == CREDENTIAL_EXCLUDED
    assert upcalls(dev) == before + 1, "exclusion needs a touch first"
    # Not excluded: only foreign / garbage IDs
    make_ok(dev, exclude=[b"x", rand(64), c_other])
    # Exclusion with no touch: timeout instead
    dev.touch(TIMEOUT)
    st, _, _ = make(dev, exclude=[c1])
    assert st == USER_ACTION_TIMEOUT


def test_make_credential_touch(dev):
    dev.touch(TIMEOUT)
    assert make(dev, rk=True)[0] == USER_ACTION_TIMEOUT
    dev.touch(CANCEL)
    assert make(dev, rk=True)[0] == KEEPALIVE_CANCEL
    dev.touch(TOUCH)
    # Nothing was stored
    assert dev.cbor(GA, ga_params())[0] == NO_CREDENTIALS


# ---------------------------------------------------------------------------
# getAssertion

def test_get_assertion_allow_list(dev):
    c1, p1, _ = make_ok(dev)
    c2, p2, _ = make_ok(dev)
    cx, _, _ = make_ok(dev, rp="other.example")
    cdh = rand()
    before = upcalls(dev)
    st, r = dev.cbor(GA, ga_params(allow=[b"", b"\1" * 64, cx, b"x" * 200,
                                          c2, c1], cdh=cdh))
    assert st == OK
    assert upcalls(dev) == before + 1
    assert r[1]["id"] == c2, "first matching credential"
    assert set(r.keys()) == {1, 2, 3}, "no user / count without rk"
    check_ga(r, "example.com", cdh, p2, UP)


def test_get_assertion_wrong_rp(dev):
    c1, _, _ = make_ok(dev)
    assert dev.cbor(GA, ga_params(rp="evil.example",
                                  allow=[c1]))[0] == NO_CREDENTIALS
    assert dev.cbor(GA, ga_params(allow=[]))[0] == NO_CREDENTIALS
    assert dev.cbor(GA, ga_params())[0] == NO_CREDENTIALS
    # Tampered credential ID
    bad = bytearray(c1)
    bad[40] ^= 1
    assert dev.cbor(GA, ga_params(allow=[bytes(bad)]))[0] == NO_CREDENTIALS
    bad = bytearray(c1)
    bad[0] ^= 1
    assert dev.cbor(GA, ga_params(allow=[bytes(bad)]))[0] == NO_CREDENTIALS


def test_counter_monotonic_and_persistent(dev):
    c1, p1, _ = make_ok(dev)
    last = -1
    for i in range(80):
        cdh = rand()
        st, r = dev.cbor(GA, ga_params(allow=[c1], cdh=cdh))
        assert st == OK
        ad = check_ga(r, "example.com", cdh, p1, UP)
        assert ad.counter > last
        last = ad.counter
        if i % 20 == 7:
            dev.restart()
        elif i % 20 == 13:
            dev.reboot()


def test_up_false(dev):
    c1, p1, _ = make_ok(dev)
    dev.touch(TIMEOUT)          # must not be asked for
    before = upcalls(dev)
    cdh = rand()
    st, r = dev.cbor(GA, ga_params(allow=[c1], cdh=cdh, up=False))
    assert st == OK
    assert upcalls(dev) == before
    check_ga(r, "example.com", cdh, p1, 0)
    st, r = dev.cbor(GA, ga_params(allow=[c1], up=True))
    assert st == USER_ACTION_TIMEOUT
    dev.touch(CANCEL)
    assert dev.cbor(GA, ga_params(allow=[c1]))[0] == KEEPALIVE_CANCEL


def test_get_assertion_uv_option(dev):
    c1, _, _ = make_ok(dev)
    assert dev.cbor(GA, ga_params(allow=[c1], uv=True))[0] == \
        UNSUPPORTED_OPTION


def test_get_assertion_missing(dev):
    c1, _, _ = make_ok(dev)
    p = ga_params(allow=[c1])
    del p[1]
    assert dev.cbor(GA, p)[0] == MISSING_PARAMETER
    p = ga_params(allow=[c1])
    del p[2]
    assert dev.cbor(GA, p)[0] == MISSING_PARAMETER


def test_fido2_ctap2_object(dev):
    """fido2's Ctap2 end to end at the direct level."""
    ctap = Ctap2(DirectDevice(dev))
    cdh = rand()
    att = ctap.make_credential(cdh, {"id": "a.example"}, {"id": b"u"},
                               [ES256], options={"rk": True})
    cred = att.auth_data.credential_data
    cdh = rand()
    a = ctap.get_assertion("a.example", cdh)
    a.verify(cdh, cred.public_key)
    assert a.user == {"id": b"u"}
    assert a.credential["id"] == cred.credential_id


# ---------------------------------------------------------------------------
# Resident keys

def test_rk_discover(rkdev):
    d = rkdev
    cid, pub, _ = make_ok(d, rk=True, user=b"\x01uid")
    cdh = rand()
    st, r = d.cbor(GA, ga_params(cdh=cdh))
    assert st == OK
    assert r[1]["id"] == cid
    assert r[4] == {"id": b"\x01uid"}, "no names without UV"
    assert 5 not in r
    check_ga(r, "example.com", cdh, pub, UP)
    d.restart()
    st, r = d.cbor(GA, ga_params(cdh=cdh))
    assert st == OK and r[1]["id"] == cid
    assert d.cbor(GA, ga_params(rp="other.example"))[0] == NO_CREDENTIALS


def test_rk_multiple_accounts(rkdev):
    d = rkdev
    cap = capacity(d.rk_pages)
    n = max(1, min(3, cap - 1))
    creds = {}
    for i in range(n):
        cid, pub, _ = make_ok(d, rk=True, user=b"user%d" % i)
        creds[cid] = (pub, b"user%d" % i)
    if cap > n:
        make_ok(d, rk=True, rp="other.example", user=b"user0")
    cdh = rand()
    st, r = d.cbor(GA, ga_params(cdh=cdh))
    assert st == OK
    seen = set()
    if n > 1:
        assert r[5] == n
    else:
        assert 5 not in r
    for k in range(n):
        if k:
            st, r = d.cbor(GNA)
            assert st == OK, hex(st)
            assert 5 not in r
        pub, uid = creds[r[1]["id"]]
        assert r[4]["id"] == uid
        check_ga(r, "example.com", cdh, pub, UP)
        seen.add(r[1]["id"])
    assert seen == set(creds)
    assert d.cbor(GNA)[0] == NOT_ALLOWED


def test_gna_state(dev):
    for i in range(3):
        make_ok(dev, rk=True, user=b"u%d" % i)
    assert dev.cbor(GNA)[0] == NOT_ALLOWED
    st, r = dev.cbor(GA, ga_params())
    assert r[5] == 3
    dev.cbor(INFO)              # any other command ends the sequence
    assert dev.cbor(GNA)[0] == NOT_ALLOWED
    st, r = dev.cbor(GA, ga_params())
    dev.reboot()
    assert dev.cbor(GNA)[0] == NOT_ALLOWED
    # "up": false discovers without a touch (OpenSSH's key lookup), and
    # the sequence continues without one either.
    dev.touch(TIMEOUT)
    st, r = dev.cbor(GA, ga_params(up=False))
    assert st == OK and r[5] == 3 and r[2][32] == 0
    assert dev.cbor(GNA)[0] == OK
    dev.touch(TOUCH)


def test_no_secret_without_touch(dev):
    """hmac-secret output and account lookup are never given silently."""
    cid, pub, _ = make_ok(dev)
    rid, rpub, _ = make_ok(dev, rk=True, user=b"r")
    dev.touch(TIMEOUT)
    for allow in ([cid], [rid], None):
        ext, _dec = hmac_ext(dev, [rand()])
        st, r = dev.cbor(GA, ga_params(allow=allow, ext=ext, up=False))
        assert st == UNSUPPORTED_OPTION, hex(st)
    # with "up": true the same request waits for the touch (and gets none)
    ext, _dec = hmac_ext(dev, [rand()])
    assert dev.cbor(GA, ga_params(allow=[cid], ext=ext))[0] == \
        USER_ACTION_TIMEOUT
    # a plain silent signature for a known credential ID still works
    st, r = dev.cbor(GA, ga_params(allow=[cid], up=False))
    assert st == OK and AuthenticatorData_flags(r) == 0
    dev.touch(TOUCH)


def AuthenticatorData_flags(r):
    return r[2][32]


def test_rk_replace_same_user(rkdev):
    d = rkdev
    c1, p1, _ = make_ok(d, rk=True, user=b"same")
    c2, p2, _ = make_ok(d, rk=True, user=b"same")
    other, _, _ = make_ok(d, rk=True, user=b"samf")
    st, r = d.cbor(GA, ga_params())
    ids = [r[1]["id"]]
    for _ in range(r.get(5, 1) - 1):
        ids.append(d.cbor(GNA)[1][1]["id"])
    assert c1 not in ids and c2 in ids
    assert len(ids) == 2
    # The replaced credential is revoked: its ID is no longer accepted.
    assert d.cbor(GA, ga_params(allow=[c1]))[0] == NO_CREDENTIALS
    assert d.cbor(GA, ga_params(allow=[c2]))[0] == OK


def test_rk_user_id_prefix_not_confused(dev):
    make_ok(dev, rk=True, user=b"ab")
    make_ok(dev, rk=True, user=b"abc")
    make_ok(dev, rk=True, user=b"")
    st, r = dev.cbor(GA, ga_params())
    assert r[5] == 3


def test_rk_store_full(rkdev):
    d = rkdev
    cap = capacity(d.rk_pages)
    creds = []
    for i in range(cap):
        cid, pub, _ = make_ok(d, rk=True, user=b"u%d" % i)
        creds.append(cid)
    st, _, _ = make(d, rk=True, user=b"one too many")
    assert st == KEY_STORE_FULL
    # Non-resident still fine when the store is full
    make_ok(d, rk=False, user=b"one too many")
    d.restart()
    st, r = d.cbor(GA, ga_params())
    assert st == OK
    assert r.get(5, 1) == cap
    # Nothing lost
    ids = {r[1]["id"]}
    for _ in range(cap - 1):
        ids.add(d.cbor(GNA)[1][1]["id"])
    assert ids == set(creds)


def count_rk(d, rp="example.com"):
    st, r = d.cbor(GA, ga_params(rp=rp))
    if st == NO_CREDENTIALS:
        return 0
    assert st == OK
    return r.get(5, 1)


def test_rk_churn_keeps_capacity(rkdev):
    """Re-registering an account many times must not eat the store."""
    d = rkdev
    cap = capacity(d.rk_pages)
    for churn in (1, cap - 1, cap + 1, 3 * cap + 2):
        assert d.cbor(RESET)[0] == OK
        for i in range(churn):
            st, _, _ = make(d, rk=True, user=b"churn")
            assert st == OK, "replacement %d failed: %#x" % (i, st)
            assert count_rk(d) == 1
        # Interleave replacements of other accounts while filling up;
        # a replacement works while there are fewer than CAP.
        for i in range(cap - 1):
            st, _, _ = make(d, rk=True, user=b"u%d" % i)
            assert st == OK, "churn %d: account %d of %d: %#x" % (
                churn, i + 2, cap, st)
            if i + 2 < cap:
                assert make(d, rk=True, user=b"u%d" % i)[0] == OK
        assert count_rk(d) == cap
        assert make(d, rk=True, user=b"overflow")[0] == KEY_STORE_FULL
        d.restart()
        assert count_rk(d) == cap


def test_rk_replace_when_full(rkdev):
    """Store completely full of valid credentials: re-registering one
    account.  Design limit: KEY_STORE_FULL, old one intact; deleting
    another account first makes room."""
    d = rkdev
    cap = capacity(d.rk_pages)
    for i in range(cap):
        make_ok(d, rk=True, user=b"u%d" % i)
    st, _, _ = make(d, rk=True, user=b"u0")
    assert st == KEY_STORE_FULL
    assert count_rk(d) == cap


def test_rk_names_truncated_utf8(dev):
    """Long names are cut at a character boundary (only visible with UV)."""
    name = "é" * 40            # 80 bytes, 2-byte characters
    disp = "a" + "€" * 30      # 91 bytes
    make_ok(dev, rk=True, name=name, display=disp)
    assert set_pin(dev, "1234") == OK
    _, tok = get_token(dev, "1234")
    cdh = rand()
    st, r = dev.cbor(GA, ga_params(cdh=cdh, pin_auth=pin_auth(tok, cdh)))
    assert st == OK
    u = r[4]
    assert name.startswith(u["name"]) and len(u["name"].encode()) <= 44
    assert len(u["name"].encode()) == 44
    assert disp.startswith(u["displayName"])
    assert len(u["displayName"].encode()) <= 40


# ---------------------------------------------------------------------------
# ClientPIN

def test_pin_basic(dev):
    assert retries(dev) == 8
    assert get_token(dev, "1234")[0] == PIN_NOT_SET
    assert change_pin(dev, "1234", "5678") == PIN_NOT_SET
    assert set_pin(dev, "1234") == OK
    assert set_pin(dev, "9999") == PIN_AUTH_INVALID, "setPIN twice"
    st, tok = get_token(dev, "1234")
    assert st == OK
    assert retries(dev) == 8
    # Through fido2's ClientPin as well
    cp = ClientPin(Ctap2(DirectDevice(dev)))
    assert cp.get_pin_retries()[0] == 8
    tok2 = cp.get_pin_token("1234")
    assert tok2 == tok, "pinToken is per power cycle"
    cp.change_pin("1234", "abcdef")
    with pytest.raises(CtapError) as e:
        cp.get_pin_token("1234")
    assert e.value.code == PIN_INVALID
    assert cp.get_pin_token("abcdef")


def test_pin_token_dies_on_change(dev):
    assert set_pin(dev, "1234") == OK
    _, tok = get_token(dev, "1234")
    cdh = rand()
    make_ok(dev, cdh=cdh, pin_auth=pin_auth(tok, cdh), flags=UP | UV | AT)
    assert change_pin(dev, "1234", "4321") == OK
    cdh = rand()
    assert make(dev, cdh=cdh, pin_auth=pin_auth(tok, cdh))[0] == \
        PIN_AUTH_INVALID
    _, tok2 = get_token(dev, "4321")
    assert tok2 != tok
    cdh = rand()
    make_ok(dev, cdh=cdh, pin_auth=pin_auth(tok2, cdh), flags=UP | UV | AT)
    # A reboot also changes the token
    dev.reboot()
    cdh = rand()
    assert make(dev, cdh=cdh, pin_auth=pin_auth(tok2, cdh))[0] == \
        PIN_AUTH_INVALID


def test_pin_retries_persist(dev):
    assert set_pin(dev, "1234") == OK
    assert get_token(dev, "0000")[0] == PIN_INVALID
    assert retries(dev) == 7
    dev.restart()
    assert retries(dev) == 7
    assert get_token(dev, "0000")[0] == PIN_INVALID
    dev.restart()
    assert retries(dev) == 6
    assert get_token(dev, "1234")[0] == OK
    assert retries(dev) == 8
    dev.restart()
    assert retries(dev) == 8, "retries after a correct PIN and power cycle"


def test_pin_success_then_power_cycle_keeps_8_attempts(dev):
    assert set_pin(dev, "1234") == OK
    assert get_token(dev, "1234")[0] == OK
    dev.restart()
    fails = 0
    while True:
        st = get_token(dev, "bad!")[0]
        fails += 1
        if st == PIN_BLOCKED:
            break
        if st == PIN_AUTH_BLOCKED:
            dev.restart()
        else:
            assert st == PIN_INVALID
        assert fails < 20
    assert fails == 8


def test_pin_auth_blocked_and_blocked(dev):
    assert set_pin(dev, "1234") == OK
    assert get_token(dev, "0000")[0] == PIN_INVALID
    assert get_token(dev, "0000")[0] == PIN_INVALID
    assert get_token(dev, "0000")[0] == PIN_AUTH_BLOCKED
    assert retries(dev) == 5
    # Blocked until power cycle, even the right PIN, no retry consumed
    assert get_token(dev, "1234")[0] == PIN_AUTH_BLOCKED
    assert change_pin(dev, "1234", "5678") == PIN_AUTH_BLOCKED
    assert retries(dev) == 5
    dev.restart()
    assert get_token(dev, "0000")[0] == PIN_INVALID
    assert get_token(dev, "0000")[0] == PIN_INVALID
    assert get_token(dev, "0000")[0] == PIN_AUTH_BLOCKED
    assert retries(dev) == 2
    dev.reboot()
    assert get_token(dev, "0000")[0] == PIN_INVALID
    assert get_token(dev, "0000")[0] == PIN_BLOCKED
    assert retries(dev) == 0
    dev.restart()
    assert get_token(dev, "1234")[0] == PIN_BLOCKED
    assert change_pin(dev, "1234", "5678") == PIN_BLOCKED
    assert retries(dev) == 0
    # Only reset helps
    assert dev.cbor(RESET)[0] == OK
    assert retries(dev) == 8
    assert set_pin(dev, "1234") == OK


def test_pin_wrong_then_right_resets_consecutive(dev):
    assert set_pin(dev, "1234") == OK
    for _ in range(3):
        assert get_token(dev, "0000")[0] == PIN_INVALID
        assert get_token(dev, "0000")[0] == PIN_INVALID
        assert get_token(dev, "1234")[0] == OK
        assert retries(dev) == 8


@pytest.mark.parametrize("pin,ok", [
    ("123", False), ("1234", True), ("ééé", False),
    ("éééé", True), ("x" * 63, True), ("x" * 64, False),
    ("", False)])
def test_pin_policy(dev, pin, ok):
    st = set_pin(dev, pin)
    assert st == (OK if ok else PIN_POLICY_VIOLATION), hex(st)
    if ok:
        assert get_token(dev, pin)[0] == OK


def test_pin_policy_change(dev):
    assert set_pin(dev, "1234") == OK
    assert change_pin(dev, "1234", "12") == PIN_POLICY_VIOLATION
    assert get_token(dev, "1234")[0] == OK


def test_set_pin_bad_auth(dev):
    ka, s = shared(dev)
    enc = PP.encrypt(s, pad_pin("1234"))
    bad = bytearray(PP.authenticate(s, enc))
    bad[0] ^= 1
    st, _ = dev.cbor(CPIN, {1: 1, 2: 3, 3: ka, 4: bytes(bad), 5: enc})
    assert st == PIN_AUTH_INVALID
    st, _ = dev.cbor(CPIN, {1: 1, 2: 3, 3: ka, 4: PP.authenticate(s, enc),
                            5: enc[:48]})
    assert st != OK
    st, _ = dev.cbor(CPIN, {1: 1, 2: 3, 3: ka, 5: enc})
    assert st == MISSING_PARAMETER
    assert dev.cbor(INFO)[1][4]["clientPin"] is False


def test_client_pin_params(dev):
    assert dev.cbor(CPIN, {2: 1})[0] == MISSING_PARAMETER
    assert dev.cbor(CPIN, {1: 2, 2: 1})[0] != OK
    assert dev.cbor(CPIN, {1: 1})[0] == MISSING_PARAMETER
    assert dev.cbor(CPIN, {1: 1, 2: 6})[0] != OK
    assert dev.cbor(CPIN, {1: 1, 2: 0xffff})[0] != OK
    assert dev.cbor(CPIN, {1: 1, 2: 5})[0] == MISSING_PARAMETER
    assert dev.cbor(CPIN, {1: 1, 2: -1})[0] != OK
    assert dev.cbor(CPIN, b"")[0] != OK


def test_peer_key_not_on_curve(dev):
    assert set_pin(dev, "1234") == OK
    ka, s = shared(dev)
    phe = pin_hash_enc(s, "1234")
    bad = dict(ka)
    y = bytearray(bad[-3])
    y[31] ^= 1
    bad[-3] = bytes(y)
    st, _ = dev.cbor(CPIN, {1: 1, 2: 5, 3: bad, 6: phe})
    assert st not in (OK, PIN_INVALID)
    for x, y in ((b"\0" * 32, b"\0" * 32), (b"\xff" * 32, b"\xff" * 32)):
        st, _ = dev.cbor(CPIN, {1: 1, 2: 5, 3: {1: 2, 3: -25, -1: 1,
                                                 -2: x, -3: y}, 6: phe})
        assert st not in (OK, PIN_INVALID)
    st, _ = dev.cbor(CPIN, {1: 1, 2: 5, 3: {1: 2, -2: b"\0" * 31,
                                             -3: b"\0" * 32}, 6: phe})
    assert st != OK
    assert retries(dev) == 8, "bad key must not consume a PIN retry"
    assert get_token(dev, "1234")[0] == OK


def test_mismatch_regenerates_key_agreement(dev):
    assert set_pin(dev, "1234") == OK
    k1 = key_agreement(dev)
    assert key_agreement(dev) == k1
    assert get_token(dev, "0000")[0] == PIN_INVALID
    assert key_agreement(dev) != k1


def test_pin_required_and_uv(dev):
    assert set_pin(dev, "1234") == OK
    st, _, _ = make(dev)
    assert st == PIN_REQUIRED
    st, tok = get_token(dev, "1234")
    cdh = rand()
    cid, pub, _ = make_ok(dev, cdh=cdh, pin_auth=pin_auth(tok, cdh),
                          flags=UP | UV | AT)
    # wrong pinAuth
    cdh = rand()
    assert make(dev, cdh=cdh, pin_auth=pin_auth(tok, rand()))[0] == \
        PIN_AUTH_INVALID
    assert make(dev, cdh=cdh, pin_auth=pin_auth(tok, cdh)[:15])[0] == \
        PIN_AUTH_INVALID
    assert make(dev, cdh=cdh, pin_auth=pin_auth(tok, cdh),
                pin_proto=2)[0] != OK
    # GA with allowList: no pinAuth -> works, no UV
    cdh = rand()
    st, r = dev.cbor(GA, ga_params(allow=[cid], cdh=cdh))
    assert st == OK
    check_ga(r, "example.com", cdh, pub, UP)
    cdh = rand()
    st, r = dev.cbor(GA, ga_params(allow=[cid], cdh=cdh,
                                   pin_auth=pin_auth(tok, cdh)))
    assert st == OK
    check_ga(r, "example.com", cdh, pub, UP | UV)
    st, r = dev.cbor(GA, ga_params(allow=[cid], cdh=cdh,
                                   pin_auth=pin_auth(tok, rand())))
    assert st == PIN_AUTH_INVALID


def test_pin_auth_zero_length(dev):
    before = upcalls(dev)
    assert make(dev, pin_auth=b"")[0] == PIN_NOT_SET
    assert upcalls(dev) == before + 1
    assert dev.cbor(GA, ga_params(pin_auth=b""))[0] == PIN_NOT_SET
    assert set_pin(dev, "1234") == OK
    assert make(dev, pin_auth=b"")[0] == PIN_INVALID
    assert dev.cbor(GA, ga_params(pin_auth=b""))[0] == PIN_INVALID
    dev.touch(TIMEOUT)
    assert make(dev, pin_auth=b"")[0] == USER_ACTION_TIMEOUT


def test_pin_hides_discoverable(dev):
    cid, pub, _ = make_ok(dev, rk=True, user=b"hidden", name="alice",
                          display="Alice A")
    assert dev.cbor(GA, ga_params())[0] == OK
    assert set_pin(dev, "1234") == OK
    # Deliberate design: no discovery without PIN
    assert dev.cbor(GA, ga_params())[0] == NO_CREDENTIALS
    _, tok = get_token(dev, "1234")
    cdh = rand()
    st, r = dev.cbor(GA, ga_params(cdh=cdh, pin_auth=pin_auth(tok, cdh)))
    assert st == OK
    assert r[4] == {"id": b"hidden", "name": "alice",
                    "displayName": "Alice A"}
    check_ga(r, "example.com", cdh, pub, UP | UV)
    # allowList still works without PIN, and reveals no names
    st, r = dev.cbor(GA, ga_params(allow=[cid]))
    assert st == OK and r[4] == {"id": b"hidden"}


# ---------------------------------------------------------------------------
# hmac-secret

def _mk_hmac(d, user, rk, flags=UP | AT | ED, **kw):
    p = mc_params(user=user, rk=rk, ext={"hmac-secret": True}, **kw)
    st, r = d.cbor(MC, p)
    assert st == OK, hex(st)
    return check_mc(r, "example.com", p[1], flags, {"hmac-secret": True})


def hmac_get(d, cid, salts, pin_tok=None, extra=None, flags=UP | ED):
    ext, dec = hmac_ext(d, salts, extra)
    cdh = rand()
    kw = {}
    if pin_tok:
        kw["pin_auth"] = pin_auth(pin_tok, cdh)
    st, r = d.cbor(GA, ga_params(allow=[cid] if cid else None, cdh=cdh,
                                 ext=ext, **kw))
    assert st == OK, hex(st)
    ad = AuthenticatorData(r[2])
    assert ad.flags == flags, hex(ad.flags)
    assert set(ad.extensions.keys()) == {"hmac-secret"}
    out = ad.extensions["hmac-secret"]
    assert len(out) == 32 * len(salts)
    return dec(out), r


def test_hmac_secret_mc_flag(dev):
    p = mc_params(ext={"hmac-secret": False})
    st, r = dev.cbor(MC, p)
    check_mc(r, "example.com", p[1], UP | AT, None)
    _mk_hmac(dev, b"x", False)
    p = mc_params(ext={"hmac-secret": "yes"})
    assert dev.cbor(MC, p)[0] != OK


def test_hmac_secret_consistency(dev):
    cid, pub, _ = _mk_hmac(dev, b"hm", False)
    cid2, _, _ = _mk_hmac(dev, b"hm2", False)
    s1, s2 = rand(), rand()
    o1, r = hmac_get(dev, cid, [s1])
    assert hmac_get(dev, cid, [s1])[0] == o1
    o12, _ = hmac_get(dev, cid, [s1, s2])
    assert o12[:32] == o1
    o2, _ = hmac_get(dev, cid, [s2])
    assert o12[32:] == o2 and o2 != o1
    assert hmac_get(dev, cid, [s2, s1])[0] == o2 + o1
    assert hmac_get(dev, cid2, [s1])[0] != o1
    dev.restart()
    assert hmac_get(dev, cid, [s1])[0] == o1
    assert hmac_get(dev, cid, [s1, s2])[0] == o12
    # Signature over authData with the extension output verifies
    ext, dec = hmac_ext(dev, [s1])
    cdh = rand()
    st, r = dev.cbor(GA, ga_params(allow=[cid], cdh=cdh, ext=ext))
    check_ga(r, "example.com", cdh, pub, UP | ED)
    # Same salt equal-blocks give equal outputs (no chaining leak)
    oo, _ = hmac_get(dev, cid, [s1, s1])
    assert oo == o1 + o1


def test_hmac_secret_uv_differs(dev):
    cid, _, _ = _mk_hmac(dev, b"hm", False)
    s = rand()
    o_nouv, _ = hmac_get(dev, cid, [s])
    assert set_pin(dev, "1234") == OK
    _, tok = get_token(dev, "1234")
    o_uv, _ = hmac_get(dev, cid, [s], pin_tok=tok, flags=UP | UV | ED)
    assert o_uv != o_nouv
    assert hmac_get(dev, cid, [s], pin_tok=tok, flags=UP | UV | ED)[0] == o_uv
    assert hmac_get(dev, cid, [s])[0] == o_nouv


def test_hmac_secret_bad_inputs(dev):
    cid, _, _ = _mk_hmac(dev, b"hm", False)
    ka, s = shared(dev)
    enc = PP.encrypt(s, rand())
    auth = PP.authenticate(s, enc)
    bad = bytearray(auth)
    bad[3] ^= 0x40

    def ga(inner):
        return dev.cbor(GA, ga_params(allow=[cid],
                                      ext={"hmac-secret": inner}))[0]
    assert ga({1: ka, 2: enc, 3: bytes(bad)}) == PIN_AUTH_INVALID
    assert ga({1: ka, 2: enc, 3: auth[:15]}) != OK
    assert ga({1: ka, 2: enc}) != OK
    assert ga({2: enc, 3: auth}) != OK
    assert ga({1: ka, 3: auth}) != OK
    assert ga({1: ka, 2: enc[:16], 3: PP.authenticate(s, enc[:16])}) != OK
    enc3 = PP.encrypt(s, rand(96))
    assert ga({1: ka, 2: enc3, 3: PP.authenticate(s, enc3)}) != OK
    assert ga(True) != OK
    badkey = dict(ka)
    badkey[-2] = b"\0" * 32
    assert ga({1: badkey, 2: enc, 3: auth}) != OK
    # unknown extension alongside is ignored
    ext, dec = hmac_ext(dev, [rand()])
    ext["credProtect"] = 1
    assert dev.cbor(GA, ga_params(allow=[cid], ext=ext))[0] == OK


def test_hmac_secret_without_mc_ext(dev):
    """hmac-secret on a credential made without the extension still
    answers (CredRandom is derived, not stored) - design property."""
    cid, _, _ = make_ok(dev)
    o, _ = hmac_get(dev, cid, [rand()])
    assert len(o) == 32


# ---------------------------------------------------------------------------
# reset

def test_reset(dev):
    c1, _, _ = make_ok(dev, rk=True)
    assert set_pin(dev, "1234") == OK
    dev.touch(TIMEOUT)
    assert dev.cbor(RESET)[0] == USER_ACTION_TIMEOUT
    dev.touch(TOUCH)
    dev.reset_allowed(0)
    assert dev.cbor(RESET)[0] == NOT_ALLOWED
    assert dev.cbor(GA, ga_params(allow=[c1]))[0] == OK
    assert dev.cbor(INFO)[1][4]["clientPin"] is True
    dev.reset_allowed(1)
    before = upcalls(dev)
    assert dev.cbor(RESET)[0] == OK
    assert upcalls(dev) == before + 1
    assert dev.cbor(INFO)[1][4]["clientPin"] is False
    assert dev.cbor(GA, ga_params(allow=[c1]))[0] == NO_CREDENTIALS
    assert dev.cbor(GA, ga_params())[0] == NO_CREDENTIALS
    assert retries(dev) == 8
    dev.restart()
    assert dev.cbor(GA, ga_params(allow=[c1]))[0] == NO_CREDENTIALS
    assert dev.cbor(INFO)[1][4]["clientPin"] is False
    make_ok(dev)


# ---------------------------------------------------------------------------
# The "crede" scenario: python-fido2 host, token without PIN.

CREDE_RP = {"id": "crede:", "name": "crede"}
CREDE_USER = {"id": b"crede", "name": "crede", "displayName": "crede"}


def crede_mc(d):
    ctap = Ctap2(DirectDevice(d))
    info = ctap.get_info()
    assert "hmac-secret" in info.extensions
    cp = ClientPin(ctap)            # getKeyAgreement, as the host does
    cp._get_shared_secret()
    cdh = rand()
    att = ctap.make_credential(cdh, CREDE_RP, CREDE_USER,
                               [ES256, EDDSA],
                               extensions={"hmac-secret": True},
                               options={"rk": True})
    ad = att.auth_data
    assert ad.flags == UP | AT | ED
    assert ad.extensions == {"hmac-secret": True}
    from fido2.attestation import PackedAttestation
    PackedAttestation().verify(att.att_stmt, ad, cdh)
    return ad.credential_data


def crede_ga(d, salt):
    ctap = Ctap2(DirectDevice(d))
    # Host side exactly as python-fido2 does it: getKeyAgreement, then
    # its PinProtocolV1 for ECDH, encryption and authentication.
    ka, secret = ClientPin(ctap, PP)._get_shared_secret()
    enc = PP.encrypt(secret, salt)
    ext = {"hmac-secret": {1: ka, 2: enc, 3: PP.authenticate(secret, enc),
                           4: 1}}
    cdh = rand()
    a = ctap.get_assertion("crede:", cdh, extensions=ext)
    return a, cdh, secret


def test_crede(dev):
    ctap = Ctap2(DirectDevice(dev))
    with pytest.raises(CtapError) as e:
        crede_ga(dev, rand())
    assert e.value.code == NO_CREDENTIALS
    cred = crede_mc(dev)
    salt = rand()
    outs = []
    for i in range(4):
        a, cdh, secret = crede_ga(dev, salt)
        assert a.credential["id"] == cred.credential_id
        assert a.auth_data.flags == UP | ED
        assert a.number_of_credentials is None
        a.verify(cdh, cred.public_key)
        out = a.auth_data.extensions["hmac-secret"]
        assert len(out) == 32
        outs.append(PP.decrypt(secret, out))
        if i == 1:
            dev.restart()
    assert len(set(outs)) == 1
    # Second makeCredential for the same rp/user replaces the first
    cred2 = crede_mc(dev)
    a, cdh, secret = crede_ga(dev, salt)
    assert a.credential["id"] == cred2.credential_id
    assert a.number_of_credentials is None
    a.verify(cdh, cred2.public_key)
    assert len(a.auth_data.extensions["hmac-secret"]) == 32
    assert count_rk(dev, "crede:") == 1


# ---------------------------------------------------------------------------
# Odds and ends

def test_gna_after_allow_list(dev):
    c1, _, _ = make_ok(dev, rk=True, user=b"a")
    make_ok(dev, rk=True, user=b"b")
    assert dev.cbor(GA, ga_params(allow=[c1]))[0] == OK
    assert dev.cbor(GNA)[0] == NOT_ALLOWED


def test_gna_hmac_secret_only_first(dev):
    """Design: hmac-secret output only on the first assertion of a
    discoverable sequence (getNextAssertion carries no extension)."""
    _mk_hmac(dev, b"a", True)
    _mk_hmac(dev, b"b", True)
    ext, dec = hmac_ext(dev, [rand()])
    st, r = dev.cbor(GA, ga_params(ext=ext))
    assert st == OK and r[5] == 2
    assert AuthenticatorData(r[2]).flags == UP | ED
    st, r = dev.cbor(GNA)
    assert st == OK
    assert AuthenticatorData(r[2]).flags == UP


def test_pin_auth_without_protocol(dev):
    assert set_pin(dev, "1234") == OK
    _, tok = get_token(dev, "1234")
    p = mc_params()
    p[8] = pin_auth(tok, p[1])
    st, _ = dev.cbor(MC, p)
    assert st in (MISSING_PARAMETER, PIN_AUTH_INVALID)
    # with the protocol it works
    p[9] = 1
    assert dev.cbor(MC, p)[0] == OK


def test_pin_auth_when_no_pin(dev):
    p = mc_params(pin_auth=rand(16))
    assert dev.cbor(MC, p)[0] == PIN_NOT_SET
    assert dev.cbor(GA, ga_params(pin_auth=rand(16)))[0] == PIN_NOT_SET


def test_empty_user_id_rk(dev):
    cid, _, _ = make_ok(dev, rk=True, user=b"")
    st, r = dev.cbor(GA, ga_params())
    assert st == OK and r[4] == {"id": b""} and r[1]["id"] == cid


def test_rp_id_long(dev):
    rp = "a" * 500 + ".example"
    st, r, p = make(dev, rp=rp, rk=True)
    assert st == OK
    check_mc(r, rp, p[1])
    st, r = dev.cbor(GA, ga_params(rp=rp))
    assert st == OK


# ---------------------------------------------------------------------------
# Regression tests for the security review

P256_P = 2**256 - 2**224 + 2**192 + 2**96 - 1


def test_ecdh_rejects_unreduced_coordinates(dev):
    """(x, y + p) satisfies the curve equation as well; it must not be
    accepted as a peer key."""
    x = 0x6916fac45e568b6b9e2e2ecd611b282e5fcc40a3067d601057f879ce5a8a73cc
    for px, py in ((x, 1 + P256_P), (5 + P256_P,
                   0x459243b9aa581806fe913bce99817ade11ca503c64d9a3c533415c083248fbcc)):
        key = {1: 2, 3: -25, -1: 1, -2: px.to_bytes(32, "big"),
               -3: py.to_bytes(32, "big")}
        st, r = dev.cbor(CPIN, {1: 1, 2: 3, 3: key, 4: rand(16), 5: rand(64)})
        assert st == 0x02, hex(st)      # refused before any MAC check
    # the reduced point is a valid key: only the (random) MAC is wrong
    key = {1: 2, 3: -25, -1: 1, -2: x.to_bytes(32, "big"),
           -3: (1).to_bytes(32, "big")}
    st, r = dev.cbor(CPIN, {1: 1, 2: 3, 3: key, 4: rand(16), 5: rand(64)})
    assert st == 0x33, hex(st)


def test_counter_costs_few_flash_writes(dev):
    """The stored counter is a bound moved 64 ahead at a time, so that
    assertions, which need no touch with "up": false, do not wear out the
    flash; and it never goes backwards over a power cycle."""
    cid, pub, _ = make_ok(dev)
    dev.touch(TIMEOUT)
    w0 = dev.state()["writes"]
    last = 0
    for i in range(200):
        st, r = dev.cbor(GA, ga_params(allow=[cid], up=False))
        assert st == OK
        ctr = int.from_bytes(r[2][33:37], "big")
        assert ctr == last + 1 or last == 0
        last = ctr
    records = (dev.state()["writes"] - w0) / 8      # 8 words per record
    assert records <= 4, records
    dev.reboot()
    st, r = dev.cbor(GA, ga_params(allow=[cid], up=False))
    ctr = int.from_bytes(r[2][33:37], "big")
    assert last < ctr <= last + 65, (last, ctr)
    dev.touch(TOUCH)


def test_nothing_is_signed_when_the_counter_can_not_be_stored(dev):
    """Worn flash: once the stored counter bound is used up, every further
    assertion is refused, not just the first, and the counter is never
    reused after a power cycle."""
    cid, pub, _ = make_ok(dev)
    dev.touch(TIMEOUT)
    seen = []
    dev.worn(1)
    for i in range(200):
        st, r = dev.cbor(GA, ga_params(allow=[cid], up=False))
        if st == OK:
            seen.append(int.from_bytes(r[2][33:37], "big"))
        else:
            assert st == 0x7F, hex(st)
    assert len(seen) < 64, "signed beyond the stored bound"
    for i in range(5):                  # and it stays refused
        assert dev.cbor(GA, ga_params(allow=[cid], up=False))[0] == 0x7F
    dev.reboot()
    assert dev.cbor(GA, ga_params(allow=[cid], up=False))[0] == 0x7F
    dev.worn(0)
    dev.reboot()
    st, r = dev.cbor(GA, ga_params(allow=[cid], up=False))
    assert st == OK
    assert int.from_bytes(r[2][33:37], "big") > max(seen + [0])
    dev.touch(TOUCH)


def test_pin_is_not_set_when_it_can_not_be_stored(dev):
    dev.worn(1)
    assert set_pin(dev, "1234") != OK
    st, info = dev.cbor(INFO)
    assert info[4]["clientPin"] is False
    make_ok(dev)                        # still no PIN required
    dev.worn(0)
    st, info = dev.cbor(INFO)
    assert info[4]["clientPin"] is False
    assert set_pin(dev, "1234") == OK
    # a PIN attempt which can not be recorded is not granted
    dev.worn(1)
    ka, s = shared(dev)
    st, r = dev.cbor(CPIN, {1: 1, 2: 5, 3: ka, 6: pin_hash_enc(s, "1234")})
    assert st == 0x32, hex(st)
    dev.worn(0)
    st, r = dev.cbor(CPIN, {1: 1, 2: 1})
    assert r[3] == 8


# ---------------------------------------------------------------------------
# The key derivation is an interface.
#
# Applications use hmac-secret outputs as key material (and relying parties
# hold public keys): a firmware update which keeps the flash must give the
# same answers as the version before it.  This test pins the derivation
# twice: against an independent implementation, and against constants.

def flash_with_key(path, dk, rk_pages=4):
    img = bytearray(b"\xff" * ((3 + rk_pages) * 1024))
    img[0:64] = dk + h(dk)
    with open(path, "wb") as f:
        f.write(img)


def hm(key, *parts):
    import hmac as _hmac
    return _hmac.new(key, b"".join(parts), "sha256").digest()


CRED_ID_KAT = ("90d0e63fa6d64dcc65e4d60049151536649158ed61eafce4968da6cd6f01004e"
               "6465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f80818283")
HMAC_SECRET_KAT = "961b1b850181704b4d100620ff88f397c32c1b2c7fc39b48008e715ceb666bd2"
HMAC_SECRET_UV_KAT = "df9d112d5a3f85c1679e3cc03957600ed2bfd51f59398e4f8d877e6d251c7ba2"


def test_derivation_is_stable(tmp_path):
    dk = bytes(range(32))
    rp = "crede:"
    rph = h(rp)
    nonce = bytes(range(100, 132))
    # credential ID = tag || nonce
    priv = hm(dk, rph, nonce)
    tag = hm(dk, priv, rph)
    cid = tag + nonce
    salt = bytes(range(200, 232))

    path = str(tmp_path / "flash.bin")
    flash_with_key(path, dk)
    d = Direct(rk_pages=4, flash=path)
    try:
        # the firmware accepts the credential ID and signs with PRIV
        pub = ec.derive_private_key(int.from_bytes(priv, "big"),
                                    ec.SECP256R1()).public_key()
        ext, dec = hmac_ext(d, [salt])
        cdh = rand()
        st, r = d.cbor(GA, ga_params(rp=rp, allow=[cid], cdh=cdh, ext=ext))
        assert st == OK, hex(st)
        verify_sig(pub, r[2] + cdh, r[3])
        out = dec(AuthenticatorData(r[2]).extensions["hmac-secret"])
        # CredRandom = HMAC(dk, tag || uv), output = HMAC(CredRandom, salt)
        assert out == hm(hm(dk, tag, b"\x00"), salt)

        # a credential the firmware makes itself follows the same scheme
        cid2, pub2, _ = make_ok(d, rp=rp)
        priv2 = hm(dk, rph, cid2[32:])
        assert cid2[:32] == hm(dk, priv2, rph)
        want = ec.derive_private_key(int.from_bytes(priv2, "big"),
                                     ec.SECP256R1()).public_key()
        assert pub2.public_numbers() == want.public_numbers()

        # with a PIN: the other CredRandom
        assert set_pin(d, "1234") == OK
        _, tok = get_token(d, "1234")
        ext, dec = hmac_ext(d, [salt])
        cdh = rand()
        st, r = d.cbor(GA, ga_params(rp=rp, allow=[cid], cdh=cdh, ext=ext,
                                     pin_auth=pin_auth(tok, cdh)))
        assert st == OK, hex(st)
        out_uv = dec(AuthenticatorData(r[2]).extensions["hmac-secret"])
        assert out_uv == hm(hm(dk, tag, b"\x04"), salt)

        # And as constants, in case both implementations change together.
        assert cid.hex() == CRED_ID_KAT
        assert out.hex() == HMAC_SECRET_KAT
        assert out_uv.hex() == HMAC_SECRET_UV_KAT
    finally:
        d.stop()


# ---------------------------------------------------------------------------
# Nothing the host supplies may end up where Toboot looks for a firmware
# header (offset 0x94 of a flash page): a header found there decides which
# pages are erased before new firmware is written.

TOBOOT_MAGIC = bytes.fromhex("b2707090")        # 0x907070b2, little endian


def header_words(path):
    img = open(path, "rb").read()
    return [img[p + 0x94:p + 0x98] for p in range(0, len(img), 1024)]


@pytest.mark.parametrize("rk_pages", [2, 4])
def test_host_data_never_lands_on_the_toboot_header(tmp_path, rk_pages):
    path = str(tmp_path / "flash.bin")
    d = Direct(rk_pages=rk_pages, flash=path)
    try:
        hostile = TOBOOT_MAGIC * 16             # 64 bytes of magic
        text = (TOBOOT_MAGIC * 16).decode("latin-1").encode("utf-8")
        # The RP ID is stored too (for credential management), as sent or
        # truncated.
        # (The magic bytes are not valid UTF-8, and as text they contain
        # U+0090, a control character: such RP IDs are refused.)
        rps = ["\xb2pp\x90" * 8, "\xb2pp\x90" * 16,
               "\xb2pp\x90:" + "\xb2pp\x90" * 10, "\xb2pp" * 20]
        # Fill every slot, churn so that garbage collection moves records,
        # with the magic in every field the host controls.
        for round_ in range(3):
            for i in range(4 * rk_pages):
                uid = hostile[:60] + bytes([round_, i]) + hostile[:2]
                st, r, p = make(d, rk=True, user=uid, rp=rps[i % 4],
                                name="\xb2pp\x90" * 16,
                                display="\xb2pp\x90" * 16)
                assert st in (OK, KEY_STORE_FULL) or \
                    (st == INVALID_PARAMETER and i % 4 < 3), hex(st)
        st, r = d.cbor(MC, {1: rand(), 2: {"id": "example.com"},
                            3: {"id": hostile, "name": "\xb2pp\x90" * 16,
                                "displayName": "\xb2pp\x90" * 16},
                            4: [{"type": "public-key", "alg": -7}],
                            7: {"rk": True}})
        assert st in (OK, KEY_STORE_FULL), hex(st)
        # PIN state and counter records
        assert set_pin(d, "1234") == OK
        for i in range(80):
            get_token(d, "1234" if i % 3 else "9999" + str(i))
            if i % 3 == 0:
                d.reboot()              # clears the 3-in-a-row block
        d.stop()
        words = header_words(path)
        assert TOBOOT_MAGIC not in words
        # resident credential pages: the first slot's guard word is zero
        # wherever a record was ever written
        for w in words[3:]:
            assert w in (b"\0" * 4, b"\xff" * 4), w.hex()
        # state pages: the record covering the offset is never written
        for w in words[1:3]:
            assert w == b"\xff" * 4, w.hex()
    finally:
        if d.proc:
            d.stop()
