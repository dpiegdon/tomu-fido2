# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 David Piegdon <dgit@piegdon.de>
# Part of tomu-fido2, a FIDO2 / U2F firmware for the Tomu.
"""CTAP 2.1 over the real CTAPHID transport (hidsim): authenticator
Selection (6.9) with its keepalives, timeout and CTAPHID_CANCEL; the
touch timeout of makeCredential and getAssertion; credential management
0x0a and updateUserInformation through python-fido2 and libfido2."""
import ctypes
import os
import threading
import time

import pytest
from fido2.ctap import CtapError
from fido2.ctap2 import Ctap2
from fido2.ctap2.credman import CredentialManagement
from fido2.ctap2.pin import ClientPin

from hidlink import HIDSIM, HidSim
from test_credman_hid import LIBFIDO2, Fido2Lib
from test_hid import Raw
from util21 import *

pytestmark = pytest.mark.skipif(not os.path.exists(HIDSIM),
                                reason="build/hidsim not built")

CBOR_CMD, KA_CMD = 0x90, 0xBB
GREEN = 2
RP = "example.com"


@pytest.fixture
def sim(tmp_path):
    s = HidSim(str(tmp_path))
    s.touch_always()
    yield s
    s.stop()


@pytest.fixture
def fastsim(tmp_path):
    """Time runs 100x faster: the 30 s touch timeout takes 0.3 s."""
    s = HidSim(str(tmp_path), time_scale=100)
    s.touch_always()
    yield s
    s.stop()


def keepalives(sim, dev, since=0):
    return [st for c, st in sim.keepalives()[since:] if c == dev._channel_id]


# ---------------------------------------------------------------------------
# authenticatorSelection (6.9)

def test_selection_touch(sim):
    """CTAP2_OK once touched, with "user presence needed" keepalives while
    it waits (11.2.9.1.4: KEEPALIVE status UPNEEDED); python-fido2's
    Ctap2.selection ()."""
    dev = sim.device()
    ctap = Ctap2(dev)
    assert "FIDO_2_1" in ctap.info.versions
    sim.touch_after(5)
    k0 = len(sim.keepalives())
    seen = []
    ctap.selection(on_keepalive=seen.append)
    assert keepalives(sim, dev, k0).count(2) >= 5
    assert 2 in seen
    # the response: CTAP2_OK and nothing else
    r = Raw(sim)
    sim.touch_always()
    assert r.call(CBOR_CMD, bytes([SELECTION]))[1:] == (CBOR_CMD, b"\x00")


def test_selection_timeout(fastsim):
    """6.9: "If a user action timeout occurs, the authenticator will
    return CTAP2_ERR_USER_ACTION_TIMEOUT", after 30 s of keepalives."""
    fastsim.touch_never()
    dev = fastsim.device()
    with pytest.raises(CtapError) as e:
        Ctap2(dev).selection()
    assert e.value.code == USER_ACTION_TIMEOUT
    n = keepalives(fastsim, dev).count(2)
    assert 290 <= n <= 310, n          # 300 polls of 100 ms = 30 s


def test_selection_cancel(sim):
    """The platform cancels the selection on the keys the user did not
    touch (6.9): CTAPHID_CANCEL ends it with CTAP2_ERR_KEEPALIVE_CANCEL
    (11.2.9.1.5)."""
    sim.touch_never()
    dev = sim.device()
    ev = threading.Event()

    def ka(status):
        if status == 2:
            ev.set()
    t0 = time.time()
    with pytest.raises(CtapError) as e:
        Ctap2(dev).selection(event=ev, on_keepalive=ka)
    assert e.value.code == KEEPALIVE_CANCEL
    assert time.time() - t0 < 10
    assert dev.ping(b"alive") == b"alive"
    # and the next one is touched
    sim.touch_always()
    Ctap2(dev).selection()


def test_selection_green_led(tmp_path):
    """An ordinary request for a touch: the green LED, not both."""
    from test_leds import touched_request
    s = HidSim(str(tmp_path))
    try:
        s.touch_never()
        r = Raw(s)
        leds, d = touched_request(r, r.cid, bytes([SELECTION]))
        assert d == b"\x00" and leds == GREEN
        assert s.leds() == GREEN
    finally:
        s.stop()


# ---------------------------------------------------------------------------
# makeCredential and getAssertion: a touch that does not come

def test_touch_timeout_operation_denied(fastsim):
    """6.1.2 step 14, 6.2.2 step 9 (and step 1, the zero-length
    pinUvAuthParam): CTAP2_ERR_OPERATION_DENIED after the 30 s of
    keepalives; authenticatorReset keeps CTAP2_ERR_USER_ACTION_TIMEOUT
    (6.6)."""
    dev = fastsim.device()
    ctap = Ctap2(dev)
    att = ctap.make_credential(rand(), {"id": RP}, {"id": b"u"}, [ES256])
    cid = att.auth_data.credential_data.credential_id
    fastsim.touch_never()
    for call in (
            lambda: ctap.make_credential(rand(), {"id": RP}, {"id": b"u"},
                                         [ES256]),
            lambda: ctap.get_assertion(RP, rand(),
                                       allow_list=[cred_desc(cid)]),
            lambda: ctap.make_credential(rand(), {"id": RP}, {"id": b"u"},
                                         [ES256], pin_uv_param=b"",
                                         pin_uv_protocol=1),
            lambda: ctap.get_assertion(RP, rand(), pin_uv_param=b"",
                                       pin_uv_protocol=1)):
        k0 = len(fastsim.keepalives())
        with pytest.raises(CtapError) as e:
            call()
        assert e.value.code == OPERATION_DENIED
        assert 290 <= keepalives(fastsim, dev, k0).count(2) <= 310
    with pytest.raises(CtapError) as e:
        ctap.reset()
    assert e.value.code == USER_ACTION_TIMEOUT


# ---------------------------------------------------------------------------
# Credential management 0x0a

def setup_creds(sim):
    ctap = Ctap2(sim.device())
    ClientPin(ctap, PP).set_pin(PIN)
    made = {}
    for rp, uid in (("example.com", b"alice"), ("example.com", b"bob"),
                    ("github.com", b"carol")):
        tok = ClientPin(ctap, PP).get_pin_token(
            PIN, ClientPin.PERMISSION.MAKE_CREDENTIAL, rp)
        cdh = rand()
        att = ctap.make_credential(cdh, {"id": rp},
                                   {"id": uid, "name": uid.decode(),
                                    "displayName": uid.decode().title()},
                                   [ES256], options={"rk": True},
                                   pin_uv_param=pin_auth(tok, cdh),
                                   pin_uv_protocol=PP.VERSION)
        made[bytes(att.auth_data.credential_data.credential_id)] = (rp, uid)
    return ctap, made


def test_python_fido2_0x0a(sim, monkeypatch, proto):
    ctap, made = setup_creds(sim)
    sent = []
    write = HidSim.write_frame

    def rec(self, data):
        b = bytes(data)
        if b[4] == CBOR_CMD:
            sent.append(b[7])
        return write(self, data)
    monkeypatch.setattr(HidSim, "write_frame", rec)
    cp = ClientPin(ctap, PP)
    cm = CredentialManagement(ctap, PP, cp.get_pin_token(
        PIN, ClientPin.PERMISSION.CREDENTIAL_MGMT))
    sent.clear()
    assert cm.get_metadata()[1] == 3
    rps = cm.enumerate_rps()
    assert sorted(r[3]["id"] for r in rps) == ["example.com", "github.com"]
    bob = next(c for c, v in made.items() if v[1] == b"bob")
    cm.update_user_info(cred_desc(bob), {"id": b"bob", "name": "Robert",
                                         "displayName": "Robert B"})
    listed = {c[7]["id"]: c[6] for c in cm.enumerate_creds(h("example.com"))}
    assert listed[bob] == {"id": b"bob", "name": "Robert",
                           "displayName": "Robert B"}
    cm.delete_cred(cred_desc(bob))
    assert len(cm.enumerate_creds(h("example.com"))) == 1
    assert set(sent) == {CM2}
    # a getPinToken token is not good for 0x0a
    cm = CredentialManagement(ctap, PP, cp.get_pin_token(PIN))
    with pytest.raises(CtapError) as e:
        cm.get_metadata()
    assert e.value.code == PIN_AUTH_INVALID


class Fido2Lib21(Fido2Lib):
    """Fido2Lib with what updating a passkey needs."""

    def __init__(self, sim):
        super().__init__(sim)
        L, vp = self.L, ctypes.c_void_p
        ub, sz, cp = ctypes.POINTER(ctypes.c_ubyte), ctypes.c_size_t, \
            ctypes.c_char_p
        for name, res, args in (
                ("fido_cred_new", vp, []),
                ("fido_cred_set_id", ctypes.c_int, [vp, ub, sz]),
                ("fido_cred_set_user", ctypes.c_int,
                 [vp, ub, sz, cp, cp, cp]),
                ("fido_credman_set_dev_rk", ctypes.c_int, [vp, vp, cp]),
                ("fido_cred_display_name", cp, [vp]),
                ("fido_credman_rk", vp, [vp, sz])):
            f = getattr(L, name)
            f.restype, f.argtypes = res, args

    def set_user(self, cid, uid, name, display, pin):
        L = self.L
        c = L.fido_cred_new()
        b = (ctypes.c_ubyte * len(cid)).from_buffer_copy(cid)
        self.check(L.fido_cred_set_id(c, b, len(cid)))
        u = (ctypes.c_ubyte * len(uid)).from_buffer_copy(uid)
        self.check(L.fido_cred_set_user(c, u, len(uid), name.encode(),
                                        display.encode(), None))
        self.check(L.fido_credman_set_dev_rk(self.dev, c, pin))

    def users(self, rp_id, pin):
        """{credential ID: (name, display name)}"""
        rk = self.L.fido_credman_rk_new()
        self.check(self.L.fido_credman_get_dev_rk(self.dev, rp_id.encode(),
                                                  rk, pin))
        out = {}
        for i in range(self.L.fido_credman_rk_count(rk)):
            c = self.L.fido_credman_rk(rk, i)
            n = self.L.fido_cred_id_len(c)
            d = self.L.fido_cred_display_name(c)
            out[bytes(self.L.fido_cred_id_ptr(c)[:n])] = (
                self.L.fido_cred_user_name(c).decode(),
                d.decode() if d else None)
        return out


@pytest.mark.skipif(LIBFIDO2 is None, reason="libfido2 not installed")
def test_libfido2_update(sim, monkeypatch, proto):
    """libfido2 (fido_credman_set_dev_rk, what fido2-token -S -c does)
    uses 0x0a with a token with cm (subcommand 9) once getInfo announces
    credMgmt."""
    ctap, made = setup_creds(sim)
    cmds = []
    write = HidSim.write_frame

    def rec(self, data):
        b = bytes(data)
        if b[4] == CBOR_CMD:
            cmds.append(b[7] if b[7] != CPIN else (CPIN, b[12]))
        return write(self, data)
    monkeypatch.setattr(HidSim, "write_frame", rec)
    lib = Fido2Lib21(sim)
    try:
        pin = PIN.encode()
        alice = next(c for c, v in made.items() if v[1] == b"alice")
        cmds.clear()
        lib.set_user(alice, b"alice", "Alice", "Alice Example", pin)
        assert CM2 in cmds and CM_PRE not in cmds
        assert (CPIN, 9) in cmds and (CPIN, 5) not in cmds
        users = lib.users("example.com", pin)
        assert users[alice] == ("Alice", "Alice Example")
        with pytest.raises(RuntimeError) as e:
            lib.set_user(alice, b"mallory", "M", "M", pin)
        assert "FIDO_ERR_INVALID_PARAMETER" in str(e.value)
        assert lib.users("example.com", pin)[alice] == \
            ("Alice", "Alice Example")
    finally:
        lib.close()
