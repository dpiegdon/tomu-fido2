# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 David Piegdon <dgit@piegdon.de>
# Part of tomu-fido2, a FIDO2 / U2F firmware for the Tomu.
"""Credential management over the real CTAPHID transport (hidsim):
python-fido2, libfido2 (the library behind fido2-token -L / -D, loaded
with ctypes if it is installed), channel binding, response sizes."""
import ctypes
import ctypes.util
import os

import pytest
from fido2.ctap import CtapError
from fido2.ctap2 import Ctap2
from fido2.ctap2.credman import CredentialManagement
from fido2.ctap2.pin import ClientPin
from fido2.hid import CTAPHID

from hidlink import HIDSIM, HidSim
from util import *

pytestmark = pytest.mark.skipif(not os.path.exists(HIDSIM),
                                reason="build/hidsim not built")

PIN = "1234"


@pytest.fixture
def sim(tmp_path, proto):
    """The HID-level simulator; every test runs with PIN protocol 1 and
    with 2."""
    s = HidSim(str(tmp_path))
    s.touch_always()
    yield s
    s.stop()


def setup_creds(sim, accounts):
    """Set the PIN and make resident credentials; returns (ctap, token,
    {credential ID: (rp, user)})."""
    ctap = Ctap2(sim.device())
    ClientPin(ctap, PP).set_pin(PIN)
    pin = lambda: ClientPin(ctap, PP).get_pin_token(PIN)   # one per request
    # for credential management (0x0a): a token with cm
    cm_tok = lambda: ClientPin(ctap, PP).get_pin_token(
        PIN, ClientPin.PERMISSION.CREDENTIAL_MGMT)
    made = {}
    for rp, user in accounts:
        cdh = rand()
        att = ctap.make_credential(cdh, {"id": rp}, {"id": user,
                                                     "name": user.decode()},
                                   [ES256], options={"rk": True},
                                   pin_uv_param=pin_auth(pin, cdh),
                                   pin_uv_protocol=PP.VERSION)
        made[bytes(att.auth_data.credential_data.credential_id)] = (rp, user)
    return ctap, cm_tok(), made


ACCOUNTS = [("example.com", b"alice"), ("example.com", b"bob"),
            ("github.com", b"alice"),
            ("a-very-long-relying-party-identifier.example.org", b"carol")]


def test_python_fido2_over_hid(sim):
    ctap, tok, made = setup_creds(sim, ACCOUNTS)
    cm = CredentialManagement(ctap, PP, tok)
    assert cm.get_metadata() == {1: 4, 2: 8}
    rps = cm.enumerate_rps()
    assert sorted(r[3]["id"] for r in rps) == sorted(
        ["example.com", "github.com",
         "\u2026" + ACCOUNTS[3][0][-29:]])
    for r in rps:
        for c in cm.enumerate_creds(r[4]):
            assert made[c[7]["id"]][1] == c[6]["id"]
    victim = next(c for c, (rp, u) in made.items() if rp == "github.com")
    cm.delete_cred(cred_desc(victim))
    assert len(cm.enumerate_rps()) == 2
    assert cm.get_metadata() == {1: 3, 2: 9}


def test_enumeration_is_bound_to_channel(sim):
    """Another client must not be able to continue an enumeration, and
    after it tried, the enumeration is over (as for getNextAssertion)."""
    ctap, tok, made = setup_creds(sim, ACCOUNTS)
    other = Ctap2(sim.device())                 # second channel
    for begin, nxt, params in (
            (CM_RP_BEGIN, CM_RP_NEXT, None),
            (CM_CRED_BEGIN, CM_CRED_NEXT, {1: h("example.com")})):
        cm = CredentialManagement(ctap, PP, tok)
        r = cm._call(begin, params)
        assert r.get(5, r.get(9)) >= 2
        with pytest.raises(CtapError) as e:
            other.credential_mgmt(nxt)
        assert e.value.code == NOT_ALLOWED
        with pytest.raises(CtapError) as e:
            ctap.credential_mgmt(nxt)
        assert e.value.code == NOT_ALLOWED
        # undisturbed, it works
        cm._call(begin, params)
        ctap.credential_mgmt(nxt)
        # non-CBOR traffic on the same channel ends it as well
        cm._call(begin, params)
        sim.device().ping(b"x")
        with pytest.raises(CtapError) as e:
            ctap.credential_mgmt(nxt)
        assert e.value.code == NOT_ALLOWED


def test_largest_credman_responses_fit(sim):
    """Full-size user entity and RP ID fit the transport's response
    buffer."""
    dev = sim.device()
    ctap = Ctap2(dev)
    ClientPin(ctap, PP).set_pin(PIN)
    tok = ClientPin(ctap, PP).get_pin_token(PIN)
    long = "€" * 100
    rp = "r" * 100
    cdh = rand()
    p = mc_params(rp=rp, rk=True, user=b"\xff" * 64, name=long,
                  display=long, cdh=cdh, pin_auth=pin_auth(tok, cdh))
    assert dev.call(CTAPHID.CBOR, bytes([MC]) + cbor.encode(p))[0] == OK
    tok = ClientPin(ctap, PP).get_pin_token(PIN)    # the touch used it up
    for sub, params in ((CM_RP_BEGIN, None), (CM_CRED_BEGIN, {1: h(rp)})):
        resp = dev.call(CTAPHID.CBOR, bytes([CM]) + cbor.encode(
            cm_params(sub, params, tok)))
        assert resp[0] == OK
        r = cbor.decode(resp[1:])
        print("credential management response", sub, len(resp))
        if sub == CM_CRED_BEGIN:
            assert len(r[6]["name"].encode()) == 48     # 16 x 3 bytes
            assert len(r[6]["displayName"].encode()) == 36  # 12 x 3
            assert r[6]["id"] == b"\xff" * 64


# ---------------------------------------------------------------------------
# libfido2, through its public API with our own HID I/O functions

LIBFIDO2 = ctypes.util.find_library("fido2")

OPEN_T = ctypes.CFUNCTYPE(ctypes.c_void_p, ctypes.c_char_p)
CLOSE_T = ctypes.CFUNCTYPE(None, ctypes.c_void_p)
READ_T = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p,
                          ctypes.POINTER(ctypes.c_ubyte), ctypes.c_size_t,
                          ctypes.c_int)
WRITE_T = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p,
                           ctypes.POINTER(ctypes.c_ubyte), ctypes.c_size_t)


class IO(ctypes.Structure):
    _fields_ = [("open", OPEN_T), ("close", CLOSE_T), ("read", READ_T),
                ("write", WRITE_T)]


class Fido2Lib:
    def __init__(self, sim):
        L = self.L = ctypes.CDLL(LIBFIDO2)
        vp, cp, sz = ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t
        for name, res, args in (
                ("fido_dev_new", vp, []),
                ("fido_dev_set_io_functions", ctypes.c_int, [vp, vp]),
                ("fido_dev_open", ctypes.c_int, [vp, cp]),
                ("fido_dev_close", ctypes.c_int, [vp]),
                ("fido_strerr", cp, [ctypes.c_int]),
                ("fido_credman_metadata_new", vp, []),
                ("fido_credman_get_dev_metadata", ctypes.c_int, [vp, vp, cp]),
                ("fido_credman_rk_existing", ctypes.c_uint64, [vp]),
                ("fido_credman_rk_remaining", ctypes.c_uint64, [vp]),
                ("fido_credman_rp_new", vp, []),
                ("fido_credman_get_dev_rp", ctypes.c_int, [vp, vp, cp]),
                ("fido_credman_rp_count", sz, [vp]),
                ("fido_credman_rp_id", cp, [vp, sz]),
                ("fido_credman_rp_id_hash_ptr", ctypes.POINTER(ctypes.c_ubyte),
                 [vp, sz]),
                ("fido_credman_rp_id_hash_len", sz, [vp, sz]),
                ("fido_credman_rk_new", vp, []),
                ("fido_credman_get_dev_rk", ctypes.c_int, [vp, cp, vp, cp]),
                ("fido_credman_rk_count", sz, [vp]),
                ("fido_credman_rk", vp, [vp, sz]),
                ("fido_cred_id_ptr", ctypes.POINTER(ctypes.c_ubyte), [vp]),
                ("fido_cred_id_len", sz, [vp]),
                ("fido_cred_user_name", cp, [vp]),
                ("fido_cred_pubkey_len", sz, [vp]),
                ("fido_cred_type", ctypes.c_int, [vp]),
                ("fido_credman_del_dev_rk", ctypes.c_int, [vp, vp, sz, cp])):
            f = getattr(L, name)
            f.restype, f.argtypes = res, args
        L.fido_init(0)
        self.sim = sim
        self.io = IO(OPEN_T(lambda path: 1), CLOSE_T(lambda h: None),
                     READ_T(self._read), WRITE_T(self._write))
        self.dev = L.fido_dev_new()
        assert L.fido_dev_set_io_functions(self.dev,
                                           ctypes.byref(self.io)) == 0
        self.check(L.fido_dev_open(self.dev, b"hidsim"))

    def _read(self, h, buf, n, ms):
        try:
            f = self.sim.read_frame(timeout=max(ms, 1000) / 1000)
        except TimeoutError:
            return -1
        ctypes.memmove(buf, bytes(f), min(n, len(f)))
        return min(n, len(f))

    def _write(self, h, buf, n):
        data = bytes(buf[:n])
        assert n == 65 and data[0] == 0         # report ID, then 64 bytes
        self.sim.write_frame(data[1:])
        return n

    def check(self, r):
        if r != 0:
            raise RuntimeError("libfido2: %s" % self.L.fido_strerr(r).decode())

    def metadata(self, pin):
        m = self.L.fido_credman_metadata_new()
        self.check(self.L.fido_credman_get_dev_metadata(self.dev, m, pin))
        return (self.L.fido_credman_rk_existing(m),
                self.L.fido_credman_rk_remaining(m))

    def rps(self, pin):
        rp = self.L.fido_credman_rp_new()
        self.check(self.L.fido_credman_get_dev_rp(self.dev, rp, pin))
        out = []
        for i in range(self.L.fido_credman_rp_count(rp)):
            n = self.L.fido_credman_rp_id_hash_len(rp, i)
            out.append((self.L.fido_credman_rp_id(rp, i).decode(),
                        bytes(self.L.fido_credman_rp_id_hash_ptr(rp, i)[:n])))
        return out

    def rks(self, rp_id, pin):
        rk = self.L.fido_credman_rk_new()
        self.check(self.L.fido_credman_get_dev_rk(self.dev, rp_id.encode(),
                                                  rk, pin))
        out = []
        for i in range(self.L.fido_credman_rk_count(rk)):
            c = self.L.fido_credman_rk(rk, i)
            n = self.L.fido_cred_id_len(c)
            out.append((bytes(self.L.fido_cred_id_ptr(c)[:n]),
                        self.L.fido_cred_user_name(c).decode(),
                        self.L.fido_cred_type(c),
                        self.L.fido_cred_pubkey_len(c)))
        return out

    def delete(self, cid, pin):
        b = (ctypes.c_ubyte * len(cid)).from_buffer_copy(cid)
        self.check(self.L.fido_credman_del_dev_rk(self.dev, b, len(cid), pin))

    def close(self):
        self.L.fido_dev_close(self.dev)


@pytest.mark.skipif(LIBFIDO2 is None, reason="libfido2 not installed")
def test_libfido2(sim):
    """What fido2-token -L, -L -r, -L -k and -D -i do: libfido2 picks
    command 0x0a from "credMgmt", gets its token with the permission cm
    and computes the MACs itself."""
    ctap, tok, made = setup_creds(sim, ACCOUNTS)
    lib = Fido2Lib(sim)
    try:
        pin = PIN.encode()
        assert lib.metadata(pin) == (4, 8)
        rps = lib.rps(pin)
        assert sorted(rps) == sorted(
            (rp if len(rp) <= 32 else "…" + rp[-29:], h(rp))
            for rp in {rp for rp, _ in made.values()})
        rks = lib.rks("example.com", pin)
        assert sorted(u for _, u, _, _ in rks) == ["alice", "bob"]
        for cid, user, typ, publen in rks:
            assert made[cid] == ("example.com", user.encode())
            assert typ == -7 and publen == 64
        long_rp = ACCOUNTS[3][0]
        assert [u for _, u, _, _ in lib.rks(long_rp, pin)] == ["carol"]
        lib.delete(rks[0][0], pin)
        assert lib.metadata(pin) == (3, 9)
        assert len(lib.rks("example.com", pin)) == 1
        with pytest.raises(RuntimeError) as e:
            lib.delete(rks[0][0], pin)
        assert "FIDO_ERR_NO_CREDENTIALS" in str(e.value)
        with pytest.raises(RuntimeError) as e:
            lib.metadata(b"9999")
        assert "FIDO_ERR_PIN_INVALID" in str(e.value)
    finally:
        lib.close()


@pytest.mark.skipif(LIBFIDO2 is None, reason="libfido2 not installed")
def test_libfido2_lists_non_ascii_rp(sim):
    """A long non-ASCII RP ID used to be cut inside a character, which
    made the RP listing fail for every RP (review finding)."""
    rp = "é" * 20
    ctap, tok, made = setup_creds(sim, [("good.example", b"g"), (rp, b"u")])
    cm = CredentialManagement(ctap, PP, tok)
    assert sorted(r[3]["id"] for r in cm.enumerate_rps()) == \
        sorted(["good.example", "…" + "é" * 14])
    lib = Fido2Lib(sim)
    try:
        pin = PIN.encode()
        assert sorted(lib.rps(pin)) == sorted(
            [("good.example", h("good.example")),
             ("…" + "é" * 14, h(rp))])
        assert [u for _, u, _, _ in lib.rks("good.example", pin)] == ["g"]
        # libfido2 looks credentials up by the RP ID string; the full one
        # works, the shortened one shown in the listing does not
        assert [u for _, u, _, _ in lib.rks(rp, pin)] == ["u"]
    finally:
        lib.close()


def test_u2f_honours_kinds_and_revocation(sim):
    """U2F authenticate (check-only) takes plain credentials and live
    passkeys up to credProtect 2; never credProtect 3, nor a deleted or
    replaced passkey."""
    from fido2.ctap1 import ApduError, Ctap1
    dev = sim.device()
    ctap, u = Ctap2(dev), Ctap1(dev)
    ClientPin(ctap, PP).set_pin(PIN)
    tok = lambda: ClientPin(ctap, PP).get_pin_token(PIN)    # one per request
    app = h("u2f.example")

    def make(rk, prot, user):
        cdh = rand()
        ext = {"credProtect": prot} if prot else None
        att = ctap.make_credential(cdh, {"id": "u2f.example"},
                                   {"id": user}, [ES256], extensions=ext,
                                   options={"rk": rk} if rk else None,
                                   pin_uv_param=pin_auth(tok, cdh),
                                   pin_uv_protocol=PP.VERSION)
        return bytes(att.auth_data.credential_data.credential_id)

    def u2f_status(kh):
        try:
            u.authenticate(rand(), app, kh, check_only=True)
        except ApduError as e:
            return e.code
        raise AssertionError("check-only authenticate succeeded")

    plain = make(False, None, b"p")
    plain2 = make(False, 2, b"q")
    uv = make(False, 3, b"r")
    rk1 = make(True, 1, b"s")
    rk2 = make(True, 2, b"t")
    rk3 = make(True, 3, b"v")
    for kh, want in ((plain, 0x6985), (plain2, 0x6985), (rk1, 0x6985),
                     (rk2, 0x6985), (uv, 0x6A80), (rk3, 0x6A80)):
        assert u2f_status(kh) == want, kh.hex()
    cm = CredentialManagement(ctap, PP, ClientPin(ctap, PP).get_pin_token(
        PIN, ClientPin.PERMISSION.CREDENTIAL_MGMT))
    cm.delete_cred(cred_desc(rk1))
    make(True, 1, b"t")                         # replaces rk2
    assert u2f_status(rk1) == 0x6A80
    assert u2f_status(rk2) == 0x6A80


def test_first_pin_waits_for_touch(tmp_path):
    """Setting the first PIN waits for a touch with "user presence
    needed" keepalives; python-fido2 waits through them.  Without a touch
    it ends with USER_ACTION_TIMEOUT (30 s, here at 100x speed)."""
    s = HidSim(str(tmp_path), time_scale=100)
    try:
        s.touch_never()
        ctap = Ctap2(s.device())
        with pytest.raises(CtapError) as e:
            ClientPin(ctap, PP).set_pin(PIN)
        assert e.value.code == USER_ACTION_TIMEOUT
        assert not ctap.get_info().options["clientPin"]
        s.touch_after(5)
        k0 = len(s.keepalives())
        ClientPin(ctap, PP).set_pin(PIN)
        assert [st for _, st in s.keepalives()[k0:]].count(2) >= 5
        assert ctap.get_info().options["clientPin"]
        # changing it needs no touch
        s.touch_never()
        ClientPin(ctap, PP).change_pin(PIN, "5678")
    finally:
        s.stop()
