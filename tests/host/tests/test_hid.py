# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 David Piegdon <dgit@piegdon.de>
# Part of tomu-fido2, a FIDO2 / U2F firmware for the Tomu.
"""HID level: the real u2f-hid.c transport loop + U2F + CTAP2, driven by
python-fido2 (CtapHidDevice / Ctap2 / ClientPin / Fido2Client / Ctap1)."""
import hashlib
import os
import struct
import threading
import time

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from fido2 import cbor
from fido2.client import Fido2Client, UserInteraction
from fido2.ctap import CtapError
from fido2.ctap1 import ApduError, Ctap1
from fido2.ctap2 import Ctap2
from fido2.ctap2.pin import ClientPin
from fido2.hid import CAPABILITY, CTAPHID
from fido2.webauthn import (AuthenticatorData,
                            PublicKeyCredentialCreationOptions,
                            PublicKeyCredentialRequestOptions)

from hidlink import HIDSIM, HidSim
from util import *

# The firmware version the simulator was built with (version.mk).
import re
VERSION = tuple(int(x) for x in re.search(
    r"MAJOR = (\d).*MINOR = (\d).*BUILD = (\d)",
    open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..",
                      "..", "version.mk")).read(), re.S).groups())

pytestmark = pytest.mark.skipif(
    not os.path.exists(HIDSIM),
    reason="build/hidsim not built (u2f-hid.c without CTAPHID_CBOR?)")

ORIGIN = "https://example.com"
RP = "example.com"
CBOR_CMD = 0x90
ERR_CMD = 0xBF
KA_CMD = 0xBB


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


# ---------------------------------------------------------------------------
# Raw CTAPHID framing

def frames_for(cid, cmd, payload):
    out = []
    first = struct.pack(">IBH", cid, cmd, len(payload)) + payload[:57]
    out.append(first.ljust(64, b"\0"))
    rest, seq = payload[57:], 0
    while rest:
        out.append((struct.pack(">IB", cid, seq) + rest[:59]).ljust(64, b"\0"))
        rest, seq = rest[59:], seq + 1
    return out


class Raw:
    def __init__(self, sim):
        self.sim = sim
        self.cid = self.init(0xFFFFFFFF)

    def send(self, cid, cmd, payload=b""):
        for f in frames_for(cid, cmd, payload):
            self.sim.write_frame(f)

    def recv(self, cid=None, skip_ka=True, timeout=30):
        """(cid, cmd, payload) of the next message (keepalives skipped)."""
        while True:
            f = self.sim.read_frame(timeout)
            c, cmd, n = struct.unpack(">IBH", f[:7])
            if cid is not None and c != cid:
                raise AssertionError("unexpected cid %#x cmd %#x" % (c, cmd))
            if cmd == KA_CMD and skip_ka:
                assert n == 1 and f[7] in (1, 2)
                continue
            data = f[7:7 + n]
            seq = 0
            while len(data) < n:
                g = self.sim.read_frame(timeout)
                gc, gs = struct.unpack(">IB", g[:5])
                assert gc == c and gs == seq, (gc, gs)
                data += g[5:5 + n - len(data)]
                seq += 1
            return c, cmd, data

    def init(self, cid):
        nonce = os.urandom(8)
        self.send(cid, 0x86, nonce)
        c, cmd, data = self.recv(cid)
        assert cmd == 0x86 and data[:8] == nonce
        return struct.unpack(">I", data[8:12])[0]

    def call(self, cmd, payload=b"", cid=None):
        cid = cid or self.cid
        self.send(cid, cmd, payload)
        return self.recv(cid)


# ---------------------------------------------------------------------------
# Transport basics

def test_init_and_capabilities(sim):
    dev = sim.device()
    assert dev.version == 2
    assert dev.device_version == VERSION        # version.mk
    assert dev.capabilities & CAPABILITY.CBOR
    assert dev.capabilities & CAPABILITY.WINK
    # U2F (CTAPHID_MSG) is implemented, so NMSG must be clear
    assert not dev.capabilities & CAPABILITY.NMSG
    dev2 = sim.device()
    assert dev2._channel_id != dev._channel_id
    assert dev._channel_id not in (0, 0xFFFFFFFF)
    dev.wink()
    info = Ctap2(dev).get_info()    # strict canonical CBOR parsing
    assert "FIDO_2_0" in info.versions and "U2F_V2" in info.versions
    assert info.extensions == ["credProtect", "hmac-secret"]
    # pinUvAuthToken: getPinUvAuthTokenUsingPinWithPermissions (CTAP 2.1)
    assert info.options == {"rk": True, "up": True, "clientPin": False,
                            "pinUvAuthToken": True, "credMgmt": True,
                            "makeCredUvNotRqd": True,
                            "credentialMgmtPreview": True}
    assert "FIDO_2_1_PRE" in info.versions and "FIDO_2_1" in info.versions
    assert info.max_msg_size == 1024 and info.pin_uv_protocols == [2, 1]


def test_ping_large(sim):
    dev = sim.device()
    for n in (0, 1, 57, 58, 116, 117, 1000, 1025):
        m = os.urandom(n)
        assert dev.ping(m) == m
    with pytest.raises(CtapError) as e:
        dev.ping(os.urandom(1026))
    assert e.value.code == CtapError.ERR.INVALID_LENGTH
    assert dev.ping(b"still alive") == b"still alive"


def test_transport_errors(sim):
    r = Raw(sim)
    # cid 0, broadcast non-INIT
    r.send(0, 0x81, b"x")
    assert r.recv(0)[1:] == (ERR_CMD, bytes([0x0B]))
    r.send(0xFFFFFFFF, 0x81, b"x")
    assert r.recv(0xFFFFFFFF)[1:] == (ERR_CMD, bytes([0x0B]))
    # unknown / unsupported commands
    for cmd in (0x84, 0x85, 0xC0, 0x92):
        assert r.call(cmd, b"ab")[1:] == (ERR_CMD, bytes([0x01])), hex(cmd)
    # wrong continuation sequence
    fr = frames_for(r.cid, 0x81, os.urandom(200))
    sim.write_frame(fr[0])
    sim.write_frame(fr[2])
    assert r.recv(r.cid)[1:] == (ERR_CMD, bytes([0x04]))
    # INIT with a wrong length
    r.send(r.cid, 0x86, b"1234567")
    assert r.recv(r.cid)[1:] == (ERR_CMD, bytes([0x03]))
    # Empty CBOR message
    assert r.call(CBOR_CMD, b"")[1:] == (CBOR_CMD, bytes([INVALID_LENGTH]))
    # Device still fine
    assert r.call(0x81, b"ok")[1:] == (0x81, b"ok")


def test_message_timeout(fastsim):
    """A message whose continuation never comes: ERR_MSG_TIMEOUT."""
    r = Raw(fastsim)
    fr = frames_for(r.cid, 0x81, os.urandom(100))
    fastsim.write_frame(fr[0])
    assert r.recv(r.cid)[1:] == (ERR_CMD, bytes([0x05]))
    assert r.call(0x81, b"x")[1:] == (0x81, b"x")


def test_busy_channel_and_init_during_touch_wait(sim):
    sim.touch_never()
    r = Raw(sim)
    other = r.init(0xFFFFFFFF)
    r.send(r.cid, CBOR_CMD, bytes([MC]) + cbor.encode(mc_params()))
    # first "processing", then the device asks for a touch
    c, cmd, d = r.recv(r.cid, skip_ka=False)
    assert cmd == KA_CMD and d == b"\x01"
    c, cmd, d = r.recv(r.cid, skip_ka=False)
    assert cmd == KA_CMD and d == b"\x02"
    # another channel: busy; a new channel can still be allocated
    r.send(other, 0x81, b"hello")
    while True:
        c, cmd, d = r.recv(skip_ka=False)
        if cmd != KA_CMD:
            break
    assert (c, cmd, d) == (other, ERR_CMD, b"\x06")
    nonce = os.urandom(8)
    r.send(0xFFFFFFFF, 0x86, nonce)
    while True:
        c, cmd, d = r.recv(skip_ka=False)
        if cmd != KA_CMD:
            break
    assert c == 0xFFFFFFFF and cmd == 0x86 and d[:8] == nonce
    # same channel, other command: busy
    r.send(r.cid, 0x81, b"x")
    while True:
        c, cmd, d = r.recv(skip_ka=False)
        if cmd != KA_CMD:
            break
    assert (c, cmd, d) == (r.cid, ERR_CMD, b"\x06")
    # now touch: the original request completes
    sim.touch_always()
    c, cmd, d = r.recv(r.cid)
    assert cmd == CBOR_CMD and d[0] == OK
    assert cbor.decode(d[1:])[1] == "packed"


def test_init_resync_aborts_request(sim):
    sim.touch_never()
    r = Raw(sim)
    r.send(r.cid, CBOR_CMD, bytes([MC]) + cbor.encode(mc_params(rk=True)))
    c, cmd, d = r.recv(r.cid, skip_ka=False)
    assert cmd == KA_CMD
    nonce = os.urandom(8)
    r.send(r.cid, 0x86, nonce)
    while True:
        c, cmd, d = r.recv(r.cid, skip_ka=False)
        if cmd != KA_CMD:
            break
    assert cmd == 0x86 and d[:8] == nonce
    # No CBOR answer follows, and nothing was stored
    sim.touch_always()
    assert r.call(0x81, b"p")[1:] == (0x81, b"p")
    c, cmd, d = r.call(CBOR_CMD, bytes([GA]) + cbor.encode(ga_params()))
    assert d == bytes([NO_CREDENTIALS])


# ---------------------------------------------------------------------------
# Keepalive / cancel / timeout

def test_keepalive_while_waiting(sim):
    sim.touch_after(5)
    dev = sim.device()
    seen = []
    p = mc_params()
    t0 = time.time()
    resp = dev.call(CTAPHID.CBOR, bytes([MC]) + cbor.encode(p),
                    on_keepalive=seen.append)
    assert resp[0] == OK
    check_mc(cbor.decode(resp[1:]), RP, p[1])
    kas = [s for c, s in sim.keepalives() if c == dev._channel_id]
    # one "processing" (1) when the request is taken up, then "user
    # presence needed" (2) until the touch, then "processing" again
    # while the public key and the signature are computed
    n2 = kas.count(2)
    assert n2 >= 5 and kas[0] == 1 and set(kas[1:1 + n2]) == {2}
    assert len(kas) > 1 + n2 and set(kas[1 + n2:]) == {1}
    assert seen == [1, 2, 1]
    # ~100 ms per keepalive in real time while waiting for the touch
    times = [t for t, f in sim.log if f[4] == KA_CMD][:1 + n2]
    gaps = [b - a for a, b in zip(times, times[1:])]
    assert min(gaps) > 0.05 and max(gaps) < 0.5, gaps
    assert time.time() - t0 >= 0.4


def test_keepalive_during_slow_operations(sim):
    """The device is never silent for long while it computes: Firefox
    gives up after 2 s of silence, and on the real CPU the key exchange
    for the PIN alone (a multiplication of a point other than the
    generator) takes longer than that.  The elliptic curve code reports
    progress every few steps and the transport sends a keepalive each
    time: 4 per multiplication of the generator (public key, signature;
    for both curves), 22 per key exchange."""
    dev = sim.device()
    ctap = Ctap2(dev)

    def processing(start):
        return [s for c, s in sim.keepalives()[start:]
                if c == dev._channel_id].count(1)

    # getKeyAgreement: request taken up + one public key
    k0 = len(sim.keepalives())
    ClientPin(ctap, PP)._get_shared_secret()
    assert processing(k0) == 1 + 4

    # resident credential: public key and signature
    k0 = len(sim.keepalives())
    ctap.make_credential(rand(), CREDE_RP, CREDE_USER, [ES256],
                         options={"rk": True})
    assert processing(k0) == 1 + 4 + 4

    # assertion with hmac-secret: getInfo, getKeyAgreement as above,
    # then the key exchange and the signature
    k0 = len(sim.keepalives())
    crede_ga(dev, rand())
    assert processing(k0) == 1 + (1 + 4) + (1 + 22 + 4)

    # EdDSA: the same for makeCredential (the public key is passed on to
    # the signature); an assertion computes the public key again (it is
    # hashed into the signature and not stored): two multiplications
    k0 = len(sim.keepalives())
    att = ctap.make_credential(rand(), CREDE_RP, {"id": b"ed"}, [EDDSA],
                               extensions={"hmac-secret": True},
                               options={"rk": True})
    assert att.att_stmt["alg"] == -8
    assert processing(k0) == 1 + 4 + 4
    cid = att.auth_data.credential_data.credential_id
    k0 = len(sim.keepalives())
    ctap.get_assertion("crede:", rand(), allow_list=[
        {"type": "public-key", "id": cid}])
    assert processing(k0) == 1 + 4 + 4
    # with hmac-secret: getKeyAgreement, then key exchange and signature
    k0 = len(sim.keepalives())
    ka, secret = ClientPin(ctap, PP)._get_shared_secret()
    enc = PP.encrypt(secret, rand())
    ctap.get_assertion("crede:", rand(), allow_list=[
        {"type": "public-key", "id": cid}], extensions={"hmac-secret": {
            1: ka, 2: enc, 3: PP.authenticate(secret, enc)}})
    assert processing(k0) == (1 + 4) + (1 + 22 + 4 + 4)

    # U2F has no keepalives
    k0 = len(sim.keepalives())
    for _ in range(50):                 # a U2F host polls
        try:
            Ctap1(dev).register(rand(), rand())
            break
        except ApduError:
            time.sleep(0.05)
    else:
        assert False, "U2F registration never succeeded"
    assert len(sim.keepalives()) == k0


def test_cancel_via_fido2(sim):
    sim.touch_never()
    dev = sim.device()
    ev = threading.Event()
    resp = dev.call(CTAPHID.CBOR,
                    bytes([MC]) + cbor.encode(mc_params(rk=True)),
                    event=ev, on_keepalive=lambda s: ev.set())
    assert resp == bytes([KEEPALIVE_CANCEL])
    sim.touch_always()
    ctap = Ctap2(dev)
    with pytest.raises(CtapError) as e:
        ctap.get_assertion(RP, rand())
    assert e.value.code == NO_CREDENTIALS, "cancelled MC stored nothing"


def test_cancel_raw_and_stray_cancel(sim):
    sim.touch_never()
    r = Raw(sim)
    # CANCEL when nothing is pending: no answer at all
    r.send(r.cid, 0x91)
    assert r.call(0x81, b"q")[1:] == (0x81, b"q")
    r.send(r.cid, CBOR_CMD, bytes([GA]) + cbor.encode(
        ga_params(allow=[rand(64)])))
    # no credential: answered right away, no touch needed
    assert r.recv(r.cid)[2] == bytes([NO_CREDENTIALS])
    r.send(r.cid, CBOR_CMD, bytes([MC]) + cbor.encode(mc_params()))
    assert r.recv(r.cid, skip_ka=False)[1] == KA_CMD
    # CANCEL from another channel is ignored
    other = r.init(0xFFFFFFFF)
    r.send(other, 0x91)
    r.send(r.cid, 0x91)
    while True:
        c, cmd, d = r.recv(skip_ka=False)
        if cmd != KA_CMD:
            break
    assert (c, cmd, d) == (r.cid, CBOR_CMD, bytes([KEEPALIVE_CANCEL]))


def test_touch_timeout(fastsim):
    fastsim.touch_never()
    dev = fastsim.device()
    t0 = time.time()
    with pytest.raises(CtapError) as e:
        Ctap2(dev).make_credential(rand(), {"id": RP}, {"id": b"u"}, [ES256])
    assert e.value.code == OPERATION_DENIED     # CTAP 2.1, 6.1.2 step 14
    n = len([1 for c, s in fastsim.keepalives() if c == dev._channel_id])
    assert 290 <= n <= 310, n          # 300 polls of 100 ms = 30 s
    assert time.time() - t0 < 20


def test_touch_before_request_does_not_count(sim):
    sim.touch_never()
    sim.ctl("p")            # pressed before the request
    dev = sim.device()
    ev = threading.Event()
    resp = dev.call(CTAPHID.CBOR, bytes([MC]) + cbor.encode(mc_params()),
                    event=ev, on_keepalive=lambda s: ev.set())
    assert resp == bytes([KEEPALIVE_CANCEL])


def test_reset_over_hid(sim):
    ctap = Ctap2(sim.device())
    ctap.make_credential(rand(), {"id": RP}, {"id": b"u"}, [ES256],
                         options={"rk": True})
    sim.reset_allowed(0)
    with pytest.raises(CtapError) as e:
        ctap.reset()
    assert e.value.code == NOT_ALLOWED
    assert ctap.get_assertion(RP, rand())
    sim.reset_allowed(1)
    ctap.reset()
    with pytest.raises(CtapError) as e:
        ctap.get_assertion(RP, rand())
    assert e.value.code == NO_CREDENTIALS


# ---------------------------------------------------------------------------
# Big messages

def big_mc(total_cbor_len):
    """A valid makeCredential whose CBOR is exactly TOTAL_CBOR_LEN bytes,
    padded with an excludeList of foreign IDs and an unknown key."""
    p = mc_params(exclude=[rand(64) for _ in range(6)])
    base = len(cbor.encode(p))
    p[0x20] = b""
    pad = total_cbor_len - base - 2          # key 0x18 0x20 (2 bytes)
    assert pad > 30
    # bstr head size depends on the length
    for hl in (1, 2, 3):
        n = pad - hl
        if (n < 24 and hl == 1) or (24 <= n < 256 and hl == 2) or \
                (256 <= n and hl == 3):
            p[0x20] = b"\0" * n
            break
    enc = cbor.encode(p)
    assert len(enc) == total_cbor_len, (len(enc), total_cbor_len)
    return p, enc


def test_many_continuation_frames(sim):
    dev = sim.device()
    excl = [rand(64) for _ in range(9)]
    p = mc_params()
    resp = dev.call(CTAPHID.CBOR, bytes([MC]) + cbor.encode(p))
    c1, _, _ = check_mc(cbor.decode(resp[1:]), RP, p[1])
    p = mc_params(exclude=excl + [c1])
    req = bytes([MC]) + cbor.encode(p)
    assert 900 < len(req) <= 1025       # 16+ continuation frames
    assert dev.call(CTAPHID.CBOR, req) == bytes([CREDENTIAL_EXCLUDED])
    p = mc_params(exclude=excl)
    resp = dev.call(CTAPHID.CBOR, bytes([MC]) + cbor.encode(p))
    check_mc(cbor.decode(resp[1:]), RP, p[1])


def test_1024_byte_cbor_boundary(sim):
    dev = sim.device()
    p, enc = big_mc(1024)
    resp = dev.call(CTAPHID.CBOR, bytes([MC]) + enc)
    assert resp[0] == OK
    check_mc(cbor.decode(resp[1:]), RP, p[1])
    p, enc = big_mc(1025)
    with pytest.raises(CtapError) as e:
        dev.call(CTAPHID.CBOR, bytes([MC]) + enc)
    assert e.value.code == CtapError.ERR.INVALID_LENGTH
    assert Ctap2(dev).get_info()


# ---------------------------------------------------------------------------
# Fido2Client

class Pin(UserInteraction):
    def __init__(self, pin):
        self.pin = pin
        self.asked = 0

    def request_pin(self, permissions, rp_id):
        self.asked += 1
        return self.pin


def client(sim, pin=None):
    ui = Pin(pin) if pin else UserInteraction()
    verify = lambda rp_id, origin: rp_id == RP
    try:                                # python-fido2 2.x
        from fido2.client import DefaultClientDataCollector
        return Fido2Client(
            sim.device(),
            client_data_collector=DefaultClientDataCollector(ORIGIN,
                                                             verify=verify),
            user_interaction=ui), ui
    except ImportError:                 # python-fido2 1.x
        return Fido2Client(sim.device(), ORIGIN, verify=verify,
                           user_interaction=ui), ui


def create_opts(uv="discouraged", rk="discouraged", exclude=None, user=b"uid",
                algs=(-8, -7)):
    return PublicKeyCredentialCreationOptions.from_dict({
        "rp": {"id": RP, "name": "Example"},
        "user": {"id": user, "name": "alice", "displayName": "Alice"},
        "challenge": rand(),
        "pubKeyCredParams": [{"type": "public-key", "alg": a} for a in algs],
        "authenticatorSelection": {"userVerification": uv,
                                   "residentKey": rk},
        "excludeCredentials": exclude or [],
    })


def verify_client_reg(res, alg=-8):
    """The credential's algorithm is ALG: the first one of create_opts ()
    that the key supports."""
    att = res.attestation_object
    cd = res.client_data
    assert att.fmt == "packed"
    assert att.att_stmt["alg"] == alg
    adb = bytes(att.auth_data)
    pub = cose_pub(dict(att.auth_data.credential_data.public_key), alg)
    verify_sig(pub, adb + cd.hash, att.att_stmt["sig"])
    from fido2.attestation import PackedAttestation
    PackedAttestation().verify(att.att_stmt, att.auth_data, cd.hash)
    return att.auth_data, pub


def verify_client_assertion(r, pub):
    verify_sig(pub, bytes(r.authenticator_data) + r.client_data.hash,
               r.signature)
    return r.authenticator_data


@pytest.mark.parametrize("algs", [(-8, -7), (-7, -8)])
def test_fido2_client_no_pin(sim, algs):
    c, _ = client(sim)
    res = c.make_credential(create_opts(algs=algs))
    ad, pub = verify_client_reg(res, algs[0])
    assert ad.flags == UP | AT
    cid = ad.credential_data.credential_id
    sel = c.get_assertion(PublicKeyCredentialRequestOptions.from_dict({
        "challenge": rand(), "rpId": RP,
        "allowCredentials": [{"type": "public-key", "id": cid}],
        "userVerification": "discouraged"}))
    r = sel.get_response(0)
    ad2 = verify_client_assertion(r, pub)
    assert ad2.flags == UP and ad2.counter > 0
    # Discoverable
    res = c.make_credential(create_opts(rk="required", user=b"disc",
                                        algs=algs))
    ad, pub = verify_client_reg(res, algs[0])
    sel = c.get_assertion({"challenge": rand(), "rpId": RP})
    r = sel.get_response(0)
    verify_client_assertion(r, pub)
    assert r.user_handle == b"disc"
    # excludeCredentials hit
    from fido2.client import ClientError
    with pytest.raises(ClientError) as e:
        c.make_credential(create_opts(exclude=[
            {"type": "public-key", "id": ad.credential_data.credential_id}]))
    assert e.value.code == ClientError.ERR.DEVICE_INELIGIBLE


def test_fido2_client_with_pin(sim):
    ClientPin(Ctap2(sim.device())).set_pin("1234")
    c, ui = client(sim, "1234")
    assert c.info.options["clientPin"] is True
    res = c.make_credential(create_opts(uv="preferred", rk="required",
                                        user=b"pinned"))
    ad, pub = verify_client_reg(res)
    assert ad.flags == UP | UV | AT
    assert ui.asked >= 1
    sel = c.get_assertion({"challenge": rand(), "rpId": RP,
                           "userVerification": "required"})
    r = sel.get_response(0)
    ad2 = verify_client_assertion(r, pub)
    assert ad2.flags == UP | UV
    assert r.user_handle == b"pinned"
    assert sel.get_assertions()[0].user == {
        "id": b"pinned", "name": "alice", "displayName": "Alice"}
    # makeCredUvNotRqd: "discouraged" makes a non-discoverable credential
    # without asking for the PIN, and without UV
    asked = ui.asked
    res = c.make_credential(create_opts(uv="discouraged", algs=(-7,)))
    ad, pub = verify_client_reg(res, -7)
    assert ad.flags == UP | AT and ui.asked == asked
    cid = ad.credential_data.credential_id
    for uv, flags in (("discouraged", UP), ("required", UP | UV)):
        sel = c.get_assertion(PublicKeyCredentialRequestOptions.from_dict({
            "challenge": rand(), "rpId": RP, "userVerification": uv,
            "allowCredentials": [{"type": "public-key", "id": cid}]}))
        assert verify_client_assertion(sel.get_response(0), pub).flags == \
            flags
    # a discoverable one still with the PIN
    asked = ui.asked
    res = c.make_credential(create_opts(uv="discouraged", rk="required",
                                        user=b"disc", algs=(-7,)))
    ad, pub = verify_client_reg(res, -7)
    assert ad.flags == UP | UV | AT and ui.asked == asked + 1
    # Wrong PIN through the client: PIN_INVALID surfaces, retries drop
    c2, _ = client(sim, "9999")
    from fido2.client import ClientError
    with pytest.raises(ClientError):
        c2.make_credential(create_opts(uv="required"))
    assert ClientPin(Ctap2(sim.device())).get_pin_retries()[0] == 7


# ---------------------------------------------------------------------------
# U2F (CTAP1) and interop with CTAP2

def attestation_pub():
    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(here, "..", "..", "..", "tools", "cert", "attestation.der"),
              "rb") as f:
        return x509.load_der_x509_certificate(f.read()).public_key()


def u2f_pub(reg):
    return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(),
                                                        reg.public_key)


def poll(fn, *a, **kw):
    """U2F hosts poll: the first request is refused and arms the touch."""
    with pytest.raises(ApduError) as e:
        fn(*a, **kw)
    assert e.value.code == 0x6985
    return fn(*a, **kw)


def test_u2f_register_authenticate(sim):
    u = Ctap1(sim.device())
    assert u.get_version() == "U2F_V2"
    chal, app = rand(), h(RP)
    reg = poll(u.register, chal, app)
    reg.verify(app, chal)               # fido2's check against the cert
    assert reg.certificate == open(os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", "tools", "cert",
        "attestation.der"), "rb").read()
    msg = b"\0" + app + chal + reg.key_handle + reg.public_key
    attestation_pub().verify(reg.signature, msg, ec.ECDSA(hashes.SHA256()))
    pub = u2f_pub(reg)
    last = -1
    for _ in range(3):
        chal = rand()
        s = poll(u.authenticate, chal, app, reg.key_handle)
        assert s.user_presence & 1
        assert s.counter > last
        last = s.counter
        verify_sig(pub, app + bytes([s.user_presence]) +
                   struct.pack(">I", s.counter) + chal, s.signature)
    with pytest.raises(ApduError) as e:
        u.authenticate(rand(), app, reg.key_handle, check_only=True)
    assert e.value.code == 0x6985
    with pytest.raises(ApduError) as e:
        u.authenticate(rand(), h("other"), reg.key_handle)
    assert e.value.code == 0x6A80
    bad = bytearray(reg.key_handle)
    bad[5] ^= 1
    with pytest.raises(ApduError) as e:
        u.authenticate(rand(), app, bytes(bad))
    assert e.value.code == 0x6A80
    sim.touch_never()
    with pytest.raises(ApduError) as e:
        u.register(rand(), app)
    assert e.value.code == 0x6985
    with pytest.raises(ApduError) as e:
        u.authenticate(rand(), app, reg.key_handle)
    assert e.value.code == 0x6985


def test_u2f_bad_apdus(sim):
    r = Raw(sim)
    for apdu, sw in ((b"", b"\x67\x00"), (b"\x00\x01", b"\x67\x00"),
                     (b"\x80\x03\x00\x00\x00\x00\x00", b"\x6e\x00"),
                     (b"\x00\x09\x00\x00\x00\x00\x00", b"\x6d\x00"),
                     (b"\x00\x01\x00\x00\x00\x00\x40" + b"\0" * 10,
                      b"\x67\x00"),
                     (b"\x00\x02\x03\x00\x00\x00\x41" + b"\0" * 65,
                      None),
                     (b"\x00\x02\x03\x00\x00\x00\x81" + b"\0" * 64 +
                      b"\xff" + b"\0" * 64, b"\x67\x00"),
                     (b"\x00\x03\x00\x00\x00\x00\x01\x00", b"\x67\x00"),
                     (b"\x00\x02\x03\x00\xff\xff\xff" + b"\0" * 100,
                      b"\x67\x00")):
        c, cmd, d = r.call(0x83, apdu)
        assert cmd == 0x83 and len(d) >= 2
        if sw:
            assert d == sw, (apdu.hex(), d.hex())
        else:
            assert d[-2:] != b"\x90\x00"


def test_u2f_refuses_eddsa_credentials(sim):
    """U2F is P-256 only: an EdDSA credential ID is answered like an
    unknown key handle, also by a check-only request; an ES256 one made
    the same way works."""
    dev = sim.device()
    u, ctap = Ctap1(dev), Ctap2(dev)
    app = h(RP)
    ids = {}
    for alg, params in ((-8, [EDDSA]), (-7, [ES256])):
        att = ctap.make_credential(rand(), {"id": RP}, {"id": b"u%d" % -alg},
                                   params)
        assert att.att_stmt["alg"] == alg
        ids[alg] = att.auth_data.credential_data.credential_id
    for kh in (ids[-8], rand(64)):
        for check_only in (True, False):
            with pytest.raises(ApduError) as e:
                u.authenticate(rand(), app, kh, check_only=check_only)
            assert e.value.code == 0x6A80, hex(e.value.code)
    # the ES256 one is known (check-only: "conditions not satisfied")
    with pytest.raises(ApduError) as e:
        u.authenticate(rand(), app, ids[-7], check_only=True)
    assert e.value.code == 0x6985
    poll(u.authenticate, rand(), app, ids[-7])
    # and the EdDSA one still works over CTAP2
    a = ctap.get_assertion(RP, rand(), allow_list=[
        {"type": "public-key", "id": ids[-8]}])
    assert len(a.signature) == 64


def test_u2f_key_handle_in_ctap2_and_back(sim):
    dev = sim.device()
    u, ctap = Ctap1(dev), Ctap2(dev)
    app = h(RP)
    reg = poll(u.register, rand(), app)
    pub = u2f_pub(reg)
    cdh = rand()
    a = ctap.get_assertion(RP, cdh, allow_list=[
        {"type": "public-key", "id": reg.key_handle}])
    assert a.credential["id"] == reg.key_handle
    verify_sig(pub, bytes(a.auth_data) + cdh, a.signature)
    c1 = a.auth_data.counter
    # CTAP2 credential through U2F authenticate
    cdh = rand()
    att = ctap.make_credential(cdh, {"id": RP}, {"id": b"u"}, [ES256])
    cred = att.auth_data.credential_data
    cpub = cose_pub(dict(cred.public_key))
    chal = rand()
    s = poll(u.authenticate, chal, app, cred.credential_id)
    verify_sig(cpub, app + bytes([s.user_presence]) +
               struct.pack(">I", s.counter) + chal, s.signature)
    assert s.counter > c1, "one shared, increasing counter"
    # U2F handle for another app id is not a credential for this RP
    reg2 = poll(u.register, rand(), h("other.example"))
    with pytest.raises(CtapError) as e:
        ctap.get_assertion(RP, rand(), allow_list=[
            {"type": "public-key", "id": reg2.key_handle}])
    assert e.value.code == NO_CREDENTIALS
    # excludeList with a U2F handle
    with pytest.raises(CtapError) as e:
        ctap.make_credential(rand(), {"id": RP}, {"id": b"v"}, [ES256],
                             exclude_list=[{"type": "public-key",
                                            "id": reg.key_handle}])
    assert e.value.code == CREDENTIAL_EXCLUDED


# ---------------------------------------------------------------------------
# The "crede" scenario over HID

CREDE_RP = {"id": "crede:", "name": "crede"}
CREDE_USER = {"id": b"crede", "name": "crede", "displayName": "crede"}


def crede_mc(dev):
    ctap = Ctap2(dev)
    assert "hmac-secret" in ctap.get_info().extensions
    ClientPin(ctap, PP)._get_shared_secret()      # getKeyAgreement
    cdh = rand()
    att = ctap.make_credential(cdh, CREDE_RP, CREDE_USER, [ES256, EDDSA],
                               extensions={"hmac-secret": True},
                               options={"rk": True})
    ad = att.auth_data
    assert ad.flags == UP | AT | ED
    assert ad.extensions == {"hmac-secret": True}
    from fido2.attestation import PackedAttestation
    PackedAttestation().verify(att.att_stmt, ad, cdh)
    return ad.credential_data


def crede_ga(dev, salt):
    ctap = Ctap2(dev)
    ka, secret = ClientPin(ctap, PP)._get_shared_secret()
    enc = PP.encrypt(secret, salt)
    ext = {"hmac-secret": {1: ka, 2: enc, 3: PP.authenticate(secret, enc),
                           4: 1}}
    cdh = rand()
    a = ctap.get_assertion("crede:", cdh, extensions=ext)
    return a, cdh, secret


def test_crede_hid(sim):
    with pytest.raises(CtapError) as e:
        crede_ga(sim.device(), rand())
    assert e.value.code == NO_CREDENTIALS
    cred = crede_mc(sim.device())
    salt = rand()
    outs = []
    for i in range(4):
        a, cdh, secret = crede_ga(sim.device(), salt)
        assert a.credential["id"] == cred.credential_id
        assert a.auth_data.flags == UP | ED
        assert a.number_of_credentials is None
        a.verify(cdh, cred.public_key)
        out = a.auth_data.extensions["hmac-secret"]
        assert len(out) == 32
        outs.append(PP.decrypt(secret, out))
        if i == 1:
            sim.restart()
            sim.touch_always()
    assert len(set(outs)) == 1
    cred2 = crede_mc(sim.device())
    assert cred2.credential_id != cred.credential_id
    a, cdh, secret = crede_ga(sim.device(), salt)
    assert a.credential["id"] == cred2.credential_id
    assert a.number_of_credentials is None
    a.verify(cdh, cred2.public_key)
    assert len(a.auth_data.extensions["hmac-secret"]) == 32


def test_fido2_client_prf_hmac_secret(sim):
    """WebAuthn PRF via Fido2Client = hmac-secret through real client code."""
    c, _ = client(sim)
    opts = create_opts(rk="required", user=b"prf")
    opts = PublicKeyCredentialCreationOptions.from_dict(
        dict(opts, extensions={"prf": {}}))
    res = c.make_credential(opts)
    ad, pub = verify_client_reg(res)
    assert ad.flags == UP | AT | ED
    assert ad.extensions == {"hmac-secret": True}
    assert res.extension_results["prf"]["enabled"] is True
    cid = ad.credential_data.credential_id

    def prf(first, second=None, allow=True):
        ev = {"first": first}
        if second:
            ev["second"] = second
        o = {"challenge": rand(), "rpId": RP, "extensions": {"prf": {
            "eval": ev}}}
        if allow:
            o["allowCredentials"] = [{"type": "public-key", "id": cid}]
        r = c.get_assertion(o).get_response(0)
        verify_client_assertion(r, pub)
        assert r.authenticator_data.flags == UP | ED
        res = r.extension_results["prf"]["results"]
        from fido2.utils import websafe_decode

        def raw(v):
            return websafe_decode(v) if isinstance(v, str) else v
        sec = res.get("second")
        return raw(res["first"]), raw(sec) if sec else None

    a1, _ = prf(b"salt one")
    assert len(a1) == 32
    a1b, a2 = prf(b"salt one", b"salt two", allow=False)
    assert a1b == a1 and a2 != a1 and len(a2) == 32
    sim.restart()
    sim.touch_always()
    c, _ = client(sim)
    assert prf(b"salt one")[0] == a1


def test_interleaved_channels_during_reassembly(sim):
    r = Raw(sim)
    other = r.init(0xFFFFFFFF)
    payload = os.urandom(300)
    fr = frames_for(r.cid, 0x81, payload)
    sim.write_frame(fr[0])
    sim.write_frame(fr[1])
    # INIT frame on another channel: busy; broadcast INIT: served
    r.send(other, 0x81, b"zz")
    assert r.recv(other)[1:] == (ERR_CMD, b"\x06")
    nonce = os.urandom(8)
    r.send(0xFFFFFFFF, 0x86, nonce)
    c, cmd, d = r.recv(0xFFFFFFFF)
    assert cmd == 0x86 and d[:8] == nonce
    # continuation frame of the other channel is ignored
    sim.write_frame(struct.pack(">IB", other, 0).ljust(64, b"\0"))
    for f in fr[2:]:
        sim.write_frame(f)
    assert r.recv(r.cid)[1:] == (0x81, payload)
    # no stray reply was queued
    assert r.call(0x81, b"z")[1:] == (0x81, b"z")


def test_no_keepalive_after_response(sim):
    sim.touch_after(3)
    dev = sim.device()
    resp = dev.call(CTAPHID.CBOR, bytes([MC]) + cbor.encode(mc_params()))
    assert resp[0] == OK
    time.sleep(0.3)
    sim.touch_always()
    assert dev.ping(b"x") == b"x"
    kinds = [f[4] for _, f in sim.log]
    last_cbor = max(i for i, k in enumerate(kinds) if k == CBOR_CMD)
    assert KA_CMD not in kinds[last_cbor:]


def test_largest_responses_fit_hid_buffer(sim, proto):
    """The transport's response buffer (U2F_APDU_RESP_MIN = 576) holds the
    biggest CTAP2 responses: MC with hmac-secret, GA with full user
    entity (UV), two hmac-secret salts (with PIN protocol 2, after an
    IV) and numberOfCredentials."""
    dev = sim.device()
    ctap = Ctap2(dev)
    ClientPin(ctap, PP).set_pin("1234")
    tok = lambda: ClientPin(ctap, PP).get_pin_token("1234")  # one per request
    long = "€" * 100
    for i in range(2):
        cdh = rand()
        p = mc_params(rk=True, user=bytes([i]) * 64, name=long, display=long,
                      ext={"hmac-secret": True}, cdh=cdh,
                      pin_auth=pin_auth(tok, cdh))
        resp = dev.call(CTAPHID.CBOR, bytes([MC]) + cbor.encode(p))
        assert resp[0] == OK
        check_mc(cbor.decode(resp[1:]), RP, cdh, UP | UV | AT | ED,
                 {"hmac-secret": True})
    ka, s = ClientPin(ctap, PP)._get_shared_secret()
    enc = PP.encrypt(s, rand(64))
    cdh = rand()
    q = ga_params(cdh=cdh, pin_auth=pin_auth(tok, cdh), ext={
        "hmac-secret": {1: ka, 2: enc, 3: PP.authenticate(s, enc),
                        4: PP.VERSION}})
    resp = dev.call(CTAPHID.CBOR, bytes([GA]) + cbor.encode(q))
    assert resp[0] == OK, hex(resp[0])
    r = cbor.decode(resp[1:])
    assert r[5] == 2 and len(r[4]["name"].encode()) <= 48
    assert len(AuthenticatorData(r[2]).extensions["hmac-secret"]) == \
        PP.IV_LEN + 64
    print("largest GA response", len(resp))
    resp = dev.call(CTAPHID.CBOR, bytes([GNA]))
    assert resp[0] == OK


def test_get_next_assertion_is_bound_to_channel(sim):
    """Another client must not be able to continue a getAssertion."""
    ctap = Ctap2(sim.device())
    for uid in (b"a", b"b", b"c"):
        ctap.make_credential(rand(), {"id": RP}, {"id": uid}, [ES256],
                             options={"rk": True})
    a = ctap.get_assertion(RP, rand())
    assert a.number_of_credentials == 3
    other = Ctap2(sim.device())                 # second channel
    with pytest.raises(CtapError) as e:
        other.get_next_assertion()
    assert e.value.code == NOT_ALLOWED
    with pytest.raises(CtapError) as e:         # and the sequence is over
        ctap.get_next_assertion()
    assert e.value.code == NOT_ALLOWED
    # undisturbed, it works
    a = ctap.get_assertion(RP, rand())
    ctap.get_next_assertion()
    # U2F traffic in between ends it as well
    Ctap1(sim.device()).get_version()
    with pytest.raises(CtapError) as e:
        ctap.get_next_assertion()
    assert e.value.code == NOT_ALLOWED


def test_u2f_touch_request_is_forgotten_when_polling_stops(sim):
    """A request for a touch which the host gave up does not stay armed:
    a later touch is not handed to whoever asks next."""
    u = Ctap1(sim.device())
    app = h(RP)
    sim.touch_never()
    with pytest.raises(ApduError) as e:
        u.register(rand(), app)         # arms, is then abandoned
    assert e.value.code == 0x6985
    time.sleep(0.8)                     # host stops polling
    sim.touch_always()                  # stray touch, already latched
    with pytest.raises(ApduError) as e:
        u.register(rand(), app)
    assert e.value.code == 0x6985, "stray touch was accepted"
    chal = rand()
    reg = u.register(chal, app)         # the host polls again: now it counts
    reg.verify(app, chal)
