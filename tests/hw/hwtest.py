#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 David Piegdon <dgit@piegdon.de>
# Part of tomu-fido2, a FIDO2 / U2F firmware for the Tomu.
"""
Guided feature test for the tomu-fido2 firmware on a real key.

    python3 hwtest.py

The key must run this firmware under the bootloader toboot-strict 3.0 or
later: update the bootloader first, then flash src/build/tomu-fido2.bin
(see TESTING.md at the top of the repository for the order of steps).

Needs python-fido2 (1.2 or 2.x) and cryptography, and access to the
key's hidraw device (see the udev rule in the README).  The script tells
you when to touch the key and when to unplug and replug it, checks every
answer itself and prints one PASS/FAIL line per feature.

WARNING: the test resets the key.  Every credential on it, FIDO2 and
U2F, and its PIN are destroyed.  Use a spare key, or enrol again
afterwards.

Takes about five minutes: 21 touches, 3 replugs.

    python3 hwtest.py --sim     dry run against the simulator in ../host/
                                (developers; needs "make test" first)
"""

import argparse
import hashlib
import os
import sys
import threading
import time

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography import x509

from fido2.ctap import CtapError
from fido2.ctap1 import Ctap1, ApduError
from fido2.ctap2 import Ctap2, ClientPin, CredentialManagement
from fido2.ctap2.pin import PinProtocolV1, PinProtocolV2
from fido2.hid import CtapHidDevice, list_descriptors, open_connection
from fido2.webauthn import AuthenticatorData

VID, PID = 0x0483, 0xCDAB
AAGUID = bytes.fromhex("941516fd44feda7aa5cd1a1c73be58da")

UP, UV, AT, ED = 0x01, 0x04, 0x40, 0x80

E_INVALID_PARAMETER = 0x02

E_CRED_EXCLUDED = 0x19
E_UNSUPPORTED_OPTION = 0x2B
E_CANCEL = 0x2D
E_NO_CREDENTIALS = 0x2E
E_NOT_ALLOWED = 0x30
E_PIN_INVALID = 0x31
E_PIN_AUTH_INVALID = 0x33
E_PIN_AUTH_BLOCKED = 0x34
E_PIN_REQUIRED = 0x36

RP = "hwtest.example"

# Seconds of quiet before every manual step (a touch or a replug) on the
# real key: the touch pads are capacitive PCB edges, and a finger that is
# still there, or taps again, must not count for the next request.
MANUAL_PAUSE = 0.5
ES256 = [{"type": "public-key", "alg": -7}]
EDDSA = [{"type": "public-key", "alg": -8}]
PP = PinProtocolV1()
PP2 = PinProtocolV2()
PIN1, PIN2 = "1234", "tomu-4711"
P_MC, P_GA, P_CM = (ClientPin.PERMISSION.MAKE_CREDENTIAL,
                    ClientPin.PERMISSION.GET_ASSERTION,
                    ClientPin.PERMISSION.CREDENTIAL_MGMT)


def h(data):
    return hashlib.sha256(data if isinstance(data, bytes) else data.encode()).digest()


def rand(n=32):
    return os.urandom(n)


def say(msg=""):
    print(msg, flush=True)


def prompt(msg):
    say("\n    >>> %s" % msg)


# ---------------------------------------------------------------------------
# Environments: the real key, or the simulator

class KeyGone(Exception):
    """The key vanished and did not come back."""


RECONNECT_WAIT = 20             # seconds to wait for a key that vanished


class RealEnv:
    name = "real key"

    def _present(self):
        """Is the key there?  Looks without opening it, so that a key on
        its way in or out can not fail us."""
        return [d for d in list_descriptors()
                if d.vid == VID and d.pid == PID]

    def _settled(self, there, secs):
        """Wait until the key has been there (or gone, with THERE false)
        for SECS without a break: a plug makes and breaks contact a few
        times on its way in or out, and the key appears and disappears
        with it."""
        since = None
        while since is None or time.monotonic() - since < secs:
            if bool(self._present()) != there:
                since = None
            elif since is None:
                since = time.monotonic()
            time.sleep(0.1)

    def _find(self):
        """The keys which can be opened right now."""
        devs = []
        for d in self._present():
            try:
                devs.append(CtapHidDevice(d, open_connection(d)))
            except Exception:
                pass            # gone again, or not yet ready (udev)
        return devs

    def open(self):
        devs = self._find()
        if len(devs) != 1:
            raise SystemExit(
                "Expected exactly one Tomu FIDO2 key (USB %04x:%04x), found "
                "%d.\nPlug in the key to test (only that one) and check the "
                "udev rule." % (VID, PID, len(devs)))
        return devs[0]

    def reopen(self, timeout=RECONNECT_WAIT):
        """The key again after it vanished (it reset itself, or was
        pulled): wait until it can be opened, or raise KeyGone."""
        end = time.monotonic() + timeout
        while True:
            if len(self._present()) == 1:
                time.sleep(0.5)         # let udev set the permissions
                devs = self._find() if len(self._present()) == 1 else []
                if len(devs) == 1:
                    # It started anew: the reset window is open again.
                    self.power_up = time.monotonic()
                    return devs[0]
                for d in devs:
                    d.close()
            if time.monotonic() > end:
                raise KeyGone("no key found for %d s" % timeout)
            time.sleep(0.2)

    def pause(self):
        time.sleep(MANUAL_PAUSE)

    def replug(self, why):
        self.pause()
        prompt("UNPLUG the key now  (%s)" % why)
        self._settled(False, 0.5)
        prompt("PLUG it back in")
        self._settled(True, 1.0)
        self.power_up = time.monotonic()
        say("    ok, key is back")

    def no_touch(self):
        # the finger of the previous step leaves first
        self.pause()
        prompt("do NOT touch the key for the next few seconds")
        time.sleep(1.5)

    def close_reset_window(self):
        left = 20 - (time.monotonic() - self.power_up)
        if left > 0:
            say("    waiting %d s for the reset window to close, "
                "do not touch ..." % left)
            time.sleep(left)

    def touch_prompts(self):
        return True

    def done_no_touch(self):
        pass


class SimEnv:
    name = "simulator"

    def __init__(self):
        import tempfile
        here = os.path.dirname(os.path.abspath(__file__))
        sys.path.insert(0, os.path.join(here, "..", "host", "tests"))
        from hidlink import HidSim
        self.sim = HidSim(tempfile.mkdtemp(), rk_pages=9)
        self.sim.start()
        self.sim.touch_always()

    def open(self):
        return self.sim.device()

    def reopen(self, timeout=None):
        return self.sim.device()

    def pause(self):
        pass                            # --sim is not slowed down

    def replug(self, why):
        say("    [sim] power cycle (%s)" % why)
        self.sim.restart()
        self.sim.touch_always()

    def no_touch(self):
        self.sim.touch_never()

    def done_no_touch(self):
        self.sim.touch_always()

    def close_reset_window(self):
        self.sim.reset_allowed(0)

    def touch_prompts(self):
        return False


# ---------------------------------------------------------------------------
# Helpers

class Key:
    """The key under test and what we learned about it."""

    def __init__(self, env):
        self.env = env
        self.reconnects = 0
        self.connect()

    def connect(self, again=False):
        self.dev = self.env.reopen() if again else self.env.open()
        self.ctap = Ctap2(self.dev)
        self.pin = ClientPin(self.ctap, PP)

    def alive(self):
        """Does the key still answer on the handle we hold?  An error
        answer counts; a dead handle (OSError and the like) does not."""
        try:
            self.ctap.get_info()
        except CtapError:
            pass
        except Exception:
            return False
        return True

    def recover(self):
        """Called when the key stopped answering.  Returns a note for the
        report; raises KeyGone if the key does not come back."""
        try:
            self.dev.close()
        except Exception:
            pass
        say("        the key does not answer any more: it disconnected or "
            "reset itself.\n        Waiting up to %d s for it; plug it in "
            "if it is out ..." % RECONNECT_WAIT)
        self.connect(again=True)
        self.reconnects += 1
        say("        the key is back; going on.  Steps that rely on what "
            "the key\n        forgets at power-up may fail.")

    def replug(self, why):
        try:
            self.dev.close()
        except Exception:
            pass
        self.env.replug(why)
        # Waits until the key can be opened.  One that went away again
        # while being opened is waited for once more.
        for last in (False, False, True):
            try:
                self.connect(again=True)
                break
            except KeyGone:
                raise
            except Exception:
                if last:
                    raise
                time.sleep(0.5)

    def ka(self, what, led="green LED blinks"):
        """Keepalive callback: ask for a touch when the key waits for one.
        Made right before the request that needs the touch is sent, so the
        pause before it is taken here."""
        self.env.pause()
        seen = []

        def cb(status):
            if status == 2 and not seen:
                seen.append(1)
                if self.env.touch_prompts():
                    prompt("TOUCH the key now  (%s)  [%s]" % (what, led))
        return cb

    def info(self):
        return self.ctap.get_info()

    def retries(self):
        r = self.pin.get_pin_retries()
        return r[0] if isinstance(r, tuple) else r

    def shared(self, pp=PP):
        ka = self.ctap.client_pin(pp.VERSION, 2)[1]
        return pp.encapsulate(ka)

    def hmac_ext(self, salt, pp=PP):
        ka, s = self.shared(pp)
        enc = pp.encrypt(s, salt)
        ext = {"hmac-secret": {1: ka, 2: enc, 3: pp.authenticate(s, enc)}}
        if pp.VERSION != 1:
            ext["hmac-secret"][4] = pp.VERSION
        return ext, (lambda out: pp.decrypt(s, out))

    def set_first_pin(self, pin):
        """setPIN as ClientPin.set_pin does it, but showing the touch the
        key waits for (the first PIN needs one, see DESIGN.md)."""
        ka, s = self.shared()
        enc = PP.encrypt(s, pin.encode().ljust(64, b"\0"))
        self.ctap.client_pin(1, 3, key_agreement=ka, new_pin_enc=enc,
                             pin_uv_param=PP.authenticate(s, enc),
                             on_keepalive=self.ka("set the first PIN",
                                                  "red and green LEDs blink"))

    def pin_auth(self, token, cdh, pp=PP):
        return {"pin_uv_param": pp.authenticate(token, cdh),
                "pin_uv_protocol": pp.VERSION}

    def token(self, S, perm=None):
        """A new PIN token, as clients get one for each request (a token
        is used up by a request with a touch, and replaced by the next
        one).  With PERM python-fido2 asks for it with permissions and
        the RP ID (getInfo announces pinUvAuthToken), else with
        getPINToken."""
        if perm is None:
            return self.pin.get_pin_token(S["pin"])
        return self.pin.get_pin_token(S["pin"], perm,
                                      None if perm == P_CM else RP)


def expect_error(code, fn, *a, **kw):
    try:
        fn(*a, **kw)
    except CtapError as e:
        got = int(e.code)
        assert got == code, "expected error 0x%02x, got 0x%02x" % (code, got)
        return
    raise AssertionError("expected error 0x%02x, but the call succeeded" % code)


def cose_pub(cose):
    if cose.get(3) == -8:
        assert cose[1] == 1 and cose[-1] == 6, cose       # OKP, Ed25519
        return Ed25519PublicKey.from_public_bytes(cose[-2])
    return ec.EllipticCurvePublicNumbers(
        int.from_bytes(cose[-2], "big"), int.from_bytes(cose[-3], "big"),
        ec.SECP256R1()).public_key()


def verify(pub, msg, sig):
    if isinstance(pub, Ed25519PublicKey):
        assert len(sig) == 64, "EdDSA signature of %d bytes" % len(sig)
        pub.verify(sig, msg)
    else:
        pub.verify(sig, msg, ec.ECDSA(hashes.SHA256()))


def same_key(a, b):
    if isinstance(a, Ed25519PublicKey):
        raw = (serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        return isinstance(b, Ed25519PublicKey) and \
            a.public_bytes(*raw) == b.public_bytes(*raw)
    return a.public_numbers() == b.public_numbers()


def check_attestation(att, cdh, flags, alg=-7):
    """Packed self attestation; returns (credential id, public key)."""
    ad = att.auth_data
    assert att.fmt == "packed", att.fmt
    assert ad.rp_id_hash == h(RP)
    assert ad.flags == flags, "flags 0x%02x, expected 0x%02x" % (ad.flags, flags)
    cd = ad.credential_data
    assert bytes(cd.aaguid) == AAGUID
    assert len(cd.credential_id) == 64
    assert cd.public_key[3] == alg, cd.public_key[3]
    pub = cose_pub(cd.public_key)
    assert att.att_stmt["alg"] == alg and "x5c" not in att.att_stmt
    verify(pub, bytes(ad) + cdh, att.att_stmt["sig"])
    return cd.credential_id, pub


def check_assertion(a, cdh, pub, flags, rp=RP):
    ad = a.auth_data
    assert ad.rp_id_hash == h(rp)
    assert ad.flags == flags, "flags 0x%02x, expected 0x%02x" % (ad.flags, flags)
    verify(pub, bytes(ad) + cdh, a.signature)
    return ad.counter


def cred(cid):
    return {"type": "public-key", "id": cid}


# ---------------------------------------------------------------------------
# Test steps.  Each gets the Key and a dict S of state shared between steps.

def t_reset_clean(k, S):
    k.replug("so the key accepts a reset")
    k.ctap.reset(on_keepalive=k.ka("confirm RESET, wipes the key",
                                    "red and green LEDs blink"))
    i = k.info()
    assert i.options.get("clientPin") is False
    assert k.retries() == 8


def t_info(k, S):
    i = k.info()
    assert "FIDO_2_0" in i.versions and "U2F_V2" in i.versions, i.versions
    assert "FIDO_2_1_PRE" in i.versions, i.versions
    assert i.options.get("credentialMgmtPreview") is True
    assert i.options.get("pinUvAuthToken") is True
    # CTAP 2.1: credential management 0x0a, minimum PIN length 4
    assert "FIDO_2_1" in i.versions, i.versions
    assert i.options.get("credMgmt") is True
    assert i.options.get("makeCredUvNotRqd") is True
    assert k.ctap.send_cbor(Ctap2.CMD.GET_INFO).get(0x0D) == 4, \
        "minPINLength"
    assert "hmac-secret" in i.extensions and "credProtect" in i.extensions
    assert bytes(i.aaguid) == AAGUID
    assert i.options.get("rk") is True and i.options.get("up") is True
    assert i.pin_uv_protocols == [2, 1]
    assert i.max_msg_size == 1024
    assert [a["alg"] for a in i.algorithms] == [-7, -8], i.algorithms
    # firmwareVersion (0x0e): the version CTAPHID_INIT reports (version.mk),
    # as 0x00MMmmbb
    major, minor, build = k.dev.device_version
    assert i.firmware_version == major << 16 | minor << 8 | build, \
        "firmwareVersion %r, CTAPHID_INIT %d.%d.%d" % (
            i.firmware_version, major, minor, build)


def t_transport(k, S):
    data = rand(1024)
    assert k.dev.ping(data) == data, "PING echo differs"
    k.dev.wink()


def u2f_poll(k, what, fn):
    """U2F has no keepalive: poll until the touch arrives."""
    k.env.pause()
    asked = False
    deadline = time.monotonic() + 40
    while True:
        try:
            return fn()
        except ApduError as e:
            if e.code != 0x6985:
                raise
        if not asked and k.env.touch_prompts():
            prompt("TOUCH the key now  (%s)  [red LED blinks]" % what)
        asked = True
        assert time.monotonic() < deadline, "no touch within 40 s"
        time.sleep(0.25)


def t_u2f(k, S):
    u = Ctap1(k.dev)
    assert u.get_version() == "U2F_V2"
    app, chal = h(RP), rand()
    reg = u2f_poll(k, "U2F register", lambda: u.register(chal, app))
    reg.verify(app, chal)               # signed by the attestation cert
    x509.load_der_x509_certificate(reg.certificate)
    assert len(reg.key_handle) == 64
    S["u2f_kh"], S["u2f_pub"] = reg.key_handle, reg.public_key

    # A foreign key handle must be refused without asking for a touch.
    try:
        u.authenticate(rand(), app, rand(64), check_only=True)
        raise AssertionError("foreign key handle accepted")
    except ApduError as e:
        assert e.code == 0x6A80, hex(e.code)

    chal = rand()
    sig = u2f_poll(k, "U2F authenticate",
                   lambda: u.authenticate(chal, app, reg.key_handle))
    sig.verify(app, chal, reg.public_key)
    assert sig.user_presence & 1
    S["ctr"] = sig.counter


def t_u2f_via_ctap2(k, S):
    cdh = rand()
    a = k.ctap.get_assertion(RP, cdh, allow_list=[cred(S["u2f_kh"])],
                             on_keepalive=k.ka("FIDO2 login with the U2F key"))
    x, y = S["u2f_pub"][1:33], S["u2f_pub"][33:]
    ctr = check_assertion(a, cdh, cose_pub({-2: x, -3: y}), UP)
    assert ctr > S["ctr"], "counter did not increase (%d -> %d)" % (S["ctr"], ctr)
    S["ctr"] = ctr


def t_make_credential(k, S):
    cdh = rand()
    user = {"id": b"plain", "name": "plain"}
    att = k.ctap.make_credential(cdh, {"id": RP, "name": "hwtest"}, user,
                                 ES256, on_keepalive=k.ka("register"))
    S["cid"], S["pub"] = check_attestation(att, cdh, UP | AT)

    # The same credential in the exclude list: refused after a touch.
    expect_error(E_CRED_EXCLUDED, k.ctap.make_credential, rand(),
                 {"id": RP}, user, ES256, exclude_list=[cred(S["cid"])],
                 on_keepalive=k.ka("register again, must be refused"))


def t_get_assertion(k, S):
    cdh = rand()
    # Garbage and a credential of another RP in front of the real one.
    allow = [cred(rand(64)), cred(rand(16)), cred(S["cid"])]
    a = k.ctap.get_assertion(RP, cdh, allow_list=allow,
                             on_keepalive=k.ka("login"))
    assert a.credential["id"] == S["cid"]
    ctr = check_assertion(a, cdh, S["pub"], UP)
    assert ctr > S["ctr"]
    S["ctr"] = ctr
    expect_error(E_NO_CREDENTIALS, k.ctap.get_assertion, "other.example",
                 rand(), allow_list=[cred(S["cid"])])


def t_silent_assertion(k, S):
    k.env.no_touch()
    try:
        cdh = rand()
        a = k.ctap.get_assertion(RP, cdh, allow_list=[cred(S["cid"])],
                                 options={"up": False})
        ctr = check_assertion(a, cdh, S["pub"], 0)      # UP not claimed
        assert ctr > S["ctr"]
        S["ctr"] = ctr
        # Never without a touch: hmac-secret.  A passkey lookup is
        # answered (OpenSSH uses it); there are none yet.
        ext, _ = k.hmac_ext(rand())
        expect_error(E_UNSUPPORTED_OPTION, k.ctap.get_assertion, RP, rand(),
                     allow_list=[cred(S["cid"])], extensions=ext,
                     options={"up": False})
        expect_error(E_NO_CREDENTIALS, k.ctap.get_assertion, RP, rand(),
                     options={"up": False})
    finally:
        k.env.done_no_touch()


def t_cancel(k, S):
    k.env.no_touch()
    try:
        ev = threading.Event()
        seen = []

        def ka(status):
            seen.append(status)
            if status == 2:
                ev.set()                # host gives up: sends CTAPHID_CANCEL
        # Not a passkey: should the key be touched after all, nothing
        # is stored that would confuse the following steps.
        expect_error(E_CANCEL, k.ctap.make_credential, rand(), {"id": RP},
                     {"id": b"cancel"}, ES256,
                     event=ev, on_keepalive=ka)
        assert 2 in seen, "no 'touch needed' keepalive seen"
    finally:
        k.env.done_no_touch()
    assert k.dev.ping(b"alive") == b"alive"


def t_selection(k, S):
    # authenticatorSelection (CTAP 2.1, 0x0b): browsers ask it of every key
    # plugged in, the touched one is used.
    seen = []
    cb = k.ka("select this key")
    k.ctap.selection(on_keepalive=lambda st: (seen.append(st), cb(st)))
    assert 2 in seen or not k.env.touch_prompts(), \
        "no 'touch needed' keepalive seen"
    # the keys that were not touched get a CTAPHID_CANCEL
    k.env.no_touch()
    try:
        ev = threading.Event()

        def ka(status):
            if status == 2:
                ev.set()
        expect_error(E_CANCEL, k.ctap.selection, event=ev, on_keepalive=ka)
    finally:
        k.env.done_no_touch()
    assert k.dev.ping(b"alive") == b"alive"


def t_resident_hmac(k, S):
    S["users"] = {}
    for uid, name in ((b"alice", "Alice"), (b"bob", "Bob")):
        cdh = rand()
        att = k.ctap.make_credential(
            cdh, {"id": RP, "name": "hwtest"},
            {"id": uid, "name": name, "displayName": name + " Example"},
            ES256, extensions={"hmac-secret": True}, options={"rk": True},
            on_keepalive=k.ka("register passkey for %s" % name))
        assert att.auth_data.extensions == {"hmac-secret": True}
        S["users"][uid] = check_attestation(att, cdh, UP | AT | ED)

    S["salt"] = rand()
    ext, dec = k.hmac_ext(S["salt"])
    cdh = rand()
    a = k.ctap.get_assertion(RP, cdh, extensions=ext,
                             on_keepalive=k.ka("passkey login"))
    assert a.number_of_credentials == 2, a.number_of_credentials
    uid = a.user["id"]
    assert uid == b"bob", "passkeys not newest first"
    cid, pub = S["users"][uid]
    assert a.credential["id"] == cid
    check_assertion(a, cdh, pub, UP | ED)
    assert "name" not in a.user, "account name shown without PIN"
    out = dec(a.auth_data.extensions["hmac-secret"])
    assert len(out) == 32
    S["hs_uid"], S["hs_out"] = uid, out

    b = k.ctap.get_next_assertion()
    other = b.user["id"]
    assert other == b"alice", "second account missing"
    check_assertion(b, cdh, S["users"][other][1], UP)
    S["ctr"] = b.auth_data.counter


def t_pin_set(k, S):
    k.set_first_pin(PIN1)
    S["pin"] = PIN1
    assert k.info().options.get("clientPin") is True
    expect_error(E_PIN_INVALID, k.pin.get_pin_token, "9999")
    assert k.retries() == 7
    S["token"] = k.pin.get_pin_token(PIN1)
    assert k.retries() == 8

    # With a PIN set: no passkey registration and no passkey lookup
    # without it.
    expect_error(E_PIN_REQUIRED, k.ctap.make_credential, rand(), {"id": RP},
                 {"id": b"nopin"}, ES256, options={"rk": True})
    expect_error(E_NO_CREDENTIALS, k.ctap.get_assertion, RP, rand())
    expect_error(E_PIN_AUTH_INVALID, k.ctap.get_assertion, RP, rand(),
                 pin_uv_param=rand(16), pin_uv_protocol=1)
    # A non-discoverable credential needs no PIN (makeCredUvNotRqd): the
    # request goes on to wait for the touch, and is cancelled there.
    k.env.no_touch()
    try:
        ev = threading.Event()
        seen = []

        def ka(status):
            seen.append(status)
            if status == 2:
                ev.set()
        expect_error(E_CANCEL, k.ctap.make_credential, rand(), {"id": RP},
                     {"id": b"nopin"}, ES256, event=ev, on_keepalive=ka)
        assert 2 in seen, "no 'touch needed' keepalive seen"
    finally:
        k.env.done_no_touch()


def t_pin_use(k, S):
    ext, dec = k.hmac_ext(S["salt"])
    cdh = rand()
    a = k.ctap.get_assertion(RP, cdh, extensions=ext,
                             on_keepalive=k.ka("passkey login with PIN"),
                             **k.pin_auth(k.token(S), cdh))
    assert a.number_of_credentials == 2
    uid = a.user["id"]
    check_assertion(a, cdh, S["users"][uid][1], UP | UV | ED)
    assert a.user.get("name") in ("Alice", "Bob"), a.user
    assert uid == S["hs_uid"], "accounts returned in a different order"
    out = dec(a.auth_data.extensions["hmac-secret"])
    assert out != S["hs_out"], "hmac-secret output is the same with and without PIN"
    S["hs_out_uv"] = out
    S["ctr"] = a.auth_data.counter


def t_pin_token(k, S):
    # A token with permission ga for RP (getPinUvAuthTokenUsingPinWithPermissions)
    tok = k.token(S, P_GA)
    cid = S["users"][S["hs_uid"]][0]
    cdh = rand()
    pa = k.pin_auth(tok, cdh)
    # not for another site, nor for credential management
    expect_error(E_PIN_AUTH_INVALID, k.ctap.get_assertion, "other.example",
                 cdh, allow_list=[cred(cid)], **pa)
    expect_error(E_PIN_AUTH_INVALID,
                 CredentialManagement(k.ctap, PP, tok).get_metadata)
    # the probe browsers send first: no touch, the token stays usable
    k.env.no_touch()
    try:
        a = k.ctap.get_assertion(RP, cdh, allow_list=[cred(cid)],
                                 options={"up": False}, **pa)
        assert a.auth_data.flags == 0, a.auth_data.flags
    finally:
        k.env.done_no_touch()
    a = k.ctap.get_assertion(RP, cdh, allow_list=[cred(cid)],
                             on_keepalive=k.ka("login with a PIN token"),
                             **pa)
    check_assertion(a, cdh, S["users"][S["hs_uid"]][1], UP | UV)
    S["ctr"] = a.auth_data.counter
    # used up by the touch: the same request again is refused at once
    expect_error(E_PIN_AUTH_INVALID, k.ctap.get_assertion, RP, cdh,
                 allow_list=[cred(cid)], **pa)
    assert k.retries() == 8


def t_pin_protocol2(k, S):
    """PIN/UV auth protocol 2 (HKDF, random IVs, 32-byte MACs): a token,
    a login with hmac-secret, credential management."""
    # python-fido2 on its own chooses protocol 2, the newest both know
    assert ClientPin(k.ctap).protocol.VERSION == 2
    cp = ClientPin(k.ctap, PP2)
    assert cp.get_pin_retries()[0] == 8
    tok = cp.get_pin_token(S["pin"], P_GA, RP)
    cid, pub = S["users"][S["hs_uid"]]
    cdh = rand()
    # a protocol 2 token does not work as protocol 1 (refused at once)
    expect_error(E_PIN_AUTH_INVALID, k.ctap.get_assertion, RP, cdh,
                 allow_list=[cred(cid)], **k.pin_auth(tok, cdh))
    ext, dec = k.hmac_ext(S["salt"], PP2)
    a = k.ctap.get_assertion(RP, cdh, allow_list=[cred(cid)], extensions=ext,
                             on_keepalive=k.ka("login with PIN protocol 2"),
                             **k.pin_auth(tok, cdh, PP2))
    check_assertion(a, cdh, pub, UP | UV | ED)
    S["ctr"] = a.auth_data.counter
    out = a.auth_data.extensions["hmac-secret"]
    assert len(out) == 16 + 32, "no IV before the hmac-secret output"
    assert dec(out) == S["hs_out_uv"], \
        "hmac-secret output differs from protocol 1's"
    cm = CredentialManagement(k.ctap, PP2, cp.get_pin_token(S["pin"], P_CM))
    assert cm.get_metadata()[1] == 2
    assert k.retries() == 8


def t_pin_change_block(k, S):
    old = k.token(S)
    k.pin.change_pin(PIN1, PIN2)
    S["pin"] = PIN2
    cdh = rand()
    expect_error(E_PIN_AUTH_INVALID, k.ctap.get_assertion, RP, cdh,
                 **k.pin_auth(old, cdh))    # token of the old PIN
    expect_error(E_PIN_INVALID, k.pin.get_pin_token, PIN1)
    expect_error(E_PIN_INVALID, k.pin.get_pin_token, "0000")
    expect_error(E_PIN_AUTH_BLOCKED, k.pin.get_pin_token, "1111")
    # Blocked until the next power cycle, even for the right PIN.
    expect_error(E_PIN_AUTH_BLOCKED, k.pin.get_pin_token, PIN2)
    assert k.retries() == 5


def t_persistence(k, S):
    k.replug("checks that everything survives a power cycle")
    assert k.info().options.get("clientPin") is True
    assert k.retries() == 5, "PIN retry count was not kept"
    S["token"] = k.pin.get_pin_token(PIN2)
    assert k.retries() == 8

    # Without PIN, by credential ID: same secret as before the PIN was set
    # and before the power cycle.
    ext, dec = k.hmac_ext(S["salt"])
    cdh = rand()
    cid, pub = S["users"][S["hs_uid"]]
    a = k.ctap.get_assertion(RP, cdh, allow_list=[cred(cid)], extensions=ext,
                             on_keepalive=k.ka("login after power cycle"))
    ctr = check_assertion(a, cdh, pub, UP | ED)
    assert ctr > S["ctr"], "counter went backwards (%d -> %d)" % (S["ctr"], ctr)
    assert dec(a.auth_data.extensions["hmac-secret"]) == S["hs_out"], \
        "hmac-secret output changed"


def t_credman(k, S):
    # Without the PIN nothing is revealed, not even a count.
    expect_error(E_PIN_REQUIRED, k.ctap.credential_mgmt, 1)
    # A token of its own: one from an earlier step may have expired.
    cm = CredentialManagement(k.ctap, PP, k.token(S, P_CM))
    assert cm.get_metadata()[1] == 2
    rps = cm.enumerate_rps()
    assert [r[3]["id"] for r in rps] == [RP], rps
    creds = cm.enumerate_creds(h(RP))
    assert len(creds) == 2
    for c in creds:
        uid = c[6]["id"]
        cid, pub = S["users"][uid]
        assert c[7]["id"] == cid
        assert c[6]["name"] in ("Alice", "Bob")
        assert same_key(cose_pub(c[8]), pub)
        assert c[10] == 1, "credProtect level %r" % c.get(10)
    # Delete the passkey that was not used for hmac-secret.
    other = next(u for u in S["users"] if u != S["hs_uid"])
    cm.delete_cred(cred(S["users"][other][0]))
    creds = cm.enumerate_creds(h(RP))
    assert [c[6]["id"] for c in creds] == [S["hs_uid"]]
    assert cm.get_metadata()[1] == 1
    expect_error(E_NO_CREDENTIALS, cm.delete_cred, cred(S["users"][other][0]))
    # Deleting revokes: the ID is refused, before any touch is asked for.
    expect_error(E_NO_CREDENTIALS, k.ctap.get_assertion, RP, rand(),
                 allow_list=[cred(S["users"][other][0])])


def t_rename(k, S):
    # updateUserInformation (CTAP 2.1): python-fido2 sends it as 0x0a,
    # which takes a token with the permission cm.
    assert CredentialManagement.is_update_supported(k.info()), \
        "getInfo does not announce credMgmt"
    uid = S["hs_uid"]
    cid, pub = S["users"][uid]
    cm = CredentialManagement(k.ctap, PP, k.token(S, P_CM))
    new = {"id": uid, "name": "Renamed", "displayName": "Renamed by hwtest"}
    cm.update_user_info(cred(cid), new)
    (c,) = cm.enumerate_creds(h(RP))
    assert c[6] == new, c[6]
    assert c[7]["id"] == cid and same_key(cose_pub(c[8]), pub)
    # not someone else's user ID
    expect_error(E_INVALID_PARAMETER, cm.update_user_info, cred(cid),
                 {"id": b"mallory", "name": "Mallory"})
    # a getPINToken token has no cm: 0x0a refuses it, the prototype 0x41
    # still takes it (older clients)
    tok = k.token(S)
    expect_error(E_PIN_AUTH_INVALID,
                 CredentialManagement(k.ctap, PP, tok).get_metadata)
    r = k.ctap.send_cbor(0x41, {1: 1, 3: 1, 4: PP.authenticate(tok, b"\x01")})
    assert r[1] == 1, r
    (c,) = CredentialManagement(k.ctap, PP, k.token(S, P_CM)).enumerate_creds(
        h(RP))
    assert c[6] == new, c[6]


def t_cred_protect(k, S):
    # credProtect 3: usable only with the PIN, never over U2F
    cdh = rand()
    att = k.ctap.make_credential(
        cdh, {"id": RP}, {"id": b"protected"}, ES256,
        extensions={"credProtect": 3},
        on_keepalive=k.ka("register a credential that needs the PIN"),
        **k.pin_auth(k.token(S, P_MC), cdh))
    assert att.auth_data.extensions == {"credProtect": 3}
    cid, pub = check_attestation(att, cdh, UP | UV | AT | ED)
    expect_error(E_NO_CREDENTIALS, k.ctap.get_assertion, RP, rand(),
                 allow_list=[cred(cid)])            # no PIN: unknown
    try:
        Ctap1(k.dev).authenticate(rand(), h(RP), cid, check_only=True)
        raise AssertionError("U2F accepted a credProtect 3 credential")
    except ApduError as e:
        assert e.code == 0x6A80, hex(e.code)
    cdh = rand()
    a = k.ctap.get_assertion(RP, cdh, allow_list=[cred(cid)],
                             on_keepalive=k.ka("login with the PIN"),
                             **k.pin_auth(k.token(S, P_GA), cdh))
    check_assertion(a, cdh, pub, UP | UV)
    S["cid3"] = cid


def t_eddsa(k, S):
    # EdDSA (Ed25519): chosen when the platform lists it first; a passkey
    # with hmac-secret and the PIN.  The times are those of the whole
    # request, touch included.
    cdh = rand()
    t0 = time.monotonic()
    att = k.ctap.make_credential(
        cdh, {"id": RP, "name": "hwtest"},
        {"id": b"edward", "name": "Edward", "displayName": "Edward"},
        EDDSA + ES256, extensions={"hmac-secret": True}, options={"rk": True},
        on_keepalive=k.ka("register an EdDSA passkey"),
        **k.pin_auth(k.token(S), cdh))
    say("        makeCredential: %.2f s" % (time.monotonic() - t0))
    cid, pub = check_attestation(att, cdh, UP | UV | AT | ED, alg=-8)
    S["cid_ed"] = cid
    ext, dec = k.hmac_ext(S["salt"])
    cdh = rand()
    t0 = time.monotonic()
    a = k.ctap.get_assertion(RP, cdh, allow_list=[cred(cid)], extensions=ext,
                             on_keepalive=k.ka("login with the EdDSA passkey"),
                             **k.pin_auth(k.token(S, P_GA), cdh))
    say("        getAssertion with hmac-secret: %.2f s"
        % (time.monotonic() - t0))
    check_assertion(a, cdh, pub, UP | UV | ED)
    assert len(dec(a.auth_data.extensions["hmac-secret"])) == 32
    # without a touch, timed without one
    k.env.no_touch()
    try:
        cdh = rand()
        t0 = time.monotonic()
        a = k.ctap.get_assertion(RP, cdh, allow_list=[cred(cid)],
                                 options={"up": False})
        say("        getAssertion without touch: %.2f s"
            % (time.monotonic() - t0))
        check_assertion(a, cdh, pub, 0)
    finally:
        k.env.done_no_touch()
    # listed with its algorithm; U2F does not know it
    cm = CredentialManagement(k.ctap, PP, k.token(S, P_CM))
    c = next(c for c in cm.enumerate_creds(h(RP)) if c[7]["id"] == cid)
    assert c[8][3] == -8 and same_key(cose_pub(c[8]), pub)
    try:
        Ctap1(k.dev).authenticate(rand(), h(RP), cid, check_only=True)
        raise AssertionError("U2F accepted an EdDSA credential")
    except ApduError as e:
        assert e.code == 0x6A80, hex(e.code)


def t_reset_window(k, S):
    k.env.close_reset_window()
    ev = threading.Event()

    def ka(status):
        # The key must refuse at once.  If it waits for a touch instead,
        # give up before anybody touches it: that would wipe the key.
        if status == 2:
            ev.set()
    try:
        k.ctap.reset(event=ev, on_keepalive=ka)
    except CtapError as e:
        assert int(e.code) == E_NOT_ALLOWED, \
            "reset was not refused (error 0x%02x)" % int(e.code)
    else:
        raise AssertionError("reset was carried out")
    assert k.info().options.get("clientPin") is True


def t_reset_final(k, S):
    k.replug("for the final reset")
    k.ctap.reset(on_keepalive=k.ka("confirm RESET", "red and green LEDs blink"))
    S.pop("pin", None)
    S["wiped"] = True
    assert k.info().options.get("clientPin") is False
    assert k.retries() == 8
    expect_error(E_NO_CREDENTIALS, k.ctap.get_assertion, RP, rand())
    for cid in [S["cid"], S.get("cid3", rand(64)),
                S.get("cid_ed", rand(64))] + \
            [c for c, _ in S["users"].values()]:
        expect_error(E_NO_CREDENTIALS, k.ctap.get_assertion, RP, rand(),
                     allow_list=[cred(cid)])


STEPS = [
    ("reset to a clean state", t_reset_clean),
    ("getInfo", t_info),
    ("transport: 1024-byte ping, wink (LED blinks)", t_transport),
    ("U2F register + authenticate", t_u2f),
    ("U2F key used through FIDO2", t_u2f_via_ctap2),
    ("FIDO2 register, exclude list", t_make_credential),
    ("FIDO2 login, allow list, wrong site refused", t_get_assertion),
    ("no touch: no presence claimed, no secret", t_silent_assertion),
    ("cancel while waiting for touch", t_cancel),
    ("authenticatorSelection: touch, cancel", t_selection),
    ("passkeys: two accounts, hmac-secret", t_resident_hmac),
    ("PIN: set (with a touch), wrong PIN counted, required for passkeys",
     t_pin_set),
    ("PIN: verified login, names, separate secret", t_pin_use),
    ("PIN token: one site, used up by a touch", t_pin_token),
    ("PIN protocol 2: token, login with hmac-secret, list", t_pin_protocol2),
    ("PIN: change, three wrong tries block", t_pin_change_block),
    ("power cycle: counter, PIN, passkeys, secret kept", t_persistence),
    ("passkeys: list with PIN, delete one (revoked)", t_credman),
    ("passkeys: rename through 0x0a (cm token)", t_rename),
    ("credProtect 3: only with PIN, never U2F", t_cred_protect),
    ("EdDSA: passkey, hmac-secret, listed, never U2F", t_eddsa),
    ("reset refused after 10 s", t_reset_window),
    ("reset wipes everything", t_reset_final),
]


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--sim", action="store_true",
                    help="dry run against the simulator in tests/host/")
    ap.add_argument("--yes", action="store_true",
                    help="do not ask before wiping the key")
    args = ap.parse_args()

    env = SimEnv() if args.sim else RealEnv()
    if not args.sim:
        env.open().close()
        say("This test WIPES the key: all credentials and the PIN are "
            "destroyed.")
        if not args.yes and input("Type 'wipe' to continue: ").strip() != "wipe":
            raise SystemExit("aborted")

    k = Key(env)
    S = {}
    results = []
    try:
        for n, (name, fn) in enumerate(STEPS, 1):
            say("\n[%2d/%d] %s" % (n, len(STEPS), name))
            # A key that vanished since the last step fails this one for
            # no reason of its own: get it back first.
            if not k.alive():
                k.recover()
            try:
                fn(k, S)
                results.append((name, None))
                say("        PASS")
            except Exception as e:      # keep going: later steps may still tell
                msg = "%s: %s" % (type(e).__name__, e)
                if not k.alive():
                    msg += "  [the key disconnected or reset itself " \
                           "during this step]"
                    say("        FAIL  %s" % msg)
                    results.append((name, msg))
                    k.recover()
                    continue
                results.append((name, msg))
                say("        FAIL  %s" % msg)
    except KeyGone as e:
        say("\nSTOPPED: %s.  The remaining steps were not run." % e)
    except KeyboardInterrupt:
        say("\ninterrupted")

    say("\n" + "=" * 64)
    failed = [r for r in results if r[1]]
    for name, msg in results:
        say("%-4s  %s" % ("FAIL" if msg else "ok", name))
        if msg:
            say("        %s" % msg)
    say("=" * 64)
    say("%d of %d steps passed on the %s (%d not run)"
        % (len(results) - len(failed), len(STEPS), env.name,
           len(STEPS) - len(results)))
    if k.reconnects:
        say("The key disconnected or reset itself %d time(s) without being "
            "asked to;\nsee the steps marked above and check dmesg."
            % k.reconnects)
    if not args.sim:
        if S.get("wiped"):
            say("The key is left reset: no PIN, no credentials.")
        else:
            say("The key was NOT reset at the end and holds test credentials.")
            if S.get("pin"):
                say("Its PIN is %r." % S["pin"])
            say("To clean up: replug it and run 'fido2-token -R <device>' "
                "within 10 s, or run this test again.")
    if args.sim:
        env.sim.stop()
    return 1 if failed or len(results) < len(STEPS) else 0


if __name__ == "__main__":
    sys.exit(main())
