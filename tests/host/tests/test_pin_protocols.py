# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 David Piegdon <dgit@piegdon.de>
# Part of tomu-fido2, a FIDO2 / U2F firmware for the Tomu.
"""PIN/UV auth protocols 1 and 2 side by side (CTAP 2.1, 6.5.6 and 6.5.7):
the key derivation and AES-CBC with an IV against known answers, what
the two protocols share (key agreement key) and what they do not (a
token works only with the protocol it was handed out with), the
hmac-secret extension with a protocol of its own, the lengths and
protocol numbers that are refused, and the random IVs.  The operations
themselves are tested with both protocols by the tests that take the
`proto` fixture (test_ctap2, test_pin_token, test_credman,
test_credman_hid)."""
import hashlib
import hmac
import os

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from fido2.ctap2 import Ctap2
from fido2.ctap2.pin import ClientPin, PinProtocolV1, PinProtocolV2
from fido2.webauthn import AuthenticatorData

from harness import DirectDevice
from util import *

PIN = "1234"
V1, V2 = PinProtocolV1(), PinProtocolV2()


def hkdf_sha256(salt, ikm, info, length):
    """RFC 5869, written out with hmac (not the code under test, nor
    python-fido2's)."""
    prk = hmac.new(salt or b"\0" * 32, ikm, hashlib.sha256).digest()
    okm, t, i = b"", b"", 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        okm += t
        i += 1
    return okm[:length]


# ---------------------------------------------------------------------------
# Known answers

def test_hkdf_reference():
    """The reference HKDF above, against RFC 5869 A.1 and A.3 (A.3 has no
    salt, which is a salt of 32 zero bytes, as in PIN protocol 2)."""
    assert hkdf_sha256(bytes(range(13)), b"\x0b" * 22,
                       bytes(range(0xf0, 0xfa)), 42).hex() == (
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
        "34007208d5b887185865")
    assert hkdf_sha256(None, b"\x0b" * 22, b"", 42).hex() == (
        "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d"
        "9d201395faa4b61a96c8")
    assert hkdf_sha256(b"\0" * 32, b"\x0b" * 22, b"", 42) == \
        hkdf_sha256(None, b"\x0b" * 22, b"", 42)
    # and cryptography's
    z = os.urandom(32)
    assert HKDF(algorithm=hashes.SHA256(), length=32, salt=b"\0" * 32,
                info=b"CTAP2 AES key").derive(z) == \
        hkdf_sha256(b"\0" * 32, z, b"CTAP2 AES key", 32)


def test_kdf_known_answer(dev):
    """The firmware's shared secret for Z = 00 01 .. 1f: protocol 2,
    HKDF-SHA-256 (32 zero bytes, Z, "CTAP2 HMAC key") || HKDF-SHA-256
    (..., "CTAP2 AES key"); protocol 1, SHA-256 (Z) as both keys."""
    z = bytes(range(32))
    hmac_key = bytes.fromhex(
        "a689b3b92a6ebab91192408da9c4f05c674a2bc5f938d613077716c719a8df39")
    aes_key = bytes.fromhex(
        "0f6ff2ef211829c11638ef2893ea02edf195658c0572393e7680d93bc2b58d44")
    assert hkdf_sha256(b"\0" * 32, z, b"CTAP2 HMAC key", 32) == hmac_key
    assert hkdf_sha256(b"\0" * 32, z, b"CTAP2 AES key", 32) == aes_key
    assert dev.pin_kdf(2, z) == hmac_key + aes_key
    sha = bytes.fromhex(
        "630dcd2966c4336691125448bbb25b4ff412a49c732db2c8abc1b8581bd710dd")
    assert hashlib.sha256(z).digest() == sha
    assert dev.pin_kdf(1, z) == sha + sha


def test_kdf_against_python_fido2(dev):
    for _ in range(50):
        z = os.urandom(32)
        assert dev.pin_kdf(2, z) == V2.kdf(z) == \
            hkdf_sha256(None, z, b"CTAP2 HMAC key", 32) + \
            hkdf_sha256(None, z, b"CTAP2 AES key", 32)
        assert dev.pin_kdf(1, z) == V1.kdf(z) * 2


def test_aes_cbc_iv_known_answer(dev):
    """NIST SP 800-38A F.2.5 / F.2.6, CBC-AES256 with its IV."""
    key = bytes.fromhex("603deb1015ca71be2b73aef0857d7781"
                        "1f352c073b6108d72d9810a30914dff4")
    iv = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    pt = bytes.fromhex("6bc1bee22e409f96e93d7e117393172a"
                       "ae2d8a571e03ac9c9eb76fac45af8e51"
                       "30c81c46a35ce411e5fbc1191a0a52ef"
                       "f69f2445df4f9b17ad2b417be66c3710")
    ct = bytes.fromhex("f58c4c04d6e5f1ba779eabfb5f7bfbd6"
                       "9cfc4e967edb808d679f777bc6702c7d"
                       "39f23369a9d9bacfa530e26304231461"
                       "b2eb05e2c39be9fcda6c19078c6a9d1b")
    assert dev.aes(key, pt, 0, iv) == ct
    assert dev.aes(key, ct, 1, iv) == pt
    # the zero IV of protocol 1 is the same as no IV
    assert dev.aes(key, pt, 0, bytes(16)) == dev.aes(key, pt, 0)


def test_protocol2_primitives_against_python_fido2(dev):
    """encrypt / decrypt of protocol 2 as the firmware does them (AES key
    half, IV first) give what python-fido2's PinProtocolV2 gives."""
    for blocks in (1, 2, 4):
        secret = V2.kdf(os.urandom(32))
        pt = os.urandom(16 * blocks)
        enc = V2.encrypt(secret, pt)
        assert len(enc) == 16 + len(pt)
        assert dev.aes(secret[32:], enc[16:], 1, enc[:16]) == pt
        assert V2.decrypt(secret, enc[:16] + dev.aes(secret[32:], pt, 0,
                                                    enc[:16])) == pt


# ---------------------------------------------------------------------------
# What the protocols share

def test_get_info_and_negotiation(dev):
    st, r = dev.cbor(INFO)
    assert st == OK and r[6] == [2, 1]
    ctap = Ctap2(DirectDevice(dev))
    assert ctap.info.pin_uv_protocols == [2, 1]
    # python-fido2 takes 2, the newest both know
    assert ClientPin(ctap).protocol.VERSION == 2


def test_one_key_agreement_key(dev, proto):
    """Both protocols answer getKeyAgreement with the same key; a wrong
    PIN with either replaces it for both."""
    k = {v: dev.cbor(CPIN, {1: v, 2: 2})[1][1] for v in (1, 2)}
    assert k[1] == k[2]
    assert set(k[1]) == {1, 3, -1, -2, -3} and k[1][3] == -25
    assert set_pin(dev, PIN) == OK
    assert get_token(dev, "0000")[0] == PIN_INVALID
    for v in (1, 2):
        assert dev.cbor(CPIN, {1: v, 2: 2})[1][1] != k[v]


def test_pin_set_with_one_protocol_works_with_the_other(dev, proto):
    assert set_pin(dev, PIN) == OK
    for v in (1, 2, 1):
        PP.use(v)
        assert get_token(dev, PIN)[0] == OK
        assert get_token(dev, PIN, P_GA)[0] == OK
    PP.use(3 - proto)
    assert change_pin(dev, PIN, "5678") == OK
    PP.use(proto)
    assert get_token(dev, PIN)[0] == PIN_INVALID
    assert get_token(dev, "5678")[0] == OK
    # retries are shared, of course
    assert get_token(dev, "0000")[0] == PIN_INVALID
    PP.use(3 - proto)
    assert retries(dev) == 7
    assert get_token(dev, "0000")[0] == PIN_INVALID
    PP.use(proto)
    assert get_token(dev, "0000")[0] == PIN_AUTH_BLOCKED
    assert retries(dev) == 5


@pytest.mark.parametrize("sub", [5, 9])
def test_token_only_with_its_protocol(dev, sub):
    """CTAP 2.1 gives each protocol a token of its own, and handing one
    out resets all of them: a token works with the protocol it came with
    only, in makeCredential, getAssertion and credential management."""
    assert set_pin(dev, PIN) == OK
    perm = None if sub == 5 else P_MC | P_GA | P_CM
    for got, used in ((1, 2), (2, 1), (1, 1), (2, 2)):
        PP.use(got)
        tok = get_token(dev, PIN, perm)[1]
        PP.use(used)
        cdh = rand()
        p = mc_params(cdh=cdh, pin_auth=PP.authenticate(tok, cdh))
        assert dev.cbor(CM, cm_params(CM_META, token=tok))[0] == \
            (OK if got == used else PIN_AUTH_INVALID)
        cdh = rand()
        st = dev.cbor(GA, ga_params(cdh=cdh, up=False,
                                    pin_auth=PP.authenticate(tok, cdh)))[0]
        assert st == (NO_CREDENTIALS if got == used else PIN_AUTH_INVALID)
        st, r = dev.cbor(MC, p)
        assert st == (OK if got == used else PIN_AUTH_INVALID)
        if st == OK:
            assert AuthenticatorData(r[2]).flags == UP | UV | AT


def test_token_of_the_other_protocol_is_replaced(dev):
    """A token handed out with protocol 2 ends the one of protocol 1."""
    assert set_pin(dev, PIN) == OK
    tok1 = get_token(dev, PIN)[1]
    PP.use(2)
    tok2 = get_token(dev, PIN)[1]
    assert tok1 != tok2
    for v, tok in ((1, tok1), (2, tok2)):
        PP.use(v)
        assert dev.cbor(CM, cm_params(CM_META, token=tok))[0] == \
            (OK if v == 2 else PIN_AUTH_INVALID)


# ---------------------------------------------------------------------------
# hmac-secret

def _hmac_cred(d):
    p = mc_params(ext={"hmac-secret": True})
    st, r = d.cbor(MC, p)
    assert st == OK
    return check_mc(r, "example.com", p[1], UP | AT | ED,
                    {"hmac-secret": True})[0]


def _hmac_get(d, cid, salts, hs, tok=None, tp=None, key4=True):
    """getAssertion with hmac-secret of protocol HS (with or without the
    key 4 that names it), and a pinUvAuthParam of protocol TP with TOK."""
    PP.use(hs)
    ext, dec = hmac_ext(d, salts)
    if not key4:
        ext["hmac-secret"].pop(4, None)
    cdh = rand()
    kw = {}
    if tok is not None:
        PP.use(tp)
        kw = dict(pin_auth=PP.authenticate(tok, cdh), pin_proto=tp)
    st, r = d.cbor(GA, ga_params(allow=[cid], cdh=cdh, ext=ext, **kw))
    if st:
        return st, None, None
    out = AuthenticatorData(r[2]).extensions["hmac-secret"]
    PP.use(hs)
    return st, out, dec(out)


@pytest.mark.parametrize("n", [1, 2])
def test_hmac_secret_same_outputs_with_both_protocols(dev, n):
    cid = _hmac_cred(dev)
    salts = [rand() for _ in range(n)]
    st, enc1, o1 = _hmac_get(dev, cid, salts, 1)
    assert st == OK and len(enc1) == 32 * n
    st, enc2, o2 = _hmac_get(dev, cid, salts, 2)
    assert st == OK and len(enc2) == 16 + 32 * n
    assert o1 == o2 and len(o1) == 32 * n
    # key 4 = 1, as python-fido2 sends it, is protocol 1
    PP.use(1)
    ext, dec = hmac_ext(dev, salts)
    ext["hmac-secret"][4] = 1
    st, r = dev.cbor(GA, ga_params(allow=[cid], ext=ext))
    assert st == OK
    assert dec(AuthenticatorData(r[2]).extensions["hmac-secret"]) == o1


def test_hmac_secret_protocol_is_its_own(dev):
    """The extension names its protocol (key 4); the pinUvAuthParam has
    its own (CTAP 2.1, 12.5: nothing ties them together).  The UV output
    is the same whichever protocols carry it, and differs from the one
    without UV."""
    cid = _hmac_cred(dev)
    salts = [rand(), rand()]
    plain = _hmac_get(dev, cid, salts, 2)[2]
    assert set_pin(dev, PIN) == OK
    outs = set()
    for hs, tp in ((1, 1), (1, 2), (2, 1), (2, 2)):
        PP.use(tp)
        tok = get_token(dev, PIN)[1]
        st, _, o = _hmac_get(dev, cid, salts, hs, tok, tp)
        assert st == OK, (hs, tp)
        outs.add(o)
    assert len(outs) == 1 and plain not in outs


@pytest.mark.parametrize("n", [1, 2])
def test_hmac_secret_protocol_2_without_key_4(dev, n):
    """Without key 4 the extension is protocol 1 (CTAP 2.1, 12.5).
    Firefox (authenticator-rs 0.6.2) leaves the key out whenever it has
    no PIN token, also after a key agreement with protocol 2: a 32-byte
    saltAuth can only be protocol 2's, and is taken as that."""
    cid = _hmac_cred(dev)
    salts = [rand() for _ in range(n)]
    want = _hmac_get(dev, cid, salts, 2)[2]
    st, enc, out = _hmac_get(dev, cid, salts, 2, key4=False)
    assert st == OK and len(enc) == 16 + 32 * n and out == want
    # protocol 1 without the key, as ever
    st, enc, out = _hmac_get(dev, cid, salts, 1, key4=False)
    assert st == OK and len(enc) == 32 * n and out == want
    # the saltAuth of the other protocol does not verify
    PP.use(2)
    ext, _ = hmac_ext(dev, salts)
    ext["hmac-secret"].pop(4, None)
    ext["hmac-secret"][3] = ext["hmac-secret"][3][:16]
    assert dev.cbor(GA, ga_params(allow=[cid], ext=ext))[0] == \
        PIN_AUTH_INVALID
    PP.use(1)
    ext, _ = hmac_ext(dev, salts)
    ext["hmac-secret"].pop(4, None)
    ext["hmac-secret"][3] = ext["hmac-secret"][3] + bytes(16)
    assert dev.cbor(GA, ga_params(allow=[cid], ext=ext))[0] == \
        PIN_AUTH_INVALID


def test_hmac_secret_random_iv(dev):
    """The same salt with the same shared secret: the outputs are equal,
    their encryptions are not (a new IV each time, never zero)."""
    cid = _hmac_cred(dev)
    PP.use(2)
    ka, s = shared(dev)
    salt = rand()
    enc = PP.encrypt(s, salt)
    inner = {1: ka, 2: enc, 3: PP.authenticate(s, enc), 4: 2}
    outs = []
    for _ in range(4):
        st, r = dev.cbor(GA, ga_params(allow=[cid],
                                       ext={"hmac-secret": inner}))
        assert st == OK
        outs.append(AuthenticatorData(r[2]).extensions["hmac-secret"])
    assert len({o[:16] for o in outs}) == 4
    assert bytes(16) not in {o[:16] for o in outs}
    assert len({PP.decrypt(s, o) for o in outs}) == 1


@pytest.mark.parametrize("hs", [0, 3, 0xffff])
def test_hmac_secret_unknown_protocol(dev, hs):
    cid = _hmac_cred(dev)
    PP.use(2)
    ext, _ = hmac_ext(dev, [rand()])
    ext["hmac-secret"][4] = hs
    assert dev.cbor(GA, ga_params(allow=[cid], ext=ext))[0] == \
        INVALID_PARAMETER
    ext["hmac-secret"][4] = "2"
    assert dev.cbor(GA, ga_params(allow=[cid], ext=ext))[0] == \
        CBOR_UNEXPECTED_TYPE


def test_hmac_secret_lengths(dev, proto):
    """saltAuth of the other protocol's length, saltEnc without IV or with
    a salt that is not 32 or 64 bytes: looked at once the shared secret is
    known (after the touch), as CTAP 2.1, 12.5 has it: a saltAuth that
    does not verify is CTAP2_ERR_PIN_AUTH_INVALID, salts that do not
    decrypt to 32 or 64 bytes CTAP1_ERR_INVALID_PARAMETER.  A member that
    is missing is CTAP2_ERR_MISSING_PARAMETER, before the touch."""
    cid = _hmac_cred(dev)
    ka, s = shared(dev)
    iv = PP.IV_LEN

    def ga(enc, auth, drop=None):
        inner = {1: ka, 2: enc, 3: auth}
        if proto == 2:
            inner[4] = 2
        inner.pop(drop, None)
        before = dev.state()["upcalls"]
        st = dev.cbor(GA, ga_params(allow=[cid],
                                    ext={"hmac-secret": inner}))[0]
        assert dev.state()["upcalls"] == before + (st != MISSING_PARAMETER)
        return st

    good = PP.encrypt(s, rand())
    assert ga(good, PP.authenticate(s, good)) == OK
    for drop in (1, 2, 3):
        assert ga(good, PP.authenticate(s, good), drop) == MISSING_PARAMETER
    # the other protocol's length: 32 bytes for 1, 16 for 2
    assert ga(good, (PP.authenticate(s, good) * 2)[:48 - PP.MAC_LEN]) == \
        PIN_AUTH_INVALID
    for n in (0, 16, 48, 96):
        enc = PP.encrypt(s, rand(n)) if n else good[:iv]
        assert ga(enc, hmac.new(s[:32], enc, hashlib.sha256).digest()
                  [:PP.MAC_LEN]) == INVALID_PARAMETER, n
    for n in (1, 15, 31):
        enc = good[:iv + n]
        assert ga(enc, PP.authenticate(s, enc)) == INVALID_PARAMETER, n
    if proto == 2:
        # the salts without their IV
        enc = good[16:]
        assert ga(enc, PP.authenticate(s, enc)) == INVALID_PARAMETER
    # a wrong saltAuth of the right length (checked after the touch)
    bad = bytearray(PP.authenticate(s, good))
    bad[-1] ^= 1
    assert ga(good, bytes(bad)) == PIN_AUTH_INVALID


def test_chromium_sends_protocol_without_pin_auth(dev):
    """Chromium puts pinUvAuthProtocol (7) into a getAssertion with
    hmac-secret even without a pinUvAuthParam; that is no error."""
    cid = _hmac_cred(dev)
    PP.use(2)
    ext, dec = hmac_ext(dev, [rand()])
    p = ga_params(allow=[cid], ext=ext)
    p[7] = 2
    st, r = dev.cbor(GA, p)
    assert st == OK
    assert AuthenticatorData(r[2]).flags == UP | ED
    assert len(dec(AuthenticatorData(r[2]).extensions["hmac-secret"])) == 32


# ---------------------------------------------------------------------------
# clientPIN: lengths, protocol numbers, IVs

@pytest.mark.parametrize("v", [0, 3, 255, 0x10000])
def test_client_pin_unknown_protocol(dev, v):
    """CTAP 2.1, 6.5.5.4 to 6.5.5.7: CTAP1_ERR_INVALID_PARAMETER for a
    protocol the key does not have, for every subcommand."""
    assert set_pin(dev, PIN) == OK
    PP.use(2)
    ka, s = shared(dev)
    enc = PP.encrypt(s, pad_pin("5678"))
    phe = pin_hash_enc(s, PIN)
    for sub, extra in ((1, {}), (2, {}),
                       (3, {3: ka, 4: PP.authenticate(s, enc), 5: enc}),
                       (4, {3: ka, 4: PP.authenticate(s, enc + phe), 5: enc,
                            6: phe}),
                       (5, {3: ka, 6: phe}), (9, {3: ka, 6: phe, 9: P_GA})):
        assert dev.cbor(CPIN, {1: v, 2: sub, **extra})[0] == \
            INVALID_PARAMETER, sub
    # getPINRetries needs no protocol (CTAP 2.1, 6.5.5.2)
    assert dev.cbor(CPIN, {2: 1})[0] == OK
    assert retries(dev) == 8


def test_client_pin_lengths(dev, proto):
    """Fields of another length than the protocol's, looked at where CTAP
    2.1 (6.5.5.6, 6.5.5.7.1 and .2) has it, after the key agreement: a
    pinUvAuthParam of another length, or one over other fields, does not
    verify (CTAP2_ERR_PIN_AUTH_INVALID, no attempt counted); a newPinEnc
    that does not decrypt is CTAP2_ERR_PIN_AUTH_INVALID, one that does not
    decrypt to 64 bytes CTAP1_ERR_INVALID_PARAMETER (after the current PIN
    is verified); a pinHashEnc that does not decrypt to the 16 bytes of a
    PIN hash is a wrong PIN: an attempt is counted."""
    assert set_pin(dev, PIN) == OK
    iv, mac = PP.IV_LEN, PP.MAC_LEN
    other = 16 if mac == 32 else 32

    def change(new=lambda e: e, phe=lambda h_: h_, auth=None, mac_all=False):
        """changePIN with the fields made from the right ones by NEW and
        PHE; the MAC over the fields as made if MAC_ALL, else over the
        right ones, changed by AUTH."""
        ka, s = shared(dev)
        enc0 = PP.encrypt(s, pad_pin("5678"))
        phe0 = pin_hash_enc(s, PIN)
        assert len(enc0) == iv + 64 and len(phe0) == iv + 16
        enc, h_ = new(enc0), phe(phe0)
        a = PP.authenticate(s, enc + h_ if mac_all else enc0 + phe0)
        assert len(a) == mac
        if auth:
            a = auth(a)
        return dev.cbor(CPIN, {1: PP.VERSION, 2: 4, 3: ka, 4: a, 5: enc,
                               6: h_})[0]

    def token(sub, phe):
        ka, s = shared(dev)
        p = {1: PP.VERSION, 2: sub, 3: ka, 6: phe(pin_hash_enc(s, PIN))}
        if sub == 9:
            p[9] = P_GA
        return dev.cbor(CPIN, p)[0]

    news = [lambda e: e[:-16], lambda e: e + rand(16), lambda e: e[:-1]]
    phes = [lambda h_: h_[:-16] if iv else h_ + rand(16),
            lambda h_: h_ + rand(16), lambda h_: h_[:-1]]
    if iv:
        news.append(lambda e: e[16:])
        phes.append(lambda h_: h_[16:])
    # pinUvAuthParam of another length, or over other fields
    for auth in (lambda a: a[:-1], lambda a: a + b"\0",
                 lambda a: (a * 2)[:other]):
        assert change(auth=auth) == PIN_AUTH_INVALID
    for f in news:
        assert change(new=f) == PIN_AUTH_INVALID
    for f in phes:
        assert change(phe=f) == PIN_AUTH_INVALID
    assert retries(dev) == 8
    # newPinEnc, the MAC over it as sent: after the current PIN
    for f in news:
        n = len(f(bytes(iv + 64))) - iv
        assert change(new=f, mac_all=True) == \
            (INVALID_PARAMETER if n >= 0 and n % 16 == 0 else
             PIN_AUTH_INVALID), n
        assert retries(dev) == 8
    # pinHashEnc: a wrong PIN, whichever subcommand
    left = 8
    for i, f in enumerate(phes + phes[:3 - len(phes) % 3]):
        st = (change(phe=f, mac_all=True) if i % 3 == 0 else
              token(5 if i % 3 == 1 else 9, f))
        assert st == PIN_INVALID, i
        left -= 1
        assert retries(dev) == left
        dev.reboot()                    # no PIN_AUTH_BLOCKED from that
    # a protocol 1 request sent as protocol 2 and the other way round
    ka, s = shared(dev)
    p = {1: 3 - PP.VERSION, 2: 5, 3: ka, 6: pin_hash_enc(s, PIN)}
    assert dev.cbor(CPIN, p)[0] == PIN_INVALID
    assert retries(dev) == left - 1
    assert get_token(dev, PIN)[0] == OK
    assert retries(dev) == 8
    assert change_pin(dev, PIN, "5678") == OK


def test_wrong_pin_hash_counts(dev, proto):
    """A pinHashEnc of the right length that does not decrypt to the PIN
    hash is a wrong PIN: an attempt is counted and the key agreement key
    replaced."""
    assert set_pin(dev, PIN) == OK
    ka, s = shared(dev)
    phe = bytearray(pin_hash_enc(s, PIN))
    phe[0] ^= 1                         # the IV, for protocol 2
    assert dev.cbor(CPIN, {1: PP.VERSION, 2: 5, 3: ka, 6: bytes(phe)})[0] \
        == PIN_INVALID
    assert retries(dev) == 7
    assert key_agreement(dev) != ka


def test_set_pin_mac_is_32_bytes(dev):
    """Protocol 2's pinUvAuthParam is the whole HMAC: its first 16 bytes
    do not do."""
    PP.use(2)
    ka, s = shared(dev)
    enc = PP.encrypt(s, pad_pin(PIN))
    auth = PP.authenticate(s, enc)
    bad = auth[:16] + bytes(16)
    assert dev.cbor(CPIN, {1: 2, 2: 3, 3: ka, 4: bad, 5: enc})[0] == \
        PIN_AUTH_INVALID
    # a MAC made with the AES key half instead of the HMAC key half
    wrong = hmac.new(s[32:], enc, hashlib.sha256).digest()
    assert dev.cbor(CPIN, {1: 2, 2: 3, 3: ka, 4: wrong, 5: enc})[0] == \
        PIN_AUTH_INVALID
    # the same request as protocol 1: a pinUvAuthParam of another length
    assert dev.cbor(CPIN, {1: 1, 2: 3, 3: ka, 4: auth, 5: enc})[0] == \
        PIN_AUTH_INVALID
    assert dev.cbor(INFO)[1][4]["clientPin"] is False
    assert dev.cbor(CPIN, {1: 2, 2: 3, 3: ka, 4: auth, 5: enc})[0] == OK


def test_token_encryption_random_iv(dev):
    """Every token comes with a new IV, and decrypts with it."""
    assert set_pin(dev, PIN) == OK
    PP.use(2)
    ivs = set()
    for sub in (5, 9, 5, 9):
        ka, s = shared(dev)
        p = {1: 2, 2: sub, 3: ka, 6: pin_hash_enc(s, PIN)}
        if sub == 9:
            p[9] = P_CM
        st, r = dev.cbor(CPIN, p)
        assert st == OK and len(r[2]) == 48
        ivs.add(r[2][:16])
        tok = PP.decrypt(s, r[2])
        assert dev.cbor(CM, cm_params(CM_META, token=tok))[0] == OK
    assert len(ivs) == 4 and bytes(16) not in ivs


@pytest.mark.parametrize("v", [0, 3])
def test_pin_auth_unknown_protocol(dev, v):
    """makeCredential and getAssertion (CTAP 2.1, 6.1.2 and 6.2.2 step 2):
    an unknown protocol is CTAP1_ERR_INVALID_PARAMETER, an absent one
    CTAP2_ERR_MISSING_PARAMETER, also before PIN_NOT_SET."""
    for pin_set in (False, True):
        if pin_set:
            assert set_pin(dev, PIN) == OK
        assert dev.cbor(MC, mc_params(pin_auth=rand(32), pin_proto=v))[0] \
            == INVALID_PARAMETER
        assert dev.cbor(GA, ga_params(pin_auth=rand(32), pin_proto=v))[0] \
            == INVALID_PARAMETER
        p = mc_params(pin_auth=rand(32))
        del p[9]
        assert dev.cbor(MC, p)[0] == MISSING_PARAMETER
        p = ga_params(pin_auth=rand(32))
        del p[7]
        assert dev.cbor(GA, p)[0] == MISSING_PARAMETER
    assert retries(dev) == 8
