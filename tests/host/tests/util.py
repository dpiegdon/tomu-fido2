# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 David Piegdon <dgit@piegdon.de>
# Part of tomu-fido2, a FIDO2 / U2F firmware for the Tomu.
"""Request builders and independent verification helpers."""
import hashlib
import os
import re

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey)
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature, encode_dss_signature)
from fido2 import cbor
from fido2.ctap2.pin import PinProtocolV1, PinProtocolV2
from fido2.webauthn import AuthenticatorData

# Commands
MC, GA, INFO, CPIN, RESET, GNA = 1, 2, 4, 6, 7, 8
CM = 0x41               # credential management, CTAP 2.1 prototype

# Credential management sub-commands
CM_META, CM_RP_BEGIN, CM_RP_NEXT, CM_CRED_BEGIN, CM_CRED_NEXT, CM_DELETE = \
    1, 2, 3, 4, 5, 6

# Status codes
OK = 0x00
INVALID_COMMAND = 0x01
INVALID_PARAMETER = 0x02
INVALID_LENGTH = 0x03
CBOR_UNEXPECTED_TYPE = 0x11
INVALID_CBOR = 0x12
MISSING_PARAMETER = 0x14
CREDENTIAL_EXCLUDED = 0x19
UNSUPPORTED_ALGORITHM = 0x26
OPERATION_DENIED = 0x27
KEY_STORE_FULL = 0x28
UNSUPPORTED_OPTION = 0x2B
INVALID_OPTION = 0x2C
KEEPALIVE_CANCEL = 0x2D
NO_CREDENTIALS = 0x2E
USER_ACTION_TIMEOUT = 0x2F
NOT_ALLOWED = 0x30
PIN_INVALID = 0x31
PIN_BLOCKED = 0x32
PIN_AUTH_INVALID = 0x33
PIN_AUTH_BLOCKED = 0x34
PIN_NOT_SET = 0x35
PIN_REQUIRED = 0x36
PIN_POLICY_VIOLATION = 0x37
INVALID_SUBCOMMAND = 0x3E
UNAUTHORIZED_PERMISSION = 0x40
ERR_OTHER = 0x7F

# Permissions of a PIN token (CTAP 2.1, getPinUvAuthTokenUsingPinWithPermissions)
P_MC, P_GA, P_CM, P_BE, P_LBW, P_ACFG = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20

UP, UV, AT, ED = 0x01, 0x04, 0x40, 0x80
ES256 = {"type": "public-key", "alg": -7}
EDDSA = {"type": "public-key", "alg": -8}


# The firmware version the firmware under test was built with
# (version.mk): (major, minor, build), and as getInfo's firmwareVersion.
VERSION = tuple(int(x) for x in re.search(
    r"MAJOR = (\d).*MINOR = (\d).*BUILD = (\d)",
    open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..",
                      "..", "version.mk")).read(), re.S).groups())
FW_VERSION = VERSION[0] << 16 | VERSION[1] << 8 | VERSION[2]


def h(s):
    if isinstance(s, str):
        s = s.encode()
    return hashlib.sha256(s).digest()


def rand(n=32):
    return os.urandom(n)


# ---------------------------------------------------------------------------
# Requests

def mc_params(rp="example.com", user=b"user1", cdh=None, rk=None, uv=None,
              exclude=None, params=None, ext=None, pin_auth=None,
              pin_proto=None, name="Name", display="Display Name"):
    p = {1: cdh or rand(), 2: {"id": rp, "name": rp},
         3: {"id": user, "name": name, "displayName": display},
         4: params if params is not None else [ES256]}
    if exclude is not None:
        p[5] = [{"type": "public-key", "id": c} for c in exclude]
    if ext is not None:
        p[6] = ext
    opt = {}
    if rk is not None:
        opt["rk"] = rk
    if uv is not None:
        opt["uv"] = uv
    if opt:
        p[7] = opt
    if pin_auth is not None:
        p[8] = pin_auth
        p[9] = PP.VERSION if pin_proto is None else pin_proto
    return p


def ga_params(rp="example.com", allow=None, cdh=None, up=None, uv=None,
              ext=None, pin_auth=None, pin_proto=None):
    p = {1: rp, 2: cdh or rand()}
    if allow is not None:
        p[3] = [{"type": "public-key", "id": c} for c in allow]
    if ext is not None:
        p[4] = ext
    opt = {}
    if up is not None:
        opt["up"] = up
    if uv is not None:
        opt["uv"] = uv
    if opt:
        p[5] = opt
    if pin_auth is not None:
        p[6] = pin_auth
        p[7] = PP.VERSION if pin_proto is None else pin_proto
    return p


# ---------------------------------------------------------------------------
# Verification (independent of the firmware: python cryptography)

def cose_pub(cose, alg=None):
    """The public key in a COSE_Key: P-256 for ES256 (-7), Ed25519 for
    EdDSA (-8); with ALG, it must be that one."""
    assert alg in (None, cose[3])
    if cose[3] == -8:
        assert set(cose) == {1, 3, -1, -2}
        assert cose[1] == 1 and cose[-1] == 6 and len(cose[-2]) == 32
        return Ed25519PublicKey.from_public_bytes(cose[-2])
    assert set(cose) == {1, 3, -1, -2, -3}
    assert cose[1] == 2 and cose[3] == -7 and cose[-1] == 1
    assert len(cose[-2]) == 32 and len(cose[-3]) == 32
    # Raises if the point is not on P-256.
    return ec.EllipticCurvePublicNumbers(
        int.from_bytes(cose[-2], "big"), int.from_bytes(cose[-3], "big"),
        ec.SECP256R1()).public_key()


def verify_sig(pub, msg, sig):
    if isinstance(pub, Ed25519PublicKey):
        # EdDSA: R || S, nothing else (RFC 8032, COSE and WebAuthn).
        assert len(sig) == 64
        pub.verify(sig, msg)
        return
    # Strict, minimal DER.
    assert len(sig) <= 72
    r, s = decode_dss_signature(sig)
    assert encode_dss_signature(r, s) == sig, "non-minimal DER signature"
    pub.verify(sig, msg, ec.ECDSA(hashes.SHA256()))


def raw_pub(pub):
    """Comparable form of a public key of either kind."""
    return pub.public_bytes(serialization.Encoding.X962
                            if isinstance(pub, ec.EllipticCurvePublicKey)
                            else serialization.Encoding.Raw,
                            serialization.PublicFormat.UncompressedPoint
                            if isinstance(pub, ec.EllipticCurvePublicKey)
                            else serialization.PublicFormat.Raw)


def ed25519_pub(seed):
    """The Ed25519 public key of a 32-byte private key (seed)."""
    return Ed25519PrivateKey.from_private_bytes(seed).public_key()


def check_mc(resp, rp, cdh, flags=UP | AT, ext=None, alg=-7):
    """Verify a makeCredential response made with ALG (COSE: -7 ES256,
    -8 EdDSA); returns (cred_id, pubkey, ad)."""
    assert set(resp.keys()) == {1, 2, 3}
    assert resp[1] == "packed"
    adb = resp[2]
    ad = AuthenticatorData(adb)
    assert ad.rp_id_hash == h(rp)
    assert ad.flags == flags, hex(ad.flags)
    cd = ad.credential_data
    assert cd is not None
    assert len(cd.aaguid) == 16
    assert bytes(cd.aaguid) == bytes.fromhex("941516fd44feda7aa5cd1a1c73be58da")
    assert len(cd.credential_id) == 64
    pub = cose_pub(dict(cd.public_key), alg)
    att = resp[3]
    assert set(att.keys()) == {"alg", "sig"}, "self attestation has no x5c"
    assert att["alg"] == alg
    verify_sig(pub, adb + cdh, att["sig"])
    # And fido2's own verifier agrees.
    from fido2.attestation import PackedAttestation
    PackedAttestation().verify(att, ad, cdh)
    if ext is None:
        assert ad.extensions is None
    else:
        assert ad.extensions == ext
    return bytes(cd.credential_id), pub, ad


def check_ga(resp, rp, cdh, pub, flags):
    """Verify a getAssertion response; returns AuthenticatorData."""
    assert resp[1]["type"] == "public-key"
    adb = resp[2]
    ad = AuthenticatorData(adb)
    assert ad.rp_id_hash == h(rp)
    assert ad.flags == flags, "flags %#x != %#x" % (ad.flags, flags)
    assert ad.credential_data is None
    verify_sig(pub, adb + cdh, resp[3])
    return ad


# ---------------------------------------------------------------------------
# PIN/UV auth protocol, host side: fido2's own implementations.

PROTOCOLS = {1: PinProtocolV1, 2: PinProtocolV2}


class Protocol:
    """The PIN/UV auth protocol the helpers below use (PP): 1, unless a
    test selects another one with the `proto` fixture (conftest.py) or
    PP.use ().  Behaves as fido2's PinProtocolV1 / V2 (VERSION, encrypt,
    authenticate, ...), so it can be handed to fido2's ClientPin and
    CredentialManagement."""

    def __init__(self, version=1):
        self.use(version)

    def use(self, version):
        self.impl = PROTOCOLS[version]()

    def __getattr__(self, name):
        return getattr(self.impl, name)

    @property
    def MAC_LEN(self):
        """Length of pinUvAuthParam and saltAuth."""
        return 16 if self.VERSION == 1 else 32

    @property
    def IV_LEN(self):
        """Length of the IV before every ciphertext."""
        return 0 if self.VERSION == 1 else 16


PP = Protocol()


def key_agreement(d):
    st, r = d.cbor(CPIN, {1: PP.VERSION, 2: 2})
    assert st == OK, hex(st)
    assert set(r.keys()) == {1}
    k = r[1]
    assert k[1] == 2 and k[3] == -25 and k[-1] == 1
    return k


def shared(d):
    """(platform COSE key, shared secret)"""
    return PP.encapsulate(key_agreement(d))


def pin_hash_enc(secret, pin):
    return PP.encrypt(secret, h(pin)[:16])


def pad_pin(pin, size=64):
    b = pin.encode() if isinstance(pin, str) else pin
    return b + b"\0" * (size - len(b))


def set_pin(d, pin):
    ka, s = shared(d)
    enc = PP.encrypt(s, pad_pin(pin))
    st, _ = d.cbor(CPIN, {1: PP.VERSION, 2: 3, 3: ka,
                          4: PP.authenticate(s, enc), 5: enc})
    return st


def change_pin(d, old, new):
    ka, s = shared(d)
    enc = PP.encrypt(s, pad_pin(new))
    phe = pin_hash_enc(s, old)
    st, _ = d.cbor(CPIN, {1: PP.VERSION, 2: 4, 3: ka,
                          4: PP.authenticate(s, enc + phe), 5: enc, 6: phe})
    return st


def get_token(d, pin, perm=None, rp=None):
    """(status, token or None): getPINToken (5); with PERM,
    getPinUvAuthTokenUsingPinWithPermissions (9), with rpId RP if given."""
    ka, s = shared(d)
    p = {1: PP.VERSION, 2: 5, 3: ka, 6: pin_hash_enc(s, pin)}
    if perm is not None:
        p[2], p[9] = 9, perm
    if rp is not None:
        p[10] = rp
    st, r = d.cbor(CPIN, p)
    if st:
        return st, None
    assert set(r.keys()) == {2}
    assert len(r[2]) == 32 + PP.IV_LEN
    tok = PP.decrypt(s, r[2])
    assert len(tok) == 32
    return st, tok


def retries(d):
    st, r = d.cbor(CPIN, {1: PP.VERSION, 2: 1})
    assert st == OK
    assert set(r.keys()) == {3}
    return r[3]


class Pin:
    """The PIN as a client uses it: a new token for every request.  A
    token is used up by a request with a touch, bound to the RP of its
    first use, and replaced by the next one handed out; pin_auth () and
    cm_params () take a Pin where they take a token, and get one for
    each request (with getPINToken, or as get_token () with PERM and
    RP)."""

    def __init__(self, d, pin, perm=None, rp=None):
        self.d, self.pin, self.perm, self.rp = d, pin, perm, rp

    def __call__(self):
        st, tok = get_token(self.d, self.pin, self.perm, self.rp)
        assert st == OK, hex(st)
        return tok


def pin_auth(token, cdh):
    """pinAuth over CDH with TOKEN (a token, or a Pin)."""
    if callable(token):
        token = token()
    return PP.authenticate(token, cdh)


def hmac_ext(d, salts, extra=None):
    """Build an hmac-secret GA extension; returns (ext, decrypt function)."""
    ka, s = shared(d)
    salt = b"".join(salts)
    enc = PP.encrypt(s, salt)
    inner = {1: ka, 2: enc, 3: PP.authenticate(s, enc)}
    if PP.VERSION != 1:
        inner[4] = PP.VERSION
    if extra:
        inner.update(extra)
    return {"hmac-secret": inner}, (lambda out: PP.decrypt(s, out))


# ---------------------------------------------------------------------------
# Credential management (prototype 0x41), built by hand so that tests can
# get every field wrong.

def cm_params(sub, params=None, token=None, auth=None, proto="PP"):
    """Request map; with TOKEN (a token, or a Pin), pinUvAuthParam is
    authenticate (token, sub || cbor(params)) of PP; PROTO is
    pinUvAuthProtocol ("PP": PP's, None: absent)."""
    if callable(token):
        token = token()
    p = {1: sub}
    if params is not None:
        p[2] = params
    if token is not None and auth is None:
        msg = bytes([sub]) + (cbor.encode(params) if params is not None
                              else b"")
        auth = PP.authenticate(token, msg)
    if auth is not None:
        p[4] = auth
        if proto is not None:
            p[3] = PP.VERSION if proto == "PP" else proto
    return p


def cred_desc(cid):
    return {"id": cid, "type": "public-key"}
