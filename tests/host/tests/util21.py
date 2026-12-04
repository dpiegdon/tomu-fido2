# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 David Piegdon <dgit@piegdon.de>
# Part of tomu-fido2, a FIDO2 / U2F firmware for the Tomu.
"""What the CTAP 2.1 tests (test_fido21*.py) add to util.py: the final
credential management command (0x0a), authenticatorSelection (0x0b),
updateUserInformation, and the status codes they need.  Section numbers
are those of the CTAP 2.1 specification (errata edition)."""
from fido2 import cbor

from harness import RK_LAYOUT
from util import *

# Commands (8.1, 6.8, 6.9)
CM2 = 0x0A              # authenticatorCredentialManagement
SELECTION = 0x0B        # authenticatorSelection
CM_PRE = CM             # 0x41, the prototype (6.13)
CM_UPDATE = 7           # updateUserInformation (6.8.6)

# CTAP2_ERR_PIN_REQUIRED (0x36) of CTAP 2.0 is CTAP2_ERR_PUAT_REQUIRED in 2.1
PUAT_REQUIRED = PIN_REQUIRED

# What the firmware stores of a name and a display name: the sizes of the
# fields of a stored credential (store.h, mirrored in harness.RK_LAYOUT).
NAME_MAX = RK_LAYOUT["name"][1]
DISP_MAX = RK_LAYOUT["disp"][1]

PIN = "1234"


def cm_token(d, pin=PIN, rp=None):
    """A PIN token with the cm permission (getPinUvAuthTokenUsingPinWith
    Permissions), bound to RP if given."""
    st, tok = get_token(d, pin, P_CM, rp)
    assert st == OK, hex(st)
    return tok


def legacy_token(d, pin=PIN):
    """A getPinToken (clientPIN subcommand 5) token: by CTAP 2.1,
    6.5.5.7, it has the default permissions mc and ga only."""
    st, tok = get_token(d, pin)
    assert st == OK, hex(st)
    return tok


def cmx(d, cmd, sub, params=None, tok=None, **kw):
    """Credential management command CMD (0x0a or 0x41): (status,
    response)."""
    return d.cbor(cmd, cm_params(sub, params, tok, **kw))


def user_entity(uid, name=None, display=None):
    u = {"id": uid}
    if name is not None:
        u["name"] = name
    if display is not None:
        u["displayName"] = display
    return u


def update(d, cmd, cid, user, tok, **kw):
    """updateUserInformation of the credential CID: status."""
    return cmx(d, cmd, CM_UPDATE, {2: cred_desc(cid), 3: user}, tok, **kw)[0]


def creds(d, cmd, tok, rp):
    """{credential ID: enumerateCredentials entry} of RP, through CMD."""
    st, r = cmx(d, cmd, CM_CRED_BEGIN, {1: h(rp)}, tok)
    if st == NO_CREDENTIALS:
        return {}
    assert st == OK, hex(st)
    out = [r]
    for _ in range(r[9] - 1):
        st, q = cmx(d, cmd, CM_CRED_NEXT)
        assert st == OK, hex(st)
        out.append(q)
    return {c[7]["id"]: c for c in out}


def make_rk(d, rp="example.com", uid=b"user1", tok=None, name="Name",
            display="Display Name", prot=None, alg=-7, hmac=False, rk=True):
    """A credential (resident unless RK is false), with the PIN token TOK
    (a token or a Pin) if given: (credential ID, public key)."""
    ext = {}
    if prot:
        ext["credProtect"] = prot
    if hmac:
        ext["hmac-secret"] = True
    p = mc_params(rp=rp, user=uid, rk=rk, name=name, display=display,
                  params=[{"type": "public-key", "alg": alg}],
                  ext=ext or None)
    if tok is not None:
        p[8], p[9] = pin_auth(tok, p[1]), PP.VERSION
    st, r = d.cbor(MC, p)
    assert st == OK, hex(st)
    flags = UP | AT | (UV if tok is not None else 0) | (ED if ext else 0)
    cid, pub, _ = check_mc(r, rp, p[1], flags, ext or None, alg)
    return cid, pub


def tstr(b):
    """A CBOR text string with the raw bytes B (possibly not UTF-8)."""
    n = len(b)
    if n < 24:
        return bytes([0x60 | n]) + b
    if n < 256:
        return bytes([0x78, n]) + b
    return bytes([0x79, n >> 8, n & 0xff]) + b


def raw_update(cmd, cid, uid, name_raw=None, disp_raw=None, tok=None,
               proto=None):
    """An updateUserInformation request (command byte included) whose
    names are the raw bytes given (None: absent), MACed with TOK over the
    parameters exactly as sent, as pinUvAuthProtocol PROTO (None: PP's)."""
    proto = PP.VERSION if proto is None else proto
    n = 1 + (name_raw is not None) + (disp_raw is not None)
    user = bytes([0xa0 | n]) + tstr(b"id") + cbor.encode(uid)
    if name_raw is not None:
        user += tstr(b"name") + tstr(name_raw)
    if disp_raw is not None:
        user += tstr(b"displayName") + tstr(disp_raw)
    params = b"\xa2\x02" + cbor.encode(cred_desc(cid)) + b"\x03" + user
    auth = PP.authenticate(tok, bytes([CM_UPDATE]) + params)
    return bytes([cmd]) + b"\xa4\x01" + bytes([CM_UPDATE]) + b"\x02" + \
        params + b"\x03" + cbor.encode(proto) + b"\x04" + cbor.encode(auth)
