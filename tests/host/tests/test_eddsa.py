# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 David Piegdon <dgit@piegdon.de>
# Part of tomu-fido2, a FIDO2 / U2F firmware for the Tomu.
"""EdDSA (Ed25519, COSE -8) credentials at the CTAP2 level: the choice of
the algorithm, makeCredential and getAssertion for every kind of
credential, PIN, credProtect and hmac-secret, credential management of
mixed stores, the key derivation and the stored record, and that an ID of
one algorithm is never taken for the other."""
import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from fido2.ctap2 import Ctap2
from fido2.ctap2.credman import CredentialManagement

from harness import Direct, DirectDevice, rk_fields
from util import *

PIN = "1234"
RK_VALID = 0x32464B52


def make(d, alg=-8, rk=None, tok=None, prot=None, hs=False, rp="example.com",
         user=b"user1", params=None, **kw):
    """makeCredential with PARAMS (default: only ALG); checks the response
    and returns (credential ID, public key, authenticator data)."""
    ext = {}
    if prot is not None:
        ext["credProtect"] = prot
    if hs:
        ext["hmac-secret"] = True
    p = mc_params(rp=rp, user=user, rk=rk, ext=ext or None,
                  params=params or [{"type": "public-key", "alg": alg}], **kw)
    if tok is not None:
        p[8], p[9] = pin_auth(tok, p[1]), 1
    st, r = d.cbor(MC, p)
    assert st == OK, hex(st)
    flags = UP | AT | (UV if tok is not None else 0) | (ED if ext else 0)
    return check_mc(r, rp, p[1], flags, ext or None, alg)


def ga(d, allow=None, tok=None, rp="example.com", up=None, ext=None, cdh=None):
    """(status, response, clientDataHash)"""
    cdh = cdh or rand()
    p = ga_params(rp=rp, allow=allow, cdh=cdh, up=up, ext=ext)
    if tok is not None:
        p[6], p[7] = pin_auth(tok, cdh), 1
    st, r = d.cbor(GA, p)
    return st, r, cdh


def with_pin(d):
    """Set the PIN; returns it as a client uses it (a fresh token for
    every request)."""
    assert set_pin(d, PIN) == OK
    return Pin(d, PIN)


def hm(key, *parts):
    import hmac as _hmac
    return _hmac.new(key, b"".join(parts), "sha256").digest()


def flash_with_key(path, dk, rk_pages=4):
    img = bytearray(b"\xff" * ((3 + rk_pages) * 1024))
    img[0:64] = dk + h(dk)
    with open(path, "wb") as f:
        f.write(img)


# ---------------------------------------------------------------------------
# Which algorithm

@pytest.mark.parametrize("params,alg", [
    ([EDDSA, ES256], -8),
    ([ES256, EDDSA], -7),
    ([EDDSA], -8),
    ([ES256], -7),
    ([{"type": "public-key", "alg": -257}, EDDSA, ES256], -8),
    ([{"type": "foo", "alg": -8}, ES256, EDDSA], -7),
    ([{"type": "public-key", "alg": -8, "extra": 1}], -8),
])
def test_first_supported_algorithm(dev, params, alg):
    cid, pub, _ = make(dev, alg, params=params)
    st, r, cdh = ga(dev, [cid])
    assert st == OK
    check_ga(r, "example.com", cdh, pub, UP)


@pytest.mark.parametrize("params", [
    [{"type": "public-key", "alg": -257}],
    [{"type": "public-key", "alg": -35}, {"type": "public-key", "alg": -36}],
    [{"type": "foo", "alg": -8}],
    [],
])
def test_unsupported_algorithm(dev, params):
    st, _ = dev.cbor(MC, mc_params(params=params))
    assert st == UNSUPPORTED_ALGORITHM


def test_get_info_algorithms(dev):
    info = Ctap2(DirectDevice(dev)).info
    assert [a["alg"] for a in info.algorithms] == [-7, -8]


# ---------------------------------------------------------------------------
# makeCredential / getAssertion

def test_non_resident(dev):
    cid, pub, ad = make(dev)
    assert isinstance(pub, Ed25519PublicKey)
    assert len(cid) == 64
    # 37 + 16 + 2 + 64 + 42 (COSE_Key: kty, alg, crv, x)
    assert len(bytes(ad)) == 161
    cose = dict(ad.credential_data.public_key)
    assert cose == {1: 1, 3: -8, -1: 6, -2: raw_pub(pub)}
    counters = []
    for _ in range(3):
        st, r, cdh = ga(dev, [rand(64), cid])
        assert st == OK
        assert set(r) == {1, 2, 3}
        assert r[1] == {"id": cid, "type": "public-key"}
        counters.append(check_ga(r, "example.com", cdh, pub, UP).counter)
    assert counters[0] < counters[1] < counters[2]
    # another RP does not know it
    assert ga(dev, [cid], rp="other.example")[0] == NO_CREDENTIALS
    # nor an ID with one bit changed, in either half
    for i in (0, 31, 32, 63):
        bad = bytearray(cid)
        bad[i] ^= 1
        assert ga(dev, [bytes(bad)])[0] == NO_CREDENTIALS


def test_signature_is_deterministic(dev):
    """Ed25519 signs the same data the same way (RFC 8032); the counter
    in the authenticator data makes every assertion's data different."""
    cid, pub, _ = make(dev)
    cdh = rand()
    st, r1, _ = ga(dev, [cid], cdh=cdh)
    st, r2, _ = ga(dev, [cid], cdh=cdh)
    assert r1[2] != r2[2] and r1[3] != r2[3]
    pub.verify(r1[3], r1[2] + cdh)
    pub.verify(r2[3], r2[2] + cdh)


def test_up_false(dev):
    cid, pub, _ = make(dev)
    before = dev.state()["upcalls"]
    st, r, cdh = ga(dev, [cid], up=False)
    assert st == OK
    check_ga(r, "example.com", cdh, pub, 0)
    assert dev.state()["upcalls"] == before


def test_exclude_list(dev):
    cid, _, _ = make(dev)
    # excluded whatever algorithm the new one would get
    for params in ([EDDSA], [ES256]):
        st, _ = dev.cbor(MC, mc_params(exclude=[cid], params=params))
        assert st == CREDENTIAL_EXCLUDED
    st, _ = dev.cbor(MC, mc_params(exclude=[cid], rp="other.example",
                                   params=[EDDSA]))
    assert st == OK


def test_resident_and_next_assertion(dev):
    """Discovery and getNextAssertion over a mix of ES256 and EdDSA
    passkeys of one RP: each signs with its own algorithm."""
    made = {}
    for i, alg in enumerate([-8, -7, -8, -7]):
        cid, pub, _ = make(dev, alg, rk=True, user=b"u%d" % i)
        made[cid] = (alg, pub, b"u%d" % i)
    st, r, cdh = ga(dev)
    assert st == OK and r[5] == 4
    seen = []
    while True:
        alg, pub, user = made[r[1]["id"]]
        check_ga(r, "example.com", cdh, pub, UP)
        assert len(r[3]) == 64 if alg == -8 else r[3][0] == 0x30
        assert r[4] == {"id": user}
        seen.append(r[1]["id"])
        if len(seen) == 4:
            break
        st, r = dev.cbor(GNA)
        assert st == OK
    assert seen == list(made)[::-1]         # newest first
    assert dev.cbor(GNA)[0] == NOT_ALLOWED
    # by ID as well
    for cid, (alg, pub, _) in made.items():
        st, r, cdh = ga(dev, [cid])
        assert st == OK
        check_ga(r, "example.com", cdh, pub, UP)


def test_resident_replaces_other_algorithm(dev):
    """A new passkey for the same account replaces the old one, whatever
    the algorithms."""
    old, _, _ = make(dev, -7, rk=True, user=b"same")
    new, pub, _ = make(dev, -8, rk=True, user=b"same")
    assert ga(dev, [old])[0] == NO_CREDENTIALS
    st, r, cdh = ga(dev)
    assert st == OK and r[1]["id"] == new and 5 not in r
    check_ga(r, "example.com", cdh, pub, UP)
    newer, pub2, _ = make(dev, -7, rk=True, user=b"same")
    assert ga(dev, [new])[0] == NO_CREDENTIALS
    st, r, cdh = ga(dev)
    assert r[1]["id"] == newer
    check_ga(r, "example.com", cdh, pub2, UP)


def test_with_pin(dev):
    tok = with_pin(dev)
    st, _ = dev.cbor(MC, mc_params(params=[EDDSA], rk=True))
    assert st == PIN_REQUIRED
    # non-discoverable: without the PIN (makeCredUvNotRqd), no UV flag
    p = mc_params(params=[EDDSA])
    st, r = dev.cbor(MC, p)
    assert st == OK
    cid0, pub0, _ = check_mc(r, "example.com", p[1], UP | AT, alg=-8)
    st, r, cdh = ga(dev, [cid0])
    check_ga(r, "example.com", cdh, pub0, UP)
    cid, pub, _ = make(dev, rk=True, tok=tok, user=b"pinned")
    cid2, pub2, _ = make(dev, tok=tok)
    # discovery needs the PIN
    assert ga(dev)[0] == NO_CREDENTIALS
    st, r, cdh = ga(dev, tok=tok)
    assert st == OK
    check_ga(r, "example.com", cdh, pub, UP | UV)
    assert r[4] == {"id": b"pinned", "name": "Name",
                    "displayName": "Display Name"}
    # a known ID works without it, with it it gets UV
    st, r, cdh = ga(dev, [cid2])
    check_ga(r, "example.com", cdh, pub2, UP)
    st, r, cdh = ga(dev, [cid2], tok=tok)
    check_ga(r, "example.com", cdh, pub2, UP | UV)


@pytest.mark.parametrize("rk", [False, True])
def test_cred_protect_3(dev, rk):
    tok = with_pin(dev)
    cid, pub, _ = make(dev, rk=rk, tok=tok, prot=3)
    assert ga(dev, [cid])[0] == NO_CREDENTIALS
    if rk:
        assert ga(dev)[0] == NO_CREDENTIALS
    st, r, cdh = ga(dev, [cid], tok=tok)
    assert st == OK
    check_ga(r, "example.com", cdh, pub, UP | UV)
    # found with a pinAuth and no touch, and then verifies nobody
    st, r, cdh = ga(dev, [cid], tok=tok, up=False)
    assert st == OK
    check_ga(r, "example.com", cdh, pub, 0)
    if rk:
        st, r, cdh = ga(dev, tok=tok)
        assert st == OK and r[1]["id"] == cid
        check_ga(r, "example.com", cdh, pub, UP | UV)


def test_cred_protect_3_without_pin(dev):
    cid, pub, _ = make(dev, prot=3)
    assert ga(dev, [cid])[0] == NO_CREDENTIALS
    # does not exclude without UV (CTAP 2.1, 6.1.2)
    st, _ = dev.cbor(MC, mc_params(exclude=[cid], params=[EDDSA]))
    assert st == OK
    tok = with_pin(dev)
    st, r, cdh = ga(dev, [cid], tok=tok)
    assert st == OK
    check_ga(r, "example.com", cdh, pub, UP | UV)


@pytest.mark.parametrize("prot", [1, 2])
def test_cred_protect_1_2(dev, prot):
    cid, pub, _ = make(dev, rk=True, prot=prot)
    st, r, cdh = ga(dev)
    assert (st == OK) == (prot == 1)
    st, r, cdh = ga(dev, [cid])
    assert st == OK
    check_ga(r, "example.com", cdh, pub, UP)


@pytest.mark.parametrize("rk", [False, True])
def test_hmac_secret(dev, rk):
    cid, pub, _ = make(dev, rk=rk, hs=True)
    salt1, salt2 = rand(), rand()
    outs = []
    for salts in ([salt1], [salt1, salt2]):
        ext, dec = hmac_ext(dev, salts)
        st, r, cdh = ga(dev, [cid], ext=ext)
        assert st == OK
        ad = check_ga(r, "example.com", cdh, pub, UP | ED)
        outs.append(dec(ad.extensions["hmac-secret"]))
    assert len(outs[0]) == 32 and len(outs[1]) == 64
    assert outs[1][:32] == outs[0]
    # the "UV" secret is another one
    tok = with_pin(dev)
    ext, dec = hmac_ext(dev, [salt1])
    st, r, cdh = ga(dev, [cid], ext=ext, tok=tok)
    ad = check_ga(r, "example.com", cdh, pub, UP | UV | ED)
    assert dec(ad.extensions["hmac-secret"]) != outs[0]
    # never without a touch
    ext, _ = hmac_ext(dev, [salt1])
    assert ga(dev, [cid], ext=ext, up=False)[0] == UNSUPPORTED_OPTION


def test_largest_responses_fit(dev):
    """Every extension, the longest user data, a long RP ID."""
    rp = "x" * 200 + ".example"
    tok = with_pin(dev)
    cid, pub, _ = make(dev, rk=True, tok=tok, prot=2, hs=True, rp=rp,
                       user=rand(64), name="n" * 100, display="d" * 100)
    ext, dec = hmac_ext(dev, [rand(), rand()])
    st, r, cdh = ga(dev, rp=rp, ext=ext, tok=tok)
    assert st == OK
    check_ga(r, rp, cdh, pub, UP | UV | ED)


# ---------------------------------------------------------------------------
# Credential management

def test_credman_mixed(dev):
    tok = with_pin(dev)
    made = {}
    for i, (rp, alg) in enumerate([("a.example", -8), ("a.example", -7),
                                   ("b.example", -7), ("c.example", -8)]):
        cid, pub, _ = make(dev, alg, rk=True, tok=tok, rp=rp,
                           user=b"u%d" % i, prot=1 + i % 3)
        made[cid] = (rp, alg, pub, 1 + i % 3)
    cm = CredentialManagement(Ctap2(DirectDevice(dev)), PP,
                              Pin(dev, PIN, P_CM)())
    assert cm.get_metadata()[1] == 4
    rps = {r[3]["id"] for r in cm.enumerate_rps()}
    assert rps == {"a.example", "b.example", "c.example"}
    listed = {}
    for rp in rps:
        for c in cm.enumerate_creds(h(rp)):
            cid = c[7]["id"]
            rp_, alg, pub, prot = made[cid]
            assert rp_ == rp and c[10] == prot
            key = cose_pub(dict(c[8]), alg)
            assert raw_pub(key) == raw_pub(pub)
            if alg == -8:
                assert dict(c[8]) == {1: 1, 3: -8, -1: 6, -2: raw_pub(pub)}
            listed[cid] = c
    assert set(listed) == set(made)
    # delete an EdDSA one: gone, the others stay
    victim = next(c for c, v in made.items() if v[1] == -8)
    cm.delete_cred(listed[victim][7])
    assert cm.get_metadata()[1] == 3
    assert ga(dev, [victim], rp=made[victim][0], tok=tok)[0] == NO_CREDENTIALS
    for cid, (rp, alg, pub, _) in made.items():
        if cid != victim:
            st, r, cdh = ga(dev, [cid], rp=rp, tok=tok)
            assert st == OK
            check_ga(r, rp, cdh, pub, UP | UV)


# ---------------------------------------------------------------------------
# Key derivation, record format, algorithm confusion

DK = bytes(range(32))
RP = "crede:"
NONCE = bytes(range(100, 132))
# HMAC-SHA-256 (DK, SHA-256 (RP) || NONCE || 0x20) and what follows
ED_CRED_ID_KAT = ("9b0870837bbbc04771bce40172b4dfe539487f515b966496165b80162deda8e5"
                  "6465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f80818283")
ED_PUB_KAT = "32ac34262f9975cc093efd8e95706d050bfbe7c6e61aabe41051f38ff968f203"
ED_HMAC_SECRET_KAT = "9ccc45d7905e5b76b96874cdf044cc45936b5cc1e205414885a9862fa0cf092f"


def ed_ids(kind):
    """(seed, credential ID) of the Ed25519 credential NONCE of KIND (the
    domain byte) for RP under DK."""
    seed = hm(DK, h(RP), NONCE, bytes([kind]))
    return seed, hm(DK, seed, h(RP)) + NONCE


def es_ids(kind):
    priv = hm(DK, h(RP), NONCE, bytes([kind]) if kind else b"")
    return priv, hm(DK, priv, h(RP)) + NONCE


@pytest.fixture
def kdev(tmp_path):
    path = str(tmp_path / "flash.bin")
    flash_with_key(path, DK)
    d = Direct(rk_pages=4, flash=path)
    yield d
    d.stop()


def test_derivation(kdev):
    """The derivation is an interface (see DESIGN.md): pinned against an
    independent implementation and against constants."""
    d = kdev
    seed, cid = ed_ids(0x20)
    pub = ed25519_pub(seed)
    assert cid.hex() == ED_CRED_ID_KAT
    assert raw_pub(pub).hex() == ED_PUB_KAT
    salt = bytes(range(200, 232))
    ext, dec = hmac_ext(d, [salt])
    st, r, cdh = ga(d, [cid], rp=RP, ext=ext)
    assert st == OK
    ad = check_ga(r, RP, cdh, pub, UP | ED)
    out = dec(ad.extensions["hmac-secret"])
    assert out == hm(hm(DK, cid[:32], b"\x00"), salt)
    assert out.hex() == ED_HMAC_SECRET_KAT
    # the credentials the firmware makes follow the scheme, every kind
    tok = with_pin(d)
    for rk, prot, kind in [(False, None, 0x20), (False, 2, 0x20),
                           (False, 3, 0x23), (True, None, 0x31),
                           (True, 2, 0x32), (True, 3, 0x33)]:
        cid, pub, _ = make(d, rk=rk, prot=prot, tok=tok, rp=RP,
                           user=b"k%d%s" % (rk, str(prot).encode()))
        seed = hm(DK, h(RP), cid[32:], bytes([kind]))
        assert cid[:32] == hm(DK, seed, h(RP))
        assert raw_pub(pub) == raw_pub(ed25519_pub(seed))


def test_no_algorithm_confusion(kdev):
    """The same nonce makes different credentials for ES256 and EdDSA;
    each ID signs only with its own algorithm and key, and an ID made for
    one algorithm is not accepted as the other's."""
    d = kdev
    tok = with_pin(d)
    for kind in (0, 3):
        es_priv, es_id = es_ids(kind)
        ed_seed, ed_id = ed_ids(0x20 | kind)
        assert es_id != ed_id
        for cid, pub in [(es_id, ec.derive_private_key(
                              int.from_bytes(es_priv, "big"),
                              ec.SECP256R1()).public_key()),
                         (ed_id, ed25519_pub(ed_seed))]:
            st, r, cdh = ga(d, [cid], rp=RP, tok=tok)
            assert st == OK
            check_ga(r, RP, cdh, pub, UP | UV)
        # the other kinds of the same nonce are other credentials
        _, other = ed_ids(0x20 | (kind ^ 3))
        st, r, _ = ga(d, [other], rp=RP, tok=tok)
        assert st == OK and r[1]["id"] == other
    # resident IDs: accepted only with a slot of the same algorithm
    _, ed_rk = ed_ids(0x31)
    es_priv, es_rk = es_ids(0x11)
    assert ga(d, [ed_rk], rp=RP)[0] == NO_CREDENTIALS
    assert ga(d, [es_rk], rp=RP)[0] == NO_CREDENTIALS
    slot = bytearray(256)
    slot[0:4] = RK_VALID.to_bytes(4, "little")
    slot[4:36] = h(RP)
    slot[36:68] = NONCE
    slot[68] = 1
    slot[71] = 1 << 6                   # credProtect 1, no RP ID stored
    slot[152] = 0x75
    d.rk_write_raw(0, bytes(slot))      # alg bits 0: ES256, as in 1.0.x
    assert ga(d, [es_rk], rp=RP)[0] == OK
    assert ga(d, [ed_rk], rp=RP)[0] == NO_CREDENTIALS
    slot[70] = 1 << 6                   # alg 1: Ed25519
    d.rk_write_raw(1, bytes(slot))
    # slot 0 (ES256) comes first for this nonce: the Ed25519 ID is
    # checked against it and refused
    assert ga(d, [ed_rk], rp=RP)[0] == NO_CREDENTIALS
    assert d.rk_remove(0) == 0
    seed, _ = ed_ids(0x31)
    st, r, cdh = ga(d, [ed_rk], rp=RP)
    assert st == OK
    check_ga(r, RP, cdh, ed25519_pub(seed), UP)
    assert ga(d, [es_rk], rp=RP)[0] == NO_CREDENTIALS


@pytest.mark.parametrize("alg_bits", [2, 3])
def test_unknown_algorithm_is_dead(kdev, alg_bits):
    d = kdev
    slot = bytearray(256)
    slot[0:4] = RK_VALID.to_bytes(4, "little")
    slot[4:36] = h(RP)
    slot[36:68] = NONCE
    slot[68] = 1
    slot[70] = alg_bits << 6
    slot[71] = 1 << 6
    slot[152] = 0x75
    d.rk_write_raw(0, bytes(slot))
    for kind in (0x11, 0x31):
        cid = hm(DK, hm(DK, h(RP), NONCE, bytes([kind])), h(RP)) + NONCE
        assert ga(d, [cid], rp=RP)[0] == NO_CREDENTIALS
    assert ga(d, rp=RP)[0] == NO_CREDENTIALS
    tok = with_pin(d)
    st, r = d.cbor(CM, cm_params(CM_META, token=tok))
    assert st == OK and r[1] == 0
    # garbage collection reclaims it
    make(d, rk=True, rp=RP, tok=tok)
    assert all(rk_fields(s)["alg"] in (0, 1)
               for _, m, s in d.rk_slots() if m == RK_VALID)


def test_record(dev):
    """A resident EdDSA credential is stored with the algorithm bits 1
    next to the display name length; ES256 ones keep 0, as before."""
    for alg, user in [(-8, b"ed"), (-7, b"es")]:
        make(dev, alg, rk=True, user=user, display="D" * 36)
    recs = {rk_fields(s)["uid"]: rk_fields(s)
            for _, m, s in dev.rk_slots() if m == RK_VALID}
    assert recs[b"ed"]["alg"] == 1 and recs[b"es"]["alg"] == 0
    assert recs[b"ed"]["disp"] == b"D" * 36
    assert recs[b"ed"]["disp_len"][0] == 36 | 1 << 6
    assert recs[b"es"]["disp_len"][0] == 36
