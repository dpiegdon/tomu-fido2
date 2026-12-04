# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 David Piegdon <dgit@piegdon.de>
# Part of tomu-fido2, a FIDO2 / U2F firmware for the Tomu.
"""updateUserInformation (CTAP 2.1, 6.8.6): credential management
subcommand 7, through the final command 0x0a and the prototype 0x41.

It replaces a passkey's user name and display name; a name that is
absent or empty is removed.  Nothing else of the credential changes: its
ID, key, algorithm, credProtect level and hmac-secret outputs stay, and
the user ID must be the one stored.  Names are stored as by
makeCredential (DESIGN.md): text that is not acceptable is not stored,
long names are cut at a character boundary.  A power loss leaves the old
or the new names, never neither, and never costs a slot."""
import pytest
from fido2 import cbor

from harness import Direct, PowerLoss, capacity, rk_fields
from util21 import *
from test_credman import BAD_TEXT, GOOD_TEXT
from test_robust import JUNK, Raw, complete, enc

RP = "example.com"
UID = b"alice"
OLD = {"id": UID, "name": "alice", "displayName": "Alice A"}
RK_VALID = 0x32464B52


@pytest.fixture(params=[CM2, CM_PRE], ids=["0x0a", "0x41"])
def cmd(request):
    return request.param


def with_pin(d):
    assert set_pin(d, PIN) == OK


def setup(d, **kw):
    """PIN set, one passkey with the names of OLD: (credential ID, public
    key)."""
    with_pin(d)
    return make_rk(d, RP, UID, Pin(d, PIN), name=OLD["name"],
                   display=OLD["displayName"], **kw)


def user_of(d, cid, rp=RP, cmd=CM2, tok=None):
    """The user entity credential management lists for CID; without TOK
    with a new token, which replaces the one before."""
    return creds(d, cmd, tok or cm_token(d), rp)[cid][6]


def ga_pin(d, cdh=None, rp=RP, allow=None, ext=None):
    """getAssertion with the PIN: (status, response, clientDataHash)."""
    cdh = cdh or rand()
    st, r = d.cbor(GA, ga_params(rp=rp, cdh=cdh, allow=allow, ext=ext,
                                 pin_auth=pin_auth(Pin(d, PIN), cdh)))
    return st, r, cdh


def trunc(s, n):
    """The first N bytes of S, without a cut character."""
    return s.encode()[:n].decode(errors="ignore")


# ---------------------------------------------------------------------------

def test_replaces_names(dev, cmd, proto):
    cid, pub = setup(dev)
    tok = cm_token(dev)
    new = {"id": UID, "name": "bob", "displayName": "Bob B"}
    assert update(dev, cmd, cid, new, tok) == OK
    for restart in (False, True):
        if restart:
            dev.restart()                       # it is stored
            tok = cm_token(dev)
        (e,) = creds(dev, cmd, tok, RP).values()
        assert e[6] == new
        assert e[7] == cred_desc(cid)
        assert raw_pub(cose_pub(e[8])) == raw_pub(pub)
        assert e[10] == 1
        # what a getAssertion with the PIN returns
        st, r, cdh = ga_pin(dev)
        assert st == OK, hex(st)
        assert r[1]["id"] == cid and r[4] == new
        check_ga(r, RP, cdh, pub, UP | UV)
        # without the PIN: the user ID only, as before (DESIGN.md)
        cdh = rand()
        st, r = dev.cbor(GA, ga_params(rp=RP, cdh=cdh, allow=[cid]))
        assert st == OK and r[4] == {"id": UID}
        check_ga(r, RP, cdh, pub, UP)
        assert len(dev.rk_valid()) == 1, "one record"
    # credential management does not use the token up (the getAssertion
    # above replaced the token)
    tok = cm_token(dev)
    assert update(dev, cmd, cid, OLD, tok) == OK
    assert update(dev, cmd, cid, OLD, tok) == OK
    assert user_of(dev, cid) == OLD
    assert retries(dev) == 8


def test_absent_or_empty_names_are_removed(dev, cmd, proto):
    cid, _ = setup(dev)
    for user, want in (
            ({"id": UID}, {"id": UID}),
            (OLD, OLD),
            ({"id": UID, "name": "", "displayName": "D"},
             {"id": UID, "displayName": "D"}),
            ({"id": UID, "name": "n", "displayName": ""},
             {"id": UID, "name": "n"}),
            ({"id": UID, "name": "", "displayName": ""}, {"id": UID}),
            ({"id": UID, "displayName": "only"},
             {"id": UID, "displayName": "only"}),
            # members that are not stored are ignored
            ({"id": UID, "name": "n", "icon": "https://x.example/i.png"},
             {"id": UID, "name": "n"})):
        tok = cm_token(dev)
        assert update(dev, cmd, cid, user, tok) == OK, user
        assert creds(dev, cmd, tok, RP)[cid][6] == want, user
        st, r, _ = ga_pin(dev)
        assert st == OK and r[4] == want


@pytest.mark.parametrize("alg", [-7, -8])
@pytest.mark.parametrize("prot", [1, 2, 3])
def test_keeps_the_credential(dev, alg, prot, proto):
    """ID, key, algorithm, credProtect level and the hmac-secret outputs
    (with and without user verification) stay as they were."""
    cid, pub = setup(dev, alg=alg, prot=prot, hmac=True)
    salt = rand()

    def secret(uv):
        ext, dec = hmac_ext(dev, [salt])
        if uv:
            st, r, cdh = ga_pin(dev, allow=[cid], ext=ext)
        else:
            cdh = rand()
            st, r = dev.cbor(GA, ga_params(rp=RP, cdh=cdh, allow=[cid],
                                           ext=ext))
        if st == NO_CREDENTIALS:
            return None
        assert st == OK, hex(st)
        ad = check_ga(r, RP, cdh, pub, UP | ED | (UV if uv else 0))
        assert r[1]["id"] == cid
        return dec(ad.extensions["hmac-secret"])
    before = (secret(True), secret(False))
    assert before[0] is not None
    assert (before[1] is None) == (prot == 3)
    tok = cm_token(dev)
    (e0,) = creds(dev, CM2, tok, RP).values()
    assert update(dev, CM2, cid, {"id": UID, "name": "x" * 70}, tok) == OK
    for restart in (False, True):
        if restart:
            dev.restart()
            tok = cm_token(dev)
        (e,) = creds(dev, CM2, tok, RP).values()
        assert e[6] == {"id": UID, "name": "x" * NAME_MAX}
        assert e[7] == e0[7] == cred_desc(cid)
        assert e[8] == e0[8] and e[8][3] == alg
        assert raw_pub(cose_pub(e[8])) == raw_pub(pub)
        assert e[10] == prot
        assert (secret(True), secret(False)) == before
    # the stored record: only the names changed
    (slot,) = [rk_fields(s) for _, m, s in dev.rk_slots() if m == RK_VALID]
    assert slot["nonce"] == cid[32:] and slot["uid"] == UID
    assert slot["cred_protect"] == prot and slot["alg"] == (alg == -8)
    assert slot["rp_id"] == RP.encode() and slot["rp_id_hash"] == h(RP)


def test_errors(dev, cmd, proto):
    """6.8.6, in the order given there: pinUvAuthParam missing
    (CTAP2_ERR_PUAT_REQUIRED), mandatory parameters missing
    (CTAP2_ERR_MISSING_PARAMETER), protocol not supported
    (CTAP1_ERR_INVALID_PARAMETER), verification (CTAP2_ERR_PIN_AUTH_INVALID),
    no such credential (CTAP2_ERR_NO_CREDENTIALS), another user ID
    (CTAP1_ERR_INVALID_PARAMETER).  Nothing changes, no PIN retry is
    used."""
    cid, _ = setup(dev)
    nrk, _ = make_rk(dev, RP, b"nrk", Pin(dev, PIN), rk=False)
    gone, _ = make_rk(dev, RP, b"gone", Pin(dev, PIN))
    tok = cm_token(dev)
    assert cmx(dev, cmd, CM_DELETE, {2: cred_desc(gone)}, tok)[0] == OK
    full = {2: cred_desc(cid), 3: {"id": UID, "name": "evil"}}
    assert cmx(dev, cmd, CM_UPDATE, full)[0] == PUAT_REQUIRED
    assert cmx(dev, cmd, CM_UPDATE, {2: cred_desc(cid)})[0] == PUAT_REQUIRED
    for params in (None, {}, {2: cred_desc(cid)}, {3: full[3]},
                   {1: h(RP), 3: full[3]}):
        assert cmx(dev, cmd, CM_UPDATE, params, tok)[0] == \
            MISSING_PARAMETER, params
    assert cmx(dev, cmd, CM_UPDATE, full, tok, proto=None)[0] == \
        MISSING_PARAMETER
    assert cmx(dev, cmd, CM_UPDATE, full, tok, proto=3)[0] == \
        INVALID_PARAMETER
    assert cmx(dev, cmd, CM_UPDATE, full, auth=rand(16))[0] == \
        PIN_AUTH_INVALID
    mac = PP.authenticate(tok, bytes([CM_UPDATE]) + cbor.encode(
        {2: cred_desc(cid), 3: OLD}))
    assert cmx(dev, cmd, CM_UPDATE, full, auth=mac)[0] == PIN_AUTH_INVALID
    mac = PP.authenticate(tok, bytes([CM_DELETE]) + cbor.encode(full))
    assert cmx(dev, cmd, CM_UPDATE, full, auth=mac)[0] == PIN_AUTH_INVALID
    for bad in (rand(64), cid[:63], cid + b"\0", b"",
                rand(32) + cid[32:],            # right nonce, wrong tag
                cid[:32] + rand(32), nrk, gone):
        assert update(dev, cmd, bad, full[3], tok) == NO_CREDENTIALS, bad
        assert update(dev, cmd, bad, {"id": b"other"}, tok) == \
            NO_CREDENTIALS
    for uid in (b"bob", UID + b"\0", UID[:-1], b"", b"Alice", bytes(64)):
        assert update(dev, cmd, cid, {"id": uid, "name": "evil"}, tok) == \
            INVALID_PARAMETER, uid
    # a user entity without its ID: a required member missing (CTAP 2.1
    # names CTAP2_ERR_MISSING_PARAMETER for missing parameters, 8 says
    # CTAP2_ERR_CBOR_UNEXPECTED_TYPE SHOULD answer a structure without a
    # required member), or an ID that is not the stored one
    assert update(dev, cmd, cid, {"name": "evil"}, tok) in (
        MISSING_PARAMETER, CBOR_UNEXPECTED_TYPE, INVALID_PARAMETER)
    # members of the wrong type (8: CTAP2_ERR_CBOR_UNEXPECTED_TYPE)
    for params in ({2: cred_desc(cid), 3: [UID]},
                   {2: cred_desc(cid), 3: {"id": "alice", "name": "e"}},
                   {2: cred_desc(cid), 3: {"id": UID, "name": b"evil"}},
                   {2: cred_desc(cid), 3: {"id": UID, "displayName": 5}},
                   {2: cid, 3: full[3]},
                   {2: {"id": "x"}, 3: full[3]}):
        assert cmx(dev, cmd, CM_UPDATE, params, tok)[0] == \
            CBOR_UNEXPECTED_TYPE, params
    assert user_of(dev, cid) == OLD
    assert len(dev.rk_valid()) == 1
    assert retries(dev) == 8


def test_without_pin(dev, cmd):
    """No PIN, no credential management: refused as deleteCredential is."""
    cid, _ = make_rk(dev, RP, UID, name="alice", display="Alice A")
    for kw in ({}, {"auth": rand(16)}):
        st = cmx(dev, cmd, CM_UPDATE, {2: cred_desc(cid), 3: {"id": UID}},
                 **kw)[0]
        assert st != OK
        assert st == cmx(dev, cmd, CM_DELETE, {2: cred_desc(cid)}, **kw)[0]
    with_pin(dev)
    assert user_of(dev, cid) == OLD


def test_permissions(dev, proto):
    """6.8.6: the token needs cm, and if it has a permissions RP ID, that
    of the credential.  0x0a refuses a getPinToken token (mc and ga only,
    6.5.5.7), 0x41 takes it (6.13).  An expired token is refused."""
    with_pin(dev)
    a, _ = make_rk(dev, "a.example", UID, Pin(dev, PIN), name="a",
                   display="")
    b, _ = make_rk(dev, "b.example", UID, Pin(dev, PIN), name="b",
                   display="")
    u = {"id": UID, "name": "new"}
    tok = cm_token(dev, rp="a.example")
    for cmd in (CM2, CM_PRE):
        assert update(dev, cmd, b, u, tok) == PIN_AUTH_INVALID
        assert update(dev, cmd, a, u, tok) == OK
    tok = Pin(dev, PIN, P_MC | P_GA)()
    for cmd in (CM2, CM_PRE):
        assert update(dev, cmd, a, u, tok) == PIN_AUTH_INVALID
    tok = legacy_token(dev)
    assert update(dev, CM2, b, u, tok) == PIN_AUTH_INVALID
    assert user_of(dev, b, "b.example") == {"id": UID, "name": "b"}
    tok = legacy_token(dev)
    assert update(dev, CM_PRE, b, u, tok) == OK
    assert user_of(dev, b, "b.example") == u
    tok = cm_token(dev)
    dev.token_ttl(0)                    # what the main thread does
    assert update(dev, CM2, a, {"id": UID}, tok) == PIN_AUTH_INVALID
    assert user_of(dev, a, "a.example") == u
    assert retries(dev) == 8


def test_text(dev, cmd, proto):
    """Names are stored as makeCredential stores them: not at all if they
    are not acceptable text (each name on its own), cut to the stored
    size at a character boundary if they are long."""
    cid, _ = setup(dev)
    tok = cm_token(dev)

    def upd(name, disp):
        st = dev.raw(raw_update(cmd, cid, UID, name, disp, tok))[0]
        assert st == OK, (name, disp, hex(st))
        return creds(dev, cmd, tok, RP)[cid][6]
    for t in BAD_TEXT:
        assert upd(t, b"good") == {"id": UID, "displayName": "good"}, t
        assert upd(b"good", t) == {"id": UID, "name": "good"}, t
        assert upd(t, t) == {"id": UID}, t
    for t in GOOD_TEXT:
        assert upd(t, t) == {"id": UID, "name": t.decode(),
                             "displayName": t.decode()}, t
    for s in ("€" * 30, "é" * 40, "a" + "€" * 30,
              "ab" + "\U0001f600" * 20, "x" * 100):
        got = upd(s.encode(), s.encode())
        assert got == {"id": UID, "name": trunc(s, NAME_MAX),
                       "displayName": trunc(s, DISP_MAX)}, s
    st, r, _ = ga_pin(dev)
    assert r[4] == got


def test_replaced_passkey(dev, cmd, proto):
    """A passkey replaced by a new registration of the account is gone;
    the new one is updated."""
    old, _ = setup(dev)
    new, _ = make_rk(dev, RP, UID, Pin(dev, PIN), name="second")
    tok = cm_token(dev)
    assert update(dev, cmd, old, {"id": UID, "name": "x"}, tok) == \
        NO_CREDENTIALS
    assert update(dev, cmd, new, {"id": UID, "name": "x"}, tok) == OK
    assert creds(dev, cmd, tok, RP)[new][6] == {"id": UID, "name": "x"}
    assert len(dev.rk_valid()) == 1


@pytest.mark.parametrize("pages", [2, 3, 8])
def test_full_store(tmp_path, pages, proto):
    """With every slot used, an update either works or is refused with
    CTAP2_ERR_KEY_STORE_FULL (6.8.6) and changes nothing; it never loses a
    credential, and the store keeps its capacity."""
    d = Direct(rk_pages=pages, tmpdir=str(tmp_path))
    try:
        cap = capacity(pages)
        with_pin(d)
        cids = [make_rk(d, "rp%d.example" % i, UID, Pin(d, PIN),
                        name="n%d" % i, display="")[0] for i in range(cap)]
        tok = cm_token(d)
        st = update(d, CM2, cids[0], {"id": UID, "name": "new"}, tok)
        assert st in (OK, KEY_STORE_FULL), hex(st)
        assert user_of(d, cids[0], "rp0.example", tok=tok) == \
            {"id": UID, "name": "new" if st == OK else "n0"}
        assert cmx(d, CM2, CM_META, tok=tok)[1] == {1: cap, 2: 0}
        for i, c in enumerate(cids[1:], 1):
            assert user_of(d, c, "rp%d.example" % i, tok=tok) == \
                {"id": UID, "name": "n%d" % i}
        # with one slot free it works
        assert cmx(d, CM2, CM_DELETE, {2: cred_desc(cids[1])}, tok)[0] == OK
        assert update(d, CM2, cids[0], {"id": UID, "name": "newer"},
                      tok) == OK
        assert user_of(d, cids[0], "rp0.example", tok=tok) == \
            {"id": UID, "name": "newer"}
        assert cmx(d, CM2, CM_META, tok=tok)[1] == {1: cap - 1, 2: 1}
        make_rk(d, "last.example", UID, Pin(d, PIN))
        p = mc_params(rp="over.example", rk=True)
        p[8], p[9] = pin_auth(Pin(d, PIN), p[1]), PP.VERSION
        assert d.cbor(MC, p)[0] == KEY_STORE_FULL
    finally:
        d.stop()


def names_of(slot):
    f = rk_fields(slot)
    return f["name"], f["disp"]


@pytest.mark.parametrize("mode", [0, 1, 2, 3])
def test_power_loss(tmp_path, mode, proto):
    """Power lost at any point of an update: afterwards the credential is
    there, with its key, and every record of it holds the old or the new
    names; the other credentials are untouched; the next update leaves
    exactly one record; and the store still takes as many credentials as
    its capacity allows."""
    pages = 3
    cap = capacity(pages)
    old_names = (b"alice", b"Alice A")
    new_names = (b"bob" * 10, b"Bob B" * 5)
    lost_seen = done_seen = 0
    for n in (0, 1, 2, 3, 5, 10, 20, 40, 63, 64, 65, 66, 67, 70, 90, 120,
              127, 128, 129, 130, 131, 140, 200, 400, 1000):
        d = Direct(rk_pages=pages, tmpdir=str(tmp_path))
        try:
            cid, pub = setup(d)
            others = [make_rk(d, RP, b"u%d" % i, Pin(d, PIN))[0]
                      for i in range(3)]

            def records(slots, victim):
                return {s for i, m, s in slots if m == RK_VALID
                        and (rk_fields(s)["nonce"] == cid[32:]) == victim}
            before = records(d.rk_slots(), False)
            tok = cm_token(d)               # getting a token writes flash
            d.powerfail(n, mode)
            try:
                st = update(d, CM2, cid, {"id": UID, "name": "bob" * 10,
                                          "displayName": "Bob B" * 5}, tok)
                d.powerfail(-1)
                assert st == OK, hex(st)
                lost = False
                done_seen += 1
            except PowerLoss:
                lost = True
                lost_seen += 1
            d.restart()
            slots = d.rk_slots()
            assert records(slots, False) == before, n
            mine = records(slots, True)
            assert mine, "the credential is gone (cut at %d)" % n
            for s in mine:
                f = rk_fields(s)
                assert f["uid"] == UID and f["rp_id_hash"] == h(RP)
                assert f["cred_protect"] == 1 and f["alg"] == 0
                assert names_of(s) in (old_names, new_names), names_of(s)
            if not lost:
                assert {names_of(s) for s in mine} == {new_names}
            cdh = rand()
            st, r = d.cbor(GA, ga_params(rp=RP, cdh=cdh, allow=[cid]))
            assert st == OK
            check_ga(r, RP, cdh, pub, UP)
            listed = creds(d, CM2, cm_token(d), RP)
            assert set(listed) == {cid} | set(others)
            assert (listed[cid][6].get("name", "").encode(),
                    listed[cid][6].get("displayName", "").encode()) in \
                (old_names, new_names)
            # the next update cleans up
            tok = cm_token(d)
            assert update(d, CM2, cid, {"id": UID, "name": "final"},
                          tok) == OK
            mine = records(d.rk_slots(), True)
            assert [names_of(s) for s in mine] == [(b"final", b"")]
            # and the store has lost no room
            for i in range(cap - 4):
                make_rk(d, "fill.example", b"f%d" % i, Pin(d, PIN))
            assert cmx(d, CM2, CM_META, tok=cm_token(d))[1] == \
                {1: cap, 2: 0}
            p = mc_params(rp="over.example", rk=True)
            p[8], p[9] = pin_auth(Pin(d, PIN), p[1]), PP.VERSION
            assert d.cbor(MC, p)[0] == KEY_STORE_FULL
        finally:
            d.stop()
    assert lost_seen and done_seen


def test_worn_flash(dev, proto):
    """Flash that does not take the new record: an error, and the
    credential stays as it was."""
    cid, pub = setup(dev)
    tok = cm_token(dev)                 # getting a token writes flash
    dev.worn(1)
    assert update(dev, CM2, cid, {"id": UID, "name": "new"}, tok) not in (
        OK, PIN_AUTH_INVALID)
    dev.worn(0)
    assert user_of(dev, cid, tok=tok) == OLD
    assert len(dev.rk_valid()) == 1
    assert update(dev, CM2, cid, {"id": UID, "name": "new"}, tok) == OK
    assert user_of(dev, cid, tok=tok) == {"id": UID, "name": "new"}


def test_wrong_types_authenticated(dev, cmd, proto):
    """Junk in the parameters with a MAC that is valid for exactly those
    bytes: never PIN_AUTH_INVALID, never a crash, and a credential changes
    only with CTAP2_OK."""
    cid, _ = setup(dev)
    tok = cm_token(dev)
    for k in (2, 3, 1, -1, 0x20):
        for j in JUNK + [Raw(enc({"id": Raw(b"\xf6")})),
                         Raw(enc({"id": cid[:10]})), Raw(enc([cid])),
                         Raw(enc({"id": UID, "name": Raw(b"\xf6")})),
                         Raw(enc({"id": UID, "name": Raw(b"\x61")}))]:
            params = {2: cred_desc(cid), 3: {"id": UID, "name": "x"}}
            params[k] = j
            body = enc(params)
            auth = PP.authenticate(tok, bytes([CM_UPDATE]) + body)
            req = enc({1: CM_UPDATE, 2: Raw(body), 3: PP.VERSION,
                       4: auth})
            st = dev.raw(bytes([cmd]) + req)[0]
            if not complete(j):
                assert st != OK
            else:
                assert st != PIN_AUTH_INVALID, (k, bytes(j))
            if st == OK:
                assert k not in (2, 3), (k, bytes(j))
                assert user_of(dev, cid, tok=tok) == {"id": UID, "name": "x"}
                assert update(dev, cmd, cid, OLD, tok) == OK
            assert user_of(dev, cid, tok=tok) == OLD, (k, bytes(j))
    assert len(dev.rk_valid()) == 1
