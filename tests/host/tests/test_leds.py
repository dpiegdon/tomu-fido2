# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 David Piegdon <dgit@piegdon.de>
# Part of tomu-fido2, a FIDO2 / U2F firmware for the Tomu.
"""The LED pattern while the key waits for a touch, through the real
transport (hidsim, control op 'L'): both LEDs for setting the first PIN
(however the request is encoded) and for a reset, green for other FIDO2
requests, red for U2F; and every request shows its own colour, whatever
came before it."""
import os
import struct
import time

import pytest
from fido2 import cbor
from fido2.ctap1 import ApduError, Ctap1

from hidlink import HidSim
from test_hid import Raw
from util import *

CBOR_CMD, ERR_CMD, KA_CMD = 0x90, 0xBF, 0xBB
RED, GREEN, BOTH = 1, 2, 3


@pytest.fixture
def sim(tmp_path):
    s = HidSim(str(tmp_path))
    s.touch_never()
    yield s
    s.stop()


def recv(r, cid):
    """Next message on CID, keepalives skipped."""
    while True:
        f = r.sim.read_frame(30)
        c, cmd, n = struct.unpack(">IBH", f[:7])
        if cmd == KA_CMD:
            continue
        assert c == cid, (hex(c), hex(cmd))
        data = f[7:7 + n]
        while len(data) < n:
            g = r.sim.read_frame(30)
            data += g[5:5 + n - len(data)]
        return c, cmd, data


def wait_up_needed(sim, n=2):
    t0 = len(sim.keepalives())
    deadline = time.time() + 20
    while sum(1 for _, s in sim.keepalives()[t0:] if s == 2) < n:
        assert time.time() < deadline, "no 'touch needed' keepalive"
        time.sleep(0.02)


def call(r, cid, payload):
    r.send(cid, CBOR_CMD, payload)
    c, cmd, d = recv(r, cid)
    assert cmd == CBOR_CMD, hex(cmd)
    return d


def touched_request(r, cid, payload):
    """Send PAYLOAD, read the LEDs while the key waits for the touch,
    touch, and return (LEDs, response)."""
    r.send(cid, CBOR_CMD, payload)
    wait_up_needed(r.sim)
    leds = r.sim.leds()
    r.sim.ctl("p")                      # the touch
    c, cmd, d = recv(r, cid)
    return leds, d


def set_pin_payload(r, cid, pin, order):
    d = call(r, cid, b"\x06" + cbor.encode({1: 1, 2: 2}))
    assert d[0] == OK
    ka, s = PP.encapsulate(cbor.decode(d[1:])[1])
    enc = PP.encrypt(s, pad_pin(pin))
    items = {1: 1, 2: 3, 3: ka, 4: PP.authenticate(s, enc), 5: enc}
    body = bytes([0xa0 | len(order)])
    for k in order:                     # keys in ORDER, not canonical
        body += cbor.encode(k) + cbor.encode(items[k])
    return b"\x06" + body


MC = 0x01


def mc_payload(rk=False):
    return bytes([MC]) + cbor.encode(mc_params(rk=rk))


@pytest.mark.parametrize("order", [(1, 2, 3, 4, 5), (2, 1, 3, 4, 5),
                                   (3, 4, 5, 1, 2), (5, 4, 3, 2, 1)])
def test_first_pin_both_leds(sim, order):
    r = Raw(sim)
    leds, d = touched_request(r, r.cid, set_pin_payload(r, r.cid, "6666",
                                                        order))
    assert d[0] == OK
    assert leds == BOTH
    assert sim.leds() == GREEN          # nothing left selected
    # the next request shows its own colour (a zero-length pinAuth: the
    # platform asks which key the user means, with a touch)
    leds, d = touched_request(r, r.cid, bytes([0x02]) + cbor.encode(
        ga_params(rp="example.com", pin_auth=b"")))
    assert d[0] == PIN_INVALID and leds == GREEN


def test_fido2_green_u2f_red_reset_both(sim):
    r = Raw(sim)
    leds, d = touched_request(r, r.cid, mc_payload())
    assert d[0] == OK and leds == GREEN
    leds, d = touched_request(r, r.cid, bytes([0x02]) + cbor.encode(
        ga_params(rp="example.com", allow=[cbor.decode(d[1:])[2][55:119]])))
    assert d[0] == OK and leds == GREEN
    leds, d = touched_request(r, r.cid, b"\x07")        # reset
    assert d[0] == OK and leds == BOTH
    assert sim.leds() == GREEN
    leds, d = touched_request(r, r.cid, mc_payload())   # after a reset
    assert d[0] == OK and leds == GREEN
    # U2F: red while it polls, and after it
    u = Ctap1(sim.device())
    with pytest.raises(ApduError):
        u.register(rand(), h("u2f.example"))
    assert sim.leds() == RED
    # a FIDO2 request after U2F: green again
    leds, d = touched_request(r, r.cid, mc_payload())
    assert d[0] == OK and leds == GREEN
    # the first PIN after U2F and a cancelled request: both
    r.send(r.cid, CBOR_CMD, mc_payload())
    wait_up_needed(sim)
    assert sim.leds() == GREEN
    r.send(r.cid, 0x91, b"")                            # CANCEL
    c, cmd, d = recv(r, r.cid)
    assert d[0] == KEEPALIVE_CANCEL
    leds, d = touched_request(r, r.cid, set_pin_payload(r, r.cid, "6666",
                                                        (2, 1, 3, 4, 5)))
    assert d[0] == OK and leds == BOTH


def test_change_pin_and_reset_after_pin_colours(sim):
    """Changing the PIN asks for no touch; the reset that follows does,
    with both LEDs; then green again."""
    r = Raw(sim)
    leds, d = touched_request(r, r.cid, set_pin_payload(r, r.cid, "6666",
                                                        (1, 2, 3, 4, 5)))
    assert d[0] == OK and leds == BOTH
    sim.reset_allowed(1)
    leds, d = touched_request(r, r.cid, b"\x07")
    assert d[0] == OK and leds == BOTH
    assert sim.leds() == GREEN
