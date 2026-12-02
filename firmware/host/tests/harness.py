# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 David Piegdon <dgit@piegdon.de>
# Part of tomu-fido2, a FIDO2 / U2F firmware for the Tomu.
"""Python side of the native test harness.

Direct level: `Direct` runs build/direct (ctap2_process + store, ASan/UBSan)
as a subprocess and talks to it over pipes.  `DirectDevice` wraps it as a
fido2 CtapDevice so that fido2's Ctap2 / ClientPin drive the firmware.
"""
import os
import struct
import subprocess
import tempfile

from fido2 import cbor
from fido2.ctap import CtapDevice, CtapError
from fido2.hid import CAPABILITY, CTAPHID

HERE = os.path.dirname(os.path.abspath(__file__))
HOST = os.path.dirname(HERE)
BUILD = os.path.join(HOST, "build")

ASAN_ENV = dict(
    os.environ,
    ASAN_OPTIONS="abort_on_error=1:detect_leaks=0:halt_on_error=1",
    UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1",
)

TOUCH, TIMEOUT, CANCEL = 0, 1, 2


class PowerLoss(Exception):
    """The simulated power failure hit during the operation."""


class DeviceCrash(Exception):
    pass


class Direct:
    def __init__(self, rk_pages=4, flash=None, tmpdir=None):
        if flash is None:
            fd, flash = tempfile.mkstemp(prefix="flash", suffix=".bin",
                                         dir=tmpdir)
            os.close(fd)
            os.unlink(flash)
        self.flash = flash
        self.rk_pages = rk_pages
        self.proc = None
        self.start()

    # -- process management ---------------------------------------------
    def start(self):
        self.proc = subprocess.Popen(
            [os.path.join(BUILD, "direct"), self.flash, str(self.rk_pages)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, env=ASAN_ENV)

    def stop(self):
        if self.proc:
            try:
                self.proc.stdin.close()
            except Exception:
                pass
            rc = self.proc.wait(timeout=30)
            err = self.proc.stderr.read().decode(errors="replace")
            self.proc = None
            if rc not in (0,):
                raise DeviceCrash("exit %d\n%s" % (rc, err))
            if "runtime error" in err or "ERROR: AddressSanitizer" in err:
                raise DeviceCrash(err)

    def restart(self):
        """Power cycle: a new process on the same flash image."""
        self.stop()
        self.start()

    close = stop

    def _op(self, op, data=b""):
        p = self.proc
        try:
            p.stdin.write(op + struct.pack("<I", len(data)) + data)
            p.stdin.flush()
            hdr = p.stdout.read(5)
        except BrokenPipeError:
            hdr = b""
        if len(hdr) < 5:
            rc = p.wait(timeout=30)
            err = p.stderr.read().decode(errors="replace")
            self.proc = None
            raise DeviceCrash("device died (exit %s):\n%s" % (rc, err))
        status, n = struct.unpack("<BI", hdr)
        body = p.stdout.read(n)
        if status == 1:
            raise PowerLoss()
        if status != 0:
            raise ValueError("bad request")
        return body

    # -- CTAP -------------------------------------------------------------
    def raw(self, req: bytes) -> bytes:
        return self._op(b"C", req)

    def cbor(self, cmd, params=None):
        """Returns (status, decoded response or None)."""
        req = bytes([cmd])
        if params is not None:
            req += params if isinstance(params, bytes) else cbor.encode(params)
        resp = self.raw(req)
        status = resp[0]
        if status == 0 and len(resp) > 1:
            obj = cbor.decode(resp[1:])
            # Canonical CBOR: re-encoding gives back the same bytes.
            assert cbor.encode(obj) == resp[1:], "response not canonical"
            return status, obj
        assert len(resp) == 1, "error responses carry no body"
        return status, None

    def touch(self, mode):
        self._op(b"U", bytes([mode]))

    def reboot(self):
        """In-process reboot (RAM state reinitialised, flash kept)."""
        self._op(b"B")

    def powerfail(self, after, mode=0):
        self._op(b"P", struct.pack("<qB", after, mode))

    def reset_allowed(self, v):
        self._op(b"A", bytes([v]))

    def worn(self, v):
        """Worn out flash: programming silently has no effect."""
        self._op(b"W", bytes([v]))

    def resp_max(self, n):
        self._op(b"M", struct.pack("<I", n))

    def state(self):
        b = self._op(b"S")
        seq, ctr = struct.unpack("<II", b[:8])
        pin_hash = b[8:24]
        retries, pin_set = b[24], b[25]
        check, = struct.unpack("<I", b[28:32])
        writes, erases, upcalls = struct.unpack("<QQI", b[32:52])
        return dict(seq=seq, ctr=ctr, pin_hash=pin_hash, retries=retries,
                    pin_set=pin_set, writes=writes, erases=erases,
                    upcalls=upcalls)

    # -- store level ------------------------------------------------------
    def inc(self, n):
        self._op(b"X", b"i" + struct.pack("<I", n))

    def set_pin_state(self, pin_hash, retries, pin_set):
        self._op(b"X", b"p" + pin_hash + bytes([retries, pin_set]))

    def rk_store(self, rp_hash, uid, cid):
        assert len(cid) == 64
        r = self._op(b"X", b"k" + rp_hash + bytes([len(uid)]) + uid + cid)
        return struct.unpack("<i", r)[0]

    def rk_slots(self):
        """[(index, marker, raw 256-byte slot)]"""
        b = self._op(b"X", b"l")
        out = []
        step = 1 + 4 + 256
        for i in range(0, len(b), step):
            idx = b[i]
            marker, = struct.unpack("<I", b[i + 1:i + 5])
            out.append((idx, marker, b[i + 5:i + step]))
        return out

    def rk_valid(self):
        res = []
        for idx, marker, raw in self.rk_slots():
            if marker == 0x32464b52:
                rp = raw[4:36]
                cid = raw[36:100]
                uid_len = raw[100]
                uid = raw[152:152 + uid_len]      # after name and guard
                res.append((idx, rp, uid, cid))
        return res

    def store_reset(self):
        self._op(b"X", b"r")

    def dump(self):
        return self._op(b"X", b"d")

    # -- primitives -------------------------------------------------------
    def aes(self, key, data, decrypt):
        return self._op(b"E", key + bytes([decrypt]) + data)

    def sha256(self, data):
        return self._op(b"H", b"h" + data)

    def hmac(self, key, data):
        return self._op(b"H", b"m" + key + data)

    def fuzz(self, corpus, iters, seed, with_pin=False):
        d = struct.pack("<QIB", seed, iters, int(with_pin))
        for c in corpus:
            d += struct.pack("<H", len(c)) + c
        b = self._op(b"Z", d)
        it, ok = struct.unpack("<II", b[:8])
        hist = struct.unpack("<256I", b[8:8 + 1024])
        return it, ok, {i: n for i, n in enumerate(hist) if n}


class DirectDevice(CtapDevice):
    """fido2 CtapDevice on top of Direct (CBOR only)."""

    def __init__(self, direct):
        self.d = direct

    @property
    def capabilities(self):
        return CAPABILITY.CBOR | CAPABILITY.NMSG

    def call(self, cmd, data=b"", event=None, on_keepalive=None):
        if cmd != CTAPHID.CBOR:
            raise CtapError(CtapError.ERR.INVALID_COMMAND)
        return self.d.raw(bytes(data))

    @classmethod
    def list_devices(cls):
        return iter(())
