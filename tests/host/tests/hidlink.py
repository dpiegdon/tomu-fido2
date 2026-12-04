# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 David Piegdon <dgit@piegdon.de>
# Part of tomu-fido2, a FIDO2 / U2F firmware for the Tomu.
"""HID-level link: runs build/hidsim (real u2f-hid.c main loop) and gives
python-fido2 a CtapHidDevice talking to it."""
import os
import queue
import socket
import struct
import subprocess
import tempfile
import threading
import time

from fido2.hid import CtapHidDevice
from fido2.hid.base import CtapHidConnection, HidDescriptor

from harness import ASAN_ENV, BUILD, DeviceCrash

HIDSIM = os.path.join(BUILD, "hidsim")
RPT = 64


class SimConnection(CtapHidConnection):
    """fido2 connection: 64-byte reports over the sim socket."""

    def __init__(self, sim):
        self.sim = sim

    def read_packet(self):
        return self.sim.read_frame()

    def write_packet(self, data):
        assert len(data) == RPT, len(data)
        self.sim.write_frame(data)

    def close(self):
        pass


class HidSim:
    def __init__(self, tmpdir, rk_pages=4, flash=None, time_scale=1):
        self.tmpdir = tmpdir
        self.flash = flash or os.path.join(tmpdir, "hidflash.bin")
        self.rk_pages = rk_pages
        self.time_scale = time_scale
        self.proc = None
        self.start()

    # -- process -----------------------------------------------------------
    def start(self):
        path = tempfile.mktemp(prefix="hidsim", suffix=".sock",
                               dir=self.tmpdir)
        self.proc = subprocess.Popen(
            [HIDSIM, path, self.flash, str(self.rk_pages)],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, env=ASAN_ENV)
        deadline = time.time() + 10
        while True:
            try:
                s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                s.connect(path)
                break
            except (FileNotFoundError, ConnectionRefusedError):
                s.close()
                if self.proc.poll() is not None or time.time() > deadline:
                    raise DeviceCrash(self.proc.stderr.read().decode())
                time.sleep(0.01)
        self.sock = s
        self.frames = queue.Queue()     # IN reports not yet consumed
        self.log = []                   # every IN report, in order
        self.acks = queue.Queue()
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()
        if self.time_scale != 1:
            self.ctl("s", self.time_scale)

    def _recv(self, n):
        b = b""
        while len(b) < n:
            try:
                c = self.sock.recv(n - len(b))
            except OSError:             # closed by stop ()
                return None
            if not c:
                return None
            b += c
        return b

    def _read(self):
        while True:
            t = self._recv(1)
            if t is None:
                self.frames.put(None)
                self.acks.put(None)
                return
            if t == b"F":
                f = self._recv(RPT)
                if f is None:
                    self.frames.put(None)
                    return
                self.log.append((time.time(), f))
                self.frames.put(f)
            elif t == b"A":
                self.acks.put(struct.unpack("<I", self._recv(4))[0])

    def stop(self):
        if not self.proc:
            return
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.sock.close()
        try:
            rc = self.proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            rc = self.proc.wait()
        err = self.proc.stderr.read().decode(errors="replace")
        self.proc = None
        if rc != 0 or "runtime error" in err or "AddressSanitizer" in err:
            raise DeviceCrash("hidsim exit %d\n%s" % (rc, err))

    def restart(self):
        """Power cycle: new process on the same flash file."""
        self.stop()
        self.start()

    # -- frames / control --------------------------------------------------
    def write_frame(self, data):
        self.sock.sendall(b"F" + bytes(data))

    def read_frame(self, timeout=60):
        try:
            f = self.frames.get(timeout=timeout)
        except queue.Empty:
            raise TimeoutError("no IN report within %ss" % timeout)
        if f is None:
            rc = self.proc.wait(timeout=10) if self.proc else None
            err = self.proc.stderr.read().decode() if self.proc else ""
            raise DeviceCrash("hidsim closed (exit %s)\n%s" % (rc, err))
        return f

    def ctl(self, op, arg=0):
        self.sock.sendall(b"C" + op.encode() + struct.pack("<I", arg))
        a = self.acks.get(timeout=30)
        if a is None:
            raise DeviceCrash("hidsim died")
        return a

    def touch_never(self):
        self.ctl("n")

    def touch_always(self):
        self.ctl("a")

    def touch_after(self, n_keepalives):
        self.ctl("k", n_keepalives)

    def leds(self):
        """The LEDs that signal now: 1 red, 2 green, 3 both."""
        return self.ctl("L")

    def reset_allowed(self, v):
        self.ctl("r", v)

    def keepalives(self):
        """IN reports logged so far that are KEEPALIVE: [(cid, status)]"""
        return [(struct.unpack(">I", f[:4])[0], f[7])
                for _, f in self.log if f[4] == 0xBB]

    def device(self):
        desc = HidDescriptor("hidsim", 0x1209, 0x70B1, RPT, RPT,
                             "Tomu FIDO2 (sim)", None)
        return CtapHidDevice(desc, SimConnection(self))

    def drain(self):
        while True:
            try:
                if self.frames.get_nowait() is None:
                    return
            except queue.Empty:
                return
