# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 David Piegdon <dgit@piegdon.de>
# Part of tomu-fido2, a FIDO2 / U2F firmware for the Tomu.
"""Relay between hidsim (one connection, held by HidSim) and programs
running with build/fidoshim.so preloaded, one at a time: each program
opens the "device", exchanges 64-byte reports, and closes it."""
import os
import queue
import socket
import threading

from harness import BUILD
from hidlink import RPT

SHIM = os.path.join(BUILD, "fidoshim.so")


class Broker:
    def __init__(self, sim, path):
        self.sim = sim
        self.path = path
        self.ls = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.ls.bind(path)
        self.ls.listen(4)
        self.stopped = False
        self.idle = threading.Event()   # no program connected
        self.idle.set()
        self.t = threading.Thread(target=self._serve, daemon=True)
        self.t.start()

    def env(self, **extra):
        e = dict(os.environ, LD_PRELOAD=SHIM, TOMU_SIM_SOCKET=self.path)
        e.update(extra)
        return e

    def _drain(self):
        while True:
            try:
                self.sim.frames.get_nowait()
            except queue.Empty:
                return

    def _serve(self):
        while not self.stopped:
            try:
                conn, _ = self.ls.accept()
            except OSError:
                return
            self.idle.clear()
            self._drain()           # nothing of an earlier program
            done = threading.Event()

            def up():
                buf = b""
                while True:
                    try:
                        c = conn.recv(RPT - len(buf))
                    except OSError:
                        c = b""
                    if not c:
                        done.set()
                        return
                    buf += c
                    if len(buf) == RPT:
                        self.sim.write_frame(buf)
                        buf = b""
            threading.Thread(target=up, daemon=True).start()
            while not done.is_set():
                try:
                    f = self.sim.frames.get(timeout=0.02)
                except queue.Empty:
                    continue
                if f is None:
                    break
                try:
                    conn.sendall(f)
                except OSError:
                    break
            conn.close()
            self.idle.set()

    def close(self):
        self.stopped = True
        self.ls.close()
