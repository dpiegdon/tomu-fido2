# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 David Piegdon <dgit@piegdon.de>
# Part of tomu-fido2, a FIDO2 / U2F firmware for the Tomu.
"""OpenSSH against the simulator: the installed ssh-keygen (through its
ssh-sk-helper and the system libfido2) and fido2-token, unmodified, with
build/fidoshim.so preloaded so that libfido2 finds the simulator as its
only device.  Skipped when they are not installed; fido2-token may also
be given as FIDO2_TOKEN=/path/to/fido2-token."""
import ctypes.util
import os
import shutil
import subprocess

import pytest
from fido2.ctap2 import Ctap2
from fido2.ctap2.credman import CredentialManagement
from fido2.ctap2.pin import ClientPin

from hidlink import HIDSIM, HidSim
from simbroker import SHIM, Broker
from util import *

SSH_KEYGEN = shutil.which("ssh-keygen")
FIDO2_TOKEN = os.environ.get("FIDO2_TOKEN") or shutil.which("fido2-token")
PIN = "1234"

pytestmark = pytest.mark.skipif(
    not (SSH_KEYGEN and ctypes.util.find_library("fido2")
         and os.path.exists(HIDSIM) and os.path.exists(SHIM)),
    reason="needs ssh-keygen, libfido2, build/hidsim and build/fidoshim.so")


class Env:
    def __init__(self, tmp):
        self.tmp = tmp
        self.sim = HidSim(tmp)
        self.sim.touch_always()
        self.broker = Broker(self.sim, os.path.join(tmp, "b.sock"))
        self.askpass = os.path.join(tmp, "askpass.sh")
        self.prompts = os.path.join(tmp, "prompts")
        with open(self.askpass, "w") as f:
            f.write('#!/bin/sh\necho "$1" >> "$ASKPASS_LOG"\n'
                    'case "$1" in *"(y/n)"*) echo "$ASKPASS_YN";; '
                    '*) echo "$ASKPASS_PIN";; esac\n')
        os.chmod(self.askpass, 0o755)

    def run(self, *cmd, pin=PIN, yn=None, stdin="", cwd=None):
        if yn is not None:
            stdin = yn + "\n"          # ssh-keygen's overwrite question
        open(self.prompts, "w").close()
        env = self.broker.env(SSH_ASKPASS=self.askpass,
                              SSH_ASKPASS_REQUIRE="force", DISPLAY="none",
                              ASKPASS_PIN=pin, ASKPASS_YN=yn or "n",
                              ASKPASS_LOG=self.prompts)
        r = subprocess.run(cmd, env=env, capture_output=True, text=True,
                           input=stdin, timeout=120, cwd=cwd or self.tmp)
        r.prompts = open(self.prompts).read()
        return r

    def keygen(self, name, *opts, kind="ecdsa-sk", **kw):
        path = os.path.join(self.tmp, name)
        r = self.run(SSH_KEYGEN, "-t", kind, "-f", path, "-N", "",
                     *opts, **kw)
        return r, path

    def sign(self, key, **kw):
        """Sign a file with KEY and verify the signature; True if both
        worked."""
        data = os.path.join(self.tmp, "data")
        with open(data, "w") as f:
            f.write("hello")
        if os.path.exists(data + ".sig"):
            os.unlink(data + ".sig")
        r = self.run(SSH_KEYGEN, "-Y", "sign", "-f", key, "-n", "file", data,
                     **kw)
        if r.returncode:
            return False
        signers = os.path.join(self.tmp, "signers")
        with open(signers, "w") as f:
            f.write("me " + open(key + ".pub").read())
        with open(data) as f:
            v = subprocess.run([SSH_KEYGEN, "-Y", "verify", "-f", signers,
                                "-I", "me", "-n", "file", "-s", data + ".sig"],
                               stdin=f, capture_output=True, text=True)
        assert v.returncode == 0, v.stderr
        return True

    def ctap(self):
        """python-fido2 on a channel of its own, between program runs."""
        assert self.broker.idle.wait(10)
        return Ctap2(self.sim.device())

    def stop(self):
        self.broker.close()
        self.sim.stop()


@pytest.fixture
def env(tmp_path):
    e = Env(str(tmp_path))
    yield e
    e.stop()


def pubkey(path):
    return open(path + ".pub").read().split()[1]


def test_resident_key_without_pin(env):
    """A key without a PIN: enrolment (OpenSSH first looks the key up
    with "up": false and needs NO_CREDENTIALS), signing, and a second
    enrolment for the same user, which replaces (revokes) the first."""
    r, k1 = env.keygen("k1", "-O", "resident")
    assert r.returncode == 0, r.stderr
    assert r.prompts == "", "asked for a PIN"
    assert env.sign(k1)
    # credProtect 2 keeps it out of a lookup without UV: no overwrite
    # question, the old key is replaced
    r, k2 = env.keygen("k2", "-O", "resident")
    assert r.returncode == 0, r.stderr
    assert "already exists" not in r.stdout + r.stderr
    assert env.sign(k2)
    assert not env.sign(k1), "replaced resident key still signs"
    # a non-resident key works as before
    r, k3 = env.keygen("k3")
    assert r.returncode == 0, r.stderr
    assert env.sign(k3)
    # verify-required (credProtect 3, not resident): made, as CTAP 2.1
    # says, but unusable until there is a PIN to verify the user with
    r, k4 = env.keygen("k4", "-O", "verify-required")
    assert r.returncode == 0, r.stderr
    assert not env.sign(k4)
    ClientPin(env.ctap()).set_pin(PIN)
    assert env.sign(k4)
    assert not env.sign(k4, pin="9999")


def test_plain_keys_with_pin(env):
    """makeCredUvNotRqd: on a key with a PIN, ssh-keygen first tries
    without one and asks only after PIN_REQUIRED, so a key that is
    neither resident nor verify-required is made with a touch alone, and
    signs without the PIN.  A verify-required one (credProtect 3, not
    resident) is made the same way, and every use asks for the PIN."""
    ClientPin(env.ctap()).set_pin(PIN)
    for kind in ("ecdsa-sk", "ed25519-sk"):
        r, k = env.keygen("k-" + kind, kind=kind)
        assert r.returncode == 0, r.stderr
        assert r.prompts == "", "asked for a PIN"
        assert env.sign(k, pin="9999")      # a PIN is never asked for
    r, k2 = env.keygen("k2", "-O", "verify-required")
    assert r.returncode == 0, r.stderr
    assert r.prompts == "", "asked for a PIN"
    assert not env.sign(k2, pin="9999")
    assert env.sign(k2)


def test_resident_keys_with_pin(env):
    ClientPin(env.ctap()).set_pin(PIN)
    # no PIN given: the lookup finds nothing (PIN set: no discovery),
    # makeCredential answers PIN_REQUIRED, ssh-keygen asks and starts over
    r, k1 = env.keygen("k1", "-O", "resident")
    assert r.returncode == 0, r.stderr
    assert "Enter PIN" in r.prompts
    r, k2 = env.keygen("k2", "-O", "resident", "-O", "verify-required",
                       "-O", "user=vr")
    assert r.returncode == 0, r.stderr
    # The same user again.  OpenSSH looks the key up with "up": false and
    # the PIN; without a touch the PIN verifies nobody (a pinAuth could be
    # replayed), so the lookup finds nothing: no overwrite question, and
    # the new key replaces (and revokes) the first one.
    r, k4 = env.keygen("k4", "-O", "resident", yn="n")
    assert r.returncode == 0, r.stderr
    assert "already exists" not in r.stdout + r.stderr
    assert not env.sign(k1), "replaced resident key still signs"
    assert env.sign(k4)
    # verify-required: signing needs the PIN; a wrong one fails
    assert env.sign(k2)
    assert not env.sign(k2, pin="9999")
    # download: both keys, the verify-required one marked as such
    dl = os.path.join(env.tmp, "dl")
    os.mkdir(dl)
    r = env.run(SSH_KEYGEN, "-K", "-N", "", cwd=dl)
    assert r.returncode == 0, r.stderr
    got = {f: open(os.path.join(dl, f)).read().split()[1]
           for f in os.listdir(dl) if f.endswith(".pub")}
    assert sorted(got.values()) == sorted([pubkey(k4), pubkey(k2)])
    vr = os.path.join(dl, "id_ecdsa_sk_rk_vr")
    assert env.sign(vr)
    r = env.run(SSH_KEYGEN, "-l", "-f", vr)
    # deleting it on the token revokes it
    ctap = env.ctap()
    cp = ClientPin(ctap)            # as python-fido2 chooses: protocol 2
    assert cp.protocol.VERSION == 2
    cm = CredentialManagement(ctap, cp.protocol, cp.get_pin_token(
        PIN, ClientPin.PERMISSION.CREDENTIAL_MGMT))
    (rp,) = cm.enumerate_rps()
    assert rp[3] == {"id": "ssh:"}
    creds = {c[6]["id"]: c for c in cm.enumerate_creds(rp[4])}
    assert creds[b"vr".ljust(32, b"\0")][10] == 3
    assert creds[bytes(32)][10] == 2
    cm.delete_cred(creds[b"vr".ljust(32, b"\0")][7])
    assert not env.sign(k2)
    assert not env.sign(vr)
    assert env.sign(k4)


def test_ed25519_sk(env):
    """ed25519-sk keys (EdDSA credentials) next to ecdsa-sk ones: made,
    signing, resident with the PIN, downloaded, listed and deleted."""
    r, k1 = env.keygen("k1", kind="ed25519-sk")
    assert r.returncode == 0, r.stderr
    assert open(k1 + ".pub").read().startswith("sk-ssh-ed25519@openssh.com ")
    assert env.sign(k1)
    r, k2 = env.keygen("k2", "-O", "verify-required", kind="ed25519-sk")
    assert r.returncode == 0, r.stderr
    assert not env.sign(k2)
    ClientPin(env.ctap()).set_pin(PIN)
    assert env.sign(k2)
    assert not env.sign(k2, pin="9999")
    r, k3 = env.keygen("k3", "-O", "resident", "-O", "user=ed",
                       kind="ed25519-sk")
    assert r.returncode == 0, r.stderr
    r, k4 = env.keygen("k4", "-O", "resident", "-O", "user=ec")
    assert r.returncode == 0, r.stderr
    assert env.sign(k3) and env.sign(k4) and env.sign(k1)
    dl = os.path.join(env.tmp, "dl")
    os.mkdir(dl)
    r = env.run(SSH_KEYGEN, "-K", "-N", "", cwd=dl)
    assert r.returncode == 0, r.stderr
    got = sorted(f for f in os.listdir(dl) if f.endswith(".pub"))
    assert got == ["id_ecdsa_sk_rk_ec.pub", "id_ed25519_sk_rk_ed.pub"]
    assert pubkey(os.path.join(dl, "id_ed25519_sk_rk_ed")) == pubkey(k3)
    assert env.sign(os.path.join(dl, "id_ed25519_sk_rk_ed"))
    ctap = env.ctap()
    cp = ClientPin(ctap)            # as python-fido2 chooses: protocol 2
    assert cp.protocol.VERSION == 2
    cm = CredentialManagement(ctap, cp.protocol, cp.get_pin_token(
        PIN, ClientPin.PERMISSION.CREDENTIAL_MGMT))
    creds = {c[6]["id"]: c for c in cm.enumerate_creds(h("ssh:"))}
    ed = creds[b"ed".ljust(32, b"\0")]
    assert ed[8][3] == -8 and creds[b"ec".ljust(32, b"\0")][8][3] == -7
    cm.delete_cred(ed[7])
    assert not env.sign(k3)
    assert env.sign(k4)


@pytest.mark.skipif(not FIDO2_TOKEN, reason="fido2-token not installed")
def test_fido2_token(env):
    """fido2-token -I, -S, -L, -L -r, -L -k, -D -i as a user would."""
    r = env.run(FIDO2_TOKEN, "-L")
    assert r.returncode == 0 and "tomusim:" in r.stdout
    r = env.run(FIDO2_TOKEN, "-I", "tomusim:")
    assert "FIDO_2_1_PRE" in r.stdout and "credProtect" in r.stdout
    assert "credentialMgmtPreview" in r.stdout
    # setting the first PIN waits for a touch: fido2-token waits through
    # the keepalives (it does not prompt for the touch itself)
    env.sim.touch_after(10)
    k0 = len(env.sim.keepalives())
    r = env.run(FIDO2_TOKEN, "-S", "tomusim:", stdin=PIN + "\n" + PIN + "\n")
    assert r.returncode == 0, r.stderr
    assert [s for _, s in env.sim.keepalives()[k0:]].count(2) >= 10
    env.sim.touch_always()
    r, k1 = env.keygen("k1", "-O", "resident")
    r, k2 = env.keygen("k2", "-O", "resident", "-O", "user=two")
    r = env.run(FIDO2_TOKEN, "-L", "-r", "tomusim:", stdin=PIN + "\n")
    assert r.returncode == 0 and r.stdout.rstrip().endswith(" ssh:")
    r = env.run(FIDO2_TOKEN, "-L", "-k", "ssh:", "tomusim:", stdin=PIN + "\n")
    assert r.returncode == 0, r.stderr
    lines = r.stdout.strip().splitlines()
    assert len(lines) == 2 and all("uvopt+id" in x for x in lines)
    cid = next(x.split()[1] for x in lines
               if x.split()[3] == "dHdvAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
    r = env.run(FIDO2_TOKEN, "-D", "-i", cid, "tomusim:", stdin=PIN + "\n")
    assert r.returncode == 0, r.stderr
    r = env.run(FIDO2_TOKEN, "-L", "-k", "ssh:", "tomusim:", stdin=PIN + "\n")
    assert len(r.stdout.strip().splitlines()) == 1
    assert not env.sign(k2)
    assert env.sign(k1)
