#!/usr/bin/env python3
# From the U2F firmware for Tomu (Sergei Glushchenko), GPL-3.0-or-later.
# Rewritten 2026 for the tomu-fido2 storage layout by
# David Piegdon <dgit@piegdon.de>.

#
# Use this script to inject your own device key and signature counter
# into the firmware image.  Useful if you want credentials to survive
# firmware updates (flashing erases the key), or to keep the
# registrations of the old U2F firmware: use the same key file.
#
# The device key is the secret all credential keys are derived from.  It
# can be given as an EC private key in DER format (as for the old U2F
# firmware) or as a raw 32-byte file.
#
# Example:
#
# Generate EC private key with openssl:
# > openssl ecparam -name prime256v1 -genkey -noout -outform der > key.der
#
# Inject generated key into tomu-fido2.elf / tomu-fido2.bin and set the counter to 100:
# > python3 inject_key.py --key key.der --ctr 100
#
# Keep key.der somewhere safe and offline: anyone who has it can use
# every credential made with this token.
#

import argparse
import hashlib
import os
import struct
import subprocess
import sys
import tempfile

SECTION = ".flash_storage"
PAGE_SIZE = 1024
PIN_RETRIES = 8

# The patched ELF and the image contain the device key in the clear.
os.umask(0o077)

parser = argparse.ArgumentParser()
HERE = os.path.dirname(os.path.abspath(__file__))
parser.add_argument("--elf", default=os.path.join(HERE, "..", "src", "build",
                                                  "tomu-fido2.elf"),
                    help=".elf file to inject keys into")
parser.add_argument("--key", help="EC private key in DER format, or a raw "
                    "32-byte key (default: read from stdin)")
parser.add_argument("--ctr", default=1, type=int,
                    help="value of the signature counter")
parser.add_argument("--objcopy", default="arm-none-eabi-objcopy")
parser.add_argument("--nm", default="arm-none-eabi-nm")
args = parser.parse_args()

# The counter never wraps; leave room for the key's lifetime.
if not 0 <= args.ctr < 2**31:
    sys.exit("--ctr must be below 2**31")


def ec_private_key(der):
    """The 32-byte private key of a DER-encoded ECPrivateKey (RFC 5915)."""
    def tlv(buf, tag):
        if len(buf) < 2 or buf[0] != tag:
            raise ValueError("not an EC private key in DER format")
        n, pos = buf[1], 2
        if n & 0x80:
            pos += n & 0x7f
            n = int.from_bytes(buf[2:pos], "big")
        if pos + n > len(buf):
            raise ValueError("truncated EC private key")
        return buf[pos:pos + n], buf[pos + n:]
    seq, _ = tlv(der, 0x30)
    version, rest = tlv(seq, 0x02)
    key, _ = tlv(rest, 0x04)
    if version != b"\x01" or not 0 < len(key) <= 32:
        raise ValueError("not a P-256 private key")
    return key.rjust(32, b"\0")

# load the key
if args.key:
    with open(args.key, "rb") as f:
        data = f.read()
else:
    data = sys.stdin.buffer.read()

if len(data) == 32:
    key_bytes = data
else:
    key_bytes = ec_private_key(data)
assert len(key_bytes) == 32
key_hash = hashlib.sha256(key_bytes).digest()

fname, fext = os.path.splitext(args.elf)
assert fext == ".elf"

# Storage layout from the ELF symbols (see tomu-fido2.ld and store.c)
syms = {}
out = subprocess.check_output([args.nm, args.elf], universal_newlines=True)
for line in out.splitlines():
    parts = line.split()
    if len(parts) == 3:
        syms[parts[2]] = int(parts[0], 16)
base = syms["_device_key_base"]
state_off = syms["_state_base"] - base
size = syms["_rk_end"] - base
assert state_off == PAGE_SIZE and size % PAGE_SIZE == 0

# Cross-check with the section size in the ELF
with tempfile.TemporaryDirectory() as d:
    sec = os.path.join(d, "sec.bin")
    subprocess.check_call([args.objcopy, "-O", "binary", "--only-section",
                           SECTION, args.elf, sec])
    if os.path.getsize(sec) != size:
        sys.exit("unexpected %s size %d (expected %d)"
                 % (SECTION, os.path.getsize(sec), size))

# Device key page: key || sha256(key), rest erased
blob = bytearray(b"\xff" * size)
blob[0:64] = key_bytes + key_hash

# First state record (struct state in store.h), little endian
seq = 1
record = struct.pack("<II16sBB2sI",
                     seq,                       # seq
                     args.ctr,                  # ctr
                     bytes(16),                 # pin_hash
                     PIN_RETRIES,               # retries
                     0,                         # pin_set
                     bytes(2),                  # reserved
                     ~seq & 0xffffffff)         # check
assert len(record) == 32
blob[state_off:state_off + len(record)] = record

with tempfile.NamedTemporaryFile(delete=False) as f:
    f.write(blob)
    tmp = f.name
try:
    # replace contents of the storage section with key and state
    subprocess.check_call([args.objcopy, "--update-section",
                           SECTION + "=" + tmp, args.elf])
    # generate binary for bootloader
    subprocess.check_call([args.objcopy, "-O", "binary",
                           args.elf, fname + ".bin"])
    # objcopy keeps the mode of a file it updates in place
    os.chmod(args.elf, 0o600)
    os.chmod(fname + ".bin", 0o600)
finally:
    os.unlink(tmp)

print("Injected key and counter %d into %s and %s"
      % (args.ctr, args.elf, fname + ".bin"))
