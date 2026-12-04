# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 David Piegdon <dgit@piegdon.de>
# Part of tomu-fido2, a FIDO2 / U2F firmware for the Tomu.
"""The ARM image as the bootloaders see it (toboot-strict API.md): the
first vector table and header at 0x2000, the boot token left alone in
RAM, and boot_count cleared by platform_started.  Needs the ARM build
(build/tomu-fido2.elf and .bin, "make" at the top) and arm-none-eabi
binutils; skipped otherwise."""
import os
import re
import shutil
import struct
import subprocess

import pytest

ROOT = os.path.join(os.path.dirname(__file__), "..", "..", "..")
FW = os.path.join(ROOT, "src")
ELF = os.path.join(FW, "build", "tomu-fido2.elf")
BIN = os.path.join(FW, "build", "tomu-fido2.bin")
NM = shutil.which("arm-none-eabi-nm")
OBJDUMP = shutil.which("arm-none-eabi-objdump")

pytestmark = pytest.mark.skipif(
    not (os.path.exists(ELF) and os.path.exists(BIN) and NM and OBJDUMP),
    reason="no ARM build or no arm-none-eabi binutils")

TOKEN = 0x20000000              # struct toboot_runtime, 8 bytes


def symbols():
    out = subprocess.run([NM, ELF], capture_output=True, text=True,
                         check=True).stdout
    for line in out.splitlines():
        f = line.split()
        if len(f) == 3:
            yield int(f[0], 16), f[1], f[2]


def first_page():
    with open(BIN, "rb") as f:
        return f.read(1024)


def test_vectors_stay_below_0x4000():
    """Old bootloaders write the image at 0x4000 and use this table there:
    no vector may point into the misplaced image."""
    w = struct.unpack("<37I", first_page()[:0x94])
    assert w[0] == 0x20002000                   # stack pointer: end of RAM
    assert w[1] & 1 and 0x2000 <= w[1] < 0x4000, hex(w[1])
    for i, v in enumerate(w[2:], 2):
        assert v == 0 or v < 0x4000, (i, hex(v))


def test_header():
    (align, magic, gen, start, config, lock, lo, hi,
     h) = struct.unpack("<IIHBBIIII", first_page()[0x90:0xac])
    assert (align, magic, gen, start, config, lock, lo, hi, h) == \
        (0, 0x57C7B002, 0, 8, 0x02, 0, 0, 0, 0)


def test_ram_leaves_the_boot_token_alone():
    for addr, kind, name in symbols():
        if TOKEN <= addr < TOKEN + 8:
            assert kind == "A" and name == "__toboot_runtime__", name


def test_platform_started_clears_only_boot_count():
    out = subprocess.run([OBJDUMP, "-d", "--disassemble=platform_started",
                          ELF], capture_output=True, text=True,
                         check=True).stdout
    body = out[out.index("<platform_started>:"):]
    stores = [l for l in body.splitlines() if "\tstr" in l]
    assert len(stores) == 1 and "strb" in stores[0] \
        and "#4]" in stores[0], stores            # byte at offset 4
    assert ".word\t0x20000000" in body


def test_watchdog_is_kept_and_fed():
    """clock_init sets the period and leaves EN set; platform_alive writes
    the clear command.  Neither writes CTRL = 0."""
    out = subprocess.run([OBJDUMP, "-d", ELF], capture_output=True,
                         text=True, check=True).stdout
    wdog = [l for l in out.splitlines() if ".word\t0x40088000" in l]
    assert len(wdog) >= 2, wdog         # set-up and feeding
    alive = out[out.index("<platform_alive>:"):]
    alive = alive[:alive.index("\n\n")]
    stores = [l for l in alive.splitlines() if "\tstr" in l]
    assert len(stores) == 1 and "#4]" in stores[0], stores      # WDOG->CMD
    # 0xb01: PERSEL 11, EN.
    assert ".word\t0x00000b01" in out


def test_image_carries_the_version():
    ver = re.search(r"MAJOR = (\d).*MINOR = (\d).*BUILD = (\d)",
                    open(os.path.join(ROOT, "version.mk")).read(),
                    re.S).groups()
    name = "FIDO2/U2F key (Tomu) v" + ".".join(ver)
    image = open(BIN, "rb").read()
    assert bytes([2 + 2 * len(name), 3]) + name.encode("utf-16-le") in image
    # bcdDevice in the device descriptor, after idVendor and idProduct.
    assert bytes([0x83, 0x04, 0xab, 0xcd, int(ver[1]) << 4, int(ver[0])]) \
        in image
    # getInfo's firmwareVersion, the last member (0x0e), a 32-bit
    # unsigned integer 0x00MMmmbb, after minPINLength 4.
    assert bytes([0x0d, 0x04, 0x0e, 0x1a, 0] + [int(v) for v in ver]) in image
