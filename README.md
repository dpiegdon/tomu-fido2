# tomu-fido2

A FIDO2 and U2F security key firmware for the original
[Tomu](https://tomu.im/), the USB board that fits inside the port
(Silicon Labs EFM32HG309, Cortex-M0+, 64 KiB flash, 8 KiB RAM).

It makes a Tomu usable as a FIDO2 authenticator: passkeys and other
credentials with or without a PIN, the `hmac-secret` and `credProtect`
extensions, listing and deleting passkeys (credential management), OpenSSH
resident keys, and U2F for services that still use it.  Features, limits and build instructions
are in [firmware/README.md](firmware/README.md).

**Read the [Security](firmware/README.md#security) section before you
trust a key with anything.**  A Tomu has no secure element, and the
protection of the keys also depends on the bootloader: **the firmware
requires [toboot-strict.2](#the-bootloader) or later**; stock Toboot
does not start it.

This is an independent hobby project.  It is not certified by, endorsed
by or affiliated with the FIDO Alliance, the Tomu project or the authors
of the software it builds on.

## Origin

tomu-fido2 is a fork.  It is distributed under another name so that it
is not mistaken for the projects it comes from, which are:

* **The U2F firmware for Tomu** by Sergei Glushchenko, from the `efm32`
  branch of [im-tomu/chopstx](https://github.com/im-tomu/chopstx)
  (commit `449b9e5`).  It provided the USB HID transport, U2F, the touch
  sensing and the EFM32 port.  It lives in `firmware/` (the directory was
  called `u2f/`).
* **[Chopstx](https://git.gniibe.org/cgit/chopstx/chopstx.git)** 1.4 by
  NIIBE Yutaka (Flying Stone Technology), the thread library underneath.
  Its sources are at the top level of this repository, its own README is
  [README.chopstx](README.chopstx).
* **[Gnuk](https://git.gniibe.org/cgit/gnuk/gnuk.git) and NeuG** by NIIBE
  Yutaka (Free Software Initiative of Japan): the P-256 arithmetic and
  the random number generator, which the U2F firmware already used.
* **SHA-256** by Brian Gladman, as adapted in Gnuk.

What tomu-fido2 adds to that:

* FIDO2 (CTAP 2.0, and the credential management prototype of CTAP
  2.1): `ctap2.c`, with a small CBOR reader and writer and AES-256 for
  the PIN protocol.
* New flash storage (`store.c`): a device key, a signature counter and
  PIN state that survive power loss at any moment, resident credentials.
* A reworked transport: CTAPHID_CBOR, keepalive, cancel.
* Changes to the inherited code following a security review; each
  changed file says so in its header.
* A build of the protocol code for the PC with an emulated flash and a
  test suite (`firmware/host/`), and a guided test for a real key
  (`firmware/hwtest.py`).
* Everything Chopstx carries for other processors, boards and examples
  has been removed.

The history of the upstream repositories is kept in this one; the first
commit of this fork follows `449b9e5`.

## The bootloader

A Tomu runs the Toboot bootloader, which is also how firmware gets onto
it.  The firmware relies on the bootloader to erase its secrets before
anything else is written to the flash.  Released versions of Toboot do
not do that reliably.  **toboot-strict** is a fork of Toboot that does;
it is maintained alongside this firmware in its own repository.

**This firmware requires toboot-strict.2 or later.**  That version
occupies flash pages 0 to 7 and erases all of pages 8 to 63 before
every download.  It installs programs like this firmware, linked at
page 8 (0x2000) with toboot-strict's own header magic number, as well
as ordinary Tomu applications linked at page 16.  Upstream Toboot and
toboot-strict.1 do not know that magic: they write this firmware to the
wrong place (`dfu-util` ends with an error) and never start it.  In bootloader mode toboot-strict.2
shows up as `toboot-strict (N) <version>` (`dmesg`, `dfu-util -l`);
older versions show `Tomu Bootloader (N) <version>`.  Update the
bootloader first, then install the firmware: [TESTING.md](TESTING.md)
has the order of steps, the toboot-strict repository's README how to
update (or go back to upstream Toboot), and the
[firmware README](firmware/README.md#bootloader) the details.

## Layout

| Path | Content |
|---|---|
| `firmware/` | The firmware, its documentation and tests |
| `firmware/host/` | Protocol code built for the PC, test suite |
| `firmware/hwtest.py` | Guided test on a real key (resets the key) |
| `chopstx.c`, `entry.c`, `eventflag.c`, `mcu/`, `board/`, `rules.mk`, … | Chopstx, cut down to the EFM32 port |
| `TESTING.md` | Test procedure for a real key, bootloader and firmware |
| `LICENSES.md` | Who holds the copyright on what, and under which license |

## Quick start

``` sh
sudo apt install build-essential gcc-arm-none-eabi libnewlib-arm-none-eabi \
                 dfu-util openssl python3
make
# Tomu with toboot-strict.2 or later, in bootloader mode
# (LEDs alternate red/green):
dfu-util -d 1209:70b1 -D firmware/build/tomu-fido2.bin
```

Flashing erases every key on the device.  Details, including how to keep
credentials across updates, are in
[firmware/README.md](firmware/README.md).

## License

GNU General Public License, version 3 or (at your option) any later
version; see [COPYING](COPYING).  No other license is possible for the
firmware as a whole, because of the code it is built on.
[LICENSES.md](LICENSES.md) lists the parts, their copyright holders and
what a distributor has to do.

Copyright of the parts written for tomu-fido2: (C) 2026 David Piegdon.
