# FIDO2 / U2F firmware for Tomu

FIDO2 (CTAP 2.0) and U2F (CTAP1) security key firmware for the
[Tomu](https://tomu.im/) (EFM32HG309, 64 KiB flash, 8 KiB RAM), running
under the Toboot bootloader.  Touch the pads to confirm user presence.

## Features

* CTAP 2.0 over USB HID: authenticatorMakeCredential, GetAssertion,
  GetNextAssertion, GetInfo, ClientPIN (PIN protocol 1: set, change,
  getPINToken, retries) and Reset.
* hmac-secret extension.
* Resident (discoverable) credentials: 4 per flash page, `RK_PAGES` pages,
  i.e. 32 with the default `RK_PAGES=8`.
* ES256 (ECDSA P-256 / SHA-256) only.  "packed" self attestation for
  FIDO2, the certificate generated in `cert/` for U2F.
* U2F keeps working.  U2F key handles and CTAP2 credential IDs use the
  same format, so either protocol can use credentials made with the other.
* CTAPHID: PING, MSG, CBOR, INIT, WINK, CANCEL, KEEPALIVE.

### Limits

* Only a touch made after a CTAP2 request arrives counts; the LED blinks
  while the key waits, for at most 30 s.  U2F uses the older polling
  scheme: a touch is valid for 10 s.
* No built-in user verification (`uv` option): use a PIN.
* Once a PIN is set, it is required to make credentials and to use
  discoverable credentials (allowList-less GetAssertion).  User name and
  display name are returned only after PIN verification.
* Stored user name is truncated to 48 bytes, displayName to 40 bytes;
  user ID up to 64 bytes.
* 8 PIN retries in total; after 3 wrong PINs in a row the key has to be
  replugged.
* authenticatorReset is only accepted within 10 s of plugging in the key
  and needs a touch.  It erases all credentials, FIDO2 and U2F.
* One global signature counter for all credentials.

## Building

### Requirements

* GNU toolchain for ARM (`arm-none-eabi-gcc`) and newlib.  Debian/Ubuntu:
  `sudo apt install build-essential gcc-arm-none-eabi libnewlib-arm-none-eabi`.
  macOS: `brew tap osx-cross/arm && brew install arm-gcc-bin`.
* OpenSSL, to generate the U2F attestation certificate on the first build.
* Python 3 with asn1crypto (`pip3 install --user asn1crypto`, or
  `sudo apt install python3-asn1crypto`), used by `cert/dump-der.py` and
  `inject_key.py`.

If you ran `make` before installing asn1crypto, run `make certclean`
and `make` again.

### Build

``` sh
git clone https://github.com/im-tomu/chopstx.git
cd chopstx/u2f
make
```

Options:

* `make RK_PAGES=n` sets the number of flash pages for resident
  credentials (4 credentials per page).  The linker checks that the code
  still fits.
* `make ENFORCE_DEBUG_LOCK=0` disables the readout protection, which is
  enabled by default.

### Flashing

With Toboot installed:

``` sh
dfu-util -v -d 1209:70b1 -D build/u2f.bin
```

**Warning:** entering Toboot erases all of the key's storage: the device
key, the signature counter, the PIN and the resident credentials.  Every
credential made with the key stops working, unless you injected the
device key (see below).  This also applies when you flash this firmware
over the old U2F-only firmware: its existing U2F registrations are lost,
unless its key had been injected and you inject the same key again.

### udev rule

On Linux, give yourself access to the device, e.g. in
`/etc/udev/rules.d/10-tomu.rules`:

```
ACTION=="add|change", KERNEL=="hidraw*", SUBSYSTEM=="hidraw", ATTRS{idVendor}=="0483", ATTRS{idProduct}=="cdab", TAG+="uaccess"
```

The key shows up as "FIDO2 token (Tomu)".

## Injecting the device key

The firmware generates a random device key on its first boot; all
credential keys are derived from it.  To make credentials survive a
firmware update, generate the key on your computer, keep a copy in a safe
place, and inject it into the firmware image before every flashing:

``` sh
openssl ecparam -name prime256v1 -genkey -noout -outform der -out key.der
./inject_key.py --key key.der --ctr 1001
```

This patches the `.flash_storage` section of `build/u2f.elf` and writes
`build/u2f.bin`.  A raw 32-byte file is accepted as key as well.  `--ctr`
sets the signature counter: use a value above the current one (shown e.g.
by the webauthn.io or Yubico demo sites), as relying parties may reject
a counter that goes backwards.  The PIN and resident credentials are not
preserved.  Anyone with `key.der` can use all your credentials.

## Internals

* Flash: Toboot occupies the first 16 KiB.  Storage is at the top of the
  flash: 1 page device key, 2 pages state log (counter, PIN hash,
  retries), `RK_PAGES` pages of resident credentials, 1 KiB each.  Toboot's
  `erase_mask_hi` (`platform.c`) covers exactly these pages.
* RAM: the CTAPHID thread has a 2496-byte stack; its computed worst case
  (GetAssertion: ECDSA signing, hmac-secret ECDH) is 2196 bytes plus a
  36-byte exception frame.  Request and response buffers are 1025 and
  576 bytes.  Stack sizes and depths are listed in `u2f.ld`.

## License

This project is using code components of Chopstx and Gnuk written by Niibe Yutaka.

Copyright &copy; 2017, 2018 Sergei Glushchenko

This program is free software: you can redistribute it and/or modify it
under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful, but
WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program.  If not, see <http://www.gnu.org/licenses/>.

As additional permission under GNU GPL version 3 section 7, you may
distribute non-source form of the Program without the copy of the
GNU GPL normally required by section 4, provided you inform the
recipients of GNU GPL by a written offer.
