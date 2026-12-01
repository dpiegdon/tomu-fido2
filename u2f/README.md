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

### Behaviour and limits

* LEDs: green blinks while a FIDO2 request waits for a touch, red for
  U2F, both together for authenticatorReset.  A colour you did not
  expect means some other program is talking to the key.
* Only a touch made after a request arrives counts.  FIDO2 waits up to
  30 s.  U2F hosts poll: the first poll is refused, and a touch counts
  while the host keeps polling (the request is forgotten after half a
  second without traffic).
* `"up": false` (an assertion without touch) is only honoured for a plain
  signature over a credential ID the caller supplies.  hmac-secret and
  the lookup of discoverable credentials always need a touch; such
  requests are refused with CTAP2_ERR_UNSUPPORTED_OPTION.  This rules out
  setups that derive a secret without touch, such as
  `systemd-cryptenroll --fido2-with-user-presence=no`.
* No built-in user verification (`uv` option): use a PIN.
* Once a PIN is set, it is required to make credentials and to use
  discoverable credentials (allowList-less GetAssertion).  User name and
  display name are returned only after PIN verification.
* Stored user name is truncated to 48 bytes, displayName to 40 bytes;
  user ID up to 64 bytes.
* 8 PIN retries in total; after 3 wrong PINs in a row the key has to be
  replugged.
* authenticatorReset must be requested within about 10 s of plugging in
  the key and needs a touch, for which the key then waits up to 30 s.
  It erases all credentials, FIDO2 and U2F.
* One global signature counter for all credentials.  Flash stores an
  upper bound which moves 64 ahead at a time, so the counter jumps by up
  to 64 when the key is replugged.
* authenticatorGetNextAssertion works for 30 s after the request and
  until another message is processed; assertions come in storage order,
  and only the first one carries an hmac-secret output.  (CTAPHID
  channels do not separate programs from each other: every program with
  access to the key can use any channel and sees all responses.)

## Security

What the key protects against, and what it does not.  Read this before
you rely on it.

* **No secure element.**  All secrets are in the microcontroller's flash.
  Their protection is the debug lock (set on first boot, effective from
  the next power-up) and the bootloader.  Fault injection and other
  laboratory attacks were not considered.
* **Toboot does not protect the keys by itself.**  The firmware asks
  Toboot to erase the storage pages before new firmware is written, but
  released Toboot versions (up to v2.0-rc7 at least) only do that for a
  download which starts at block 0.  A download starting at any other
  block writes that flash page directly: somebody with a few minutes of
  physical access can short the pads to enter Toboot and then clear the
  PIN, or plant code which reads the device key.  Use a Toboot with that
  hole fixed.  Without one, treat physical access to the key as access to
  its secrets.
* **A touch is not bound to a request.**  The key has no display.  A
  program on your computer that sends its own request first gets the
  touch you meant for another one.  The LED colour is the only hint.
* **Without a PIN, holding the key is enough** to use every credential
  on it.
* **A PIN does not protect everything.**  Credentials whose ID the caller
  knows (all non-discoverable ones, and U2F) can be used with a touch and
  without the PIN, as CTAP 2.0 specifies; so can hmac-secret, which then
  yields the "no user verification" secret.  A PIN token is valid for all
  relying parties until the key is unplugged.
* **Randomness** comes from ADC noise (NeuG).  Its quality on this chip
  has not been measured, and its health tests would not notice a dead
  noise source.  Signature nonces are additionally derived from the
  private key and the message, so signing does not depend on it; the
  device key generated on first boot does.  Inject a key generated on
  your computer if that worries you.
* The U2F attestation key is generated per build and is the same in every
  key flashed from that build.  The AAGUID is fixed.

## Testing

* `host/`: the protocol code built for the PC with an emulated flash,
  driven by python-fido2.  `make test` in `host/` (needs python3 with
  fido2, cryptography and pytest).
* `hwtest.py`: guided test of all features on a real key.  It tells you
  when to touch and when to replug.  **It resets the key.**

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

**Warning:** flashing erases all of the key's storage: the device key,
the signature counter, the PIN and the resident credentials (Toboot does
this when the download starts, on behalf of the installed firmware).
Every credential made with the key stops working, unless you injected
the device key (see below).  This also applies when you flash this
firmware over the old U2F-only firmware: its existing U2F registrations
are lost, unless its key had been injected and you inject the same key
again.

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
preserved.

Anyone with `key.der` can use all your credentials.  So can anyone with
the patched `build/u2f.elf` and `build/u2f.bin`, which contain the key in
the clear (the script makes them readable for you only): delete them
after flashing.

## Internals

* Flash: Toboot occupies the first 16 KiB.  Storage is at the top of the
  flash: 1 page device key, 2 pages state log (counter, PIN hash,
  retries), `RK_PAGES` pages of resident credentials, 1 KiB each.  Toboot's
  `erase_mask_hi` (`platform.c`) covers exactly these pages.  State
  records are read back after writing.  If one does not take (worn out
  flash), the key falls back to what flash holds and refuses the
  operation: no PIN attempt and no signature without a stored record.
* RAM: the CTAPHID thread has a 2560-byte stack; its computed worst case
  is about 2100 bytes plus a 36-byte exception frame.  That area is
  overwritten after every request.  Request and response buffers are 1025 and
  576 bytes.  Stack sizes and depths are listed in `u2f.ld`; RAM is
  full, so anything that needs more stack has to take it from somewhere.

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
