# Testing on a real Tomu

Everything in this repository is tested on the PC against an emulated
flash (`tests/host/`).  This is the procedure for a real key.  It takes
about fifteen minutes, most of it `hwtest.py` (five minutes, 21 touches,
3 replugs).

**The key you test with is wiped several times.**  Use one that holds
nothing you need.  Do the bootloader update on one expendable key first:
if that update fails, the key needs an SWD probe to recover.

## What you need

* A PC with Linux and the key's udev rule (see `README.md`);
  until they are in place, run the `dfu-util` and `python3` commands with
  `sudo`.
* `dfu-util`.
* Python 3 with `fido2` (1.2 or 2.x) and `cryptography` for `hwtest.py`,
  and `pyusb` for the optional bootloader check
  (`pip install fido2 cryptography pyusb`, or the distribution packages
  `python3-fido2 python3-cryptography python3-usb`).
* Optional: `fido2-tools` (`fido2-token`), OpenSSH, a browser.
* The two images: `tomu-fido2.bin` (this repository,
  `src/build/`) and `toboot-strict-boosted.dfu` (the toboot-strict
  repository, `release/`).

To enter the bootloader, short the two outer pads of the Tomu with
tweezers while plugging it in.  The LEDs then alternate red and green and
`dmesg` shows the bootloader's name and version: `toboot-strict (N)
<version>` for toboot-strict 3.0 and later, `Tomu Bootloader (N) <version>`
for older ones.

## 1. Bootloader

The firmware requires toboot-strict 3.0 or later (see "Bootloader" in
`DESIGN.md`); upstream Toboot and toboot-strict.1 never start
it.  Always update the bootloader first and install the firmware
second.

1. Enter the bootloader and look at what `dmesg` shows.  If it is
   `toboot-strict (N) <version>`, the bootloader is toboot-strict 3.0 or
   later: go on with part 2.
2. Otherwise (`Tomu Bootloader (N) v2.0-rc7` for upstream Toboot,
   `Tomu Bootloader (N) v2.0-rc7+toboot-strict.1`), install
   toboot-strict 3.0 with its updater, `release/toboot-strict-boosted.dfu`
   from the toboot-strict repository, as described in that
   repository's README ("Installing or updating the bootloader").  The
   same file works on upstream Toboot, on toboot-strict.1 and on
   toboot-strict 3.0 itself.  **Do not unplug the key until its LEDs
   blink again.**  That repository's TESTING.md describes the optional check
   `tests/check_dfu_erase.py`; do not use its `--erase-test` option
   after part 2, it erases the firmware.
3. **Check:** after replugging into the bootloader, `dmesg` shows
   `toboot-strict (N) v3.0` (or later).

What the key does in between: installing the updater erases the old
firmware and its storage (device key, PIN, credentials), and the
updater removes itself once it has written the new bootloader.  Until
part 2 is done no program is installed, so the key comes up in the
bootloader every time it is plugged in, even without shorting the pads
(LEDs alternate red and green, no HID device, `toboot-strict (5) ...`;
the number is the reason the bootloader was entered, and a power-on with
nothing to start shows 5).  That is expected.

Flashing this firmware under upstream Toboot or toboot-strict.1 does
not give a working key: they write it to page 16 instead of page 8,
`dfu-util` ends with an error (errADDRESS at block 48, after pages 16
to 63 were written), and they never start it (expected: after a few
resets the key is back in the bootloader; read from their source, not
tried).  Update
the bootloader and flash the firmware again.

To go back to upstream Toboot, use upstream's own updater as described
in "Going back to Toboot" in the toboot-strict README; it
erases this firmware and its storage.

## 2. Firmware

1. In the bootloader (toboot-strict 3.0 or later, see part 1):

   ```
   dfu-util -d 1209:70b1 -D src/build/tomu-fido2.bin
   ```

   This erases pages 8 to 63 and writes the firmware from page 8.

2. Unplug and plug in normally.  **Check:** `dmesg` shows a HID device
   `0483:cdab`, manufacturer `tomu-fido2`, product
   `FIDO2/U2F key (Tomu) v1.0.1` (the firmware version) and
   a serial number of eight hex digits.  The red LED flashes briefly.
3. Run the guided test and follow its prompts:

   ```
   python3 tests/hw/hwtest.py
   ```

   It tells you when to touch the key and when to unplug and replug it,
   each time after a pause of half a second so that a finger still on
   the pads from the step before does not count.  Touch only when asked,
   and only once.  **Check:**
   * the summary ends with `23 of 23 steps passed on the real key`;
   * the step "EdDSA: ..." prints how long its requests took, the
     touch included; the assertion without a touch is expected to take
     about 0.85 s (see DESIGN.md, "Timing");
   * the LED colours named in the prompts are the ones you see: green
     for FIDO2 requests, red for the two U2F steps, red and green
     together for the two resets and for setting the PIN;
   * the step "reset refused after 10 s" passes without any LED asking
     for a touch.

   If the test stops early, it says in which state it left the key and
   which PIN is set.  Running it again cleans up.
   If the key disconnects or resets itself in the middle, the test says
   in which step, waits up to 20 s for it and goes on; if it does not
   come back, the test stops and counts the remaining steps as not run.
4. Watchdog: leave the key plugged in and untouched for two minutes,
   then look at `dmesg`.  **Check:** no new "USB disconnect" or "new
   full-speed USB device" lines since step 2 (apart from the three
   replugs of `hwtest.py`).  A key that reconnects by itself every 9 to
   23 s is being reset by its watchdog.

## 3. With the applications you use (optional)

The key is empty and has no PIN after `hwtest.py`.

* `fido2-token -L`, then `fido2-token -I <device>`: versions `U2F_V2`,
  `FIDO_2_0`, `FIDO_2_1_PRE`, `FIDO_2_1`; extensions `credProtect`,
  `hmac-secret`; options `rk`, `up`, `credMgmt`, `noclientPin`,
  `pinUvAuthToken`, `makeCredUvNotRqd`, `credentialMgmtPreview`; PIN
  protocols `2, 1`;
  algorithms `es256`, `eddsa`; minpinlen 4; 8 PIN retries; the
  firmware version as `major: 0x01, minor: 0x00, build: 0x01` and
  `fwversion: 0x10001` (for 1.0.1).
* Credential management, once a PIN is set (`fido2-token -S <device>`)
  and a passkey exists (e.g. after the SSH step below):
  `fido2-token -L -r <device>` lists the relying parties,
  `fido2-token -L -k <rp id> <device>` the passkeys of one,
  `fido2-token -D -i <credential id> <device>` deletes one,
  `fido2-token -S -c -i <credential id> -k <user id> -n <name> -p
  <display name> <device>` renames one (listed again with the new
  names, the same credential ID); each asks for the PIN and none needs a
  touch.  Setting the PIN needs a touch (both
  LEDs blink; `fido2-token` does not ask for it).  In Chrome the same is
  meant to be under chrome://settings/securityKeys; not tried yet.  The
  PIN entered there is good for 10 minutes: a deletion after that fails,
  and the page has to be opened again.
* crede: `crede status --fido2` ends with "usable by crede"; then
  `crede slot add` (type fido2) and `crede slot list --fido2`.  Unplug,
  plug in, list again.
* SSH (OpenSSH 8.3 or later; each step one touch unless said otherwise,
  green LED):
  * Without a PIN on the key: `ssh-keygen -t ecdsa-sk -O resident -f
    /tmp/tomu_rk`, then `echo hi > /tmp/m; ssh-keygen -Y sign -f
    /tmp/tomu_rk -n file /tmp/m` writes `/tmp/m.sig`.
  * Set a PIN (`fido2-token -S <device>`, touch the key when both LEDs
    blink), then `ssh-keygen -t ecdsa-sk -O resident -O verify-required
    -O user=vr -f /tmp/tomu_vr`: asks for the PIN, one touch.  Signing
    with `/tmp/tomu_vr` asks for the PIN as well.
  * `ssh-keygen -t ecdsa-sk -f /tmp/tomu_plain` (not resident): does
    not ask for the PIN, one touch; signing with it does not ask either.
  * `ssh-keygen -t ecdsa-sk -O resident -f /tmp/tomu_rk2`: asks for the
    PIN; it does not ask "Overwrite?" (its lookup without a touch finds
    nothing, see the firmware README) but replaces the first key.
    Signing with the old `/tmp/tomu_rk` now fails: the replaced key is
    revoked.
  * `cd $(mktemp -d); ssh-keygen -K`: asks for the PIN, no touch, and
    saves `id_ecdsa_sk_rk` and `id_ecdsa_sk_rk_vr` (with their `.pub`
    files) whose public keys match `/tmp/tomu_rk2.pub` and
    `/tmp/tomu_vr.pub`.
  * `fido2-token -L -k ssh: <device>` lists both (`uvopt+id`, `uvreq`);
    delete `vr` with `fido2-token -D -i <its credential id> <device>`;
    signing with `/tmp/tomu_vr` then fails.
  * Ed25519: `ssh-keygen -t ed25519-sk -O resident -O user=ed -f
    /tmp/tomu_ed` (asks for the PIN), and signing with it as above;
    `fido2-token -L -k ssh: <device>` shows it as `eddsa`.
* Browser: register and sign in at <https://webauthn.io>; once without a
  PIN, once after `fido2-token -S <device>` with user verification
  "required", and once more with user verification "discouraged" and
  no discoverable credential: Chrome then registers without asking for
  the PIN, green LED (before, it used U2F: red LED).

## What to report when something fails

* The complete output of `hwtest.py`, or of the command that failed.
* The `dmesg` lines from plugging the key in.
* What the LEDs did, and when.
* Whether the key still answers `fido2-token -I` afterwards, and whether
  unplugging and replugging brings it back.  A key that stops answering
  in the middle of a request, or resets itself, most likely ran out of
  stack: say which step it was.

## What this does not cover

Power loss during a flash write, wear of the flash, the randomness of the
noise source, and attacks that need physical access.  The first two are
covered by the tests on the emulated flash; the others are described in
the security section of `DESIGN.md`.
