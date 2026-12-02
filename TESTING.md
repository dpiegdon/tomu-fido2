# Testing on a real Tomu

Everything in this repository is tested on the PC against an emulated
flash (`firmware/host/`).  This is the procedure for a real key.  It takes
about fifteen minutes, most of it `hwtest.py` (five minutes, 16 touches,
3 replugs).

**The key you test with is wiped several times.**  Use one that holds
nothing you need.  Do the bootloader update on one expendable key first:
if that update fails, the key needs an SWD probe to recover.

## What you need

* A PC with Linux and the key's udev rules (see `firmware/README.md`);
  until they are in place, run the `dfu-util` and `python3` commands with
  `sudo`.
* `dfu-util`.
* Python 3 with `fido2` (1.2 or 2.x) and `cryptography` for `hwtest.py`,
  and `pyusb` for the bootloader check
  (`pip install fido2 cryptography pyusb`, or the distribution packages
  `python3-fido2 python3-cryptography python3-usb`).
* Optional: `fido2-tools` (`fido2-token`), OpenSSH, a browser.
* The two images: `tomu-fido2.bin` (this repository,
  `firmware/build/`) and `toboot-strict-boosted.dfu` (the toboot-strict
  repository, `release/`).

To enter the bootloader, short the two outer pads of the Tomu with
tweezers while plugging it in.  The LEDs then alternate red and green and
`dmesg` shows `Tomu Bootloader (...) <version>`.

## 1. Bootloader

Skip this part to test the firmware alone; it runs under upstream Toboot
too, with the weakness described in the README's security section.

1. Enter the bootloader.  Note the version `dmesg` shows.
2. Install the updater, from the toboot-strict repository:

   ```
   dfu-util -d 1209:70b1 -D release/toboot-strict-boosted.dfu
   ```

   `dfu-util` may end with an error when the key resets; that is expected.
   **Do not unplug the key until its LEDs blink again.**
3. Unplug, enter the bootloader again.  **Check:** `dmesg` shows
   `Tomu Bootloader (N) v2.0-rc7+toboot-strict.1`.
4. Still in the bootloader, freshly plugged in:

   ```
   python3 tests/check_dfu_erase.py
   ```

   **Check:** it prints `OK: rejected ...; this is toboot-strict`.

## 2. Firmware

1. In the bootloader:

   ```
   dfu-util -d 1209:70b1 -D firmware/build/tomu-fido2.bin
   ```

2. Unplug and plug in normally.  **Check:** `dmesg` shows a HID device
   `0483:cdab`, manufacturer `tomu-fido2`, product
   `FIDO2/U2F key (Tomu)`.  The red LED flashes briefly.
3. Run the guided test and follow its prompts:

   ```
   python3 firmware/hwtest.py
   ```

   It tells you when to touch the key and when to unplug and replug it,
   each time after a pause of half a second so that a finger still on
   the pads from the step before does not count.  Touch only when asked,
   and only once.  **Check:**
   * the summary ends with `18 of 18 steps passed on the real key`;
   * the LED colours named in the prompts are the ones you see: green
     for FIDO2 requests, red for the two U2F steps, red and green
     together for the two resets and for setting the PIN;
   * the step "reset refused after 10 s" passes without any LED asking
     for a touch.

   If the test stops early, it says in which state it left the key and
   which PIN is set.  Running it again cleans up.

## 3. With the applications you use (optional)

The key is empty and has no PIN after `hwtest.py`.

* `fido2-token -L`, then `fido2-token -I <device>`: versions `U2F_V2`,
  `FIDO_2_0`, `FIDO_2_1_PRE`; extensions `credProtect`, `hmac-secret`;
  options `rk`,
  `up`, `noclientPin`, `credentialMgmtPreview`; 8 PIN retries.
* Credential management, once a PIN is set (`fido2-token -S <device>`)
  and a passkey exists (e.g. after the SSH step below):
  `fido2-token -L -r <device>` lists the relying parties,
  `fido2-token -L -k <rp id> <device>` the passkeys of one,
  `fido2-token -D -i <credential id> <device>` deletes one; each asks for
  the PIN and none needs a touch.  Setting the PIN needs a touch (both
  LEDs blink; `fido2-token` does not ask for it).  In Chrome the same is
  meant to be under chrome://settings/securityKeys; not tried yet.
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
* Browser: register and sign in at <https://webauthn.io>; once without a
  PIN, once after `fido2-token -S <device>` with user verification
  "required".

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
the README's security section.
