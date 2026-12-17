# tomu-fido2

> [!CAUTION]
> While this is a neat excursion into FIDO2 on microcontrollers,
> <b>BOTH SUPPORTED SSH KEY TYPES `sk-ecdsa` AND `sk-ed25519` AND FIDO2 AND PASSKEYS SHOULD BE
> <a href="https://www.schneier.com/blog/archives/2026/12/new-cryptanalytic-results-against-ecc.html">CONSIDERED USELESS</a>
> AND NOT USED FOR PRODUCTIVE AUTHENTICATION! THIS HOLDS FOR ALL U2F, FIDO1, FIDO2 AND FIDO2.1 KEYS, NOT JUST THIS ONE.</b>

tomu-fido2 is a FIDO2 and U2F security-key firmware for the original
[Tomu](https://tomu.im/), the USB board that fits inside the port
(EFM32HG309, Cortex-M0+, 64 KiB flash, 8 KiB RAM).  With it a Tomu works
as a passkey and second-factor device for websites, as an SSH key, and as
a key for tools that derive secrets from it (`hmac-secret`).  You confirm
each use by touching the pads.

It **requires the bootloader
[toboot-strict](https://github.com/dpiegdon/toboot-strict), version 3.0 or
later**; under stock Toboot it does not start.

Repository: <https://github.com/dpiegdon/tomu-fido2>

This is an independent hobby project, not certified by, endorsed by or
affiliated with the FIDO Alliance, the Tomu project or the authors of the
software it builds on.

## How it differs from the U2F firmware for Tomu

tomu-fido2 is a fork of the U2F firmware from
[im-tomu/chopstx](https://github.com/im-tomu/chopstx) (branch `efm32`).

| | U2F firmware | tomu-fido2 |
|---|---|---|
| Protocols | U2F | FIDO2, CTAP 2.1 (`FIDO_2_1`) with additional hardening (below), and U2F |
| Passkeys (discoverable credentials) | no | 32, with listing, renaming and deletion |
| PIN | no | optional |
| Extensions | none | `hmac-secret`, `credProtect` |
| Algorithms | ES256 (ECDSA P-256) | ES256 and EdDSA (Ed25519); U2F ES256 only |
| OpenSSH | `ecdsa-sk` | `ecdsa-sk` and `ed25519-sk`, also resident and PIN-protected keys |
| Storage | device key and counter | device key, counter, PIN state and passkeys; consistent after a power cut at any moment |
| Bootloader | Toboot | toboot-strict 3.0 or later |
| Secrets at a firmware update | whatever the bootloader leaves | always erased before the new firmware is written |

The additional hardening, where the key is stricter than CTAP 2.1:

* setting the first PIN needs a touch;
* a request without a touch never counts as user verification: no UV
  flag, no account names, no discovery of passkeys;
* once a PIN is set, no passkey is discovered without it;
* a shortened site name (RP ID) in the list of passkeys never ends in
  half a character.

These, and the few places where the key otherwise does less than CTAP
2.1 describes, are listed in [Deviations from CTAP
2.1](DESIGN.md#deviations-from-ctap-21).

Credentials are ES256 (ECDSA P-256) or EdDSA (Ed25519), whichever of the
two the website or program lists first; U2F uses ES256 only.  EdDSA
needs 0.85 s of computing per login on this CPU, ES256 a little
over half a second (see [DESIGN.md](DESIGN.md)).  There is no
built-in user verification other than the PIN.

## Why: the threat model

A FIDO key holds private keys that must never leave it, and uses them only
when the person holding it agrees.

What tomu-fido2 protects against:

* **Phishing and stolen passwords.**  A credential works only for the
  site it was made for, and only with a touch.
* **Software on your computer reading the keys.**  No command returns a
  private key.
* **Someone who finds or borrows the key**, if you set a PIN: passkeys are
  not listed or used without it, and eight wrong PINs block it.
* **Someone who installs their own firmware to read the flash.**  The
  debug port is locked, and toboot-strict erases the whole key before it
  installs anything.  This is why stock Toboot, which can be made to skip
  the erase, is not supported.

What it does not protect against:

* **Laboratory attacks.**  A Tomu has no secure element; fault injection
  and chip-level attacks were not considered.
* **A program on your computer that asks first.**  The key has no display:
  a touch confirms whichever request is waiting.  The LED colour is the
  only hint (see below).
* **Use without a PIN.**  Whoever holds a key without a PIN can use every
  credential on it.
* **Loss.**  Nothing can be backed up, and every firmware update erases
  the key.  Keep a second way into whatever it protects.

The details, and what a PIN does and does not cover, are in the
[Security](DESIGN.md#security) section of [DESIGN.md](DESIGN.md).  Read
it before you trust a key with anything.

## Using it

### Installing

1. Install toboot-strict 3.0 or later, as its
   [README](https://github.com/dpiegdon/toboot-strict) describes.
2. Enter the bootloader (short the two outer pads while plugging the Tomu
   in; the LEDs alternate red and green) and install the firmware:

   ``` sh
   make install
   ```

   This installs the newest released image from [dist/](dist/) with
   `dfu-util -d 1209:70b1 -D <image>`.  Your own build is
   `src/build/tomu-fido2.bin`.

3. On Linux, give yourself access to the key, for example in
   `/etc/udev/rules.d/10-tomu.rules`:

   ```
   ACTION=="add|change", KERNEL=="hidraw*", SUBSYSTEM=="hidraw", ATTRS{idVendor}=="0483", ATTRS{idProduct}=="cdab", TAG+="uaccess"
   ```

4. Unplug the key and plug it in again.  It shows up as
   `FIDO2/U2F key (Tomu) v1.1.0`.

**Installing or updating the firmware erases everything on the key**:
every passkey, the PIN, and the key all other credentials are derived
from.  Every registration made with it has to be made again.

Websites and programs then use the key like any other FIDO2 key; try it
at <https://webauthn.io>.

### LEDs

| LEDs | Meaning | What to do |
|---|---|---|
| Green blinks steadily | A FIDO2 request (browser passkey, `ssh`, `fido2-token`, crede) waits for a touch, for up to 30 s | Touch the key if you started the request |
| Red blinks steadily | A U2F request (older "security key" logins) waits for a touch | Touch the key if you started the request |
| Red and green blink together | Something irreversible waits for a touch: wiping the key (reset), or setting its first PIN | Touch only if you asked for exactly that |
| A short flash | The key is plugged in (red) or has just handled a message; no touch is wanted | Nothing |
| Red and green alternate | The bootloader is running, not the firmware | Flash a firmware, or replug without shorting the pads |

The key can not show which website or program is asking.  A blinking
LED you did not expect, or a colour you did not expect, means another
program is talking to the key: do not touch it.

### PIN

The key works without a PIN.  Set one to protect passkeys against
whoever finds the key, and to list or delete what is stored on it:

``` sh
fido2-token -L                  # the key's device path, e.g. /dev/hidraw5
fido2-token -S /dev/hidraw5     # set a PIN; touch when both LEDs blink
fido2-token -C /dev/hidraw5     # change it
```

`fido2-token -S` does not say that it waits for a touch.  Three wrong
PINs in a row block the PIN until the key is replugged, eight in total
block it for good; only a reset (which wipes the key) helps then.

With a PIN set, storing a passkey needs it; a registration that stores
nothing on the key (a site that does not ask for user verification,
`ssh-keygen` without `-O resident`) needs only a touch, as over U2F
(CTAP 2.1's `makeCredUvNotRqd`), and gets no user verification.

Once the PIN is entered, the program gets a token for it as in CTAP 2.1:
for one site, for the kind of request it asked for, and only until the
first request with a touch, the next token, or 10 minutes have passed.
Details and what remains possible for a program that sees another one's
requests are in [DESIGN.md](DESIGN.md#security).

The PIN, the token and hmac-secret travel encrypted with one of the two
PIN protocols of CTAP 2.1, which the program chooses.  The key offers
both and prefers protocol 2; browsers, OpenSSH, `fido2-token` and
python-fido2 use it.  Secrets derived with hmac-secret are the same
with either protocol.

### SSH

OpenSSH 8.3 or later.  Each step asks for one touch (green LED).

``` sh
ssh-keygen -t ecdsa-sk -f ~/.ssh/id_tomu
```

creates a key pair whose private half stays in the Tomu (`-t
ed25519-sk` works as well; signing takes longer).  The file
`~/.ssh/id_tomu` holds only a handle that is useless without the key
and a touch, so the passphrase `ssh-keygen` offers for it can stay
empty.  Put `~/.ssh/id_tomu.pub` into `authorized_keys` as usual.

Options (they can be combined):

* `-O resident` also stores the handle on the Tomu, so that it can be
  fetched again on another computer:

  ``` sh
  cd ~/.ssh && ssh-keygen -K    # needs a PIN on the key; no touch
  ```

  This writes `id_ecdsa_sk_rk*` (and `id_ed25519_sk_rk*`) files for every
  SSH key on the Tomu.
  Without a PIN on the key it fails with "invalid format".  A second
  resident key for the same user name replaces the first one without
  asking; give each its own name with `-O user=NAME`.
* `-O verify-required` makes every use of the key ask for the PIN in
  addition to the touch.  It needs a PIN on the key.

`ssh-keygen` asks for the PIN when it makes a key only with `-O
resident`.

Stored SSH keys and passkeys are listed with `fido2-token -L -r
/dev/hidraw5` (the sites; SSH keys are under `ssh:`) and `fido2-token
-L -k ssh: /dev/hidraw5`, and deleted with `fido2-token -D -i
<credential id> /dev/hidraw5`.  A deleted key stops working.
`fido2-token -S -c -i <credential id> -k <user id> -n <name> -p
<display name> /dev/hidraw5` renames one (the IDs in base64, as the
listing shows them); the key itself stays the same.

### Wiping the key

`fido2-token -R /dev/hidraw5`, within 10 seconds of plugging the key in;
touch it when both LEDs blink.  This removes every credential and the
PIN.

## Fine print

### Building and testing

``` sh
sudo apt install build-essential gcc-arm-none-eabi libnewlib-arm-none-eabi \
                 dfu-util openssl python3
make            # builds src/build/tomu-fido2.bin
make test       # tests on the PC; needs python3 with fido2, cryptography, pytest
make release    # both, then the image with checksums in release/
make dist       # the same, then stores the image in dist/ (when tagging a version)
make install    # installs the newest image in dist/ with dfu-util
```

Build options (`make -C src ...`, after `make clean`):

* `RK_PAGES=n`: flash pages for passkeys, 2 to 16; the default, 9, holds
  32.
* `WATCHDOG=0`: no watchdog.  By default the key resets itself if the
  firmware hangs for about 16 s.
* `ENFORCE_DEBUG_LOCK=0`: leave the debug port open.

The tests run the firmware's protocol and storage code on the PC against
an emulated flash, including power cuts and worn flash, and drive it with
python-fido2 and, where installed, the real `ssh-keygen` and
`fido2-token`.  `python3 tests/hw/hwtest.py` is a guided test on a real
key (it wipes the key); [TESTING.md](TESTING.md) is the whole procedure
for hardware.

| Path | Content |
|---|---|
| `src/` | The firmware |
| `chopstx/` | Chopstx, the thread library, cut down to the EFM32 port |
| `tests/host/` | The firmware built for the PC, and the tests |
| `tests/hw/` | The guided test for a real key |
| `tools/` | Key injection, generation of the U2F attestation certificate |
| `dist/` | The tested image of each released version; see [dist/README.md](dist/README.md) |
| `DESIGN.md` | Exact behaviour, limits, security, internals |
| `TESTING.md`, `CHANGELOG.md`, `LICENSES.md` | Test procedure for hardware, history, licenses |

### Versioning

The version is set in [version.mk](version.mk).  A key reports it in the USB
product string (`FIDO2/U2F key (Tomu) v1.1.0`), in `bcdDevice`
(major.minor), in the version bytes of CTAPHID_INIT and in getInfo's
`firmwareVersion` as 0x00MMmmbb (0x10100 for 1.1.0); `fido2-token -I`
prints the last two (`major`, `minor`, `build`; `fwversion`).

A release is one commit that sets the version and adds the image built
from it to `dist/` (`make dist`); that commit gets the tag `v<version>`
once the image has been tested on a key.

The USB ID `0483:cdab` is the one of the U2F firmware this is based on,
kept so that existing udev rules keep working.

### Licensing and origin

GNU General Public License, version 3 or (at your option) any later
version; see [LICENSE](LICENSE).  No other license is possible for the
firmware as a whole, because of the code it is built on.
[LICENSES.md](LICENSES.md) lists the parts, their copyright holders and
what a distributor has to do.

tomu-fido2 is built on:

* the **U2F firmware for Tomu** by Sergei Glushchenko
  ([im-tomu/chopstx](https://github.com/im-tomu/chopstx), branch `efm32`,
  commit `449b9e5`): USB HID transport, U2F, touch sensing, the EFM32
  port;
* **[Chopstx](https://git.gniibe.org/cgit/chopstx/chopstx.git)** 1.4 by
  NIIBE Yutaka (Flying Stone Technology), the thread library; its own
  README is [chopstx/README](chopstx/README);
* **[Gnuk](https://git.gniibe.org/cgit/gnuk/gnuk.git) and NeuG** by NIIBE
  Yutaka (Free Software Initiative of Japan): P-256 and Ed25519
  arithmetic and the random number generator;
* **SHA-256** by Brian Gladman, as adapted in Gnuk.

New in tomu-fido2: FIDO2 (`ctap2.c`, CBOR, AES-256 for the PIN protocols,
SHA-512 for Ed25519),
the flash storage (`store.c`), the reworked CTAPHID transport, changes to
the inherited code after a security review (each changed file says so in
its header), and the tests.  The history of the upstream repositories is
kept in this one.

Copyright of the parts written for tomu-fido2: (C) 2026 David Piegdon.
