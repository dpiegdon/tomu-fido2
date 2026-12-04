# Licensing

## In short

* **tomu-fido2 is licensed under the GNU General Public License, version
  3 or (at your option) any later version** (SPDX: `GPL-3.0-or-later`).
  The full text is in [LICENSE](LICENSE).
* **This is the only license the firmware as a whole can have.**  It
  contains the elliptic curve arithmetic and the random number generator
  of Gnuk and the Chopstx thread library, which are available under
  GPL-3.0-or-later and nothing else.  Whoever distributes the firmware,
  in source or as an image, must do so under the GPL, version 3 or a
  later one.
* The parts written for tomu-fido2 (see the last row of the table) are
  under GPL-3.0-or-later as well.  Their copyright holder could offer
  those files alone under further terms; that would not change the
  license of the firmware.

The firmware is assembled from several projects.  What differs between
its parts is the copyright holders and one additional permission that
covers only some of them.  This file records what each file's own notice
says.  It is a summary made in good faith, not legal advice; the notices
in the files are authoritative.

## By origin

| Files | Origin | Copyright | License |
|---|---|---|---|
| `chopstx/chopstx.c`, `chopstx/chopstx.h`, `chopstx/chopstx-cortex-m.[ch]`, `chopstx/entry.c`, `chopstx/eventflag.[ch]`, `chopstx/sys.h`, `chopstx/adc.h`, `chopstx/usb_lld.h`, `chopstx/usb_lld_driver.h`, `chopstx/rules.mk` | [Chopstx](https://git.gniibe.org/cgit/chopstx/chopstx.git) 1.4 | Flying Stone Technology / NIIBE Yutaka and the contributors in [AUTHORS](chopstx/AUTHORS) | GPL-3.0-or-later **with** the additional permission in [EXCEPTION](chopstx/EXCEPTION) |
| `chopstx/mcu/*-efm32.[ch]`, `chopstx/board/board-tomu.h` | EFM32 port of Chopstx (im-tomu) | Sergei Glushchenko | GPL-3.0-or-later with the same additional permission |
| `chopstx/mcu/efm32.h` | Silicon Labs register definitions, modified | Silicon Laboratories, Inc.; Sergei Glushchenko | zlib-style permissive notice (Silicon Labs) for the original, GPL-3.0-or-later with the additional permission for the modifications |
| `src/u2f.c`, `src/u2f-hid.c`, `src/u2f-apdu.c`, `src/usb-hid.c`, `src/csn.c`, `src/hmac.c`, `src/platform.c` and their headers, `src/tomu-fido2.ld`, `src/Makefile`, `tools/cert/`, `tools/inject_key.py` | U2F firmware for Tomu (im-tomu/chopstx, branch `efm32`), modified here | Sergei Glushchenko; Sean Cross (`platform.c`); David Piegdon for the changes, which are marked in each file | GPL-3.0-or-later with the additional permission |
| `src/bn.[ch]`, `src/mod.[ch]`, `src/modp256r1.[ch]`, `src/jpc.c`, `src/jpc_p256r1.c`, `src/jpc-ac_p256r1.h`, `src/ecc.c`, `src/ec_p256r1.[ch]`, `src/call-ec.c`, `src/call-ec_p256r1.c`, `src/affine.h`, `src/field-group-select.h`, `src/neug.[ch]`, `src/random.[ch]` | [Gnuk](https://git.gniibe.org/cgit/gnuk/gnuk.git) and NeuG, some modified here | Free Software Initiative of Japan / NIIBE Yutaka | GPL-3.0-or-later, **without** the additional permission |
| `src/ecc-ed25519.c`, `src/mod25638.[ch]` | [Gnuk](https://git.gniibe.org/cgit/gnuk/gnuk.git) 2.2 (commit `438d89d`), modified here (see the notice in `ecc-ed25519.c` and `mod25638.c`; `mod25638.h` has none) | Free Software Initiative of Japan / NIIBE Yutaka; David Piegdon for the changes | GPL-3.0-or-later, **without** the additional permission |
| `src/sha256.[ch]` | Brian Gladman's SHA-2, as adapted in Gnuk, compression function rewritten here | Dr Brian Gladman | His BSD-style terms, or alternatively the GPL; used here under the GPL.  The notice in the file must be kept. |
| `src/bn-thumb1.h` | U2F firmware for Tomu | Sergei Glushchenko (as part of that firmware) | No notice of its own.  Its comment says parts are generated from or copied from TomsFastMath (public domain) and that the multiply-accumulate macro follows a published paper.  Distributed here under the license of the firmware it came with, GPL-3.0-or-later. |
| `src/toboot.h` | [Toboot](https://github.com/im-tomu/toboot) `toboot-api.h` | Sean Cross | No notice in this copy.  Upstream now distributes the file under Apache-2.0 (Toboot as a whole under GPL-3.0), which is compatible with GPL-3.0-or-later. |
| `src/ctap2.[ch]`, `src/store.[ch]`, `src/cbor.[ch]`, `src/aes.[ch]`, `src/sha512.[ch]`, `version.mk`, `src/version.h`, `tests/` | Written for tomu-fido2 | David Piegdon | GPL-3.0-or-later |

Files that carry no notice (most headers, build files) are covered by the
license of the project they came from, as listed above.

`src/aes.c` is an original implementation of AES (FIPS 197); the S-box is
part of the standard.  `src/sha512.c` is an original implementation of
SHA-512 (FIPS 180-4); its constants are part of the standard.  The table
of points in `src/ecc-ed25519.c` was computed for tomu-fido2 (it is
defined in a comment there); the other constants are Gnuk's.

## Consequences for distribution

* **Source**: distribute under GPL-3.0-or-later, keep every existing
  notice, and mark files you change as changed, with a date (GPL
  section 5).
* **Binaries** (a firmware image, a key with the firmware on it): the
  additional permission in `chopstx/EXCEPTION` lets a *Chopstx* binary be passed
  on without a copy of the GPL.  The firmware also contains Gnuk code,
  which does not grant that permission, so it does **not** apply to the
  firmware image as a whole.  Follow section 6 of the GPL in full: ship
  the license text and either the corresponding source or a written offer
  for it.
* The U2F attestation certificate and key are generated by
  `tools/cert/gen.sh` at build time and are not part of the source.

## Not covered by the license

* **USB IDs.**  The firmware announces itself as `0483:cdab`, inherited
  from the U2F firmware for Tomu it is based on.  `0x0483` is the vendor
  ID of STMicroelectronics.  The project keeps this ID deliberately, for
  compatibility with the earlier Tomu U2F firmware and the udev rules
  written for it.
* **FIDO.**  "FIDO", "FIDO2" and "U2F" are trademarks of the FIDO
  Alliance.  This firmware implements the published specifications; it is
  not certified by, endorsed by or affiliated with the FIDO Alliance, and
  its AAGUID is not registered anywhere.
