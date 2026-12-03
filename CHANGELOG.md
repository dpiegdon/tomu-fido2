# Changes

## 1.0.0

The first version of tomu-fido2, a fork of the U2F firmware for Tomu
(im-tomu/chopstx, branch `efm32`, commit `449b9e5`).  Compared with that
firmware:

- FIDO2 (CTAP 2.0): makeCredential, getAssertion, getNextAssertion,
  getInfo, clientPIN (PIN protocol 1), reset; CTAPHID_CBOR with
  keepalive and cancel.
- Passkeys (discoverable credentials), 32 by default, with credential
  management (the CTAP 2.1 prototype command) to list and delete them.
  Deleting or replacing a passkey revokes it on the key.
- Extensions `hmac-secret` and `credProtect`.
- OpenSSH resident and PIN-protected keys work.
- Setting the first PIN needs a touch.
- New flash storage for the device key, the signature counter, the PIN
  state and the passkeys, consistent after a power cut at any moment.
- Two-colour LEDs: green for FIDO2, red for U2F, both for a reset and
  for setting the first PIN.
- The watchdog stays on and resets a firmware that hangs.
- The firmware version is reported in the USB product string, in
  bcdDevice and in CTAPHID_INIT.
- The USB serial number is derived from the chip's unique number instead
  of being "0.00" on every key.
- Requires the bootloader toboot-strict 3.0 or later; linked at 0x2000.
- Fixes to the inherited U2F code from a security review; each changed
  file says so in its header.
- The protocol and storage code also builds for the PC, with a test
  suite against an emulated flash, and a guided test for a real key.
- The build no longer needs the Python module asn1crypto.
- Everything Chopstx carries for other processors and boards is removed.
