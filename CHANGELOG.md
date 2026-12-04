# Changes

## Unreleased

- EdDSA (Ed25519, COSE -8) credentials besides ES256: makeCredential
  takes the first of the two the platform lists, so `ssh-keygen -t
  ed25519-sk` and websites that prefer EdDSA get Ed25519 keys.  Also for
  passkeys, with the PIN, credProtect and hmac-secret; credential
  management shows each credential's key with its algorithm.  getInfo
  lists the algorithms (ES256 first).  U2F stays ES256 only and refuses
  EdDSA credential IDs.  Credentials and passkeys made by earlier
  versions are ES256 credentials as before, with the same keys.  An
  EdDSA login takes longer than an ES256 one (0.85 s instead of about
  0.6 s): the public key, which Ed25519 signs over,
  is not stored and is computed again each time.  Free flash for code
  goes down from about 7.3 KiB to about 2.8 KiB.
- PIN tokens as in CTAP 2.1: getInfo announces `pinUvAuthToken`, and
  browsers, OpenSSH, `fido2-token` and python-fido2 now ask for a token
  for one kind of request (register, sign in, manage passkeys) and one
  site.  A token is bound to the site of its first use, ends with the
  first request that gets a touch, is replaced by the next token, and
  lasts 10 minutes at most (30 s if unused).  Before, one token per
  power-up was good for everything until the key was unplugged, so a
  program that saw another one's request could repeat it for any site
  and at any time; what is still possible is in DESIGN.md, Security.
  Programs that use getPINToken keep working, also for credential
  management; deleting a passkey in chrome://settings/securityKeys more
  than 10 minutes after entering the PIN fails (open the page again).
  Costs 440 bytes of flash and 40 bytes of the CTAPHID thread's stack.
- PIN/UV auth protocol 2 of CTAP 2.1 besides protocol 1, for the PIN,
  PIN tokens, makeCredential, getAssertion, credential management and
  hmac-secret: keys derived with HKDF, a random IV before every
  ciphertext, 32-byte MACs.  getInfo lists the protocols as [2, 1];
  Chromium, Firefox, OpenSSH and `fido2-token` (libfido2) and
  python-fido2 now use protocol 2.  A token works only with the
  protocol it was handed out with.  hmac-secret outputs are the same
  with either protocol, so secrets derived before stay valid.
  makeCredential and getAssertion with a pinUvAuthParam answer an
  unknown pinUvAuthProtocol with CTAP1_ERR_INVALID_PARAMETER and a
  missing one with CTAP2_ERR_MISSING_PARAMETER, as CTAP 2.1 says (both
  were CTAP2_ERR_PIN_AUTH_INVALID); clientPIN and credential management
  take protocol 0 for an unknown one (it was
  CTAP2_ERR_MISSING_PARAMETER).
  Costs 664 bytes of flash, no RAM, and 16 bytes of the CTAPHID
  thread's stack depth (within the stack it has).
- Passkeys of a site come newest first, as CTAP 2.1 prescribes:
  getAssertion returns the one registered last, getNextAssertion the
  others from newer to older.  Before, they came in the order of their
  slots in flash, which garbage collection changes.  An account
  registered again counts as new.
  Credential management lists a site's passkeys in the same order.
  Each stored passkey carries a creation stamp for this, which never
  leaves the key; the stored displayName is now cut to 36 bytes
  instead of 40.  Costs 56 bytes of flash and no RAM.

## 1.0.1

- Works with Firefox.  Firefox (159 and later, on Linux) gives up on a
  key that sends nothing for 2 s, and the key exchange for the PIN alone
  takes longer than that on this CPU.  The key now sends keepalives
  about every 100 ms while it computes.
- Signing in with Chromium works for accounts with several credentials.
  Chromium first asks, with the PIN token and without touch, which of
  them are on the key; the key answered "none" for credentials with
  credProtect 3, which is what Chromium gives passkeys of sites that
  require user verification.  Such a request now finds a credential it
  names by ID.  It still verifies nobody: no UV flag, no account names,
  no discovery.
- getInfo reports maxCredentialCountInList (8) and
  maxCredentialIdLength (64), so that a browser sends an account's
  credential IDs in one request instead of asking about each.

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
