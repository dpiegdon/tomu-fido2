# tomu-fido2: design

Exact behaviour, limits, security properties and internals of the
firmware.  What it is, how to install and use it, and how to build and
test it are in the [README](README.md).  Source files named here
without a directory are in `src/`.

## Features

* CTAP 2.1 over USB HID, announced as `FIDO_2_1` (and `FIDO_2_0`,
  `FIDO_2_1_PRE`, `U2F_V2`): authenticatorMakeCredential, GetAssertion,
  GetNextAssertion, GetInfo, ClientPIN (set, change, getPINToken,
  getPinUvAuthTokenUsingPinWithPermissions, retries), Reset,
  CredentialManagement and Selection.  PIN tokens with permissions,
  bound to one relying party (option `pinUvAuthToken`), and both PIN/UV
  auth protocols, 1 and 2 (see "Behaviour and limits").  Where the key
  deviates from CTAP 2.1, on purpose or for want of room, is listed
  under [Deviations from CTAP 2.1](#deviations-from-ctap-21).
* **Setting the first PIN needs a touch** (not in CTAP: see Security and
  [Deviations](#deviations-from-ctap-21)).
  Programs do not ask for this touch, since no other key needs it: when
  you set a PIN, both LEDs blink and the key waits up to 30 s for you to
  touch it.  Changing the PIN needs the old one, no touch.
* Extensions hmac-secret and credProtect (CTAP 2.1, levels 1 to 3).
* Resident (discoverable) credentials: 4 per flash page, of which one
  page's worth is kept free so that space is always reclaimable, i.e. 32
  with the default `RK_PAGES=9` (`4 × (RK_PAGES − 1)`; `RK_PAGES` can be
  2 to 16).  A full store refuses new ones, also the re-registration of
  an existing account: delete one first (a deviation, see
  [Deviations](#deviations-from-ctap-21)).
* Credential management: list relying parties and passkeys, delete a
  passkey, change its user name and display name (`fido2-token -L`,
  `-L -r`, `-L -k`, `-D -i`, `-S -c`, python-fido2's
  `CredentialManagement`).  authenticatorCredentialManagement of CTAP
  2.1 (command 0x0a, option `credMgmt`), authorised with a PIN token
  with the `cm` permission, and the same as its prototype (command
  0x41, version `FIDO_2_1_PRE` and option `credentialMgmtPreview`),
  which older clients use and which also takes getPINToken's tokens.
  OpenSSH resident keys (`ssh-keygen -O resident`, `-O
  verify-required`, `ssh-keygen -K`) work.
* authenticatorSelection (command 0x0b): waits for a touch, as browsers
  ask every key they see when they want the user to pick one.
* ES256 (ECDSA P-256 / SHA-256) and EdDSA (Ed25519, RFC 8032).
  makeCredential takes the first of the two in the platform's
  pubKeyCredParams; getInfo lists both (`algorithms`, ES256 first, the
  faster one here).  EdDSA public keys are COSE OKP keys, signatures the
  raw 64 bytes.  "packed" self attestation for FIDO2 (with the
  credential's algorithm), the certificate generated in `tools/cert/`
  for U2F.  U2F is ES256 only: it answers an EdDSA credential ID like
  an unknown key handle.
* U2F keeps working.  U2F key handles and CTAP2 credential IDs use the
  same format, so either protocol can use credentials made with the other,
  except those with credProtect 3, which need user verification, and
  EdDSA ones; neither is ever accepted over U2F.
* CTAPHID: PING, MSG, CBOR, INIT, WINK, CANCEL, KEEPALIVE.
  Keepalives go out when a FIDO2 request is taken up, every 100 ms
  while it waits for a touch, and about every 100 ms while it computes:
  the elliptic curve code calls `ec_progress ()` every few steps of a
  scalar multiplication (always the same steps, whatever the scalar).
  One multiplication takes from half a second (public key, signature)
  to more than two (key exchange), and Firefox gives up on a key that
  is silent for 2 s.  U2F has no keepalives.  See "Timing" under
  Internals.

### Behaviour and limits

* LEDs: green blinks while a FIDO2 request waits for a touch, red for
  U2F, both together for authenticatorReset and for setting the first
  PIN.  A colour you did not
  expect means some other program is talking to the key.
* Only a touch made after a request arrives counts.  FIDO2 waits up to
  30 s.  U2F hosts poll: the first poll is refused, and a touch counts
  while the host keeps polling (the request is forgotten after half a
  second without traffic).
* A touch that does not come within the 30 s ends makeCredential and
  getAssertion with CTAP2_ERR_OPERATION_DENIED (CTAP 2.1, 6.1.2 step 14,
  6.2.2 step 9; also the zero-length pinUvAuthParam that some platforms
  send to let the user pick a key), and a makeCredential whose
  excludeList names a credential of this key with
  CTAP2_ERR_CREDENTIAL_EXCLUDED, touched or not (6.1.2 step 13).
  authenticatorSelection, authenticatorReset and the touch for the first
  PIN answer CTAP2_ERR_USER_ACTION_TIMEOUT.  A CTAPHID_CANCEL ends any
  of them with CTAP2_ERR_KEEPALIVE_CANCEL.  What clients make of this:
  Chromium and Firefox end the request with "not allowed" (Chromium
  used to keep its dialog open after CTAP2_ERR_USER_ACTION_TIMEOUT
  until the site's own timeout), python-fido2 reports it as a bad
  request instead of a timeout, and OpenSSH (`sk-usbhid.c`) takes
  CTAP2_ERR_OPERATION_DENIED for "PIN required": `ssh-keygen` and `ssh`
  then ask for a PIN, also on a key without one, instead of saying that
  the key was not touched.
* `"up": false` (an assertion without touch) is honoured, also for
  discoverable credentials (OpenSSH uses it to ask whether a key
  exists), but never with hmac-secret: that is refused with
  CTAP2_ERR_UNSUPPORTED_OPTION, as CTAP 2.1, 12.5 has it.  makeCredential
  with `"up": false`, and an `"rk"` option in getAssertion, are refused
  (CTAP2_ERR_INVALID_OPTION, CTAP2_ERR_UNSUPPORTED_OPTION).  This rules out setups that derive a
  secret without touch, such as
  `systemd-cryptenroll --fido2-with-user-presence=no`.  Such a request
  never counts as user verification, even with a valid pinAuth (which a
  program could have copied from another request, see Security): it
  gets no UV flag and no names, and on a key with a PIN it finds no
  discoverable credential.  One thing a valid pinAuth does without a
  touch: a credProtect 3 credential that the request names in its
  allowList is found (and signs, with neither UP nor UV set).  Chromium
  asks that way which of an account's credentials are on the key before
  it sends the real request, and it gives credProtect 3 to passkeys of
  sites that require user verification.  Whoever replays a pinAuth can
  thus confirm that a credential whose ID they already know is on this
  key, nothing more.  An invalid pinAuth is still an error.  (A
  deviation from CTAP 2.1, which lets such a request verify the user:
  see [Deviations](#deviations-from-ctap-21).)
* OpenSSH and this rule: OpenSSH looks a resident key up that way before
  making one, and never finds its own keys (they have credProtect 2, and
  with the PIN given the lookup gets no UV).  A second `ssh-keygen -O
  resident` for the same user therefore does not ask "Overwrite?": it
  replaces, and so revokes, the first key.
* credProtect: level 1 (the default) behaves as in CTAP 2.0; level 2
  hides a discoverable credential unless the PIN was given or its ID is
  in the allowList; level 3 makes a credential unusable, invisible and
  never excluding without the PIN.  On a key without a PIN, level 3
  credentials work only once a PIN is set, and setting one takes no
  more than a touch: **on a key without a PIN, credProtect protects
  nothing against a program that gets one touch from you.**  The level
  is fixed when the credential is made and is part of its key derivation
  (see Internals).
* No built-in user verification: getInfo has no `uv` option, and a
  request with `"uv": true` is refused with CTAP2_ERR_INVALID_OPTION
  unless it carries a pinUvAuthParam, which takes precedence.  Use a
  PIN.
* Once a PIN is set, it is required to make discoverable credentials and
  to use them (allowList-less GetAssertion; the latter is a deviation,
  see [Deviations](#deviations-from-ctap-21)).  User name and display
  name are returned only after PIN verification.
* Non-discoverable credentials are made without the PIN, also once one
  is set: getInfo announces `makeCredUvNotRqd` (CTAP 2.1, 6.4), and a
  makeCredential without `"rk": true` and without a pinUvAuthParam
  proceeds with a touch and gets no UV flag (6.1.2 steps 7 and 11), as
  a U2F registration does.  Extensions are processed as always: a
  credential made so with credProtect 3 needs the PIN for every use,
  one with hmac-secret yields the "no user verification" secret without
  the PIN and the other one with it, and a credProtect 3 credential in
  the excludeList does not exclude.  A pinUvAuthParam that is present
  is verified as before (UV flag; invalid: CTAP2_ERR_PIN_AUTH_INVALID),
  and `"rk": true` without one is CTAP2_ERR_PUAT_REQUIRED (the code
  CTAP 2.0 called CTAP2_ERR_PIN_REQUIRED).  What clients make of it:
  Chromium, for a site that asks for user verification "discouraged",
  makes such a credential over CTAP2 without asking for the PIN (before,
  it registered over U2F; with hmac-secret or prf it asks for the PIN);
  Firefox and python-fido2 do so for "discouraged" without a passkey
  (python-fido2 1.x also when the site states no preference, and with
  `residentKey` "required" or "preferred" then sends `"rk": true`
  without the PIN and fails); `ssh-keygen` without `-O resident`
  no longer asks for the PIN, also with `-O verify-required`, whose
  every use still asks for it; libfido2 itself ignores the option (it
  sends no pinUvAuthParam unless it is given a PIN).
* Stored user name is truncated to 48 bytes, displayName to 36 bytes,
  never inside a character; user ID up to 64 bytes.  Names that are not
  valid UTF-8 or contain control characters (C0, DEL) are not stored.  A
  resident credential whose RP ID is not valid UTF-8 or contains control
  characters is refused (CTAP1_ERR_INVALID_PARAMETER): credential
  management lists RP IDs, and terminal tools print them.  Control
  characters here are C0, DEL, C1 and the bidirectional overrides and
  isolates (U+202A to U+202E, U+2066 to U+2069).  (All of this deviates
  from CTAP 2.1: see [Deviations](#deviations-from-ctap-21).)
* 8 PIN retries in total; after 3 wrong PINs in a row the key has to be
  replugged.
* authenticatorReset must be requested within about 10 s of plugging in
  the key and needs a touch, for which the key then waits up to 30 s.
  It erases all credentials, FIDO2 and U2F.
* One global signature counter for all credentials.  Flash stores an
  upper bound which moves 64 ahead at a time, so the counter jumps by up
  to 64 when the key is replugged.
* Discoverable credentials come newest first, as CTAP 2.1 prescribes:
  getAssertion returns the credential made last, and
  authenticatorGetNextAssertion the others in the order of their
  making, newest to oldest.  Registering an account again makes a new
  credential, which then comes first.  Credential management lists the
  passkeys of a relying party in the same order (CTAP sets no order
  there) and the relying parties in no particular order.
* authenticatorGetNextAssertion works for 30 s after the request or the
  getNextAssertion before it (CTAP 2.1, 6.3), and until another message
  is processed; only the first assertion carries an hmac-secret output.
  The same holds for the GetNext sub-commands of credential management.
* Credential management needs the PIN for everything, even for the
  number of stored passkeys; without a PIN set it is refused (but see
  Security: a PIN can be set with one touch).  Wrong
  pinUvAuthParams are refused without counting as PIN attempts, as
  everywhere else.  Command 0x0a takes only tokens with the `cm`
  permission, the prototype 0x41 also getPINToken's (older clients get
  their token that way).  updateUserInformation (subcommand 7) replaces
  the user name and display name of a passkey; a name that is absent or
  empty is removed, and names are stored as by makeCredential (below).
  The user ID must be the stored one (else CTAP1_ERR_INVALID_PARAMETER).
  Nothing else changes: the credential ID, key, algorithm, credProtect
  level, hmac-secret outputs and the passkey's place in the order of
  creation stay.  It works with a full store too; a power loss leaves
  the old or the new names (see "Internals").  Relying party IDs longer than 32 bytes are listed in
  the shortened form CTAP 2.1 prescribes (`…` plus the end of the ID,
  keeping a `scheme:` prefix), except that a character is never cut in
  two (the spec's algorithm can do that); the full ID is used for
  everything else.  libfido2 (`fido2-token -L -k`, `ssh-keygen -K`) looks
  credentials up by the RP ID string it was given, so for a shortened
  one it needs the full ID.
* Unknown sub-commands of ClientPIN and credential management are
  answered with CTAP2_ERR_INVALID_SUBCOMMAND.
* PIN tokens follow CTAP 2.1 (6.5.2.1, 6.5.5.7).  getInfo announces the
  option `pinUvAuthToken`, so clients that know it (Chromium, Firefox,
  libfido2 and with it OpenSSH and `fido2-token`, python-fido2) ask for
  a token with permissions (ClientPIN subcommand 9): `mc` for
  makeCredential, `ga` for getAssertion, `cm` for credential
  management, and optionally the RP ID it is for.  The other
  permissions CTAP defines (`be`, `lbw`, `acfg`, `pcmr`) are refused with
  CTAP2_ERR_UNAUTHORIZED_PERMISSION, permissions 0 with
  CTAP1_ERR_INVALID_PARAMETER, both before the PIN is looked at;
  undefined bits are ignored.  getPINToken (subcommand 5), which older
  clients use, gives `mc` and `ga`, and the right to use the prototype
  of credential management (command 0x41), which CTAP 2.1 lets such
  tokens use; command 0x0a refuses them.  The rules:
  * There is one token.  Each one handed out (5 or 9) is a new random
    value and replaces the one before; a PIN change, a reset and a power
    cycle end it.  A wrong PIN leaves it alone.
  * It must be used within 30 s, and is valid for 10 minutes from when
    it was handed out (counted by the firmware in half seconds).
  * One given without an RP ID (and getPINToken's) is bound to the RP of
    the first makeCredential or getAssertion it is used with.
  * A touch for a makeCredential or getAssertion uses it up, whether
    the request used the token or not (CTAP 2.1, 6.1.2 step 14 and
    6.2.2 step 9): after the touch it is refused for everything.  A
    getAssertion without a touch does not (clients ask that way, with
    the same token or pinAuth, which of an account's credentials are on
    the key before they send the real request), nor does a
    makeCredential that ends with CTAP2_ERR_CREDENTIAL_EXCLUDED or a
    request whose touch does not come.
  * Credential management with a token bound to an RP: only the
    credentials of that RP are listed or deleted; the counts and the list
    of RPs are refused.  Credential management does not use a token up,
    and an enumeration ends with the token that started it.
  * A token that is not valid, lacks the permission or is bound to
    another RP gets CTAP2_ERR_PIN_AUTH_INVALID, as an invalid pinAuth
    does, and costs no PIN attempt.

  Where this differs from CTAP 2.1 is listed under
  [Deviations](#deviations-from-ctap-21) (the prototype 0x41 refuses
  tokens of subcommand 9 without `cm`; subcommands 4, 5 and 9 answer
  CTAP2_ERR_PIN_NOT_SET on a key without a PIN).  A blocked PIN
  (CTAP2_ERR_PIN_BLOCKED, and CTAP2_ERR_PIN_AUTH_BLOCKED until the next
  power cycle) is reported before the key agreement.  Consequence of the
  10 minutes: chrome://settings/securityKeys keeps the token it got when
  the PIN was entered, and deleting a passkey there more than 10 minutes
  later fails; open the page again.
* PIN/UV auth protocols (CTAP 2.1, 6.5.6 and 6.5.7): getInfo lists
  `pinUvAuthProtocols` [2, 1], protocol 2 first, the one CTAP 2.1 makes
  mandatory for `FIDO_2_1` keys and the one the clients prefer anyway: Chromium takes the
  highest number it knows, libfido2 (OpenSSH, `fido2-token`) and
  python-fido2 take 2 whenever it is listed, and Firefox (authenticator-rs)
  takes the first listed one it knows, as CTAP 2.1, 6.5.5.4 suggests.
  So all of them now use protocol 2.  A client chooses with
  `pinUvAuthProtocol` in each request: ClientPIN, makeCredential and
  getAssertion (with a pinUvAuthParam), credential management, and,
  independently of these, the hmac-secret extension (its key 4; absent
  means protocol 1, as CTAP 2.1, 12.5 says, unless the saltAuth has the
  32 bytes of protocol 2: Firefox leaves the key out when it has no PIN
  token, whichever protocol it used).  The protocols differ only
  in the cryptography: protocol 1 derives one key, SHA-256 of the ECDH x
  coordinate, uses AES-256-CBC with a zero IV and the first 16 bytes of
  HMAC-SHA-256; protocol 2 derives an HMAC key and an AES key with
  HKDF-SHA-256 (salt 32 zero bytes, info "CTAP2 HMAC key" and "CTAP2 AES
  key"), puts a random 16-byte IV before every ciphertext (the encrypted
  PIN hash and new PIN, the token, the salts and hmac-secret outputs) and
  uses the whole 32-byte HMAC (pinUvAuthParam, saltAuth).  Everything
  else is the same for both: the PIN, its retries, the token rules above,
  and the hmac-secret outputs (CredRandom does not depend on the
  protocol: a secret derived with one is derived again with the other).
  * One key agreement key serves both protocols (getKeyAgreement answers
    the same key for 1 and 2), and a wrong PIN with either replaces it.
    CTAP 2.1 gives each protocol its own; a separate one would take 32
    bytes of RAM, which the key does not have.  A client does not notice:
    the clients named above settle on one protocol for a key and ask for
    the key agreement key with it, and the two protocols derive unrelated keys
    from the shared point (SHA-256 of it against HKDF) and expect other
    lengths, so that what was made for one protocol is not valid as the
    other.  (Listed under [Deviations](#deviations-from-ctap-21).)
  * A token works only with the protocol it was handed out with; with
    the other its pinUvAuthParam is CTAP2_ERR_PIN_AUTH_INVALID.  CTAP 2.1
    has a token per protocol, but handing out one resets all of them, so
    at most one token is valid at any time: the key keeps one, and which
    protocol it belongs to.  (Listed under
    [Deviations](#deviations-from-ctap-21).)
  * A pinUvAuthProtocol other than 1 or 2 is CTAP1_ERR_INVALID_PARAMETER
    and a missing one CTAP2_ERR_MISSING_PARAMETER, before anything else
    is looked at (makeCredential and getAssertion: when a pinUvAuthParam
    is sent; Chromium sends the protocol with hmac-secret also without
    one, which is no error).  getPINRetries needs none.  Fields whose
    length is wrong for the protocol are looked at where CTAP 2.1 does:
    a pinUvAuthParam of another length does not verify
    (CTAP2_ERR_PIN_AUTH_INVALID, no PIN attempt counted); a pinHashEnc
    that does not decrypt to the 16 bytes of a PIN hash is a wrong PIN
    (an attempt counted); a newPinEnc that does not decrypt is
    CTAP2_ERR_PIN_AUTH_INVALID, one that does not decrypt to 64 bytes
    CTAP1_ERR_INVALID_PARAMETER; a saltAuth of hmac-secret that does not
    verify is CTAP2_ERR_PIN_AUTH_INVALID and salts that do not decrypt to
    32 or 64 bytes CTAP1_ERR_INVALID_PARAMETER, both after the touch.  A
    member of hmac-secret that is missing is CTAP2_ERR_MISSING_PARAMETER
    before the touch.
* A new PIN is at least 4 Unicode code points (getInfo `minPINLength`)
  and at most 63 bytes, padded with zero bytes to 64.  A zero byte
  followed by more of the PIN is refused (CTAP2_ERR_PIN_POLICY_VIOLATION,
  an additional constraint CTAP 2.1 allows) rather than taken as the end
  of the PIN.
* **Deleting or replacing a passkey revokes it on this key.**  Its ID is
  accepted only while the passkey is stored: afterwards an allowList, an
  excludeList, U2F and hmac-secret all treat it as unknown, and the
  record (user ID and names) is overwritten in flash.  What that does
  not do: the relying party still holds the public key and accepts
  signatures from it, and signatures already made stay valid; anybody
  holding a backup of an injected device key can still derive the
  private key.  A replacement writes the new credential before it
  deletes the old one, so a power loss in between leaves both valid
  (never neither) until the account is registered again.
  Non-discoverable credentials are not stored and can not be revoked
  this way; only a reset (a new device key) ends them.
* Watchdog: if the firmware stops handling requests for about 16 s (9
  to 23 s, the clock is imprecise), the key resets itself and shows up
  as newly plugged in; PIN retries used since power-up, pinTokens and
  the 10 s window for a reset start afresh, as after unplugging; stored
  data is kept.  Waiting for a touch, or for a program that does not
  fetch an answer, does not count as a hang.
* USB serial number: eight hex digits made from the chip's unique
  number, so that keys can be told apart (`lsusb -v`, `dmesg`).  It does
  not reveal that number, but it is a fixed identifier of the key that
  every program on the computer can read, like the serial number of any
  USB device.  It does not change with a reset or a firmware update.
* Firmware version (set in `version.mk`): in the USB product string,
  in `bcdDevice` (major.minor), in the version bytes of CTAPHID_INIT,
  and in getInfo's `firmwareVersion` as major << 16 | minor << 8 |
  build (0x10001 for 1.0.1; `fido2-token -I` prints it as `fwversion`),
  which grows with every release, as CTAP 2.1, 6.4 requires.  Of the
  clients named here only libfido2 shows it; none acts on it.
* CTAPHID channels do not separate programs from each other: every
  program with access to the key can use any channel and sees all
  responses.

## Deviations from CTAP 2.1

The key announces `FIDO_2_1`.  This is every place where it does not
do what the CTAP 2.1 specification (Proposed Standard, errata edition)
says, or not all of what it describes, with the section concerned.
Section numbers are those of that text.

### Deliberate hardening

These make the key stricter than CTAP 2.1, on purpose; they stay.

1. **The first PIN needs a touch.**  6.5.5.5 sets a PIN without user
   presence.  Here setPIN waits up to 30 s for a touch (both LEDs blink)
   and otherwise ends with CTAP2_ERR_USER_ACTION_TIMEOUT; changing the
   PIN needs the old one, no touch.  Why: without it any program could
   set a PIN on a key that has none and then list, delete and use every
   passkey, credProtect 3 included, without the user noticing (see
   Security).
2. **A request without a touch never verifies the user.**  6.2.2 steps 6
   and 9 let a getAssertion with `"up": false` and a valid
   pinUvAuthParam set the UV flag, return user names and find
   discoverable credentials of every credProtect level.  Here such a
   request gets no UV flag and no names, finds no discoverable
   credential once a PIN is set, and finds credProtect 2 and 3
   credentials only by their ID in the allowList; the valid
   pinUvAuthParam still lets it use a credProtect 3 credential named in
   the allowList (Chromium asks that way which of an account's
   credentials are on the key) and an invalid one is still an error.
   Why: a pinUvAuthParam is a MAC over the clientDataHash only, so a
   program that saw one can repeat it while the token lives; without a
   touch it would verify nobody (see "Behaviour", Security).
3. **Once a PIN is set, no discoverable credential is found without
   it.**  6.2.2 step 7 finds discoverable credentials with credProtect 1
   without user verification.  Here a getAssertion without allowList
   finds nothing unless it carries a valid pinUvAuthParam and gets a
   touch (CTAP2_ERR_NO_CREDENTIALS).  Why: holding the key should not be
   enough to learn which accounts live on it.
4. **RP IDs are never cut inside a character.**  6.8.7 gives code that
   cuts long RP IDs at fixed byte offsets, which can split a UTF-8
   character.  Here the prefix ends and the suffix starts at a
   character boundary, so the stored (listed) RP ID can be a few bytes
   shorter than 32.  Why: credential management lists RP IDs as text,
   and invalid UTF-8 breaks clients that decode it.

### Other deviations

5. **One key agreement key for both PIN/UV auth protocols.**  6.5.5.1,
   6.5.6 and 6.5.7 give each protocol its own key (initialize,
   regenerate).  Here getKeyAgreement answers the same key for 1 and 2,
   and a wrong PIN with either replaces it.  Why: a second key would
   take 32 bytes of RAM, which the key does not have.  No client
   notices (see "Behaviour").
6. **One PIN token, tagged with its protocol.**  6.5.2.1 and 6.5.4 keep a
   pinUvAuthToken per protocol (all of them reset whenever one is
   handed out).  Here there is one token and a bit naming the protocol
   it was handed out with; with the other protocol its pinUvAuthParam
   is CTAP2_ERR_PIN_AUTH_INVALID.  Why: RAM; as handing out a token
   resets those of all protocols, only one can be valid at a time
   anyway.
7. **The prototype credential management (0x41) refuses a token of
   getPinUvAuthTokenUsingPinWithPermissions without `cm`.**  6.13: the
   prototype asks for no permission.  Here it takes a token with `cm`
   or one of getPINToken (which 6.13 names as compatible), and refuses
   one obtained with other permissions only (CTAP2_ERR_PIN_AUTH_INVALID),
   and one bound to an RP for anything but that RP's credentials, as
   0x0a does.  Why: a token that its client asked for `mc` or `ga` only
   should not open credential management.
8. **CTAP2_ERR_PIN_NOT_SET on a key without a PIN.**  6.1.2 step 11 and
   6.2.2 step 6 skip the pinUvAuthParam when no PIN is set (the request
   goes on without user verification); 6.8.2 to 6.8.6 would answer
   CTAP2_ERR_PIN_AUTH_INVALID; 6.5.5.6 and 6.5.5.7 do not say.  Here a
   pinUvAuthParam on a key without a PIN, in makeCredential,
   getAssertion and credential management, and changePIN, getPINToken
   and getPinUvAuthTokenUsingPinWithPermissions on such a key, answer
   CTAP2_ERR_PIN_NOT_SET, as CTAP 2.0 did (OpenSK does the same in
   makeCredential).  Why:
   the platform is told what is wrong instead of having a pinUvAuthParam
   silently ignored.
9. **hmac-secret without its pinUvAuthProtocol (key 4) and with a
   32-byte saltAuth is taken as protocol 2.**  12.5: an absent protocol
   means 1.  Why: Firefox (authenticator-rs 0.6.2) leaves the key out
   whenever it has no PIN token, also after a key agreement with
   protocol 2; a 32-byte saltAuth can only be protocol 2's.
10. **Stored names are shorter, and only acceptable text is stored.**
    6.1.2 step 17 stores the user entity; WebAuthn (Level 2, 5.4.1 and
    5.4.3), to which CTAP 2.1 refers for it, lets an authenticator
    truncate `name` and `displayName` to 64 bytes, not less (for
    `displayName`: "MUST accept and store a 64-byte minimum length").  Here the user name is cut to
    48 bytes and the display name to 36, at a character boundary, and a
    name that is not valid UTF-8 or contains control characters (C0,
    DEL, C1, bidirectional overrides and isolates) is not stored at all
    (makeCredential and updateUserInformation alike).  A discoverable
    credential whose RP ID is such text is refused
    (CTAP1_ERR_INVALID_PARAMETER).  Why: a stored credential is a
    256-byte slot, and every name is shown again later, by clients and
    terminal tools.
11. **Re-registering an account on a full store is refused.**  6.1.2
    step 17 overwrites the existing credential of the same RP and user
    ID and answers CTAP2_ERR_KEY_STORE_FULL only when there is no room.
    Here the new credential is written before the old one is deleted, so
    with every slot in use it is refused with CTAP2_ERR_KEY_STORE_FULL;
    delete a passkey first.  Why: a power loss in between then leaves
    both credentials, never neither.  (updateUserInformation works on a
    full store.)
12. **`clientPin` is false until a PIN is set.**  9 asks a `FIDO_2_1` key
    with `rk` to "include the clientPin option ID ... with the value
    true".  Here it is false on a key without a PIN, as 6.4 defines the
    option ("present and set to false: ... capable of accepting a PIN
    ... PIN has not been set yet") and as every key reports it.
    (Whether 9 means support or a set PIN is not clear; the key does
    support the PIN, so this is listed for completeness.)
13. **Optional features that are absent** (none of them is required for
    `FIDO_2_1`; getInfo does not announce them, and their commands answer
    CTAP1_ERR_INVALID_COMMAND or CTAP2_ERR_INVALID_SUBCOMMAND): built-in
    user verification (`uv`, getPinUvAuthTokenUsingUvWithPermissions,
    getUVRetries), authenticatorConfig (0x0d; and with it
    enterprise attestation, `alwaysUv`, setMinPINLength,
    `forcePINChange`), authenticatorLargeBlobs (0x0c) and
    the largeBlobKey extension, authenticatorBioEnrollment (0x09, 0x40),
    the credBlob and minPinLength extensions, the options `uvAcfg`,
    `uvBioEnroll`, `noMcGaPermissionsWithClientPin` and `ep`, and the
    CTAPHID_LOCK command.  The permissions `be`,
    `lbw` and `acfg` are refused (CTAP2_ERR_UNAUTHORIZED_PERMISSION) and
    an enterpriseAttestation parameter is CTAP1_ERR_INVALID_PARAMETER,
    as 6.5.5.7.2 and 6.1.2 step 9 require of a key without them.

### Choices CTAP 2.1 leaves open

Not deviations, but what a client may notice:

* Credential management lists a relying party's passkeys newest first,
  as getAssertion returns them (6.8.4 sets no order), and the relying
  parties in no particular order.
* No cached user presence: the user present time limit of 6.5.2.1 is
  zero, so every request that needs a touch asks for one.  A token has
  30 s to its first use and lives 10 minutes from when it was handed
  out (the defaults of 6.5.2.1), with no rolling timer.
* A new PIN with a zero byte inside is refused
  (CTAP2_ERR_PIN_POLICY_VIOLATION, an additional constraint 6.5.5.5
  allows).
* A blocked PIN (CTAP2_ERR_PIN_AUTH_BLOCKED, three wrong PINs since
  power-up) is reported before the key agreement, as the used-up
  retries are.
* authenticatorReset is accepted within about 10 s of plugging in and
  needs a touch (6.6).
* An empty allowList is taken as an allowList that names nothing
  (CTAP2_ERR_NO_CREDENTIALS), not as an absent one; 6.2.2 step 7 covers
  a non-empty and an absent one only.  Clients leave an empty list out.

## Bootloader

**This firmware requires toboot-strict 3.0 or later**, the fork of the
Tomu's Toboot bootloader maintained alongside it (<https://github.com/dpiegdon/toboot-strict>).  Its interface is
specified in the toboot-strict repository's `API.md`.  In bootloader
mode it shows up as `toboot-strict (N) <version>` (USB ID 1209:70b1, as
before).  toboot-strict 3.0 keeps itself in flash pages 0 to 7.  It
installs one program at a time: either a program like this firmware,
linked at page 8 (0x2000) with a header carrying the toboot-strict magic
number 0x57c7b002 and start page 8 (`platform.c`), or an ordinary Tomu
application linked at page 16.  Every download, of either kind, first
erases pages 8 to 63, so the device key, the PIN and every credential
are gone before a byte of new firmware is written, whatever the
download contains; a program is started only after its download has
completed.  The erase masks of the header are ignored and left zero
here.

Upstream Toboot (`Tomu Bootloader (N) v2.0-rc7`) and toboot-strict.1
(`Tomu Bootloader (N) v2.0-rc7+toboot-strict.1`) **are not supported**.
They do not know the toboot-strict magic, take the image for a legacy
program and write it to the wrong place, from page 16 (0x4000) on.
The image is 56 pages long (pages 8 to 63, storage included), so the
download does not end silently: after pages 16 to 63 are written,
block 48 lies past the end of the flash and `dfu-util` stops with an
error (errADDRESS).  After a replug the key is in the bootloader again.
After a reset that is not a power-on, the bootloader jumps to the reset
entry of what it wrote, an address in page 8 where the firmware is not.
The firmware is therefore never started there: the key faults, and
after three failed boots the bootloader stays in DFU mode.  (This holds
because the reset entry and every other vector of the image's first
table are 0 or below 0x4000, which the linker script checks.)  Update the bootloader first, then install the firmware; see
[TESTING.md](TESTING.md) for the order and what the key does in
between.  The firmware itself does not check which bootloader it runs
under: under any other bootloader it never gets to run.

## Security

What the key protects against, and what it does not.  Read this before
you rely on it.

* **No secure element.**  All secrets are in the microcontroller's flash.
  Their protection is the debug lock (set on first boot, effective from
  the next power-up) and the bootloader.  Fault injection and other
  laboratory attacks were not considered.
* **The bootloader is part of the protection.**  Anybody who can plug
  the key in can enter the bootloader (short the pads) and download
  firmware.  toboot-strict 3.0 erases the whole application area, storage
  included, before it writes anything, and it looks only at the first
  word of page 8 and at the vectors and header of the installed
  program, so nothing the firmware stores (host data in the credential
  pages included) can be taken for a program.  Older bootloaders
  do not give that protection (upstream Toboot can be made to skip the
  erase), which is one reason they are not supported; see
  [Bootloader](#bootloader).
* **Nothing survives a firmware update, on purpose.**  Flashing erases
  the device key and every stored credential.  Credentials are random,
  not derived from anything that could be backed up, so a reflashed key
  is a new key: every registration and every secret derived with
  hmac-secret is gone and has to be set up again.  Keep a second way
  into whatever the key protects.  (Injecting a device key, see below,
  preserves non-discoverable credentials only, and puts a copy of the
  key outside the token.)
* **A touch is not bound to a request.**  The key has no display.  A
  program on your computer that sends its own request first gets the
  touch you meant for another one.  The LED colour is the only hint.
* **Without a PIN, holding the key is enough** to use every credential
  on it.  Account names and the list of stored passkeys are only shown
  after PIN verification.  Setting the first PIN needs a touch (a
  deviation from CTAP, which needs none): otherwise any program could
  set a PIN itself and then list, delete and use every passkey,
  credProtect 3 included, without you noticing.  But a program you give
  that one touch to (the LEDs blink red and green, and nothing on screen
  asks you to) can do all of that.
* **Without a PIN, passkeys are visible without a touch.**  Because
  `"up": false` lookups are allowed (OpenSSH needs them), any program
  that can talk to a key without a PIN can, without a touch and without
  the LED asking, find out whether passkeys with credProtect 1 exist for
  a given RP ID, how many, their credential IDs and user IDs, and get a
  signature without the UP flag over data it chooses from each of them
  (each signature advances the global counter).  Credentials with
  credProtect 1 or 2 whose ID it knows also sign that way.  Passkeys
  made with credProtect 2 or 3 (OpenSSH uses 2, or 3 with
  `verify-required`) are not discoverable that way.  With a PIN set, no
  discoverable credential is found without the PIN and a touch.
* **A PIN does not protect everything.**  Credentials whose ID the caller
  knows and whose credProtect is 1 or 2 (non-discoverable ones, U2F, and
  passkeys too) can be used without the PIN, as CTAP specifies: with a
  touch, and even without one: any program, without PIN and without
  touch, gets a signature without the UP flag over data it chooses from
  each of them (for a passkey also its user ID; each signature advances
  the global counter).  hmac-secret can be used with a touch and without
  the PIN, and then yields the "no user verification" secret.  Nor does
  the PIN stop registrations: a program that gets a touch can make a
  non-discoverable credential without it (`makeCredUvNotRqd`, see
  "Behaviour"), as it always could over U2F.  It gets no UV flag, and
  nothing about the other credentials; passkeys (discoverable
  credentials) still need the PIN.
* **A request seen can be repeated, within limits.**  A pinAuth is a
  MAC over fixed contents (neither PIN protocol has a nonce), so a program
  that sees another program's request (every program can, see
  "Behaviour") can send it again while the token it was made with is
  valid.  PIN tokens (see "Behaviour") limit that: a token serves one
  relying party, it is used up by the first makeCredential or
  getAssertion that gets a touch, the next token anybody gets replaces
  it, and it lives 10 minutes at most.  So a pinAuth no longer works
  for another RP ID, nor after the request it was made for has had its
  touch.  What remains: a pinAuth seen before that touch, which includes
  the probes without touch that browsers send first with the same
  pinAuth, can be used for a request of one's own to the same relying
  party, makeCredential or getAssertion as the token allows (with
  getPINToken's, both), with other options, e.g. hmac-secret with a salt
  of one's own; it gets UV only with a touch (without one it verifies
  nobody), and the user's touch may go to it, since a touch is not bound
  to a request.  A credential management request can be repeated as it
  was, while its token lives (it is not used up, and Chromium keeps
  it): listing the relying parties or the accounts of one again, or
  deleting the same passkey again.  The token itself goes to the client
  encrypted with the key agreement, so seeing that exchange does not
  reveal it.
* **PIN protocol 2 changes little here.**  What it adds: the HMAC key
  and the AES key are separate (HKDF) instead of one SHA-256 hash, every
  ciphertext has a random IV (protocol 1 encrypts with a zero IV, so the
  same plaintext under the same shared secret gives the same ciphertext;
  clients get a new shared secret for nearly every request, which makes
  that rare), and MACs are not truncated to 16 bytes.  What it does not
  change: a pinUvAuthParam is still a MAC over fixed contents with the
  token, so the replay described above is the same; the PIN, the PIN
  hash (16 bytes of SHA-256, as CTAP has it), the retries, the token
  rules and the key agreement (P-256 ECDH, the same key for both
  protocols, see "Behaviour") are the same.  Its random IVs come from
  the NeuG noise source (below).  Protocol 1 stays available for older
  clients, and a client may choose it.
* **Randomness** comes from ADC noise (NeuG).  Its quality on this chip
  has not been measured, and its health tests would not notice a dead
  noise source.  Signature nonces are additionally derived from the
  private key and the message, so signing does not depend on it; the
  device key generated on first boot does.  Inject a key generated on
  your computer if that worries you.
* The U2F attestation key is generated per build and is the same in every
  key flashed from that build.  The AAGUID is fixed.

## Injecting the device key

The firmware generates a random device key on its first boot; all
credential keys are derived from it.  To make credentials survive a
firmware update, generate the key on your computer, keep a copy in a safe
place, and inject it into the firmware image before every flashing:

``` sh
openssl ecparam -name prime256v1 -genkey -noout -outform der -out key.der
tools/inject_key.py --key key.der --ctr 1001      # after make
```

This patches the `.flash_storage` section of `src/build/tomu-fido2.elf` and writes
`src/build/tomu-fido2.bin`.  A raw 32-byte file is accepted as key as well.  `--ctr`
sets the signature counter: use a value above the current one (shown e.g.
by the webauthn.io or Yubico demo sites), as relying parties may reject
a counter that goes backwards.  The PIN and resident credentials are not
preserved.

Anyone with `key.der` can use all your credentials.  So can anyone with
the patched `src/build/tomu-fido2.elf` and `src/build/tomu-fido2.bin`, which contain the key in
the clear (the script makes them readable for you only): delete them
after flashing.

## Internals

* Key derivation.  Nothing is stored for a non-resident credential, and
  a resident one only stores the nonce of its ID, the RP ID, the
  credProtect level and the user data; the tag is derived again when the
  ID is needed.  With the device key `K`, the SHA-256 of the RP ID (or
  the U2F application parameter) `A` and a random 32-byte `nonce`, for
  the three kinds of credential:

  ```
  private key   = HMAC-SHA-256(K, A || nonce)          ES256, non-resident, credProtect 1 or 2, U2F
                = HMAC-SHA-256(K, A || nonce || 0x03)  ES256, non-resident, credProtect 3
                = HMAC-SHA-256(K, A || nonce || 0x1L)  ES256, resident, credProtect L (1 to 3)
                = HMAC-SHA-256(K, A || nonce || 0x20)  EdDSA, non-resident, credProtect 1 or 2
                = HMAC-SHA-256(K, A || nonce || 0x23)  EdDSA, non-resident, credProtect 3
                = HMAC-SHA-256(K, A || nonce || 0x3L)  EdDSA, resident, credProtect L (1 to 3)
  tag           = HMAC-SHA-256(K, private key || A)
  credential ID = tag || nonce                         (64 bytes)
  CredRandom    = HMAC-SHA-256(K, tag || uv)           uv = 0x04 after PIN verification, else 0x00
  hmac-secret   = HMAC-SHA-256(CredRandom, salt)
  ```

  For ES256 the private key is the P-256 scalar, for EdDSA the 32-byte
  Ed25519 private key (the seed of RFC 8032, which is hashed with
  SHA-512 into the scalar and the nonce prefix).  The kinds are kept
  apart because HMAC-SHA-256 with the secret key `K` is a pseudo-random
  function and every kind feeds it a different input for the private
  key (64 bytes, or 65 bytes ending in a different byte); the tag
  message is 64 bytes for all of them.  An ID therefore verifies under
  exactly one kind, so the kind, and with it the algorithm, "resident"
  and the credProtect level, is authenticated by the ID itself: an
  EdDSA ID is never taken for an ES256 one or the other way round.  A
  resident ID is accepted only while a slot with its RP ID hash and
  nonce exists, and only with the level and algorithm that slot holds.
  A presented ID is checked against all kinds and the whole store every
  time (five derivations: the four non-resident kinds and the resident
  kind of the slot that holds its nonce, if any), so that the time
  taken does not tell the kinds apart.  **This is an interface and will not change**:
  applications use hmac-secret outputs as key material, and relying
  parties hold the public keys.  A firmware update that keeps the device
  key (see "Injecting the device key") gives the same answers as before.
  `tests/host/tests/test_ctap2.py::test_derivation_is_stable` and
  `tests/host/tests/test_credprotect.py::test_derivation_of_resident_and_protected`
  hold every version to that, and `tests/host/tests/test_eddsa.py::test_derivation`
  the EdDSA kinds.  (The resident and credProtect-3 kinds were
  introduced together with credential management; resident credentials
  made by earlier versions, which were erased by the update anyway, used
  the first line.  The EdDSA kinds came with EdDSA; the ES256 ones did
  not change.)

* Flash (1 KiB pages): the bootloader occupies pages 0 to 7.  The
  firmware starts at page 8 (0x2000) with its header at offset 0x94
  (`platform.c`); the code is followed by free space, and
  storage takes the top of the flash: 1 page device key, 2 pages state
  log (counter, PIN hash, retries), `RK_PAGES` pages of resident
  credentials.  With the default `RK_PAGES=9` that is pages 52 to 63,
  and about 1 KiB is free for code (Ed25519 took 4.4 KiB: SHA-512
  1.5 KiB, of which 0.7 KiB constants; curve arithmetic 2.3 KiB, of
  which 1 KiB table; the rest in CTAP2 and the store; the CTAP 2.1 PIN
  tokens 440 bytes; PIN protocol 2 664 bytes; returning credentials
  newest first 56 bytes; the rest of CTAP 2.1, `FIDO_2_1`, 656 bytes,
  about half of it updateUserInformation; `makeCredUvNotRqd` 24 bytes,
  `firmwareVersion` 8).  The header's erase masks are
  zero: toboot-strict 3.0 ignores them (it erases pages 8 to 63 anyway).
  The image (`src/build/tomu-fido2.bin`, 56 KiB) runs to the end of the
  flash and contains the storage pages as 0xFF, so that `inject_key.py`
  can put a device key and counter into them; toboot-strict 3.0 does not
  program all-ones words, so those pages stay erased and cost no
  programming time.  A
  resident credential slot (256 bytes, `struct rk`): marker, RP ID hash,
  nonce, the lengths of user ID, name, display name and RP ID (the RP ID
  length shares its byte with the 2-bit credProtect level, the display
  name length with the 2-bit algorithm: 0 ES256, 1 EdDSA), stamp (4),
  RP ID (32), name (48), user ID (64), display name (36).  A slot whose
  lengths are out of range or whose algorithm is 2 or 3 (damaged flash)
  counts as dead everywhere.  The format changes when a new version needs
  it: flashing erases the storage, so there is never anything to convert.
  The stamp gives the order of creation: `rk_store` gives a new
  credential one more than the highest stamp stored (0 in an empty
  store), counting the one it replaces, which is still there then.  So
  of any two credentials present, the one made later has the higher
  stamp, after power losses and collections too (a copy keeps its
  stamp; an interrupted replacement leaves the old credential with the
  lower one).  It counts nothing else, is not the signature counter,
  needs no write of its own and never leaves the key.  32 bits do not
  run out: a registration raises the highest stamp by one at most, and
  the flash wears out long before (see below).
  Discovery and credential management order slots by stamp and, for
  equal stamps (the copies an interrupted collection leaves, or damaged
  flash), by address: a strict order, so every valid slot comes exactly
  once and numberOfCredentials always matches what getNextAssertion
  returns.  Deleting a credential
  clears its marker (one word: a power loss leaves it either valid or
  dead) and then overwrites the rest of the record with zeros, the
  second programming of each word since the page was erased (EFM32
  flash allows two; a programming that power cuts off before it changed
  anything looks like none and may be followed by two more: the
  emulator can count it, `TORN_COUNTS=1` in `tests/host/storecheck`, and
  nothing cheap avoids it).  Garbage
  collection copies the valid credentials out of a page with dead slots
  and then erases it, every write read back and nothing erased whose copy
  did not take (a record gets its marker only once its body reads back,
  so worn flash never makes a valid-looking altered one); before the
  erase it clears the markers of the originals and gives up if one does
  not clear, so that an erase cut short can not leave a valid-looking
  altered copy.  A power loss in between leaves copies, which need no
  room the next time; the collection also runs at start-up (when there
  is nothing to do, a scan of the store; after an interrupted
  collection, typically one or two page erases of about 20 ms; flash
  that does not erase stops it after one try).  A replacement whose old
  record worn flash will not let go of is undone (the new record is
  removed and makeCredential fails), so a replaced credential never
  stays usable.  updateUserInformation (`rk_update`) changes a record
  the way a collection moves a page, after a collection that completed
  (else it fails): the valid records of the credential's page are
  copied into the free page and read back, the updated record instead
  of the old one (same nonce, stamp, level and algorithm; only the names
  differ), then the page is erased, which also overwrites the old names.
  A power loss in between leaves a page of copies, the updated record
  counting as a copy of the old one, which the next collection erases
  (old names) or the original page half cleared, which it erases (new
  names): never neither, never both after the next start-up.  It needs
  no slot of its own, so it works with a full store, and costs one page
  erase, as a deletion does.  Worn flash that will not clear the old
  record's marker can leave both, as it can leave copies of a
  collection.  A slot whose level bits read 0 (the firmware writes 1
  to 3) is dead.  One page's worth of
  slots is kept free so that this always works: with fewer credentials than the capacity a
  new one can always be stored, whatever was stored, deleted or
  interrupted before (three free slots would do without power losses,
  not with them; see `rk_store` in `store.c`).  `tests/host/storecheck.c`
  checks all of this, updates included, against a model under power
  cuts at every point, early-cut erases and worn flash.  There is no wear levelling: every
  registration, re-registration, deletion or renaming of a passkey costs about one
  page erase (measured: 9 998 erases for 10 000 of them with
  `RK_PAGES=8`), and half of them fall on the last credential page.
  With the 20 000 erase cycles the EFM32HG datasheet gives (as we
  remember it; not checked against the datasheet here), that page wears
  out after about 40 000 such operations.  State
  records are read back after writing.  If one does not take (worn out
  flash), the key falls back to what flash holds and refuses the
  operation: no PIN attempt and no signature without a stored record.
* Ed25519 (`ecc-ed25519.c`, `mod25638.c`, `sha512.c`): Gnuk's field
  arithmetic modulo 2^255-19 (redundant, modulo 2^256-38) and point
  formulas, with a fixed-base comb of one table of 16 points (4 teeth 64
  bits apart: 64 doublings and 64 additions per multiplication) instead
  of Gnuk's three, to save 2 KiB of flash.  Every point taken from the
  table is read by going through the whole table, so no memory address
  depends on the scalar, and nothing branches on secret data.  The
  inversion at the end is `mod_inv` of `mod.c`, as for P-256: a fixed
  number of steps (766), each doing the same sequence of operations
  whichever case applies, the choice between equivalent operations made
  by branches on the operands' bits; it is not strictly constant time
  (a taken branch costs more cycles than one not taken on this CPU),
  the same as for P-256.  Scalars are reduced modulo the group order
  bit by bit (512 rounds of a shift and a conditional subtraction, no
  branches).  Signing needs the public key, which is not stored: an
  assertion therefore computes it again, two multiplications in all;
  makeCredential passes on the one it has just computed.  The message
  (authenticator data in the response buffer, clientDataHash in the
  request or the getNextAssertion state) is hashed twice where it lies,
  without a copy.  SHA-512 is a small loop (1.5 KiB with its constants,
  the message schedule kept in the 128-byte block buffer).
* Timing.  Measured on the key for P-256: a multiplication of the
  generator (public key, ECDSA signature) about 0.57 s, the key exchange
  more than 2 s.  For Ed25519: a getAssertion by credential ID
  without touch, which is two multiplications (834 field
  multiplications, 320 squarings and about 4600 additions or
  subtractions each, including the inversion), the reductions and
  SHA-512, 0.85 s as seen by the host; so about 0.4 s for a
  multiplication.  An EdDSA makeCredential takes no longer than an
  ES256 one (two multiplications each), an EdDSA assertion 0.85 s
  against about 0.6 s for ES256.  Each
  multiplication sends 4 keepalives, about every 100 ms.
  PIN protocol 2 adds little to a request that already does the key
  exchange (more than 2 s): counted in an emulator, an HMAC-SHA-256 is
  about 32 000 instructions (a SHA-256 of 32 bytes 8 000), roughly
  2 ms at 21 MHz, and protocol 2 costs the equivalent of three
  (getPINToken, setPIN) to four (changePIN, hmac-secret) HMACs more
  than protocol 1, 90 000 to 120 000 instructions: the HKDF, and the
  HMAC or AES key each time one is used (they are not kept, see the
  stack below).  Decrypting one AES block takes about 765 000 instructions
  with either protocol (the inverse S-box is searched in constant
  time).  The random IVs come from NeuG (`rng ()`): the first draw in a
  request returns at once, as the ring of random output is refilled
  while the key is idle; a second one waits until the next 32 bytes are
  made, of the order of 10 ms (560 ADC scans and three SHA-256 blocks;
  estimated, not measured).  Protocol 2 makes that happen in
  getPINToken and getPinUvAuthTokenUsingPinWithPermissions (the token,
  then its IV) and in a getAssertion with hmac-secret and an ES256
  credential (the IV, then the ECDSA nonce); a makeCredential with
  ES256 has always had two draws.  makeCredential, getAssertion and
  credential management with a pinUvAuthParam cost the same with both
  protocols.
* RAM: the first 8 bytes belong to the bootloader's boot token
  (`struct toboot_runtime`); the linker script starts the firmware's RAM
  after it.  Once the storage is initialised, the firmware clears the
  token's `boot_count` (`platform_started`): the bootloader counts
  starts that were not followed by that, and after three in a row
  (resets other than power-on, e.g. brown-outs) it stays in DFU mode.
* Watchdog: the bootloader hands over with it running.  `clock_init`
  (`chopstx/mcu/clk_gpio_init-efm32.c`) lengthens its period to 2^14 + 1 cycles
  of the ULFRCO (nominally 16 s) and never switches it off.
  `platform_alive` feeds it, and only the CTAPHID thread calls that:
  before every wait for a frame, i.e. every 500 ms when idle and every
  100 ms while waiting for a touch, and every 500 ms while an answer
  waits to be fetched by the host (`hid_send`).  A request must therefore finish
  its computing within the period; the longest ones are a few P-256
  operations, seconds at most.  The simulator refuses a wait that was not preceded by a
  feed.
* The CTAPHID thread has a 2520-byte stack; its computed worst case
  is 2100 bytes plus a 36-byte exception frame (from
  `-fcallgraph-info=su`, the indirect calls of the HMAC code resolved:
  the thread function, ctap2_process, getAssertion and the ECDSA
  signature; the ECDH of hmac-secret below getAssertion is 72 bytes less
  deep, that of ClientPIN 104 bytes less; credential management, with
  the public key of a listed passkey, 496 bytes less, and its
  updateUserInformation, which holds a 256-byte record on the stack in
  a function of its own, below nothing but the flash writes, about 1200
  bytes less).  CTAP 2.1 (`FIDO_2_1`) left the deepest path as it was
  and made ClientPIN's 8 bytes shallower.  PIN protocol 2 added 16
  bytes to it, the IV of the hmac-secret output in getAssertion's
  frame; the 64-byte shared secret of protocol 2 is never held: the
  key agreement leaves 32 bytes (SHA-256 of the x coordinate for
  protocol 1, the HKDF pseudo-random key for protocol 2), and the HMAC
  and AES keys are expanded from them into the frames of the MAC check
  and the AES call each time they are needed, below the key exchange
  and so not on its path.  hmac-secret's salts are handled in a
  function of their own after the key exchange, which made the frame
  above the ECDH 72 bytes smaller.  The deepest use of it is `stack_wipe`, which
  overwrites what the handlers used after every request: 2200 bytes plus
  the exception frame.  It was 2560 bytes until the state of PIN
  tokens took 40 bytes of RAM from it (the RP ID hash 32 bytes, the
  permissions 1, the timer 2, besides the token's 32 as before); 8 bytes
  of RAM are free.  PIN protocol 2 takes no RAM: the protocol a token
  belongs to is a bit of its permissions byte, and the key agreement key
  is shared (see "Behaviour").  The Ed25519 signature needs about 790 bytes
  below the function that calls it, the ECDSA one about 1420, so EdDSA
  did not make it deeper (the ECDSA path keeps its hash at the end of
  the signature buffer, so that the added EdDSA branch costs it no
  stack).  The keepalives sent from within a scalar
  multiplication do not add to it: sending one needs about 200 bytes
  below `compute_kP`, the arithmetic below it more.  The enumeration state of
  getNextAssertion and credential management is shared (40 bytes); it
  points at the slot returned last, and each step scans the store for
  the newest credential older than that one, so the order needs no RAM.
  The store can not change during an enumeration: every other CTAP2
  message ends it, and nothing else writes to the store (U2F stores
  nothing there; a power cycle ends the enumeration too).  That area is
  overwritten after every request.  Request and response buffers are 1025 and
  576 bytes.  Stack sizes and depths are listed in `tomu-fido2.ld`; RAM is
  full, so anything that needs more stack has to take it from somewhere.
