# Signet: integrations

How Signet reaches websites and other programs. What is built is the browser path and the D-Bus interface. The
credentialsd backend and the SSH provider are plans and are marked as such. See [overview.md](overview.md) for the
structure and [design.md](design.md) for the reasons behind the service.

## Built: the browser path

```
page.js (page world) -> bridge.js (content script) -> background.js -> signet-host -> signetd
```

Linux has no system interface that browsers use for a platform authenticator, so Signet brings its own: a browser
extension and a native messaging host. The alternative, presenting a virtual USB security key, makes the browser see an
external key (sites asking for a built-in authenticator do not accept it), lets any program that can reach the virtual
device send it requests, and needs the CTAP protocol. Native messaging and D-Bus replace that link. The cost: the
extension and host must do the browser's client-side checks themselves (origin, RP ID, client data, certificate trust).

What the extension hooks (`client/webext/`):

- `navigator.credentials.create` and `get` for `publicKey` requests, replaced in the page's own world (`page.js`).
  Everything else goes to the browser's original functions.
- `PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable` and `getClientCapabilities`: true when a PIN is
  set, or when the browser says so.
- The objects returned are made to look like the browser's own (`PublicKeyCredential`, `AuthenticatorAttestationResponse`
  and `AuthenticatorAssertionResponse` prototypes, own properties). Sites that read brand-checked getters through the
  prototype could still notice they are not native.
- Content scripts run at `document_start` on `https://*/*`, `http://localhost/*` and `http://*.localhost/*`, top-level
  frames only.

Trust along the path: the page controls `page.js` completely and gains nothing by forging messages; the origin is added
in `background.js` from the browser's `sender.origin`. Only top-level frames of the active tab are served, for requests
that ask the user. One `signet-host` process runs per request. Closing the port, through `AbortSignal` or closing the tab,
ends the host, which closes the dialog. A new `create` or `get` closes the one still open the same way, so one page
shows one dialog; so does picking an account from an autofill offer. Other extensions that wrap
`navigator.credentials`, such as LastPass, can replay earlier calls next to the new one. The browser verifies the extension's identity against the host manifest.

Fallback: the host marks errors where another authenticator may help: service not running, no PIN set, blocked, PIN
lock no longer valid, no matching passkey, algorithm not supported, RP ID not allowed for the origin (also not by its
list of related origins), user cancelled. `page.js` then calls the browser's original function. If the page asked for
`authenticatorAttachment: "platform"`, the error is thrown instead, unless another extension is next in line (design.md,
"Other extensions").
Conditional requests (autofill) go to the browser and are also offered on the extension's toolbar button (design.md, "Autofill"); conditional
`create` and `cross-platform` requests always go to the browser, and so do requests whose first hint is
`security-key` or `hybrid`, unless the attachment is `platform`. Before any dialog, the host compares the site's
algorithms with the `algorithms` the service reports in `GetInfo`; with none in common, the browser gets the request.

Related origins: for another site's RP ID the host asks the extension for that site's list and decides itself (design.md,
"Related origins"). Host and extension must both be new enough: an older extension does not know the question, and the
page's request fails instead of going to the browser.

Limits: no iframes, no entries in the browser's own autofill list. After a fallback the page's user
activation may have expired in Firefox.

| | Chromium family (Chrome, Chromium, Brave) | Firefox |
| --- | --- | --- |
| Manifest | `manifest.chromium.json`, service worker, minimum version 116 | `manifest.firefox.json`, background script, minimum version 128 |
| Extension identity | Fixed key in the manifest, so a fixed ID that `allowed_origins` of the host manifest names. The ID starts with `pp` on purpose (design.md, "Other extensions") | `signet@davidanastasov.com`, named in `allowed_extensions` |
| Trusted connection check | A request from the extension to the origin fails on an untrusted certificate; needs host permission for `https://*/*` | `webRequest.getSecurityInfo` on the page's own response, and on the extension's request for a list of related origins; needs `webRequest`, `webRequestBlocking` and host permission for `https://*/*` |
| Host manifest location | `~/.config/<browser>/NativeMessagingHosts/` | `~/.mozilla/native-messaging-hosts/` |

Both write `com.davidanastasov.signet.json` (written by `client/install-host.sh`). Build output:
`client/build/webext/{chromium,firefox}`, loaded unpacked. `make browser-test` runs both browsers headless.

## The interface for other clients

Any program on the system bus can call `com.davidanastasov.Signet1` at `/com/davidanastasov/Signet1`. The XML
(`dbusapi/com.davidanastasov.Signet1.xml`) is the whole contract; code can be generated from it in other languages
(for example `zbus-xmlgen` for Rust). The Go client in `dbusapi` wraps it.

Requests and answers are `a{sv}` dictionaries:

| Method | In (`*` required) | Out |
| --- | --- | --- |
| `GetInfo` | | `aaguid`, `algorithms`, `pinSet`, `blocked`, `triesLeft`, `residentKey`, `userVerification`, `lockValid` (false: the PIN lock can never be used again), `convenience` (turned on), `convenienceArmed` (a face can replace the PIN now) |
| `GetTPMConfig` | | `manufacturer`, `firmwareVersion` (`t`), `specRevision` (times 100), `ownerAuthSet`, `lockoutAuthSet`, `inLockout`, `lockoutCounter`, `maxAuthFail`, `lockoutInterval` and `lockoutRecovery` (seconds), `missingCommands` (`as`) |
| `FindCredentials` | `rpId`, `allowList` (`aay`, empty means any) | per match `credentialId`, `account`, and as registered `userName`, `userDisplayName`, `rpName` (empty when unknown), `methods` (`as`: `pin`, and `biometric` if `GetAssertionWithoutPIN` can sign with it now) |
| `MakeCredential` | `rpId*`, `clientDataHash*` (32 bytes), `userId*` (1 to 64 bytes), `algorithms*` (must include -7), `rpName`, `userName`, `userDisplayName`, `residentKey`, `excludeList`, `convenience` (also allow signing after a face check; only while it is on); then the PIN pipe | `credentialId`, `authData`, `attestationObject`, `publicKey` (SPKI DER) |
| `GetAssertion` | `rpId*`, `clientDataHash*`, `credentialId*`; then the PIN pipe | `credentialId`, `authData`, `signature` (ASN.1 DER ECDSA), `userHandle` (resident only) |
| `GetAssertionWithoutPIN` | as `GetAssertion`, no pipe. Takes seconds | as `GetAssertion` |
| `SetConvenience` | `on` (`b`); then the PIN pipe | |
| `SetPIN`, `ChangePIN` | PIN pipe(s) as `h` | |
| `ListCredentials` | | per credential `credentialId`, `rpId`, `userName`, `userDisplayName`, `created` (Unix time), `convenience` |
| `DeleteCredential` | `credentialId` (`ay`); then the PIN pipe | `NoCredentials` if the caller has no passkey with this ID; checked before the PIN |
| `Unblock`, `Reset` | `uid` (`u`); root only | |

Errors (`com.davidanastasov.Signet1.Error.*`): `NoCredentials`, `CredentialExcluded`, `NotSupported`, `InvalidRequest`,
`PinNotSet`, `PinExists`, `PinPolicy`, `PinInvalid`, `Blocked` (per-user limit), `PinBlocked` (TPM lockout),
`DifferentTPM`, `PinNeeded` (no signature without the PIN now), `VerificationFailed` (the face check failed or could not run), `LockInvalid` (the PIN lock can never be used again; only root's `Reset` helps), `Failed`. A refused `Unblock` or `Reset` is `org.freedesktop.DBus.Error.AccessDenied`.

What a client must do, because the service cannot:

- Check that the origin may use the RP ID and build `clientDataJSON`. The service sees only its hash.
- Ask the user for the PIN (pinentry, or its own UI) and pass it as a pipe whose writing end is closed
  (`dbusapi.PINPipe`). The PIN is 1 to 63 bytes. It is never a bus argument.
- Call `FindCredentials` first and let the user choose an account; `GetAssertion` signs with one credential.
- After any error of `GetAssertionWithoutPIN`, ask for the PIN. Leave the bus to stop a check: closing the connection does it.
- Treat `PinInvalid` as a wrong PIN and use `triesLeft` from `GetInfo` to tell the user; stop at `Blocked`.
- Not pass "no credential for this site" on to websites in a way that tells them whether an account exists.

Every call is made for the caller's own UID: the service keeps one PIN and one set of passkeys per user. A new
program run by the same user shares them.

## Plan, not built: credentialsd backend

[credentialsd](https://github.com/linux-credentials/credentialsd) is the Linux credential portal and gateway
being built for browsers and apps. It reaches authenticators through handlers (hybrid, NFC, USB) over libwebauthn, and
has no platform authenticator. Its gateway already checks origin and RP ID with the public suffix list and builds
`clientDataJSON`. Upstream issues describe a platform authenticator in a separate process behind a D-Bus API (#8) and a
design for third-party providers (#26).

What changes:

- The extension and the native host would no longer be needed on that path: credentialsd's gateway does their checks.
- A fourth, "internal" handler inside credentialsd (Rust) calls `MakeCredential` and `GetAssertion` and converts the
  answers to libwebauthn's types. `CredentialService` has its handlers as type parameters, so a fourth touches many
  places mechanically. `Transport::Internal` exists and is unused; it must be added to discovery and reported as
  attachment `platform`. No new cryptography: the service already returns authenticator data, attestation, signature and
  user handle as bytes.
- The PIN comes from credentialsd's UI (its `NeedsPin` state) and goes to Signet as a pipe. Their UI offers account
  choice (`SelectingCredential`), which matches `FindCredentials` followed by `GetAssertion`. The alternative, Signet's
  own dialog on top of theirs, shows two dialogs.
- One mismatch remains: credentialsd passes the PIN in a `memfd_secret` descriptor, while `readPIN` accepts only a pipe.
  Either the handler copies it into a pipe or `readPIN` learns to map a memfd.
- Running it needs credentialsd's fork of xdg-desktop-portal (the credential portal is not in released versions) and
  either their browser extension or a patched Firefox.

What stays: `signetd`, the TPM policy, the per-user PIN limit, the D-Bus interface and the packaging. credentialsd runs as
the logged-in user, so the service sees that user's UID and uses their folder. D-Bus is the contract, which is why the
service was split from the clients.

Why not speak CTAP2 to credentialsd instead (a CTAP2 device on a libwebauthn transport): CTAP2's PIN protocol gives the
platform a `pinUvAuthToken` after one PIN entry and uses it for later commands. That is a verification cache by design,
and the TPM would no longer see the PIN at signing time; the service would have to keep the PIN or check tokens in
software, and the core property (the TPM refuses to sign without the PIN) would be lost. A D-Bus handler that passes the
PIN straight through keeps it.

Rough effort: a prototype takes about one to two weeks, most of it in Rust inside credentialsd and in getting the portal
fork running. A pull request would need the maintainers' agreement on who collects the PIN.

## Plan, not built: SSH and other uses

OpenSSH loads a "security key provider" library (`SSH_SK_PROVIDER`, `ssh -oSecurityKeyProvider=`) that exports
`sk_api_version`, `sk_enroll`, `sk_sign` and `sk_load_resident_keys`; `ssh-sk-helper` runs it. The signature for
`ecdsa-sk` keys covers `SHA-256(application) || flags || counter || SHA-256(message)` (OpenSSH `PROTOCOL.u2f`).
That is the shape of Signet's authenticator data followed by a client data hash.

| OpenSSH call | Signet call |
| --- | --- |
| `sk_enroll` | `MakeCredential` with RP ID `ssh:<application>` |
| `sk_sign` | `GetAssertion` with `clientDataHash = SHA-256(message)`; flags and counter come from `authData` bytes 32 to 36 |
| `sk_load_resident_keys` | `ListCredentials`, filtered to `ssh:` RP IDs |

The provider is one small library (Go with `-buildmode=c-shared`, or C with sd-bus). It converts the SPKI public key to an
EC point and the DER signature to `r` and `s`, and it shows the PIN dialog itself. `verify-required` keys work because
the user-verified flag can only be set when the TPM accepted the PIN: the server can insist on a fresh PIN per login,
which a TPM-sealed ordinary key cannot offer. Git commit signing with SSH keys comes with it. Agent forwarding keeps
working, and each forwarded signature needs a PIN on the machine that holds the key.

Open points:

- Callers are told apart by UID only, so the service cannot tell the SSH provider from the browser host. Keeping the
  `ssh:` and web RP ID namespaces apart would need a rule in the service (for example by request origin) or in the
  clients. The TPM policy already stops a key from signing for another RP ID.
- Dialog text must say what the PIN is for (an SSH key, not a site).
- OpenSSH limits on key handle size against Signet's non-resident IDs (wrapped blobs, up to 1023 bytes) are unchecked.

Prior art: [ssh-tpm-agent](https://github.com/Foxboron/ssh-tpm-agent) keeps ordinary SSH keys in the TPM behind a PIN;
the server cannot require user verification there.

Other uses considered:

| Use | Verdict |
| --- | --- |
| Native desktop apps signing in to their own service | Through the credential portal and credentialsd, once an app-to-site binding exists |
| `sudo` or screen unlock (PAM) | `pam_u2f` talks to USB devices directly and would not see Signet; a PAM module of our own would be needed. Questionable: local login is well served by the account password and TPM disk unlock |
| File encryption (age, LUKS keys) | Not with this design: needs a symmetric secret from the authenticator (`hmac-secret` or PRF), which Signet does not offer |

Specs: [WebAuthn](https://www.w3.org/TR/webauthn-3/),
[OpenSSH PROTOCOL.u2f](https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.u2f).
