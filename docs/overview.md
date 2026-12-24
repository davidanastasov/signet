# Signet: overview

Signet is a TPM-backed passkey platform authenticator for Linux. A passkey is a P-256 key that the TPM creates and
wraps. The key never leaves the machine, and the TPM itself refuses to sign without the user's PIN or for another
site. Browsers see a built-in (platform) authenticator, not a fake USB security key.

Related: [design.md](design.md) (decisions, threats, limits, comparisons) and
[integrations.md](integrations.md) (browser path, credentialsd, other clients).

## The pieces

```
page --> extension --> signet-host --> system D-Bus --> signetd --> TPM
         (browser)     (user session)   com.davidanastasov.Signet1   /dev/tpmrm0
                            |                                        state: /var/lib/signet/<uid>/
signet (CLI) ---------------+--> pinentry (PIN dialog)
```

| Piece | What it is |
| --- | --- |
| `signetd` | System service. Runs as the account `signet` on the system bus, owns the TPM and the state, does WebAuthn. Shows no dialogs. Started by D-Bus on the first call, exits after a minute without calls. |
| `signet-verify` | Checks a face through PAM and Howdy, for sign-ins without the PIN. Started by systemd per check; only `signetd` can reach it. |
| `signet-host` | Native messaging host. The browser starts one per request. Checks the origin and RP ID, builds `clientDataJSON`, shows the PIN dialog, calls `signetd`. |
| `signet` | Command line client: PIN, list, create, sign, delete, unblock, reset. Same dialogs and same D-Bus calls as the host. |
| Extension | Replaces `navigator.credentials.create/get` for passkeys on top-level pages and passes requests to the host. Shows a window to pick an account and a method, or the kind of a new passkey, and offers autofill sign-in on its toolbar button. Chromium and Firefox. |
| `dbusapi` | The contract between service and clients: names, interface XML, PIN pipe, typed Go client. |
| pinentry | The PIN dialog program, as GnuPG uses it. The first graphical one that starts; test builds (`-tags signettest`) take `SIGNET_PINENTRY`. |

The service cannot open windows on a user's desktop, so the clients ask for the PIN. They pass it in a pipe: the
reading end goes as a D-Bus Unix file descriptor, so the PIN is never part of a bus message
(see [design.md](design.md#the-pin-goes-through-a-pipe)).

## The contract

`dbusapi/com.davidanastasov.Signet1.xml` is the contract. The service serves it as its introspection data. Bus name
and interface: `com.davidanastasov.Signet1`. Object path: `/com/davidanastasov/Signet1`. Errors are named
`com.davidanastasov.Signet1.Error.<Name>`.

| Method | PIN pipes | Purpose |
| --- | --- | --- |
| `GetInfo` | | AAGUID, algorithms, `pinSet`, `blocked`, `triesLeft`, `residentKey`, `userVerification`, `lockValid`, `convenience`, `convenienceArmed` |
| `GetTPMConfig` | | How the TPM is set up (lockout and owner passwords, lockout settings and state, missing commands), for `signet tpm`. Any caller; no user data |
| `FindCredentials(rpId, allowList)` | | Accounts that can sign in to a site. No PIN. |
| `MakeCredential(request)` | 1 | Create a passkey |
| `GetAssertion(request)` | 1 | Sign a login with one passkey |
| `GetAssertionWithoutPIN(request)` | | Sign a login after a face check, for passkeys made for it while convenience is armed |
| `SetConvenience(on)` | 1 | Turn signing in without the PIN on or off |
| `SetPIN` | 1 | First PIN of the calling user |
| `ChangePIN` | 2 (old, new) | Change the PIN; passkeys keep working, older copies of the lock stop working |
| `ListCredentials` | | The caller's own passkeys |
| `DeleteCredential(credentialId)` | 1 | Delete one of the caller's passkeys |
| `Unblock(uid)` | | Root only: clear a user's count of wrong PINs |
| `Reset(uid)` | | Root only: delete a user's PIN, epoch counter and passkeys (forgotten PIN, or a lock no longer valid) |

The request fields are in [integrations.md](integrations.md#the-interface-for-other-clients).

## Registration and login

Registration in a browser:

1. The page calls `navigator.credentials.create`. `page.js` (in the page) serializes the options and posts them to
   `bridge.js` (isolated content script), which opens a port to `background.js`.
2. `background.js` accepts only top-level frames of the active tab, checks that the page's TLS connection is trusted,
   and starts `signet-host` with the origin as the browser reports it.
3. `signet-host` checks that the page may use the RP ID, builds `clientDataJSON`, and calls `GetInfo`. With no PIN set,
   or when blocked, the request goes back to the browser's own WebAuthn.
4. It shows a PIN dialog naming the site and account, and calls `MakeCredential` with the PIN pipe.
5. `signetd` learns the caller's UID from the bus, reads the PIN, and has the TPM check it. Then it checks the exclude
   list, creates a key bound to the PIN object and the RP ID, and returns authenticator data and a `none`
   attestation. Discoverable credentials are stored in the user's `passkeys.json`.
6. The host returns JSON; the extension rebuilds a `PublicKeyCredential`.

Login: the host calls `FindCredentials` (no PIN), lets the user pick an account if several match, asks for the PIN,
and calls `GetAssertion`. In the TPM, one policy session proves the PIN and the RP ID and signs once. One PIN entry
gives one signature.

With [convenience](design.md#convenience-a-face-instead-of-the-pin) on, a registration first asks "PIN or face" or "PIN only".
A login with a "PIN or face" passkey starts the camera at once, or after the user picks an account and "Face"; if the check
fails, or the user prefers it, the PIN dialog opens.

## Repository layout

```
Makefile              build, test, lint, install of every module; browser-test
dbusapi/              the contract: names, interface XML, PIN pipe, typed client
  dbustest/             private test bus (bus.conf has no service files, so nothing can be activated)
authenticator/        the system service signetd; its own module
  cmd/signetd/          the daemon
  cmd/signet-verify/    the face check: PAM, and nothing else (the only cgo)
  internal/keyring/     a value in the kernel keyring, for convenience
  internal/tpm/         TPM commands: the epoch lock (PIN object, epoch counter), keys, policy, signing, lockout state
  internal/tpmtest/     throwaway software TPM for tests (never reads TPM_PATH)
  internal/verify/      PIN rules, PIN derivation, per-user failure limit
  internal/store/       per-user state: passkeys.json, lock.json
  internal/webauthn/    authenticator data, attestation, credential IDs, find/make/assert
  internal/service/     D-Bus methods, UID lookup, PIN pipe reading
  packaging/            units, PAM service, D-Bus policy and activation, sysusers, install.sh
  scripts/swtpm.sh      software TPM on a TCP port for manual runs
  test/                 library-checked WebAuthn, D-Bus round trips, attack tests
  tools/latency/        timing of TPM operations
client/               programs of the user session; its own module
  cmd/signet/           CLI
  cmd/signet-host/      native messaging host
  internal/nativehost/  request handling, origin and RP ID check, error mapping
  internal/prompt/      pinentry client and the dialogs
  internal/fakes/       in-memory authenticator and pinentry stand-in for tests
  webext/               extension sources; build.sh writes build/webext/{chromium,firefox}
  test/                 the real CLI and host against the fake authenticator
  install-host.sh       writes native messaging manifests for this user
test/browser/         headless Firefox and Brave against a test relying party (`rp/`); own module
```

Module rules:

- Each module builds and tests alone. `authenticator` and `client` reach `dbusapi` with a `replace ../dbusapi` line;
  no `go.work`.
- `client` never imports `authenticator`. Go's `internal/` rule enforces it. `go -C client list -deps ./... | grep go-tpm`
  prints nothing.
- The XML is checked against the method tables of the real service and of the fake in `client/internal/fakes`
  (`TestInterfaceMatchesXML`, `TestMethodsMatchXML`), so neither can drift from the contract.

## Build, test, install

| Command | What it does |
| --- | --- |
| `make build` | Builds `authenticator/build/{signetd,signet-verify}` (needs a C compiler and the PAM headers), `client/build/signet`, `client/build/signet-host` and the extensions in `client/build/webext/{chromium,firefox}` |
| `make test` | Tests of every module. Starts software TPMs and private buses; never touches the real TPM |
| `make lint` | golangci-lint (pinned version, run through `go run`) on every module |
| `make browser-test` | Real extension, host and daemon in headless Firefox and Brave, with a throwaway home, private bus and software TPM (`test/browser/run.mjs`, `cert.mjs`); needs Node.js, `firefox`, `brave`, `swtpm`, `dbus-daemon`, `openssl` |
| `make -C authenticator swtpm` | Software TPM on `127.0.0.1:2321`; prints the `TPM_PATH` export. `swtpm-stop` stops it |
| `make -C authenticator run` | `signetd` on the software TPM and a private bus; prints the `DBUS_SYSTEM_BUS_ADDRESS` export for `signet` |
| `make install` | Installs the service and both programs (asks for sudo) |
| `make -C client install-host` | Writes native messaging manifests for the current user (Brave, Chromium, Chrome, Firefox) |

Tests need `swtpm`, `dbus-daemon` and `busctl` on the path. `make -C authenticator test` unsets `TPM_PATH`, and the
test helper `tpmtest` never reads it.

Environment: `TPM_PATH` is `/dev/tpmrm0`, `unix:<socket>` or `tcp:<host:port>`. Unset, the daemon uses the machine's
only TPM and refuses to guess when there are none or several. `/dev/tpm0` is refused. `SIGNET_STATE` sets the state
folder when not run under systemd. `DBUS_SYSTEM_BUS_ADDRESS` points the programs at a test bus.

After `make install`: run `make -C client install-host`, load the extension (Chromium: unpacked from
`client/build/webext/chromium`; Firefox: `about:debugging`, temporary add-on `client/build/webext/firefox/manifest.json`),
and run `signet pin set`. For Firefox there is also a
[permanent install](../README.md#permanent-install-in-firefox).

## Machine setup

- A TPM 2.0 with the kernel resource manager at `/dev/tpmrm0`. The unit runs `signetd` as the user `signet` with the
  group `tss`, which normally owns `/dev/tpmrm0` (udev rules of tpm2-tss).
- The security boundary only holds if the logged-in user cannot open the TPM. A user in the `tss` group, or a udev
  rule that tags `tpmrm0` with `uaccess`, can open it directly; remove that access so only `signetd` can. Tools such as
  `tpm2-tools` then need `sudo`.
- With several TPMs, set `Environment=TPM_PATH=/dev/tpmrmN` in the unit.
- `signet tpm` checks the TPM's setup and prints a fix for each problem: see
  [Hardening the TPM](design.md#hardening-the-tpm).
- For convenience: Howdy, set up with a face (`sudo howdy add`), preferably with an infrared camera. `make install` writes
  `/etc/pam.d/signet` unless there is one.
- A graphical pinentry (`pinentry-gnome3`, `pinentry-qt` or `pinentry-gtk`) in the user's session.
- Never run `tpm2_clear` on a machine with Signet passkeys: every key is lost. Signet writes no persistent handles; it
  defines one NV counter per user (the epoch counter, in 0x01A00000–0x01A0FFFF) and deletes it on `signet user reset`.
