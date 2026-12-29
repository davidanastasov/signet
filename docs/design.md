# Signet: design

The technical decisions, each with its reason, the threats the tests cover, the limits that still apply, and a
comparison with other approaches. Start with [overview.md](overview.md) for the structure. Integration plans are in
[integrations.md](integrations.md).

## Goals

1. A key cannot leave the machine: the TPM creates it and wraps it for itself.
2. A key cannot sign without the PIN, whatever software runs on the machine later. The TPM enforces this, not our code.
3. The TPM, not software, limits PIN guessing.
4. A key works for one site only.
5. Websites see a built-in authenticator (attachment `platform`, transport `internal`), not an external USB key.
6. Programs of the user cannot reach the TPM, the state, or each other's PIN.

## Key wrapping and policy

Code: `authenticator/internal/tpm/tpm.go`, `lock.go`.

```
NV:          E, epoch counter, one per user: value k
owner seed --> SRK (ECC P-256, recreated per operation, never stored)
                 |-- P_k: storage key, a parent only while E == k
                 |     `-- PIN object A: keyed-hash object, auth value derived from the PIN, dictionary-attack protected
                 `-- signing key, one per passkey:
                       policy = PolicySecret(A, policyRef = SHA-256(rpID))
```

With [convenience](#convenience-a-face-instead-of-the-pin) on there is a second object beside A, and passkeys made for
it have a policy with two branches.

- The storage root key (SRK) is the standard ECC template. The TPM derives the same key from its owner seed every
  time, so `CreatePrimary` recreates it for each operation. Nothing is made persistent. The only NV index written is
  each user's epoch counter (next section). Each blob (parent, PIN object, signing key) is useless on another TPM, and
  the TPM rejects a modified blob.
- A signing key is `FixedTPM`, `FixedParent`, `SensitiveDataOrigin`, `NoDA`, with `UserWithAuth` off and
  `AdminWithPolicy` on. It has no auth value, so only its policy can authorize it.
- The policy is `PolicySecret` on the PIN object with `policyRef = SHA-256(rpID)`. To sign, one policy session proves
  the PIN object's auth value (an HMAC session) and the RP ID hash, then signs. The TPM refuses if the PIN is wrong,
  if the RP ID differs, or if the key belongs to another PIN object (the policy contains the PIN object's name).
  A process that bypasses `signetd` and talks to the TPM gains nothing without the PIN.
- The TPM resets a policy session when it is used, so one PIN proof gives exactly one signature.
- Sessions are salted with the SRK, so a probe on the TPM bus sees neither the auth value nor the digest. The SRK's
  name is stored with the PIN object and checked on every use: a different TPM, or something in between after setup,
  gives `ErrDifferentTPM`.
- The SRK is `NoDA`, so a lockout caused by PIN failures does not block operations that need no PIN, such as creating
  a key.
- The TPM does not read what it signs; it sees a digest. The policy binds the key to the RP ID, but the digest being
  one for that site is up to the callers (client: origin and RP ID checks; service: authenticator data built from the
  RP ID). The binding is a second layer: if a bug picked another site's key, the TPM would refuse.
- Every operation opens the TPM, runs, flushes every handle and session, and closes. go-tpm's one-shot sessions stay
  open in the TPM when their command fails, so `withSession` owns session lifetimes.
- `/dev/tpm0` is refused. Only `/dev/tpmrmN` (the kernel resource manager) is used, so our handles are isolated from
  other TPM users and cleaned up on close.

Why not check the PIN in software and then use a free key: that is a verification the TPM never sees. Any process
that can open the TPM skips the check. Here the check is the TPM's own authorization.

## PIN object, derivation and dictionary-attack protection

Code: `authenticator/internal/verify/vault.go`.

- Auth value: `hex(PBKDF2-HMAC-SHA256(PIN, 16 random bytes, 100000 rounds, 16 bytes))`, 32 ASCII bytes. The TPM compares
  it and counts failures; software only derives it. PBKDF2 only slows recovery of the PIN itself from a TPM that was
  broken open. The TPM's limit is what stops guessing.
- Hex, because go-tpm 0.9.8 cuts the HMAC key at any zero byte (it should only strip trailing ones), so a value with a
  zero byte can never verify. A random 32-byte value would be hit about 12% of the time. `checkAuth` rejects such values
  (`TestAuthWithZeroBytesIsRejected`), and hex keeps 128 bits.
- PIN rules: valid UTF-8, at least 6 characters, at most 63 bytes (as in CTAP). The TPM limits guessing, so a short PIN
  is acceptable, but its counter forgives failures over time, so not too short.
- The PIN object has `NoDA` off: the TPM counts wrong PINs, locks out at its maximum, and forgives one failure per
  recovery interval. The count survives a daemon restart and a reboot (`TestWrongPINCountsAndLocksOut`,
  `TestLockoutSurvivesDaemonRestart`).
- The PIN object holds 32 random bytes that are never used. `CheckPIN` is an `Unseal` with the HMAC session, which only
  succeeds with the right auth value.
- `ChangePIN` re-wraps the object with `ObjectChangeAuth` and moves it to a new epoch (next section). Its public area,
  and so its name and every key policy, stay the same, so existing passkeys keep working
  (`TestRotateKeepsKeysAndRefusesRollback`).
- Each user has their own PIN object. A key answers only to the one it was made with.

## The epoch lock: a PIN change revokes old copies

Code: `authenticator/internal/tpm/lock.go`; plan 1 in the thesis repo.

The TPM keeps no record of replaced blobs. Re-wrapping alone would leave every old copy of the PIN object working
with the old PIN, for anyone who kept a copy of the state (root). The epoch lock rests on two TPM properties instead:
an object's name cannot be made again (it includes a seed the TPM picks), and an NV counter never goes back (deleted and
defined again, its first increment starts above every counter the TPM has deleted: `TestEpochCounterNeverGoesBack`).

| Object | What it is |
| --- | --- |
| E | NV counter at the first free handle in 0x01A00000–0x01A0FFFF, named in the lock. Incremented by anyone (`POLICYWRITE`, `authPolicy = PolicyCommandCode(NV_Increment)`): whoever can increment it can also delete it while the owner password is empty, and either only kills the lock; read by anyone (`AUTHREAD`, empty auth); `NoDA`; not `ORDERLY`, because an orderly counter jumps forward after a power cut and would kill the current parent |
| P_k | ECC storage key made with `Create` under the SRK, `userWithAuth` clear, `authPolicy = PolicyNV(E == k)`. Anyone can load it; it works as a parent only while E equals k |
| A | The PIN object. `fixedTPM` and `fixedParent` clear so it can move; `adminWithPolicy`; `authPolicy = PolicyOR(CC(Duplicate) + PolicyAuthValue, CC(ObjectChangeAuth) + PolicyAuthValue)`: moving it or changing its PIN needs the PIN |

- **Setup** (`NewLock`): E is defined (owner authorization, empty) and incremented once, then P_k0 is made and A is
  created directly under it, with a session that proves E == k0. No copy of A ever exists outside an epoch. If a step
  fails after E is defined, E is deleted again.
- **Use**: load P_k, load A under it with a policy session that proves E == k, flush P_k, then as before.
- **PIN change** (`Rotate`): change A's PIN under P_k (that copy is never saved), make P_{k+1}, move A to it, save the
  move as a pending rotation in `lock.next.json`, increment E, import A, save the new lock and delete
  `lock.next.json`. A crash after the increment is finished on the next use (`Complete`); one before it leaves the old
  lock valid and the pending rotation is dropped.
  Operations load in rounds: raw TPMs and swtpm hold three loaded objects.
- Every older copy of A sits under a parent that can never be used again: the old lock gives `ErrLockInvalid`
  (`TestAttackRollback`), D-Bus `LockInvalid`.
- **A dead lock**: when E no longer matches `lock.json` (an old copy put back, a lost `lock.next.json`, or E
  incremented, deleted or defined again by someone else), nothing the user knows brings the passkeys back. `CheckLock`
  reads E without the PIN, and every call that needs the lock runs it first: `FindCredentials` fails with `LockInvalid`
  before any account is offered or PIN asked for, and no attempt or signature counter is spent. Only if no stored passkey
  could match does it answer without asking the TPM. `GetInfo` keeps
  answering, with `lockValid` false, and `ListCredentials` still lists the passkeys. The native host hands the request
  back to the browser (fallback); the CLI names the fix, `sudo signet user reset USER`, which deletes E if it is still the
  user's and the folder, so a new PIN can be set (`TestInvalidLock` in `internal/service` and `internal/verify`).
- Root without the PIN, with the owner password empty, can only delete E, define it again or increment it, which loses
  the user's passkeys and never opens them (`TestAttackRecreateEpoch`, `TestAttackIncrementOnlyDestroys`). Defined again
  exactly as it was and incremented, E has its old name again, but its value starts above k: the counter rule alone
  keeps an old lock dead. A new lock with root's own PIN does not open old passkeys, because each key names A
  (`TestAttackNewLockOldPasskeys`).
- **If an owner password is supported later**, deleting E needs it, but incrementing does not. Closing that last
  denial of service means a new E per user whose policy is `PolicyCommandCode(NV_Increment)` + `PolicySecret(A)`, so
  that users still change their own PIN without the owner password. Passkeys name only A, so the migration keeps them:
  define the new E, move A to a parent of the new E with the PIN, delete the old E.
- **Reset** (`Reset(uid)`, `sudo signet user reset USER`): deletes E, only if its name is the one the lock names, and the
  user's folder. A forgotten PIN means a reset and a new setup, as with a hardware security key.

Two limits exist: the TPM's lockout, shared by the whole machine (disk unlocking with a TPM PIN uses it too), and the
per-user limit below.

## Per-user limit of 8 wrong PINs

Any program of a user can send PIN guesses to the service without a dialog. The TPM's lockout still applies but is
shared. So the service counts wrong PINs in a row per user in that user's `passkeys.json` (`MaxFailures = 8`, as on FIDO
security keys) and refuses with `Blocked` before touching the TPM. A right PIN resets the count. Only root unblocks
(`signet user unblock USER`, D-Bus `Unblock`). The user cannot edit the count: the file is not theirs. `GetInfo` reports
`triesLeft` as the smaller of the user's remaining allowance and the TPM's, so a dialog can say "3 attempts left". A
dialog asks at most 3 times per request, and an empty PIN is never sent.

Two limits, two jobs. The service's limit is policy: per user, root unblocks. The TPM's is a backstop that does not
depend on our code or the state file (deleting or restoring the file resets the service's count, not the TPM's).

## No verification cache

Every signature needs a PIN entry. Nothing is kept: no PIN, no token, no "recently verified" flag.

- A cached "yes" lets a second, unseen request sign with the user-verified flag set.
- The TPM needs the PIN-derived value for each signature, so a cache would have to keep the PIN itself.
- Typing a PIN is quick.
- CTAP2's PIN protocol is a verification cache by design (a `pinUvAuthToken`), which is why Signet does not speak CTAP2
  (see [integrations.md](integrations.md#plan-not-built-credentialsd-backend)).

`TestAttackCache` shows a second request without a PIN is refused. A TPM-enforced cache (a `PolicySecret` ticket with
an expiry) is possible later; it has not been built.

Convenience mode below does not change this. It signs without a PIN, but each signature needs its own face check.

## Convenience: a face instead of the PIN

Code: `authenticator/internal/tpm/convenience.go`, `internal/verify/convenience.go`, `internal/service/biometric.go`,
`cmd/signet-verify`; plan 3 in the thesis repo.

Off by default. `signet convenience on` (with the PIN) lets passkeys made for it sign after a face check by
[Howdy](https://github.com/boltgolt/howdy). The TPM cannot see a face, so this path trusts `signetd`; the PIN path does not
change.

| Object | What it is |
| --- | --- |
| C | The convenience object, beside A under P_k. Auth value: 128 random bits, as hex. `NoDA`, so failures on it never spend the PIN's tries. `authPolicy = PolicyOR(CC(Duplicate) + PolicySecret(A), CC(ObjectChangeAuth) + PolicySecret(A))`: only the PIN moves it or changes its value. Made at the first `on` and then kept, because passkeys name it |
| "PIN or face" passkey | `PolicyOR(PolicySecret(A, SHA-256(rpID)), PolicySecret(C, SHA-256(rpID)))` |
| "PIN only" passkey | `PolicySecret(A, SHA-256(rpID))`, as without convenience. C never signs for it |

- **The kind is chosen at registration** and is part of the key's name, so nothing changes it later. Passkeys from before
  convenience are PIN only until registered again.
- **Arming.** A PIN entry while convenience is on gives C a fresh value (`Arm`), which goes into the `signet` user's
  persistent kernel keyring for 8 hours. The keyring outlives the service, which exits when idle, but not a reboot, and
  never reaches the disk. The value is not stored anywhere else.
- **Signing.** `GetAssertionWithoutPIN` needs all of: armed, a "PIN or face" passkey, the user's graphical session
  active, local, on a seat and unlocked (asked of logind), and a passed check. The session is looked up by user, not by
  the caller's process, because desktops start browsers outside any session. It is checked again after the face. A
  caller that leaves during the check stops the camera, and nothing is signed.
- **Five failed checks in a row** need the PIN. A check that could not run (no camera, no helper) does not count.
- **What still takes the PIN:** creating, deleting, changing the PIN, turning convenience on or off. Creating can replace a
  passkey: `CredentialExcluded` only helps if the caller sends an exclude list.
- **Off, and a PIN change,** move C to the next epoch with a value nobody keeps. A value captured earlier is dead, also next to
  a copy of the files it worked with (`TestAttackCapturedValue`).

The check runs in `signet-verify`, one process per check, started by systemd for a connection to
`/run/signet-verify.sock`, which only `signet` and root may open. It keeps the camera, Python and OpenCV away from the
process that holds the TPM. It runs as root without capabilities, so Howdy's files and the camera need no new
permissions, and it has no access to the TPM or the state. It runs the PAM service `signet` (`/etc/pam.d/signet`), which
lists the allowed methods and ends in `pam_deny`. A module that asks for typed input is refused whatever the file says, so
a login password never works here (`TestAttackTypedPassword`). polkit was not used because its one PAM stack falls
back to the password. Only Howdy has been tried; a fingerprint module would go into the same file.

What it costs:

- **A face shows presence, not intent.** While armed, any program of the user can ask for a signature with a "PIN or face"
  passkey and gets it if the user is in front of the camera (`TestAttackSilentAssertion`). A site the user has such a
  passkey for can start the camera when its page is open. The window that appears comes from the extension; a program
  that calls the service directly shows none.
- **While armed, root or a compromised `signetd` signs** without a face: it can read C's value. The 8 hours are the
  service's rule, not the TPM's.
- **Howdy is a weak biometric,** as its own README says.

None of this reaches "PIN only" passkeys.

## The service is its own system user

`signetd` runs as the account `signet` (group `tss` for `/dev/tpmrm0`) on the system bus. Reason: if the daemon runs as
the logged-in user, every program of that user can read the state, put back an old copy, open the TPM and use wrapped
keys with a learned PIN, reset the TPM's lockout, and get past any caller check. The attacker and the daemon are the
same user. A separate account draws the line Linux enforces, between user IDs.

| | |
| --- | --- |
| Account | `signet`, created by `systemd-sysusers` (`packaging/sysusers.d/signet.conf`) |
| Bus | system bus. Policy: only `signet` may own the name; every local user may call it (`packaging/dbus/com.davidanastasov.Signet1.conf`) |
| Start | D-Bus activation through `signetd.service`; exits after 60 s without calls (`-idle`) |
| State | `/var/lib/signet/<uid>/`, mode 0700, owned by the service (`StateDirectory`) |
| TPM | only the service and root; the unit allows only TPM devices (`DeviceAllow=char-tpm`, `DevicePolicy=closed`), and `signetd` opens only resource-manager ones (`/dev/tpmrmN`) |
| Sandbox | no network (`PrivateNetwork`, `AF_UNIX` only), no capabilities, `ProtectSystem=strict`, `ProtectHome`, system-call filter, `MemoryDenyWriteExecute`, no new privileges |
| Secrets in memory | `MemorySwapMax=0`, `LimitCORE=0`, and `PR_SET_DUMPABLE=0` in the process |

The dialog lives in the clients, because a process running as another user cannot open windows on the user's desktop:
the Wayland or X11 socket is in `/run/user/<uid>`. The alternative, an agent per session that the service asks (polkit's
model), adds a program and a registration protocol, and on Linux the agent runs as the same user as any malware, which
can kill it and register its own. It also fits credentialsd, whose UI collects the PIN and hands it on.

Idle exit: the service releases its bus name first, so a call that arrives meanwhile starts a fresh instance, then waits
one second for calls on their way. Go cannot wipe strings, and libraries keep their own copies of the PIN (decoders,
PBKDF2, go-tpm's session code). Ending the process is the only way to be sure they are gone.

Calls are short (one or two TPM operations, about 0.3 s on a laptop TPM), so one mutex serializes all work, as the TPM
does anyway. There is no `Busy` error and no queue: a second call waits for the first.

## The PIN goes through a pipe

The client creates a pipe, writes the PIN, closes the writing end, and passes the reading end as a D-Bus `h` argument
(`dbusapi.PINPipe`, `CallWithPINs`). The kernel gives the service its own copy of the descriptor; the bus daemon
forwards a handle, not the PIN. Bus monitors (`busctl monitor`, `dbus-monitor`) and bus logs never contain it
(`TestPINNotOnTheBus`). Only root can monitor the system bus, and root can read the service's memory anyway, so this
prevents accidental capture, not a determined root.

`readPIN` (`authenticator/internal/service/pin.go`) accepts only a FIFO, 1 to 63 bytes, reads non-blocking with a
one-second deadline, and closes the descriptor. A client that keeps the pipe open cannot hold the service up
(`TestDBusErrors`, `TestReadPIN`). A call without a pipe is refused.

## Callers are told apart by user ID

`GetConnectionCredentials` returns the caller's UID as the kernel saw it when the caller connected. A request cannot
name another user. The UID selects the state folder and thus the PIN object. The TPM is shared, the PINs and data are
not: user B, even with user A's key file and A's PIN, gets nothing (`TestUsersAreSeparate` in `internal/service` and
`internal/verify`).

There is no allowlist of programs. Reading another user's `/proc/PID/exe` needs `CAP_SYS_PTRACE`, which the service
should not have, and a check by program path can be bypassed anyway (a process can connect and then `exec`). The UID is
the boundary; the PIN protects against other programs of the same user.

Only UID 0 may call `Unblock` and `Reset`; others get `AccessDenied` (`TestOnlyRootUnblocks`, `TestOnlyRootResets`,
`TestDBusUserLimit`). One user's wrong PINs do not block another (`TestLimitIsPerUser`).

## State and its format

Code: `authenticator/internal/store/store.go`. Root folder: systemd's `STATE_DIRECTORY`, or `SIGNET_STATE` (absolute
path).

```
<root>/<uid>/            mode 0700
  passkeys.json          mode 0600, replaced atomically; written at every registration, deletion and signature
  lock.json              mode 0600, replaced atomically; written at setup, at a PIN change and when convenience is armed
  lock.next.json         mode 0600, only during a PIN change
  flock                  flock file, held while any of them is read or written
```

The files are JSON, with no version field: there is one format so far. `passkeys.json`:

| Key | Content |
| --- | --- |
| `credentials[]` | `id`, `rpId`, `rpName`, `userId`, `userName`, `displayName`, `key` (`private`, `public`), `created` |
| `counters` | signature counters, key = base64url SHA-256 of the credential ID |
| `failures` | wrong PINs in a row, for the per-user limit |
| `biometricFailures` | failed face checks in a row |

`lock.json`:

| Key | Content |
| --- | --- |
| `srkName` | the SRK's name when the lock was made |
| `epoch` | E: `handle`, `name`, `value` (k) |
| `parent` | P_k: `private`, `public` |
| `pin` | A under P_k: `private`, `public`, and the PIN derivation `salt`, `iterations` |
| `convenience` | C under P_k: `private`, `public`, and `on`, the user's choice. Absent until convenience is first turned on |

`lock.next.json`, a PIN change saved before E is incremented, has the same shape: `epoch.value` (k+1), `parent`
(P_{k+1}), and `pin` with `duplicate`, `seed` (A moved to P_{k+1}) and the new `salt`, `iterations`, and C's `duplicate` and `seed` under `convenience` if there is one. Saving the new lock
deletes it. If a crash loses that deletion, the next use finds E equal to the lock's epoch and drops it.

Writes go to a temp file in the same folder, `fsync`, `rename`, `fsync` of the folder: no half-updated file. Every call
re-reads the files under the flock. A counter is on disk before the signature is released, so a crash cannot repeat a
value. A damaged file is an error, not a reset. A lost or damaged `lock.json` loses every passkey: keep a backup.

Backups: a backup of `passkeys.json` works with the current lock (passkeys made since are missing); a `lock.json` works
only if it is from the current epoch, so it must be backed up again after every PIN change.

Credential IDs come in two kinds:

- Resident (discoverable): 32 random bytes with the first byte 0, looked up in the state.
- Non-resident: `0x01 | uint16 length | wrapped private | public`. Nothing is stored. No MAC is needed: the TPM rejects a
  changed blob and the policy ties it to the site. IDs are limited to 1023 bytes.

One account has one resident credential per site: `Put` replaces an older one with the same RP ID and user ID, as on a
FIDO security key.

## What a stolen copy of the state reveals

| In the state | Reveals |
| --- | --- |
| RP ID, user name, display name, user ID, creation date (resident credentials) | Which accounts exist, in plain text |
| counters | How many passkeys were used, and how often |
| wrapped keys, the lock (parent, PIN object, `srkName`, epoch counter handle and name) | Nothing usable without this TPM |
| salt, iterations | Nothing about the PIN without the TPM's help |
| no PIN, no derived value (`TestNoSecretOnDisk`) | |

Without this TPM nothing signs, even with the PIN (`TestAttackStolenFiles`: `ErrDifferentTPM`). A thief who also has the
TPM faces its limited guesses (but see the lockout limit below). Metadata could be encrypted with the PIN object's
sealed data, at the price of asking for the PIN before showing accounts. Not done.

## WebAuthn details

Code: `authenticator/internal/webauthn`, `client/internal/nativehost`.

| Item | Choice |
| --- | --- |
| Algorithm | ES256 (-7) only, reported in `GetInfo`. The native host hands a request without a common algorithm to the browser before showing a dialog; the service still refuses it with `NotSupported` |
| Flags | MakeCredential: UP, UV, AT. GetAssertion: UP, UV. BE and BS stay 0: the key cannot leave the TPM. UV is always set because the PIN is always asked |
| UV cannot be faked | The flag is in data that is signed only if the TPM accepted the PIN. For registration, where `none` attestation signs nothing, the code itself requires the PIN check to have succeeded (`TestNothingWithoutVerification`) |
| Attestation | `none`. Packed self-attestation adds nothing a site would trust, and TPM attestation needs an endorsement-key certificate chain and identifies the machine |
| AAGUID | `5f1c6d0e-8a43-4b0c-9d57-2e6b7a9143c8`, the same for every user, so it identifies nobody |
| Encoding | CTAP2 canonical CBOR; COSE key kty 2, alg -7, crv 1 |
| Counter | Per credential, stored. It restarts if the state is restored from a backup. It grows on a refused attempt too, because it is chosen before the TPM signs |
| Exclude list | Checked after the PIN is accepted, because the answer reveals whether an account exists (`TestExcludeList`). Works for non-resident IDs too |
| Resident key | Requested when `residentKey` is `required` or `preferred`, or `requireResidentKey` is set |
| No silent assertion | No `up=false`: `GetAssertion` without a PIN pipe is refused (`TestAttackProbe`) |
| Extensions | Only `credProps` |

The authenticator sees only `SHA-256(clientDataJSON)`, not the origin. So whoever calls it must have checked that the
origin may use the RP ID. In `signet-host` (`origin.go`), as the browser normally would:

- Origin is exactly `scheme://host[:port]`: `https`, or `http` for `localhost` and `*.localhost`. No path, no user info.
- The host is not an IP address, is lowercase, has no trailing dot.
- The RP ID is the host, or a parent domain of it that is not a public suffix (public suffix list). Private names such
  as `id.pi.internal` work (`TestRPID` has the table). For another site's RP ID, that site's list of related origins
  decides (below). Anything else is `SecurityError` and goes to the browser.
- The origin comes from the browser (`sender.origin` in `background.js`), never from the page. A page that talks to the
  bridge itself cannot choose it (browser test "forged origin refused").
- `clientDataJSON` is written in the exact form WebAuthn prescribes, `crossOrigin` false: the extension serves only
  top-level pages.

Related origins (WebAuthn Level 3, 5.11). A site can let other origins use its RP ID, as Meta does for Instagram with
`accounts.meta.com`. The owner of the RP ID decides, never the page: `evil.com` asking for `google.com` is checked against
Google's list.

- The host asks only if the page's own origin is valid and the RP ID is a plain lowercase domain name: no IP address, port,
  path or public suffix (`TestOtherSite`). It sends `{"related": {rpId}}` on the native-messaging port and gets
  `{"origins": [...]}`, or null.
- `background.js` fetches `https://<RP ID>/.well-known/webauthn` without cookies, referrer or cache. It must be status 200,
  `application/json`, at most 256 KB, within 3 seconds. The host already trusts the extension for the page's origin, so
  this adds no new trusted part.
- The host matches scheme, host and port, and counts at most five different registrable names, in the order of the list
  (`TestIsRelated`).
- An untrusted certificate fails the fetch. Firefox's exceptions also cover requests from extensions, so there the
  extension checks the certificate of this request too and cancels it.
- Redirects are refused, stricter than the standard, which allows them over HTTPS: `fetch` does not show whether every hop
  was HTTPS. A list behind a redirect (`meta.com` has one, `accounts.meta.com` does not) is not used.
- Any failure is `SecurityError` and goes to the browser, as before. The PIN dialog and the account chooser name both sites:
  the RP ID and "Requested by" the page. `clientDataJSON` has the page's real origin, and the TPM policy is unchanged.

A "PIN or face" passkey opens no PIN dialog, so there the camera window names both sites (`TestHostFaceRelatedOrigin`).

What this weakens: a hacked site on the list can ask for the owner's passkeys, and for a "PIN or face" one a face in front
of the camera is enough; whoever can place a file at that path on
the RP ID's domain can add an origin; and a page, also in a background tab through autofill, can make the extension send
requests to domains it names, on the local network too, without seeing the answers.

Autofill (conditional mediation). A login page can ask for a passkey before the user does anything; the browser then
offers its own passkeys in the list under the username field. An extension cannot add to that list, so Signet offers its
passkeys on the extension's toolbar button.

- The request goes to the browser and to the host (`conditional`), and the first one used ends the other. A browser
  without related origins refuses with `SecurityError`; the page gets that error only if the host refuses too.
- With a passkey for the site, the host sends `{"offer": {rpId, rpName, site, accounts}}`. The button's badge counts the
  accounts, and nothing else appears. A click on the button opens the chooser as its panel, which has the accounts
  already and lists even a single one, so the user sees it before the PIN. Closing the panel changes nothing. The badge
  stays until a sign-in succeeds: after a cancel or wrong PINs the user can pick again, and a pick while the PIN dialog is
  open replaces it. The accounts are those from when the page asked.
- A pick takes the PIN, also for a "PIN or face" passkey: the face check needs a window that stays open, and the panel closes
  when it loses the focus.
- The panel is the same page as the chooser window. The browser draws both, so the site can neither read nor cover them.
  Only the panel hangs from the browser's own toolbar, where a site cannot imitate it, and only the user opens it.
- The page is answered only with a passkey. Every refusal, "no passkey here" included, stays silent: `bridge.js`, out of
  the page's reach, drops it. Otherwise any page could look for passkeys without the user noticing. Only the refusal of
  an RP ID that the page may not use gets through, which says nothing about passkeys.
- The offer ends when the page aborts, goes away, or makes a newer request. It returns if going back shows the same page
  again, as Firefox does. One `signet-host` process waits for as long as the offer stands, and none if there is no
  passkey.
- Rejected: a list drawn under the field (more code inside a page that may cover or move it), and the chooser window on a
  click in the field (it would also appear to people who want to type a password).

Other extensions. Password managers such as LastPass replace `navigator.credentials` too. Whichever script runs last is
asked first, and holds the request while it offers a passkey of its own.

- Chrome and Brave run the scripts of extensions in the order of their IDs, whatever the order of installation (measured
  with six extensions in Chrome 159 and Brave 159; not a documented promise). Signet's ID comes from the key in its
  manifest, chosen so that the ID starts with `pp`: it runs last and is asked first. LastPass's starts with `hdok`.
- Firefox's order follows neither the ID, the installation nor the internal UUID in a way we can use, so there a password
  manager may be asked first.
- Signet first, then the rest: without a passkey, or after a cancel, the request goes to the password manager, then to the
  browser with its phones and security keys. This also holds for `authenticatorAttachment: "platform"`, as long as another
  extension is next. Autofill requests go to both at once (`manager.mjs`).

Untrusted certificates. The browser's own WebAuthn refuses pages whose certificate warning the user clicked through.
Replacing `navigator.credentials` removes that check, so the extension redoes it before every request that asks the
user, and otherwise hands the request back to the browser.

- Firefox: `webRequest.getSecurityInfo` on the page's own response. A clicked-through certificate shows as
  `overridableErrorCategory` and `isUntrusted`. A request of the extension's own would not help, because Firefox's
  exception covers it.
- Chromium has no such API. Its exception does not cover requests from extensions, so a request to the origin
  fails on an untrusted certificate. It uses the host permission for `https://*/*`: without it, a site that sends
  `Cross-Origin-Resource-Policy: same-origin` (claude.ai does) looks untrusted. This checks a second connection, not
  the page's own: an attacker who could tell the two apart and intercept only the page's would pass.
- `cert.mjs` clicks through a warning page in both browsers and checks that no dialog appears; in Brave it also checks a
  trusted site that sends that header.

Account choice. A sign-in button that finds several passkeys for the site asks which one before the PIN. The host sends the
extension a question on the same native-messaging port, `{"choose": {rpId, rpName, site, accounts}}`, and waits for
`{"choice": index, "method": "pin" | "biometric"}`, or `{"choice": null}` when the user closed the window. The extension shows a popup window of its own
page (`chooser.html`): the site can neither draw into it nor script it, and names are set only as text. One passkey
goes straight to the PIN dialog, or to the face check if it is a "PIN or face" one (`"checking": true` in the question).
During a check the window shows that one account; the user can switch to the PIN, or go back to the accounts
(`{"back": true}`), which stops the camera. `{"close": true}` from the host closes the window before the PIN dialog. A
registration with convenience on asks for the passkey's kind the same way (`"create": true`). The names come from the site at registration (`FindCredentials` returns them), so the
host cleans them as for the PIN dialog. The site is shown by its RP ID as well as its stored name, because the name
is only what the site claimed. The chooser is not a trust boundary: it sees no secret, and a forged one could only pick
an account, which the PIN dialog then names. Closing it, or its button "Choose another method", hands the request to
the browser's own WebAuthn, as cancelling the PIN dialog does; a sign-in always falls back, so the button never says
"Cancel". A first hint of `client-device` does not change that: hints are advice in WebAuthn, not requirements, and
the user may still want a security key or a phone. The CLI asks no such question: `signet passkey sign` without an
ID, for a site with several passkeys, lists their accounts and IDs and stops, so the person names one.

## The threats the attack tests cover

No result tables; each test states what it shows. `authenticator/test`, `authenticator/internal/*`, `client/test`,
`test/browser`.

| Test | Attacker and what it shows |
| --- | --- |
| `TestAttackDirectTPM` (`internal/tpm`) | Can open the TPM and has the key file, but not the PIN. Signing with a password, HMAC or empty policy session fails. The key's policy is the lock |
| `TestPINProofIsSingleUse` (`internal/tpm`) | Reuses a PIN proof. The second signature in the same policy session fails with `ErrPolicy` |
| `TestKeyIsBoundToRelyingParty` | Right PIN, wrong site: the TPM refuses (`ErrPolicy`) |
| `TestKeyNeedsItsOwnPINObject` | Creates their own lock on the same TPM. It does not open existing keys |
| `TestAttackRollback` | Root keeps a copy of the lock, the user changes the PIN, root puts the copy back: refused with the old and the new PIN (`ErrLockInvalid`) |
| `TestAttackRecreateEpoch` (`internal/tpm`) | Root, empty owner password, no PIN: deletes E and defines it again, as it was and with its own rules (both start above k), or as an ordinary index holding k (another name). The passkeys are lost, never opened |
| `TestAttackIncrementOnlyDestroys` (`internal/tpm`) | Anyone who can open the TPM increments E: the lock dies, nothing opens |
| `TestAttackNewLockOldPasskeys` (`internal/tpm`) | Root deletes the lock and makes one with its own PIN at the same handle: old passkeys refuse it (`ErrPolicy`) |
| `TestAttackKeptLoaded` (`internal/tpm`) | The limit below: a PIN object kept loaded across a PIN change signs with the old PIN, and only that one, until the next reboot, also with passkeys made after the change |
| `TestBlobFailsOnOtherTPM`, `TestTamperedBlobFails` | A blob on another TPM, or a changed one, is rejected |
| `TestAttackStolenFiles` | Has the files and the PIN, but another TPM: `ErrDifferentTPM` |
| `TestAttackPINGuessing` | Guesses through the vault: the TPM locks out at its limit (3 on the software TPM) |
| `TestAttackLockoutReset` | Can open the TPM: with an empty lockout authorization, resets the lockout and guesses without limit; with a random one, the reset is refused (see limits) |
| `TestAttackOtherProcess` (D-Bus) | A program of the user calls the service with guesses: no dialog, `PinInvalid` until 8, then `Blocked` |
| `TestDBusUserLimit`, `TestUserLimit`, `TestLimitIsPerUser`, `TestOnlyRootUnblocks` | The per-user limit, `triesLeft`, persistence across restart, root-only unblock, separation between users |
| `TestUsersAreSeparate` | Another user, even with the first user's key and PIN, gets `NoCredentials` |
| `TestDeleteCredential` | Deleting needs the owner's PIN (a wrong one counts as a failure) and reaches only the caller's passkeys |
| `TestAttackCache` | A second request right after a success is refused without a PIN |
| `TestAttackProbe` | A call without a PIN pipe never signs. `FindCredentials` lists account names without a PIN, to the caller's own user only |
| `TestPINNotOnTheBus` | A bus monitor sees the call but not the PIN |
| `TestDBusErrors`, `TestReadPIN` | Bad pipes (empty, too long, not a FIFO, never closed) are refused; an open pipe costs one second |
| `TestAttackTypedPassword` (`cmd/signet-verify`) | A PAM file that asks for the login password: the check fails |
| `TestAttackCapturedValue` (`internal/tpm`) | Holds C's value and a copy of the files: dead after a PIN change or after convenience is turned off |
| `TestConvenience` (`internal/tpm`) | The TPM refuses C for a "PIN only" passkey and for another site; guesses at C do not count towards the lockout |
| `TestSignWithoutPIN` (`internal/service`), `TestAttackWithoutPINOrFace` (D-Bus) | A "PIN only" passkey, a locked session, another user, or no session at all: refused, before the camera starts |
| `TestAttackSilentAssertion` (`internal/service`) | The limit of convenience: a program of the user signs with a "PIN or face" passkey while the user is in front of the camera |
| `TestCallerLeavesDuringCheck` (`internal/service`) | A caller that hangs up during the check: the check stops, nothing is signed |
| `TestNothingWithoutVerification` | No credential is made or signed with a wrong or missing PIN, and a failed registration stores nothing |
| `TestWrongRPIDFails`, `TestRejectsBadRequests` | Right ID for the wrong site finds nothing; malformed IDs are ignored; bad requests never reach the PIN check |
| `TestRPID`, `TestBadRequests` (`nativehost`) | The RP ID and origin rules; bad requests are answered without touching the bus |
| `TestOtherSite`, `TestIsRelated` (`nativehost`), `TestHostRelatedOrigin` (`client/test`) | Which RP IDs are asked for a list, and which origins it admits; without a match no dialog appears |
| `TestHostConditional` (`client/test`), `autofill.mjs` (browser) | A conditional request shows no dialog before the click on the button; the page is not told that there is no passkey; cancel, abort and leaving the page |
| `related.mjs` (browser) | A listed origin registers and signs in, with both sites in the dialog; an unlisted one, and a list that is missing, too long, of another type, redirected or behind a clicked-through certificate, reach no service |
| `TestAttackRunsNativeHost` (`client/test`) | A program that starts `signet-host` can claim any origin. The user then sees a dialog naming that site, and the PIN is still needed |
| `run.mjs` (browser) | Forged origin, other site's RP ID, abort closes the dialog and never reaches the service, a newer request replaces an older one, exclude list, cancel; the account chosen in the extension's window is the one signed with, and closing the window reaches no service |
| `cert.mjs` (browser) | No passkeys after clicking through a certificate warning |

## Hardening the TPM

Code: `authenticator/internal/tpm/facts.go`, `client/internal/tpmcheck`.

`signet tpm` checks what Signet's protection depends on and prints a fix for each problem. It runs as the user, who
cannot open the TPM, so the service reads the facts for it (`GetTPMConfig`) with `TPM2_GetCapability`, which needs no
authorization and changes nothing. Anyone who can open the TPM can read the same, so any caller may ask. The command
changes nothing either: its fixes are `tpm2-tools` commands for an administrator. It exits with 1 if a check fails.

- **Lockout password: FAIL if empty.** Without it, root resets the lockout and guesses without limit (below), and can
  clear the TPM. The fix is `tpm2_changeauth -c lockout` with a long random password kept off the machine. If it is
  lost, only the firmware setup can clear the TPM, which destroys every key in it. When set, the line also shows the
  lockout recovery time: how long the TPM waits after a wrong lockout password.
- **Owner password: FAIL if set.** Signet derives its SRK and defines epoch counters under the owner hierarchy with the
  empty password, so with one set it cannot set PINs or make passkeys.
- **Lockout settings: FAIL if the interval is 0 or the maximum is 0; warn past 32 tries or under 1 h.** An interval of 0
  turns dictionary-attack protection off: wrong tries are never counted. A maximum of 0 keeps the TPM in lockout, so no
  PIN works (both checked on swtpm). The thresholds leave a guesser who bypasses Signet's own limit (root) about 114
  years for a 6-digit PIN.
- **Info only:** manufacturer, firmware and spec version; the wrong PINs counted now (warn when in lockout). The TPM does not report when it will next
  forgive a failure, only the interval, which runs while it is powered.
- **Commands: FAIL if any that Signet sends is missing.**

## Known limitations and open options

Each was checked against the code and tests.

- **A PIN change cannot cut off an attacker who still has TPM access.** It cuts off anyone holding old files and the
  old PIN: old copies of the state are refused (above). But the epoch is checked when the PIN object is loaded, not when
  it is used, and the TPM keeps a saved context (`ContextSave`) loadable until it restarts. So root or a `tss` member
  who loaded the PIN object before the change, and still reaches the TPM after it, signs with the old PIN until the
  next reboot (`TestAttackKeptLoaded`). Such an attacker could capture the new PIN anyway, and a reboot does not remove it either: only cleaning the machine
  does. Membership of `tss` counts as root for the TPM.
- **Anyone who can open the TPM can kill a user's lock**, by deleting E while the owner password is empty, as on most
  Linux machines, or by incrementing it. That loses the user's passkeys (a denial of service), never opens them. A
  udev rule that gives `/dev/tpmrm0` to the logged-in user (as linux-id's does) lets that user do it to every user. A
  machine whose owner password is set is not supported yet: Signet recreates the SRK and defines E with the empty owner
  authorization (see above for what supporting one would take).
- **The lockout can be reset when the lockout authorization is empty**, the usual case on Linux. A process that can open
  the TPM then calls `TPM2_DictionaryAttackLockReset` and guesses on, as fast as the chip: at about 0.12 s per check, a
  six-digit PIN in about a day and a half. `TestAttackLockoutReset` shows the reset and that a random lockout
  authorization stops it. With `signetd` as the only user of the TPM, only root can do this, so it matters for someone who
  boots their own system from a USB stick (full-disk encryption helps). Signet does not set the lockout password: it is a
  permanent change to the TPM, other tools that reset the lockout then need it, and if it is lost only the firmware can
  clear the TPM, which loses every passkey. A root-only command that sets a random one and prints it once is an open
  option. `signet tpm` checks it (see [Hardening the TPM](#hardening-the-tpm)).
- **One user can lock the TPM for everyone.** The first 8 wrong PINs reach the TPM. On a TPM that allows fewer tries
  (the software TPM allows 3; hardware TPMs differ), or one partly used up, one user can lock it. It lifts by itself after
  the TPM's recovery time. Anything else that uses TPM PINs on the machine is locked too.
- **No queue, no `Busy`.** Calls are serialized by a mutex and are short, so a second call waits. What is not
  serialized is dialogs: two tabs start two hosts and can show two dialogs at once.
- **Cancel after the PIN was entered does not stop the call.** The service finishes (about 0.3 s). A registration is then
  stored although the site never receives it, and a resident credential replaces the older one for the same site and
  user ID, so the working passkey of that account can be lost. Cancel during the dialog sends nothing to the service.
  Checking that the caller is still connected before storing would narrow the window, not close it.
- **PIN phishing.** The dialog program is the first pinentry on `PATH`; `SIGNET_PINENTRY` works only in test builds
  (`-tags signettest`). A fake dialog by malware of the same user (a changed `PATH`, a rewritten native-messaging
  manifest) receives the PIN, and a stolen PIN signs from this machine. pinentry itself stays dumpable (it calls `mlock`,
  not `PR_SET_DUMPABLE`), so with `ptrace_scope` 0, or from the browser that started it, its memory can be read. A PIN
  typed into a desktop session is only as safe as the session: Linux has no trusted input path for it.
- **Unwanted dialogs.** Any program of the user can start `signet-host` with any origin; a dialog naming that site
  appears (`TestAttackRunsNativeHost`). If the user types the PIN, the program gets one sign-in.
- **Account names are readable without a PIN** by the user's own programs (`FindCredentials`, `ListCredentials`).
  Requiring the PIN first would hide them, but a site with several accounts then needs the PIN before the choice.
- **The lock is read twice during registration** (once for the check, once for the new key). Only someone who can
  write the state folder (root) could swap it in between, and the new key would then be bound to their PIN object.
- **Dialog text.** Site and account names are stripped of control and direction-changing characters and cut at 64
  characters, keeping the start. A long host name hides its registrable domain.
- **Chromium certificate check** probes a second connection (above).
- **Memory.** Go cannot wipe strings. Mitigations: `PR_SET_DUMPABLE=0` (in `signetd`, `signet`, `signet-host`), no swap, no
  core dumps, exit when idle. Root can read everything.
- **Deleting** a passkey (`DeleteCredential`, `signet passkey delete`) takes the PIN, so a program running as the user cannot
  quietly delete passkeys. It removes the local copy only: sites are not told (no Signal API).
- **Recovery.** Losing the TPM, or forgetting the PIN, loses every passkey. Root runs `sudo signet user reset USER`, which
  deletes the user's epoch counter and folder; removing the folder by hand would leave the counter on the TPM. Each site
  needs a second way to sign in.
- **Coverage.** No iframes, no entries in the browser's own autofill list (a toolbar button instead), no fingerprint (a face only through
  Howdy, see [Convenience](#convenience-a-face-instead-of-the-pin)), no `hmac-secret` or PRF, ES256 only, no attestation.
- **Not tied to the boot state.** Keys could be bound to PCR values so they stop working if startup was tampered with.
  Not built.

## Comparison with other approaches

linux-id is compared at fixed commits of `main` and of two pull requests (#41, user confirmation through PolicyKit; #44,
a PIN sealed in the TPM); they may have changed since. "Software-key authenticator" means any platform authenticator
that keeps the private key in a file, keyring or password manager.

| | Signet | [linux-id](https://github.com/matejsmycka/linux-id) | [credentialsd](https://github.com/linux-credentials/credentialsd) | Software-key authenticator |
| --- | --- | --- | --- | --- |
| What it is | Platform authenticator service plus extension | Virtual USB security key (`uhid`) backed by the TPM | Credential portal and gateway for external authenticators (USB, hybrid, NFC) | Extension or app holding keys |
| Browser sees | Built-in authenticator | External USB key | Whatever the device is; no platform authenticator yet | Built-in, or extension |
| Key location | TPM, wrapped, never leaves | TPM | On the device | Disk or memory; can be copied |
| Who enforces the PIN | The TPM, through the key policy | Software asks; in #44 the TPM checks the PIN but the key is not tied to it | The device (CTAP2 PIN) | Software |
| Key tied to the PIN | Yes: `PolicySecret` on the PIN object | No: a process that opens the TPM signs with the user-verified flag set | n/a | No |
| Key tied to the site | Yes, in the TPM policy | Browser checks; key not tied | n/a | By software |
| PIN guessing limit | TPM lockout plus 8 per user | TPM lockout (#44); polkit in #41 | Device | Whatever software does |
| Verification cache | None | 5 s: any site on `main` and #41, same site in #44 | CTAP2 token, by design | Varies |
| Program of the user opens the TPM | Cannot: only `signetd` | Can: its installer grants the logged-in user TPM access | n/a | n/a |
| Origin and RP ID checks | Own host and extension | Browser | Gateway (public suffix list) | Extension |
| Fits upstream desktop plans | Backend for credentialsd planned | No | Is the plan | No |

Findings behind the table: in every linux-id variant compared, any process that can open the TPM and read the files signs
whatever it wants with the user-verified flag, without a prompt, because the key and the verification are not
connected. In #44 the PIN is `SHA-256(PIN)[:16]` as the auth value and hits the same go-tpm zero-byte problem described
above, so about 5.7% of six-digit PINs can be set and then never verify.

Signet is a poor fit where a hardware key is wanted (a TPM key cannot move between machines), where cross-device sync is
wanted (a software or cloud authenticator does that), or where a site requires attestation of a certified authenticator.
