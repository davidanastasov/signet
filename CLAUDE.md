# Signet

TPM-backed passkey platform authenticator for Linux. Start with docs/overview.md; the decisions and their reasons
are in docs/design.md, the browser path and the credentialsd plan in docs/integrations.md.

## Rules

- Automated tests never touch the real TPM: use `authenticator/internal/tpmtest` (and the fakes in `client/internal/fakes`). Runs on a real TPM are started by a person, never by an agent.
- Never `tpm2_clear`, never write persistent handles on the real TPM. NV writes on the real TPM only for Signet's epoch
  counters, one per user (handles 0x01A00000–0x01A0FFFF, plan 1 in the thesis repo: `plans/01-epoch-lock.md`), made by the service; never touch other NV indices.
- linux-id and credentialsd are references: read and cite, do not copy their code.
- Every change ends with passing `make test` and `make lint`. A change to the design or the D-Bus interface updates `docs/`.

## Layout

- `dbusapi/`: the D-Bus contract (names, interface XML, PIN pipe, client, test bus). Its own module.
- `authenticator/`: the system service `signetd` (TPM, store, PIN, WebAuthn), the face check `signet-verify` and their packaging. Its own module.
- `client/`: the user-session programs (CLI, native host, pinentry dialogs) and the browser extension. Its own module; never imports the authenticator.
- `test/browser/`: whole-system tests in headless browsers.
- `docs/`: overview, design, integrations.

## Commands

At the root, `make test`, `make lint`, `make build` run every module; `make -C <module> <target>` runs one.
`make -C authenticator swtpm` and `make -C authenticator run` (software TPM, private bus), `make install`
(service and programs, needs sudo), `make -C client install-host` (browser manifests for this user),
`make browser-test`. `TPM_PATH` is `/dev/tpmrm0`, `unix:<socket>` or `tcp:<host:port>`; unset, the daemon uses
the machine's only TPM. `DBUS_SYSTEM_BUS_ADDRESS` points the programs at a test bus.

## Design in one paragraph

Each passkey is a P-256 key wrapped by the TPM. Its policy is
`PolicySecret(PIN object, policyRef = SHA-256(rpID))`, so the TPM itself refuses to
sign without the PIN or for another site. The PIN object is dictionary-attack
protected and lives under a parent usable only while the user's NV epoch counter
has one value; a PIN change moves it to a new parent and increments the counter,
so old copies of the lock die (the epoch lock). No verification cache: one PIN entry, one signature. Convenience mode (off by default)
adds a second object that signs, after a Howdy face check, for passkeys made for it. The service runs as
its own system user on the system bus; the native host and the CLI show the PIN
dialog and pass the PIN through a pipe (docs/design.md).
