# Signet

A passkey platform authenticator for Linux, backed by the TPM. Websites see it as the built-in authenticator, like
Windows Hello or Touch ID. Each passkey is a key wrapped by the TPM, which refuses to sign without your PIN or for
another site. A system service (`signetd`) holds the keys. A browser extension with a native messaging host
(`signet-host`) connects Chromium-based browsers and Firefox to it, and a CLI (`signet`) manages the PIN and passkeys.

## Install

Requirements:

- Linux with a TPM 2.0, systemd and D-Bus. The service finds the TPM by itself; on a machine with several, set
  `TPM_PATH` (see [the overview](docs/overview.md#build-test-install)).
- Go 1.27 or newer, a C compiler and the PAM headers (`pam` on Arch, `libpam0g-dev` on Debian and Ubuntu).
- A graphical pinentry (`pinentry-gnome3`, `pinentry-qt` or `pinentry-gtk`).

```sh
make build
make install                    # the service and both programs; asks for sudo
make -C client install-host     # tells your browsers where the native host is
signet pin set
```

Then load the extension:

- **Chromium, Brave, Chrome:** open `chrome://extensions`, turn on developer mode, then use "Load unpacked" on
  `client/build/webext/chromium`.
- **Firefox:** open `about:debugging`, choose "This Firefox", then "Load Temporary Add-on" and select
  `client/build/webext/firefox/manifest.json`. A temporary add-on lasts until Firefox restarts.
  Some distribution builds also allow a [permanent install](#permanent-install-in-firefox).

`signet status` shows your PIN, your passkey count and the TPM's state at a glance; `signet passkey list` lists your passkeys.

Anyone who can open the TPM device directly gets around the service's checks. For the protection to hold, the
logged-in user must not have that access: see [Machine setup](docs/overview.md#machine-setup). Run `signet tpm` to check
the TPM itself: without a lockout password, root can guess PINs without limit.

### Permanent install in Firefox

A temporary add-on is gone after a restart, and release builds of Firefox refuse unsigned extensions. Some
distribution builds accept them from system folders: those compiled with `--with-unsigned-addon-scopes=app,system`
and `--allow-addon-sideload`, such as CachyOS's Firefox 162. There, from the repository root:

```sh
make -C client build
cd client/build/webext/firefox
bsdtar --format zip -cf ../../signet.xpi *
sudo install -Dm644 ../../signet.xpi \
  "/usr/share/mozilla/extensions/{ec8030f7-c20a-464f-9b0e-13a3a9e97384}/signet@davidanastasov.com.xpi"
```

The folder is Firefox's application ID and the file name is the extension's ID; both must stay as they are. Restart
Firefox and enable Signet in `about:addons`, since extensions installed this way start disabled. To update, run the
same commands and restart; to uninstall, delete the `.xpi`.

## Programs

| Program       | What it is                                                                                              | Who starts it                                |
| ------------- | ------------------------------------------------------------------------------------------------------- | -------------------------------------------- |
| `signetd`     | The system service: holds the keys, talks to the TPM                                                    | D-Bus, on the first call; it exits when idle |
| `signet-verify` | Checks your face with Howdy when convenience is on                                                         | `signetd`, through systemd                   |
| `signet-host` | The native messaging host: carries requests between the extension and the service, shows the PIN dialog | The browser                                  |
| `signet`      | The command line tool                                                                                   | You                                          |

`signet` commands. All of them run as your own user except `user unblock` and `user reset`:

| Command                                                   | What it does                                                                                                                                  | Needs |
| --------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------- | ----- |
| `signet status`                                           | Shows your PIN (set, blocked, wrong PINs left), how many passkeys you have, and whether the TPM is set up safely                              | user  |
| `signet pin set`                                          | Sets your PIN (once, before the first passkey)                                                                                                | user  |
| `signet pin change`                                       | Changes your PIN; your passkeys keep working, and an old copy of the files with the old PIN no longer does                                    | user  |
| `signet convenience on` or `off`                          | Lets your face replace the PIN for passkeys made as "PIN or face" (needs [Howdy](https://github.com/boltgolt/howdy)). Off by default; [what it costs](docs/design.md#convenience-a-face-instead-of-the-pin) | user  |
| `signet passkey list`                                     | Lists your passkeys: date, site, account, method, credential ID                                                                                       | user  |
| `signet passkey create <site> <account> [--discoverable] [--convenience]` | Creates a passkey by hand, for testing                                                                                                        | user  |
| `signet passkey sign <site> [<id>]`                       | Signs in by hand and checks the signature                                                                                                     | user  |
| `signet passkey delete <id>`                              | Deletes one of your passkeys (`<id>` from `signet passkey list`); asks for the PIN. The site keeps its copy of the public key                 | user  |
| `sudo signet user unblock <user>`                         | Allows PIN entry again for the user (a name or user ID) after 8 wrong PINs in a row                                                           | root  |
| `sudo signet user reset <user>`                           | Deletes the user's PIN and every passkey, after a forgotten PIN. Asks for confirmation                                                        | root  |
| `signet tpm`                                              | Checks how the TPM is set up (lockout and owner passwords, lockout settings) and prints a fix for each problem; exits with 1 if a check fails | user  |

Each user has their own PIN and passkeys; one user cannot see or use another's. Of the make targets, `make install`
asks for sudo, and `make build` and `make -C client install-host` run as your user.

## More

- [docs/overview.md](docs/overview.md): the pieces, how a login works, the repository layout, all make targets.
- [docs/design.md](docs/design.md): the design decisions and their reasons, limitations, comparison with other approaches.
- [docs/integrations.md](docs/integrations.md): the browser path, the D-Bus interface, the credentialsd plan.
