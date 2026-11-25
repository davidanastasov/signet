#!/bin/sh
# Tell the browsers of the current user where the native host is.
# Usage: scripts/install-host.sh /path/to/tpm-passkey-host
set -eu
host=$(readlink -f "${1:?path to tpm-passkey-host}")
[ -x "$host" ] || { echo "$host is not executable" >&2; exit 1; }
name=io.github.davidanastasov.tpm_passkey
manifest() { # file, key, value
	mkdir -p "$(dirname "$1")"
	printf '{"name": "%s", "description": "TPM passkeys", "path": "%s", "type": "stdio", "%s": ["%s"]}\n' \
		"$name" "$host" "$2" "$3" >"$1"
	echo "wrote $1"
}
for d in BraveSoftware/Brave-Browser chromium google-chrome; do
	manifest "$HOME/.config/$d/NativeMessagingHosts/$name.json" allowed_origins "chrome-extension://eiebohocjemhlnklhcnbgajompkaopdb/"
done
manifest "$HOME/.mozilla/native-messaging-hosts/$name.json" allowed_extensions "tpm-passkey@davidanastasov.github.io"
