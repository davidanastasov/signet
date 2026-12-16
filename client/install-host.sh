#!/bin/sh
# Tell the browsers of the current user where the native host is.
# Usage: install-host.sh /path/to/signet-host
set -eu
host=$(readlink -f "${1:?path to signet-host}")
[ -x "$host" ] || { echo "$host is not executable" >&2; exit 1; }
name=com.davidanastasov.signet
manifest() { # file, key, value
	mkdir -p "$(dirname "$1")"
	printf '{"name": "%s", "description": "Signet passkeys", "path": "%s", "type": "stdio", "%s": ["%s"]}\n' \
		"$name" "$host" "$2" "$3" >"$1"
	echo "wrote $1"
}
for d in BraveSoftware/Brave-Browser chromium google-chrome; do
	manifest "$HOME/.config/$d/NativeMessagingHosts/$name.json" allowed_origins "chrome-extension://eiebohocjemhlnklhcnbgajompkaopdb/"
done
manifest "$HOME/.mozilla/native-messaging-hosts/$name.json" allowed_extensions "signet@davidanastasov.com"
# Remove the manifests of the old name (tpm-passkey).
old=io.github.davidanastasov.tpm_passkey
for f in "$HOME"/.config/BraveSoftware/Brave-Browser/NativeMessagingHosts/$old.json \
	"$HOME/.config/chromium/NativeMessagingHosts/$old.json" \
	"$HOME/.config/google-chrome/NativeMessagingHosts/$old.json" \
	"$HOME/.mozilla/native-messaging-hosts/$old.json"; do
	[ -e "$f" ] && rm -f "$f" && echo "removed $f"
done
exit 0
