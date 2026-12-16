#!/bin/sh
# Install the system service. Run as root, after make build:
#   sudo scripts/install-system.sh
set -eu
cd "$(dirname "$0")/.."
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
for p in tpm-passkeyd tpm-passkey tpm-passkey-host; do
	[ -x "bin/$p" ] || { echo "bin/$p is missing: run make build first" >&2; exit 1; }
done
name=io.github.davidanastasov.TpmPasskey1

install -m755 bin/tpm-passkeyd bin/tpm-passkey bin/tpm-passkey-host /usr/local/bin/
install -Dm644 dist/sysusers.d/tpm-passkey.conf /etc/sysusers.d/tpm-passkey.conf
install -Dm644 dist/tpm-passkeyd.service /etc/systemd/system/tpm-passkeyd.service
install -Dm644 "dist/dbus/$name.conf" "/etc/dbus-1/system.d/$name.conf"
install -Dm644 "dist/dbus/$name.service" "/usr/share/dbus-1/system-services/$name.service"
systemd-sysusers /etc/sysusers.d/tpm-passkey.conf
systemctl daemon-reload
busctl call org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus ReloadConfig
# A running old version keeps serving until it exits; stop it now.
systemctl stop tpm-passkeyd.service 2>/dev/null || true
echo "installed"

