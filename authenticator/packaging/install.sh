#!/bin/sh
# Install the system service. Run as root, after make build:
#   sudo packaging/install.sh
set -eu
cd "$(dirname "$0")/.."
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
[ -x build/signetd ] || { echo "build/signetd is missing: run make build first" >&2; exit 1; }
name=com.davidanastasov.Signet1

# An install from before the rename (tpm-passkey) must not keep running.
systemctl stop tpm-passkeyd.service 2>/dev/null || true

install -m755 build/signetd /usr/local/bin/
install -Dm644 packaging/sysusers.d/signet.conf /etc/sysusers.d/signet.conf
install -Dm644 packaging/signetd.service /etc/systemd/system/signetd.service
install -Dm644 "packaging/dbus/$name.conf" "/etc/dbus-1/system.d/$name.conf"
install -Dm644 "packaging/dbus/$name.service" "/usr/share/dbus-1/system-services/$name.service"
systemd-sysusers /etc/sysusers.d/signet.conf

# Keep the passkeys of an install from before the rename: the keys are bound to the TPM, not to the path.
if [ -d /var/lib/tpm-passkey ]; then
	if [ -e /var/lib/signet ]; then
		echo "both /var/lib/tpm-passkey and /var/lib/signet exist: left both alone, move by hand" >&2
	else
		mv /var/lib/tpm-passkey /var/lib/signet
		chown -R signet:signet /var/lib/signet
	fi
fi

# Old files (state folders are never deleted).
rm -f /etc/systemd/system/tpm-passkeyd.service /etc/dbus-1/system.d/io.github.davidanastasov.TpmPasskey1.conf /usr/share/dbus-1/system-services/io.github.davidanastasov.TpmPasskey1.service /etc/sysusers.d/tpm-passkey.conf /usr/local/bin/tpm-passkeyd

systemctl daemon-reload
busctl call org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus ReloadConfig
# A running old version keeps serving until it exits; stop it now.
systemctl stop signetd.service 2>/dev/null || true
echo "installed"
echo "the old tpm-passkey account, if any, can be removed with: userdel tpm-passkey (once Signet works)"
