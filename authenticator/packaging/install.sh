#!/bin/sh
# Install the system service. Run as root, after make build:
#   sudo packaging/install.sh
set -eu
cd "$(dirname "$0")/.."
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
for p in signetd signet-verify; do
  [ -x "build/$p" ] || { echo "build/$p is missing: run make build first" >&2; exit 1; }
done
name=com.davidanastasov.Signet1

install -m755 build/signetd build/signet-verify /usr/local/bin/
install -Dm644 packaging/sysusers.d/signet.conf /etc/sysusers.d/signet.conf
install -Dm644 -t /etc/systemd/system packaging/signetd.service packaging/signet-verify.socket packaging/signet-verify@.service
# The administrator may have chosen other methods: keep an existing file.
[ -e /etc/pam.d/signet ] || install -Dm644 packaging/pam.d/signet /etc/pam.d/signet
install -Dm644 "packaging/dbus/$name.conf" "/etc/dbus-1/system.d/$name.conf"
install -Dm644 "packaging/dbus/$name.service" "/usr/share/dbus-1/system-services/$name.service"
systemd-sysusers /etc/sysusers.d/signet.conf

systemctl daemon-reload
busctl call org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus ReloadConfig
# A running old version keeps serving until it exits; stop it now.
systemctl stop signetd.service signet-verify.socket 2>/dev/null || true
echo "installed"
