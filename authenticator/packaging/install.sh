#!/bin/sh
# Install the system service. Run as root, after make build:
#   sudo packaging/install.sh
set -eu
cd "$(dirname "$0")/.."
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
[ -x build/signetd ] || { echo "build/signetd is missing: run make build first" >&2; exit 1; }
name=com.davidanastasov.Signet1

install -m755 build/signetd /usr/local/bin/
install -Dm644 packaging/sysusers.d/signet.conf /etc/sysusers.d/signet.conf
install -Dm644 packaging/signetd.service /etc/systemd/system/signetd.service
install -Dm644 "packaging/dbus/$name.conf" "/etc/dbus-1/system.d/$name.conf"
install -Dm644 "packaging/dbus/$name.service" "/usr/share/dbus-1/system-services/$name.service"
systemd-sysusers /etc/sysusers.d/signet.conf

systemctl daemon-reload
busctl call org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus ReloadConfig
# A running old version keeps serving until it exits; stop it now.
systemctl stop signetd.service 2>/dev/null || true
echo "installed"
