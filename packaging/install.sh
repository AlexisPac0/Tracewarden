#!/bin/sh
# Installs Tracewarden from a release build, or removes it. See docs/INSTALL.md.
#
#   sudo packaging/install.sh            install, or update
#   sudo packaging/install.sh --remove   remove; keeps the configuration, the rules and the journal
#
# With DESTDIR=/some/folder, only copies the files there, for a package: root is not needed.
set -eu

cd "$(dirname "$0")/.."
dest=${DESTDIR:-}
built=${BUILD_DIR:-target/release}
libexec=$dest/usr/libexec/tracewarden
units=$dest/usr/lib/systemd/system
user_units=$dest/usr/lib/systemd/user
sysusers=$dest/usr/lib/sysusers.d
rules=$dest/etc/tracewarden/rules

fail() {
    echo "install.sh: $*" >&2
    exit 1
}

[ -n "$dest" ] || [ "$(id -u)" = 0 ] || fail "run it as root: sudo packaging/install.sh"

if [ "${1:-}" = --remove ]; then
    [ -n "$dest" ] || systemctl disable --now tw-sensor.service tw-core.service || true
    rm -f "$libexec/tw-core" "$libexec/tw-sensor" "$dest/usr/bin/tracewarden" \
        "$units/tw-core.service" "$units/tw-sensor.service" \
        "$user_units/tracewarden-notify.service" "$sysusers/tracewarden.conf"
    rmdir "$libexec" 2>/dev/null || true
    [ -n "$dest" ] || systemctl daemon-reload
    echo "Removed. Kept: /etc/tracewarden, /var/lib/tracewarden, /var/lib/tracewarden-sensor,"
    echo "and the user tracewarden."
    exit 0
fi
[ $# = 0 ] || fail "unknown argument: $1"

for program in tw-core tw-sensor tracewarden; do
    [ -x "$built/$program" ] || fail "$built/$program is missing: run cargo build --release first"
done

install -d -m 755 "$libexec" "$dest/usr/bin" "$units" "$user_units" "$sysusers"
install -m 755 "$built/tw-core" "$built/tw-sensor" "$libexec/"
install -m 755 "$built/tracewarden" "$dest/usr/bin/"
install -m 644 packaging/systemd/tw-core.service packaging/systemd/tw-sensor.service "$units/"
install -m 644 packaging/systemd/tracewarden-notify.service "$user_units/"
install -m 644 packaging/systemd/tracewarden.sysusers "$sysusers/tracewarden.conf"

# The rules of this version. One that was changed by hand is kept beside, not lost; rules under
# other names are not touched. tw-core refuses rules that others than root can write.
install -d -m 755 "$dest/etc/tracewarden" "$rules"
for rule in rules/*/TW-*.toml; do
    target=$dest/etc/tracewarden/$rule
    install -d -m 755 "$(dirname "$target")"
    if [ -f "$target" ] && ! cmp -s "$rule" "$target"; then
        old=$dest/etc/tracewarden/rules.old
        install -d -m 755 "$old"
        cp "$target" "$old/"
        echo "$rule replaced; the previous one is in /etc/tracewarden/rules.old"
    fi
    install -m 644 "$rule" "$target"
done

if [ -n "$dest" ]; then
    exit 0
fi
systemd-sysusers "$sysusers/tracewarden.conf"
# On SELinux, give the new files the labels of their folders.
if command -v restorecon >/dev/null; then
    restorecon -R "$libexec" /usr/bin/tracewarden /etc/tracewarden
fi
systemctl daemon-reload
systemctl enable tw-core.service tw-sensor.service
systemctl restart tw-core.service tw-sensor.service
echo
echo "Installed and started. Now, for your own user:"
echo "  sudo usermod -aG tracewarden ${SUDO_USER:-YOU}      # then log out and in again"
echo "  tracewarden status"
echo "  systemctl --user enable --now tracewarden-notify"
echo "  sudo tracewarden audit"
