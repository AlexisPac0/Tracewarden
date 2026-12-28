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
app=${APP_BUILD_DIR:-app/src-tauri/target/release}/tracewarden-app
libexec=$dest/usr/libexec/tracewarden
units=$dest/usr/lib/systemd/system
user_units=$dest/usr/lib/systemd/user
sysusers=$dest/usr/lib/sysusers.d
rules=$dest/etc/tracewarden/rules
entries=$dest/usr/share/applications
icons=$dest/usr/share/icons/hicolor/scalable/apps
policies=$dest/usr/share/polkit-1/actions
policy=io.github.alexispac0.tracewarden.policy

fail() {
    echo "install.sh: $*" >&2
    exit 1
}

[ -n "$dest" ] || [ "$(id -u)" = 0 ] || fail "run it as root: sudo packaging/install.sh"

if [ "${1:-}" = --remove ]; then
    [ -n "$dest" ] || systemctl disable --now tw-act.service tw-sensor.service tw-core.service || true
    # Nobody is left offline by a program that is gone.
    [ -n "$dest" ] || nft delete table inet tracewarden_cut 2>/dev/null || true
    rm -f "$libexec/tw-core" "$libexec/tw-sensor" "$libexec/tw-act" "$dest/usr/bin/tracewarden" \
        "$units/tw-core.service" "$units/tw-sensor.service" "$units/tw-act.service" \
        "$user_units/tracewarden-notify.service" "$sysusers/tracewarden.conf" \
        "$dest/usr/bin/tracewarden-app" "$entries/tracewarden-app.desktop" "$icons/tracewarden.svg" "$policies/$policy"
    rmdir "$libexec" 2>/dev/null || true
    [ -n "$dest" ] || systemctl daemon-reload
    echo "Removed. Kept: /etc/tracewarden, /var/lib/tracewarden, /var/lib/tracewarden-sensor,"
    echo "and the user tracewarden."
    exit 0
fi
[ $# = 0 ] || fail "unknown argument: $1"

for program in tw-core tw-sensor tw-act tracewarden; do
    [ -x "$built/$program" ] || fail "$built/$program is missing: run cargo build --release first"
done

install -d -m 755 "$libexec" "$dest/usr/bin" "$units" "$user_units" "$sysusers"
install -m 755 "$built/tw-core" "$built/tw-sensor" "$built/tw-act" "$libexec/"
install -m 755 "$built/tracewarden" "$dest/usr/bin/"
install -m 644 packaging/systemd/tw-core.service packaging/systemd/tw-sensor.service packaging/systemd/tw-act.service "$units/"
install -m 644 packaging/systemd/tracewarden-notify.service "$user_units/"
install -m 644 packaging/systemd/tracewarden.sysusers "$sysusers/tracewarden.conf"

# The application is built apart, and a server does without it.
if [ -x "$app" ]; then
    install -d -m 755 "$entries" "$icons" "$policies"
    install -m 755 "$app" "$dest/usr/bin/"
    install -m 644 packaging/desktop/tracewarden-app.desktop "$entries/"
    install -m 644 app/src-tauri/icons/icon.svg "$icons/tracewarden.svg"
    install -m 644 "packaging/polkit/$policy" "$policies/"
elif [ -e "$dest/usr/bin/tracewarden-app" ]; then
    echo "The application was not built this time: the one installed before is kept."
fi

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
    [ ! -e /usr/bin/tracewarden-app ] || restorecon /usr/bin/tracewarden-app
fi
systemctl daemon-reload
systemctl enable tw-core.service tw-sensor.service tw-act.service
systemctl restart tw-core.service tw-sensor.service tw-act.service
echo
echo "Installed and started. Now, for your own user:"
echo "  sudo usermod -aG tracewarden ${SUDO_USER:-YOU}      # then log out and in again"
echo "  tracewarden status"
echo "  systemctl --user enable --now tracewarden-notify"
echo "  sudo tracewarden audit"
[ ! -e /usr/bin/tracewarden-app ] || echo "  tracewarden-app                                # or Tracewarden, among your applications"
