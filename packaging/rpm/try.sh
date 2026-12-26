#!/bin/sh
# Installs the RPM on a machine that is thrown away, does what an intruder would, changes a rule, updates and removes. For the CI.
#
#   try.sh OLD.rpm NEW.rpm      as root, with systemd running
set -eu

[ -n "${THROWN_AWAY:-}" ] || { echo "only for a machine that is thrown away" >&2; exit 1; }
old=$1
new=$2
services="tw-core tw-sensor tw-act"

fail() {
    echo "FAILED: $*" >&2
    tracewarden status || true
    journalctl --no-pager -n 60 -u tw-core -u tw-sensor -u tw-act || true
    exit 1
}
running() {
    for service in $services; do
        systemctl is-active --quiet "$service" || fail "$service does not run"
    done
}
# Waits for a text in the status.
said() {
    for _ in $(seq 20); do
        tracewarden status 2>/dev/null | grep -q "$1" && return
        sleep 1
    done
    fail "the status does not say: $1"
}

# What install.sh would have left, with a rule changed by hand.
install -d /etc/tracewarden/rules/devices
echo "# from install.sh" | tee /usr/bin/tracewarden >/etc/tracewarden/rules/devices/TW-PHY-001.toml

# From an address, as whoever takes it from the page of a version.
python3 -m http.server --bind 127.0.0.1 --directory "$(dirname "$old")" 8000 >/dev/null 2>&1 &
page=$!
sleep 2
dnf install -y "http://127.0.0.1:8000/$(basename "$old")"
kill $page
running
grep -q "# from install.sh" /etc/tracewarden/rules.old/TW-PHY-001.toml || fail "the rule from before the package is lost"
said "connected"
said "0 refused"
getent passwd tracewarden >/dev/null || fail "no user tracewarden"

# A program in /tmp that waits for connections: what a backdoor looks like.
sleep 5
cp "$(readlink -f "$(command -v python3)")" /tmp/tw-door
/tmp/tw-door -c 'import socket, time
door = socket.create_server(("0.0.0.0", 4444))
time.sleep(600)' &
said "TW-NET-017 ([^)]*): [1-9]"
# A shell that opens a connection, then an honest program where none should be.
bash -c 'exec 3<>/dev/tcp/example.com/80'
said "TW-NET-004 ([^)]*): [1-9]"
mkdir -p /root/.cache
cp /usr/bin/curl /root/.cache/lab-curl
/root/.cache/lab-curl -sI https://example.com >/dev/null
said "TW-NET-018 ([^)]*): [1-9]"

# An update starts again. A rule that was changed by hand stays as it is if the new version has the same as the old one; otherwise it is kept beside.
rule=/etc/tracewarden/rules/network/TW-NET-002.toml
same=/etc/tracewarden/rules/network/TW-NET-017.toml
echo "# mine" | tee -a "$rule" >>"$same"
before=$(systemctl show -p MainPID --value tw-core)
dnf upgrade -y "$new"
sleep 3
running
said "0 refused"
[ "$(systemctl show -p MainPID --value tw-core)" != "$before" ] || fail "the old tw-core still runs"
grep -q "# mine" /etc/tracewarden/rules.old/TW-NET-002.toml || fail "the changed rule is lost"
! grep -q "# mine\|# older" "$rule" || fail "the rule is not the new one"
grep -q "# mine" "$same" || fail "a rule that did not change was replaced"
[ "tracewarden $(rpm -q --qf '%{VERSION}' tracewarden | tr '~' -)" = "$(tracewarden --version)" ] || fail "the program does not have the version of the package"
grep -q "Permission is hereby granted" /usr/share/licenses/tracewarden/THIRD-PARTY-LICENSES.txt || fail "the licenses of the libraries are not there"

dnf remove -y tracewarden
for service in $services; do
    ! systemctl is-active --quiet "$service" || fail "$service still runs"
done
[ ! -e /usr/bin/tracewarden ] || fail "the program is still there"
ls /var/lib/tracewarden/journal/* >/dev/null || fail "the journal is gone"
echo "All is well."
