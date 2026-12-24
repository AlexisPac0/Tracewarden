#!/bin/sh
# Makes the RPM of what is compiled: `cargo build --release` first, and `npm --prefix app run app` for the application.
# They are left in target/rpm. No need to be root.
#
#   packaging/rpm/build.sh             a build of this commit: newer than those before it, older than the next version
#   packaging/rpm/build.sh 0.1.0       that version
set -eu

cd "$(dirname "$0")/../.."
if [ $# -gt 0 ]; then
    version=$1
else
    version="0.1.0~git$(git rev-list --count HEAD).$(git rev-parse --short HEAD)"
fi
out=$PWD/target/rpm
app=${APP_BUILD_DIR:-app/src-tauri/target/release}/tracewarden-app
set --
[ ! -x "$app" ] || set -- --define "with_app 1"
rm -rf "$out"
rpmbuild -bb --define "_topdir $out/work" --define "_rpmdir $out" --define "source_dir $PWD" --define "version_ $version" "$@" \
    packaging/rpm/tracewarden.spec
rm -rf "$out/work"
find "$out" -name '*.rpm'
