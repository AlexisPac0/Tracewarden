#!/bin/sh
# Makes the RPM of what is compiled: `cargo build --release` first, and `npm --prefix app run app` for the application.
# They are left in target/rpm. No need to be root.
#
#   packaging/rpm/build.sh             the version that TRACEWARDEN_VERSION says, or a build of this commit: see packaging/version.sh
#   packaging/rpm/build.sh 0.0.1       that version
set -eu

cd "$(dirname "$0")/../.."
version=${1:-${TRACEWARDEN_VERSION:-$(packaging/version.sh)}}
# What comes after `~` is older than the version before it.
version=$(echo "$version" | tr - '~')
out=$PWD/target/rpm
app=${APP_BUILD_DIR:-app/src-tauri/target/release}/tracewarden-app
set --
[ ! -x "$app" ] || set -- --define "with_app 1"
rm -rf "$out"
rpmbuild -bb --define "_topdir $out/work" --define "_rpmdir $out" --define "source_dir $PWD" --define "version_ $version" "$@" \
    packaging/rpm/tracewarden.spec
rm -rf "$out/work"
find "$out" -name '*.rpm'
