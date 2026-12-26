#!/bin/sh
# Says the version of what is built here, for the programs and their packages: the one of Cargo.toml is the next to be released.
#
#   packaging/version.sh               0.1.0-git234.9ba5465, a build of this commit: older than 0.1.0, newer than the commits before it
#   packaging/version.sh --release     0.1.0
set -eu

cd "$(dirname "$0")/.."
version=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml)
[ "${1:-}" = --release ] || version="$version-git$(git rev-list --count HEAD).$(git rev-parse --short=7 HEAD)"
echo "$version"
