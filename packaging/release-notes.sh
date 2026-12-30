#!/bin/sh
# Prints the notes of a version, for its page: what CHANGELOG.md says of it, then how to install and check it.
#
#   packaging/release-notes.sh 0.1.0
set -eu

cd "$(dirname "$0")/.."
version=$1
notes=$(awk -v title="## [$version]" '
    index($0, "## [") == 1 { ours = index($0, title) == 1; next }
    # The addresses at the end of the file.
    /^\[[^]]*\]: / { next }
    ours' CHANGELOG.md)
[ -n "$notes" ] || { echo "CHANGELOG.md says nothing of $version" >&2; exit 1; }
# A page of a version has no files beside it: its links go to those of this version.
printf '%s\n\n' "$notes" | sed "s#](docs/#](https://github.com/AlexisPac0/Tracewarden/blob/v$version/docs/#g"
sed "s/@VERSION@/$version/g" packaging/release-notes.md
