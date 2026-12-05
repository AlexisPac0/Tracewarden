#!/usr/bin/env bash
# Checks every commit between two revisions:
#   - the subject follows Conventional Commits and fits in 72 characters;
#   - the message carries no AI attribution line.
# Usage: scripts/check-commits.sh <base-sha> <head-sha>
set -euo pipefail

base="$1"
head="$2"

subject_pattern='^(feat|fix|perf|refactor|docs|test|build|ci|chore|revert)(\([a-z0-9-]+\))?!?: [^ ].*$'
forbidden_pattern='^(co-authored-by:.*(claude|anthropic)|claude-session:)|generated with \[claude code\]'

status=0
while read -r sha; do
  [ -z "$sha" ] && continue
  subject="$(git log -1 --format=%s "$sha")"
  if ! grep -Eq "$subject_pattern" <<<"$subject"; then
    echo "::error::${sha:0:8}: subject is not a Conventional Commit: \"$subject\""
    status=1
  fi
  if [ "${#subject}" -gt 72 ]; then
    echo "::error::${sha:0:8}: subject is longer than 72 characters"
    status=1
  fi
  if git log -1 --format=%B "$sha" | grep -Eiq "$forbidden_pattern"; then
    echo "::error::${sha:0:8}: commit message contains an AI attribution line"
    status=1
  fi
done < <(git rev-list --no-merges "${base}..${head}")

if [ "$status" -eq 0 ]; then
  echo "All commit messages are valid."
fi
exit "$status"
