#!/usr/bin/env bash
# Checks commit subjects: Conventional Commits, at most 72 characters. The one place that
# defines the format: CI, the PR title check and the commit-msg hook all call this script.
#
# Usage:
#   scripts/check-commits.sh <base-sha> <head-sha>
#       Checks every commit in base..head, and that no message carries an AI attribution line.
#   scripts/check-commits.sh --subject <text>
#       Checks one subject line, such as a pull request title.
#
# A subject is only ever compared and printed, never evaluated.
set -euo pipefail

subject_pattern='^(feat|fix|perf|refactor|docs|test|build|ci|chore|revert)(\([a-z0-9-]+\))?!?: [^ ].*$'
forbidden_pattern='^(co-authored-by:.*(claude|anthropic)|claude-session:)|generated with \[claude code\]'
max_length=72

# Prints an error, as a GitHub annotation when running in Actions.
error() {
  if [ -n "${GITHUB_ACTIONS:-}" ]; then
    echo "::error::$1"
  else
    echo "error: $1" >&2
  fi
}

# Checks one subject; $2 says where it comes from, for the messages.
check_subject() {
  local subject="$1" label="$2" ok=0
  if ! grep -Eq "$subject_pattern" <<<"$subject"; then
    error "$label is not a Conventional Commit, e.g. 'feat(core): add the status API': \"$subject\""
    ok=1
  fi
  if [ "${#subject}" -gt "$max_length" ]; then
    error "$label is ${#subject} characters long, the limit is $max_length"
    ok=1
  fi
  return "$ok"
}

usage() {
  echo "usage: $0 <base-sha> <head-sha> | --subject <text>" >&2
  exit 2
}

if [ "${1:-}" = "--subject" ]; then
  [ "$#" -eq 2 ] || usage
  check_subject "$2" "the subject"
  exit
fi
[ "$#" -eq 2 ] || usage

base="$1"
head="$2"

# Listed first, outside the loop: an unknown revision must fail the check, not leave it with
# nothing to check.
commits="$(git rev-list --no-merges "${base}..${head}")"

status=0
while read -r sha; do
  [ -z "$sha" ] && continue
  subject="$(git log -1 --format=%s "$sha")"
  check_subject "$subject" "${sha:0:8}: the subject" || status=1
  if git log -1 --format=%B "$sha" | grep -Eiq "$forbidden_pattern"; then
    error "${sha:0:8}: commit message contains an AI attribution line"
    status=1
  fi
done <<<"$commits"

if [ "$status" -eq 0 ]; then
  echo "All commit messages are valid."
fi
exit "$status"
