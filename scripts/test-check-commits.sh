#!/usr/bin/env bash
# Self-test of check-commits.sh --subject: titles that must pass, titles that must fail, and
# hostile titles that must be treated as text, never run.
# Usage: scripts/test-check-commits.sh
set -euo pipefail

check="$(cd "$(dirname "$0")" && pwd)/check-commits.sh"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
failures=0

expect() {
  local want="$1" subject="$2"
  if "$check" --subject "$subject" >/dev/null 2>&1; then got=pass; else got=fail; fi
  if [ "$got" != "$want" ]; then
    echo "FAIL: expected $want, got $got: \"$subject\""
    failures=$((failures + 1))
  fi
}

seventy_two="feat(core): $(printf 'x%.0s' $(seq 60))"
[ "${#seventy_two}" -eq 72 ] || { echo "bad fixture: ${#seventy_two} characters"; exit 1; }

expect pass "feat(core): add the sensor socket"
expect pass "ci: check that pull request titles follow conventional commits"
expect pass "feat!: drop schema version 0"
expect pass "fix(schema)!: refuse empty frames"
expect pass "$seventy_two"

expect fail "${seventy_two}x"
expect fail "Feat/tw self 001 sensor socket"
expect fail "Feat/tw self 001 sensor socket (#8)"
expect fail "feat: "
expect fail "feat:no space"
expect fail "feat(Core): uppercase scope"
expect fail "feature: unknown type"
expect fail ""

# Hostile titles: command substitution, backticks and variables must stay text. Run from the
# scratch directory, so anything executed would leave a file there.
cd "$work"
expect pass 'feat: $(touch pwned) `touch pwned2` ${HOME}'
expect fail '$(touch pwned3)'
cd - >/dev/null
if compgen -G "$work/pwned*" >/dev/null; then
  echo "FAIL: a title was executed"
  failures=$((failures + 1))
fi

# Usage errors are refused, not mistaken for a valid title.
if "$check" --subject >/dev/null 2>&1; then
  echo "FAIL: --subject without a value was accepted"
  failures=$((failures + 1))
fi

# The range mode must fail on a revision that does not exist, not report success.
if "$check" 0000000000000000000000000000000000000000 HEAD >/dev/null 2>&1; then
  echo "FAIL: an unknown base revision was accepted"
  failures=$((failures + 1))
fi

if [ "$failures" -ne 0 ]; then
  echo "$failures check(s) failed."
  exit 1
fi
echo "check-commits.sh self-test passed."
