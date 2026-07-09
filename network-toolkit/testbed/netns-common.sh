#!/usr/bin/env bash

TESTBED=${TESTBED:-./testbed/netns-testbed.sh}
VERBOSE=${VERBOSE:-0}
TEST_OUTPUT=${TEST_OUTPUT:-}

usage() {
  cat >&2 <<EOF
usage: $0 [-v]

  -v    print each test command output
EOF
}

parse_common_flags() {
  local opt
  while getopts ":vh" opt; do
    case "$opt" in
      v)
        VERBOSE=1
        ;;
      h)
        usage
        exit 0
        ;;
      \?)
        usage
        exit 2
        ;;
    esac
  done
  shift $((OPTIND - 1))

  if (( $# != 0 )); then
    usage
    exit 2
  fi
}

fail() {
  echo "FAIL: $1" >&2
  if [[ -n "${TEST_OUTPUT:-}" ]]; then
    echo "--- output ---" >&2
    echo "$TEST_OUTPUT" >&2
  fi
  exit 1
}

require_root() {
  if [[ "$(id -u)" -ne 0 ]]; then
    fail "netns tests require root; run directly as root or inside a privileged container"
  fi
}

require_output() {
  local needle="$1"
  if [[ "$TEST_OUTPUT" != *"$needle"* ]]; then
    fail "missing expected output: $needle"
  fi
}

require_any_output() {
  local needle
  for needle in "$@"; do
    if [[ "$TEST_OUTPUT" == *"$needle"* ]]; then
      return
    fi
  done
  fail "missing all expected output variants: $*"
}

require_regex() {
  local pattern="$1"
  if ! grep -Eq "$pattern" <<<"$TEST_OUTPUT"; then
    fail "missing expected output regex: $pattern"
  fi
}

reject_output() {
  local needle="$1"
  if [[ "$TEST_OUTPUT" == *"$needle"* ]]; then
    fail "unexpected output: $needle"
  fi
}

reject_regex() {
  local pattern="$1"
  if grep -Eq "$pattern" <<<"$TEST_OUTPUT"; then
    fail "unexpected output regex: $pattern"
  fi
}

print_test_output() {
  if (( VERBOSE == 0 )); then
    return
  fi

  echo "--- output ---"
  echo "$TEST_OUTPUT"
}

reset_testbed() {
  bash "$TESTBED" reset >/dev/null
}

cleanup_testbed() {
  bash "$TESTBED" down >/dev/null 2>&1 || true
}

netns_test_setup() {
  require_root
  ./build
  go test ./...
  trap cleanup_testbed EXIT
}
