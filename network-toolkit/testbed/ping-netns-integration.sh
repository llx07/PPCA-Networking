#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

TESTBED=./testbed/netns-testbed.sh
VERBOSE=0

usage() {
  cat >&2 <<EOF
usage: $0 [-v]

  -v    print each test command output
EOF
}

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
    fail "netns ping tests require root; run directly as root or inside a privileged container"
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

reject_output() {
  local needle="$1"
  if [[ "$TEST_OUTPUT" == *"$needle"* ]]; then
    fail "unexpected output: $needle"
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

run_ping() {
  local name="$1"
  shift

  echo "==> $name"
  set +e
  TEST_OUTPUT=$(bash "$TESTBED" exec-c ./bin/ping "$@" 2>&1)
  local rc=$?
  set -e

  if (( rc != 0 )); then
    fail "$name exited with status $rc"
  fi

  print_test_output
}

run_ping_failure() {
  local name="$1"
  shift

  echo "==> $name"
  set +e
  TEST_OUTPUT=$(bash "$TESTBED" exec-c ./bin/ping "$@" 2>&1)
  local rc=$?
  set -e

  if (( rc == 0 )); then
    fail "$name succeeded, want failure"
  fi

  print_test_output
}

run_normal_echo_reply() {
  reset_testbed
  run_ping "normal echo reply" -c 2 -i 0.01 -t 1 10.0.2.2
  require_output "icmp_seq=0"
  require_output "icmp_seq=1"
  require_output "2 packets transmitted, 2 packets received"
  reject_output "Request timeout"
  reject_output "error"
}

run_ping_parameter_successes() {
  reset_testbed

  run_ping "count and minimum valid interval" -c 3 -i 0.002 -t 1 10.0.2.2
  require_output "icmp_seq=0"
  require_output "icmp_seq=1"
  require_output "icmp_seq=2"
  require_output "3 packets transmitted, 3 packets received"
  reject_output "Request timeout"
  reject_output "error"

  run_ping "zero byte payload" -c 1 -s 0 -t 1 10.0.2.2
  require_output "PING 10.0.2.2 (10.0.2.2): 0 data bytes"
  require_output "8 bytes from 10.0.2.2: icmp_seq=0 ttl="
  require_output "1 packets transmitted, 1 packets received"
  reject_output "error"

  run_ping "larger packet size" -c 1 -s 128 -t 1 10.0.2.2
  require_output "PING 10.0.2.2 (10.0.2.2): 128 data bytes"
  require_output "136 bytes from 10.0.2.2: icmp_seq=0 ttl="
  require_output "1 packets transmitted, 1 packets received"
  reject_output "error"

  run_ping "explicit ttl reaches destination" -c 1 -m 3 -t 1 10.0.2.2
  require_output "icmp_seq=0"
  require_output "1 packets transmitted, 1 packets received"
  reject_output "Time to live exceeded"
  reject_output "error"

  run_ping "minimum valid timeout succeeds" -c 1 -t 0.05 10.0.2.2
  require_output "icmp_seq=0"
  require_output "1 packets transmitted, 1 packets received"
  reject_output "error"
}

run_ping_parameter_failures() {
  reset_testbed

  run_ping_failure "rejects missing host"
  require_output "usage:"

  run_ping_failure "rejects unknown flag" -z 10.0.2.2
  require_output "flag provided but not defined"

  run_ping_failure "rejects negative count" -c -1 10.0.2.2
  require_output "count must be non negative"

  run_ping_failure "rejects too small interval" -i 0.001 10.0.2.2
  require_output "bad timing interval"

  run_ping_failure "rejects negative packet size" -s -1 10.0.2.2
  require_output "packet size must be non negative"

  run_ping_failure "rejects too small timeout" -t 0.01 10.0.2.2
  require_output "bad timeout"

  run_ping_failure "rejects low ttl" -m 0 10.0.2.2
  require_output "ttl must be in range 1..255"

  run_ping_failure "rejects high ttl" -m 256 10.0.2.2
  require_output "ttl must be in range 1..255"
}

run_ttl_exceeded_at_r1() {
  reset_testbed
  run_ping "ttl exceeded at r1" -c 1 -m 1 -t 1 10.0.2.2
  require_output "bytes from 10.0.1.1: icmp_seq=0 Time to live exceeded"
  require_output "1 packets transmitted"
  reject_output "error"
}

run_ttl_exceeded_at_r2() {
  reset_testbed
  run_ping "ttl exceeded at r2" -c 1 -m 2 -t 1 10.0.2.2
  require_output "bytes from 10.0.12.2: icmp_seq=0 Time to live exceeded"
  require_output "1 packets transmitted"
  reject_output "error"
}

run_destination_net_unreachable() {
  reset_testbed
  run_ping "destination net unreachable" -c 1 -t 1 10.0.3.2
  require_output "bytes from 10.0.1.1: icmp_seq=0 Destination Network Unreachable"
  require_output "1 packets transmitted"
  reject_output "error"
}

run_destination_host_unreachable() {
  reset_testbed
  run_ping "destination host unreachable" -c 1 -t 8 10.0.2.99
  require_output "Destination Host Unreachable"
  require_output "1 packets transmitted"
  reject_output "error"
}

run_administratively_prohibited() {
  reset_testbed
  bash "$TESTBED" prohibit-on
  run_ping "administratively prohibited" -c 1 -t 1 10.0.4.2
  require_any_output "Destination Unreachable: code 13" "Communication administratively prohibited"
  require_output "1 packets transmitted"
  reject_output "error"
}

run_silent_timeout() {
  reset_testbed
  bash "$TESTBED" server-ignore-on
  run_ping "silent timeout" -c 2 -i 0.01 -t 0.2 10.0.2.2
  require_output "Request timeout for icmp_seq 0"
  require_output "Request timeout for icmp_seq 1"
  require_output "2 packets transmitted, 0 packets received, 100.0% packet loss"
  reject_output "error"
}

run_loss_duplicate_delay() {
  reset_testbed
  bash "$TESTBED" exec-r2 tc qdisc replace dev eth1 root netem \
    delay 80ms duplicate 100%

  run_ping "duplicate / delay" -c 5 -i 0.02 -t 1 10.0.2.2
  require_output "5 packets transmitted, 5 packets received"
  require_output "time="
  reject_output "Request timeout"
  reject_output "error"

  local seq count
  for seq in 0 1 2 3 4; do
    count=$(grep -c "icmp_seq=$seq" <<<"$TEST_OUTPUT" || true)
    if [[ "$count" != "1" ]]; then
      fail "duplicate / delay produced $count output lines for icmp_seq=$seq"
    fi
  done

  bash "$TESTBED" exec-r2 tc qdisc replace dev eth1 root netem loss 100%

  run_ping "loss" -c 2 -i 0.01 -t 0.2 10.0.2.2
  require_output "Request timeout for icmp_seq 0"
  require_output "Request timeout for icmp_seq 1"
  require_output "2 packets transmitted, 0 packets received, 100.0% packet loss"
  reject_output "error"
}

run_multiple_ping_processes() {
  reset_testbed
  echo "==> multiple ping process at same time"

  local tmp1 tmp2
  tmp1=$(mktemp)
  tmp2=$(mktemp)

  set +e
  bash "$TESTBED" exec-c ./bin/ping -c 5 -i 0.01 -t 1 10.0.2.2 >"$tmp1" 2>&1 &
  local pid1=$!
  bash "$TESTBED" exec-c ./bin/ping -c 5 -i 0.01 -t 1 10.0.2.2 >"$tmp2" 2>&1 &
  local pid2=$!
  wait "$pid1"
  local rc1=$?
  wait "$pid2"
  local rc2=$?
  set -e

  if (( rc1 != 0 || rc2 != 0 )); then
    TEST_OUTPUT="$(cat "$tmp1")
--- second ping ---
$(cat "$tmp2")"
    rm -f "$tmp1" "$tmp2"
    fail "concurrent ping exited with statuses $rc1/$rc2"
  fi

  local seq count1 count2
  for seq in 0 1 2 3 4; do
    count1=$(grep -c "icmp_seq=$seq" "$tmp1" || true)
    count2=$(grep -c "icmp_seq=$seq" "$tmp2" || true)
    if [[ "$count1" != "1" || "$count2" != "1" ]]; then
      TEST_OUTPUT="$(cat "$tmp1")
--- second ping ---
$(cat "$tmp2")"
      rm -f "$tmp1" "$tmp2"
      fail "concurrent ping missing or duplicated icmp_seq=$seq"
    fi
  done

  if grep -q "error" "$tmp1" || grep -q "error" "$tmp2"; then
    TEST_OUTPUT="$(cat "$tmp1")
--- second ping ---
$(cat "$tmp2")"
    rm -f "$tmp1" "$tmp2"
    fail "concurrent ping printed an error"
  fi

  TEST_OUTPUT="$(cat "$tmp1")
--- second ping ---
$(cat "$tmp2")"
  print_test_output
  require_output "5 packets transmitted, 5 packets received"
  rm -f "$tmp1" "$tmp2"
}

require_root
./build
go test ./...

cleanup() {
  bash "$TESTBED" down >/dev/null 2>&1 || true
}
trap cleanup EXIT

run_normal_echo_reply
run_ping_parameter_successes
run_ping_parameter_failures
run_ttl_exceeded_at_r1
run_ttl_exceeded_at_r2
run_destination_net_unreachable
run_destination_host_unreachable
run_administratively_prohibited
run_silent_timeout
run_loss_duplicate_delay
run_multiple_ping_processes

echo "ping netns integration tests passed"
