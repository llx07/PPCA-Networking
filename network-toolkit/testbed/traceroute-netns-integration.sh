#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

source ./testbed/netns-common.sh
parse_common_flags "$@"

run_traceroute() {
  local name="$1"
  shift

  echo "==> $name"
  set +e
  TEST_OUTPUT=$(bash "$TESTBED" exec-c ./bin/traceroute -I "$@" 2>&1)
  local rc=$?
  set -e

  if (( rc != 0 )); then
    fail "$name exited with status $rc"
  fi

  print_test_output
}

run_traceroute_failure() {
  local name="$1"
  shift

  echo "==> $name"
  set +e
  TEST_OUTPUT=$(bash "$TESTBED" exec-c ./bin/traceroute -I "$@" 2>&1)
  local rc=$?
  set -e

  if (( rc == 0 )); then
    fail "$name succeeded, want failure"
  fi

  print_test_output
}

run_normal_icmp_trace() {
  reset_testbed
  bash "$TESTBED" udp-drop-on

  run_traceroute "normal ICMP traceroute" -m 5 -q 2 -w 1 10.0.2.2
  require_output "traceroute to 10.0.2.2 (10.0.2.2), 5 hops max"
  require_regex '^ 1  10\.0\.1\.1 \(10\.0\.1\.1\).* ms.* ms$'
  require_regex '^ 2  10\.0\.12\.2 \(10\.0\.12\.2\).* ms.* ms$'
  require_regex '^ 3  10\.0\.2\.2 \(10\.0\.2\.2\).* ms.* ms$'
  reject_regex '^ 4 '
  reject_output "error"
}

run_first_ttl() {
  reset_testbed
  bash "$TESTBED" udp-drop-on

  run_traceroute "first ttl starts at r2" -f 2 -m 4 -q 1 -w 1 10.0.2.2
  reject_regex '^ 1 '
  require_regex '^ 2  10\.0\.12\.2 \(10\.0\.12\.2\).* ms$'
  require_regex '^ 3  10\.0\.2\.2 \(10\.0\.2\.2\).* ms$'
  reject_regex '^ 4 '
  reject_output "error"
}

run_max_hops_stops_before_destination() {
  reset_testbed
  bash "$TESTBED" udp-drop-on

  run_traceroute "max hops stops before destination" -m 2 -q 1 -w 1 10.0.2.2
  require_regex '^ 1  10\.0\.1\.1 \(10\.0\.1\.1\).* ms$'
  require_regex '^ 2  10\.0\.12\.2 \(10\.0\.12\.2\).* ms$'
  reject_regex '^ [0-9]+  10\.0\.2\.2 \(10\.0\.2\.2\)'
  reject_regex '^ 3 '
  reject_output "error"
}

run_silent_timeout() {
  reset_testbed
  bash "$TESTBED" udp-drop-on
  bash "$TESTBED" server-ignore-on

  run_traceroute "silent timeout" -m 4 -q 2 -w 0.2 10.0.2.2
  require_regex '^ 1  10\.0\.1\.1 \(10\.0\.1\.1\).* ms.* ms$'
  require_regex '^ 2  10\.0\.12\.2 \(10\.0\.12\.2\).* ms.* ms$'
  require_regex '^ 3  \* \*$'
  require_regex '^ 4  \* \*$'
  reject_regex '^ [0-9]+  10\.0\.2\.2 \(10\.0\.2\.2\)'
  reject_output "error"
}

run_destination_net_unreachable() {
  reset_testbed
  bash "$TESTBED" udp-drop-on

  run_traceroute "destination net unreachable" -m 4 -q 1 -w 1 10.0.3.2
  require_output "traceroute to 10.0.3.2 (10.0.3.2), 4 hops max"
  require_regex '^ 1  10\.0\.1\.1 \(10\.0\.1\.1\).* ms$'
  require_regex '^ 2  10\.0\.1\.1 \(10\.0\.1\.1\).* ms$'
  require_regex '^ 4  '
  reject_regex '^ [0-9]+  10\.0\.3\.2 \(10\.0\.3\.2\)'
  reject_output "error"
}

run_administratively_prohibited() {
  reset_testbed
  bash "$TESTBED" udp-drop-on
  bash "$TESTBED" prohibit-on

  run_traceroute "administratively prohibited" -m 4 -q 1 -w 1 10.0.4.2
  require_output "traceroute to 10.0.4.2 (10.0.4.2), 4 hops max"
  require_regex '^ 1  10\.0\.1\.1 \(10\.0\.1\.1\).* ms$'
  require_regex '^ 2  10\.0\.1\.1 \(10\.0\.1\.1\).* ms$'
  require_regex '^ 4  '
  reject_regex '^ [0-9]+  10\.0\.4\.2 \(10\.0\.4\.2\)'
  reject_output "error"
}

run_destination_host_unreachable() {
  reset_testbed
  bash "$TESTBED" udp-drop-on

  run_traceroute "destination host unreachable" -m 4 -q 1 -w 8 10.0.2.99
  require_output "traceroute to 10.0.2.99 (10.0.2.99), 4 hops max"
  require_regex '^ 1  10\.0\.1\.1 \(10\.0\.1\.1\).* ms$'
  require_regex '^ 2  10\.0\.12\.2 \(10\.0\.12\.2\).* ms$'
  require_regex '^ 3  10\.0\.12\.2 \(10\.0\.12\.2\).* ms$'
  require_regex '^ 4  10\.0\.12\.2 \(10\.0\.12\.2\).* ms$'
  reject_regex '^ [0-9]+  10\.0\.2\.99 \(10\.0\.2\.99\)'
  reject_output "error"
}

run_duplicate_delay() {
  reset_testbed
  bash "$TESTBED" udp-drop-on
  bash "$TESTBED" exec-r2 tc qdisc replace dev eth1 root netem \
    delay 80ms duplicate 100%

  run_traceroute "duplicate / delay" -m 5 -q 2 -w 1 10.0.2.2
  require_regex '^ 1  10\.0\.1\.1 \(10\.0\.1\.1\).* ms.* ms$'
  require_regex '^ 2  10\.0\.12\.2 \(10\.0\.12\.2\).* ms.* ms$'
  require_regex '^ 3  10\.0\.2\.2 \(10\.0\.2\.2\).* ms.* ms$'
  reject_regex '^ 4 '
  reject_output "error"
}

run_parameter_failures() {
  reset_testbed
  bash "$TESTBED" udp-drop-on

  run_traceroute_failure "rejects missing host"
  require_output "usage:"

  run_traceroute_failure "rejects bad max hops" -m 0 10.0.2.2
  require_output "max_hops must be in range 1..255"

  run_traceroute_failure "rejects bad nqueries" -q 0 10.0.2.2
  require_output "nqueries must be positive"

  run_traceroute_failure "rejects bad timeout" -w 0.01 10.0.2.2
  require_output "bad timeout"

  run_traceroute_failure "rejects bad first ttl" -f 0 10.0.2.2
  require_output "ttl must be in range 1..255"

  run_traceroute_failure "rejects first ttl after max hops" -f 5 -m 4 10.0.2.2
  require_output "first ttl must not exceed max_hops"
}

run_multiple_traceroute_processes() {
  reset_testbed
  bash "$TESTBED" udp-drop-on
  echo "==> multiple traceroute process at same time"

  local tmp1 tmp2
  tmp1=$(mktemp)
  tmp2=$(mktemp)

  set +e
  bash "$TESTBED" exec-c ./bin/traceroute -I -m 5 -q 1 -w 1 10.0.2.2 >"$tmp1" 2>&1 &
  local pid1=$!
  bash "$TESTBED" exec-c ./bin/traceroute -I -m 5 -q 1 -w 1 10.0.2.2 >"$tmp2" 2>&1 &
  local pid2=$!
  wait "$pid1"
  local rc1=$?
  wait "$pid2"
  local rc2=$?
  set -e

  TEST_OUTPUT="$(cat "$tmp1")
--- second traceroute ---
$(cat "$tmp2")"

  if (( rc1 != 0 || rc2 != 0 )); then
    rm -f "$tmp1" "$tmp2"
    fail "concurrent traceroute exited with statuses $rc1/$rc2"
  fi

  print_test_output
  require_regex '^ 3  10\.0\.2\.2 \(10\.0\.2\.2\).* ms$'
  reject_output "error"
  rm -f "$tmp1" "$tmp2"
}

netns_test_setup

run_normal_icmp_trace
run_first_ttl
run_max_hops_stops_before_destination
run_silent_timeout
run_destination_net_unreachable
run_destination_host_unreachable
run_administratively_prohibited
run_duplicate_delay
run_parameter_failures
run_multiple_traceroute_processes

echo "traceroute netns integration tests passed"
