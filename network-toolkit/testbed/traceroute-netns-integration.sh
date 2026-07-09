#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

source ./testbed/netns-common.sh
parse_common_flags "$@"

TRACE_USE_ICMP=0
TRACE_MODE_NAME=""

prepare_trace_testbed() {
  reset_testbed
  if (( TRACE_USE_ICMP == 1 )); then
    bash "$TESTBED" udp-drop-on
  fi
}

traceroute_args() {
  if (( TRACE_USE_ICMP == 1 )); then
    echo "-I"
  fi
}

run_each_trace_mode() {
  local test_fn="$1"

  TRACE_USE_ICMP=1
  TRACE_MODE_NAME="with -I"
  "$test_fn"

  TRACE_USE_ICMP=0
  TRACE_MODE_NAME="without -I"
  "$test_fn"
}

run_traceroute() {
  local name="$1"
  shift

  echo "==> $TRACE_MODE_NAME: $name"
  set +e
  TEST_OUTPUT=$(bash "$TESTBED" exec-c ./bin/traceroute $(traceroute_args) "$@" 2>&1)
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

  echo "==> $TRACE_MODE_NAME: $name"
  set +e
  TEST_OUTPUT=$(bash "$TESTBED" exec-c ./bin/traceroute $(traceroute_args) "$@" 2>&1)
  local rc=$?
  set -e

  if (( rc == 0 )); then
    fail "$name succeeded, want failure"
  fi

  print_test_output
}

run_normal_icmp_trace() {
  prepare_trace_testbed

  run_traceroute "normal ICMP traceroute" -m 5 -q 2 -w 1 10.0.2.2
  require_output "traceroute to 10.0.2.2 (10.0.2.2), 5 hops max"
  require_regex '^ 1  10\.0\.1\.1 \(10\.0\.1\.1\).* ms.* ms$'
  require_regex '^ 2  10\.0\.12\.2 \(10\.0\.12\.2\).* ms.* ms$'
  require_regex '^ 3  10\.0\.2\.2 \(10\.0\.2\.2\).* ms.* ms$'
  reject_regex '^ 4 '
  reject_output "error"
}

run_first_ttl() {
  prepare_trace_testbed

  run_traceroute "first ttl starts at r2" -f 2 -m 4 -q 1 -w 1 10.0.2.2
  reject_regex '^ 1 '
  require_regex '^ 2  10\.0\.12\.2 \(10\.0\.12\.2\).* ms$'
  require_regex '^ 3  10\.0\.2\.2 \(10\.0\.2\.2\).* ms$'
  reject_regex '^ 4 '
  reject_output "error"
}

run_max_hops_stops_before_destination() {
  prepare_trace_testbed

  run_traceroute "max hops stops before destination" -m 2 -q 1 -w 1 10.0.2.2
  require_regex '^ 1  10\.0\.1\.1 \(10\.0\.1\.1\).* ms$'
  require_regex '^ 2  10\.0\.12\.2 \(10\.0\.12\.2\).* ms$'
  reject_regex '^ [0-9]+  10\.0\.2\.2 \(10\.0\.2\.2\)'
  reject_regex '^ 3 '
  reject_output "error"
}

run_silent_timeout() {
  prepare_trace_testbed
  bash "$TESTBED" server-ignore-on

  run_traceroute "silent timeout" -m 4 -q 2 -w 0.2 10.0.2.2
  require_regex '^ 1  10\.0\.1\.1 \(10\.0\.1\.1\).* ms.* ms$'
  require_regex '^ 2  10\.0\.12\.2 \(10\.0\.12\.2\).* ms.* ms$'
  if (( TRACE_USE_ICMP == 1 )); then
    require_regex '^ 3  \* \*$'
    require_regex '^ 4  \* \*$'
    reject_regex '^ [0-9]+  10\.0\.2\.2 \(10\.0\.2\.2\)'
  else
    require_regex '^ 3  10\.0\.2\.2 \(10\.0\.2\.2\).* ms.* ms$'
    reject_regex '^ 4 '
  fi
  reject_output "error"
}

run_destination_net_unreachable() {
  prepare_trace_testbed

  run_traceroute "destination net unreachable" -m 4 -q 1 -w 1 10.0.3.2
  require_output "traceroute to 10.0.3.2 (10.0.3.2), 4 hops max"
  require_regex '^ 1  10\.0\.1\.1 \(10\.0\.1\.1\).* ms$'
  require_regex '^ 2  10\.0\.1\.1 \(10\.0\.1\.1\).* ms$'
  require_regex '^ 4  '
  reject_regex '^ [0-9]+  10\.0\.3\.2 \(10\.0\.3\.2\)'
  reject_output "error"
}

run_administratively_prohibited() {
  prepare_trace_testbed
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
  prepare_trace_testbed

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
  prepare_trace_testbed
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
  prepare_trace_testbed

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
  prepare_trace_testbed
  echo "==> $TRACE_MODE_NAME: multiple traceroute process at same time"

  local tmp1 tmp2
  tmp1=$(mktemp)
  tmp2=$(mktemp)

  set +e
  bash "$TESTBED" exec-c ./bin/traceroute $(traceroute_args) -m 5 -q 1 -w 1 10.0.2.2 >"$tmp1" 2>&1 &
  local pid1=$!
  bash "$TESTBED" exec-c ./bin/traceroute $(traceroute_args) -m 5 -q 1 -w 1 10.0.2.2 >"$tmp2" 2>&1 &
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

run_each_trace_mode run_normal_icmp_trace
run_each_trace_mode run_first_ttl
run_each_trace_mode run_max_hops_stops_before_destination
run_each_trace_mode run_silent_timeout
run_each_trace_mode run_destination_net_unreachable
run_each_trace_mode run_destination_host_unreachable
run_each_trace_mode run_administratively_prohibited
run_each_trace_mode run_duplicate_delay
run_each_trace_mode run_parameter_failures
run_each_trace_mode run_multiple_traceroute_processes

echo "traceroute netns integration tests passed"
