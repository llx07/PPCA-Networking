#!/bin/zsh

set -euo pipefail

cd "$(dirname "$0")/.."

if [[ "${RAW_ONLY:-0}" != "1" ]]; then
	./build
	go test ./...

	if (( EUID != 0 )); then
		echo "raw socket tests require root; re-running raw tests with sudo"
		exec sudo env RAW_ONLY=1 "$0" "$@"
	fi

	RAW_ONLY=1 "$0" "$@"
	exit 0
fi

fail() {
	echo "FAIL: $1" >&2
	if [[ -n "${TEST_OUTPUT:-}" ]]; then
		echo "--- output ---" >&2
		echo "$TEST_OUTPUT" >&2
	fi
	exit 1
}

run_success() {
	local name="$1"
	shift

	echo "==> $name"
	set +e
	TEST_OUTPUT=$("$@" 2>&1)
	local rc=$?
	set -e

	if (( rc != 0 )); then
		fail "$name exited with status $rc"
	fi
}

run_failure() {
	local name="$1"
	shift

	echo "==> $name"
	set +e
	TEST_OUTPUT=$("$@" 2>&1)
	local rc=$?
	set -e

	if (( rc == 0 )); then
		fail "$name succeeded, want failure"
	fi
}

require_output() {
	local needle="$1"
	if [[ "$TEST_OUTPUT" != *"$needle"* ]]; then
		fail "missing expected output: $needle"
	fi
}

reject_output() {
	local needle="$1"
	if [[ "$TEST_OUTPUT" == *"$needle"* ]]; then
		fail "unexpected output: $needle"
	fi
}

run_concurrent_ping() {
	echo "==> concurrent ping processes"

	local tmp1 tmp2
	tmp1=$(mktemp)
	tmp2=$(mktemp)

	set +e
	./bin/ping -c 3 -i 0.01 127.0.0.1 >"$tmp1" 2>&1 &
	local pid1=$!
	./bin/ping -c 3 -i 0.01 127.0.0.1 >"$tmp2" 2>&1 &
	local pid2=$!
	wait $pid1
	local rc1=$?
	wait $pid2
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
	for seq in 0 1 2; do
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

	rm -f "$tmp1" "$tmp2"
}

run_baidu_ttl_icmp_error() {
	echo "==> baidu.com ttl 1..10 produces an ICMP error"

	local ttl output rc
	for ttl in {1..10}; do
		set +e
		output=$(./bin/ping -c 1 -t 3 -m "$ttl" baidu.com 2>&1)
		rc=$?
		set -e

		if (( rc != 0 )); then
			TEST_OUTPUT="$output"
			fail "ttl=$ttl ping baidu.com exited with status $rc"
		fi

		if [[ "$output" == *"Time to live exceeded"* ||
			"$output" == *"Destination "* ||
			"$output" == *"Parameter "* ||
			"$output" == *"ICMP type "* ]]; then
			return
		fi
	done

	TEST_OUTPUT="$output"
	fail "no ICMP error observed for ttl 1..10 to baidu.com"
}

run_success "ping loopback once" ./bin/ping -c 1 127.0.0.1
require_output "icmp_seq=0"
require_output "1 packets transmitted, 1 packets received"
reject_output "error"

run_success "ping loopback twice with short interval" ./bin/ping -c 2 -i 0.01 127.0.0.1
require_output "icmp_seq=0"
require_output "icmp_seq=1"
require_output "2 packets transmitted, 2 packets received"
reject_output "error"

run_success "ping loopback with explicit ttl and timeout" ./bin/ping -c 1 -t 1 -m 64 127.0.0.1
require_output "1 packets transmitted, 1 packets received"
reject_output "error"

run_concurrent_ping

run_failure "ping rejects negative count" ./bin/ping -c -1 127.0.0.1
require_output "count must be non negative"

run_failure "ping rejects bad ttl" ./bin/ping -m 0 127.0.0.1
require_output "ttl must be in range 1..255"

run_success "ping public dns target baidu.com" ./bin/ping -c 1 baidu.com
require_output "1 packets transmitted"
reject_output "timeout"
reject_output "error"

run_success "ping public dns target google.com" ./bin/ping -t 10 -c 2 google.com
require_output "2 packets transmitted"
require_output "timeout"
reject_output "error"

run_baidu_ttl_icmp_error

echo "integration tests passed"
