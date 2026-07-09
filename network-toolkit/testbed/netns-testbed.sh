#!/usr/bin/env bash
set -euo pipefail

C=nt_c
R1=nt_r1
R2=nt_r2
S=nt_s

all_ns=("$C" "$R1" "$R2" "$S")

die() {
  echo "error: $*" >&2
  exit 1
}

require_root() {
  [ "$(id -u)" -eq 0 ] || die "please run as root"
}

cleanup() {
  for ns in "${all_ns[@]}"; do
    ip netns del "$ns" 2>/dev/null || true
  done
}

up() {
  require_root
  cleanup

  for ns in "${all_ns[@]}"; do
    ip netns add "$ns"
    ip -n "$ns" link set lo up
  done

  # c <-> r1
  ip link add v_c type veth peer name v_r1c
  ip link set v_c netns "$C"
  ip link set v_r1c netns "$R1"

  # r1 <-> r2
  ip link add v_r1r2 type veth peer name v_r2r1
  ip link set v_r1r2 netns "$R1"
  ip link set v_r2r1 netns "$R2"

  # r2 <-> s
  ip link add v_r2s type veth peer name v_s
  ip link set v_r2s netns "$R2"
  ip link set v_s netns "$S"

  ip -n "$C"  link set v_c name eth0
  ip -n "$R1" link set v_r1c name eth0
  ip -n "$R1" link set v_r1r2 name eth1
  ip -n "$R2" link set v_r2r1 name eth0
  ip -n "$R2" link set v_r2s name eth1
  ip -n "$S"  link set v_s name eth0

  ip -n "$C"  addr add 10.0.1.2/24 dev eth0
  ip -n "$R1" addr add 10.0.1.1/24 dev eth0
  ip -n "$R1" addr add 10.0.12.1/30 dev eth1
  ip -n "$R2" addr add 10.0.12.2/30 dev eth0
  ip -n "$R2" addr add 10.0.2.1/24 dev eth1
  ip -n "$S"  addr add 10.0.2.2/24 dev eth0

  for ns in "${all_ns[@]}"; do
    ip -n "$ns" link set eth0 up 2>/dev/null || true
    ip -n "$ns" link set eth1 up 2>/dev/null || true
  done

  ip -n "$C" route add default via 10.0.1.1
  ip -n "$S" route add default via 10.0.2.1

  ip -n "$R1" route add 10.0.2.0/24 via 10.0.12.2
  ip -n "$R2" route add 10.0.1.0/24 via 10.0.12.1

  ip netns exec "$R1" sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward'
  ip netns exec "$R2" sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward'

  for ns in "$R1" "$R2"; do
    ip netns exec "$ns" sh -c 'echo 0 > /proc/sys/net/ipv4/conf/all/rp_filter'
    ip netns exec "$ns" sh -c 'echo 0 > /proc/sys/net/ipv4/conf/default/rp_filter'
  done

  echo "testbed up"
  echo "client: 10.0.1.2"
  echo "r1:     10.0.1.1 / 10.0.12.1"
  echo "r2:     10.0.12.2 / 10.0.2.1"
  echo "server: 10.0.2.2"
}

down() {
  require_root
  cleanup
  echo "testbed down"
}

reset() {
  require_root
  up
}

exec_c() {
  require_root
  ip netns exec "$C" "$@"
}

exec_r1() {
  require_root
  ip netns exec "$R1" "$@"
}

exec_r2() {
  require_root
  ip netns exec "$R2" "$@"
}

exec_s() {
  require_root
  ip netns exec "$S" "$@"
}

server_ignore_on() {
  require_root
  ip netns exec "$S" sh -c 'echo 1 > /proc/sys/net/ipv4/icmp_echo_ignore_all'
}

server_ignore_off() {
  require_root
  ip netns exec "$S" sh -c 'echo 0 > /proc/sys/net/ipv4/icmp_echo_ignore_all'
}

prohibit_on() {
  require_root
  ip -n "$R1" route replace prohibit 10.0.4.0/24
}

prohibit_off() {
  require_root
  ip -n "$R1" route del prohibit 10.0.4.0/24 2>/dev/null || true
}

netem_on() {
  require_root
  ip netns exec "$R2" tc qdisc replace dev eth1 root netem \
    delay 50ms 10ms loss 20% duplicate 10%
}

netem_off() {
  require_root
  ip netns exec "$R2" tc qdisc del dev eth1 root 2>/dev/null || true
}

udp_drop_on() {
  require_root
  ip netns exec "$C" iptables -A OUTPUT -p udp -j DROP
  ip netns exec "$R1" iptables -A FORWARD -p udp -j DROP
  ip netns exec "$R2" iptables -A FORWARD -p udp -j DROP
  ip netns exec "$S" iptables -A INPUT -p udp -j DROP
}

udp_drop_off() {
  require_root
  for ns in "$C" "$R1" "$R2" "$S"; do
    ip netns exec "$ns" iptables -F 2>/dev/null || true
  done
}

tcpdump_c() {
  require_root
  ip netns exec "$C" tcpdump -ni eth0 icmp -vv
}

case "${1:-}" in
  up)
    up
    ;;
  down|cleanup)
    down
    ;;
  reset)
    reset
    ;;
  exec-c)
    shift
    exec_c "$@"
    ;;
  exec-r1)
    shift
    exec_r1 "$@"
    ;;
  exec-r2)
    shift
    exec_r2 "$@"
    ;;
  exec-s)
    shift
    exec_s "$@"
    ;;
  server-ignore-on)
    server_ignore_on
    ;;
  server-ignore-off)
    server_ignore_off
    ;;
  prohibit-on)
    prohibit_on
    ;;
  prohibit-off)
    prohibit_off
    ;;
  netem-on)
    netem_on
    ;;
  netem-off)
    netem_off
    ;;
  udp-drop-on)
    udp_drop_on
    ;;
  udp-drop-off)
    udp_drop_off
    ;;
  tcpdump-c)
    tcpdump_c
    ;;
  *)
    cat >&2 <<EOF
usage:
  sudo $0 up
  sudo $0 down
  sudo $0 reset

  sudo $0 exec-c <cmd>...
  sudo $0 exec-r1 <cmd>...
  sudo $0 exec-r2 <cmd>...
  sudo $0 exec-s <cmd>...

  sudo $0 server-ignore-on
  sudo $0 server-ignore-off

  sudo $0 prohibit-on
  sudo $0 prohibit-off

  sudo $0 netem-on
  sudo $0 netem-off

  sudo $0 udp-drop-on
  sudo $0 udp-drop-off

  sudo $0 tcpdump-c
EOF
    exit 1
    ;;
esac
