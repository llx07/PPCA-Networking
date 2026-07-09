package main

import (
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"time"

	"network-toolkit/internal/icmpv4"
	"network-toolkit/internal/timeutil"

	"golang.org/x/net/ipv4"
)

const (
	ICMPPayloadSize = 20
	UDPPayloadSize  = 32
	UDPBasePort     = 33434
	maxInflight     = 16
)

type probe struct {
	hop    int
	query  int
	seq    uint16
	sentAt time.Time
}

type probeResult struct {
	from    string
	rtt     time.Duration
	timeout bool
	reached bool
}

type tracePrinter struct {
	firstTTL int
	nextHop  int
}

type traceTransport struct {
	packetSize int
	close      func() error
	setTTL     func(int) error
	send       func(probe) error
	match      func(icmpv4.Packet) (uint16, bool, bool)
}

func generateProbes(done <-chan struct{}, firstTTL, maxHops, nqueries int) <-chan probe {
	probes := make(chan probe, maxInflight)
	go func() {
		defer close(probes)
		seq := uint16(0)
		for hop := firstTTL; hop <= maxHops; hop++ {
			for q := 0; q < nqueries; q++ {
				p := probe{
					hop:   hop,
					query: q,
					seq:   seq,
				}
				select {
				case probes <- p:
				case <-done:
					return
				}
				seq++
			}
		}
	}()
	return probes
}

func matchICMPProbe(packet icmpv4.Packet,
	targetIP net.IP,
	identifier uint16) (seq uint16, reached bool, ok bool) {

	msg := packet.Message
	if msg.Type == icmpv4.TypeEchoReply && msg.Code == 0 {
		id, seq, ok := msg.EchoIDSeq()
		if !ok || id != identifier {
			return 0, false, false
		}
		if !packet.From.Equal(targetIP) {
			return 0, false, false
		}
		return seq, true, true
	}

	if !msg.IsError() {
		return 0, false, false
	}

	innerIP, ok := msg.InnerIPv4()
	if !ok || !innerIP.Dst.Equal(targetIP) || innerIP.Protocol != icmpv4.ProtocolICMP {
		return 0, false, false
	}

	innerICMP, err := icmpv4.Unmarshal(innerIP.Payload)
	if err != nil || innerICMP.Type != icmpv4.TypeEchoRequest || innerICMP.Code != 0 {
		return 0, false, false
	}

	id, seq, ok := innerICMP.EchoIDSeq()
	if !ok || id != identifier {
		return 0, false, false
	}

	return seq, false, true
}

func matchUDPProbe(packet icmpv4.Packet, targetIP net.IP, sourcePort int) (seq uint16, reached bool, ok bool) {
	msg := packet.Message
	if !msg.IsError() {
		return 0, false, false
	}

	innerIP, ok := msg.InnerIPv4()
	if !ok || !innerIP.Dst.Equal(targetIP) || innerIP.Protocol != icmpv4.ProtocolUDP {
		return 0, false, false
	}
	if len(innerIP.Payload) < 8 {
		return 0, false, false
	}

	if int(binary.BigEndian.Uint16(innerIP.Payload[0:2])) != sourcePort {
		return 0, false, false
	}

	port := int(binary.BigEndian.Uint16(innerIP.Payload[2:4]))
	if port < UDPBasePort {
		return 0, false, false
	}

	reached = msg.Type == icmpv4.TypeDestinationUnreachable &&
		msg.Code == 3 && packet.From.Equal(targetIP)
	return uint16(port - UDPBasePort), reached, true
}

func (p *tracePrinter) print(results [][]*probeResult) bool {
	for {
		rowIndex := p.nextHop - p.firstTTL
		if rowIndex < 0 || rowIndex >= len(results) {
			return true
		}

		row := results[rowIndex]
		for _, result := range row {
			if result == nil {
				return false
			}
		}

		fmt.Printf("%2d ", p.nextHop)

		currentIP := ""
		hopReached := false

		for _, result := range row {
			if result.reached {
				hopReached = true
			}

			if result.timeout {
				fmt.Print(" *")
				continue
			}

			if currentIP == "" {
				fmt.Printf(" %s (%s)  %.3f ms",
					result.from, result.from, timeutil.DurationMillis(result.rtt))
				currentIP = result.from
			} else if result.from == currentIP {
				fmt.Printf("  %.3f ms", timeutil.DurationMillis(result.rtt))
			} else {
				fmt.Printf("\n   %s (%s)  %.3f ms",
					result.from, result.from, timeutil.DurationMillis(result.rtt))
				currentIP = result.from
			}
		}

		fmt.Println()

		p.nextHop++
		if hopReached {
			return true
		}
	}
}

func newICMPTransport(conn *icmpv4.Conn, target *net.IPAddr,
	targetIP net.IP, identifier uint16) traceTransport {

	payload := make([]byte, ICMPPayloadSize)
	return traceTransport{
		packetSize: 20 + 8 + ICMPPayloadSize,
		close:      func() error { return nil },
		setTTL:     conn.SetTTL,
		send: func(p probe) error {
			return conn.WriteTo(icmpv4.NewEchoRequest(identifier, p.seq, payload), target)
		},
		match: func(packet icmpv4.Packet) (uint16, bool, bool) {
			return matchICMPProbe(packet, targetIP, identifier)
		},
	}
}

func newUDPTransport(target *net.IPAddr, targetIP net.IP) (traceTransport, error) {
	conn, err := net.ListenUDP("udp4", nil)
	if err != nil {
		return traceTransport{}, err
	}

	payload := make([]byte, UDPPayloadSize)
	packetConn := ipv4.NewPacketConn(conn)
	sourcePort := conn.LocalAddr().(*net.UDPAddr).Port
	return traceTransport{
		packetSize: 20 + 8 + UDPPayloadSize,
		close:      conn.Close,
		setTTL:     packetConn.SetTTL,
		send: func(p probe) error {
			_, err := conn.WriteToUDP(payload, &net.UDPAddr{
				IP:   target.IP,
				Port: int(UDPBasePort + p.seq),
			})
			return err
		},
		match: func(packet icmpv4.Packet) (uint16, bool, bool) {
			return matchUDPProbe(packet, targetIP, sourcePort)
		},
	}, nil
}

func recordReply(results [][]*probeResult, p probe, firstTTL int, packet icmpv4.Packet,
	rtt time.Duration, reached bool) {

	results[p.hop-firstTTL][p.query] = &probeResult{
		from:    packet.From.String(),
		rtt:     rtt,
		reached: reached,
	}
}

func expireInflight(inflight map[uint16]probe, results [][]*probeResult,
	firstTTL int, timeout time.Duration) {

	now := time.Now()
	for seq, p := range inflight {
		if now.Sub(p.sentAt) < timeout {
			continue
		}

		results[p.hop-firstTTL][p.query] = &probeResult{
			timeout: true,
		}
		delete(inflight, seq)
	}
}

func runTraceroute(hostname string, target *net.IPAddr,
	firstTTL, maxHops, nqueries int, timeout time.Duration, useICMP bool) error {
	conn, err := icmpv4.Listen()
	if err != nil {
		return fmt.Errorf("listen icmp failed: %w", err)
	}
	defer conn.Close()

	identifier := uint16(os.Getpid() & 0xffff)
	targetIP := target.IP.To4()
	if targetIP == nil {
		return fmt.Errorf("target is not an IPv4 address: %s", target.IP)
	}

	var transport traceTransport
	if useICMP {
		transport = newICMPTransport(conn, target, targetIP, identifier)
	} else {
		transport, err = newUDPTransport(target, targetIP)
		if err != nil {
			return fmt.Errorf("listen udp failed: %w", err)
		}
	}
	defer transport.close()

	done := make(chan struct{})
	defer close(done)
	probes := generateProbes(done, firstTTL, maxHops, nqueries)
	inflight := make(map[uint16]probe)

	results := make([][]*probeResult, maxHops-firstTTL+1)
	for i := range results {
		results[i] = make([]*probeResult, nqueries)
	}

	printer := tracePrinter{
		firstTTL: firstTTL,
		nextHop:  firstTTL,
	}
	finalHop := 0

	fmt.Printf("traceroute to %s (%s), %d hops max, %d byte packets\n",
		hostname, target.IP.String(), maxHops, transport.packetSize)

	for {
		for probes != nil && len(inflight) < maxInflight {
			p, ok := <-probes
			if !ok {
				probes = nil
				break
			}
			if finalHop != 0 && p.hop > finalHop {
				probes = nil
				break
			}

			if err := transport.setTTL(p.hop); err != nil {
				return fmt.Errorf("set ttl failed: %w", err)
			}
			p.sentAt = time.Now()
			if err := transport.send(p); err != nil {
				return fmt.Errorf("send probe failed: %w", err)
			}
			inflight[p.seq] = p
		}

		_ = conn.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		packet, err := conn.Read()
		if err != nil {
			if !isTimeout(err) {
				return fmt.Errorf("receive packet failed: %w", err)
			}
		} else {
			seq, reached, ok := transport.match(packet)
			if ok {
				p, exists := inflight[seq]
				if exists {
					recordReply(results, p, firstTTL, packet, time.Since(p.sentAt), reached)
					delete(inflight, seq)

					if reached && (finalHop == 0 || p.hop < finalHop) {
						finalHop = p.hop
					}
				}
			}
		}

		expireInflight(inflight, results, firstTTL, timeout)

		if printer.print(results) {
			return nil
		}
	}
}

func isTimeout(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func main() {
	var maxHops int
	var nqueries int
	var timeout float64
	var firstTTL int
	var useICMP bool
	flag.IntVar(&maxHops, "m", 30, "max_hops")
	flag.IntVar(&nqueries, "q", 3, "nqueries")
	flag.Float64Var(&timeout, "w", 3.0, "timeout")
	flag.BoolVar(&useICMP, "I", false, "ICMP Echo mode")
	flag.IntVar(&firstTTL, "f", 1, "first TTL")
	flag.Parse()

	if flag.NArg() != 1 {
		fmt.Fprintf(os.Stderr, "usage: %s [options] hostname\n", os.Args[0])
		flag.PrintDefaults()
		os.Exit(2)
	}

	if maxHops < 1 || maxHops > 255 {
		fmt.Fprintln(os.Stderr, "error: max_hops must be in range 1..255")
		os.Exit(2)
	}
	if nqueries < 1 {
		fmt.Fprintln(os.Stderr, "error: nqueries must be positive")
		os.Exit(2)
	}
	if timeout < 0.05 {
		fmt.Fprintln(os.Stderr, "error: bad timeout")
		os.Exit(2)
	}
	if firstTTL < 1 || firstTTL > 255 {
		fmt.Fprintln(os.Stderr, "error: ttl must be in range 1..255")
		os.Exit(2)
	}
	if firstTTL > maxHops {
		fmt.Fprintln(os.Stderr, "error: first ttl must not exceed max_hops")
		os.Exit(2)
	}

	hostname := flag.Arg(0)
	target, err := net.ResolveIPAddr("ip4", hostname)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: resolve %s failed: %v\n", hostname, err)
		os.Exit(1)
	}

	timeoutDuration := time.Duration(timeout * float64(time.Second))
	if err := runTraceroute(hostname, target,
		firstTTL, maxHops, nqueries, timeoutDuration, useICMP); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}
