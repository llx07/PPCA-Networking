package main

import (
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"time"

	"network-toolkit/internal/icmpv4"
	"network-toolkit/internal/timeutil"
)

const (
	ICMPPayloadSize = 20
	maxInflight     = 16
)

type probe struct {
	hop    int
	seq    uint16
	sentAt time.Time
}

type probeResult struct {
	from    string
	rtt     time.Duration
	timeout bool
}

type tracePrinter struct {
	firstTTL     int
	nextHop      int
	printedCount int
	nqueries     int
	currentIP    string
}

func generateProbes(firstTTL, maxHops, nqueries int) <-chan probe {
	probes := make(chan probe, maxInflight)
	go func() {
		defer close(probes)
		seq := uint16(0)
		for hop := firstTTL; hop <= maxHops; hop++ {
			for range nqueries {
				probes <- probe{
					hop: hop,
					seq: seq,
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
		return seq, packet.From.Equal(targetIP), true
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

func (p *tracePrinter) print(results [][]probeResult, finalHop, maxHops int) bool {
	for {
		hopResults := results[p.nextHop-p.firstTTL]
		if p.printedCount >= len(hopResults) {
			return false
		}

		result := hopResults[p.printedCount]
		if p.printedCount == 0 {
			fmt.Printf("%2d ", p.nextHop)
			p.currentIP = ""
		}
		if result.timeout {
			fmt.Print(" *")
		} else if p.currentIP == "" {
			fmt.Printf(" %s (%s)  %.3f ms",
				result.from, result.from, timeutil.DurationMillis(result.rtt))
			p.currentIP = result.from
		} else if result.from == p.currentIP {
			fmt.Printf("  %.3f ms", timeutil.DurationMillis(result.rtt))
		} else {
			fmt.Printf("\n   %s (%s)  %.3f ms",
				result.from, result.from, timeutil.DurationMillis(result.rtt))
			p.currentIP = result.from
		}
		p.printedCount++

		if p.printedCount < p.nqueries {
			continue
		}

		fmt.Println()
		done := (finalHop != 0 && p.nextHop >= finalHop) || p.nextHop >= maxHops
		p.nextHop++
		p.printedCount = 0
		p.currentIP = ""
		return done
	}
}

func runICMPTraceroute(hostname string, target *net.IPAddr,
	firstTTL, maxHops, nqueries int, timeout time.Duration) error {
	conn, err := icmpv4.Listen()
	if err != nil {
		return fmt.Errorf("listen icmp failed: %w", err)
	}
	defer conn.Close()

	identifier := uint16(os.Getpid() & 0xffff)
	targetIP := target.IP.To4()
	payload := make([]byte, ICMPPayloadSize)
	probes := generateProbes(firstTTL, maxHops, nqueries)
	inflight := make(map[uint16]probe)
	results := make([][]probeResult, maxHops-firstTTL+1)
	printer := tracePrinter{
		firstTTL: firstTTL,
		nextHop:  firstTTL,
		nqueries: nqueries,
	}
	finalHop := 0

	fmt.Printf("traceroute to %s (%s), %d hops max, %d byte packets\n",
		hostname, target.IP.String(), maxHops, 20+8+ICMPPayloadSize)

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

			if err := conn.SetTTL(p.hop); err != nil {
				return fmt.Errorf("set ttl failed: %w", err)
			}
			p.sentAt = time.Now()
			if err := conn.WriteTo(icmpv4.NewEchoRequest(
				identifier, p.seq, payload), target); err != nil {
				return fmt.Errorf("send probe failed: %w", err)
			}
			inflight[p.seq] = p
		}

		if printer.print(results, finalHop, maxHops) {
			return nil
		}

		if probes == nil && len(inflight) == 0 {
			return nil
		}

		_ = conn.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		packet, err := conn.Read()
		if err != nil {
			if isTimeout(err) {
				continue
			}
			return fmt.Errorf("receive packet failed: %w", err)
		}

		seq, reached, ok := matchICMPProbe(packet, targetIP, identifier)
		if !ok {
			continue
		}

		p, ok := inflight[seq]
		if !ok {
			continue
		}
		results[p.hop-firstTTL] = append(results[p.hop-firstTTL], probeResult{
			from: packet.From.String(),
			rtt:  time.Since(p.sentAt),
		})
		delete(inflight, seq)

		now := time.Now()
		for seq, p := range inflight {
			if now.Sub(p.sentAt) < timeout {
				continue
			}
			results[p.hop-firstTTL] = append(results[p.hop-firstTTL], probeResult{timeout: true})
			delete(inflight, seq)
		}

		if reached && (finalHop == 0 || p.hop < finalHop) {
			finalHop = p.hop
		}
		if printer.print(results, finalHop, maxHops) {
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
	flag.IntVar(&maxHops, "m", 30, "max_hops")
	flag.IntVar(&nqueries, "q", 3, "nqueries")
	flag.Float64Var(&timeout, "w", 3.0, "timeout")
	flag.Bool("I", false, "ICMP Echo mode")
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
	if err := runICMPTraceroute(hostname, target,
		firstTTL, maxHops, nqueries, timeoutDuration); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}
