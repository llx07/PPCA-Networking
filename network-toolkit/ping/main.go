package main

import (
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"math"
	"net"
	"os"
	"os/signal"
	"time"

	"network-toolkit/internal/icmpv4"
)

func sendICMPEchoPacket(conn *icmpv4.Conn, target *net.IPAddr, identifier, seq uint16, packetSize int) error {
	payload := make([]byte, packetSize)

	if packetSize >= 8 {
		binary.BigEndian.PutUint64(payload[:8], uint64(time.Now().UnixNano()))
	}

	return conn.WriteTo(icmpv4.NewEchoRequest(identifier, seq, payload), target)
}

type echoReply struct {
	seq   uint16
	rtt   time.Duration
	bytes int
	ttl   int
	from  string
	err   string
}

type pingStats struct {
	sent     int
	received int
	rttCount int
	minRTT   time.Duration
	maxRTT   time.Duration
	sumRTT   time.Duration
	sumSqRTT float64
}

func (s *pingStats) record(rtt time.Duration) {
	s.received++
	if rtt <= 0 {
		return
	}
	s.rttCount++
	if s.rttCount == 1 {
		s.minRTT = rtt
		s.maxRTT = rtt
	} else {
		s.minRTT = min(s.minRTT, rtt)
		s.maxRTT = max(s.maxRTT, rtt)
	}
	s.sumRTT += rtt
	ms := durationMillis(rtt)
	s.sumSqRTT += ms * ms
}

func (s pingStats) print(hostname string) {
	lost := s.sent - s.received
	loss := 0.0
	if s.sent > 0 {
		loss = float64(lost) / float64(s.sent) * 100
	}

	fmt.Printf("\n--- %s ping statistics ---\n", hostname)
	fmt.Printf("%d packets transmitted, %d packets received, %.1f%% packet loss\n", s.sent, s.received, loss)

	if s.rttCount == 0 {
		return
	}

	avg := s.sumRTT / time.Duration(s.rttCount)
	avgMs := durationMillis(avg)
	variance := s.sumSqRTT/float64(s.rttCount) - avgMs*avgMs
	if variance < 0 {
		variance = 0
	}
	stddevMs := math.Sqrt(variance)

	fmt.Printf("round-trip min/avg/max/stddev = %.3f/%.3f/%.3f/%.3f ms\n",
		durationMillis(s.minRTT),
		durationMillis(avg),
		durationMillis(s.maxRTT),
		stddevMs,
	)
}

func durationMillis(d time.Duration) float64 {
	return float64(d) / float64(time.Millisecond)
}

func recvICMPEchoPacket(conn *icmpv4.Conn, targetIP net.IP, identifier uint16, replies chan<- echoReply) {
	targetIP = targetIP.To4()

	for {
		packet, err := conn.Read()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			fmt.Fprintf(os.Stderr, "error: receive packet failed %v\n", err)
			continue
		}

		msg := packet.Message
		icmpBytes := packet.Bytes
		icmpErr := ""
		if msg.IsError() {
			icmpErr = icmpv4.ErrorMessage(msg.Type, msg.Code)
			innerIP, ok := msg.InnerIPv4()
			if !ok || targetIP == nil || !innerIP.Dst.Equal(targetIP) || innerIP.Protocol != icmpv4.ProtocolICMP {
				continue
			}

			innerICMP, err := icmpv4.Unmarshal(innerIP.Payload)
			if err != nil || innerICMP.Type != icmpv4.TypeEchoRequest || innerICMP.Code != 0 {
				continue
			}
			msg = innerICMP
		} else if msg.Type != icmpv4.TypeEchoReply || msg.Code != 0 {
			continue
		}

		id, seq, ok := msg.EchoIDSeq()
		if !ok || id != identifier {
			continue
		}

		if icmpErr != "" {
			replies <- echoReply{
				seq:   seq,
				bytes: icmpBytes,
				ttl:   packet.TTL,
				from:  packet.From.String(),
				err:   icmpErr,
			}
			continue
		}

		if len(msg.Data) < 8 {
			replies <- echoReply{
				seq:   seq,
				bytes: icmpBytes,
				ttl:   packet.TTL,
				from:  packet.From.String(),
			}
			continue
		}

		// bad sent time
		sentAt := int64(binary.BigEndian.Uint64(msg.Data[:8]))
		if sentAt <= 0 {
			continue
		}

		reply := echoReply{
			seq:   seq,
			rtt:   time.Since(time.Unix(0, sentAt)),
			bytes: icmpBytes,
			ttl:   packet.TTL,
			from:  packet.From.String(),
			err:   "",
		}

		replies <- reply
	}
}

func main() {
	var count int
	var interval float64
	var packetSize int
	var timeout float64
	var ttl int
	flag.IntVar(&count, "c", 0, "count")
	flag.Float64Var(&interval, "i", 1.0, "interval")
	flag.IntVar(&packetSize, "s", 56, "packetsize")
	flag.Float64Var(&timeout, "t", 2.0, "timeout")
	flag.IntVar(&ttl, "m", 64, "ttl")
	flag.Parse()

	if flag.NArg() != 1 {
		fmt.Fprintf(os.Stderr, "usage: %s [options] hostname\n", os.Args[0])
		flag.PrintDefaults()
		os.Exit(2)
	}

	if count < 0 {
		fmt.Fprintln(os.Stderr, "error: count must be non negative (use 0 for infite ping)")
		os.Exit(2)
	}
	if interval < 0.002 {
		fmt.Fprintln(os.Stderr, "error: bad timing interval")
		os.Exit(2)
	}
	if packetSize < 0 {
		fmt.Fprintln(os.Stderr, "error: packet size must be non negative")
		os.Exit(2)
	}
	if timeout < 0.05 {
		fmt.Fprintln(os.Stderr, "error: bad timeout")
		os.Exit(2)
	}
	if ttl < 1 || ttl > 255 {
		fmt.Fprintln(os.Stderr, "error: ttl must be in range 1..255")
		os.Exit(2)
	}
	intervalDuration := time.Duration(interval * float64(time.Second))
	timeoutDuration := time.Duration(timeout * float64(time.Second))

	hostname := flag.Arg(0)

	target, err := net.ResolveIPAddr("ip4", hostname)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: resolve %s failed: %v\n", hostname, err)
		os.Exit(1)
	}
	conn, err := icmpv4.Listen()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: listen icmp failed: %v\n", err)
		os.Exit(1)
	}
	defer conn.Close()
	if err := conn.SetTTL(ttl); err != nil {
		fmt.Fprintf(os.Stderr, "error: set ttl failed: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("PING %s (%s): %d data bytes\n", hostname, target.IP.String(), packetSize)

	identifier := uint16(os.Getpid() & 0xFFFF)

	replies := make(chan echoReply, 16)
	go recvICMPEchoPacket(conn, target.IP, identifier, replies)

	interrupts := make(chan os.Signal, 1)
	signal.Notify(interrupts, os.Interrupt)

	stats := pingStats{}
	defer func() {
		stats.print(hostname)
	}()
	nextSeq := 0

	finished := make(map[uint16]bool)
	timeouts := make(chan uint16, 16)

	sendTimer := time.NewTimer(0)
	defer sendTimer.Stop()
	sendC := sendTimer.C

	for {
		select {
		case <-interrupts:
			return
		case seq := <-timeouts:
			if finished[seq] {
				continue
			}
			finished[seq] = true
			fmt.Printf("Request timeout for icmp_seq %d\n", seq)
			if count > 0 && len(finished) == count {
				return
			}
		case rep := <-replies:
			if finished[rep.seq] {
				continue
			}
			finished[rep.seq] = true
			if rep.err != "" {
				fmt.Printf("%d bytes from %s: icmp_seq=%d %s\n",
					rep.bytes, rep.from, rep.seq, rep.err)
				if count != 0 && len(finished) == count {
					return
				}
				continue
			}
			stats.record(rep.rtt)
			if rep.rtt > 0 {
				fmt.Printf("%d bytes from %s: icmp_seq=%d ttl=%d time=%.3f ms\n",
					rep.bytes, rep.from, rep.seq, rep.ttl,
					durationMillis(rep.rtt))
			} else {
				fmt.Printf("%d bytes from %s: icmp_seq=%d ttl=%d\n",
					rep.bytes, rep.from, rep.seq, rep.ttl)
			}
			if count != 0 && len(finished) == count {
				return
			}
		case <-sendC:
			seq := uint16(nextSeq)
			if err := sendICMPEchoPacket(conn, target, identifier, seq, packetSize); err != nil {
				fmt.Fprintf(os.Stderr, "error: send packet failed %v\n", err)
				return
			}
			stats.sent++
			time.AfterFunc(timeoutDuration, func() {
				timeouts <- seq
			})
			nextSeq++
			if count != 0 && stats.sent == count {
				sendC = nil
			} else {
				sendTimer.Reset(intervalDuration)
			}
		}
	}
}
