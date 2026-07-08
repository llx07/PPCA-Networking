package main

import (
	"encoding/binary"
	"flag"
	"fmt"
	"math"
	"net"
	"os"
	"os/signal"
	"time"

	"golang.org/x/net/ipv4"
)

func checkSum(data []byte) uint16 {
	var sum uint32

	for len(data) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(data[:2]))
		data = data[2:]
	}
	if len(data) == 1 {
		sum += uint32(data[0]) << 8
	}

	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}

	return ^uint16(sum)
}

func sendICMPEchoPacket(conn *net.IPConn, target *net.IPAddr, identifier, seq uint16, packetSize int) error {
	packet := make([]byte, 8+packetSize)
	packet[0] = 8
	packet[1] = 0
	binary.BigEndian.PutUint16(packet[4:6], identifier)
	binary.BigEndian.PutUint16(packet[6:8], seq)

	if packetSize >= 8 {
		binary.BigEndian.PutUint64(packet[8:16], uint64(time.Now().UnixNano()))
	}

	// check sum
	binary.BigEndian.PutUint16(packet[2:4], checkSum(packet))

	n, err := conn.WriteToIP(packet, target)
	if err != nil {
		return err
	}
	if n != len(packet) {
		return fmt.Errorf("short write: wrote %d of %d bytes", n, len(packet))
	}
	return nil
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

func icmpErrorMessage(typ, code byte) string {
	switch typ {
	case 3:
		switch code {
		case 0:
			return "Destination Network Unreachable"
		case 1:
			return "Destination Host Unreachable"
		case 2:
			return "Destination Protocol Unreachable"
		case 3:
			return "Destination Port Unreachable"
		case 4:
			return "Fragmentation Needed"
		default:
			return fmt.Sprintf("Destination Unreachable: code %d", code)
		}
	case 11:
		switch code {
		case 0:
			return "Time to live exceeded"
		case 1:
			return "Fragment reassembly time exceeded"
		default:
			return fmt.Sprintf("Time Exceeded: code %d", code)
		}
	case 12:
		switch code {
		case 0:
			return "Parameter problem"
		case 1:
			return "Missing required option"
		default:
			return fmt.Sprintf("Parameter Problem: code %d", code)
		}
	default:
		return fmt.Sprintf("ICMP type %d code %d", typ, code)
	}
}

func recvICMPEchoPacket(conn *net.IPConn, targetIP net.IP, identifier uint16, replies chan<- echoReply) {
	buf := make([]byte, 1500)
	targetIP = targetIP.To4()

	for {
		n, err := conn.Read(buf)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: receive packet failed %v\n", err)
			continue
		}
		packet := buf[:n]
		from := ""

		var icmp []byte
		ttl := 0

		if len(packet) >= 20 && packet[0]>>4 == 4 {
			headerLen := int(packet[0]&0x0f) * 4
			if headerLen >= 20 && len(packet) >= headerLen+8 {
				ttl = int(packet[8])
				from = net.IP(packet[12:16]).String()
				icmp = packet[headerLen:]
			}
		}

		if len(icmp) < 8 { // packet too short
			continue
		}

		icmpBytes := len(icmp)
		icmpErr := ""
		if icmp[0] == 3 || icmp[0] == 11 || icmp[0] == 12 {
			icmpErr = icmpErrorMessage(icmp[0], icmp[1])
			if len(icmp) < 8+20+8 {
				continue
			}

			innerIP := icmp[8:]
			if innerIP[0]>>4 != 4 {
				continue
			}
			innerHeaderLen := int(innerIP[0]&0x0f) * 4
			if innerHeaderLen < 20 || len(innerIP) < innerHeaderLen+8 {
				continue
			}
			if targetIP == nil || !net.IP(innerIP[16:20]).Equal(targetIP) {
				continue
			}

			// only icmp[:8] is valid
			icmp = innerIP[innerHeaderLen:]
			if icmp[0] != 8 || icmp[1] != 0 { // not original echo request
				continue
			}
		} else if icmp[0] != 0 || icmp[1] != 0 { // not echo reply
			continue
		} else if checkSum(icmp) != 0 {
			continue
		}

		if binary.BigEndian.Uint16(icmp[4:6]) != identifier { // different identifier
			continue
		}
		seq := binary.BigEndian.Uint16(icmp[6:8])

		if icmpErr != "" {
			replies <- echoReply{
				seq:   seq,
				bytes: icmpBytes,
				ttl:   ttl,
				from:  from,
				err:   icmpErr,
			}
			continue
		}

		if len(icmp) < 16 {
			replies <- echoReply{
				seq:   seq,
				bytes: len(icmp),
				ttl:   ttl,
				from:  from,
			}
			continue
		}

		// bad sent time
		sentAt := int64(binary.BigEndian.Uint64(icmp[8:16]))
		if sentAt <= 0 {
			continue
		}

		reply := echoReply{
			seq:   seq,
			rtt:   time.Since(time.Unix(0, sentAt)),
			bytes: len(icmp),
			ttl:   ttl,
			from:  from,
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
	conn, err := net.ListenIP("ip4:icmp", nil)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: listen icmp failed: %v\n", err)
		os.Exit(1)
	}
	if err := ipv4.NewPacketConn(conn).SetTTL(ttl); err != nil {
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
