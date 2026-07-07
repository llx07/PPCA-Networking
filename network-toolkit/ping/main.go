package main

import (
	"encoding/binary"
	"flag"
	"fmt"
	"net"
	"os"
	"time"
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

func sendICMPEchoPacket(conn *net.IPConn, identifier, seq uint16, packetSize int) error {
	packet := make([]byte, 8+packetSize)
	packet[0] = 8
	packet[1] = 0
	binary.BigEndian.PutUint16(packet[4:6], identifier)
	binary.BigEndian.PutUint16(packet[6:8], seq)

	binary.BigEndian.PutUint64(packet[8:16], uint64(time.Now().UnixNano()))

	// check sum
	binary.BigEndian.PutUint16(packet[2:4], checkSum(packet))

	n, err := conn.Write(packet)
	if err != nil {
		return err
	}
	if n != len(packet) {
		return fmt.Errorf("short write: wrote %d of %d bytes", n, len(packet))
	}
	return nil
}

func recvICMPEchoPacket(conn *net.IPConn, idetifier uint16) {

}

func main() {
	count := flag.Int("c", 0, "count")
	interval := flag.Float64("i", 1.0, "interval")
	packetSize := flag.Int("s", 56, "packetsize")
	timeout := flag.Float64("t", 2.0, "timeout")
	flag.Parse()

	if flag.NArg() != 1 {
		fmt.Fprintf(os.Stderr, "usage: %s [options] hostname\n", os.Args[0])
		flag.PrintDefaults()
		os.Exit(2)
	}

	if *count < 0 {
		fmt.Fprintln(os.Stderr, "error: count must be non negative (use 0 for infite ping)")
		os.Exit(2)
	}
	if *interval <= 0 {
		fmt.Fprintln(os.Stderr, "error: interval must be greater than 0")
		os.Exit(2)
	}
	if *packetSize < 8 {
		fmt.Fprintln(os.Stderr, "error: packet size must be at least 8")
		os.Exit(2)
	}
	if *timeout <= 0 {
		fmt.Fprintln(os.Stderr, "error: timeout must be greater than 0")
		os.Exit(2)
	}

	hostname := flag.Arg(0)
	dst, err := net.ResolveIPAddr("ip4", hostname)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: unable to resolve %s\n", hostname)
		os.Exit(1)
	}

	conn, err := net.DialIP("ip4:icmp", nil, dst)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error: DialIP", "0.0.0.0", "failed")
		os.Exit(1)
	}

	fmt.Printf("%v %v %v %v %v %v\n", hostname, *count, *interval, *packetSize, *timeout, conn)

	buf := make([]byte, 100)
	n, err := conn.Read(buf)
	fmt.Printf("n=%v err=%v, buf=%v\n", n, err, buf)

	fmt.Println("Hello docker!")

	ticker := time.Tick(time.Duration(*interval * float64(time.Second)))
	send_count := 0

	identifier := uint16(os.Getpid() & 0xFFFF)

	go recvICMPEchoPacket(conn, identifier)

	for now := range ticker {
		fmt.Println("Current time:", now, "package: ", send_count)
		if err := sendICMPEchoPacket(conn, identifier, uint16(send_count), *packetSize); err != nil {
			fmt.Printf("error: send packet failed %v\n", err)
			os.Exit(1)
		}
		send_count++
		if *count > 0 && send_count == (*count) {
			break
		}
	}
}
