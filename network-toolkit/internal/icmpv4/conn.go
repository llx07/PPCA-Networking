package icmpv4

import (
	"fmt"
	"net"
	"time"

	"golang.org/x/net/ipv4"
)

type Conn struct {
	conn *net.IPConn
}

type Packet struct {
	From    net.IP
	TTL     int
	Message Message
	Bytes   int
}

func Listen() (*Conn, error) {
	conn, err := net.ListenIP("ip4:icmp", nil)
	if err != nil {
		return nil, err
	}

	return &Conn{
		conn: conn,
	}, nil
}

func (c *Conn) Close() error {
	return c.conn.Close()
}

func (c *Conn) SetTTL(ttl int) error {
	return ipv4.NewPacketConn(c.conn).SetTTL(ttl)
}

func (c *Conn) SetReadDeadline(t time.Time) error {
	return c.conn.SetReadDeadline(t)
}

func (c *Conn) WriteTo(msg Message, target *net.IPAddr) error {
	packet := msg.Marshal()
	n, err := c.conn.WriteToIP(packet, target)
	if err != nil {
		return err
	}
	if n != len(packet) {
		return fmt.Errorf("short write: wrote %d of %d bytes", n, len(packet))
	}
	return nil
}

func (c *Conn) Read() (Packet, error) {
	buf := make([]byte, 1500)

	for {
		n, err := c.conn.Read(buf)
		if err != nil {
			return Packet{}, err
		}

		packet := buf[:n]
		if len(packet) < 20 || packet[0]>>4 != 4 {
			continue
		}

		headerLen := int(packet[0]&0x0f) * 4
		if headerLen < 20 || len(packet) < headerLen+8 {
			continue
		}

		msg, err := Unmarshal(packet[headerLen:])
		if err != nil {
			continue
		}

		return Packet{
			From:    append(net.IP(nil), packet[12:16]...),
			TTL:     int(packet[8]),
			Message: msg,
			Bytes:   len(packet[headerLen:]),
		}, nil
	}
}
