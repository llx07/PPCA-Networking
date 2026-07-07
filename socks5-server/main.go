package main

import (
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strconv"
)

func process(conn net.Conn) error {
	defer slog.Info("connection closed", "addr", conn.RemoteAddr().String())
	defer conn.Close()
	buf := make([]byte, 256)

	//  Header
	//  +----+----------+----------+
	//  |VER | NMETHODS | METHODS  |
	//  +----+----------+----------+
	//  | 1  |    1     | 1 to 255 |
	//  +----+----------+----------+
	if _, err := io.ReadFull(conn, buf[:2]); err != nil {
		return fmt.Errorf("read socks5 greeting header: %w", err)
	}

	if buf[0] != 0x05 {
		return fmt.Errorf("unsupported socks version: %d", buf[0])
	}

	nMethods := int(buf[1])
	if nMethods <= 0 || nMethods > 255 {
		return fmt.Errorf("bad nmethods: %d received", nMethods)
	}

	if _, err := io.ReadFull(conn, buf[:nMethods]); err != nil {
		return fmt.Errorf("read socks5 auth methods: %w", err)
	}

	found := false
	for _, method := range buf[:nMethods] {
		if method == 0x00 {
			found = true
		}
	}

	//  method reply
	//  +----+--------+
	//  |VER | METHOD |
	//  +----+--------+
	//  | 1  |   1    |
	//  +----+--------+
	if !found { // no available method (0x00) exist
		if _, err := conn.Write([]byte{0x05, 0xFF}); err != nil {
			return fmt.Errorf("write socks5 method: %w", err)
		}
		return fmt.Errorf("no acceptable auth method")
	}

	// use 0x00 (NO AUTHENTICATION REQUIRED)
	if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
		return fmt.Errorf("write socks5 method: %w", err)
	}

	//  requests
	//  +----+-----+-------+------+----------+----------+
	//  |VER | CMD |  RSV  | ATYP | DST.ADDR | DST.PORT |
	//  +----+-----+-------+------+----------+----------+
	//  | 1  |  1  | X'00' |  1   | Variable |    2     |
	//  +----+-----+-------+------+----------+----------+

	if _, err := io.ReadFull(conn, buf[:4]); err != nil {
		return fmt.Errorf("read socks5 auth methods: %w", err)
	}
	ver, cmd, rsv, atyp := buf[0], buf[1], buf[2], buf[3]
	if ver != 0x05 {
		if _, err := conn.Write([]byte{0x05, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}); err != nil {
			return fmt.Errorf("reply unsupported request version %w", err)
		}
		return fmt.Errorf("unsupported request version: %d", ver)
	}
	if rsv != 0x00 {
		if _, err := conn.Write([]byte{0x05, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}); err != nil {
			return fmt.Errorf("reply bad reserved field %w", err)
		}
		return fmt.Errorf("bad reserved field: %d", rsv)
	}

	if cmd != 0x01 {
		if _, err := conn.Write([]byte{0x05, 0x07, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}); err != nil {
			return fmt.Errorf("reply unsupported command %w", err)
		}
		return fmt.Errorf("unsupported command: %d", cmd)
	}

	host := ""
	switch atyp {
	case 0x01: // IPv4
		if _, err := io.ReadFull(conn, buf[:4]); err != nil {
			return fmt.Errorf("read socks5 ipv4 addr: %w", err)
		}
		host = net.IP(buf[:4]).String()
	case 0x03: // domain name
		if _, err := io.ReadFull(conn, buf[:1]); err != nil {
			return fmt.Errorf("read socks5 domain name length: %w", err)
		}
		domainNameLen := int(buf[0])
		if _, err := io.ReadFull(conn, buf[:domainNameLen]); err != nil {
			return fmt.Errorf("read socks5 domain name: %w", err)
		}
		host = string(buf[:domainNameLen])
	case 0x04: // IPv6
		if _, err := io.ReadFull(conn, buf[:16]); err != nil {
			return fmt.Errorf("read socks5 ipv6 addr: %w", err)
		}
		host = net.IP(buf[:16]).String()
	default:
		if _, err := conn.Write([]byte{0x05, 0x08, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}); err != nil {
			return fmt.Errorf("reply unsupported address type %w", err)
		}

		return fmt.Errorf("unsupported address type: %d", atyp)
	}

	if _, err := io.ReadFull(conn, buf[:2]); err != nil {
		return fmt.Errorf("read socks5 port: %w", err)
	}
	port := strconv.Itoa(int(binary.BigEndian.Uint16(buf)))
	addr := net.JoinHostPort(host, port)
	remConn, err := net.Dial("tcp", addr)
	if err != nil {
		if _, err := conn.Write([]byte{0x05, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}); err != nil {
			return fmt.Errorf("reply connection falure %w", err)
		}
		return fmt.Errorf("dial %s: %w", addr, err)
	}

	defer remConn.Close()

	//  Replies
	//  +----+-----+-------+------+----------+----------+
	//  |VER | REP |  RSV  | ATYP | BND.ADDR | BND.PORT |
	//  +----+-----+-------+------+----------+----------+
	//  | 1  |  1  | X'00' |  1   | Variable |    2     |
	//  +----+-----+-------+------+----------+----------+

	reply := []byte{0x05, 0x00, 0x00}
	tcpAddr, ok := remConn.LocalAddr().(*net.TCPAddr)
	if !ok {
		return fmt.Errorf("not TCP address %s", conn.LocalAddr().String())
	}
	if tcpAddr.IP.To4() != nil { // IPv4
		reply = append(reply, 0x01)
		reply = append(reply, tcpAddr.IP.To4()...)
		reply = binary.BigEndian.AppendUint16(reply, uint16(tcpAddr.Port))
	} else { // IPv6
		reply = append(reply, 0x04)
		reply = append(reply, tcpAddr.IP.To16()...)
		reply = binary.BigEndian.AppendUint16(reply, uint16(tcpAddr.Port))
	}

	if _, err := conn.Write(reply); err != nil {
		return fmt.Errorf("reply connection success %w", err)
	}

	slog.Info("connection established", "addr", conn.RemoteAddr().String())
	errCh := make(chan error, 2)
	go func() {
		_, err := io.Copy(conn, remConn)
		errCh <- err
	}()
	go func() {
		_, err := io.Copy(remConn, conn)
		errCh <- err
	}()
	<-errCh
	return nil
}

func main() {
	port := flag.Int("port", 1080, "the port used for socks5 server")
	flag.Parse()

	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(*port))
	listen, err := net.Listen("tcp", addr)

	if err != nil {
		slog.Error("listen failed", "err", err)
		return
	}

	slog.Info("listening", "addr", addr)
	for {
		conn, err := listen.Accept()
		if err != nil {
			slog.Error("accept failed", "err", err)
			continue
		}
		slog.Info("new connection", "remote_addr", conn.RemoteAddr().String())
		go func(conn net.Conn) {
			if err := process(conn); err != nil {
				slog.Error("process failed", "err", err)
			}
		}(conn)
	}
}
