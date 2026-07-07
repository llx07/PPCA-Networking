package main

import (
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strconv"
	"sync"
)

const (
	socksVersion = 0x05

	methodNoAuth        = 0x00
	methodNotAcceptable = 0xFF

	cmdConnect = 0x01

	atypIPv4   = 0x01
	atypDomain = 0x03
	atypIPv6   = 0x04

	repSuccess             = 0x00
	repGeneralFailure      = 0x01
	repCommandNotSupported = 0x07
	repAddressNotSupported = 0x08
)

var errUnsupportedBindAddr = errors.New("unsupported bind address")

func process(conn net.Conn) error {
	defer slog.Info("connection closed", "addr", conn.RemoteAddr().String())
	defer conn.Close()

	// 1. negotiating authing method
	if err := negotiateNoAuth(conn); err != nil {
		return err
	}

	// 2. get destination address
	dst_addr, err := readConnectRequest(conn)
	if err != nil {
		return err
	}

	// 3. connect to dst_addr
	remConn, err := net.Dial("tcp", dst_addr)
	if err != nil {
		if err := writeReply(conn, repGeneralFailure, nil); err != nil {
			return fmt.Errorf("reply connection failure %w", err)
		}
		return fmt.Errorf("dial %s: %w", dst_addr, err)
	}
	defer remConn.Close()

	// 4. reply connection success
	if err := writeReply(conn, repSuccess, remConn.LocalAddr()); err != nil {
		if errors.Is(err, errUnsupportedBindAddr) {
			if replyErr := writeReply(conn, repAddressNotSupported, nil); replyErr != nil {
				return fmt.Errorf("reply unsupported bind address: %w", replyErr)
			}
		}
		return fmt.Errorf("reply connection success %w", err)
	}

	// 5. relaying data between conn and remConn
	slog.Info("connection established", "client_addr", conn.RemoteAddr().String(), "target_addr", dst_addr)
	relay(conn, remConn)
	return nil
}

func negotiateNoAuth(conn net.Conn) error {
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

	if buf[0] != socksVersion {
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
		if method == methodNoAuth {
			found = true
		}
	}

	//  method reply
	//  +----+--------+
	//  |VER | METHOD |
	//  +----+--------+
	//  | 1  |   1    |
	//  +----+--------+
	if !found {
		if _, err := conn.Write([]byte{socksVersion, methodNotAcceptable}); err != nil {
			return fmt.Errorf("write socks5 method: %w", err)
		}
		return fmt.Errorf("no acceptable auth method")
	}

	if _, err := conn.Write([]byte{socksVersion, methodNoAuth}); err != nil {
		return fmt.Errorf("write socks5 method: %w", err)
	}

	return nil
}

func readConnectRequest(conn net.Conn) (string, error) {
	//  requests
	//  +----+-----+-------+------+----------+----------+
	//  |VER | CMD |  RSV  | ATYP | DST.ADDR | DST.PORT |
	//  +----+-----+-------+------+----------+----------+
	//  | 1  |  1  | X'00' |  1   | Variable |    2     |
	//  +----+-----+-------+------+----------+----------+
	buf := make([]byte, 256)

	if _, err := io.ReadFull(conn, buf[:4]); err != nil {
		return "", fmt.Errorf("read socks5 request header: %w", err)
	}
	ver, cmd, rsv, atyp := buf[0], buf[1], buf[2], buf[3]
	if ver != socksVersion {
		if err := writeReply(conn, repGeneralFailure, nil); err != nil {
			return "", fmt.Errorf("reply unsupported request version %w", err)
		}
		return "", fmt.Errorf("unsupported request version: %d", ver)
	}
	if rsv != 0x00 {
		if err := writeReply(conn, repGeneralFailure, nil); err != nil {
			return "", fmt.Errorf("reply bad reserved field %w", err)
		}
		return "", fmt.Errorf("bad reserved field: %d", rsv)
	}

	if cmd != cmdConnect {
		if err := writeReply(conn, repCommandNotSupported, nil); err != nil {
			return "", fmt.Errorf("reply unsupported command %w", err)
		}
		return "", fmt.Errorf("unsupported command: %d", cmd)
	}

	var host string
	switch atyp {
	case atypIPv4:
		if _, err := io.ReadFull(conn, buf[:4]); err != nil {
			return "", fmt.Errorf("read socks5 ipv4 addr: %w", err)
		}
		host = net.IP(buf[:4]).String()
	case atypDomain:
		if _, err := io.ReadFull(conn, buf[:1]); err != nil {
			return "", fmt.Errorf("read socks5 domain name length: %w", err)
		}
		domainNameLen := int(buf[0])
		if _, err := io.ReadFull(conn, buf[:domainNameLen]); err != nil {
			return "", fmt.Errorf("read socks5 domain name: %w", err)
		}
		host = string(buf[:domainNameLen])
	case atypIPv6:
		if _, err := io.ReadFull(conn, buf[:16]); err != nil {
			return "", fmt.Errorf("read socks5 ipv6 addr: %w", err)
		}
		host = net.IP(buf[:16]).String()
	default:
		if err := writeReply(conn, repAddressNotSupported, nil); err != nil {
			return "", fmt.Errorf("reply unsupported address type %w", err)
		}

		return "", fmt.Errorf("unsupported address type: %d", atyp)
	}

	if _, err := io.ReadFull(conn, buf[:2]); err != nil {
		return "", fmt.Errorf("read socks5 port: %w", err)
	}

	port := binary.BigEndian.Uint16(buf[:2])
	addr := net.JoinHostPort(host, strconv.Itoa(int(port)))
	return addr, nil
}

func writeReply(conn net.Conn, rep byte, addr net.Addr) error {
	//  Replies
	//  +----+-----+-------+------+----------+----------+
	//  |VER | REP |  RSV  | ATYP | BND.ADDR | BND.PORT |
	//  +----+-----+-------+------+----------+----------+
	//  | 1  |  1  | X'00' |  1   | Variable |    2     |
	//  +----+-----+-------+------+----------+----------+

	reply, err := makeReply(rep, addr)
	if err != nil {
		return err
	}

	_, err = conn.Write(reply)
	return err
}

func makeReply(rep byte, addr net.Addr) ([]byte, error) {
	reply := []byte{socksVersion, rep, 0x00}
	if rep != repSuccess { // unsuccessful, provide an fake IPv4 address
		reply = append(reply, atypIPv4, 0x00, 0x00, 0x00, 0x00)
		reply = binary.BigEndian.AppendUint16(reply, 0)
		return reply, nil
	}

	tcpAddr, ok := addr.(*net.TCPAddr)
	if !ok { // bad address
		return nil, fmt.Errorf("%w: %v", errUnsupportedBindAddr, addr)
	}

	if ip := tcpAddr.IP.To4(); ip != nil { // IPv4
		reply = append(reply, atypIPv4)
		reply = append(reply, ip...)
		reply = binary.BigEndian.AppendUint16(reply, uint16(tcpAddr.Port))
	} else if ip := tcpAddr.IP.To16(); ip != nil { // IPv6
		reply = append(reply, atypIPv6)
		reply = append(reply, ip...)
		reply = binary.BigEndian.AppendUint16(reply, uint16(tcpAddr.Port))
	} else { // Error
		return nil, fmt.Errorf("%w: %v", errUnsupportedBindAddr, tcpAddr.IP)
	}

	return reply, nil
}

func relay(conn, remConn net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)

	proxy := func(dst net.Conn, src net.Conn) {
		defer wg.Done()

		_, _ = io.Copy(dst, src)
		if tcpConn, ok := dst.(*net.TCPConn); ok {
			_ = tcpConn.CloseWrite()
		}
	}

	go proxy(conn, remConn)
	go proxy(remConn, conn)

	wg.Wait()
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
