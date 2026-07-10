package dns

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestQueryRejectsBadResponseMetadata(t *testing.T) {
	queryMsg := NewQuery(0x1234, "example.com", A)

	tests := []struct {
		name    string
		mutate  func(*Message)
		wantErr string
	}{
		{
			name: "qr",
			mutate: func(resp *Message) {
				resp.QR = false
			},
			wantErr: "QR",
		},
		{
			name: "id",
			mutate: func(resp *Message) {
				resp.ID++
			},
			wantErr: "id mismatch",
		},
		{
			name: "question",
			mutate: func(resp *Message) {
				resp.Questions[0].Type = AAAA
			},
			wantErr: "questions mismatch",
		},
		{
			name: "rcode",
			mutate: func(resp *Message) {
				resp.RCode = SERVFAIL
			},
			wantErr: "rcode",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, port := startUDPQueryServer(t, func(req Message) Message {
				resp := responseFor(req)
				tt.mutate(&resp)
				return resp
			})

			_, err := query(testContext(t), net.ParseIP("127.0.0.1"), queryMsg, QueryOptions{
				Port:    port,
				Timeout: time.Second,
			})
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("query() error = %v, want containing %q", err, tt.wantErr)
			}
		})
	}
}

func TestQueryRetriesTruncatedUDPOverTCP(t *testing.T) {
	queryMsg := NewQuery(0x1234, "example.com", A)

	udpConn, tcpListener, port := startUDPAndTCPServers(t)
	var tcpQueries atomic.Int32

	go func() {
		buf := make([]byte, 1500)
		n, addr, err := udpConn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		req, err := Unmarshal(buf[:n])
		if err != nil {
			return
		}
		resp := responseFor(req)
		resp.TC = true
		wire, err := resp.Marshal()
		if err != nil {
			return
		}
		_, _ = udpConn.WriteToUDP(wire, addr)
	}()

	go func() {
		conn, err := tcpListener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		tcpQueries.Add(1)

		reqWire, err := readTCPDNSMessage(conn)
		if err != nil {
			return
		}
		req, err := Unmarshal(reqWire)
		if err != nil {
			return
		}

		resp := responseFor(req)
		resp.Answers = []RR{{
			Name:  "example.com.",
			Type:  A,
			Class: ClassIN,
			TTL:   60,
			RData: net.IPv4(192, 0, 2, 1),
		}}
		wire, err := resp.Marshal()
		if err != nil {
			return
		}
		respWire := binary.BigEndian.AppendUint16(nil, uint16(len(wire)))
		respWire = append(respWire, wire...)
		_, _ = conn.Write(respWire)
	}()

	resp, err := query(testContext(t), net.ParseIP("127.0.0.1"), queryMsg, QueryOptions{
		Port:    port,
		Timeout: time.Second,
	})
	if err != nil {
		t.Fatalf("query() error = %v", err)
	}
	if tcpQueries.Load() != 1 {
		t.Fatalf("TCP query count = %d, want 1", tcpQueries.Load())
	}
	if resp.TC {
		t.Fatal("query() returned truncated TCP response")
	}
	if len(resp.Answers) != 1 {
		t.Fatalf("answer count = %d, want 1", len(resp.Answers))
	}
}

func TestQueryServersCallbackDecisions(t *testing.T) {
	tests := []struct {
		name     string
		decision QueryDecision
		wantErr  error
	}{
		{name: "ok", decision: Ok},
		{name: "try next", decision: TryNext, wantErr: ErrNoServerAccepted},
		{name: "abort", decision: Abort, wantErr: ErrQueryAborted},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, port := startUDPQueryServer(t, func(req Message) Message {
				return responseFor(req)
			})

			_, err := QueryServersContext(testContext(t), []net.IP{net.ParseIP("127.0.0.1")}, NewQuery(0x1234, "example.com", A), func(net.IP, Message) QueryDecision {
				return tt.decision
			}, QueryOptions{
				Port:    port,
				Timeout: time.Second,
				Stagger: time.Millisecond,
			})

			if tt.wantErr == nil {
				if err != nil {
					t.Fatalf("QueryServersContext() error = %v", err)
				}
				return
			}
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("QueryServersContext() error = %v, want %v", err, tt.wantErr)
			}
		})
	}
}

func TestQueryServersOnAttemptAbort(t *testing.T) {
	var attempts atomic.Int32

	_, err := QueryServersContext(testContext(t), []net.IP{
		net.ParseIP("127.0.0.1"),
		net.ParseIP("127.0.0.2"),
	}, NewQuery(0x1234, "example.com", A), nil, QueryOptions{
		Timeout: time.Second,
		Stagger: time.Millisecond,
		OnAttempt: func(net.IP) QueryDecision {
			attempts.Add(1)
			return Abort
		},
	})

	if !errors.Is(err, ErrQueryAborted) {
		t.Fatalf("QueryServersContext() error = %v, want %v", err, ErrQueryAborted)
	}
	if attempts.Load() != 1 {
		t.Fatalf("attempt count = %d, want 1", attempts.Load())
	}
}

func responseFor(req Message) Message {
	return Message{
		ID:        req.ID,
		QR:        true,
		Opcode:    req.Opcode,
		RD:        req.RD,
		RA:        true,
		RCode:     NOERROR,
		Questions: append([]Question(nil), req.Questions...),
	}
}

func startUDPQueryServer(t *testing.T, handler func(Message) Message) (*net.UDPConn, int) {
	t.Helper()

	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = conn.Close()
	})

	go func() {
		buf := make([]byte, 1500)
		n, addr, err := conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		req, err := Unmarshal(buf[:n])
		if err != nil {
			return
		}
		resp := handler(req)
		wire, err := resp.Marshal()
		if err != nil {
			return
		}
		_, _ = conn.WriteToUDP(wire, addr)
	}()

	return conn, conn.LocalAddr().(*net.UDPAddr).Port
}

func startUDPAndTCPServers(t *testing.T) (*net.UDPConn, net.Listener, int) {
	t.Helper()

	for range 10 {
		udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
		if err != nil {
			t.Fatal(err)
		}
		port := udpConn.LocalAddr().(*net.UDPAddr).Port

		tcpListener, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", fmt.Sprint(port)))
		if err != nil {
			_ = udpConn.Close()
			continue
		}

		t.Cleanup(func() {
			_ = udpConn.Close()
			_ = tcpListener.Close()
		})
		return udpConn, tcpListener, port
	}

	t.Fatal("could not bind UDP and TCP listeners on the same local port")
	return nil, nil, 0
}

func readTCPDNSMessage(r io.Reader) ([]byte, error) {
	var sizeBuf [2]byte
	if _, err := io.ReadFull(r, sizeBuf[:]); err != nil {
		return nil, err
	}
	size := binary.BigEndian.Uint16(sizeBuf[:])
	buf := make([]byte, size)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func testContext(t *testing.T) context.Context {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	t.Cleanup(cancel)
	return ctx
}
