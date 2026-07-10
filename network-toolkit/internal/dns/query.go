package dns

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	defaultPort         = 53
	defaultTimeout      = 3 * time.Second
	defaultQueryStagger = 50 * time.Millisecond
)

type QueryDecision int

const (
	Ok QueryDecision = iota
	TryNext
	Abort
)

var (
	ErrQueryAborted     = errors.New("dns query aborted")
	ErrNoServerAccepted = errors.New("no DNS server accepted the query")
)

type QueryCallback func(server net.IP, resp Message) QueryDecision

type QueryAttemptCallback func(server net.IP) QueryDecision

type QueryOptions struct {
	Port      int
	Timeout   time.Duration
	Stagger   time.Duration
	OnAttempt QueryAttemptCallback
}

func Query(server net.IP, msg Message) (Message, error) {
	return query(context.Background(), server, msg, QueryOptions{})
}

func QueryServers(servers []net.IP, msg Message, callback QueryCallback) (Message, error) {
	return QueryServersContext(context.Background(), servers, msg, callback, QueryOptions{})
}

func QueryServersContext(ctx context.Context, servers []net.IP,
	msg Message, callback QueryCallback, opts QueryOptions) (Message, error) {
	if len(servers) == 0 {
		return Message{}, ErrNoServerAccepted
	}
	if callback == nil {
		callback = func(net.IP, Message) QueryDecision { return Ok }
	}
	opts = normalizeQueryOptions(opts)

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	type result struct {
		server net.IP
		msg    Message
		err    error
	}

	order := slices.Clone(servers)
	rand.Shuffle(len(order), func(i, j int) {
		order[i], order[j] = order[j], order[i]
	})

	results := make(chan result, len(order))
	go func() {
		var wg sync.WaitGroup
		defer func() {
			wg.Wait()
			close(results)
		}()

		for i, server := range order {
			if i > 0 && opts.Stagger > 0 {
				timer := time.NewTimer(opts.Stagger)
				select {
				case <-ctx.Done():
					timer.Stop()
					return
				case <-timer.C:
				}
			}
			select {
			case <-ctx.Done():
				return
			default:
			}
			if opts.OnAttempt != nil {
				switch opts.OnAttempt(server) {
				case Ok:
				case Abort:
					select {
					case results <- result{server: server, err: ErrQueryAborted}:
					case <-ctx.Done():
					}
					cancel()
					return
				case TryNext:
					continue
				default:
					continue
				}
			}

			wg.Add(1)
			go func(server net.IP) {
				defer wg.Done()
				resp, err := query(ctx, server, msg, opts)
				select {
				case results <- result{server: server, msg: resp, err: err}:
				case <-ctx.Done():
				}
			}(server)
		}
	}()

	var lastErr error
	for result := range results {
		if result.err != nil {
			if errors.Is(result.err, ErrQueryAborted) {
				cancel()
				return Message{}, ErrQueryAborted
			}
			lastErr = result.err
			continue
		}

		switch callback(result.server, result.msg) {
		case Ok:
			cancel()
			return result.msg, nil
		case Abort:
			cancel()
			return result.msg, ErrQueryAborted
		case TryNext:
			lastErr = fmt.Errorf("DNS response from %s rejected by callback", result.server)
		default:
			lastErr = fmt.Errorf("DNS response from %s rejected by unknown callback decision", result.server)
		}
	}

	if lastErr != nil {
		return Message{}, fmt.Errorf("%w: %v", ErrNoServerAccepted, lastErr)
	}
	return Message{}, ErrNoServerAccepted
}

func query(ctx context.Context, server net.IP, msg Message, opts QueryOptions) (Message, error) {
	opts = normalizeQueryOptions(opts)
	wire, err := msg.Marshal()
	if err != nil {
		return Message{}, err
	}

	remote := &net.UDPAddr{
		IP:   server,
		Port: opts.Port,
	}
	conn, err := net.ListenUDP("udp", nil)
	if err != nil {
		return Message{}, err
	}
	defer conn.Close()

	// check whether ctx was cancelled
	if err := ctx.Err(); err != nil {
		return Message{}, err
	}

	if _, err := conn.WriteToUDP(wire, remote); err != nil {
		return Message{}, err
	}

	deadline := time.Now().Add(opts.Timeout)
	buf := make([]byte, 1500)
	var resp Message
	for {
		// check whether ctx was cancelled, again
		if err := ctx.Err(); err != nil {
			return Message{}, err
		}

		readDeadline := time.Now().Add(100 * time.Millisecond)
		if readDeadline.After(deadline) {
			readDeadline = deadline
		}
		if err := conn.SetReadDeadline(readDeadline); err != nil {
			return Message{}, err
		}

		n, addr, err := conn.ReadFromUDP(buf)
		if err != nil {
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() && time.Now().Before(deadline) {
				continue
			}
			return Message{}, err
		}
		if !addr.IP.Equal(remote.IP) || addr.Port != remote.Port {
			continue
		}

		resp, err = validateResponse(buf[:n], msg)
		if err != nil {
			return Message{}, err
		}
		break
	}

	if resp.TC {
		resp, err = queryTCP(ctx, server, wire, msg, opts)
		if err != nil {
			return Message{}, err
		}
		if resp.TC {
			return Message{}, errors.New("dns TCP response is truncated")
		}
	}
	if resp.RCode != NOERROR && resp.RCode != NXDOMAIN {
		return Message{}, fmt.Errorf("dns response rcode %d from %s", resp.RCode, server)
	}
	return resp, nil
}

func queryTCP(ctx context.Context, server net.IP, wire []byte,
	query Message, opts QueryOptions) (Message, error) {
	if len(wire) > 0xffff {
		return Message{}, errors.New("dns TCP query message too long")
	}

	dialer := net.Dialer{Timeout: opts.Timeout}
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(server.String(), fmt.Sprint(opts.Port)))
	if err != nil {
		return Message{}, err
	}
	defer conn.Close()

	if err := ctx.Err(); err != nil {
		return Message{}, err
	}
	if err := conn.SetDeadline(time.Now().Add(opts.Timeout)); err != nil {
		return Message{}, err
	}
	if addr, ok := conn.RemoteAddr().(*net.TCPAddr); !ok || !addr.IP.Equal(server) || addr.Port != opts.Port {
		return Message{}, fmt.Errorf("dns TCP response remote mismatch: got %v, want %s:%d",
			conn.RemoteAddr(), server, opts.Port)
	}

	prefixed := binary.BigEndian.AppendUint16(nil, uint16(len(wire)))
	prefixed = append(prefixed, wire...)
	if _, err := io.Copy(conn, bytes.NewReader(prefixed)); err != nil {
		return Message{}, err
	}

	var sizeBuf [2]byte
	if _, err := io.ReadFull(conn, sizeBuf[:]); err != nil {
		return Message{}, err
	}
	size := binary.BigEndian.Uint16(sizeBuf[:])
	buf := make([]byte, size)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return Message{}, err
	}
	return validateResponse(buf, query)
}

func validateResponse(wire []byte, query Message) (Message, error) {
	resp, err := Unmarshal(wire)
	if err != nil {
		return Message{}, err
	}
	if !resp.QR {
		return Message{}, errors.New("dns response QR is not set")
	}
	if resp.ID != query.ID {
		return Message{}, fmt.Errorf("dns response id mismatch: got %d, want %d", resp.ID, query.ID)
	}
	if !sameQuestions(resp.Questions, query.Questions) {
		return Message{}, fmt.Errorf("dns response questions mismatch: got %v, want %v",
			resp.Questions, query.Questions)
	}
	return resp, nil
}

func sameQuestions(a, b []Question) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !sameQuestion(a[i], b[i]) {
			return false
		}
	}
	return true
}

func sameQuestion(a, b Question) bool {
	return normalizeQuestionName(a.Name) == normalizeQuestionName(b.Name) &&
		a.Type == b.Type &&
		a.Class == b.Class
}

func normalizeQuestionName(name string) string {
	return strings.ToLower(strings.TrimSuffix(name, "."))
}

func normalizeQueryOptions(opts QueryOptions) QueryOptions {
	if opts.Port == 0 {
		opts.Port = defaultPort
	}
	if opts.Timeout == 0 {
		opts.Timeout = defaultTimeout
	}
	if opts.Stagger == 0 {
		opts.Stagger = defaultQueryStagger
	}
	return opts
}
