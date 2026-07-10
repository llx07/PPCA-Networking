package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"log/slog"
	"net"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"network-toolkit/internal/dns"
)

var verboseMode bool

func verboseLog(msg string, args ...any) {
	if verboseMode {
		slog.Info(msg, args...)
	}
}

func loadRootServers(rootFile string) ([]net.IP, error) {
	file, err := os.Open(rootFile)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	re := regexp.MustCompile(`^(\S+)\s+\d+\s+(A|AAAA|NS)\s+(\S+)$`)
	var servers []net.IP
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, ";") {
			continue
		}
		m := re.FindStringSubmatch(line)
		if m == nil {
			continue
		}

		typ, ip := m[2], m[3]
		if typ == "A" || typ == "AAAA" {
			parsed := net.ParseIP(ip)
			if parsed != nil {
				servers = append(servers, parsed)
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if len(servers) == 0 {
		return nil, errors.New("root hints did not contain any usable A/AAAA records")
	}
	return servers, nil
}

func serveUDP(ctx context.Context, addr *net.UDPAddr, verbose bool) error {
	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		return err
	}
	defer conn.Close()

	slog.Info("dns resolver listening", "addr", conn.LocalAddr())
	buf := make([]byte, 4096)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := conn.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
			return err
		}

		n, client, err := conn.ReadFromUDP(buf)
		if err != nil {
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				continue
			}
			return err
		}

		packet := append([]byte(nil), buf[:n]...)
		go func() {
			resp, summary, err := handleQueryPacket(packet)
			if err != nil {
				if verbose {
					slog.Warn("dns query failed", "client", client, "err", err)
				}
				return
			}
			if verbose {
				slog.Info("dns query handled",
					"client", client,
					"name", summary.Name,
					"type", summary.QType,
					"class", summary.QClass,
					"rcode", summary.RCode,
					"answers", summary.Answers,
					"authorities", summary.Authorities,
					"additionals", summary.Additionals,
					"truncated", summary.Truncated,
					"error", summary.Error,
					"bytes", len(resp))
			}
			if _, err := conn.WriteToUDP(resp, client); err != nil && verbose {
				slog.Warn("dns response write failed", "client", client, "err", err)
			}
		}()
	}
}

type querySummary struct {
	Name        string
	QType       dns.Type
	QClass      dns.Class
	RCode       dns.RCode
	Answers     int
	Authorities int
	Additionals int
	Truncated   bool
	Error       string
}

func handleQueryPacket(packet []byte) ([]byte, querySummary, error) {
	req, err := dns.Unmarshal(packet)
	if err != nil {
		return nil, querySummary{}, err
	}

	resp := dns.Message{
		ID:        req.ID,
		QR:        true,
		Opcode:    req.Opcode,
		RD:        req.RD,
		RA:        true,
		Questions: slices.Clone(req.Questions),
	}
	if req.QR || req.Opcode != dns.OpcodeQuery || len(req.Questions) != 1 {
		resp.RCode = dns.FORMERR
		return marshalUDPResponse(resp)
	}

	question := req.Questions[0]
	summary := querySummary{
		Name:   question.Name,
		QType:  question.Type,
		QClass: question.Class,
	}
	if question.Class != dns.ClassIN {
		resp.RCode = dns.NOTIMP
		return marshalUDPResponse(resp, summary)
	}

	result, err := Resolve(question.Name, question.Type)
	if err != nil {
		resp.RCode = dns.SERVFAIL
		summary.Error = err.Error()
		return marshalUDPResponse(resp, summary)
	}

	switch result.Status {
	case ResolveOK:
		resp.RCode = dns.NOERROR
		resp.Answers = slices.Clone(result.Answers)
	case ResolveNXDOMAIN:
		resp.RCode = dns.NXDOMAIN
		resp.Answers = slices.Clone(result.CNAMEs)
		if result.SOA != nil {
			resp.Authorities = []dns.RR{*result.SOA}
		}
	case ResolveNODATA:
		resp.RCode = dns.NOERROR
		resp.Answers = slices.Clone(result.CNAMEs)
		if result.SOA != nil {
			resp.Authorities = []dns.RR{*result.SOA}
		}
	default:
		resp.RCode = dns.SERVFAIL
	}

	return marshalUDPResponse(resp, summary)
}

func marshalUDPResponse(resp dns.Message, summary ...querySummary) ([]byte, querySummary, error) {
	info := querySummary{}
	if len(summary) > 0 {
		info = summary[0]
	}
	info.RCode = resp.RCode
	info.Answers = len(resp.Answers)
	info.Authorities = len(resp.Authorities)
	info.Additionals = len(resp.Additionals)

	wire, err := resp.Marshal()
	if err != nil {
		return nil, info, err
	}
	if len(wire) <= 512 {
		info.Truncated = resp.TC
		return wire, info, nil
	}

	resp.TC = true
	resp.Answers = nil
	resp.Authorities = nil
	resp.Additionals = nil
	info.Truncated = true
	info.Answers = 0
	info.Authorities = 0
	info.Additionals = 0
	wire, err = resp.Marshal()
	return wire, info, err
}

func main() {
	var listen string
	var port int
	var rootFile string
	var verbose bool

	flag.StringVar(&listen, "listen", "127.0.0.1", "Listen address")
	flag.IntVar(&port, "port", 5353, "port")
	flag.StringVar(&rootFile, "root", "root.hints", "Root hints file")
	flag.BoolVar(&verbose, "verbose", false, "verbose mode")
	flag.Parse()
	verboseMode = verbose

	servers, err := loadRootServers(rootFile)
	if err != nil {
		slog.Error("root.hints load failed", "file", rootFile, "err", err)
		return
	}
	rootServers = servers

	if verbose {
		slog.Info("root servers", "ip", rootServers)
	}

	addr := &net.UDPAddr{IP: net.ParseIP(listen), Port: port}
	if addr.IP == nil {
		slog.Error("invalid listen address", "listen", listen)
		return
	}
	if err := serveUDP(context.Background(), addr, verbose); err != nil {
		slog.Error("dns resolver stopped", "err", err)
	}
}
