package main

import (
	"context"
	"net"
	"strings"
	"testing"

	"network-toolkit/internal/dns"
)

func TestClassifyResponseRejectsDifferentCNAMEs(t *testing.T) {
	state := testState("www.example.com.")
	resp := dns.Message{
		RCode: dns.NOERROR,
		Answers: []dns.RR{
			cnameRR("www.example.com.", "a.example.com."),
			cnameRR("www.example.com.", "b.example.com."),
		},
	}

	if got := classifyResponse(resp, &state); got != dns.TryNext {
		t.Fatalf("classifyResponse() = %v, want TryNext", got)
	}
}

func TestClassifyResponseAcceptsDuplicateSameCNAME(t *testing.T) {
	state := testState("www.example.com.")
	resp := dns.Message{
		RCode: dns.NOERROR,
		Answers: []dns.RR{
			cnameRR("www.example.com.", "target.example.com."),
			cnameRR("www.example.com.", "target.example.com."),
		},
	}

	if got := classifyResponse(resp, &state); got != dns.Ok {
		t.Fatalf("classifyResponse() = %v, want Ok", got)
	}
}

func TestClassifyNXDOMAINAuthority(t *testing.T) {
	tests := []struct {
		name string
		resp dns.Message
		want dns.QueryDecision
	}{
		{
			name: "aa without soa",
			resp: dns.Message{RCode: dns.NXDOMAIN, AA: true},
			want: dns.Ok,
		},
		{
			name: "covering soa",
			resp: dns.Message{RCode: dns.NXDOMAIN, Authorities: []dns.RR{
				soaRR("example.com."),
			}},
			want: dns.Ok,
		},
		{
			name: "non covering soa",
			resp: dns.Message{RCode: dns.NXDOMAIN, Authorities: []dns.RR{
				soaRR("example.net."),
			}},
			want: dns.TryNext,
		},
		{
			name: "no authority",
			resp: dns.Message{RCode: dns.NXDOMAIN},
			want: dns.TryNext,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			state := testState("missing.example.com.")
			if got := classifyResponse(tt.resp, &state); got != tt.want {
				t.Fatalf("classifyResponse() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestLegalDelegations(t *testing.T) {
	rrs := []dns.RR{
		nsRR("example.com.", "ns1.example.com."),
		nsRR("net.", "ns1.net."),
		nsRR(".", "a.root-servers.net."),
	}

	got := legalDelegations(rrs, "com.", "www.example.com.")
	if len(got) != 1 {
		t.Fatalf("legalDelegations() count = %d, want 1", len(got))
	}
	if !sameName(got[0].zoneCut, "example.com.") {
		t.Fatalf("zoneCut = %s, want example.com.", got[0].zoneCut)
	}
}

func TestConsumeResponseFollowsCNAMEThenFindsAnswer(t *testing.T) {
	state := testState("www.example.com.")
	resp := dns.Message{
		RCode: dns.NOERROR,
		Answers: []dns.RR{
			cnameRR("www.example.com.", "target.example.com."),
			aRR("target.example.com.", "192.0.2.1"),
		},
	}

	result, done, err := (&resolver{}).consumeResponse(context.Background(), resp, &state)
	if err != nil {
		t.Fatalf("consumeResponse() error = %v", err)
	}
	if !done {
		t.Fatal("consumeResponse() done = false, want true")
	}
	if result.Status != ResolveOK {
		t.Fatalf("status = %v, want ResolveOK", result.Status)
	}
	if len(result.CNAMEs) != 1 {
		t.Fatalf("CNAME count = %d, want 1", len(result.CNAMEs))
	}
	if len(result.Answers) != 2 {
		t.Fatalf("answer count = %d, want CNAME + A", len(result.Answers))
	}
}

func TestServersForDelegationRejectsNSProxyLoop(t *testing.T) {
	state := testState("www.example.com.")
	state.nsProxies["ns1.example.com."] = true

	_, err := (&resolver{}).serversForDelegation(context.Background(), delegation{
		zoneCut: "example.com.",
		ns:      []dns.RR{nsRR("example.com.", "ns1.example.com.")},
	}, nil, &state)
	if err == nil || !strings.Contains(err.Error(), "NS proxy loop") {
		t.Fatalf("serversForDelegation() error = %v, want proxy loop error", err)
	}
}

func testState(name string) resolveState {
	return resolveState{
		originalName:   name,
		currentName:    name,
		currentZoneCut: rootZoneCut,
		qtype:          dns.A,
		servers:        []net.IP{net.ParseIP("127.0.0.1")},
		nsProxies:      map[string]bool{},
	}
}

func cnameRR(name, target string) dns.RR {
	return dns.RR{Name: name, Type: dns.CNAME, Class: dns.ClassIN, TTL: 60, RData: target}
}

func aRR(name, ip string) dns.RR {
	return dns.RR{Name: name, Type: dns.A, Class: dns.ClassIN, TTL: 60, RData: net.ParseIP(ip)}
}

func nsRR(zone, ns string) dns.RR {
	return dns.RR{Name: zone, Type: dns.NS, Class: dns.ClassIN, TTL: 60, RData: ns}
}

func soaRR(zone string) dns.RR {
	return dns.RR{
		Name:  zone,
		Type:  dns.SOA,
		Class: dns.ClassIN,
		TTL:   60,
		RData: dns.SOAData{
			MName:   "ns1." + zone,
			RName:   "hostmaster." + zone,
			Serial:  1,
			Refresh: 3600,
			Retry:   600,
			Expire:  86400,
			Minimum: 60,
		},
	}
}
