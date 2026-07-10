package main

import (
	"context"
	"net"
	"testing"
	"time"

	"network-toolkit/internal/dns"
)

func TestCacheRRsHonorTTL(t *testing.T) {
	c := newDNSCache()
	c.putRRs([]dns.RR{{
		Name:  "example.com.",
		Type:  dns.A,
		Class: dns.ClassIN,
		TTL:   1,
		RData: net.IPv4(192, 0, 2, 1),
	}})

	rrs, ok := c.getRRs("EXAMPLE.com", dns.A, dns.ClassIN)
	if !ok {
		t.Fatal("getRRs() missed fresh record")
	}
	if len(rrs) != 1 || rrs[0].TTL == 0 || !rrs[0].RData.(net.IP).Equal(net.IPv4(192, 0, 2, 1)) {
		t.Fatalf("rrs = %+v, want one fresh A record", rrs)
	}

	time.Sleep(1100 * time.Millisecond)
	if _, ok := c.getRRs("example.com.", dns.A, dns.ClassIN); ok {
		t.Fatal("getRRs() hit expired record")
	}
}

func TestCacheRRsDeduplicate(t *testing.T) {
	c := newDNSCache()
	rr := dns.RR{
		Name:  "example.com.",
		Type:  dns.A,
		Class: dns.ClassIN,
		TTL:   60,
		RData: net.IPv4(192, 0, 2, 1),
	}
	c.putRRs([]dns.RR{rr})
	c.putRRs([]dns.RR{rr})

	rrs, ok := c.getRRs("example.com.", dns.A, dns.ClassIN)
	if !ok {
		t.Fatal("getRRs() missed record")
	}
	if len(rrs) != 1 {
		t.Fatalf("record count = %d, want 1", len(rrs))
	}
}

func TestCacheNXDOMAINUsesRFC2308TTL(t *testing.T) {
	c := newDNSCache()
	soa := dns.RR{
		Name:  "example.com.",
		Type:  dns.SOA,
		Class: dns.ClassIN,
		TTL:   60,
		RData: dns.SOAData{Minimum: 1},
	}
	c.putNXDOMAIN("missing.example.com.", dns.ClassIN, nil, &soa)

	entry, ok := c.getNXDOMAIN("missing.example.com.", dns.ClassIN)
	if !ok {
		t.Fatal("getNXDOMAIN() missed fresh negative cache entry")
	}
	if entry.soa == nil || entry.soa.TTL != 1 {
		t.Fatalf("SOA = %+v, want TTL 1 from min(SOA TTL, SOA minimum)", entry.soa)
	}

	time.Sleep(1100 * time.Millisecond)
	if _, ok := c.getNXDOMAIN("missing.example.com.", dns.ClassIN); ok {
		t.Fatal("getNXDOMAIN() hit expired entry")
	}
}

func TestCacheNODATAUsesRFC2308TTL(t *testing.T) {
	c := newDNSCache()
	soa := dns.RR{
		Name:  "example.com.",
		Type:  dns.SOA,
		Class: dns.ClassIN,
		TTL:   60,
		RData: dns.SOAData{Minimum: 1},
	}
	c.putNODATA("example.com.", dns.MX, dns.ClassIN, nil, &soa)

	entry, ok := c.getNODATA("EXAMPLE.com", dns.MX, dns.ClassIN)
	if !ok {
		t.Fatal("getNODATA() missed fresh negative cache entry")
	}
	if entry.soa == nil || entry.soa.TTL != 1 {
		t.Fatalf("SOA = %+v, want TTL 1 from min(SOA TTL, SOA minimum)", entry.soa)
	}
	if _, ok := c.getNODATA("example.com.", dns.A, dns.ClassIN); ok {
		t.Fatal("getNODATA() hit different type")
	}

	time.Sleep(1100 * time.Millisecond)
	if _, ok := c.getNODATA("example.com.", dns.MX, dns.ClassIN); ok {
		t.Fatal("getNODATA() hit expired entry")
	}
}

func TestResolveFromCacheReturnsNODATA(t *testing.T) {
	oldCache := cache
	cache = newDNSCache()
	t.Cleanup(func() {
		cache = oldCache
	})

	soa := dns.RR{
		Name:  "example.com.",
		Type:  dns.SOA,
		Class: dns.ClassIN,
		TTL:   60,
		RData: dns.SOAData{Minimum: 60},
	}
	cache.putNODATA("example.com.", dns.MX, dns.ClassIN, []dns.RR{
		cnameRR("alias.example.com.", "example.com."),
	}, &soa)
	state := testState("example.com.")
	state.qtype = dns.MX

	result, ok, err := resolveFromCache(&state)
	if err != nil {
		t.Fatalf("resolveFromCache() error = %v", err)
	}
	if !ok || result.Status != ResolveNODATA || result.SOA == nil || len(result.CNAMEs) != 1 {
		t.Fatalf("result = %+v, ok = %v, want cached NODATA with SOA and CNAME", result, ok)
	}
}

func TestResolveFromCacheFollowsCachedCNAME(t *testing.T) {
	oldCache := cache
	oldRootServers := rootServers
	cache = newDNSCache()
	rootServers = []net.IP{net.ParseIP("127.0.0.1")}
	t.Cleanup(func() {
		cache = oldCache
		rootServers = oldRootServers
	})

	cache.putRRs([]dns.RR{
		{Name: "www.example.com.", Type: dns.CNAME, Class: dns.ClassIN, TTL: 60, RData: "target.example.com."},
		{Name: "target.example.com.", Type: dns.A, Class: dns.ClassIN, TTL: 60, RData: net.IPv4(192, 0, 2, 1)},
	})
	state := testState("www.example.com.")

	result, ok, err := resolveFromCache(&state)
	if err != nil {
		t.Fatalf("resolveFromCache() error = %v", err)
	}
	if ok {
		t.Fatal("first resolveFromCache() unexpectedly returned final result")
	}
	result, ok, err = resolveFromCache(&state)
	if err != nil {
		t.Fatalf("resolveFromCache() second error = %v", err)
	}
	if !ok || result.Status != ResolveOK || len(result.Answers) != 2 {
		t.Fatalf("result = %+v, ok = %v, want CNAME + A cached result", result, ok)
	}
}

func TestCachedDelegationChoosesClosestZone(t *testing.T) {
	oldCache := cache
	cache = newDNSCache()
	t.Cleanup(func() {
		cache = oldCache
	})

	cache.putRRs([]dns.RR{
		{Name: "com.", Type: dns.NS, Class: dns.ClassIN, TTL: 60, RData: "ns.com."},
		{Name: "example.com.", Type: dns.NS, Class: dns.ClassIN, TTL: 60, RData: "ns.example.com."},
	})

	d, ok := cachedDelegation(rootZoneCut, "www.example.com.")
	if !ok {
		t.Fatal("cachedDelegation() missed cached NS")
	}
	if !sameName(d.zoneCut, "example.com.") || len(d.ns) != 1 || d.ns[0].RData != "ns.example.com." {
		t.Fatalf("delegation = %+v, want example.com. NS", d)
	}
}

func TestServersForDelegationUsesCachedNSAddress(t *testing.T) {
	oldCache := cache
	cache = newDNSCache()
	t.Cleanup(func() {
		cache = oldCache
	})

	cache.putRRs([]dns.RR{{
		Name:  "ns.example.com.",
		Type:  dns.A,
		Class: dns.ClassIN,
		TTL:   60,
		RData: net.IPv4(192, 0, 2, 53),
	}})
	state := testState("www.example.com.")

	servers, err := (&resolver{}).serversForDelegation(context.Background(), delegation{
		zoneCut: "example.com.",
		ns:      []dns.RR{nsRR("example.com.", "ns.example.com.")},
	}, nil, &state)
	if err != nil {
		t.Fatalf("serversForDelegation() error = %v", err)
	}
	if len(servers) != 1 || !servers[0].Equal(net.IPv4(192, 0, 2, 53)) {
		t.Fatalf("servers = %v, want cached NS address", servers)
	}
}

func TestAdvanceWithCachedDelegationUpdatesServers(t *testing.T) {
	oldCache := cache
	oldRootServers := rootServers
	cache = newDNSCache()
	rootServers = []net.IP{net.ParseIP("127.0.0.1")}
	t.Cleanup(func() {
		cache = oldCache
		rootServers = oldRootServers
	})

	cache.putRRs([]dns.RR{
		{Name: "example.com.", Type: dns.NS, Class: dns.ClassIN, TTL: 60, RData: "ns.example.com."},
		{Name: "ns.example.com.", Type: dns.A, Class: dns.ClassIN, TTL: 60, RData: net.IPv4(192, 0, 2, 53)},
	})
	state := testState("www.example.com.")

	if err := (&resolver{}).advanceWithCachedDelegation(context.Background(), &state); err != nil {
		t.Fatalf("advanceWithCachedDelegation() error = %v", err)
	}
	if !sameName(state.currentZoneCut, "example.com.") {
		t.Fatalf("currentZoneCut = %s, want example.com.", state.currentZoneCut)
	}
	if len(state.servers) != 1 || !state.servers[0].Equal(net.IPv4(192, 0, 2, 53)) {
		t.Fatalf("servers = %v, want cached NS server", state.servers)
	}
}
