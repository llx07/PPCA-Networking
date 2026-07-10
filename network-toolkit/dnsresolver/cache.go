package main

import (
	"net"
	"reflect"
	"sync"
	"time"

	"network-toolkit/internal/dns"
)

type cacheKey struct {
	name  string
	typ   dns.Type
	class dns.Class
}

type cachedRR struct {
	rr      dns.RR
	expires time.Time
}

type negativeCacheKey struct {
	name  string
	class dns.Class
}

type cachedNXDOMAIN struct {
	cnames  []dns.RR
	soa     *dns.RR
	expires time.Time
}

type cachedNODATA struct {
	cnames  []dns.RR
	soa     *dns.RR
	expires time.Time
}

type dnsCache struct {
	mu        sync.RWMutex
	rrs       map[cacheKey][]cachedRR
	nxdomains map[negativeCacheKey]cachedNXDOMAIN
	nodatas   map[cacheKey]cachedNODATA
}

var cache = newDNSCache()

func newDNSCache() *dnsCache {
	return &dnsCache{
		rrs:       make(map[cacheKey][]cachedRR),
		nxdomains: make(map[negativeCacheKey]cachedNXDOMAIN),
		nodatas:   make(map[cacheKey]cachedNODATA),
	}
}

func (c *dnsCache) getRRs(name string, typ dns.Type, class dns.Class) ([]dns.RR, bool) {
	key := cacheKey{normalizeName(name), typ, class}
	now := time.Now()

	c.mu.RLock()
	entries := append([]cachedRR(nil), c.rrs[key]...)
	c.mu.RUnlock()

	var out []dns.RR
	var kept []cachedRR
	for _, entry := range entries {
		if !entry.expires.After(now) {
			continue
		}
		ttl := ttlUntil(entry.expires)
		if ttl == 0 {
			continue
		}
		rr := cloneRR(entry.rr)
		rr.TTL = ttl
		out = append(out, rr)
		kept = append(kept, entry)
	}
	if len(out) == 0 {
		c.mu.Lock()
		delete(c.rrs, key)
		c.mu.Unlock()
		return nil, false
	}
	if len(kept) != len(entries) {
		c.mu.Lock()
		c.rrs[key] = kept
		c.mu.Unlock()
	}
	return out, true
}

func (c *dnsCache) putRRs(rrs []dns.RR) {
	now := time.Now()

	c.mu.Lock()
	defer c.mu.Unlock()
	for _, rr := range rrs {
		if rr.Class == 0 || rr.TTL == 0 {
			continue
		}
		key := cacheKey{normalizeName(rr.Name), rr.Type, rr.Class}
		rr = cloneRR(rr)
		var entries []cachedRR
		for _, entry := range c.rrs[key] {
			if !sameCachedRR(entry.rr, rr) {
				entries = append(entries, entry)
			}
		}
		c.rrs[key] = append(entries, cachedRR{
			rr:      rr,
			expires: now.Add(time.Duration(rr.TTL) * time.Second),
		})
	}
}

func (c *dnsCache) getNXDOMAIN(name string, class dns.Class) (cachedNXDOMAIN, bool) {
	key := negativeKey(name, class)
	now := time.Now()

	c.mu.RLock()
	entry, ok := c.nxdomains[key]
	c.mu.RUnlock()
	if !ok {
		return cachedNXDOMAIN{}, false
	}
	if !entry.expires.After(now) {
		c.mu.Lock()
		delete(c.nxdomains, key)
		c.mu.Unlock()
		return cachedNXDOMAIN{}, false
	}

	ttl := ttlUntil(entry.expires)
	if ttl == 0 {
		return cachedNXDOMAIN{}, false
	}
	entry.cnames = cloneRRs(entry.cnames)
	for i := range entry.cnames {
		if entry.cnames[i].TTL > ttl {
			entry.cnames[i].TTL = ttl
		}
	}
	if entry.soa != nil {
		soa := cloneRR(*entry.soa)
		soa.TTL = ttl
		entry.soa = &soa
	}
	return entry, true
}

func (c *dnsCache) putNXDOMAIN(name string, class dns.Class, cnames []dns.RR, soa *dns.RR) {
	if soa == nil {
		return
	}
	ttl := negativeTTL(*soa)
	if ttl == 0 {
		return
	}

	c.mu.Lock()
	c.nxdomains[negativeKey(name, class)] = cachedNXDOMAIN{
		cnames:  cloneRRs(cnames),
		soa:     cloneRRPtr(*soa),
		expires: time.Now().Add(time.Duration(ttl) * time.Second),
	}
	c.mu.Unlock()
}

func (c *dnsCache) getNODATA(name string, typ dns.Type, class dns.Class) (cachedNODATA, bool) {
	key := cacheKey{normalizeName(name), typ, class}
	now := time.Now()

	c.mu.RLock()
	entry, ok := c.nodatas[key]
	c.mu.RUnlock()
	if !ok {
		return cachedNODATA{}, false
	}
	if !entry.expires.After(now) {
		c.mu.Lock()
		delete(c.nodatas, key)
		c.mu.Unlock()
		return cachedNODATA{}, false
	}

	ttl := ttlUntil(entry.expires)
	if ttl == 0 {
		return cachedNODATA{}, false
	}
	entry.cnames = cloneRRs(entry.cnames)
	for i := range entry.cnames {
		if entry.cnames[i].TTL > ttl {
			entry.cnames[i].TTL = ttl
		}
	}
	if entry.soa != nil {
		soa := cloneRR(*entry.soa)
		soa.TTL = ttl
		entry.soa = &soa
	}
	return entry, true
}

func (c *dnsCache) putNODATA(name string, typ dns.Type, class dns.Class, cnames []dns.RR, soa *dns.RR) {
	if soa == nil {
		return
	}
	ttl := negativeTTL(*soa)
	if ttl == 0 {
		return
	}

	c.mu.Lock()
	c.nodatas[cacheKey{normalizeName(name), typ, class}] = cachedNODATA{
		cnames:  cloneRRs(cnames),
		soa:     cloneRRPtr(*soa),
		expires: time.Now().Add(time.Duration(ttl) * time.Second),
	}
	c.mu.Unlock()
}

func negativeTTL(soa dns.RR) uint32 {
	ttl := soa.TTL
	if data, ok := soa.RData.(dns.SOAData); ok && data.Minimum < ttl {
		ttl = data.Minimum
	}
	return ttl
}

func ttlUntil(t time.Time) uint32 {
	d := time.Until(t)
	if d <= 0 {
		return 0
	}
	return uint32((d + time.Second - time.Nanosecond) / time.Second)
}

func negativeKey(name string, class dns.Class) negativeCacheKey {
	return negativeCacheKey{normalizeName(name), class}
}

func cloneRRs(rrs []dns.RR) []dns.RR {
	out := make([]dns.RR, len(rrs))
	for i := range rrs {
		out[i] = cloneRR(rrs[i])
	}
	return out
}

func cloneRRPtr(rr dns.RR) *dns.RR {
	cp := cloneRR(rr)
	return &cp
}

func cloneRR(rr dns.RR) dns.RR {
	rr.Name = fqdn(rr.Name)
	switch data := rr.RData.(type) {
	case net.IP:
		rr.RData = append(net.IP(nil), data...)
	case []byte:
		rr.RData = append([]byte(nil), data...)
	}
	return rr
}

func sameCachedRR(a, b dns.RR) bool {
	return sameName(a.Name, b.Name) &&
		a.Type == b.Type &&
		a.Class == b.Class &&
		reflect.DeepEqual(a.RData, b.RData)
}
