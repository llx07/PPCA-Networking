package main

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"slices"
	"strings"
	"time"

	"network-toolkit/internal/dns"
)

const (
	resolveTimeout    = 10 * time.Second
	queryTimeout      = 3 * time.Second
	queryStagger      = 50 * time.Millisecond
	maxQueries        = 128
	maxCNAMEChain     = 16
	maxResolveDepth   = 8
	rootZoneCut       = "."
	resolveClass      = dns.ClassIN
	resolveMaxNSAddrs = 32
)

type ResolveStatus int

const (
	ResolveOK ResolveStatus = iota
	ResolveNXDOMAIN
	ResolveNODATA
)

type ResolveResult struct {
	Status  ResolveStatus
	Name    string
	QType   dns.Type
	Answers []dns.RR
	CNAMEs  []dns.RR
	SOA     *dns.RR
}

type resolver struct {
	queryCount int
}

type resolveState struct {
	originalName   string
	currentName    string
	currentZoneCut string
	qtype          dns.Type        // the type of query
	servers        []net.IP        // current DNS servers
	cnames         []dns.RR        // response CNAMEs
	nsProxies      map[string]bool // seen NSs
	depth          int             // current recusion depth
}

type delegation struct {
	zoneCut string
	ns      []dns.RR
}

var rootServers []net.IP

func Resolve(name string, qtype dns.Type) (ResolveResult, error) {
	ctx, cancel := context.WithTimeout(context.Background(), resolveTimeout)
	defer cancel()
	return ResolveContext(ctx, name, qtype)
}

func ResolveContext(ctx context.Context, name string, qtype dns.Type) (ResolveResult, error) {
	if len(rootServers) == 0 {
		return ResolveResult{}, errors.New("no root servers loaded")
	}
	r := &resolver{}
	return r.resolve(ctx, fqdn(name), qtype, 0, nil)
}

func (r *resolver) resolve(ctx context.Context, name string, qtype dns.Type, depth int,
	nsProxies map[string]bool) (ResolveResult, error) {
	if depth > maxResolveDepth {
		return ResolveResult{}, fmt.Errorf("resolve recursion too deep for %s", name)
	}
	if nsProxies == nil {
		nsProxies = make(map[string]bool)
	}

	state := resolveState{
		originalName:   name,
		currentName:    name,
		currentZoneCut: rootZoneCut,
		qtype:          qtype,
		servers:        slices.Clone(rootServers),
		nsProxies:      nsProxies,
		depth:          depth,
	}
	verboseLog("resolve start", "name", name, "type", qtype, "depth", depth, "servers", len(state.servers))

	for {
		if err := ctx.Err(); err != nil {
			return ResolveResult{}, err
		}
		if result, ok, err := resolveFromCache(&state); ok || err != nil {
			return result, err
		}
		if err := r.advanceWithCachedDelegation(ctx, &state); err != nil {
			return ResolveResult{}, err
		}
		if len(state.servers) == 0 {
			return ResolveResult{}, fmt.Errorf("no servers left for %s", state.currentName)
		}
		if r.queryCount >= maxQueries {
			return ResolveResult{}, fmt.Errorf("too many DNS queries resolving %s", state.originalName)
		}

		query := dns.NewQuery(uint16(rand.Intn(0xffff)), state.currentName, state.qtype)
		resp, err := dns.QueryServersContext(ctx, state.servers, query,
			func(server net.IP, resp dns.Message) dns.QueryDecision {
				decision := classifyResponse(resp, &state)
				verboseLog("upstream response classified",
					"server", server,
					"name", state.currentName,
					"type", state.qtype,
					"rcode", resp.RCode,
					"aa", resp.AA,
					"answers", len(resp.Answers),
					"authorities", len(resp.Authorities),
					"additionals", len(resp.Additionals),
					"decision", decision)
				return decision
			}, dns.QueryOptions{
				Timeout: queryTimeout,
				Stagger: queryStagger,
				OnAttempt: func(server net.IP) dns.QueryDecision {
					if r.queryCount >= maxQueries {
						return dns.Abort
					}
					r.queryCount++
					verboseLog("upstream query attempt",
						"server", server,
						"name", state.currentName,
						"type", state.qtype,
						"attempt", r.queryCount)
					return dns.Ok
				},
			})
		if errors.Is(err, dns.ErrQueryAborted) {
			return ResolveResult{}, fmt.Errorf("too many DNS queries resolving %s", state.originalName)
		}
		if err != nil {
			verboseLog("upstream query group failed", "name", state.currentName, "type", state.qtype, "err", err)
			return ResolveResult{}, err
		}
		cache.putRRs(resp.Answers)
		cache.putRRs(resp.Authorities)
		cache.putRRs(resp.Additionals)

		result, done, err := r.consumeResponse(ctx, resp, &state)
		if err != nil {
			return ResolveResult{}, err
		}
		if done {
			return result, nil
		}
	}
}

func (r *resolver) advanceWithCachedDelegation(ctx context.Context, state *resolveState) error {
	d, ok := cachedDelegation(state.currentZoneCut, state.currentName)
	if !ok {
		return nil
	}
	servers, err := r.serversForDelegation(ctx, d, nil, state)
	if err != nil {
		verboseLog("cached delegation failed", "zone", d.zoneCut, "err", err)
		return nil
	}
	if len(servers) == 0 {
		return nil
	}
	state.currentZoneCut = d.zoneCut
	state.servers = servers
	verboseLog("cached delegation selected",
		"name", state.currentName,
		"zone", d.zoneCut,
		"servers", len(servers))
	return nil
}

func cachedDelegation(currentZoneCut, currentName string) (delegation, bool) {
	for _, zone := range ancestorNames(currentName) {
		if !isStrictAncestor(currentZoneCut, zone) || !isAncestorOrEqual(zone, currentName) {
			continue
		}
		ns, ok := cache.getRRs(zone, dns.NS, resolveClass)
		if ok && len(ns) > 0 {
			return delegation{zoneCut: fqdn(zone), ns: ns}, true
		}
	}
	return delegation{}, false
}

func resolveFromCache(state *resolveState) (ResolveResult, bool, error) {
	if entry, ok := cache.getNXDOMAIN(state.currentName, resolveClass); ok {
		cnames := append(slices.Clone(state.cnames), entry.cnames...)
		verboseLog("cache hit nxdomain",
			"name", state.currentName,
			"type", state.qtype,
			"cnames", len(cnames),
			"soa", entry.soa != nil)
		return ResolveResult{
			Status: ResolveNXDOMAIN,
			Name:   state.currentName,
			QType:  state.qtype,
			CNAMEs: cnames,
			SOA:    entry.soa,
		}, true, nil
	}

	if entry, ok := cache.getNODATA(state.currentName, state.qtype, resolveClass); ok {
		cnames := append(slices.Clone(state.cnames), entry.cnames...)
		verboseLog("cache hit nodata",
			"name", state.currentName,
			"type", state.qtype,
			"cnames", len(cnames),
			"soa", entry.soa != nil)
		return ResolveResult{
			Status: ResolveNODATA,
			Name:   state.currentName,
			QType:  state.qtype,
			CNAMEs: cnames,
			SOA:    entry.soa,
		}, true, nil
	}

	if answers, ok := cache.getRRs(state.currentName, state.qtype, resolveClass); ok {
		verboseLog("cache hit answer",
			"name", state.currentName,
			"type", state.qtype,
			"answers", len(answers),
			"cnames", len(state.cnames))
		return ResolveResult{
			Status:  ResolveOK,
			Name:    state.currentName,
			QType:   state.qtype,
			Answers: append(slices.Clone(state.cnames), answers...),
			CNAMEs:  slices.Clone(state.cnames),
		}, true, nil
	}

	if state.qtype == dns.CNAME {
		return ResolveResult{}, false, nil
	}
	cnames, ok := cache.getRRs(state.currentName, dns.CNAME, resolveClass)
	if !ok {
		return ResolveResult{}, false, nil
	}
	if _, err := appendCNAMEs(cnames, state); err != nil {
		return ResolveResult{}, false, err
	}
	verboseLog("cache hit cname", "current_name", state.currentName, "cnames", len(state.cnames))
	state.currentZoneCut = rootZoneCut
	state.servers = slices.Clone(rootServers)
	return ResolveResult{}, false, nil
}

// main logic for checking whether a response is valid
func classifyResponse(resp dns.Message, state *resolveState) dns.QueryDecision {
	if hasConflictingCNAMEs(resp.Answers) {
		return dns.TryNext
	}

	switch resp.RCode {
	case dns.NXDOMAIN:
		if !hasNXDOMAINAuthority(resp, state.currentName) {
			return dns.TryNext
		}
		return dns.Ok
	case dns.NOERROR:
		if len(matchingRRs(resp.Answers, state.currentName, state.qtype)) > 0 {
			return dns.Ok
		}
		if _, ok := uniqueCNAMEForName(resp.Answers, state.currentName); state.qtype != dns.CNAME && ok {
			return dns.Ok
		}
		delegations := legalDelegations(resp.Authorities, state.currentZoneCut, state.currentName)
		if len(delegations) == 1 {
			return dns.Ok
		}
		// multiple valid delegations
		if len(delegations) > 1 {
			return dns.TryNext
		}
		// bad NS
		if hasNS(resp.Authorities) {
			return dns.TryNext
		}

		// authority NODATA
		if resp.AA || coveringSOA(resp.Authorities, state.currentName) != nil {
			return dns.Ok
		}
		return dns.TryNext
	default:
		return dns.TryNext
	}
}

// main logic for processing response
func (r *resolver) consumeResponse(ctx context.Context, resp dns.Message,
	state *resolveState) (ResolveResult, bool, error) {
	if resp.RCode == dns.NXDOMAIN {
		if _, err := appendCNAMEs(resp.Answers, state); err != nil {
			return ResolveResult{}, false, err
		}
		soa := coveringSOA(resp.Authorities, state.currentName)
		cache.putRRs(state.cnames)
		cache.putNXDOMAIN(state.currentName, resolveClass, state.cnames, soa)
		verboseLog("resolve done nxdomain",
			"name", state.currentName,
			"type", state.qtype,
			"cnames", len(state.cnames),
			"soa", soa != nil)
		// we are done here with an NXDOMAIN
		return ResolveResult{
			Status: ResolveNXDOMAIN,
			Name:   state.currentName,
			QType:  state.qtype,
			CNAMEs: slices.Clone(state.cnames),
			SOA:    soa,
		}, true, nil
	}

	// if there are answers
	if answers := matchingRRs(resp.Answers, state.currentName, state.qtype); len(answers) > 0 {
		cache.putRRs(append(slices.Clone(state.cnames), answers...))
		verboseLog("resolve done answer",
			"name", state.currentName,
			"type", state.qtype,
			"answers", len(answers),
			"cnames", len(state.cnames))
		return ResolveResult{
			Status:  ResolveOK,
			Name:    state.currentName,
			QType:   state.qtype,
			Answers: append(slices.Clone(state.cnames), answers...),
			CNAMEs:  slices.Clone(state.cnames),
		}, true, nil
	}

	if state.qtype != dns.CNAME {
		changed, err := appendCNAMEs(resp.Answers, state)
		if err != nil {
			return ResolveResult{}, false, err
		}
		if changed {
			verboseLog("resolve followed cname", "current_name", state.currentName, "cnames", len(state.cnames))
			if answers := matchingRRs(resp.Answers, state.currentName, state.qtype); len(answers) > 0 {
				cache.putRRs(append(slices.Clone(state.cnames), answers...))
				verboseLog("resolve done answer after cname",
					"name", state.currentName,
					"type", state.qtype,
					"answers", len(answers),
					"cnames", len(state.cnames))
				return ResolveResult{
					Status:  ResolveOK,
					Name:    state.currentName,
					QType:   state.qtype,
					Answers: append(slices.Clone(state.cnames), answers...),
					CNAMEs:  slices.Clone(state.cnames),
				}, true, nil
			}
			state.currentZoneCut = rootZoneCut
			state.servers = slices.Clone(rootServers)
			// continues to resolve
			return ResolveResult{}, false, nil
		}
	}

	if delegations := legalDelegations(resp.Authorities, state.currentZoneCut, state.currentName); len(delegations) == 1 {
		verboseLog("resolve delegation",
			"name", state.currentName,
			"from_zone", state.currentZoneCut,
			"to_zone", delegations[0].zoneCut,
			"ns", len(delegations[0].ns))
		nextServers, err := r.serversForDelegation(ctx, delegations[0], resp.Additionals, state)
		if err != nil {
			verboseLog("resolve delegation failed", "zone", delegations[0].zoneCut, "err", err)
			return ResolveResult{}, false, err
		}
		if len(nextServers) == 0 {
			return ResolveResult{}, false, fmt.Errorf("delegation for %s has no usable server addresses",
				delegations[0].zoneCut)
		}
		state.currentZoneCut = delegations[0].zoneCut
		state.servers = nextServers
		return ResolveResult{}, false, nil
	}

	if resp.AA || coveringSOA(resp.Authorities, state.currentName) != nil {
		// we have an NODATA response
		soa := coveringSOA(resp.Authorities, state.currentName)
		cache.putRRs(state.cnames)
		cache.putNODATA(state.currentName, state.qtype, resolveClass, state.cnames, soa)
		verboseLog("resolve done nodata",
			"name", state.currentName,
			"type", state.qtype,
			"cnames", len(state.cnames),
			"soa", soa != nil)
		return ResolveResult{
			Status: ResolveNODATA,
			Name:   state.currentName,
			QType:  state.qtype,
			CNAMEs: slices.Clone(state.cnames),
			SOA:    soa,
		}, true, nil
	}

	return ResolveResult{}, false, fmt.Errorf("unable to make progress resolving %s", state.currentName)
}

// find IPs for delegation servers
func (r *resolver) serversForDelegation(ctx context.Context, d delegation, additionals []dns.RR,
	state *resolveState) ([]net.IP, error) {
	var servers []net.IP
	nsNames := make([]string, 0, len(d.ns))
	for _, rr := range d.ns {
		nsName, ok := rr.RData.(string)
		if !ok {
			continue
		}
		nsName = fqdn(nsName)
		nsNames = append(nsNames, nsName)
		// cached IP
		if cached := cachedNSIPs(nsName); len(cached) > 0 {
			servers = append(servers, cached...)
			continue
		}
		// glue IP
		if isAncestorOrEqual(state.currentZoneCut, nsName) {
			if glue := getGlueIPs(additionals, nsName); len(glue) > 0 {
				servers = append(servers, glue...)
				continue
			}
		}
		if state.nsProxies[nsName] {
			return nil, fmt.Errorf("NS proxy loop at %s", nsName)
		}
	}
	servers = uniqueIPs(servers)
	if len(servers) > 0 {
		verboseLog("delegation glue accepted", "zone", d.zoneCut, "servers", len(servers))
		if len(servers) > resolveMaxNSAddrs {
			servers = servers[:resolveMaxNSAddrs]
		}
		return servers, nil
	}

	for _, nsName := range nsNames {
		verboseLog("delegation resolving ns address", "zone", d.zoneCut, "ns", nsName)
		proxySet := cloneBoolMap(state.nsProxies)
		proxySet[nsName] = true

		nsCtx, cancel := context.WithTimeout(ctx, queryTimeout)
		result, err := r.resolve(nsCtx, nsName, dns.A, state.depth+1, cloneBoolMap(proxySet))
		cancel()
		if err != nil && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err == nil && result.Status == ResolveOK {
			servers = append(servers, rrIPs(result.Answers)...)
		} else if err != nil {
			verboseLog("delegation ns address lookup failed",
				"zone", d.zoneCut,
				"ns", nsName,
				"type", dns.A,
				"err", err)
		}
		servers = uniqueIPs(servers)
		if len(servers) > 0 {
			break
		}
		nsCtx, cancel = context.WithTimeout(ctx, queryTimeout)
		result, err = r.resolve(nsCtx, nsName, dns.AAAA, state.depth+1, cloneBoolMap(proxySet))
		cancel()
		if err != nil && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err == nil && result.Status == ResolveOK {
			servers = append(servers, rrIPs(result.Answers)...)
		} else if err != nil {
			verboseLog("delegation ns address lookup failed",
				"zone", d.zoneCut,
				"ns", nsName,
				"type", dns.AAAA,
				"err", err)
		}
		servers = uniqueIPs(servers)
		if len(servers) > 0 {
			break
		}
	}
	if len(servers) > resolveMaxNSAddrs {
		servers = servers[:resolveMaxNSAddrs]
	}
	verboseLog("delegation resolved ns addresses", "zone", d.zoneCut, "servers", len(servers))
	return servers, nil
}

// Returns cached IPs for NS
func cachedNSIPs(nsName string) []net.IP {
	var out []net.IP
	if rrs, ok := cache.getRRs(nsName, dns.A, resolveClass); ok {
		out = append(out, rrIPs(rrs)...)
	}
	if rrs, ok := cache.getRRs(nsName, dns.AAAA, resolveClass); ok {
		out = append(out, rrIPs(rrs)...)
	}
	return uniqueIPs(out)
}

// Returns whether there are conflicting CNAMEs in rrs
func hasConflictingCNAMEs(rrs []dns.RR) bool {
	targets := map[string]string{}
	for _, rr := range rrs {
		if rr.Type != dns.CNAME || rr.Class != resolveClass {
			continue
		}
		name := normalizeName(rr.Name)
		target, ok := rr.RData.(string)
		if !ok {
			continue
		}
		target = normalizeName(target)
		if old, ok := targets[name]; ok && old != target {
			return true
		}
		targets[name] = target
	}
	return false
}

// Follows complete CNAME chain into state
func appendCNAMEs(rrs []dns.RR, state *resolveState) (bool, error) {
	changed := false
	seen := map[string]bool{}
	for _, rr := range state.cnames {
		seen[normalizeName(rr.Name)] = true
		if target, ok := rr.RData.(string); ok {
			seen[normalizeName(target)] = true
		}
	}

	for {
		cname, ok := uniqueCNAMEForName(rrs, state.currentName)
		if !ok {
			return changed, nil
		}
		target, ok := cname.RData.(string)
		if !ok {
			return changed, nil
		}
		target = fqdn(target)
		if normalizeName(target) == normalizeName(state.currentName) || seen[normalizeName(target)] {
			return changed, fmt.Errorf("CNAME loop at %s", target)
		}
		if len(state.cnames) >= maxCNAMEChain {
			return changed, fmt.Errorf("CNAME chain too long for %s", state.originalName)
		}
		state.cnames = append(state.cnames, cname)
		seen[normalizeName(state.currentName)] = true
		seen[normalizeName(target)] = true
		state.currentName = target
		changed = true
	}
}

// Returns the only CNAME for name in rrs
func uniqueCNAMEForName(rrs []dns.RR, name string) (dns.RR, bool) {
	var found dns.RR
	ok := false
	var foundTarget string
	for _, rr := range rrs {
		if rr.Type != dns.CNAME || rr.Class != resolveClass || !sameName(rr.Name, name) {
			continue
		}
		target, targetOK := rr.RData.(string)
		if !targetOK {
			continue
		}
		target = normalizeName(target)
		if ok && foundTarget != target {
			return dns.RR{}, false
		}
		found, ok = rr, true
		foundTarget = target
	}
	return found, ok
}

// Finds all matched RRs in answer
func matchingRRs(rrs []dns.RR, name string, typ dns.Type) []dns.RR {
	var out []dns.RR
	for _, rr := range rrs {
		if rr.Type == typ && rr.Class == resolveClass && sameName(rr.Name, name) {
			out = append(out, rr)
		}
	}
	return out
}

// Returns whether there are NS records in rrs
func hasNS(rrs []dns.RR) bool {
	for _, rr := range rrs {
		if rr.Type == dns.NS && rr.Class == resolveClass {
			return true
		}
	}
	return false
}

// Finds all legal delegations for (currentZoneCur, currentName)
func legalDelegations(rrs []dns.RR, currentZoneCut, currentName string) []delegation {
	sets := map[string][]dns.RR{}
	for _, rr := range rrs {
		if rr.Type != dns.NS || rr.Class != resolveClass {
			continue
		}
		zoneCut := fqdn(rr.Name)
		if isStrictAncestor(currentZoneCut, zoneCut) && isAncestorOrEqual(zoneCut, currentName) {
			sets[normalizeName(zoneCut)] = append(sets[normalizeName(zoneCut)], rr)
		}
	}

	out := make([]delegation, 0, len(sets))
	for _, ns := range sets {
		out = append(out, delegation{zoneCut: fqdn(ns[0].Name), ns: ns})
	}
	return out
}

// Returns if the response is enough for claiming NXDOMAIN
func hasNXDOMAINAuthority(resp dns.Message, finalName string) bool {
	soa := coveringSOA(resp.Authorities, finalName)
	if soa != nil {
		return true
	}
	for _, rr := range resp.Authorities {
		if rr.Type == dns.SOA && rr.Class == resolveClass {
			return false
		}
	}
	return resp.AA
}

// Returns if there is an SOA record with enough authority
func coveringSOA(rrs []dns.RR, name string) *dns.RR {
	for i := range rrs {
		rr := &rrs[i]
		if rr.Type == dns.SOA && rr.Class == resolveClass && isAncestorOrEqual(rr.Name, name) {
			return rr
		}
	}
	return nil
}

// Returns the ip of a trusted NS in glue
func getGlueIPs(rrs []dns.RR, nsName string) []net.IP {
	var out []net.IP
	for _, rr := range rrs {
		if rr.Class != resolveClass || !sameName(rr.Name, nsName) {
			continue
		}
		if rr.Type != dns.A && rr.Type != dns.AAAA {
			continue
		}
		ip, ok := rr.RData.(net.IP)
		if !ok {
			continue
		}
		out = append(out, append(net.IP(nil), ip...))
	}
	return out
}

// Returns the IPs in A and AAAA rrs
func rrIPs(rrs []dns.RR) []net.IP {
	var out []net.IP
	for _, rr := range rrs {
		if rr.Class != resolveClass || (rr.Type != dns.A && rr.Type != dns.AAAA) {
			continue
		}
		ip, ok := rr.RData.(net.IP)
		if !ok {
			continue
		}
		out = append(out, append(net.IP(nil), ip...))
	}
	return out
}

// Return unquie IPs in a slice
func uniqueIPs(ips []net.IP) []net.IP {
	seen := map[string]bool{}
	var out []net.IP
	for _, ip := range ips {
		if ip == nil {
			continue
		}
		key := ip.String()
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, ip)
	}
	return out
}

// Deep copies a bool map
func cloneBoolMap(in map[string]bool) map[string]bool {
	out := make(map[string]bool, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

// Returns whether parent is an ancestor
func isStrictAncestor(parent, child string) bool {
	parent = normalizeName(parent)
	child = normalizeName(child)
	return parent != child && isAncestorOrEqual(parent, child)
}

// Returns whether parent is an ancestor OR parent is child
func isAncestorOrEqual(parent, child string) bool {
	parent = normalizeName(parent)
	child = normalizeName(child)
	if parent == "" {
		return true
	}
	return child == parent || strings.HasSuffix(child, "."+parent)
}

// return a slice of ancestors
func ancestorNames(name string) []string {
	name = normalizeName(name)
	if name == "" {
		return []string{rootZoneCut}
	}
	labels := strings.Split(name, ".")
	out := make([]string, 0, len(labels)+1)
	for i := range labels {
		out = append(out, strings.Join(labels[i:], ".")+".")
	}
	out = append(out, rootZoneCut)
	return out
}

// Returns whether to domain name are equivalent
func sameName(a, b string) bool {
	return normalizeName(a) == normalizeName(b)
}

// Removes the trimming . and convert into lowercase
func normalizeName(name string) string {
	return strings.ToLower(strings.TrimSuffix(name, "."))
}

// Returns FQDN of a domain
func fqdn(name string) string {
	name = strings.TrimSpace(name)
	if name == "" || name == "." {
		return "."
	}
	return strings.TrimSuffix(name, ".") + "."
}
