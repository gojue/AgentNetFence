// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"cmp"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"math/bits"
	"net/netip"
	"slices"
	"sort"
	"strings"
)

// Hints supplies optional offline observations. They never contribute grants.
type Hints struct {
	Domains   []DomainHint `json:"domains"`
	Resolvers []string     `json:"resolvers"`
	Relays    []string     `json:"relays"`
}

// DomainHint contains one complete synthetic DNS answer. Names outside the
// request may also be supplied to identify shared hosting.
type DomainHint struct {
	Name      string   `json:"name"`
	Addresses []string `json:"addresses"`
}

// Preview explains each requested grant under the listed ceilings.
type Preview struct {
	API      []APISite       `json:"api,omitempty"`
	Tenant   string          `json:"tenant,omitempty"`
	Template string          `json:"template,omitempty"`
	Coverage []string        `json:"coverage"`
	TCP      []TCPPreview    `json:"tcp"`
	Domains  []DomainPreview `json:"domains"`
	Warnings []Warning       `json:"warnings"`
}

// TCPPreview partitions a requested range into usable and prohibited prefixes.
type TCPPreview struct {
	Source string `json:"source"`
	TCPRule
	Effective        []netip.Prefix `json:"effective"`
	Excluded         []netip.Prefix `json:"excluded"`
	BlockedByService []netip.Prefix `json:"blocked_by_service,omitempty"`
	ArbitraryBytes   bool           `json:"arbitrary_bytes"`
}

// DomainPreview describes a requested name or pattern. Only an exact name
// can have a selected address. Denied hosts under patterns appear in Warnings.
type DomainPreview struct {
	Source     string   `json:"source"`
	Name       string   `json:"name"`
	Internal   bool     `json:"internal"`
	Ports      []uint16 `json:"ports"`
	Resolution string   `json:"resolution"`
	Selected   string   `json:"selected,omitempty"`
	Reason     string   `json:"reason,omitempty"`
}

// Warning marks a risk without changing routing or authorization.
type Warning struct {
	Code    string `json:"code"`
	Source  string `json:"source"`
	Message string `json:"message"`
	Address string `json:"address,omitempty"`
}

// Bound expansion of repeated broad rules against many exclusions and hints.
// Reject the preview as a whole rather than silently omitting any risks.
const maxPreviewItems = 1 << 16

var errPreviewSize = errors.New("preview exceeds 65536 grants, prefixes and warnings")

// Preview checks the same request and platform exclusions as installation,
// without discovering host interfaces, resolving names or making connections.
func (c *Catalog) Preview(tenant, template string, requested Rules, deny []string, hints Hints) (Preview, error) {
	view, err := c.NewPreviewer(hints)
	if err != nil {
		return Preview{}, err
	}
	return view.Binding(tenant, template, requested, deny)
}

// Previewer indexes offline observations once for a snapshot. Use it serially:
// each binding consumes part of the same DNS comparison budget.
type Previewer struct {
	blocked                   []span
	catalog                   *Catalog
	answers                   map[string][]netip.Addr
	names                     []string
	shared, resolvers, relays []netip.Addr
	checksLeft                int
}

const maxPreviewChecks = 1 << 24

var errPreviewChecks = errors.New("preview exceeds DNS address comparison budget")

// Binding evaluates one request. Only untrusted observations are shared across
// bindings. Domain selection and effective exclusions belong to this run.
func (view *Previewer) Binding(tenant, template string, requested Rules, deny []string) (Preview, error) {
	return view.ScopedBinding(tenant, template, requested, deny, Scope{})
}

// ScopedBinding applies the same host restrictions as the active gateway.
func (view *Previewer) ScopedBinding(tenant, template string, requested Rules, deny []string, scope Scope) (Preview, error) {
	p, coverage, err := view.catalog.check(tenant, template, requested, deny)
	if err != nil {
		return Preview{}, err
	}
	left := maxPreviewItems - len(requested.TCP) - len(requested.Domains) - len(requested.InternalDomains)
	for _, site := range requested.API {
		left -= 1 + len(site.Allow)
	}
	if left < 0 {
		return Preview{}, errPreviewSize
	}
	p = p.Scoped(scope)
	answers, risks, err := view.selectAnswers(p)
	if err != nil {
		return Preview{}, err
	}
	out := Preview{API: Rules{API: requested.API}.Clone().API, Tenant: tenant, Template: template, Coverage: coverage, TCP: []TCPPreview{}, Domains: []DomainPreview{}, Warnings: []Warning{}}
	slot := merged(p.deny)
	var active []int
	for i, r := range requested.TCP {
		source := fmt.Sprintf("rules.tcp[%d]", i)
		row := TCPPreview{Source: source, TCPRule: r, Effective: []netip.Prefix{}, Excluded: []netip.Prefix{}}
		prefix, _ := parseNetwork(r.CIDR)
		if !row.partition(ipv4Span(prefix), view.blocked, slot, left-len(out.Warnings)) {
			return Preview{}, errPreviewSize
		}
		left -= len(row.Effective) + len(row.Excluded)
		if scope.GatewayDNS && r.Port == 53 {
			row.BlockedByService = row.Effective
			row.Effective = []netip.Prefix{}
			out.Warnings = append(out.Warnings, Warning{"gateway_dns", source, "external TCP 53 is disabled in this slot", ""})
		}
		row.ArbitraryBytes = len(row.Effective) > 0
		out.TCP = append(out.TCP, row)
		if len(row.Excluded) > 0 {
			out.Warnings = append(out.Warnings, Warning{"excluded", source, "platform exclusions override this grant", ""})
		}
		if !row.ArbitraryBytes {
			continue
		}
		active = append(active, i)
		if prefix.Bits() < 32 {
			out.Warnings = append(out.Warnings, Warning{"wide_cidr", source, "requested network covers multiple hosts before exclusions", ""})
		}
		if r.Port == 80 || r.Port == 443 {
			out.Warnings = append(out.Warnings, Warning{"raw_web", source, "arbitrary TCP bytes bypass hostname checks for every site at this endpoint", ""})
		}
		if r.Port == 53 || r.Port == 853 {
			out.Warnings = append(out.Warnings, Warning{"resolver", source, "arbitrary TCP bytes allowed on a DNS port", ""})
		}
		for _, risk := range risks {
			if !risk.report(row, &out.Warnings, left) {
				return Preview{}, errPreviewSize
			}
		}
	}
	out.overlaps(active)
	for d := range requested.domainEntries() {
		row := DomainPreview{Source: d.source(), Name: d.name, Internal: d.internal, Ports: []uint16{80, 443}, Resolution: "unknown"}
		if scope.HTTPSOnly {
			row.Ports = []uint16{443}
		}
		for _, answer := range answers[d.name] {
			if answer.err == nil {
				row.Resolution, row.Selected = "allow", answer.ip.String()
				continue
			}
			if len(out.Warnings) >= left {
				return Preview{}, errPreviewSize
			}
			reason := answer.err.Error()
			if answer.name == d.name {
				row.Resolution, row.Reason = "deny", reason
			} else {
				reason = answer.name + ": " + reason
			}
			out.Warnings = append(out.Warnings, Warning{"dns_denied", row.Source, reason, ""})
		}
		out.Domains = append(out.Domains, row)
	}
	if len(out.Warnings) > left {
		return Preview{}, errPreviewSize
	}
	return out, nil
}

// Include the IPv4 exclusions implicit in IsGlobalUnicast in addition to
// prohibited and deny. The unspecified and broadcast addresses are already
// within 0/8 and 240/4 respectively.
func (base boundary) blockedIPv4() []span {
	return merged(slices.Concat(base.excluded, prohibited, []netip.Prefix{
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("169.254.0.0/16"),
		netip.MustParsePrefix("224.0.0.0/4"),
	}))
}

// Merge only the overlapping portion of the sorted host and slot lists.
// Avoid copying all host exclusions for every VM. Each list is already
// coalesced, so only the other list can extend a blocked interval.
func (row *TCPPreview) partition(s span, a, b []span, limit int) bool {
	a = a[sort.Search(len(a), func(i int) bool { return a[i].end > s.start }):]
	b = b[sort.Search(len(b), func(i int) bool { return b[i].end > s.start }):]
	for s.start < s.end && len(a)+len(b) > 0 {
		if len(a) == 0 || len(b) > 0 && b[0].start < a[0].start {
			a, b = b, a
		}
		block := a[0]
		if block.start >= s.end {
			break
		}
		a = a[1:]
		for block.end < s.end && len(b) > 0 && b[0].start <= block.end {
			i := sort.Search(len(b), func(i int) bool { return b[i].start > block.end })
			block.end = max(block.end, b[i-1].end)
			a, b = b[i:], a
		}
		row.Effective = appendCIDRs(row.Effective, s.start, block.start)
		end := min(block.end, s.end)
		row.Excluded = appendCIDRs(row.Excluded, max(s.start, block.start), end)
		if len(row.Effective)+len(row.Excluded) > limit {
			return false
		}
		s.start = end
	}
	row.Effective = appendCIDRs(row.Effective, s.start, s.end)
	return len(row.Effective)+len(row.Excluded) <= limit
}

func appendCIDRs(dst []netip.Prefix, start, end uint64) []netip.Prefix {
	for start < end {
		// Largest aligned power of two that fits the remaining interval.
		n := min(bits.TrailingZeros64(start), bits.Len64(end-start)-1)
		var a [4]byte
		binary.BigEndian.PutUint32(a[:], uint32(start))
		dst = append(dst, netip.PrefixFrom(netip.AddrFrom4(a), 32-n))
		start += 1 << n
	}
	return dst
}

// Two overlapping CIDRs are nested. Both see the same exclusions, so it
// suffices to check the widest active interval for each port.
func (out *Preview) overlaps(active []int) {
	ranges := make([]span, len(out.TCP))
	for _, i := range active {
		prefix, _ := parseNetwork(out.TCP[i].CIDR)
		ranges[i] = ipv4Span(prefix)
	}
	slices.SortStableFunc(active, func(i, j int) int {
		return cmp.Or(cmp.Compare(ranges[i].start, ranges[j].start), cmp.Compare(ranges[j].end, ranges[i].end))
	})
	last := make(map[uint16]int)
	for _, i := range active {
		r := out.TCP[i]
		if j, ok := last[r.Port]; ok && ranges[j].end > ranges[i].start {
			out.Warnings = append(out.Warnings, Warning{"tcp_overlap", r.Source, "also covered by " + out.TCP[j].Source, ""})
		} else {
			last[r.Port] = i
		}
	}
}

type addressRisk struct {
	code, message string
	ips           []netip.Addr
}

type selection struct {
	name string
	ip   netip.Addr
	err  error
}

// NewPreviewer validates all hints before visiting any runs, even if the
// snapshot is empty. Keep DNS candidate order for Select. Service and shared
// address indexes are sorted once for binary search by effective TCP prefix.
func (c *Catalog) NewPreviewer(h Hints) (*Previewer, error) {
	if c == nil {
		return nil, errors.New("policy catalog unavailable")
	}
	view := &Previewer{catalog: c, blocked: c.base.blockedIPv4(), answers: make(map[string][]netip.Addr), checksLeft: maxPreviewChecks}
	first := make(map[netip.Addr]string)
	shared := make(map[netip.Addr]bool)
	for i, hint := range h.Domains {
		name, err := CanonicalDomain(hint.Name)
		if _, duplicate := view.answers[name]; err != nil || duplicate {
			return nil, fmt.Errorf("hints.domains[%d]: invalid or duplicate domain", i)
		}
		ips := make([]netip.Addr, len(hint.Addresses))
		for j, raw := range hint.Addresses {
			ip, err := netip.ParseAddr(raw)
			if err != nil || ip.Zone() != "" || ip.Is4In6() {
				return nil, fmt.Errorf("hints.domains[%d].addresses[%d]: expected an IP address", i, j)
			}
			ips[j] = ip
			if ip.Is4() {
				if previous := first[ip]; previous != "" && previous != name {
					shared[ip] = true
				}
				first[ip] = name
			}
		}
		view.answers[name] = ips
		view.names = append(view.names, name)
	}
	view.shared = slices.SortedFunc(maps.Keys(shared), netip.Addr.Compare)
	for _, service := range []struct {
		field string
		ips   []string
		index *[]netip.Addr
	}{
		{"resolvers", h.Resolvers, &view.resolvers},
		{"relays", h.Relays, &view.relays},
	} {
		set := make(map[netip.Addr]bool)
		for i, raw := range service.ips {
			ip, err := netip.ParseAddr(raw)
			if err != nil || !ip.Is4() {
				return nil, fmt.Errorf("hints.%s[%d]: expected an IPv4 address", service.field, i)
			}
			set[ip] = true
		}
		*service.index = slices.SortedFunc(maps.Keys(set), netip.Addr.Compare)
	}
	return view, nil
}

// Exact grants need only a map lookup. For patterns, scan the concrete hints
// once in input order and charge that scan to the shared comparison budget.
// Overlapping grants still evaluate each DNS answer only once per binding.
func (view *Previewer) selectAnswers(p *Policy) (map[string][]selection, []addressRisk, error) {
	names := maps.Keys(p.domainInternal)
	for grant := range p.domainInternal {
		if strings.HasPrefix(grant, "*.") {
			if len(view.names) > view.checksLeft {
				return nil, nil, errPreviewChecks
			}
			view.checksLeft -= len(view.names)
			names = slices.Values(view.names)
			break
		}
	}
	answers := make(map[string][]selection)
	overlap := make(map[netip.Addr]bool)
	web := len(p.tcp[80])+len(p.tcp[443]) != 0
	cost := 1 + len(p.deny) + len(p.excluded) + len(p.internal) + len(p.scope.Networks)
	for name := range names {
		ips, known := view.answers[name]
		if !known {
			continue
		}
		grant, ok := p.domainInternal.Match(name)
		if !ok {
			continue
		}
		if len(ips) > view.checksLeft/cost {
			return nil, nil, errPreviewChecks
		}
		view.checksLeft -= len(ips) * cost
		ip, err := p.Select(name, ips)
		if name == grant || err != nil {
			answers[grant] = append(answers[grant], selection{name, ip, err})
		}
		if web {
			for _, ip := range ips {
				if ip.Is4() {
					overlap[ip] = true
				}
			}
		}
	}
	risks := []addressRisk{
		{"shared_ip", "TCP covers an address shared by multiple hinted names", view.shared},
		{"domain_overlap", "TCP bypasses domain checks at an address hinted for an authorized name", slices.SortedFunc(maps.Keys(overlap), netip.Addr.Compare)},
		{"resolver", "TCP covers a hinted resolver address", view.resolvers},
		{"relay", "TCP covers a hinted relay address", view.relays},
	}
	return answers, risks, nil
}

func (risk addressRisk) report(row TCPPreview, warnings *[]Warning, limit int) bool {
	if risk.code == "domain_overlap" && row.Port != 80 && row.Port != 443 {
		return true
	}
	for _, prefix := range row.Effective {
		i, _ := slices.BinarySearchFunc(risk.ips, prefix.Addr(), netip.Addr.Compare)
		for ; i < len(risk.ips) && prefix.Contains(risk.ips[i]); i++ {
			if len(*warnings) >= limit {
				return false
			}
			*warnings = append(*warnings, Warning{risk.code, row.Source, risk.message, risk.ips[i].String()})
		}
	}
	return true
}
