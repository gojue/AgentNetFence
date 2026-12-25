// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

// Package policy separates TCP routing from domain authorization and address
// safety checks. A compiled policy is immutable and safe for concurrent use.
package policy

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// Rules grants raw TCP and sites independently. An empty set grants neither.
type Rules struct {
	API             []APISite `json:"api,omitzero"`
	TCP             []TCPRule `json:"tcp,omitzero"`
	Domains         []string  `json:"domains,omitzero"`
	InternalDomains []string  `json:"internal_domains,omitzero"`
}

// TCPRule pairs one address or canonical network with one required TCP port.
type TCPRule struct {
	CIDR string `json:"cidr"`
	Port uint16 `json:"port"`
}

// Action selects a transport handler. HTTP and HTTPS require further checks.
type Action string

const (
	Deny  Action = "deny"
	Relay Action = "relay"
	HTTP  Action = "http"
	HTTPS Action = "https"
)

// Policy is immutable after compilation and belongs to a single run.
type Policy struct {
	scope          Scope
	tcp            map[uint16][]netip.Prefix
	domainInternal DomainRules
	api            map[string][]APIRule
	deny           []netip.Prefix
	boundary
}

// The large node-wide prefix lists are immutable. Compile them once, then
// attach just the guest and gateway exclusions to each binding.
type boundary struct {
	excluded        []netip.Prefix
	internal        []netip.Prefix
	hasInternalIPv4 bool
}

// Compile accepts IPv4 addresses or networks for TCP. Platform ranges may
// include IPv6 because all answers to a dual-stack lookup must be checked.
func Compile(r Rules, deny, internal []string) (*Policy, error) {
	base, err := compileBoundary(deny, internal)
	if err != nil {
		return nil, err
	}
	return base.compile(r, nil)
}

func compileBoundary(deny, internal []string) (boundary, error) {
	var base boundary
	for i, value := range deny {
		prefix, err := parseNetwork(value)
		if err != nil {
			return boundary{}, fmt.Errorf("deny[%d]: %w", i, err)
		}
		base.excluded = append(base.excluded, prefix)
	}
	for i, value := range internal {
		prefix, err := parseNetwork(value)
		if err != nil || prefix.Bits() == 0 {
			return boundary{}, fmt.Errorf("internal[%d]: expected a specific address or network", i)
		}
		base.hasInternalIPv4 = base.hasInternalIPv4 || prefix.Addr().Is4()
		base.internal = append(base.internal, prefix)
	}
	return base, nil
}

func (base boundary) compile(r Rules, deny []string) (*Policy, error) {
	p := &Policy{boundary: base,
		tcp: make(map[uint16][]netip.Prefix),
	}
	for i, rule := range r.TCP {
		prefix, err := parseNetwork(rule.CIDR)
		if err != nil || !prefix.Addr().Is4() || rule.Port == 0 {
			return nil, fmt.Errorf("tcp[%d]: expected an IPv4 address or network and a nonzero port", i)
		}
		p.tcp[rule.Port] = append(p.tcp[rule.Port], prefix)
	}
	for i, value := range deny {
		prefix, err := parseNetwork(value)
		if err != nil {
			return nil, fmt.Errorf("deny[%d]: %w", i, err)
		}
		p.deny = append(p.deny, prefix)
	}
	if len(r.InternalDomains) != 0 && !base.hasInternalIPv4 {
		return nil, errors.New("internal domains require registered IPv4 networks")
	}
	domains, err := r.DomainRules()
	if err != nil {
		return nil, err
	}
	p.domainInternal = domains
	if err := p.compileAPI(r.API); err != nil {
		return nil, err
	}
	return p, nil
}

func parseNetwork(s string) (netip.Prefix, error) {
	if ip, err := netip.ParseAddr(s); err == nil && ip.Zone() == "" && !ip.Is4In6() {
		return netip.PrefixFrom(ip, ip.BitLen()), nil
	}
	prefix, err := netip.ParsePrefix(s)
	if err != nil || prefix.Addr().Is4In6() || prefix.Masked() != prefix {
		return netip.Prefix{}, errors.New("expected an IP address or canonical network prefix")
	}
	return prefix, nil
}

func contains(networks []netip.Prefix, ip netip.Addr) bool {
	for _, network := range networks {
		if network.Contains(ip) {
			return true
		}
	}
	return false
}

// Route is evaluated before reading application data. An explicit TCP grant
// allows arbitrary bytes even on 80/443. Proxy actions authorize inspection only.
func (p *Policy) Route(dst netip.AddrPort) Action {
	ip := dst.Addr()
	if p == nil || !ip.Is4() || dst.Port() == 0 || p.blocked(ip) {
		return Deny
	}
	if p.scope.GatewayDNS && dst.Port() == 53 {
		return Deny
	}
	if contains(p.tcp[dst.Port()], ip) {
		return Relay
	}
	if len(p.domainInternal) != 0 {
		switch dst.Port() {
		case 80:
			if p.scope.HTTPSOnly {
				return Deny
			}
			return HTTP
		case 443:
			return HTTPS
		}
	}
	return Deny
}

// CanonicalDomain validates raw ASCII before case folding. It accepts one
// optional root dot and rejects numeric hosts, wildcards, ports and URL syntax.
func CanonicalDomain(s string) (string, error) {
	s = strings.TrimSuffix(s, ".")
	if len(s) > 253 || !strings.Contains(s, ".") {
		return "", errors.New("expected a fully qualified domain name")
	}
	for label := range strings.SplitSeq(s, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", errors.New("invalid domain label")
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return "", errors.New("invalid domain character")
			}
		}
	}
	s = strings.ToLower(s)
	last := s[strings.LastIndexByte(s, '.')+1:]
	// Also exclude abbreviated and legacy number forms (127.1, 0x7f.0x1).
	if strings.Trim(last, "0123456789") == "" ||
		strings.HasPrefix(last, "0x") && strings.Trim(last[2:], "0123456789abcdef") == "" {
		return "", errors.New("numeric host is not a domain")
	}
	return s, nil
}

// DomainZone reports the trust zone for a concrete host. An unlisted name
// must be refused before contacting either DNS service.
func (p *Policy) DomainZone(host string) (internal, ok bool) {
	domain, err := CanonicalDomain(host)
	if p == nil || err != nil {
		return false, false
	}
	key, ok := p.domainInternal.Match(domain)
	return p.domainInternal[key], ok
}

// AllowsDomain checks a concrete name. Select must also validate its addresses.
func (p *Policy) AllowsDomain(host string) bool {
	_, ok := p.DomainZone(host)
	return ok
}

// SameDomain requires continuing authorization in the same trust zone.
// A raw IP grant cannot substitute for domain authorization on a live proxy.
func (p *Policy) SameDomain(previous *Policy, host string) bool {
	internal, ok := p.DomainZone(host)
	old, had := previous.DomainZone(host)
	return ok && had && internal == old
}

// Select checks the entire trusted resolver answer before returning the first
// IPv4 address. The caller must dial this literal, never resolve the name again.
// An approved name does not require a matching TCP grant.
func (p *Policy) Select(host string, candidates []netip.Addr) (netip.Addr, error) {
	internal, ok := p.DomainZone(host)
	if !ok {
		return netip.Addr{}, errors.New("domain not authorized")
	}
	var selected netip.Addr
	for _, ip := range candidates {
		if p.blocked(ip) {
			return netip.Addr{}, errors.New("prohibited DNS address")
		}
		registered := contains(p.internal, ip)
		if internal && p.scope.Networks != nil && !contains(p.scope.Networks, ip) {
			return netip.Addr{}, errors.New("DNS address outside assigned environment")
		}
		if registered != internal || !internal && !publicAddress(ip) {
			return netip.Addr{}, errors.New("DNS address outside authorized network")
		}
		if ip.Is4() && !selected.IsValid() {
			selected = ip
		}
	}
	if !selected.IsValid() {
		return netip.Addr{}, errors.New("no usable IPv4 address")
	}
	return selected, nil
}

// IsGlobalUnicast excludes loopback, multicast, link-local and unspecified
// addresses but still includes private networks and some reserved ranges.
var prohibited = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("100.100.100.200/32"),
	netip.MustParsePrefix("168.63.129.16/32"),
	netip.MustParsePrefix("fd00:ec2::254/128"),
}

func (p *Policy) blocked(ip netip.Addr) bool {
	return ip.Zone() != "" || ip.Is4In6() || !ip.IsGlobalUnicast() ||
		contains(prohibited, ip) || contains(p.deny, ip) || contains(p.excluded, ip)
}

var publicIPv6 = netip.MustParsePrefix("2000::/3")

var specialUse = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("3fff::/20"),
}

func publicAddress(ip netip.Addr) bool {
	return !ip.IsPrivate() && (ip.Is4() || publicIPv6.Contains(ip)) && !contains(specialUse, ip)
}

// Scope adds gateway and environment restrictions to a single binding.
// A nil network list selects the legacy host-wide internal range.
type Scope struct {
	GatewayDNS bool
	HTTPSOnly  bool
	Networks   []netip.Prefix
}

// Scoped returns a read-only view with the binding's additional restrictions.
func (p *Policy) Scoped(scope Scope) *Policy {
	view := *p
	view.scope = scope
	return &view
}

// InternalTCP reports whether a compiled TCP grant reaches private space
// or a registered internal destination. CIDRs are tested for any overlap.
func (p *Policy) InternalTCP(r TCPRule) bool {
	n, err := parseNetwork(r.CIDR)
	if err != nil {
		return true
	}
	for _, ip := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"} {
		if n.Overlaps(netip.MustParsePrefix(ip)) {
			return true
		}
	}
	for _, v := range p.internal {
		if n.Overlaps(v) {
			return true
		}
	}
	return false
}
