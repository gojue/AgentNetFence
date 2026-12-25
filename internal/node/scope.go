// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package node

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/gojue/agentnetfence/internal/policy"
)

// Environment registers the host-approved internal sites and direct exceptions
// for a task environment. An empty list grants no access of that kind.
type Environment struct {
	Name       string      `json:"name"`
	Networks   []string    `json:"networks,omitzero"`
	Domains    []string    `json:"domains,omitzero"`
	Exceptions []Exception `json:"exceptions,omitzero"`
}

// Exception permits only an explicitly requested endpoint of this run. The
// binding deadline must be at least as restrictive as the host approval.
type Exception struct {
	VM        string    `json:"vm"`
	Run       string    `json:"run"`
	Address   string    `json:"address"`
	Port      uint16    `json:"port"`
	ExpiresAt time.Time `json:"expires_at"`
}

// CloneEnvironments detaches mutable caller data from the trusted inventory.
func CloneEnvironments(src []Environment) []Environment {
	out := slices.Clone(src)
	for i, e := range src {
		out[i].Networks = slices.Clone(e.Networks)
		out[i].Domains = slices.Clone(e.Domains)
		out[i].Exceptions = slices.Clone(e.Exceptions)
	}
	return out
}

// ValidateState rejects unknown run states. Legacy bindings are active.
func ValidateState(s string) error {
	switch s {
	case "", "active", "warm", "paused", "retired":
		return nil
	}
	return errors.New("unknown run state")
}

// Phase returns the admission state, including a fail-closed credential gate.
func (b Binding) Phase() string {
	if len(b.CredentialRefs) > 0 && b.services == nil {
		return "credential_blocked"
	}
	if b.State == "" {
		return "active"
	}
	return b.State
}

// Enabled only admits active runs without a missing credential dependency.
func (b Binding) Enabled() bool { return b.Phase() == "active" }

func (c Config) excluded() []string {
	// There is no trusted last-hop verifier in this transport. Registered
	// forwarders must not be reachable through either authorization path.
	return slices.Concat(c.Deny, c.Relays)
}

type endpoint struct {
	vm, run string
	ip      netip.Addr
	port    uint16
}
type profile struct {
	networks   []netip.Prefix
	domains    policy.DomainRules
	exceptions map[endpoint]time.Time
}

type profiles map[string]*profile

func compileProfiles(src []Environment, internal []string) (profiles, error) {
	if src == nil {
		return nil, nil
	}
	var host []netip.Prefix
	for _, raw := range internal {
		ip, err := netip.ParseAddr(raw)
		if err == nil {
			host = append(host, netip.PrefixFrom(ip, ip.BitLen()))
			continue
		}
		if n, err := netip.ParsePrefix(raw); err == nil {
			host = append(host, n)
		}
	}
	out := profiles{}
	for _, e := range src {
		if !validID.MatchString(e.Name) || out[e.Name] != nil {
			return nil, errors.New("invalid or duplicate environment")
		}
		p := &profile{[]netip.Prefix{}, policy.DomainRules{}, map[endpoint]time.Time{}}
		out[e.Name] = p
		for _, raw := range e.Networks {
			n, err := netip.ParsePrefix(raw)
			if err != nil || n.Masked() != n || n.Bits() == 0 || n.Addr().Is4In6() {
				return nil, errors.New("invalid environment network")
			}
			if !slices.ContainsFunc(host, func(h netip.Prefix) bool { return h.Bits() <= n.Bits() && h.Contains(n.Addr()) }) {
				return nil, errors.New("environment network outside host internal ranges")
			}
			p.networks = append(p.networks, n)
		}
		for _, raw := range e.Domains {
			name, err := policy.CanonicalDomainPattern(raw)
			if err != nil || p.domains[name] || len(p.networks) == 0 {
				return nil, errors.New("invalid or duplicate environment site, or missing networks")
			}
			p.domains[name] = true
		}
		for _, x := range e.Exceptions {
			ip, err := netip.ParseAddr(x.Address)
			k := endpoint{x.VM, x.Run, ip, x.Port}
			if err != nil || !ip.Is4() || x.Port == 0 || x.ExpiresAt.IsZero() || !validID.MatchString(x.VM) || !validID.MatchString(x.Run) ||
				!p.exceptions[k].IsZero() || !slices.ContainsFunc(p.networks, func(n netip.Prefix) bool { return n.Contains(ip) }) {
				return nil, errors.New("invalid, duplicate or out-of-environment direct exception")
			}
			p.exceptions[k] = x.ExpiresAt
		}
	}
	return out, nil
}

func (env profiles) validate(b Binding) (policy.Scope, error) {
	scope := policy.Scope{GatewayDNS: b.Slot.DNS != "", HTTPSOnly: b.RequiredCheck() != ""}
	if err := ValidateState(b.State); err != nil {
		return scope, err
	}
	if b.State != "" && b.State != "active" && (b.HasDomains() || len(b.Rules.TCP)+len(b.CredentialRefs) != 0) {
		return scope, errors.New("inactive run must have no grants")
	}
	seen := map[string]bool{}
	for _, ref := range b.CredentialRefs {
		if !validID.MatchString(ref) || seen[ref] {
			return scope, errors.New("invalid or duplicate credential reference")
		}
		seen[ref] = true
	}
	if env == nil && b.Environment == "" {
		return scope, nil
	}
	p := env[b.Environment]
	if p == nil {
		return scope, errors.New("unknown or missing environment")
	}
	scope.Networks = p.networks
	for i, raw := range b.Rules.InternalDomains {
		name, err := policy.CanonicalDomainPattern(raw)
		if _, covered := p.domains.Match(name); err != nil || !covered {
			return scope, fmt.Errorf("rules.internal_domains[%d] outside assigned environment", i)
		}
	}
	return scope, nil
}

// Only a literal, single-host permit may request direct internal TCP. A
// candidate with a shorter approval must shorten its run lease too. That
// makes the same cancellation timer authoritative even during a fetch.
func (env profiles) checkTCP(b Binding, p *policy.Policy) error {
	if env == nil {
		return nil
	}
	e := env[b.Environment]
	for i, r := range b.Rules.TCP {
		if !p.InternalTCP(r) {
			continue
		}
		ip, err := netip.ParseAddr(r.CIDR)
		if err != nil {
			if n, err := netip.ParsePrefix(r.CIDR); err == nil && n.Bits() == 32 {
				ip = n.Addr()
			}
		}
		end := e.exceptions[endpoint{b.VM, b.Run, ip, r.Port}]
		if !ip.Is4() || end.IsZero() || b.ExpiresAt.IsZero() || b.ExpiresAt.After(end) {
			return fmt.Errorf("rules.tcp[%d] requires an exact, unexpired run exception covering the lease", i)
		}
	}
	return nil
}
