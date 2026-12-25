// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

// Package resolver routes authorized names to host-configured DNS servers.
// A lookup uses exactly one trust zone and checks an entire server's answers
// before returning candidates for the gateway's final live-policy check.
package resolver

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"time"

	"github.com/gojue/agentnetfence/internal/policy"

	dns "golang.org/x/net/dns/dnsmessage"
)

// Lookup errors have fixed text and never expose names, addresses or wire data.
var (
	ErrRefused   = errors.New("DNS lookup refused")
	ErrNoName    = errors.New("DNS name does not exist")
	ErrNoRecords = errors.New("DNS has no usable records")
	ErrBoundary  = errors.New("DNS answer outside authorized networks")
	ErrTimeout   = errors.New("DNS server timed out")
	ErrFailure   = errors.New("DNS service unavailable")
	ErrInvalid   = errors.New("invalid DNS response")
)

// Config is set only by the local host. Each entry is a literal IP:port.
// Omission of a zone disables all lookups in that zone.
type Config struct {
	Public    []string `json:"public,omitempty"`
	Internal  []string `json:"internal,omitempty"`
	TimeoutMS int      `json:"timeout_ms,omitempty"`
}

// Clone detaches both server lists from mutable input. A nil config keeps the
// legacy host resolver, while an explicitly empty config is rejected.
func (c *Config) Clone() *Config {
	if c == nil {
		return nil
	}
	return &Config{Public: slices.Clone(c.Public), Internal: slices.Clone(c.Internal), TimeoutMS: c.TimeoutMS}
}

// Validate checks all endpoints and limits without performing network I/O.
func (c *Config) Validate() error {
	_, err := c.Compile()
	return err
}

// Resolver is immutable and safe for concurrent requests across runs.
// It has no cache, system search path or cross-zone fallback.
type Resolver struct {
	public, internal []netip.AddrPort
	timeout          time.Duration
}

// Compile validates and pins each zone's ordered server list. A server cannot
// occupy two positions, even when alternate textual spellings refer to it.
func (c *Config) Compile() (*Resolver, error) {
	if c == nil {
		return nil, nil
	}
	if len(c.Public)+len(c.Internal) == 0 || len(c.Public) > 4 || len(c.Internal) > 4 {
		return nil, errors.New("configure at least one DNS server and at most four per zone")
	}
	ms := c.TimeoutMS
	if ms == 0 {
		ms = 1000
	}
	if ms < 10 || ms > 2000 {
		return nil, errors.New("resolver timeout_ms must be between 10 and 2000")
	}
	r := &Resolver{timeout: time.Duration(ms) * time.Millisecond}
	seen := map[netip.AddrPort]bool{}
	for _, zone := range []struct {
		raw []string
		out *[]netip.AddrPort
	}{{c.Public, &r.public}, {c.Internal, &r.internal}} {
		for _, endpoint := range zone.raw {
			addr, err := netip.ParseAddrPort(endpoint)
			ip := addr.Addr()
			if err != nil || addr.Port() == 0 || ip.Is4In6() || ip.Zone() != "" ||
				(!ip.IsGlobalUnicast() && !ip.IsLoopback()) || seen[addr] {
				return nil, errors.New("invalid or duplicate DNS server, expected distinct literal IP:port endpoints")
			}
			seen[addr] = true
			*zone.out = append(*zone.out, addr)
		}
	}
	return r, nil
}

// Lookup checks the name and zone before any network I/O. An attempt includes
// both address families, including any TCP retry for a truncated response.
// Only a service failure or timeout may start a fresh attempt in this zone.
func (r *Resolver) Lookup(ctx context.Context, p *policy.Policy, name string) ([]netip.Addr, error) {
	host, err := policy.CanonicalDomain(name)
	internal, ok := p.DomainZone(host)
	if r == nil || err != nil || !ok {
		return nil, ErrRefused
	}
	servers := r.public
	if internal {
		servers = r.internal
	}
	last := ErrRefused
	for _, server := range servers {
		if ctx.Err() != nil {
			return nil, contextError(ctx)
		}
		attempt, cancel := context.WithTimeout(ctx, r.timeout)
		ips, err := lookupServer(attempt, server, p, host)
		if err == nil && attempt.Err() != nil {
			err = contextError(attempt)
		}
		cancel()
		if ctx.Err() != nil {
			return nil, contextError(ctx)
		}
		if err != ErrFailure && err != ErrTimeout {
			return ips, err
		}
		last = err
	}
	return nil, last
}

func contextError(ctx context.Context) error {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return ErrTimeout
	}
	return ctx.Err()
}

func lookupServer(ctx context.Context, server netip.AddrPort, p *policy.Policy, host string) ([]netip.Addr, error) {
	v4, err := query(ctx, server, host, dns.TypeA)
	if err != nil {
		return nil, err
	}
	if len(v4) == 0 {
		return nil, ErrNoRecords
	}
	// A prohibited A answer is terminal even if the AAAA service is down.
	if _, err := p.Select(host, v4); err != nil {
		return nil, ErrBoundary
	}
	v6, err := query(ctx, server, host, dns.TypeAAAA)
	if err != nil {
		return nil, err
	}
	all := append(v4, v6...)
	if _, err := p.Select(host, all); err != nil {
		return nil, ErrBoundary
	}
	return all, nil
}
