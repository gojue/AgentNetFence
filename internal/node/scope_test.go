// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package node

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/gojue/agentnetfence/internal/policy"
	"github.com/gojue/agentnetfence/internal/resolver"
)

func environmentConfig() Config {
	c := testConfig()
	c.Bindings = c.Bindings[:1]
	b := &c.Bindings[0]
	b.Environment, b.ExpiresAt = "prod", time.Now().Add(time.Hour)
	c.Internal = []string{"10.0.0.0/8", "8.8.8.0/24", "fd12::/32"}
	c.Environments = []Environment{
		{Name: "prod", Networks: []string{"10.2.0.0/16", "fd12:0:1::/48"}, Domains: []string{"DB.example."},
			Exceptions: []Exception{{VM: b.VM, Run: b.Run, Address: "10.2.3.4", Port: 6379, ExpiresAt: b.ExpiresAt}}},
		{Name: "dev", Networks: []string{"10.3.0.0/16", "8.8.8.0/24"}, Domains: []string{"dev.example"}},
	}
	return c
}

func scopePreview(t *testing.T, c Config, hints policy.Hints, now time.Time) BindingPreview {
	t.Helper()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	result, err := c.Preview("a", hints, now)
	if err != nil || len(result) != 1 {
		t.Fatal(result, err)
	}
	return result[0]
}

func TestEnvironmentException(t *testing.T) {
	for _, cidr := range []string{"10.2.3.4", "10.2.3.4/32"} {
		c := environmentConfig()
		b := &c.Bindings[0]
		b.Rules.TCP[0].CIDR = cidr
		_, p, err := c.Find(b.VM)
		if err != nil {
			t.Fatal(err)
		}
		for dst, want := range map[string]policy.Action{
			"10.2.3.4:6379": policy.Relay, "10.2.3.5:6379": policy.Deny, "10.2.3.4:6380": policy.Deny,
		} {
			if got := p.Route(netip.MustParseAddrPort(dst)); got != want {
				t.Errorf("%s %s: got %s, want %s", cidr, dst, got, want)
			}
		}
		view := scopePreview(t, c, policy.Hints{}, b.ExpiresAt.Add(-1))
		if view.Environment != "prod" || view.Expired || len(view.TCP) != 1 || !view.TCP[0].ArbitraryBytes {
			t.Fatal(view)
		}
		view = scopePreview(t, c, policy.Hints{}, b.ExpiresAt)
		if !view.Expired || len(view.TCP) != 0 {
			t.Fatal("expired permission still effective", view)
		}
		b.Rules.TCP = nil
		_, p, err = c.Find(b.VM)
		if err != nil || p.Route(netip.MustParseAddrPort("10.2.3.4:6379")) != policy.Deny {
			t.Fatal("approval itself became an active grant", err)
		}
	}
}

func TestEnvironmentRejectsEscalation(t *testing.T) {
	for name, edit := range map[string]func(*Config, *Binding, *Environment){
		"absent catalog":              func(c *Config, _ *Binding, _ *Environment) { c.Environments = nil },
		"empty catalog":               func(c *Config, _ *Binding, _ *Environment) { c.Environments = []Environment{} },
		"missing assignment":          func(_ *Config, b *Binding, _ *Environment) { b.Environment = "" },
		"unknown assignment":          func(_ *Config, b *Binding, _ *Environment) { b.Environment = "other" },
		"other environment":           func(_ *Config, b *Binding, _ *Environment) { b.Environment = "dev" },
		"duplicate":                   func(c *Config, _ *Binding, e *Environment) { c.Environments = append(c.Environments, *e) },
		"duplicate site":              func(_ *Config, _ *Binding, e *Environment) { e.Domains = append(e.Domains, "db.example") },
		"unregistered site":           func(_ *Config, b *Binding, _ *Environment) { b.Rules.InternalDomains = []string{"dev.example"} },
		"unregistered public segment": func(c *Config, _ *Binding, _ *Environment) { c.Internal[1] = "8.8.9.0/24" },
		"partially registered":        func(c *Config, _ *Binding, _ *Environment) { c.Internal[1] = "8.8.8.0/25" },
		"split host entries": func(c *Config, _ *Binding, _ *Environment) {
			c.Internal[1] = "8.8.8.0/25"
			c.Internal = append(c.Internal, "8.8.8.128/25")
		},
		"different address family": func(c *Config, _ *Binding, _ *Environment) { c.Internal = c.Internal[:2] },
		"noncanonical":             func(_ *Config, _ *Binding, e *Environment) { e.Networks[0] = "10.2.1.0/16" },
		"missing approval":         func(_ *Config, _ *Binding, e *Environment) { e.Exceptions = nil },
		"duplicate approval":       func(_ *Config, _ *Binding, e *Environment) { e.Exceptions = append(e.Exceptions, e.Exceptions[0]) },
		"other VM":                 func(_ *Config, b *Binding, _ *Environment) { b.VM = "b" },
		"other run":                func(_ *Config, b *Binding, _ *Environment) { b.Run = "run-2" },
		"other port":               func(_ *Config, b *Binding, _ *Environment) { b.Rules.TCP[0].Port++ },
		"other address":            func(_ *Config, b *Binding, _ *Environment) { b.Rules.TCP[0].CIDR = "10.2.3.5" },
		"subnet":                   func(_ *Config, b *Binding, _ *Environment) { b.Rules.TCP[0].CIDR = "10.2.3.4/31" },
		"private overlap":          func(_ *Config, b *Binding, _ *Environment) { b.Rules.TCP[0].CIDR = "172.0.0.0/8" },
		"registered overlap":       func(_ *Config, b *Binding, _ *Environment) { b.Rules.TCP[0].CIDR = "8.8.0.0/16" },
		"carrier NAT":              func(_ *Config, b *Binding, _ *Environment) { b.Rules.TCP[0].CIDR = "100.64.1.2" },
		"outside assignment": func(_ *Config, b *Binding, e *Environment) {
			e.Exceptions[0].Address, b.Rules.TCP[0].CIDR = "10.3.3.4", "10.3.3.4"
		},
		"no deadline":    func(_ *Config, _ *Binding, e *Environment) { e.Exceptions[0].ExpiresAt = time.Time{} },
		"expired":        func(_ *Config, _ *Binding, e *Environment) { e.Exceptions[0].ExpiresAt = time.Now().Add(-time.Hour) },
		"no lease":       func(_ *Config, b *Binding, _ *Environment) { b.ExpiresAt = time.Time{} },
		"lease too long": func(_ *Config, b *Binding, _ *Environment) { b.ExpiresAt = b.ExpiresAt.Add(1) },
	} {
		t.Run(name, func(t *testing.T) {
			c := environmentConfig()
			edit(&c, &c.Bindings[0], &c.Environments[0])
			if err := c.Validate(); err == nil {
				t.Fatal("unsafe snapshot accepted")
			}
		})
	}
}

func TestEnvironmentActivation(t *testing.T) {
	for name, edit := range map[string]func(*Config){
		"expired approval and lease": func(c *Config) {
			end := time.Now().Add(-time.Second)
			c.Environments[0].Exceptions[0].ExpiresAt, c.Bindings[0].ExpiresAt = end, end
		},
		"revoked approval":              func(c *Config) { c.Environments[0].Exceptions = nil },
		"lease renewal beyond approval": func(c *Config) { c.Bindings[0].ExpiresAt = c.Bindings[0].ExpiresAt.Add(1) },
		"catalog removed":               func(c *Config) { c.Bindings[0].Environment, c.Environments = "", nil },
		"within-run reassignment": func(c *Config) {
			c.Bindings[0].Environment = "dev"
			c.Bindings[0].Rules.TCP = nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			c, m := environmentConfig(), testManager(t)
			apply(t, m, c)
			if m.Active() != 1 {
				t.Fatal("approved exception did not activate")
			}
			c.Generation++
			edit(&c)
			if m.cfg.Environments[0].Exceptions[0].ExpiresAt.Before(time.Now()) {
				t.Fatal("caller mutation changed the installed approval")
			}
			if err := m.Apply(t.Context(), c, nil); err == nil || m.Active() != 0 {
				t.Fatal("invalid replacement left an active grant", err)
			}
		})
	}
}

func TestEnvironmentResolutionAndPreview(t *testing.T) {
	c := environmentConfig()
	c.Deny, c.Relays = []string{"10.2.3.6"}, []string{"10.2.3.8/31", "1.1.1.2"}
	c.Bindings[0].Rules = policy.Rules{InternalDomains: []string{"db.example"}, Domains: []string{"web.example"}}
	_, p, err := c.Find("a")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		host    string
		answers []string
		want    string
	}{
		{"db.example", []string{"fd12:0:1::1", "10.2.3.4"}, "10.2.3.4"},
		{"db.example", []string{"10.2.3.4", "10.3.3.4"}, ""},
		{"db.example", []string{"10.2.3.4", "fd12:0:2::1"}, ""},
		{"db.example", []string{"10.2.3.4", "10.2.3.6"}, ""},
		{"db.example", []string{"10.2.3.4", "10.2.3.9"}, ""},
		{"db.example", []string{"1.1.1.1"}, ""},
		{"web.example", []string{"1.1.1.1"}, "1.1.1.1"},
		{"web.example", []string{"1.1.1.1", "1.1.1.2"}, ""},
		{"web.example", []string{"1.1.1.1", "8.8.8.8"}, ""},
		{"web.example", []string{"10.2.3.4"}, ""},
	} {
		var addresses []netip.Addr
		for _, s := range tc.answers {
			addresses = append(addresses, netip.MustParseAddr(s))
		}
		ip, err := p.Select(tc.host, addresses)
		want := "deny"
		if tc.want != "" {
			want = "allow"
		}
		if (err == nil) != (tc.want != "") || err == nil && ip.String() != tc.want {
			t.Errorf("%s %v selected %s, %v", tc.host, tc.answers, ip, err)
		}
		hints := policy.Hints{Domains: []policy.DomainHint{{Name: tc.host, Addresses: tc.answers}}}
		view := scopePreview(t, c, hints, time.Now())
		i := slices.IndexFunc(view.Domains, func(d policy.DomainPreview) bool { return d.Name == tc.host })
		if i < 0 || view.Domains[i].Resolution != want || view.Domains[i].Selected != tc.want {
			t.Errorf("preview mismatch for %s %v: %+v", tc.host, tc.answers, view.Domains)
		}
	}
}

func TestEnvironmentExclusionsOverrideApproval(t *testing.T) {
	for _, relay := range []bool{false, true} {
		c := environmentConfig()
		if relay {
			c.Relays = []string{"10.2.3.0/24"}
		} else {
			c.Deny = []string{"10.2.3.4"}
		}
		_, p, err := c.Find("a")
		if err != nil || p.Route(netip.MustParseAddrPort("10.2.3.4:6379")) != policy.Deny {
			t.Fatal("exception overrode exclusion", err)
		}
		view := scopePreview(t, c, policy.Hints{}, time.Now())
		if len(view.TCP) != 1 || view.TCP[0].ArbitraryBytes || len(view.TCP[0].Effective) != 0 || len(view.TCP[0].Excluded) != 1 {
			t.Fatal("preview missed exclusion", view)
		}
	}
}

func TestControlledDNSPreview(t *testing.T) {
	for _, controlled := range []bool{false, true} {
		c := environmentConfig()
		b := &c.Bindings[0]
		if controlled {
			b.Slot.DNS = "10.0.0.1"
		}
		c.Relays = []string{"1.1.1.2/31"}
		b.Rules.TCP = []policy.TCPRule{{CIDR: "1.1.1.0/30", Port: 53}, {CIDR: "1.1.1.1", Port: 853}}
		_, p, err := c.Find("a")
		if err != nil {
			t.Fatal(err)
		}
		want := policy.Relay
		if controlled {
			want = policy.Deny
		}
		if p.Route(netip.MustParseAddrPort("1.1.1.1:53")) != want ||
			p.Route(netip.MustParseAddrPort("1.1.1.2:53")) != policy.Deny ||
			p.Route(netip.MustParseAddrPort("1.1.1.1:853")) != policy.Relay {
			t.Fatalf("unexpected route with controlled DNS = %v", controlled)
		}
		view := scopePreview(t, c, policy.Hints{}, time.Now())
		if len(view.TCP) != 2 || !view.TCP[1].ArbitraryBytes || view.TCP[0].ArbitraryBytes == controlled ||
			slices.ContainsFunc(view.Warnings, func(w policy.Warning) bool { return w.Code == "gateway_dns" }) != controlled {
			t.Fatal(view)
		}
		row := view.TCP[0]
		var effective, blocked []netip.Prefix
		if controlled {
			blocked = []netip.Prefix{netip.MustParsePrefix("1.1.1.0/31")}
		} else {
			effective = []netip.Prefix{netip.MustParsePrefix("1.1.1.0/31")}
		}
		if !slices.Equal(row.Excluded, []netip.Prefix{netip.MustParsePrefix("1.1.1.2/31")}) ||
			!slices.Equal(row.Effective, effective) || !slices.Equal(row.BlockedByService, blocked) {
			t.Fatal(row)
		}
	}
}

func TestWildcardEnvironment(t *testing.T) {
	c := environmentConfig()
	c.Environments[0].Domains = []string{"*.prod.example.test"}
	b := &c.Bindings[0]
	b.Rules = policy.Rules{InternalDomains: []string{"*.eu.prod.example.test", "api.prod.example.test"}}
	_, p, err := c.Find(b.VM)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Select("db.eu.prod.example.test", []netip.Addr{netip.MustParseAddr("10.3.0.1")}); err == nil {
		t.Fatal("reached another environment")
	}
	for _, name := range []string{"*.example.test", "prod.example.test", "*.dev.example.test"} {
		b.Rules.InternalDomains = []string{name}
		if err := c.Validate(); err == nil {
			t.Errorf("accepted %q outside environment", name)
		}
	}
	for _, name := range []string{"*.example.test", "*.eu.prod.example.test", "db.prod.example.test"} {
		b.Rules = policy.Rules{Domains: []string{name}}
		if err := c.Validate(); err == nil {
			t.Errorf("reclassified %q as public", name)
		}
	}
}

func TestWildcardSplitDNSIsolation(t *testing.T) {
	c := testConfig()
	c.Internal = []string{"10.0.0.0/8"}
	c.Resolvers = &resolver.Config{Public: []string{"192.0.2.1:53"}, Internal: []string{"10.60.0.3:53"}}
	c.Bindings[0].Rules = policy.Rules{InternalDomains: []string{"*.prod.example.test"}}
	c.Bindings[1].Rules = policy.Rules{Domains: []string{"prod.example.test"}}
	if err := c.Validate(); err != nil {
		t.Fatal("apex does not overlap the subdomains", err)
	}
	for _, name := range []string{"db.prod.example.test", "*.example.test"} {
		c.Bindings[1].Rules.Domains[0] = name
		if err := c.Validate(); err == nil {
			t.Errorf("public rule %q overrides another run's internal zone", name)
		}
	}
}
