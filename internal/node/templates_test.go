// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package node

import (
	"crypto/x509"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gojue/agentnetfence/internal/policy"
)

func templateConfig() Config {
	c := testConfig()
	full := policy.Rules{Domains: []string{"keep.example", "drop.example"}, TCP: c.Bindings[0].Rules.TCP}
	c.Tenants = []policy.Tenant{{Name: "team", Rules: full,
		Templates: []policy.Template{{Name: "reader", Rules: full}}}}
	for i := range c.Bindings {
		c.Bindings[i].Tenant, c.Bindings[i].Template = "team", "reader"
	}
	c.Bindings[0].Rules.Domains = []string{"keep.example", "drop.example"}
	return c
}

func TestTemplateReload(t *testing.T) {
	m, cfg := testManager(t), templateConfig()
	cfg.CA = testCA(t)
	pem, err := os.ReadFile(cfg.CA.Cert)
	roots := x509.NewCertPool()
	if err != nil || !roots.AppendCertsFromPEM(pem) {
		t.Fatal("bad host CA", err)
	}
	apply(t, m, cfg)
	a, b := m.active["a"], m.active["b"]
	keep := inboundSession(t, a, roots, "keep.example")
	revoked := inboundSession(t, a, roots, "drop.example")
	// A full publication narrows both the ceiling and the explicit request.
	cfg.Generation++
	r := &cfg.Tenants[0].Templates[0].Rules
	r.Domains = []string{"keep.example"}
	cfg.Bindings[0].Rules.Domains = []string{"keep.example"}
	apply(t, m, cfg)
	expectClosed(t, revoked)
	if m.active["a"] != a || m.active["b"] != b || a.gateway.Policy.AllowsDomain("drop.example") {
		t.Fatal("ceiling update disturbed a permitted flow or retained a revoked domain")
	}
	// Merely raising the ceiling cannot resubmit a previously withdrawn rule.
	cfg.Generation++
	r.Domains = []string{"keep.example", "drop.example"}
	apply(t, m, cfg)
	if a.gateway.Policy.AllowsDomain("drop.example") || b.gateway.Policy.AllowsDomain("keep.example") {
		t.Fatal("widening the template automatically granted a domain")
	}
	if _, err := keep.Write([]byte("GET ")); err != nil {
		t.Fatal("permitted TLS session lost", err)
	}
	cfg.Generation++
	cfg.Bindings[0].Rules = policy.Rules{}
	apply(t, m, cfg)
	expectClosed(t, keep)
	if m.active["b"] != b || m.active["a"].gateway.Policy.Route(netip.MustParseAddrPort("10.2.3.4:6379")) != policy.Deny {
		t.Fatal("empty request inherited a template or affected another run")
	}
}

func TestTemplateFailureClosesOldPermissions(t *testing.T) {
	for _, tc := range []struct {
		name, reason string
		edit         func(*Config)
	}{
		{"stale request", "rules.domains[1]", func(c *Config) { c.Tenants[0].Templates[0].Rules.Domains = []string{"keep.example"} }},
		{"missing template", "template", func(c *Config) { c.Tenants[0].Templates = nil }},
		{"removed catalog", "catalog", func(c *Config) {
			c.Tenants = nil
			for i := range c.Bindings {
				c.Bindings[i].Template = ""
			}
		}},
		{"missing tenant", "tenant", func(c *Config) { c.Tenants = []policy.Tenant{} }},
		{"invalid limits", "limits", func(c *Config) { c.Limits.Tenant.TCP = -1 }},
		{"replay", "generation", func(c *Config) { c.Generation-- }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, cfg := testManager(t), templateConfig()
			cfg.CA = testCA(t)
			apply(t, m, cfg)
			old := pendingTLS(t, m.active["a"])
			cfg.Generation++
			tc.edit(&cfg)
			err := m.Apply(t.Context(), cfg, nil)
			if err == nil || !strings.Contains(err.Error(), tc.reason) || m.Active() != 0 || m.cfg.Generation != 2 {
				t.Fatalf("unsafe snapshot accepted or reason missing: %v", err)
			}
			expectClosed(t, old)
		})
	}
}

func TestPreviewExpiryAndSlotExclusions(t *testing.T) {
	c := testConfig()
	b := &c.Bindings[0]
	b.Slot.DNS = "10.0.0.1"
	b.Rules.TCP = []policy.TCPRule{{CIDR: "10.0.0.0/30", Port: 53}}
	now := time.Now()
	c.Bindings[1].ExpiresAt = now
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	views, err := c.Preview("", policy.Hints{}, now)
	if err != nil || len(views) != 2 || len(views[0].TCP) != 1 || !views[1].Expired || len(views[1].TCP) != 0 {
		t.Fatal("unexpected expiry view", views, err)
	}
	row := views[0].TCP[0]
	if len(row.Excluded) != 2 || row.Excluded[0].String() != "10.0.0.1/32" || row.Excluded[1].String() != "10.0.0.2/32" {
		t.Fatal("slot boundaries missing", row)
	}
}
