// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package node

import (
	"io"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/gojue/agentnetfence/internal/egress"
	"github.com/gojue/agentnetfence/internal/policy"
	"github.com/gojue/agentnetfence/internal/proxy"
)

func managedServiceConfig(t *testing.T) Config {
	t.Helper()
	c := testConfig()
	b := &c.Bindings[0]
	b.OnlineOnly = true
	b.ExpiresAt = time.Now().Add(time.Minute)
	b.Rules = policy.Rules{Domains: []string{"ack.example.test"}}
	b.CredentialRefs = []string{"approval"}
	c.Services = []proxy.Service{{VM: b.VM, Run: b.Run, Ref: b.CredentialRefs[0], Scope: "ack", Host: b.Rules.Domains[0],
		TokenFile: filepath.Join(t.TempDir(), "absent"), Response: "ack-v1", Check: "allow"}}
	return c
}

func TestManagedServiceBinding(t *testing.T) {
	c := managedServiceConfig(t)
	b, p, err := c.Find("a")
	if err != nil || !b.Enabled() || b.services == nil || !p.AllowsDomain("ack.example.test") {
		t.Fatal("valid host reference failed", err)
	}
	if c.Bindings[0].services != nil {
		t.Fatal("validation mutated input")
	}
	preview, err := c.Preview("a", policy.Hints{}, time.Now())
	if err != nil || len(preview) != 1 || preview[0].State != "active" || len(preview[0].Domains) != 1 {
		t.Fatal("preview lost approved service", err)
	}
	if preview[0].Check != "service_check" || len(preview[0].Domains[0].Ports) != 1 || preview[0].Domains[0].Ports[0] != 443 || p.Route(netip.MustParseAddrPort("93.184.216.34:80")) != policy.Deny {
		t.Fatal("unverified plaintext or offline approval")
	}
	empty := c
	empty.Bindings = []Binding{}
	if err := empty.Validate(); err != nil {
		t.Fatal("bootstrap rejected unclaimed host catalog", err)
	}
	// Even a copy of a previously resolved binding loses its approval.
	unresolved := Config{Generation: c.Generation, Bindings: []Binding{b}}
	b, p, err = unresolved.Find("a")
	if err != nil || b.Enabled() || b.Phase() != "credential_blocked" || p.AllowsDomain("ack.example.test") {
		t.Fatal("unresolved credential inherited old permissions", err)
	}
	c.CA = testCA(t)
	m := testManager(t)
	apply(t, m, c)
	w := m.active["a"]
	neighbor := m.active["b"]
	if w == nil || w.gateway.Services == nil || neighbor == nil || neighbor.gateway.Services != nil {
		t.Fatal("credential delivery crossed run boundary")
	}
	old := pendingTLS(t, w)
	c.Generation++
	c.Services[0].Check = "deny"
	apply(t, m, c)
	if m.active["a"] == w || m.active["b"] != neighbor {
		t.Fatal("wrong workers changed after service approval update")
	}
	if n, err := old.Read(make([]byte, 1)); n != 0 || err != io.EOF {
		t.Fatal("old approval still active", n, err)
	}
}

func TestManagedServiceRejectsMismatch(t *testing.T) {
	for name, edit := range map[string]func(*Config, *Binding, *proxy.Service){
		"owner":    func(_ *Config, _ *Binding, s *proxy.Service) { s.VM = "b" },
		"run":      func(_ *Config, b *Binding, _ *proxy.Service) { b.Run = "new" },
		"audience": func(_ *Config, _ *Binding, s *proxy.Service) { s.Host = "other.example.test" },
		"unknown":  func(_ *Config, b *Binding, _ *proxy.Service) { b.CredentialRefs[0] = "other" },
		"omitted":  func(_ *Config, b *Binding, _ *proxy.Service) { b.CredentialRefs = nil },
		"extra host": func(_ *Config, b *Binding, _ *proxy.Service) {
			b.Rules.Domains = append(b.Rules.Domains, "other.example.test")
		},
		"raw grant": func(_ *Config, b *Binding, _ *proxy.Service) {
			b.Rules.TCP = []policy.TCPRule{{CIDR: "93.184.216.34", Port: 443}}
		},
		"delegated": func(c *Config, b *Binding, _ *proxy.Service) {
			c.Exits = []egress.Route{{VM: b.VM, Run: b.Run, Mode: "delegate"}}
		},
		"issuer key":    func(c *Config, _ *Binding, s *proxy.Service) { c.CA.Key = s.TokenFile },
		"relative file": func(_ *Config, _ *Binding, s *proxy.Service) { s.TokenFile = "../key" },
		"duplicate":     func(c *Config, _ *Binding, s *proxy.Service) { c.Services = append(c.Services, *s) },
		"no acceptance": func(_ *Config, _ *Binding, s *proxy.Service) { s.Response = "" },
		"rewrite":       func(_ *Config, _ *Binding, s *proxy.Service) { s.Check = "redirect" },
		"offline":       func(_ *Config, b *Binding, _ *proxy.Service) { b.OnlineOnly = false },
		"unbounded":     func(_ *Config, b *Binding, _ *proxy.Service) { b.ExpiresAt = time.Time{} },
	} {
		t.Run(name, func(t *testing.T) {
			c := managedServiceConfig(t)
			edit(&c, &c.Bindings[0], &c.Services[0])
			if c.bindServices() == nil {
				t.Fatal("unsafe managed service accepted")
			}
		})
	}
}

func TestServiceCatalogSurvivesRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state")
	cfg := managedServiceConfig(t)
	cfg.CA = testCA(t)
	m := withCheckpoint(t, path)
	apply(t, m, cfg)
	m.Close()
	if err := m.ReleaseCheckpoint(); err != nil {
		t.Fatal(err)
	}
	// Dropping the catalog and references together would silently turn a
	// managed endpoint into an ordinary HTTP/HTTPS grant.
	next := cfg
	next.Generation++
	next.Services = nil
	next.Bindings = append([]Binding(nil), cfg.Bindings...)
	next.Bindings[0].CredentialRefs = nil
	if _, err := Compare(cfg, next, policy.Hints{}, time.Now()); err == nil {
		t.Fatal("preview accepted a missing service catalog")
	}
	m = withCheckpoint(t, path)
	if err := m.Apply(t.Context(), next, nil); err == nil || m.Active() != 0 {
		t.Fatal("restarted without the required catalog")
	}
	next.Services = []proxy.Service{}
	next.Bindings[0].Rules = policy.Rules{}
	raw, err := next.Encode()
	if err != nil {
		t.Fatal(err)
	}
	restored, err := parse(raw)
	if err != nil || restored.Services == nil {
		t.Fatal("explicit withdrawal was lost", err)
	}
	apply(t, m, restored)
}

func TestWildcardManagedAudience(t *testing.T) {
	c := managedServiceConfig(t)
	b := &c.Bindings[0]
	b.Rules.Domains = []string{"*.example.test"}
	if err := c.Validate(); err == nil {
		t.Fatal("accepted wildcard credential audience")
	}
	b.CredentialRefs = nil
	if err := c.Validate(); err == nil {
		t.Fatal("allowed uncredentialed wildcard access to managed site")
	}
	b.Run = "another"
	if err := c.Validate(); err != nil {
		t.Fatal("managed site affected another run", err)
	}
}
