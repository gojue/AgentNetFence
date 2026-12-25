// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package node

import (
	"bytes"
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gojue/agentnetfence/internal/policy"
)

func writeCatalogJSON(t *testing.T, path string, value any) []byte {
	t.Helper()
	body, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	body = append(body, '\n')
	if err := os.WriteFile(path, body, 0600); err != nil {
		t.Fatal(err)
	}
	return body
}

func sharedFixture(t *testing.T) (string, Config, templateDocument) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	cfg := templateConfig()
	cfg.Node = "edge-a"
	cfg.Bindings[0].Rules.Domains = nil
	cfg.Bindings[1].Rules = policy.Rules{}
	doc := templateDocument{Node: cfg.Node, Scope: "production", Version: 11, Tenants: policy.CloneTenants(cfg.Tenants)}
	cfg.Tenants = nil
	path := filepath.Join(dir, "catalog.json")
	data := writeCatalogJSON(t, path, doc)
	cfg.TemplateSource = &TemplateSource{Path: path, Scope: doc.Scope, Version: doc.Version, SHA256: digestOf(data)}
	return filepath.Join(dir, "snapshot.json"), cfg, doc
}

func TestSharedCatalog(t *testing.T) {
	path, cfg, _ := sharedFixture(t)
	m := withCheckpoint(t, path+".state")
	src := m.Local(path)
	fetch := func() Config {
		t.Helper()
		writeCatalogJSON(t, path, cfg)
		c, err := src.Fetch(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	first := fetch()
	if m.Active() != 0 {
		t.Fatal("fetch activated a worker")
	}
	apply(t, m, first)
	a := netip.MustParseAddrPort("10.2.3.4:6379")
	if m.active["a"].gateway.Policy.Route(a) != policy.Relay || m.active["b"].gateway.Policy.Route(a) != policy.Deny {
		t.Fatal("shared ceiling became a grant")
	}
	if got := m.TemplateStats(); got.Reads != 1 || got.Compilations != 1 || got.Subscribers != 2 || got.Version != 11 {
		t.Fatal(got)
	}

	// A shared immutable ceiling does not carry host exclusions or grants.
	first.TemplateSource.Scope = "changed-after-apply"
	cfg.Generation++
	cfg.Deny = []string{a.Addr().String()}
	second := fetch()
	if second.resolved != m.cfg.resolved {
		t.Fatal("same ceiling recompiled")
	}
	apply(t, m, second)
	if m.active["a"].gateway.Policy.Route(a) != policy.Deny {
		t.Fatal("cached template bypassed a new deny")
	}
	receipt, err := ReadReceipt(path + ".state")
	if err != nil || receipt.Templates == nil || receipt.Templates.Reuses != 1 || receipt.Templates.Reads != 2 ||
		receipt.Templates.Compilations != 1 || receipt.Templates.Subscribers != 2 {
		t.Fatal(receipt, err)
	}
	raw, err := json.Marshal(receipt)
	if err != nil || bytes.Contains(raw, []byte("catalog.json")) || bytes.Contains(raw, []byte(cfg.TemplateSource.SHA256)) {
		t.Fatal("status leaked source", err)
	}

	cfg.Generation++
	cfg.Internal = []string{"10.0.0.0/8"}
	third := fetch()
	if third.resolved == second.resolved {
		t.Fatal("reused different internal boundary")
	}
	apply(t, m, third)
	if m.TemplateStats().Compilations != 2 {
		t.Fatal(m.TemplateStats())
	}
	// A stale snapshot remains unable to grant to a different tenant.
	cfg.Generation++
	cfg.Bindings[1].Tenant = "other"
	writeCatalogJSON(t, path, cfg)
	if _, err := src.Fetch(t.Context()); err == nil {
		t.Fatal("unauthorized tenant shared a cache hit")
	}
}

func TestSharedCatalogRejections(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*Config, *templateDocument)
	}{
		{"wrong node", func(c *Config, _ *templateDocument) { c.Node = "edge-b" }},
		{"missing node", func(c *Config, _ *templateDocument) { c.Node = "" }},
		{"different scope", func(c *Config, _ *templateDocument) { c.TemplateSource.Scope = "dev" }},
		{"different version", func(c *Config, _ *templateDocument) { c.TemplateSource.Version++ }},
		{"relative path", func(c *Config, _ *templateDocument) { c.TemplateSource.Path = "catalog.json" }},
		{"ambiguous", func(c *Config, _ *templateDocument) { c.Tenants = []policy.Tenant{} }},
		{"missing tenant", func(c *Config, _ *templateDocument) { c.Bindings[1].Tenant = "" }},
		{"wrong template", func(c *Config, _ *templateDocument) { c.Bindings[1].Template = "other" }},
		{"outside ceiling", func(c *Config, _ *templateDocument) { c.Bindings[0].Rules.TCP[0].Port++ }},
		{"malformed catalog", func(_ *Config, d *templateDocument) { d.Tenants = append(d.Tenants, d.Tenants[0]) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path, cfg, doc := sharedFixture(t)
			src := cfg.TemplateSource.Path
			tc.edit(&cfg, &doc)
			cfg.TemplateSource.SHA256 = digestOf(writeCatalogJSON(t, src, doc))
			writeCatalogJSON(t, path, cfg)
			if _, err := Load(path); err == nil {
				t.Fatal("invalid template source accepted")
			}
		})
	}
	path, cfg, doc := sharedFixture(t)
	writeCatalogJSON(t, path, cfg)
	m := testManager(t)
	src := m.Local(path)
	current, err := src.Fetch(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	apply(t, m, current)
	current.ManagementKeyID = "remote"
	if err := current.Validate(); err == nil {
		t.Fatal("remote source used local template reference")
	}
	current.ManagementKeyID = ""
	current.TemplateSource.Scope = "mutated"
	if err := current.Validate(); err == nil {
		t.Fatal("cached catalog used with mutated reference")
	}
	cfg.Generation++
	writeCatalogJSON(t, path, cfg)
	if err := os.Chmod(cfg.TemplateSource.Path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := src.Fetch(t.Context()); err == nil {
		t.Fatal("unsafe template file accepted")
	}
	if err := os.Chmod(cfg.TemplateSource.Path, 0600); err != nil {
		t.Fatal(err)
	}
	doc.Tenants[0].Templates[0].Rules = policy.Rules{}
	writeCatalogJSON(t, cfg.TemplateSource.Path, doc)
	if _, err := src.Fetch(t.Context()); err == nil {
		t.Fatal("cached permission masked a digest mismatch")
	}
	if err := os.Remove(cfg.TemplateSource.Path); err != nil {
		t.Fatal(err)
	}
	if _, err := src.Fetch(t.Context()); err == nil {
		t.Fatal("cached permission masked a missing source")
	}
}

func TestCatalogRetirement(t *testing.T) {
	path, cfg, doc := sharedFixture(t)
	m := withCheckpoint(t, path+".state")
	a, retire := context.WithCancel(t.Context())
	defer retire()
	m.runs = testLifetimes{{"a", "run-1"}: a, {"b", "run-1"}: t.Context()}
	src := m.Local(path)
	writeCatalogJSON(t, path, cfg)
	old, err := src.Fetch(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	apply(t, m, old)
	stopped := m.active["a"].stopped
	retire()
	select {
	case <-stopped:
	case <-time.After(3 * time.Second):
		t.Fatal("retired run did not drain")
	}
	if m.TemplateStats().Subscribers != 1 {
		t.Fatal("retired run still subscribed")
	}
	if _, err := src.Fetch(a); err == nil || m.TemplateStats().Reads != 1 {
		t.Fatal("canceled refresh ran")
	}

	// A later source version cannot revive the exited process. Dropping the
	// last binding releases the compiled catalog while retaining its watermark.
	cfg.Generation++
	doc.Version++
	cfg.TemplateSource.Version = doc.Version
	cfg.TemplateSource.SHA256 = digestOf(writeCatalogJSON(t, cfg.TemplateSource.Path, doc))
	writeCatalogJSON(t, path, cfg)
	current, err := src.Fetch(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	apply(t, m, current)
	if m.active["a"] != nil || m.TemplateStats().Subscribers != 1 || m.TemplateStats().Compilations != 2 {
		t.Fatal(m.TemplateStats())
	}
	cfg.Generation++
	cfg.Bindings = []Binding{}
	writeCatalogJSON(t, path, cfg)
	empty, err := src.Fetch(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	apply(t, m, empty)
	if m.cfg.resolved != nil || m.TemplateStats().Subscribers != 0 {
		t.Fatal("unreferenced catalog retained")
	}
	m.Close()
	if err := m.ReleaseCheckpoint(); err != nil {
		t.Fatal(err)
	}

	restarted := withCheckpoint(t, path+".state")
	old.Generation = cfg.Generation + 1
	if err := restarted.Apply(t.Context(), old, nil); err == nil || restarted.Active() != 0 {
		t.Fatal("old template replayed across restart")
	}
	// Same-version substitutions fail even if the new digest is correct.
	cfg.Generation++
	doc.Scope = "substitute"
	cfg.TemplateSource.Scope = doc.Scope
	cfg.TemplateSource.SHA256 = digestOf(writeCatalogJSON(t, cfg.TemplateSource.Path, doc))
	writeCatalogJSON(t, path, cfg)
	if _, err := restarted.Local(path).Fetch(t.Context()); err == nil {
		t.Fatal("same version redefined")
	}
	cfg.TemplateSource = nil
	writeCatalogJSON(t, path, cfg)
	if _, err := restarted.Local(path).Fetch(t.Context()); err == nil {
		t.Fatal("removed mandatory template source")
	}
}
