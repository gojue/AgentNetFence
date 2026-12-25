// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"net/netip"
	"strings"
	"testing"
)

func mustCatalog(t *testing.T, tenants []Tenant, internal ...string) *Catalog {
	t.Helper()
	c, err := NewCatalog(tenants, internal)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestCatalogCeilingsAndIsolation(t *testing.T) {
	tenant := Rules{
		TCP:             []TCPRule{{"10.0.0.128/25", 443}, {"10.0.0.0/25", 443}, {"10.0.0.7", 443}, {"10.0.0.0/24", 80}},
		Domains:         []string{"api.example", "tenant.example"},
		InternalDomains: []string{"db.example"},
	}
	template := Rules{
		TCP:             []TCPRule{{"10.0.0.0/23", 443}},
		Domains:         []string{"API.Example.", "template.example"},
		InternalDomains: []string{"db.example"},
	}
	tenants := []Tenant{
		{"a", tenant, []Template{{"web", template}}},
		{"b", tenant, []Template{{"web", Rules{}}}},
	}
	internal := []string{"fd00::/8", "10.0.0.0/8", "192.168.0.0/16"}
	c := mustCatalog(t, tenants, internal...)
	template.Domains[0], tenant.TCP[0].CIDR, internal[2] = "changed.example", "8.8.8.8", "172.16.0.0/12"

	r := Rules{TCP: []TCPRule{{"10.0.0.0/24", 443}}, Domains: []string{"Api.Example"}, InternalDomains: []string{"DB.Example."}}
	p, err := c.Compile("a", "web", r, []string{"10.0.0.9"})
	if err != nil {
		t.Fatal(err)
	}
	if p.Route(netip.MustParseAddrPort("10.0.0.255:443")) != Relay ||
		p.Route(netip.MustParseAddrPort("10.0.0.9:443")) != Deny ||
		p.Route(netip.MustParseAddrPort("10.0.0.7:80")) != HTTP ||
		p.AllowsDomain("tenant.example") || p.AllowsDomain("template.example") {
		t.Fatal("grants must be limited to the request and respect platform exclusions")
	}
	if _, err := p.Select("db.example", []netip.Addr{netip.MustParseAddr("192.168.1.1")}); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		tenant, template string
		r                Rules
		entry, source    string
	}{
		{"a", "web", Rules{TCP: []TCPRule{{"10.0.0.1", 443}, {"10.0.0.0/23", 443}}}, "rules.tcp[1]", `tenant "a"`},
		{"a", "web", Rules{TCP: []TCPRule{{"10.0.0.1", 80}}}, "rules.tcp[0]", `template "web"`},
		{"a", "web", Rules{Domains: []string{"api.example", "tenant.example"}}, "rules.domains[1]", `template "web"`},
		{"a", "web", Rules{Domains: []string{"template.example"}}, "rules.domains[0]", `tenant "a"`},
		{"a", "web", Rules{Domains: []string{"sub.api.example"}}, "sub.api.example", `tenant "a"`},
		{"a", "web", Rules{InternalDomains: []string{"api.example"}}, "rules.internal_domains[0]", "network zone"},
		{"a", "web", Rules{Domains: []string{"db.example"}}, "rules.domains[0]", "network zone"},
		{"b", "web", r, "rules.tcp[0]", `tenant "b" template "web"`},
	} {
		got, err := c.Compile(tc.tenant, tc.template, tc.r, nil)
		if got != nil || err == nil || !strings.Contains(err.Error(), tc.entry) || !strings.Contains(err.Error(), tc.source) {
			t.Errorf("%+v: %v, %v", tc, got, err)
		}
	}
	for _, r := range []Rules{{}, {TCP: []TCPRule{}, Domains: []string{}, InternalDomains: []string{}}} {
		p, err := c.Compile("a", "web", r, nil)
		if err != nil || p.AllowsDomain("api.example") || p.Route(netip.MustParseAddrPort("10.0.0.1:443")) != Deny {
			t.Fatalf("empty request inherited permissions: %v", err)
		}
	}
}

func TestCatalogCIDRCoverage(t *testing.T) {
	all := Rules{TCP: []TCPRule{{"0.0.0.0/0", 443}}}
	for _, tc := range []struct {
		tcp     []TCPRule
		allowed bool
	}{
		{[]TCPRule{{"128.0.0.0/1", 443}, {"0.0.0.0/1", 443}}, true},
		{[]TCPRule{{"0.0.0.0/1", 443}, {"128.0.0.0/1", 80}}, false},
		{[]TCPRule{{"0.0.0.0/2", 443}, {"128.0.0.0/1", 443}}, false},
		{[]TCPRule{{"0.0.0.0", 443}, {"255.255.255.255", 443}}, false},
	} {
		c := mustCatalog(t, []Tenant{{"a", all, []Template{{"t", Rules{TCP: tc.tcp}}}}})
		// A deny covering a gap must not turn an over-broad request into a valid one.
		_, err := c.Compile("a", "t", all, []string{"0.0.0.0/0"})
		if (err == nil) != tc.allowed {
			t.Errorf("%v: %v", tc, err)
		}
	}
}

func TestCatalogValidation(t *testing.T) {
	for _, tenants := range [][]Tenant{
		{{Name: ""}}, {{Name: "bad name"}}, {{Name: "a"}, {Name: "a"}},
		{{Name: "a", Templates: []Template{{Name: ""}}}},
		{{Name: "a", Templates: []Template{{Name: "x"}, {Name: "x"}}}},
		{{Name: "a", Rules: Rules{TCP: []TCPRule{{"10.2.0.1/16", 443}}}}},
		{{Name: "a", Templates: []Template{{Name: "x", Rules: Rules{Domains: []string{"api.example"}, InternalDomains: []string{"API.EXAMPLE."}}}}}},
	} {
		if c, err := NewCatalog(tenants, []string{"10.0.0.0/8"}); err == nil || c != nil {
			t.Errorf("accepted invalid tenants: %+v", tenants)
		}
	}
	legacy := mustCatalog(t, nil)
	r := Rules{Domains: []string{"api.example"}}
	for _, name := range []string{"", "budget"} {
		if err := legacy.Authorize(name, "", r); err != nil {
			t.Fatal(err)
		}
	}
	configured := mustCatalog(t, []Tenant{{Name: "a", Templates: []Template{{Name: "web"}}}})
	for _, tc := range []struct {
		c                *Catalog
		tenant, template string
	}{
		{nil, "", ""}, {&Catalog{}, "", ""}, {legacy, "budget", "web"}, {legacy, "bad name", ""},
		{mustCatalog(t, []Tenant{}), "", ""}, {configured, "", "web"}, {configured, "unknown", "web"}, {configured, "a", ""},
	} {
		if tc.c.Authorize(tc.tenant, tc.template, Rules{}) == nil {
			t.Errorf("accepted unresolved scope %+v", tc)
		}
	}
	if legacy.Authorize("", "", Rules{TCP: []TCPRule{{"bad", 443}}}) == nil {
		t.Fatal("unvalidated legacy request")
	}
}

func TestWildcardCeilings(t *testing.T) {
	tenant := Rules{Domains: []string{"*.example.test", "only.other.test"}}
	template := Rules{Domains: []string{"*.eu.example.test", "*.other.test"}}
	c := mustCatalog(t, []Tenant{{"a", tenant, []Template{{"t", template}}}}, "10.0.0.0/8")
	for _, name := range []string{"*.EU.example.test.", "api.eu.example.test", "*.v1.eu.example.test", "only.other.test"} {
		if err := c.Authorize("a", "t", Rules{Domains: []string{name}}); err != nil {
			t.Error(name, err)
		}
	}
	for _, name := range []string{"*.example.test", "eu.example.test", "api.us.example.test", "*.other.test", "*.only.other.test"} {
		if err := c.Authorize("a", "t", Rules{Domains: []string{name}}); err == nil {
			t.Errorf("allowed wider request %q", name)
		}
	}
	if err := c.Authorize("a", "t", Rules{InternalDomains: []string{"*.eu.example.test"}}); err == nil {
		t.Error("accepted a different trust zone")
	}
}
