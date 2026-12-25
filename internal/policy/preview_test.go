// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"encoding/json"
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestPreviewAgainstRoute(t *testing.T) {
	c := mustCatalog(t, nil)
	r := Rules{TCP: []TCPRule{{"0.0.0.0/0", 443}}}
	denied := []string{"9.9.9.9", "10.0.0.0/24", "10.0.0.3", "10.0.1.0/24", "2606:4700::/32", "169.253.255.255"}
	out, err := c.Preview("", "", r, denied, Hints{})
	if err != nil {
		t.Fatal(err)
	}
	row := out.TCP[0]
	p := mustCompile(t, r, denied, nil)
	var total uint64
	all := slices.Concat(row.Effective, row.Excluded)
	for i, prefix := range all {
		for _, other := range all[:i] {
			if other.Overlaps(prefix) {
				t.Fatalf("overlap: %v and %v", other, prefix)
			}
		}
		total += 1 << (32 - prefix.Bits())
	}
	if total != 1<<32 {
		t.Fatalf("incomplete partition: %d", total)
	}
	check := func(ip netip.Addr) {
		t.Helper()
		if !ip.Is4() {
			return
		}
		allow := p.Route(netip.AddrPortFrom(ip, 443)) == Relay
		if contains(row.Effective, ip) != allow || contains(row.Excluded, ip) == allow {
			t.Errorf("preview for %v disagrees with route=%t", ip, allow)
		}
	}
	for _, prefix := range all {
		check(prefix.Addr())
		check(prefix.Addr().Prev())
	}
	for _, raw := range []string{
		"0.0.0.0", "127.0.0.1", "169.254.0.0", "169.254.255.255", "100.100.100.200",
		"168.63.129.16", "224.0.0.0", "239.255.255.255", "240.0.0.0", "255.255.255.255",
		"10.0.2.0", "10.0.0.255", "10.0.1.255", "9.9.9.9", "93.184.216.34",
	} {
		ip := netip.MustParseAddr(raw)
		check(ip)
		check(ip.Next())
		check(ip.Prev())
	}
}

func TestPreviewHints(t *testing.T) {
	r := Rules{
		TCP:             []TCPRule{{"8.8.8.8", 443}, {"8.8.8.8/30", 443}, {"8.8.8.10", 53}, {"8.8.8.9", 853}},
		Domains:         []string{"Api.Example.", "mixed.example", "unknown.example", "empty.example"},
		InternalDomains: []string{"db.example"},
	}
	c := mustCatalog(t, []Tenant{{"team", r, []Template{{"web", r}}}}, "10.0.0.0/8")
	hints := Hints{
		Domains: []DomainHint{
			{"api.example", []string{"2606:4700::1", "8.8.8.8"}},
			{"other.example", []string{"8.8.8.8"}},
			{"mixed.example", []string{"8.8.8.11", "8.8.8.10"}},
			{"empty.example", []string{}},
			{"DB.EXAMPLE.", []string{"10.0.0.2"}},
		},
		Resolvers: []string{"8.8.8.8", "8.8.8.10"}, Relays: []string{"8.8.8.9"},
	}
	deny := []string{"8.8.8.10"}
	out, err := c.Preview("team", "web", r, deny, hints)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Coverage) != 2 || len(out.Domains) != 5 || len(out.TCP) != 4 {
		t.Fatalf("missing sources or grants: %+v", out)
	}
	if got := out.TCP[1]; !slices.Equal(got.Effective, []netip.Prefix{netip.MustParsePrefix("8.8.8.8/31"), netip.MustParsePrefix("8.8.8.11/32")}) ||
		!slices.Equal(got.Excluded, []netip.Prefix{netip.MustParsePrefix("8.8.8.10/32")}) || !got.ArbitraryBytes {
		t.Fatalf("unexpected partition: %+v", got)
	}
	if got := out.TCP[2]; got.ArbitraryBytes || len(got.Effective) != 0 {
		t.Fatal("fully excluded resolver shown as raw TCP grant")
	}
	d := out.Domains
	if d[0].Name != "api.example" || d[0].Resolution != "allow" || d[0].Selected != "8.8.8.8" ||
		d[1].Resolution != "deny" || d[1].Reason == "" || d[2].Resolution != "unknown" || d[2].Selected != "" ||
		d[3].Resolution != "deny" || !d[4].Internal || d[4].Selected != "10.0.0.2" || d[4].Source != "rules.internal_domains[0]" {
		t.Fatalf("domain decisions %+v", d)
	}
	codes := map[string]bool{}
	for _, w := range out.Warnings {
		if w.Address == "8.8.8.10" || (w.Source == "rules.tcp[2]" && w.Code != "excluded") {
			t.Errorf("risk applied to excluded address: %+v", w)
		}
		codes[w.Code] = true
	}
	for _, code := range []string{"wide_cidr", "tcp_overlap", "raw_web", "shared_ip", "domain_overlap", "dns_denied", "resolver", "relay", "excluded"} {
		if !codes[code] {
			t.Errorf("missing %s: %+v", code, out.Warnings)
		}
	}
	b, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	again, err := c.Preview("team", "web", r, deny, hints)
	if err != nil || !reflect.DeepEqual(out, again) {
		t.Fatalf("nondeterministic preview %s", b)
	}
	p, err := c.Compile("team", "web", r, deny)
	if err != nil || p.AllowsDomain("other.example") || p.Route(netip.MustParseAddrPort("10.0.0.2:443")) != HTTPS {
		t.Fatal("hints changed authorization")
	}
}

func TestPreviewWildcardHints(t *testing.T) {
	c := mustCatalog(t, nil, "10.0.0.0/8")
	r := Rules{
		TCP:             []TCPRule{{"8.8.8.8", 443}},
		Domains:         []string{"*.Example.COM.", "api.example.com"},
		InternalDomains: []string{"*.corp.example"},
	}
	hints := Hints{Domains: []DomainHint{
		{"example.com", nil}, {"notexample.com", nil},
		{"www.eu.example.com", []string{"8.8.8.8"}},
		{"API.EXAMPLE.COM.", []string{"8.8.4.4"}},
		{"Mixed.Example.Com.", []string{"8.8.4.4", "10.1.0.1"}},
		{"db.corp.example", []string{"10.1.0.1"}},
		{"public.corp.example", []string{"8.8.4.4"}},
	}}
	out, err := c.Preview("", "", r, nil, hints)
	if err != nil {
		t.Fatal(err)
	}
	// Observations must never expand the grants used for rollout comparisons.
	if d := out.Domains; len(d) != 3 || d[0].Name != "*.example.com" || d[0].Resolution != "unknown" ||
		d[0].Selected != "" || d[1].Selected != "8.8.4.4" || d[2].Name != "*.corp.example" ||
		!d[2].Internal || d[2].Resolution != "unknown" {
		t.Fatalf("unexpected grants: %+v", d)
	}
	var denied []string
	var overlap []string
	for _, w := range out.Warnings {
		switch w.Code {
		case "dns_denied":
			host, _, _ := strings.Cut(w.Message, ": ")
			denied = append(denied, w.Source+" "+host)
		case "domain_overlap":
			overlap = append(overlap, w.Address)
		}
	}
	if !slices.Equal(denied, []string{"rules.domains[0] mixed.example.com", "rules.internal_domains[0] public.corp.example"}) ||
		!slices.Equal(overlap, []string{"8.8.8.8"}) {
		t.Fatalf("incorrect wildcard risks: %+v", out.Warnings)
	}
}

func TestPreviewLimitsAndRejections(t *testing.T) {
	c := mustCatalog(t, nil)
	for _, h := range []Hints{
		{Domains: []DomainHint{{Name: "invalid"}}},
		{Domains: []DomainHint{{Name: "*.example.com"}}},
		{Domains: []DomainHint{{Name: "api.example"}, {Name: "API.example."}}},
		{Domains: []DomainHint{{"api.example", []string{"not-an-ip"}}}},
		{Resolvers: []string{"10.0.0.0/8"}}, {Relays: []string{"::1"}},
	} {
		if _, err := c.Preview("", "", Rules{}, nil, h); err == nil {
			t.Errorf("accepted invalid hints %+v", h)
		}
	}
	if _, err := c.Preview("", "orphan", Rules{}, nil, Hints{}); err == nil {
		t.Fatal("preview bypassed authorization")
	}
	r := Rules{TCP: slices.Repeat([]TCPRule{{"0.0.0.0/0", 443}}, 1000)}
	out, err := c.Preview("", "", r, nil, Hints{})
	if !errors.Is(err, errPreviewSize) || len(out.TCP) != 0 {
		t.Fatalf("partial preview or missing size error: %v", err)
	}
}

func TestPreviewIndexedBindings(t *testing.T) {
	c, err := NewHostCatalog(nil, []string{"8.8.8.0", "8.8.8.2"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	hints := Hints{Domains: []DomainHint{
		{"api.example", []string{"8.8.8.3", "8.8.8.1"}},
		{"other.example", []string{"8.8.8.1"}},
	}, Resolvers: []string{"8.8.8.1"}, Relays: []string{"8.8.8.3"}}
	view, err := c.NewPreviewer(hints)
	if err != nil {
		t.Fatal(err)
	}
	// Mutating input after indexing cannot change any VM's observations.
	hints.Domains[0].Addresses[0] = "invalid"
	hints.Resolvers[0], hints.Relays[0] = "invalid", "invalid"
	r := Rules{TCP: []TCPRule{{"8.8.8.0/30", 443}}, Domains: []string{"api.example"}}
	a, err := view.Binding("a", "", r, []string{"8.8.8.1", "8.8.8.3"})
	if err != nil {
		t.Fatal(err)
	}
	if a.Domains[0].Resolution != "deny" || a.TCP[0].ArbitraryBytes ||
		!slices.Equal(a.TCP[0].Excluded, []netip.Prefix{netip.MustParsePrefix("8.8.8.0/30")}) {
		t.Fatalf("host and slot exclusions were not combined: %+v", a)
	}
	for _, withName := range []bool{true, false} {
		if !withName {
			r.Domains = nil
		}
		b, err := view.Binding("b", "", r, nil)
		if err != nil {
			t.Fatal(err)
		}
		if withName && b.Domains[0].Selected != "8.8.8.3" {
			t.Fatal("candidate order or slot isolation lost", b)
		}
		codes := make(map[string]bool)
		for _, w := range b.Warnings {
			codes[w.Code] = true
		}
		if !codes["shared_ip"] || !codes["resolver"] || !codes["relay"] || codes["domain_overlap"] != withName {
			t.Fatalf("hint indexing leaked or lost risk information: %+v", b)
		}
	}
}

func TestPreviewComparisonBudget(t *testing.T) {
	c, err := NewHostCatalog(nil, []string{"9.9.9.9"}, []string{"10.0.0.0/8"})
	if err != nil {
		t.Fatal(err)
	}
	view, err := c.NewPreviewer(Hints{Domains: []DomainHint{
		{"api.example", []string{"8.8.8.8", "8.8.4.4"}},
		{"unused.example", []string{"1.1.1.1"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	// Two candidates times (1 + host deny + slot deny + internal). Do not
	// pay again for duplicates, unknown names or unused observations.
	view.checksLeft = 8
	r := Rules{Domains: []string{"api.example", "API.EXAMPLE.", "unknown.example"}}
	if _, err := view.Binding("a", "", r, []string{"10.1.1.1"}); err != nil || view.checksLeft != 0 {
		t.Fatal("incorrect comparison cost", view.checksLeft, err)
	}
	if _, err := view.Binding("b", "", Rules{}, nil); err != nil {
		t.Fatal(err)
	}
	out, err := view.Binding("b", "", r, nil)
	if !errors.Is(err, errPreviewChecks) || len(out.Domains) != 0 {
		t.Fatal("exceeded aggregate comparison budget", out, err)
	}
}

func TestPreviewWildcardBudget(t *testing.T) {
	c := mustCatalog(t, nil)
	view, err := c.NewPreviewer(Hints{Domains: []DomainHint{
		{"api.dev.example.com", []string{"8.8.8.8", "8.8.4.4"}},
		{"db.dev.example.com", nil},
		{"example.com", []string{"8.8.8.8"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	// One pass over three names, plus two matching candidates. An exact
	// grant and two overlapping patterns share the same comparison cost.
	view.checksLeft = 5
	r := Rules{Domains: []string{"*.example.com", "*.dev.example.com", "api.dev.example.com"}}
	out, err := view.Binding("a", "", r, nil)
	if err != nil || view.checksLeft != 0 || len(out.Warnings) != 1 ||
		out.Warnings[0].Source != "rules.domains[1]" || out.Domains[2].Selected != "8.8.8.8" {
		t.Fatalf("incorrect comparison cost or duplicate results: %v, %v, %+v", err, view.checksLeft, out)
	}
	if out, err := view.Binding("b", "", r, nil); !errors.Is(err, errPreviewChecks) || len(out.Domains) != 0 {
		t.Fatalf("wildcard scan bypassed shared budget: %+v, %v", out, err)
	}
	r.Domains = slices.Repeat([]string{"*.example.com"}, maxPreviewItems/2+1)
	if out, err := c.Preview("", "", r, nil, Hints{Domains: []DomainHint{{Name: "db.example.com"}}}); !errors.Is(err, errPreviewSize) || len(out.Domains) != 0 {
		t.Fatalf("wildcard warnings bypassed size limit: %d grants, %v", len(out.Domains), err)
	}
}

func TestPreviewMergedExclusions(t *testing.T) {
	// A binding may overlap, bridge, or entirely subsume host exclusions.
	// Pre-merging both lists must give the same result as the indexed preview.
	host := []string{"1.1.1.1", "1.1.1.3", "1.1.1.8/30", "1.1.1.13", "10.0.0.0/8", "::1"}
	c, err := NewHostCatalog(nil, host, nil)
	if err != nil {
		t.Fatal(err)
	}
	r := Rules{TCP: []TCPRule{{"0.0.0.0/0", 80}, {"1.1.1.0/30", 443}, {"10.1.0.0/16", 53}}}
	for _, slot := range [][]string{
		{"1.1.1.0", "1.1.1.2", "1.1.1.4/30", "1.1.1.12"},
		{"1.1.1.1", "1.1.1.0/29", "10.1.0.2", "1.1.1.12/30"},
		{"0.0.0.0/0"},
	} {
		got, err := c.Preview("", "", r, slot, Hints{})
		if err != nil {
			t.Fatal(err)
		}
		want, err := mustCatalog(t, nil).Preview("", "", r, slices.Concat(host, slot), Hints{})
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("different partition for slot %v: %v", slot, err)
		}
	}
}
