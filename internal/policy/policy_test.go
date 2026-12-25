// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"net/netip"
	"strings"
	"testing"
)

func mustCompile(t *testing.T, r Rules, deny, internal []string) *Policy {
	t.Helper()
	p, err := Compile(r, deny, internal)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRoutePrecedence(t *testing.T) {
	p := mustCompile(t, Rules{
		TCP: []TCPRule{
			{CIDR: "10.2.0.0/16", Port: 6379},
			{CIDR: "10.2.3.4", Port: 443},
			{CIDR: "0.0.0.0/0", Port: 80},
		},
		Domains: []string{"api.example"},
	}, []string{"10.2.4.0/24", "10.2.3.1"}, nil)
	for dst, want := range map[string]Action{
		"10.2.3.4:6379":         Relay,
		"10.2.3.4:443":          Relay,
		"10.2.3.4:80":           Relay,
		"10.2.3.5:443":          HTTPS,
		"10.2.3.4:8080":         Deny,
		"10.3.3.4:6379":         Deny,
		"10.2.4.4:6379":         Deny,
		"10.2.4.4:443":          Deny,
		"10.2.3.1:80":           Deny,
		"93.184.216.34:443":     HTTPS,
		"93.184.216.34:0":       Deny,
		"[2606:4700::1]:443":    Deny,
		"[::ffff:10.2.3.4]:443": Deny,
	} {
		if got := p.Route(netip.MustParseAddrPort(dst)); got != want {
			t.Errorf("Route(%s) = %s, want %s", dst, got, want)
		}
	}
	for _, addr := range []string{
		"0.0.0.0", "0.1.2.3", "127.5.6.7", "169.254.169.254", "169.254.1.2",
		"100.100.100.200", "168.63.129.16", "224.0.0.1", "240.0.0.1", "255.255.255.255",
	} {
		ip := netip.MustParseAddr(addr)
		for _, port := range []uint16{80, 443} {
			if got := p.Route(netip.AddrPortFrom(ip, port)); got != Deny {
				t.Errorf("prohibited address %s:%d routed to %s", addr, port, got)
			}
		}
	}
}

func TestIsolationAndDefaultDeny(t *testing.T) {
	r := Rules{InternalDomains: []string{"svc.example"}, TCP: []TCPRule{{"10.1.2.3", 443}}}
	ranges := []string{"10.0.0.0/8"}
	a := mustCompile(t, r, nil, ranges)
	r.TCP[0].CIDR, r.InternalDomains[0], ranges[0] = "10.1.2.4", "other.example", "192.168.0.0/16"
	b := mustCompile(t, r, nil, ranges)
	dst := netip.MustParseAddrPort("10.1.2.3:443")
	if a.Route(dst) != Relay || b.Route(dst) != HTTPS || b.AllowsDomain("svc.example") {
		t.Error("independent policies interfered")
	}
	if _, err := a.Select("svc.example", []netip.Addr{dst.Addr()}); err != nil {
		t.Error(err)
	}
	if a.Route(netip.MustParseAddrPort("10.1.2.4:80")) != HTTP {
		t.Error("internal domain should enable HTTP inspection")
	}
	for _, p := range []*Policy{nil, {}, mustCompile(t, Rules{}, nil, nil)} {
		if p.Route(dst) != Deny || p.Route(netip.AddrPort{}) != Deny || p.AllowsDomain("svc.example") {
			t.Error("missing policy did not deny")
		}
	}
}

func TestCanonicalDomain(t *testing.T) {
	label := strings.Repeat("a", 63)
	maxHost := label + "." + label + "." + label + "." + label[:61]
	for raw, want := range map[string]string{
		"Api-2.Example.":        "api-2.example",
		"3a.Example":            "3a.example",
		"xn--bcher-kva.example": "xn--bcher-kva.example",
		maxHost + ".":           maxHost,
	} {
		if got, err := CanonicalDomain(raw); err != nil || got != want {
			t.Errorf("CanonicalDomain(%q) = %q, %v", raw, got, err)
		}
	}
	for _, raw := range []string{
		"", ".", "localhost", "localhost.", "127.0.0.1.", "127.1", "0177.0.0.1", "0x7f.0x1",
		"::1", "[::1]", "api..example", ".api.example", "api.example..", "*.example", "a_b.example",
		"-api.example", "api-.example", "api.example:443", "https://api.example", "user@api.example",
		"api.example ", " api.example", "api.example\x00", "K.example", "a。example", "服务.example",
		label + "a.example", maxHost + "a",
	} {
		if _, err := CanonicalDomain(raw); err == nil {
			t.Errorf("accepted malformed domain %q", raw)
		}
	}
}

func TestInvalidRules(t *testing.T) {
	for _, cfg := range []struct {
		r              Rules
		deny, internal []string
	}{
		{r: Rules{TCP: []TCPRule{{"10.0.0.1", 0}}}},
		{r: Rules{TCP: []TCPRule{{"10.0.0.1/8", 80}}}},
		{r: Rules{TCP: []TCPRule{{"2001:db8::/32", 443}}}},
		{r: Rules{Domains: []string{"*.example"}}},
		{r: Rules{InternalDomains: []string{"svc.example"}}},
		{r: Rules{Domains: []string{"svc.example"}, InternalDomains: []string{"SVC.example."}}, internal: []string{"10.0.0.0/8"}},
		{deny: []string{"bad"}},
		{deny: []string{"::ffff:10.0.0.1"}},
		{internal: []string{"::/0"}},
		{internal: []string{"0.0.0.0/0"}},
		{internal: []string{"fe80::1%eth0"}},
	} {
		if p, err := Compile(cfg.r, cfg.deny, cfg.internal); err == nil || p != nil {
			t.Errorf("accepted invalid config %+v", cfg)
		}
	}
}

func TestSelectChecksAllAnswers(t *testing.T) {
	p := mustCompile(t, Rules{
		Domains: []string{"API.Example."}, InternalDomains: []string{"svc.example"},
	}, []string{"9.9.9.9", "10.2.0.0/16", "2606:4700:1::/48"}, []string{
		"10.0.0.0/8", "fd01::/48", "8.8.8.0/24",
	})
	if !p.AllowsDomain("Api.Example") || p.AllowsDomain("sub.api.example") || p.AllowsDomain("api.example.net") {
		t.Fatal("domain check must use exact canonical matches")
	}
	const api, svc = "api.example", "svc.example"
	const pub, pub6 = "93.184.216.34", "2606:4700::1"
	for _, tc := range []struct {
		host    string
		answers []string
		want    string
	}{
		{"Api.Example.", []string{pub6, pub, "1.1.1.1"}, pub},
		{api, []string{"1.1.1.1"}, "1.1.1.1"},
		{svc, []string{"fd01::1", "10.1.1.2"}, "10.1.1.2"},
		{svc, []string{"8.8.8.8"}, "8.8.8.8"},
		{api, nil, ""},
		{api, []string{pub6}, ""},
		{"other.example", []string{pub}, ""},
		{svc, []string{"10.1.1.2", pub}, ""},
		{svc, []string{"10.1.1.2", "10.2.1.2"}, ""},
		{svc, []string{"10.1.1.2", "192.168.1.1"}, ""},
		{svc, []string{"10.1.1.2", "fd02::1"}, ""},
	} {
		var answers []netip.Addr
		for _, ip := range tc.answers {
			answers = append(answers, netip.MustParseAddr(ip))
		}
		got, err := p.Select(tc.host, answers)
		if tc.want == "" && (err == nil || got.IsValid()) ||
			tc.want != "" && (err != nil || got.String() != tc.want) {
			t.Errorf("Select(%s,%v) = %v, %v, want %q", tc.host, answers, got, err, tc.want)
		}
	}
	for _, unsafe := range []string{
		"9.9.9.9", "8.8.8.8", "10.1.1.2", "172.16.0.1", "192.168.1.1", "100.64.0.1",
		"169.254.169.254", "168.63.129.16", "127.0.0.1", "198.18.0.1", "203.0.113.1",
		"192.0.2.1", "198.51.100.1", "0.0.0.0", "224.0.0.1", "255.255.255.255",
		"2606:4700:1::1", "2606:4700::1%eth0", "::", "::1", "::ffff:127.0.0.1", "fe80::1",
		"fc00::1", "fd01::1", "2001:db8::1", "64:ff9b::a00:1", "2002::1", "ff02::1",
	} {
		got, err := p.Select(api, []netip.Addr{netip.MustParseAddr(pub), netip.MustParseAddr(unsafe)})
		if err == nil || got.IsValid() {
			t.Errorf("accepted mixed response with %s", unsafe)
		}
	}
	if got, err := p.Select(api, []netip.Addr{netip.MustParseAddr(pub), {}}); err == nil || got.IsValid() {
		t.Error("accepted invalid address")
	}
}

func TestWildcardDomains(t *testing.T) {
	r := Rules{Domains: []string{"*.Example.TEST.", "only.test"}, InternalDomains: []string{"*.corp.test", "example.test"}}
	p, err := Compile(r, []string{"8.8.4.4"}, []string{"10.0.0.0/8"})
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]bool{
		"A.EXAMPLE.TEST.": false, "a.b.example.test": false, "only.test": false,
		"example.test": true, "db.eu.corp.test": true,
	} {
		if zone, ok := p.DomainZone(name); !ok || zone != want {
			t.Errorf("wrong zone for %q: %t, %t", name, zone, ok)
		}
	}
	for _, name := range []string{"corp.test", "badexample.test", "example.test.other", "sub.only.test", "*.example.test", "a..example.test", "a.example.test:443"} {
		if p.AllowsDomain(name) {
			t.Errorf("unexpected authorization for %q", name)
		}
	}
	for host, bad := range map[string]string{"a.example.test": "8.8.4.4", "b.example.test": "10.0.0.1", "a.corp.test": "8.8.8.8"} {
		if _, err := p.Select(host, []netip.Addr{netip.MustParseAddr(bad)}); err == nil {
			t.Errorf("%s accepted %s", host, bad)
		}
	}
	tooLong := strings.Repeat(strings.Repeat("a", 62)+".", 3) + strings.Repeat("x", 63)
	for _, raw := range []string{"*", "*.", "*.test", "*.*.example.test", "a.*.example.test", "*example.test",
		"*.example.test..", "*.example.test:443", "*.127.0.0.1", "*.例子.test", "*." + tooLong} {
		if _, err := Compile(Rules{Domains: []string{raw}}, nil, nil); err == nil {
			t.Errorf("accepted invalid rule %q", raw)
		}
	}
}

func TestWildcardZoneOverlap(t *testing.T) {
	for _, sub := range []string{"*.example.test", "api.eu.example.test", "*.eu.example.test"} {
		for _, pair := range [][2]string{{"*.EXAMPLE.test.", sub}, {sub, "*.example.test"}} {
			r := Rules{Domains: []string{pair[0]}, InternalDomains: []string{pair[1]}}
			if _, err := Compile(r, nil, []string{"10.0.0.0/8"}); err == nil {
				t.Errorf("accepted overlapping zones %v", pair)
			}
		}
	}
}
