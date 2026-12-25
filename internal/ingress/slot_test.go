// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package ingress

import (
	"strings"
	"testing"
)

func testSlot() Slot {
	return Slot{
		NetNS: "vm-7.1", TAP: "tap_guest", GuestIP: "10.0.0.2",
		GuestMAC: "02:AA:00:00:00:01", Port: 15001,
	}
}

func TestInvalidSlotCannotRenderRules(t *testing.T) {
	tests := map[string]func(*Slot){
		"empty namespace":   func(s *Slot) { s.NetNS = "" },
		"path traversal":    func(s *Slot) { s.NetNS = "../host" },
		"dot component":     func(s *Slot) { s.NetNS = ".." },
		"long namespace":    func(s *Slot) { s.NetNS = strings.Repeat("s", 256) },
		"empty TAP":         func(s *Slot) { s.TAP = "" },
		"wildcard":          func(s *Slot) { s.TAP = "tap*" },
		"loopback TAP":      func(s *Slot) { s.TAP = "lo" },
		"long TAP":          func(s *Slot) { s.TAP = strings.Repeat("t", 16) },
		"nft injection":     func(s *Slot) { s.TAP = "t\";\naccept" },
		"MAC zero":          func(s *Slot) { s.GuestMAC = "00:00:00:00:00:00" },
		"MAC multicast":     func(s *Slot) { s.GuestMAC = "01:00:00:00:00:01" },
		"MAC EUI-64":        func(s *Slot) { s.GuestMAC = "02:00:00:00:00:00:00:01" },
		"MAC injection":     func(s *Slot) { s.GuestMAC += "; accept" },
		"port zero":         func(s *Slot) { s.Port = 0 },
		"CIDR":              func(s *Slot) { s.GuestIP += "/24" },
		"IPv4 mapped IPv6":  func(s *Slot) { s.GuestIP = "::ffff:10.0.0.2" },
		"unspecified IPv4":  func(s *Slot) { s.GuestIP = "0.0.0.0" },
		"address injection": func(s *Slot) { s.GuestIP += " accept" },
		"loopback":          func(s *Slot) { s.GuestIP = "127.0.0.1" },
		"link local":        func(s *Slot) { s.GuestIP = "169.254.169.254" },
		"multicast":         func(s *Slot) { s.GuestIP = "224.0.0.1" },
		"reserved":          func(s *Slot) { s.GuestIP = "240.0.0.1" },
		"guest as DNS":      func(s *Slot) { s.DNS = s.GuestIP },
		"IPv6 DNS":          func(s *Slot) { s.DNS = "2001:db8::1" },
		"DNS port":          func(s *Slot) { s.DNS = "10.0.0.1:53" },
	}
	for name, change := range tests {
		t.Run(name, func(t *testing.T) {
			s := testSlot()
			change(&s)
			if s.Validate() == nil {
				t.Fatal("unsafe configuration passed validation")
			}
			if got, err := s.Rules(); err == nil || got != "" {
				t.Fatalf("unsafe configuration rendered rules: %q (%v)", got, err)
			}
		})
	}
}

// These tests guard the generated text. They do not load a ruleset, open
// sockets or establish that a specific kernel supports the expressions.
func TestRulesFailClosed(t *testing.T) {
	s := testSlot()
	rules, err := s.Rules()
	if err != nil {
		t.Fatal(err)
	}
	for _, need := range []string{
		"create table netdev sg_tap",
		"hook ingress device \"tap_guest\" priority -500; policy drop;",
		"ether saddr != 02:aa:00:00:00:01 counter drop",
		"arp saddr ether 02:aa:00:00:00:01 arp saddr ip 10.0.0.2",
		"ip saddr != 10.0.0.2 counter drop",
		"ip hdrlength != 5 counter drop",
		"ip frag-off & 0xbfff != 0 counter drop",
		"create table inet sg_slot",
		"ip protocol tcp tproxy ip to :15001 meta mark set 0x4e47 counter accept\n        counter drop",
		"hook prerouting priority mangle; policy drop;",
		"meta nfproto != ipv4 counter drop",
		"fib daddr type { local, broadcast } counter drop",
		"ip protocol tcp goto intercept_tcp",
		"hook input priority filter; policy drop;",
		"ip protocol tcp meta mark 0x4e47 socket transparent 1 counter accept",
		"hook forward priority filter; policy drop;\n        counter drop",
		"hook output priority filter; policy drop;",
		"oif \"tap_guest\" ip daddr 10.0.0.2 ip protocol tcp counter accept",
	} {
		if !strings.Contains(rules, need) {
			t.Errorf("missing %q", need)
		}
	}
	for _, bad := range []string{"%!", "flush", "udp", "redirect", "dnat", "policy accept", "ct state"} {
		if strings.Contains(rules, bad) {
			t.Errorf("unexpected %q in rules", bad)
		}
	}
}

func TestOptionalGatewayDNS(t *testing.T) {
	s := testSlot()
	s.DNS = "10.0.0.1"
	rules, err := s.Rules()
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(rules, "\n") {
		if strings.Contains(line, "udp") &&
			!strings.Contains(line, "ip daddr 10.0.0.1 udp dport 53") &&
			!strings.Contains(line, "ip saddr 10.0.0.1 ip daddr 10.0.0.2 udp sport 53") {
			t.Fatalf("UDP rule exceeds DNS scope: %s", line)
		}
	}
	if strings.Count(rules, "udp dport 53") != 3 || strings.Count(rules, "udp sport 53") != 1 {
		t.Fatal("expected exact DNS exceptions in ingress, prerouting, input and output")
	}
	tcp := strings.Index(rules, "ip daddr 10.0.0.1 tcp dport 53 goto intercept_tcp")
	if tcp < 0 || tcp >= strings.Index(rules, "fib daddr type") {
		t.Fatal("TCP DNS must reach TPROXY before the local-address guard")
	}
}
