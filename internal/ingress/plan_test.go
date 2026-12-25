// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package ingress

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

const (
	linksCmd    = "ip -j -d address show"
	routesCmd   = "ip -4 -j route show table all"
	ruleCmd     = "ip -4 rule show"
	guestCmd    = "ip -4 -j route get 10.0.0.2"
	listCmd     = "nft -s list ruleset"
	checkCmd    = "nft --check -f -"
	installCmd  = "nft -f -"
	routeAddCmd = "ip -4 route add local 0.0.0.0/0 dev lo table 1047"
	ruleAddCmd  = "ip -4 rule add pref 1047 fwmark 0x4e47/0xffffffff lookup 1047"

	slotLinks = `[
		{"ifindex":1,"ifname":"lo","link_type":"loopback","flags":["LOOPBACK","UP"]},
		{"ifindex":2,"ifname":"tap_guest","link_type":"ether","address":"02:00:00:00:00:10",
		 "linkinfo":{"info_kind":"tun","info_data":{"type":"tap","persist":true}},
		 "flags":["UP","NO-CARRIER"],"addr_info":[{"family":"inet","local":"10.0.0.1","prefixlen":24}]}
	]`
	slotRoutes = `[
		{"dst":"10.0.0.0/24","dev":"tap_guest","protocol":"kernel","scope":"link","prefsrc":"10.0.0.1","flags":["linkdown"]},
		{"type":"local","dst":"127.0.0.0/8","dev":"lo","table":"local","protocol":"kernel","scope":"host"},
		{"type":"local","dst":"10.0.0.1","dev":"tap_guest","table":"local","protocol":"kernel","scope":"host"},
		{"type":"broadcast","dst":"10.0.0.255","dev":"tap_guest","table":"local","protocol":"kernel","scope":"link"}]`
	deliveryRoute = `{"type":"local","dst":"default","dev":"lo","table":1047,"scope":"host"}`
	returnRoute   = `[{"dst":"10.0.0.2","dev":"tap_guest","prefsrc":"10.0.0.1","uid":0,"cache":[]}]`
	ruleLocal     = "0:\tfrom all lookup local\n"
	ruleMark      = "1047:\tfrom all fwmark 0x4e47 lookup 1047\n"
	ruleMain      = "32766:\tfrom all lookup main\n32767:\tfrom all lookup default\n"
)

// All state belongs to this in-memory namespace. No test invokes a host tool.
type testNamespace struct {
	t      *testing.T
	read   map[string]string
	want   string
	writes []string
	failOn int
	calls  int
}

func freshNamespace(t *testing.T, s Slot) *testNamespace {
	t.Helper()
	want, err := s.Rules()
	if err != nil {
		t.Fatal(err)
	}
	return &testNamespace{t: t, want: want, read: map[string]string{
		linksCmd: slotLinks, routesCmd: slotRoutes, guestCmd: returnRoute,
		ruleCmd: ruleLocal + ruleMain, listCmd: "",
	}}
}

func (ns *testNamespace) run(ctx context.Context, stdin, tool string, args ...string) ([]byte, error) {
	ns.t.Helper()
	cmd := tool + " " + strings.Join(args, " ")
	ns.calls++
	if ns.calls == ns.failOn {
		return nil, errors.New("simulated tool failure")
	}
	if (cmd == checkCmd || cmd == installCmd) && stdin != ns.want {
		ns.t.Fatal("wrong nft transaction")
	}
	switch cmd {
	case checkCmd:
		return nil, nil
	case installCmd:
		// Kernel display can sort anonymous sets, abbreviate ARP and pad hex values.
		var lines []string
		for line := range strings.Lines(stdin) {
			if !strings.HasPrefix(line, "#") && !strings.HasPrefix(line, "create table ") {
				lines = append(lines, line)
			}
		}
		ns.read[listCmd] = strings.NewReplacer(
			"ether type arp arp htype 1 arp ptype 0x0800", "arp htype 1 arp ptype ip",
			"0xbfff != 0 ", "0xbfff != 0x0 ", "0x4e47 ", "0x00004e47 ",
			"mark set 0 ", "mark set 0x00000000 ",
			"224.0.0.0/3, 10.0.0.2", "10.0.0.2, 224.0.0.0/3",
		).Replace(strings.Join(lines, ""))
	case routeAddCmd:
		ns.read[routesCmd] = strings.TrimSuffix(slotRoutes, "]") + "," + deliveryRoute + "]"
	case ruleAddCmd:
		ns.read[ruleCmd] = ruleLocal + ruleMark + ruleMain
	default:
		if out, ok := ns.read[cmd]; ok && stdin == "" {
			return []byte(out), nil
		}
		ns.t.Fatalf("unexpected operation %q", cmd)
	}
	ns.writes = append(ns.writes, cmd)
	return nil, nil
}

func TestInstallAndVerifySlot(t *testing.T) {
	for _, dns := range []string{"", "10.0.0.1"} {
		s := testSlot()
		s.DNS = dns
		ns := freshNamespace(t, s)
		p, err := Install(t.Context(), s, ns.run)
		if err != nil {
			t.Fatal(err)
		}
		ns.read[linksCmd] = strings.Replace(slotLinks, "NO-CARRIER", "LOWER_UP", 1)
		ns.read[routesCmd] = strings.Replace(ns.read[routesCmd], `"linkdown"`, "", 1)
		if err = p.Verify(t.Context(), ns.run); err != nil {
			t.Fatal(err)
		}
		if _, err = Install(t.Context(), s, ns.run); err == nil {
			t.Fatal("overwrote installed slot")
		}
		if !slices.Equal(ns.writes, []string{installCmd, routeAddCmd, ruleAddCmd}) {
			t.Fatalf("wrong write sequence %q", ns.writes)
		}
	}
}

func TestPreflightNeverChangesConflictingSlot(t *testing.T) {
	s := testSlot()
	s.DNS = "10.0.0.1"
	for name, tc := range map[string]struct{ cmd, output string }{
		"additional device":       {linksCmd, strings.Replace(slotLinks, "[", `[{"ifname":"eth0"},`, 1)},
		"bridge":                  {linksCmd, strings.Replace(slotLinks, `"ifindex":2`, `"ifindex":2,"master":"br0"`, 1)},
		"veth":                    {linksCmd, strings.Replace(slotLinks, "tun", "veth", 1)},
		"tun":                     {linksCmd, strings.Replace(slotLinks, `"tap"`, `"tun"`, 1)},
		"down":                    {linksCmd, strings.Replace(slotLinks, `"UP","NO-CARRIER"`, `"NO-CARRIER"`, 1)},
		"wrong DNS":               {linksCmd, strings.Replace(slotLinks, "10.0.0.1", "10.0.0.3", 1)},
		"guest outside subnet":    {linksCmd, strings.Replace(slotLinks, "24", "31", 1)},
		"route table busy":        {routesCmd, strings.TrimSuffix(slotRoutes, "]") + "," + deliveryRoute + "]"},
		"default route":           {routesCmd, strings.Replace(slotRoutes, "10.0.0.0/24", "default", 1)},
		"foreign broadcast":       {routesCmd, strings.Replace(slotRoutes, "10.0.0.255", "10.0.0.99", 1)},
		"wrong route scope":       {routesCmd, strings.ReplaceAll(slotRoutes, "host", "link")},
		"guest is local":          {routesCmd, strings.Replace(slotRoutes, "10.0.0.255", "10.0.0.2", 1)},
		"indirect return":         {guestCmd, strings.Replace(returnRoute, `"uid":0`, `"gateway":"10.0.0.9"`, 1)},
		"incorrect return device": {guestCmd, strings.Replace(returnRoute, "tap_guest", "lo", 1)},
		"policy conflict":         {ruleCmd, ruleLocal + ruleMark + ruleMain},
		"foreign nft":             {listCmd, "table inet foreign {}"},
	} {
		t.Run(name, func(t *testing.T) {
			ns := freshNamespace(t, s)
			ns.read[tc.cmd] = tc.output
			if p, err := Install(t.Context(), s, ns.run); err == nil || p != nil || len(ns.writes) != 0 {
				t.Fatalf("expected refusal before writes, got %v %v", err, ns.writes)
			}
		})
	}
}

func TestVerifyRejectsDriftWithoutReinstall(t *testing.T) {
	s := testSlot()
	s.DNS = "10.0.0.1"
	ns := freshNamespace(t, s)
	p, err := Install(t.Context(), s, ns.run)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ cmd, old, new string }{
		{linksCmd, `"ifindex":2`, `"ifindex":3`},
		{linksCmd, "02:00:00:00:00:10", "02:00:00:00:00:12"},
		{ruleCmd, "fwmark 0x4e47", "fwmark 0x4e47/0xffff"},
		{routesCmd, deliveryRoute, `{"type":"unicast","dst":"default","dev":"lo","table":1047}`},
		{guestCmd, "10.0.0.1", "10.0.0.3"},
		{listCmd, "policy drop", "policy accept"},
		{listCmd, "10.0.0.1 udp dport", "10.0.0.9 udp dport"},
		{listCmd, "counter drop", "counter accept"},
		{listCmd, "ip protocol tcp goto intercept_tcp", ""},
		{listCmd, "tproxy ip to :15001", "tproxy ip to :15002"},
		{listCmd, "meta mark set 0x00004e47", "meta mark set 0x00004e40"},
		{listCmd, "chain forward", "chain unused"},
	} {
		saved := ns.read[tc.cmd]
		ns.read[tc.cmd] = strings.Replace(saved, tc.old, tc.new, 1)
		if p.Verify(t.Context(), ns.run) == nil || len(ns.writes) != 3 {
			t.Errorf("failed to detect or modified drift at %q", tc.old)
		}
		ns.read[tc.cmd] = saved
	}
}

func TestNoCleanupOrRetryAfterToolFailure(t *testing.T) {
	s := testSlot()
	for fail := 1; fail <= 14; fail++ {
		ns := freshNamespace(t, s)
		ns.failOn = fail
		p, err := Install(t.Context(), s, ns.run)
		if err == nil || p != nil || ns.calls != fail {
			t.Fatalf("step %d failed open or retried, got %v calls %d", fail, err, ns.calls)
		}
		if fail > 7 && ns.read[listCmd] == "" {
			t.Fatal("default drop removed after failure")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	ns := freshNamespace(t, s)
	if _, err := Install(ctx, s, ns.run); !errors.Is(err, context.Canceled) || ns.calls != 0 {
		t.Fatal("canceled install performed work")
	}
}

func TestInitialReadbackCannotAdoptWrongRules(t *testing.T) {
	s := testSlot()
	ns := freshNamespace(t, s)
	run := func(ctx context.Context, stdin, tool string, args ...string) ([]byte, error) {
		raw, err := ns.run(ctx, stdin, tool, args...)
		if tool == "nft" && len(raw) > 0 {
			return []byte(strings.Replace(string(raw), "policy drop", "policy accept", 1)), err
		}
		return raw, err
	}
	if p, err := Install(t.Context(), s, run); p != nil || err == nil || len(ns.writes) != 3 {
		t.Fatalf("failed to reject bad readback, got %v %v", err, ns.writes)
	}
}

// Restart can read and verify an existing complete plan, but must never
// bootstrap missing rules or repair a partially protected slot.
func TestV2RecoverReadOnly(t *testing.T) {
	s := testSlot()
	ns := freshNamespace(t, s)
	if _, err := Recover(t.Context(), s, ns.run); err == nil || len(ns.writes) > 0 {
		t.Fatal("adopted or changed bare slot")
	}
	if _, err := Install(t.Context(), s, ns.run); err != nil {
		t.Fatal(err)
	}
	writes := len(ns.writes)
	if _, err := Recover(t.Context(), s, ns.run); err != nil || len(ns.writes) != writes {
		t.Fatal(err)
	}
	ns.read[ruleCmd] = ruleLocal + ruleMain
	if _, err := Recover(t.Context(), s, ns.run); err == nil || len(ns.writes) != writes {
		t.Fatal("repaired drift on restart")
	}
}
