// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package ingress

import (
	"errors"
	"strings"
	"testing"
)

const statefulList = "nft list ruleset"

func installedCounters(t *testing.T, dns string) (*Plan, *testNamespace) {
	t.Helper()
	slot := testSlot()
	slot.DNS = dns
	ns := freshNamespace(t, slot)
	p, err := Install(t.Context(), slot, ns.run)
	if err != nil {
		t.Fatal(err)
	}
	ns.read[statefulList] = strings.NewReplacer("counter drop", "counter packets 2 bytes 128 drop",
		"counter accept", "counter packets 500 bytes 32000 accept").Replace(ns.read[listCmd])
	return p, ns
}

func TestVerifiedDropCounters(t *testing.T) {
	for _, dns := range []string{"", "10.0.0.1"} {
		p, ns := installedCounters(t, dns)
		got, err := p.VerifyCounters(t.Context(), ns.run)
		if err != nil {
			t.Fatal(err)
		}
		two := DropCount{Packets: 2, Bytes: 128}
		four := DropCount{Packets: 4, Bytes: 256}
		want := DropCounters{
			Identity: DropCount{Packets: 10, Bytes: 640},
			NonIPv4:  four, Options: two, Fragments: two, OtherProtocol: two, Destination: four,
			Prerouting: two, Intercept: two, Input: two, Forward: two, Output: two,
		}
		if got != want {
			t.Fatalf("got %+v want %+v", got, want)
		}
		ns.read[statefulList] = strings.ReplaceAll(ns.read[statefulList], "packets 2 bytes 128", "packets 3 bytes 192")
		if changed, err := p.VerifyCounters(t.Context(), ns.run); err != nil || changed.Fragments.Packets != 3 || changed.NonIPv4.Bytes != 384 || len(ns.writes) != 3 {
			t.Fatalf("counter update changed installed state: %+v %v", changed, err)
		}
	}
}

func TestDropCountersFailClosed(t *testing.T) {
	p, ns := installedCounters(t, "10.0.0.1")
	original := ns.read[statefulList]
	for _, tc := range []struct{ from, to string }{
		{"counter packets 2 bytes 128 drop", "counter drop"},
		{"counter packets 500 bytes 32000 accept", "counter accept"},
		{"2 bytes 128", "-1 bytes 128"},
		{"2 bytes 128", "2 bytes NaN"},
		{"2 bytes 128", "18446744073709551616 bytes 128"},
		{"2 bytes 128", "18446744073709551615 bytes 128"},
		{"2 bytes 128", "2 bytes 18446744073709551615"},
		{"policy drop", "policy accept"},
		{"chain validate_frame", "chain unknown"},
		{"128 drop", "128 accept"},
		{"udp dport 53", "udp dport 54"},
		{"0xbfff", "0xbffe"},
	} {
		ns.read[statefulList] = strings.Replace(original, tc.from, tc.to, 1)
		if totals, err := p.VerifyCounters(t.Context(), ns.run); err == nil || totals != (DropCounters{}) || len(ns.writes) != 3 {
			t.Errorf("adopted drift in %q: %+v %v", tc.to, totals, err)
		}
	}
	ns.failOn = ns.calls + 5
	if got, err := p.VerifyCounters(t.Context(), ns.run); err == nil || got != (DropCounters{}) || errors.Is(err, errCounter) {
		t.Fatalf("read failure ignored: %+v %v", got, err)
	}
	if _, err := (*Plan)(nil).VerifyCounters(t.Context(), ns.run); err == nil {
		t.Fatal("accepted unverified slot")
	}
}
