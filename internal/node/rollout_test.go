// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package node

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/gojue/agentnetfence/internal/egress"
	"github.com/gojue/agentnetfence/internal/policy"
	"github.com/gojue/agentnetfence/internal/proxy"
)

func TestRolloutDiff(t *testing.T) {
	now := time.Now()
	old, next := testConfig(), testConfig()
	next.Generation++
	old.Deny = []string{"10.2.3.2"}
	next.Deny = slices.Clone(old.Deny)
	old.Bindings[0].Rules = policy.Rules{
		TCP:     []policy.TCPRule{{CIDR: "10.2.3.0/29", Port: 6379}, {CIDR: "10.2.3.0/30", Port: 6379}},
		Domains: []string{"API.Example."},
	}
	next.Bindings[0].Rules = policy.Rules{
		TCP:     []policy.TCPRule{{CIDR: "10.2.3.0/30", Port: 6379}, {CIDR: "10.2.3.4/31", Port: 6379}, {CIDR: "10.2.3.8", Port: 6380}},
		Domains: []string{"api.example"},
	}
	r, err := Compare(old, next, policy.Hints{}, now)
	if err != nil || !r.Offline || len(r.Changes) != 1 {
		t.Fatal(r, err)
	}
	c := r.Changes[0]
	if c.VM != "a" || c.Connections != "recheck" || !c.FirstBatch || !slices.Contains(c.Conflicts, "excluded") ||
		!slices.Equal(c.Removed, []target{{Kind: "tcp", First: "10.2.3.6", Last: "10.2.3.7", Port: 6379}}) ||
		!slices.Equal(c.Added, []target{{Kind: "tcp", First: "10.2.3.8", Last: "10.2.3.8", Port: 6380}}) {
		t.Fatal("wrong effective difference", c)
	}
	next.Bindings[0].Run = "run-2"
	r, err = Compare(old, next, policy.Hints{}, now)
	if err != nil || len(r.Changes) != 2 || r.Changes[0].After != nil || r.Changes[0].Connections != "close_all" || r.Changes[1].Before != nil {
		t.Fatal("new run inherited old permissions", r, err)
	}

	old = environmentConfig()
	next = old
	next.Generation++
	next.Bindings = slices.Clone(old.Bindings)
	next.Bindings[0].ExpiresAt = now.Add(time.Minute)
	next.Environments = CloneEnvironments(old.Environments)
	next.Environments[0].Exceptions[0].ExpiresAt = next.Bindings[0].ExpiresAt
	r, err = Compare(old, next, policy.Hints{}, next.Bindings[0].ExpiresAt)
	if err != nil || len(r.Changes) != 1 || !r.CandidateExceptions[0].Expired || r.CurrentExceptions[0].Expired ||
		!slices.Contains(r.Changes[0].Conflicts, "expired_lease") || len(r.Changes[0].Added) != 0 || len(r.Changes[0].Removed) != 1 {
		t.Fatal("expired exception still effective", r, err)
	}

	old, next = testConfig(), testConfig()
	next.Generation++
	old.Bindings[0].ExpiresAt = now.Add(time.Minute)
	next.Bindings[0].ExpiresAt = now.Add(time.Hour)
	next.Bindings[0].PolicyID = "new-label"
	next.Bindings[1].CredentialRefs = []string{"billing-api"}
	r, err = Compare(old, next, policy.Hints{}, now)
	if err != nil || len(r.Changes) != 2 || r.Changes[0].Connections != "retain" || r.Changes[0].FirstBatch ||
		!slices.Equal(r.Changes[1].After.CredentialRefs, []string{"billing-api"}) {
		t.Fatal("lease or credential scope missing", r, err)
	}
	if _, err = Compare(old, old, policy.Hints{}, now); err == nil {
		t.Fatal("accepted stale generation")
	}
	next.Node = "elsewhere"
	if _, err = Compare(old, next, policy.Hints{}, now); err == nil {
		t.Fatal("accepted foreign node")
	}
}

func TestRolloutBatch(t *testing.T) {
	now := time.Now()
	old, next := testConfig(), testConfig()
	next.Generation += 2
	next.Bindings[0].Rules = policy.Rules{}
	next.Bindings[1].Rules.TCP = append(next.Bindings[1].Rules.TCP, policy.TCPRule{CIDR: "10.2.3.6", Port: 6379})
	for _, vms := range [][]string{nil, {"b"}, {"a", "a"}, {"a", "unknown"}} {
		if _, err := PrepareBatch(old, next, vms, now); err == nil {
			t.Fatal("unsafe selection", vms)
		}
	}
	batch, err := PrepareBatch(old, next, []string{"a"}, now)
	if err != nil || batch.Generation != old.Generation+1 || !slices.Equal(batch.Pending, []string{"b"}) {
		t.Fatal(batch, err)
	}
	mid, err := parse(batch.Snapshot)
	if err != nil {
		t.Fatal(err)
	}
	first := bindingsByVM(mid)
	if len(first) != 2 || len(first["a"].Rules.TCP) != 0 || len(first["b"].Rules.TCP) != 1 {
		t.Fatal("unexpected intermediate grants", first)
	}
	final, err := PrepareBatch(mid, next, []string{"b"}, now)
	if err != nil || final.Generation != next.Generation || len(final.Pending) != 0 {
		t.Fatal(final, err)
	}
	last, err := parse(final.Snapshot)
	if err != nil || len(bindingsByVM(last)["b"].Rules.TCP) != 2 {
		t.Fatal("wrong final grants", last, err)
	}

	for _, edit := range []func(*Config){
		func(c *Config) { c.Generation-- },
		func(c *Config) { c.Deny = []string{"10.2.3.7"} },
		func(c *Config) { c.Bindings[1].ExpiresAt = now },
		func(c *Config) { c.Bindings[0].Slot.NetNS = "another" },
	} {
		bad := next
		bad.Bindings = slices.Clone(next.Bindings)
		edit(&bad)
		if _, err := PrepareBatch(old, bad, []string{"a"}, now); err == nil {
			t.Fatal("accepted unsafe wave", bad)
		}
	}
	// Both full snapshots have unique slots. Only the mixed wave collides.
	old, next = testConfig(), testConfig()
	next.Generation += 2
	for i := range old.Bindings {
		old.Bindings[i].State = "warm"
		old.Bindings[i].Rules = policy.Rules{}
		next.Bindings[i].Run = "other"
	}
	next.Bindings[0].Slot, next.Bindings[1].Slot = next.Bindings[1].Slot, next.Bindings[0].Slot
	if _, err := PrepareBatch(old, next, []string{"a"}, now); err == nil {
		t.Fatal("accepted duplicate intermediate slot")
	}
}

func TestCandidateTrial(t *testing.T) {
	t.Run("managed", func(t *testing.T) { testRestrictedTrial(t, true) })
	t.Run("delegated", func(t *testing.T) { testRestrictedTrial(t, false) })
	now := time.Now()
	old, next := testConfig(), testConfig()
	next.Generation++
	old.Bindings[0].Rules.Domains = []string{"old.example", "keep.example"}
	next.Bindings[0].Rules = policy.Rules{
		TCP:     []policy.TCPRule{{CIDR: "10.2.3.5", Port: 6379}, {CIDR: "1.1.1.1", Port: 443}},
		Domains: []string{"keep.example"},
	}
	next.Deny = []string{"8.8.4.4"}
	addr := netip.MustParseAddrPort
	good, bad := netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("8.8.4.4")
	input := Observations{Generation: old.Generation, Events: []Observation{
		{VM: "a", Run: "run-1", ConnectionID: 1, Original: addr("10.2.3.4:6379"), Actual: "allow", Open: true},
		{VM: "a", Run: "run-1", ConnectionID: 2, Original: addr("10.2.3.5:6379"), Actual: "deny"},
		{VM: "a", Run: "run-1", ConnectionID: 3, Original: addr("8.8.8.8:443"), Actual: "dependency_failed", Host: "old.example", Answers: []netip.Addr{}},
		{VM: "a", Run: "run-1", ConnectionID: 4, Original: addr("8.8.8.8:443"), Actual: "unknown", Host: "old.example"},
		{VM: "a", Run: "run-1", ConnectionID: 5, Original: addr("8.8.8.8:443"), Actual: "allow", Host: "keep.example", Answers: []netip.Addr{good, bad}, Open: true},
		{VM: "b", Run: "run-1", ConnectionID: 6, Original: addr("10.2.3.4:6379"), Actual: "allow", Open: true},
		{VM: "a", Run: "run-1", ConnectionID: 7, Original: addr("1.1.1.1:443"), Actual: "allow", Host: "old.example", Answers: []netip.Addr{good}, Open: true},
		{VM: "a", Run: "run-1", ConnectionID: 8, Original: addr("1.1.1.1:443"), Actual: "allow", Host: "keep.example", Answers: []netip.Addr{good}, Open: true},
	}}
	want := []struct {
		id    uint64
		class string
		close bool
	}{
		{1, "would_deny", true}, {2, "actual_denial", false}, {3, "dependency_failed", false}, {4, "insufficient", false},
		{5, "would_deny", true}, {7, "would_close", true}, {8, "basis_changed", false},
	}
	r, err := Trial(old, next, input, now)
	if err != nil || r.Evaluated != 8 || len(r.Differences) != len(want) {
		t.Fatal(r, err)
	}
	for i, expected := range want {
		d := r.Differences[i]
		if d.ConnectionID != expected.id || d.Classification != expected.class || d.WouldClose != expected.close {
			t.Errorf("difference %d: %+v", i, d)
		}
	}
	data, err := json.Marshal(r)
	if err != nil || bytes.Contains(data, []byte("example")) || bytes.Contains(data, []byte("8.8.8.8")) {
		t.Fatal("leaked observations", err)
	}
	for _, edit := range []func(*Observations){
		func(x *Observations) { x.Generation++ }, func(x *Observations) { x.Node = "untrusted" },
		func(x *Observations) { x.Events[0].Run = "other" }, func(x *Observations) { x.Events[0].Actual = "forged" },
		func(x *Observations) { x.Events[1] = x.Events[0] }, func(x *Observations) { x.Events[1].Host = "https://token.invalid" },
		func(x *Observations) { x.Events[4].Answers = make([]netip.Addr, 65) },
	} {
		broken := input
		broken.Events = slices.Clone(input.Events)
		edit(&broken)
		if partial, err := Trial(old, next, broken, now); err == nil || len(partial.Differences) > 0 {
			t.Fatal("accepted bad evidence", partial)
		}
	}
	if _, p, err := old.Find("a"); err != nil || p.Route(input.Events[0].Original) != policy.Relay {
		t.Fatal("trial changed current policy", err)
	}
}

func testRestrictedTrial(t *testing.T, managed bool) {
	t.Helper()
	now := time.Now()
	old := testConfig()
	old.Node = "edge"
	old.Bindings = old.Bindings[:1]
	old.Bindings[0].Rules = policy.Rules{Domains: []string{"read.example"}}
	old.Bindings[0].ExpiresAt = now.Add(time.Hour)
	old.Bindings[0].OnlineOnly = true
	next := old
	next.Generation++
	next.Bindings = slices.Clone(old.Bindings)
	b := &next.Bindings[0]
	if managed {
		b.CredentialRefs = []string{"reader"}
		next.Services = []proxy.Service{{VM: b.VM, Run: b.Run, Ref: "reader", Host: "read.example", Scope: "read", TokenFile: "/unused/private-token", Check: "allow", Response: "ack-v1"}}
	} else {
		next.Exits = []egress.Route{{Name: "read", Node: next.Node, VM: b.VM, Run: b.Run, Mode: "delegate", Source: "10.0.1.10", Socket: "/unused/private-sock", Targets: []egress.Target{{URL: "https://read.example/private-document", IP: "8.8.8.8"}}, Rules: b.Rules, ExpiresAt: b.ExpiresAt}}
	}
	report, err := Compare(old, next, policy.Hints{}, now)
	if err != nil || len(report.Changes) != 1 || report.Changes[0].Connections != "close_all" {
		t.Fatal(report, err)
	}
	after := report.Changes[0].After
	if managed && (len(after.Credentials) != 1 || after.Credentials[0].Scope != "read") || !managed && after.ExitMode != "delegate" {
		t.Fatal(after)
	}
	raw, err := json.Marshal(report)
	if err != nil || bytes.Contains(raw, []byte("private-")) {
		t.Fatal("leaked managed metadata", err)
	}
	in := Observations{Node: old.Node, Generation: old.Generation}
	for _, target := range []string{"8.8.8.8:443", "8.8.8.8:80"} {
		in.Events = append(in.Events, Observation{VM: b.VM, Run: b.Run, ConnectionID: uint64(len(in.Events) + 1), Host: "read.example", Original: netip.MustParseAddrPort(target), Answers: []netip.Addr{netip.MustParseAddr("8.8.8.8")}, Actual: "allow", Open: true})
	}
	trial, err := Trial(old, next, in, now)
	if err != nil || len(trial.Differences) != 2 || trial.Differences[0].Classification != "insufficient" || !trial.Differences[0].WouldClose || trial.Differences[1].Classification != "would_deny" {
		t.Fatal(trial, err)
	}
}

func TestWildcardRollout(t *testing.T) {
	old, next := testConfig(), testConfig()
	narrow := policy.Rules{Domains: []string{"api.example.test", "*.eu.example.test"}}
	wide := policy.Rules{Domains: []string{"*.example.test"}}
	next.Generation++
	for _, expand := range []bool{true, false} {
		old.Bindings[0].Rules, next.Bindings[0].Rules = narrow, wide
		if !expand {
			old.Bindings[0].Rules, next.Bindings[0].Rules = wide, narrow
		}
		report, err := Compare(old, next, policy.Hints{}, time.Now())
		if err != nil || len(report.Changes) != 1 {
			t.Fatal(report, err)
		}
		c := report.Changes[0]
		change, unchanged := c.Added, c.Removed
		if !expand {
			change, unchanged = c.Removed, c.Added
		}
		if c.FirstBatch == expand || len(unchanged) != 0 || !slices.Equal(change, []target{{Kind: "domain", Name: "*.example.test"}}) {
			t.Fatal("incorrect change to a covered domain", c)
		}
	}
}

func TestAPIRolloutAndTrial(t *testing.T) {
	old, next := testConfig(), testConfig()
	next.Generation++
	const host = "api.example.test"
	old.Bindings[0].Rules = policy.Rules{Domains: []string{host}}
	next.Bindings[0].Rules = policy.Rules{Domains: []string{host}, API: []policy.APISite{{Host: host, Allow: []policy.APIRule{{Method: "GET", Path: "/v1/status"}}}}}
	now := time.Now()
	diff, err := Compare(old, next, policy.Hints{}, now)
	if err != nil || len(diff.Changes) != 1 || !diff.Changes[0].FirstBatch || diff.Changes[0].Connections != "recheck" || len(diff.Changes[0].After.API) != 1 {
		t.Fatal(diff, err)
	}
	expanded := next.Bindings[0].Rules.Clone()
	expanded.API[0].Allow = append(expanded.API[0].Allow, policy.APIRule{Method: "GET", Path: "/v1/next"})
	if apiWithdrawal(next.Bindings[0].Rules, expanded) || !apiWithdrawal(expanded, next.Bindings[0].Rules) {
		t.Fatal("API additions and withdrawals must have different rollout priorities")
	}
	e := Observation{VM: "a", Run: "run-1", ConnectionID: 1, Original: netip.MustParseAddrPort("8.8.8.8:443"), Host: host, Answers: []netip.Addr{netip.MustParseAddr("8.8.8.8")}, Actual: "allow", Open: true}
	for _, tc := range []struct{ method, path, classification string }{
		{"", "", "insufficient"}, {"GET", "/v1/status", ""}, {"POST", "/v1/private", "would_deny"},
	} {
		e.Method, e.Path = tc.method, tc.path
		report, err := Trial(old, next, Observations{Generation: old.Generation, Events: []Observation{e}}, now)
		if tc.classification == "" {
			if err != nil || len(report.Differences) != 0 {
				t.Fatal("retained API request reported as revoked", report, err)
			}
			continue
		}
		if err != nil || len(report.Differences) != 1 || report.Differences[0].Classification != tc.classification || !report.Differences[0].WouldClose {
			t.Error(tc, report, err)
		}
		data, _ := json.Marshal(report)
		if bytes.Contains(data, []byte("/v1/")) {
			t.Fatal("leaked request path")
		}
	}
}
