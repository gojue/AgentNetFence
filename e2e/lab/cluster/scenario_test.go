// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gojue/agentnetfence/internal/statefile"
)

func scenarioConfig() config {
	return config{
		A:          endpoint{SSH: "lab@a", Boot: "8319757a-813f-4699-b823-b7ee27961985", Fingerprint: strings.Repeat("a", 64)},
		B:          endpoint{SSH: "lab@b", Boot: "3bfa7954-b19d-42ab-a855-5c203bd45069", Fingerprint: strings.Repeat("b", 64)},
		PolicyPort: 18444,
	}
}

func TestDistinctHostIdentities(t *testing.T) {
	c := scenarioConfig()
	for _, mutate := range []func(*config){
		func(v *config) { v.B.SSH = v.A.SSH },
		func(v *config) { v.B.Boot = v.A.Boot },
		func(v *config) { v.B.Fingerprint = v.A.Fingerprint },
		func(v *config) { v.PolicyPort = 0 },
		func(v *config) { v.PolicyPort = 65536 },
	} {
		bad := c
		mutate(&bad)
		if bad.validate() == nil {
			t.Fatal("accepted duplicate identity or invalid control port")
		}
	}
	host := func(node string, e endpoint, issuer string) fields {
		return fields{"node": node, "host_boot": e.Boot, "fingerprint": e.Fingerprint,
			"issuer": strings.Repeat(issuer, 64), "fc_sha256": strings.Repeat("1", 64), "kernel_sha256": strings.Repeat("2", 64)}
	}
	a, b := host(nodeA, c.A, "c"), host(nodeB, c.B, "d")
	if err := verifyHosts(a, b, c); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"issuer", "fc_sha256", "kernel_sha256"} {
		left, right := maps.Clone(a), maps.Clone(b)
		delete(left, key)
		delete(right, key)
		if verifyHosts(left, right, c) == nil {
			t.Errorf("missing %s", key)
		}
		left[key] = "malformed"
		if key != "issuer" {
			right[key] = "malformed"
		} else {
			right[key] = b[key]
		}
		if verifyHosts(left, right, c) == nil {
			t.Errorf("malformed %s", key)
		}
	}
	for key, value := range (fields{"node": nodeA, "host_boot": c.A.Boot, "fingerprint": c.A.Fingerprint,
		"issuer": a["issuer"], "fc_sha256": strings.Repeat("3", 64), "kernel_sha256": strings.Repeat("4", 64)}) {
		bad := maps.Clone(b)
		bad[key] = value
		if verifyHosts(a, bad, c) == nil {
			t.Errorf("ignored mismatched %s", key)
		}
	}
}

// The lab no longer writes a placement file. It exclusively locks its own
// approval fixture, checks the pins in verifyHosts, and submits operations.
func TestSchedulerOwnsOnlyDedicatedIdleSchedule(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "policy")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	reject := func() {
		t.Helper()
		if f, err := openLab(root); err == nil {
			f.Close()
			t.Fatal("unexpected lab catalog takeover")
		}
	}
	// A stale legacy schedule alone must not be a fallback source.
	if err := statefile.Init(filepath.Join(dir, "schedule.json"), fields{"generation": 42}); err != nil {
		t.Fatal(err)
	}
	reject()
	approved := fixturePolicy{Tenant: tenant, ID: policyID, Version: 42}
	approved.Rules.TCP = []json.RawMessage{}
	approved.Rules.Domains = []string{}
	approved.Rules.Internal = []string{alpha, beta}
	path := filepath.Join(dir, "catalog.json")
	if err := statefile.Init(path, catalog{[]fixturePolicy{approved}}); err != nil {
		t.Fatal(err)
	}
	f, err := openLab(root)
	if err != nil {
		t.Fatal(err)
	}
	reject()
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	other := approved
	other.ID = "foreign"
	foreign := approved
	foreign.Rules.Internal = []string{"other.test"}
	exhausted := approved
	exhausted.Version = 1<<53 - 1
	for _, policies := range [][]fixturePolicy{{}, {other}, {approved, other}, {foreign}, {exhausted}} {
		f, err := statefile.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		if err = f.Write(catalog{policies}); err != nil {
			t.Fatal(err)
		}
		if err = f.Close(); err != nil {
			t.Fatal(err)
		}
		reject()
	}
}

func testBinding(op operation, sites ...any) fields {
	b := fields{"operation_id": op.ID, "tenant_id": tenant, "sandbox_id": op.Sandbox,
		"run_id": op.Run, "placement_epoch": float64(op.Epoch), "state": "warm",
		"expires_at": time.Now().UTC().Add(24 * time.Second).Format(time.RFC3339Nano)}
	if len(sites) > 0 {
		b["state"], b["policy_id"], b["policy_version"] = "active", policyID, float64(op.Version)
		b["rules"] = fields{"tcp": []any{}, "domains": []any{}, "internal_domains": sites}
	}
	return b
}

func TestGrantLifecycle(t *testing.T) {
	a := operation{ID: "sample-create", Sandbox: "sample", Node: nodeA, Run: "sample-a", Epoch: 1, Version: 42}
	b := operation{ID: "sample-resume", Sandbox: "sample", Node: nodeB, Run: "sample-b", Epoch: 2, Version: 43}
	for _, step := range []struct {
		node     string
		op       *operation
		phase    string
		bindings []any
	}{
		{nodeA, &a, "active", []any{testBinding(a, alpha, beta)}},
		{nodeA, nil, "", []any{}},
		{nodeB, &b, "warm", []any{testBinding(b)}},
		{nodeB, &b, "active", []any{testBinding(b, alpha)}},
		{nodeB, nil, "", []any{}},
	} {
		var version uint64
		if step.phase == "active" {
			version = step.op.Version
		}
		if err := checkBindings(step.node, step.bindings, step.op, step.phase, version); err != nil {
			t.Fatal(err)
		}
	}
	for _, key := range []string{"rules", "policy_id", "policy_version", "credential_refs"} {
		warm := testBinding(b)
		warm[key] = nil
		if checkBindings(nodeB, []any{warm}, &b, "warm", 0) == nil {
			t.Errorf("warm grant leaked %s", key)
		}
	}
	if checkBindings(nodeB, []any{testBinding(b, alpha, beta)}, &b, "active", 43) == nil {
		t.Fatal("revoked permission survived resume")
	}
	unknown := b
	unknown.Node = "other"
	if checkBindings(unknown.Node, []any{testBinding(unknown, alpha)}, &unknown, "active", 43) == nil {
		t.Fatal("unknown node accepted")
	}
	unexpected := testBinding(b, alpha)
	unexpected["state"] = "other"
	if checkBindings(nodeB, []any{unexpected}, &b, "other", 43) == nil {
		t.Fatal("unknown phase accepted")
	}
}

func TestReadAuthorization(t *testing.T) {
	p := operation{ID: "sample-resume", Sandbox: "sample", Node: nodeB, Run: "sample-b", Epoch: 2, Version: 43}
	entry := testBinding(p, alpha)
	check := func(want bool, owner *operation, status int, audience string, generation uint64, bindings ...any) {
		t.Helper()
		if bindings == nil {
			bindings = []any{}
		}
		r := fields{"http": float64(status), "audience": audience, "generation": float64(generation), "bindings": bindings}
		err := checkRead(r, nodeB, status, 52)
		if err == nil && status == 200 {
			err = checkBindings(nodeB, bindings, owner, "active", 43)
		}
		if (err == nil) != want {
			t.Fatalf("expected valid=%t, got %v", want, err)
		}
	}
	if checkRead(fields{"http": float64(403), "audience": "", "bindings": []any{}}, nodeB, 400, 52) == nil {
		t.Fatal("unexpected status accepted")
	}
	check(true, &p, 200, nodeB, 52, entry)
	check(true, nil, 200, nodeB, 52)
	check(false, nil, 200, nodeB, 52, entry)
	check(false, &p, 200, nodeB, 52)
	check(false, &p, 200, nodeB, 52, entry, entry)
	check(false, &p, 200, nodeA, 52, entry)
	check(false, &p, 200, nodeB, 51, entry)
	for key, value := range (fields{"tenant_id": "unknown", "sandbox_id": "another", "run_id": "sample-a",
		"operation_id": "sample-create", "placement_epoch": float64(1), "policy_id": "other", "policy_version": float64(42),
		"expires_at": "2000-01-01T00:00:00Z", "state": "paused"}) {
		bad := maps.Clone(entry)
		bad[key] = value
		check(false, &p, 200, nodeB, 52, bad)
	}
	for _, code := range []int{400, 403, 409} {
		check(true, nil, code, "", 0)
		check(false, nil, code, nodeA, 0)
		check(false, nil, code, "", 0, entry)
		check(false, nil, code, "", 1)
	}
}

func TestRestoreEvidence(t *testing.T) {
	c := scenarioConfig()
	from := fields{"slot": "old", "boot": c.A.Boot}
	for _, memory := range []bool{false, true} {
		first, second, boot := "data.img", "initrd.cpio", c.B.Boot
		if memory {
			first, second, boot = "vm.state", "vm.mem", c.A.Boot
		}
		sums := map[string]string{first: strings.Repeat("1", 64), second: strings.Repeat("2", 64)}
		to := fields{"slot": "new", "marker": c.A.Boot, "boot": boot, "images": fields{first: sums[first], second: sums[second]}}
		if err := verifyRestore(from, to, sums, memory); err != nil {
			t.Fatal(err)
		}
		if verifyRestore(from, to, sums, !memory) == nil {
			t.Fatal("wrong boot continuity accepted")
		}
		for _, key := range []string{"slot", "boot", "marker", "images"} {
			bad := maps.Clone(to)
			delete(bad, key)
			if verifyRestore(from, bad, sums, memory) == nil {
				t.Errorf("missing %s", key)
			}
		}
		wrongImages := maps.Clone(to)
		wrongImages["boot"] = c.A.Boot
		if memory {
			wrongImages["boot"] = c.B.Boot
		}
		if verifyRestore(from, wrongImages, sums, !memory) == nil {
			t.Fatal("accepted images for wrong storage mode")
		}
		for key, value := range (fields{"slot": "old", "marker": c.B.Boot, "images": fields{first: sums[second], second: sums[first]}}) {
			bad := maps.Clone(to)
			bad[key] = value
			if verifyRestore(from, bad, sums, memory) == nil {
				t.Errorf("ignored mismatched %s", key)
			}
		}
	}
}
