// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"testing"

	"github.com/gojue/agentnetfence/internal/statefile"
)

func TestSchedulerV2Contract(t *testing.T) {
	c := &control{scenario: &scenario{ctx: context.Background(), plan: request{ID: "demo"}}}
	p := placement{Node: nodeA, Run: "demo-a"}
	create := c.command("create", p, 0, "")
	if !maps.Equal(create, fields{"operation_id": "demo-create", "action": "create", "expected_epoch": uint64(0), "node_id": nodeA, "run_id": "demo-a", "policy_id": "sandbox-web"}) {
		t.Fatal("scheduler must not send inline permissions")
	}
	if again := c.command("create", p, 0, ""); !maps.Equal(again, create) {
		t.Fatal("unstable idempotency key")
	}
	for _, action := range []string{"pause", "resume", "destroy"} {
		target, snap := p, ""
		if action == "resume" {
			target = placement{nodeB, "demo-b"}
			snap = "saved"
		}
		if action == "destroy" {
			target = placement{}
		}
		cmd := c.command(action, target, 1, snap)
		if cmd["operation_id"] == "demo-create" || cmd["expected_epoch"] != uint64(1) || cmd["policy_id"] != nil || cmd["rules"] != nil {
			t.Fatal("invalid command", action)
		}
		if (action == "resume") != (cmd["snapshot_id"] != nil) || (action == "destroy") != (cmd["run_id"] == nil) {
			t.Fatal("resume or paused destroy fields")
		}
	}
	if _, err := openLab(t.TempDir()); err == nil {
		t.Fatal("v2 opened without operator fixture")
	}
}

func TestSchedulerInventoryRejectsProtocolSelector(t *testing.T) {
	want := scenarioConfig()
	data := fields{"a": want.A, "b": want.B, "policy_port": want.PolicyPort}
	read := func() (config, error) {
		t.Helper()
		path := filepath.Join(t.TempDir(), "scheduler.json")
		if err := statefile.Init(path, data); err != nil {
			t.Fatal(err)
		}
		var cfg config
		err := statefile.Inspect(path, &cfg)
		return cfg, err
	}
	if cfg, err := read(); err != nil || cfg != want || cfg.validate() != nil {
		t.Fatalf("invalid scheduler inventory: %v", err)
	}
	for _, protocol := range []string{"", "v1", "v2", "v3", "V2"} {
		data["protocol"] = protocol
		if _, err := read(); err == nil {
			t.Fatalf("unexpected protocol selector %q", protocol)
		}
	}
}

func TestPrivateApprovalFixture(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "policy")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	approval := fixturePolicy{Tenant: tenant, ID: policyID, Version: 12}
	approval.Rules.TCP = []json.RawMessage{}
	approval.Rules.Domains = []string{}
	approval.Rules.Internal = []string{alpha, beta}
	if err := statefile.Init(filepath.Join(dir, "catalog.json"), catalog{[]fixturePolicy{approval}}); err != nil {
		t.Fatal(err)
	}
	f, err := openLab(root)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	events, err := os.CreateTemp(root, "events")
	if err != nil {
		t.Fatal(err)
	}
	defer events.Close()
	job := scenario{events: events, file: f}
	if v, err := job.revise(alpha); err != nil || v != 13 {
		t.Fatal(v, err)
	}
	got, err := labPolicy(f)
	if err != nil || len(got.Policies[0].Rules.Internal) != 1 || got.Policies[0].Rules.Internal[0] != alpha {
		t.Fatal("wrong revision", err)
	}
	got.Policies[0].Tenant = "other"
	if err = f.Write(got); err != nil {
		t.Fatal(err)
	}
	if _, err = job.revise(beta); err == nil {
		t.Fatal("unexpected policy write outside dedicated tenant")
	}
}
