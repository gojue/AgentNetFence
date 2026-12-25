// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package node

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gojue/agentnetfence/internal/logging"
)

// An unaffected worker survives a partial policy change. Its audit events
// must still identify the generation that installed its own policy.
func TestDecisionReportsWorkerGeneration(t *testing.T) {
	var out bytes.Buffer
	m, cfg := testManager(t), testConfig()
	m.logger = logging.New(&out)
	apply(t, m, cfg)
	initial := cfg.Generation
	cfg.Generation++
	cfg.Bindings[0].Rules.TCP = nil
	apply(t, m, cfg)

	dst := netip.MustParseAddrPort("10.2.3.4:6379")
	m.active["a"].gateway.Audit("denied", dst)
	m.active["b"].gateway.Audit("relay", dst)
	decoder := json.NewDecoder(&out)
	for _, want := range []struct {
		vm, event string
		version   uint64
	}{{"a", "denied", cfg.Generation}, {"b", "relay", initial}} {
		var got struct {
			VM, Run, Event string
			Installed      uint64
			Port           uint16
		}
		if err := decoder.Decode(&got); err != nil {
			t.Fatal(err)
		}
		if got.VM != want.vm || got.Run != "run-1" || got.Event != want.event ||
			got.Installed != want.version || got.Port != dst.Port() {
			t.Errorf("unexpected decision %+v for VM %s", got, want.vm)
		}
	}
}

func TestBudgetAuditThrottling(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var out bytes.Buffer
		m := testManager(t)
		m.logger = logging.New(&out)
		apply(t, m, testConfig())
		dst := netip.MustParseAddrPort("10.2.3.4:53")
		a := m.active["a"].gateway
		for range 10 {
			a.Audit("bandwidth_limit", dst)
		}
		a.Audit("dns_limit", dst)
		m.active["b"].gateway.Audit("bandwidth_limit", dst)
		time.Sleep(time.Second)
		a.Audit("bandwidth_limit", dst)
		if bytes.Count(out.Bytes(), []byte("bandwidth_limit")) != 3 || bytes.Count(out.Bytes(), []byte("dns_limit")) != 1 {
			t.Fatalf("incorrect rate limiting: %s", out.String())
		}
	})
}

func TestAuditPolicyID(t *testing.T) {
	m, cfg := testManager(t), testConfig()
	cfg.Node = "n1"
	var buf bytes.Buffer
	q := logging.NewQueue(&buf, 32)
	m.SetAudit(q)
	b := &cfg.Bindings[0]
	startID := b.auditPolicyID()
	later := *b
	later.ExpiresAt = time.Now().Add(time.Minute)
	if startID == "" || later.auditPolicyID() != startID {
		t.Fatal("unstable label across lease renewals")
	}
	for _, id := range []string{"", "read-only", "new-policy"} {
		b.PolicyID = id
		cfg.Generation++
		apply(t, m, cfg)
		m.active["a"].gateway.Trace(logging.Traffic{Event: "denied", Transport: "tcp", Basis: "default_deny", Original: netip.MustParseAddrPort("10.0.0.1:8080")})
	}
	m.Close()
	if err := q.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	var labels []string
	dec := json.NewDecoder(&buf)
	for dec.More() {
		var ev struct {
			Policy string `json:"policy_id"`
			Node   string `json:"node_id"`
			Event  string
		}
		if err := dec.Decode(&ev); err != nil {
			t.Fatal(err)
		}
		if ev.Event == "denied" {
			if ev.Node != "n1" {
				t.Fatal("node missing")
			}
			labels = append(labels, ev.Policy)
		}
	}
	if len(labels) != 3 || labels[0] != startID || labels[1] != "read-only" || labels[2] != "new-policy" {
		t.Fatal(labels)
	}
}
