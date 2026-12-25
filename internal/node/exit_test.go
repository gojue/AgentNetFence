// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package node

import (
	"testing"
	"time"

	"github.com/gojue/agentnetfence/internal/egress"
)

func TestExitReload(t *testing.T) {
	cfg, m := testConfig(), testManager(t)
	cfg.Node = "edge"
	cfg.CA = testCA(t)
	for i := range cfg.Bindings {
		b := &cfg.Bindings[i]
		b.Rules.Domains = []string{"example.com"}
		b.ExpiresAt = time.Now().Add(time.Hour)
		cfg.Exits = append(cfg.Exits, egress.Route{Name: "primary", Node: cfg.Node, VM: b.VM, Run: b.Run, Mode: "direct", Source: "10.0.0.1", Rules: b.Rules.Clone(), ExpiresAt: b.ExpiresAt})
	}
	apply(t, m, cfg)
	a, b := pendingTLS(t, m.active["a"]), pendingTLS(t, m.active["b"])
	cfg.Generation++
	cfg.Exits[0].Source = "10.0.0.3"
	apply(t, m, cfg)
	expectClosed(t, a)
	if _, err := b.Write([]byte{0x03}); err != nil {
		t.Fatal(err)
	}
	if m.active["a"].gateway.Exit.Source != "10.0.0.3" {
		t.Fatal("stale exit")
	}
	cfg.Generation++
	cfg.Exits = nil
	if m.Apply(t.Context(), cfg, nil) == nil || m.Active() != 0 {
		t.Fatal("fallback to unrestricted egress")
	}
	expectClosed(t, b)
}
