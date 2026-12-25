// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package node

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/gojue/agentnetfence/internal/ingress"
)

type testLifetimes map[[2]string]context.Context

func (l testLifetimes) RunContext(vm, run string) context.Context { return l[[2]string{vm, run}] }

// Simulate one pidfd notification during a live handshake. The next remote
// snapshot may still contain the old grant but cannot re-open its listener.
func TestProcessExitRetiresOnlyItsRun(t *testing.T) {
	m, cfg := testManager(t), testConfig()
	a, retire := context.WithCancel(t.Context())
	defer retire()
	m.runs = testLifetimes{{"a", "run-1"}: a, {"b", "run-1"}: t.Context()}
	cfg.CA = testCA(t)
	for i := range cfg.Bindings {
		cfg.Bindings[i].Rules.Domains = []string{"api.example"}
	}
	apply(t, m, cfg)
	wa, wb := m.active["a"], m.active["b"]
	ca, cb := pendingTLS(t, wa), pendingTLS(t, wb)
	retire()
	select {
	case <-wa.stopped:
	case <-time.After(3 * time.Second):
		t.Fatal("process exit did not drain worker")
	}
	expectClosed(t, ca)
	cfg.Generation++
	apply(t, m, cfg)
	if m.active["a"] != nil || m.active["b"] != wb || m.Active() != 1 {
		t.Fatal("late snapshot reused or interrupted a different process")
	}
	if _, err := cb.Write([]byte{0x03}); err != nil {
		t.Fatal("unrelated process lost a live stream", err)
	}
	cfg.Generation++
	cfg.Bindings[0].Run = "unknown"
	if m.Apply(t.Context(), cfg, nil) == nil || m.Active() != 0 {
		t.Fatal("unmonitored run did not fail closed")
	}
}

// Force exit between comparing unchanged grants and committing lease extensions.
func TestExitDuringRenewalDoesNotStopNeighbor(t *testing.T) {
	m, cfg := testManager(t), testConfig()
	a, retire := context.WithCancel(t.Context())
	defer retire()
	m.runs = testLifetimes{{"a", "run-1"}: a, {"b", "run-1"}: t.Context()}
	cfg.Bindings[0].ExpiresAt = time.Now().Add(10 * time.Second)
	apply(t, m, cfg)
	wa := m.active["a"]
	open := m.open
	m.open = func(slot ingress.Slot) (net.Listener, error) {
		retire()
		select {
		case <-wa.stopped:
		case <-time.After(3 * time.Second):
			t.Fatal("retired worker remained active")
		}
		return open(slot)
	}
	cfg.Generation++
	cfg.Bindings[0].ExpiresAt = cfg.Bindings[0].ExpiresAt.Add(10 * time.Second)
	cfg.Bindings[1].Rules.TCP = nil
	apply(t, m, cfg)
	if m.Active() != 1 || m.active["b"] == nil || expired(m.active["b"]) {
		t.Fatal("process exit disrupted neighbor update")
	}
}
