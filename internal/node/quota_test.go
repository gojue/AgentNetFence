// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package node

import (
	"bytes"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gojue/agentnetfence/internal/budget"
	"github.com/gojue/agentnetfence/internal/logging"
)

// A saturated listener must close the accepted socket without waiting for
// handshake bytes or another session to release its reservation.
func expectTCPRefused(t *testing.T, w *worker) {
	t.Helper()
	guest, server := net.Pipe()
	defer guest.Close()
	defer server.Close()
	start := time.Now()
	if err := guest.SetReadDeadline(start.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	select {
	case w.listener.(*fakeListener).accept <- fakeTCP{server}:
	case <-time.After(time.Second):
		t.Fatal("saturated listener stopped accepting")
	}
	expectClosed(t, guest)
	if elapsed := time.Since(start); elapsed != 0 {
		t.Fatalf("excess connection queued for %v", elapsed)
	}
}

func TestTCPQuotaIsolationAndRevocation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, cfg := testManager(t), testConfig()
		var audit bytes.Buffer
		m.logger = logging.New(&audit)
		cfg.CA = testCA(t)
		cfg.Limits = budget.Config{
			Run:    budget.Limits{TCP: 2},
			Tenant: budget.Limits{TCP: 3},
			Node:   budget.Limits{TCP: 4},
		}
		for i := range cfg.Bindings {
			cfg.Bindings[i].Tenant = "one"
			cfg.Bindings[i].Rules.Domains = []string{"keep.example"}
		}
		neighbor := cfg.Bindings[0]
		neighbor.VM, neighbor.Slot.NetNS, neighbor.Tenant = "c", "ns-c", "two"
		cfg.Bindings = append(cfg.Bindings, neighbor)
		apply(t, m, cfg)
		a, b, c := m.active["a"], m.active["b"], m.active["c"]

		first, second := pendingTLS(t, a), pendingTLS(t, a)
		expectTCPRefused(t, a) // Only a is full.
		other := pendingTLS(t, b)
		expectTCPRefused(t, b) // a and b share one tenant.
		independent := pendingTLS(t, c)
		expectTCPRefused(t, c) // Only the node is full for c.

		// Raise the per-tenant cap. Existing sessions still fill the node.
		cfg.Generation++
		cfg.Limits.Tenant.TCP++
		apply(t, m, cfg)
		if m.active["a"] != a || m.active["b"] != b || m.active["c"] != c {
			t.Fatal("a budget update replaced existing listeners")
		}
		expectTCPRefused(t, b)
		second.Close()
		synctest.Wait()
		reused := pendingTLS(t, b)
		expectTCPRefused(t, c)
		synctest.Wait()
		if got := bytes.Count(audit.Bytes(), []byte(`"event":"tcp_limit"`)); got != 3 {
			t.Fatalf("expected one warning per saturated listener this second, got %d", got)
		}

		// The node is at capacity. Revocation must still drain b and make
		// both reservations available without disturbing either neighbor.
		cfg.Generation++
		cfg.Bindings = []Binding{cfg.Bindings[0], cfg.Bindings[2]}
		apply(t, m, cfg)
		if !expired(b) || m.Active() != 2 || m.active["a"] != a || m.active["c"] != c {
			t.Fatal("revocation at capacity did not isolate b")
		}
		expectClosed(t, other)
		expectClosed(t, reused)
		for _, old := range []net.Conn{first, independent} {
			if _, err := old.Write([]byte{0x03}); err != nil {
				t.Fatal("neighbor lost its original session", err)
			}
		}
		pendingTLS(t, a)
		pendingTLS(t, c)
	})
}

func TestLowerTCPQuotaRetainsExistingUse(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, cfg := testManager(t), testConfig()
		cfg.CA = testCA(t)
		cfg.Bindings[0].Rules.Domains = []string{"keep.example"}
		cfg.Limits.Run.TCP = 2
		apply(t, m, cfg)
		a := m.active["a"]
		first, second := pendingTLS(t, a), pendingTLS(t, a)

		cfg.Generation++
		cfg.Limits.Run.TCP = 1
		apply(t, m, cfg)
		for _, old := range []net.Conn{first, second} {
			if _, err := old.Write([]byte{0x03}); err != nil {
				t.Fatal("lowering a limit closed existing work", err)
			}
		}
		first.Close()
		synctest.Wait()
		expectTCPRefused(t, a)
		second.Close()
		synctest.Wait()
		pendingTLS(t, a)
	})
}

func TestTenantCannotChangeWithinRun(t *testing.T) {
	m, cfg := testManager(t), testConfig()
	cfg.Bindings[0].Tenant = "one"
	apply(t, m, cfg)
	cfg.Generation++
	cfg.Bindings[0].Tenant = "two"
	if err := m.Apply(t.Context(), cfg, nil); err == nil || m.Active() != 0 {
		t.Fatal("invalid tenant reassignment did not fail closed")
	}
}
