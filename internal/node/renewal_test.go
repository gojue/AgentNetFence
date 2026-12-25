// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package node

import (
	"testing"
	"time"
)

// A pending handshake proves that the same connection outlives its original
// lease. An actual rule change must still terminate the existing stream.
func TestRenewalPreservesOnlyEquivalentLiveGrant(t *testing.T) {
	m, cfg := testManager(t), testConfig()
	cfg.CA = testCA(t)
	a := &cfg.Bindings[0]
	a.Rules.Domains = []string{"api.example"}
	a.ExpiresAt = time.Now().Add(500 * time.Millisecond)
	original := a.ExpiresAt
	apply(t, m, cfg)
	w := m.active["a"]
	conn := pendingTLS(t, w)
	cfg.Generation++
	a.ExpiresAt = original.Add(5 * time.Second)
	a.PolicyID = "renewed"
	apply(t, m, cfg)
	if w != m.active["a"] || !w.spec.ExpiresAt.Equal(a.ExpiresAt) || w.spec.PolicyID != a.PolicyID || w.installed != cfg.Generation {
		t.Fatal("renewal replaced worker or lost deadline")
	}
	select {
	case <-w.stopped:
		t.Fatal("original deadline closed a renewed grant")
	case <-time.After(time.Until(original.Add(50 * time.Millisecond))):
	}
	if _, err := conn.Write([]byte{0x03}); err != nil {
		t.Fatalf("renewal broke existing connection: %v", err)
	}
	cfg.Generation++
	a.Rules.Domains = []string{"other.example"}
	a.ExpiresAt = a.ExpiresAt.Add(time.Second)
	apply(t, m, cfg)
	expectClosed(t, conn)
	if !expired(w) {
		t.Fatal("rule change reused previous grant")
	}
}

func TestLeaseCannotBeSilentlyRemovedOrShortened(t *testing.T) {
	old := testConfig().Bindings[0]
	old.ExpiresAt = time.Now().Add(time.Minute)
	for _, end := range []time.Time{{}, old.ExpiresAt.Add(-time.Second)} {
		next := old
		next.ExpiresAt = end
		if sameGrant(old, next) {
			t.Errorf("accepted non-extension %v", end)
		}
	}
}

// A renewed connection must still drain at the replacement deadline.
func TestRenewalExpiresAtNewDeadline(t *testing.T) {
	m, cfg := testManager(t), testConfig()
	cfg.Bindings[0].ExpiresAt = time.Now().Add(450 * time.Millisecond)
	apply(t, m, cfg)
	w := m.active["a"]
	cfg.Generation++
	end := cfg.Bindings[0].ExpiresAt.Add(250 * time.Millisecond)
	cfg.Bindings[0].ExpiresAt = end
	apply(t, m, cfg)
	select {
	case <-w.stopped:
		if time.Now().Before(end) || m.active["a"] != w {
			t.Fatal("renewal failed to retain the original worker until the new deadline")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("worker survived its new deadline")
	}
}
