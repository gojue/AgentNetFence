// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package node

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gojue/agentnetfence/internal/ingress"
	"github.com/gojue/agentnetfence/internal/policy"
)

func withCheckpoint(t *testing.T, path string) *Manager {
	t.Helper()
	m := testManager(t)
	if err := os.Chmod(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := m.OpenCheckpoint(path); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		m.Close()
		if err := m.ReleaseCheckpoint(); err != nil {
			t.Error(err)
		}
	})
	return m
}

func TestCheckpointLifecycle(t *testing.T) {
	path := filepath.Join(t.TempDir(), "node")
	m, cfg := withCheckpoint(t, path), testConfig()
	cfg.Node, cfg.CA = "node", testCA(t)
	for i := range cfg.Bindings {
		cfg.Bindings[i].Rules.Domains = []string{"api.example"}
	}
	if err := New().OpenCheckpoint(path); err == nil {
		t.Fatal("concurrent writer")
	}
	a := &cfg.Bindings[0]
	rules := a.Rules
	a.State, a.Rules = "warm", policy.Rules{}
	apply(t, m, cfg)
	if m.Active() != 1 || m.active["a"] != nil {
		t.Fatal("warm run admitted")
	}
	neighbor := pendingTLS(t, m.active["b"])
	for _, state := range []string{"paused", "retired"} {
		cfg.Generation++
		a.State, a.Rules = "active", rules
		apply(t, m, cfg)
		client := pendingTLS(t, m.active["a"])
		cfg.Generation++
		a.State, a.Rules = state, policy.Rules{}
		apply(t, m, cfg)
		expectClosed(t, client)
		r, err := ReadReceipt(path)
		if err != nil || r.Generation != cfg.Generation || r.Phase != "active" || len(r.Runs) != 2 || r.Runs[0].State != state || r.Runs[1].Connections != 1 {
			t.Fatal(r, err)
		}
		if _, err := neighbor.Write([]byte{0x03}); err != nil {
			t.Fatal("unrelated run interrupted", err)
		}
	}
	m.Close()
	expectClosed(t, neighbor)
	if err := m.Sample("stopped"); err != nil {
		t.Fatal(err)
	}
	if err := m.ReleaseCheckpoint(); err != nil {
		t.Fatal(err)
	}
	m = withCheckpoint(t, path)
	if err := m.Apply(t.Context(), cfg, nil); err == nil {
		t.Fatal("replay after restart")
	}
	cfg.Generation++
	a.State, a.Rules = "active", rules
	if err := m.Apply(t.Context(), cfg, nil); err == nil {
		t.Fatal("retired run reactivated")
	}
	a.Run = "run-2"
	apply(t, m, cfg)
	cfg.Generation++
	bindings := cfg.Bindings
	cfg.Bindings = []Binding{}
	apply(t, m, cfg)
	cfg.Generation++
	cfg.Bindings = bindings
	if err := m.Apply(t.Context(), cfg, nil); err == nil {
		t.Fatal("omitted run reactivated")
	}
}

func TestCheckpointFailure(t *testing.T) {
	for _, kind := range []string{"missing", "damaged", "write failed", "canceled"} {
		t.Run(kind, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "state")
			m, cfg := withCheckpoint(t, path), testConfig()
			apply(t, m, cfg)
			if kind == "write failed" || kind == "canceled" {
				cfg.Generation++
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				if kind == "write failed" {
					if err := m.file.Close(); err != nil {
						t.Fatal(err)
					}
				} else {
					cancel()
				}
				if err := m.Apply(ctx, cfg, nil); err == nil || m.Active() != 0 {
					t.Fatal("incomplete update not drained", err)
				}
				if kind == "write failed" {
					m.file = nil
					if m.Sample("stopped") == nil {
						t.Fatal("unsafe watermark rollback")
					}
				}
				r, err := ReadReceipt(path)
				if err != nil || r.Generation != cfg.Generation-1 {
					t.Fatal(r, err)
				}
				return
			}
			m.Close()
			if err := m.ReleaseCheckpoint(); err != nil {
				t.Fatal(err)
			}
			if kind == "missing" {
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
			} else if err := os.WriteFile(path, []byte("{}"), 0600); err != nil {
				t.Fatal(err)
			}
			if New().OpenCheckpoint(path) == nil {
				t.Fatal("reset checkpoint")
			}
		})
	}
}

type failedCleanup struct{ net.Listener }

func (l failedCleanup) Close() error { _ = l.Listener.Close(); return syscall.EIO }

func TestCleanupQuarantine(t *testing.T) {
	for _, staged := range []bool{false, true} {
		path := filepath.Join(t.TempDir(), "state")
		m, cfg := withCheckpoint(t, path), testConfig()
		open := m.open
		m.open = func(s ingress.Slot) (net.Listener, error) {
			l, err := open(s)
			if s.NetNS == "ns-a" {
				return failedCleanup{l}, err
			}
			return l, err
		}
		if staged {
			m.verify = func(context.Context) error { return errors.New("verify failed") }
		} else {
			apply(t, m, cfg)
			cfg.Generation++
			cfg.Bindings[0].Run = "replacement"
		}
		if err := m.Apply(t.Context(), cfg, nil); !errors.Is(err, syscall.EIO) || !errors.Is(m.CleanupError(), syscall.EIO) || m.Active() != 0 {
			t.Fatal("unreported cleanup failure", err)
		}
		if err := m.ReleaseCheckpoint(); err != nil {
			t.Fatal(err)
		}
		r, err := ReadReceipt(path)
		if err != nil || r.Phase != "failed" || !slices.Equal(r.Quarantined, []string{"ns-a"}) {
			t.Fatal(r, err)
		}
		m = withCheckpoint(t, path)
		cfg.Generation++
		if m.CheckSlot("ns-a") == nil || m.Apply(t.Context(), cfg, nil) == nil {
			t.Fatal("reused quarantined slot")
		}
		cfg.Bindings = cfg.Bindings[1:]
		apply(t, m, cfg)
		if m.Active() != 1 || m.CheckSlot("ns-a") == nil {
			t.Fatal("isolated slot forgotten or healthy one blocked")
		}
	}
}

func TestOfflineDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, cfg := testManager(t), testConfig()
		cfg.CA = testCA(t)
		for i := range cfg.Bindings {
			cfg.Bindings[i].ExpiresAt = time.Now().Add(2 * time.Second)
			cfg.Bindings[i].Rules.Domains = []string{"api.example"}
		}
		cfg.Bindings[0].OnlineOnly = true
		apply(t, m, cfg)
		a, b := pendingTLS(t, m.active["a"]), pendingTLS(t, m.active["b"])
		if err := m.Disconnect(); err != nil {
			t.Fatal(err)
		}
		expectClosed(t, a)
		time.Sleep(1999 * time.Millisecond)
		if m.record.Phase != "offline" || m.Active() != 1 {
			t.Fatal(m.record)
		}
		if _, err := b.Write([]byte{0x03}); err != nil {
			t.Fatal(err)
		}
		if err := m.Disconnect(); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Millisecond)
		synctest.Wait()
		expectClosed(t, b)
		if m.Active() != 0 || m.Apply(t.Context(), cfg, nil) == nil {
			t.Fatal("offline revival or extended lease")
		}
	})
}
