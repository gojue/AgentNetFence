// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package takeover

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gojue/agentnetfence/internal/ingress"
	"github.com/gojue/agentnetfence/internal/runtimeid"
)

type lifetimes map[string]context.Context

func (l lifetimes) RunContext(vm, run string) context.Context { return l[vm+"/"+run] }

type mockSlot struct {
	id                        os.FileInfo
	counts                    ingress.DropCounters
	ownership, setup, drift   error
	installed, closed, opened bool
}

func (m *mockSlot) identity() os.FileInfo                                { return m.id }
func (m *mockSlot) owner() error                                         { return m.ownership }
func (m *mockSlot) install(context.Context) error                        { m.installed = true; return m.setup }
func (m *mockSlot) verify(context.Context) (ingress.DropCounters, error) { return m.counts, m.drift }
func (m *mockSlot) listen() (net.Listener, error)                        { m.opened = true; return nil, net.ErrClosed }
func (m *mockSlot) dns() (*net.UDPConn, error)                           { m.opened = true; return nil, net.ErrClosed }
func (m *mockSlot) Close() error                                         { m.closed = true; return nil }

func TestExitDuringVerification(t *testing.T) {
	for _, mode := range []string{"owner", "readback", "neighbor", "unconfirmed", "shared"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, stop := context.WithCancel(context.Background())
				defer stop()
				liveA, retireA := context.WithCancel(ctx)
				defer retireA()
				liveB, retireB := context.WithCancel(ctx)
				defer retireB()
				failure := errors.New("slot disappeared")
				a, b := &mockSlot{}, &mockSlot{}
				slot := func(vm string, live context.Context, ep endpoint) binding {
					return binding{runtimeid.Instance{VM: vm, Slot: ingress.Slot{NetNS: vm}}, live, ep}
				}
				n := Network{slots: map[string]binding{"a": slot("a", liveA, a), "b": slot("b", liveB, b)}}
				if mode == "owner" {
					a.ownership = failure
				} else {
					a.drift = failure
				}
				// Advance the fake clock only after the first check has failed.
				switch mode {
				case "owner", "readback":
					time.AfterFunc(time.Millisecond, retireA)
				case "neighbor":
					time.AfterFunc(time.Millisecond, retireB)
				case "shared":
					time.AfterFunc(time.Millisecond, stop)
				}
				start := time.Now()
				err := n.Verify(ctx)
				switch mode {
				case "owner", "readback":
					if err != nil || time.Since(start) != time.Millisecond {
						t.Fatalf("confirmed exit was not isolated: %v", err)
					}
					if _, err := n.lookup(n.slots["a"].instance.Slot); err == nil {
						t.Fatal("retired run reopened")
					}
					if _, err := n.lookup(n.slots["b"].instance.Slot); err != nil {
						t.Fatal("neighbor lost ownership", err)
					}
				case "shared":
					if !errors.Is(err, context.Canceled) || time.Since(start) != time.Millisecond {
						t.Fatalf("shared cancellation ignored: %v", err)
					}
				default:
					if !errors.Is(err, failure) || time.Since(start) != exitNotificationWait {
						t.Fatalf("unconfirmed drift did not fail within the deadline: %v", err)
					}
				}
			})
		})
	}
}

func TestListenerMatches(t *testing.T) {
	s := ingress.Slot{Port: 15001, DNS: "10.0.0.1"}
	for _, tc := range []struct {
		tcp       bool
		local     string
		accepting int
		want      bool
	}{
		{true, "0.0.0.0:15001", 1, true},
		{true, "0.0.0.0:15001", 0, false},
		{true, "0.0.0.0:15002", 1, false},
		{true, "10.0.0.1:15001", 1, false},
		{true, "[::]:15001", 1, false},
		{false, "10.0.0.1:53", 0, true},
		{false, "10.0.0.1:53", 1, false},
		{false, "0.0.0.0:53", 0, false},
		{false, "10.0.0.2:53", 0, false},
		{false, "10.0.0.1:54", 0, false},
	} {
		if listenerMatches(s, tc.tcp, netip.MustParseAddrPort(tc.local), tc.accepting) != tc.want {
			t.Errorf("unexpected socket decision: %+v", tc)
		}
	}
}

func TestManagedIngress(t *testing.T) {
	fail := errors.New("synthetic failure")
	for _, mode := range []string{"alias", "wrong owner", "install", "readback", "drift", "retire"} {
		t.Run(mode, func(t *testing.T) {
			instances := []runtimeid.Instance{}
			endpoints := map[string]*mockSlot{}
			for i, vm := range []string{"a", "b"} {
				id, err := os.Stat(t.TempDir())
				if err != nil {
					t.Fatal(err)
				}
				endpoints[vm] = &mockSlot{id: id}
				instances = append(instances, runtimeid.Instance{VM: vm, Run: "r", PID: i + 1, StartTicks: 10, Runtime: "test", BootID: "11111111-2222-4333-8444-555555555555", Slot: ingress.Slot{NetNS: "ns-" + vm, TAP: "tap0", GuestIP: "10.0.0.2", GuestMAC: "02:00:00:00:01:02", Port: 15001}})
			}
			a, b := endpoints["a"], endpoints["b"]
			live, retire := context.WithCancel(t.Context())
			defer retire()
			switch mode {
			case "alias":
				b.id = a.id
			case "wrong owner":
				b.ownership = fail
			case "install":
				b.setup = fail
			case "readback":
				b.drift = fail
			}
			n, err := prepare(t.Context(), instances, lifetimes{"a/r": live, "b/r": t.Context()}, func(v runtimeid.Instance) (endpoint, error) { return endpoints[v.VM], nil })
			if mode != "drift" && mode != "retire" {
				if err == nil || n != nil || !a.closed || !b.closed {
					t.Fatal("incomplete admission did not release pins")
				}
				if (mode == "alias" || mode == "wrong owner") && (a.installed || b.installed) {
					t.Fatal("mutated network before ownership validation")
				}
				return
			}
			if err != nil || !a.installed || !b.installed {
				t.Fatal("setup", err)
			}
			defer n.Close()
			s := instances[0].Slot
			s.Port++
			if _, err := n.Listen(s); err == nil || a.opened {
				t.Fatal("changed slot accepted")
			}
			if mode == "retire" {
				retire()
				a.ownership = fail
				if err := n.Verify(t.Context()); err != nil {
					t.Fatal(err)
				}
				if _, err := n.ListenDNS(instances[0].Slot); err == nil || a.opened {
					t.Fatal("retired slot reopened")
				}
				_, _ = n.Listen(instances[1].Slot)
				if !b.opened {
					t.Fatal("neighbor retired")
				}
			} else {
				a.drift = fail
				if err := n.Verify(t.Context()); !errors.Is(err, fail) {
					t.Fatal("drift ignored", err)
				}
			}
		})
	}
}
