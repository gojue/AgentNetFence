// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package runtimeid

import (
	"runtime"
	"testing"

	"github.com/gojue/agentnetfence/internal/ingress"
)

func exampleProcess() Instance {
	return Instance{
		VM: "vm-a", Run: "run-1", Runtime: "firecracker", PID: 203, StartTicks: 17,
		BootID: "90fa185c-4b8f-4234-a787-70b32cf71602", Socket: "/run/vm-a/api.sock",
		Slot: ingress.Slot{NetNS: "vm-a", TAP: "tap0", GuestIP: "10.0.0.2",
			GuestMAC: "02:00:00:00:00:02", Port: 15001},
	}
}

func TestResolveIsolatedInstances(t *testing.T) {
	a := exampleProcess()
	a.Environment = "prod-west"
	b := a
	// The guest addresses and TAP names are deliberately identical.
	b.VM, b.Runtime, b.PID, b.Slot.NetNS, b.Socket = "vm-b", "other-vmm", 204, "vm-b", ""
	inventory := []Instance{a, b}
	r, err := New(inventory)
	if err != nil {
		t.Fatal(err)
	}
	inventory[0] = b
	var resolver Resolver = r
	for _, want := range []Instance{a, b} {
		if got, ok := resolver.Lookup(want.VM, want.Run); !ok || got != want {
			t.Fatalf("lookup %s = %+v, %t", want.VM, got, ok)
		}
	}
	for _, ids := range [][2]string{{"vm-a", "old-run"}, {"vm-c", "run-1"}} {
		if got, ok := resolver.Lookup(ids[0], ids[1]); ok || got != (Instance{}) {
			t.Fatalf("unregistered pair %q returned %+v", ids, got)
		}
	}
	if ch, err := r.Watch(t.Context(), nil); ch != nil || err == nil {
		t.Fatal("accepted missing process exit handler")
	}
	if runtime.GOOS != "linux" {
		if ch, err := r.Watch(t.Context(), func(string, string) {}); ch != nil || err == nil {
			t.Fatal("process binding without Linux pidfds must fail closed")
		}
	}
}

func TestInventoryValidation(t *testing.T) {
	if _, err := New(nil); err == nil {
		t.Fatal("accepted missing inventory")
	}
	if _, err := New([]Instance{}); err != nil {
		t.Fatal(err)
	}
	a := exampleProcess()
	for name, mutate := range map[string]func(*Instance){
		"same VM":         func(i *Instance) { i.VM = a.VM },
		"same PID":        func(i *Instance) { i.PID = a.PID },
		"same namespace":  func(i *Instance) { i.Slot.NetNS = a.Slot.NetNS },
		"same socket":     func(i *Instance) { i.Socket = a.Socket },
		"bad slot":        func(i *Instance) { i.Slot.TAP = "lo" },
		"bad socket":      func(i *Instance) { i.Socket = "/run/../vm-b.sock" },
		"missing run":     func(i *Instance) { i.Run = "" },
		"bad runtime":     func(i *Instance) { i.Runtime = "bad name" },
		"bad environment": func(i *Instance) { i.Environment = "../prod" },
		"another boot":    func(i *Instance) { i.BootID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee" },
		"bad boot":        func(i *Instance) { i.BootID = "old" },
		"missing ticks":   func(i *Instance) { i.StartTicks = 0 },
		"invalid PID":     func(i *Instance) { i.PID = -1 },
	} {
		t.Run(name, func(t *testing.T) {
			b := a
			b.VM, b.Run, b.PID, b.Slot.NetNS, b.Socket = "vm-b", "run-2", 204, "vm-b", ""
			mutate(&b)
			if _, err := New([]Instance{a, b}); err == nil {
				t.Fatal("accepted conflicting or incomplete inventory")
			}
		})
	}
}
