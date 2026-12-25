// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package source

import (
	"net/netip"
	"testing"
	"time"

	"github.com/gojue/agentnetfence/internal/ingress"
	"github.com/gojue/agentnetfence/internal/policy"
	"github.com/gojue/agentnetfence/internal/runtimeid"
	"github.com/gojue/agentnetfence/internal/strictjson"
)

// Identical guest addresses do not imply identical ownership or grants.
func TestResolveProcessScopedSnapshot(t *testing.T) {
	const boot = "9562cb1d-902f-412b-a3c5-5368326ef9b7"
	instance := func(vm, kind string, pid int) runtimeid.Instance {
		return runtimeid.Instance{VM: vm, Run: "run-" + vm, Tenant: "team", Runtime: kind, BootID: boot, PID: pid, StartTicks: 10,
			Slot: ingress.Slot{NetNS: "slot-" + vm, TAP: "tap0", GuestIP: "10.20.0.2", GuestMAC: "02:00:00:00:01:02", Port: 15001}}
	}
	registry, err := runtimeid.New([]runtimeid.Instance{instance("a", "firecracker", 1), instance("b", "other", 2)})
	if err != nil {
		t.Fatal(err)
	}
	host := Bootstrap{Node: "n", MinGeneration: 4, Deny: []string{"10.8.0.0/16"}}
	now := time.Now()
	active := func(vm string, ttl time.Duration) Assignment {
		return Assignment{
			Placement: Placement{Sandbox: vm, Tenant: "team", Epoch: 1, Operation: "create-" + vm},
			Run:       "run-" + vm, State: "active", Policy: new("lab-" + vm), Version: new(uint64(1)),
			Expires: now.Add(ttl), Rules: &policy.Rules{TCP: []policy.TCPRule{}, Domains: []string{}, InternalDomains: []string{}},
		}
	}
	snapshot := func() Current {
		a, b := active("a", MaxLease), active("b", time.Second)
		a.Rules.TCP = []policy.TCPRule{{CIDR: "10.0.0.0/8", Port: 6379}}
		return Current{Node: "n", Generation: 4, Bindings: []Assignment{a, b}, Deny: []string{"10.9.0.0/16"}}
	}
	base := snapshot()
	cfg, err := host.resolve(base, registry, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, vm := range []string{"a", "b"} {
		binding, p, err := cfg.Find(vm)
		if err != nil || binding.Slot.NetNS != "slot-"+vm || vm == "a" && binding.PolicyID != "lab-a" {
			t.Fatal("wrong slot", err)
		}
		for _, ip := range []string{"10.7.0.1", "10.8.0.1", "10.9.0.1"} {
			action := p.Route(netip.MustParseAddrPort(ip + ":6379"))
			if (action == policy.Relay) != (vm == "a" && ip == "10.7.0.1") {
				t.Fatalf("%s %s got %s", vm, ip, action)
			}
		}
	}
	for name, change := range map[string]func(*Current){
		"invalid audit ID": func(s *Current) { s.Bindings[0].Policy = new("bad/id") },
		"no signer":        func(s *Current) { s.Bindings[0].Rules.Domains = []string{"api.example"} },
		"wrong node":       func(s *Current) { s.Node = "other" },
		"rollback":         func(s *Current) { s.Generation-- },
		"no deny":          func(s *Current) { s.Deny = nil },
		"missing bindings": func(s *Current) { s.Bindings = nil },
		"duplicate VM":     func(s *Current) { s.Bindings[1] = s.Bindings[0] },
		"changed tenant":   func(s *Current) { s.Bindings[1].Tenant = "other" },
		"changed run":      func(s *Current) { s.Bindings[1].Run = "r2" },
		"expired":          func(s *Current) { s.Bindings[0].Expires = now },
		"no deadline":      func(s *Current) { s.Bindings[0].Expires = time.Time{} },
		"unbounded":        func(s *Current) { s.Bindings[0].Expires = now.Add(MaxLease + 1) },
		"invalid CIDR":     func(s *Current) { s.Deny = []string{"invalid"} },
	} {
		s := snapshot()
		change(&s)
		if _, err := host.resolve(s, registry, now); err == nil {
			t.Errorf("accepted %s", name)
		}
	}
	base.Bindings = []Assignment{}
	if cfg, err := host.resolve(base, registry, now); err != nil || len(cfg.Bindings) != 0 {
		t.Fatal("explicit withdrawal failed", err)
	}
}

func TestRemoteCannotAssignHostResources(t *testing.T) {
	for _, data := range []string{
		`{"bindings":[{"slot":{"netns":"other"}}]}`,
		`{"bindings":[{"pid":123}]}`,
		`{"bindings":[{"tenant":"other"}]}`,
		`{"bindings":[{"template":"other"}]}`,
		`{"tenants":[]}`,
		`{"limits":{"run":{"tcp":1000}}}`,
		`{"ca":{"key":"forbidden"}}`,
		`{"bindings":[],"bindings":[]}`,
		`{"bindings":null}`,
		`{"internal":[]}`,
		`{"bindings":[]}{}`,
	} {
		var s Current
		if strictjson.Decode([]byte(data), &s) == nil {
			t.Errorf("accepted %s", data)
		}
	}
}
