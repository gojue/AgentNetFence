// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

// Package runtimeid joins a remote policy's VM and run IDs to a host-owned
// process and ingress slot. It never accepts host resources from the guest.
package runtimeid

import (
	"context"
	"errors"
	"fmt"
	"math"
	"path"
	"regexp"
	"strings"

	"github.com/gojue/agentnetfence/internal/ingress"
)

// Instance is produced by a trusted local orchestrator at VMM launch. It must
// keep the VMM, TAP, namespace and optional control socket exclusively associated
// until the previous run has drained. Socket is correlation metadata only.
type Instance struct {
	VM          string       `json:"vm"`
	Run         string       `json:"run"`
	Tenant      string       `json:"tenant,omitempty"`
	Template    string       `json:"template,omitempty"`
	OnlineOnly  bool         `json:"online_only,omitempty"`
	Environment string       `json:"environment,omitempty"`
	Runtime     string       `json:"runtime"`
	PID         int          `json:"pid"`
	StartTicks  uint64       `json:"start_ticks"` // Field 22 of /proc/<pid>/stat.
	BootID      string       `json:"boot_id"`     // /proc/sys/kernel/random/boot_id.
	Socket      string       `json:"socket,omitempty"`
	Slot        ingress.Slot `json:"slot"`
}

// Resolver lets different VMM adapters expose a common local inventory.
// A lookup must match both identifiers, including after a VM restart.
type Resolver interface {
	Lookup(vm, run string) (Instance, bool)
}

// Registry is an immutable snapshot with at most one live run per VM.
type Registry struct {
	byVM map[string]Instance
}

var (
	identifier = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)
	bootID     = regexp.MustCompile(`^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$`)
)

// New validates an inventory without touching the host. Watch must also
// succeed before any traffic is admitted. An explicit empty list grants none.
func New(instances []Instance) (*Registry, error) {
	if instances == nil {
		return nil, errors.New("missing runtime inventory")
	}
	r := &Registry{byVM: make(map[string]Instance, len(instances))}
	pids := map[int]bool{}
	slots := map[string]bool{}
	sockets := map[string]bool{}
	for i, v := range instances {
		if !identifier.MatchString(v.VM) || !identifier.MatchString(v.Run) || !identifier.MatchString(v.Runtime) {
			return nil, fmt.Errorf("instance %d: invalid VM, run or runtime", i)
		}
		if v.Environment != "" && !identifier.MatchString(v.Environment) {
			return nil, fmt.Errorf("instance %d: invalid environment", i)
		}
		if v.Tenant != "" && !identifier.MatchString(v.Tenant) ||
			v.Template != "" && (v.Tenant == "" || !identifier.MatchString(v.Template)) {
			return nil, fmt.Errorf("instance %d: invalid tenant or template", i)
		}
		if v.BootID != instances[0].BootID {
			return nil, fmt.Errorf("instance %d: another host boot in local inventory", i)
		}
		if v.PID <= 0 || v.PID > math.MaxInt32 || v.StartTicks == 0 || !bootID.MatchString(v.BootID) {
			return nil, fmt.Errorf("instance %d: invalid process identity", i)
		}
		if err := v.Slot.Validate(); err != nil {
			return nil, fmt.Errorf("instance %d: %w", i, err)
		}
		if _, exists := r.byVM[v.VM]; exists || pids[v.PID] || slots[v.Slot.NetNS] {
			return nil, fmt.Errorf("instance %d: VM, PID and netns must each be unique", i)
		}
		if v.Socket != "" {
			if !path.IsAbs(v.Socket) || path.Clean(v.Socket) != v.Socket || v.Socket == "/" ||
				strings.IndexByte(v.Socket, 0) >= 0 || sockets[v.Socket] {
				return nil, fmt.Errorf("instance %d: invalid or duplicate socket", i)
			}
			sockets[v.Socket] = true
		}
		pids[v.PID], slots[v.Slot.NetNS] = true, true
		r.byVM[v.VM] = v
	}
	return r, nil
}

// Lookup returns a copy of the local binding, never one belonging to another run.
func (r *Registry) Lookup(vm, run string) (Instance, bool) {
	if r == nil {
		return Instance{}, false
	}
	v, ok := r.byVM[vm]
	if !ok || v.Run != run {
		return Instance{}, false
	}
	return v, true
}

// Watch verifies and pins all VMM processes before returning. After startup,
// onExit must promptly retire the named run, including future grants for it.
// Lookup remains a snapshot. Only a monitoring failure invalidates the whole
// inventory. Cancel ctx to release the watch and close the error channel.
func (r *Registry) Watch(ctx context.Context, onExit func(vm, run string)) (<-chan error, error) {
	if r == nil || r.byVM == nil {
		return nil, errors.New("uninitialized runtime registry")
	}
	if onExit == nil {
		return nil, errors.New("missing process exit handler")
	}
	return r.watch(ctx, onExit)
}
