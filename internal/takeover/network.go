// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

// Package takeover gates listeners on a pinned VMM and a verified kernel path.
package takeover

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/gojue/agentnetfence/internal/ingress"
	"github.com/gojue/agentnetfence/internal/runtimeid"
)

// Runs must use the same host-owned inventory that supplied the slots.
type Runs interface {
	RunContext(vm, run string) context.Context
}

type endpoint interface {
	identity() os.FileInfo
	owner() error
	install(context.Context) error
	verify(context.Context) (ingress.DropCounters, error)
	listen() (net.Listener, error)
	dns() (*net.UDPConn, error)
	Close() error
}

type binding struct {
	instance runtimeid.Instance
	live     context.Context
	endpoint
}

// Network owns the namespace descriptors, never the orchestrator's devices.
// Close only after the monitor and all workers have stopped.
type Network struct {
	slots    map[string]binding
	sampleMu sync.Mutex
	samples  map[string]sample
	report   func(DropReport)
}

// Prepare checks the entire inventory before writing to any namespace. Even a
// run without a grant needs ingress protection before the VM can start work.
func Prepare(ctx context.Context, instances []runtimeid.Instance, runs Runs) (*Network, error) {
	return prepare(ctx, instances, runs, pin)
}

func prepare(ctx context.Context, instances []runtimeid.Instance, runs Runs, open func(runtimeid.Instance) (endpoint, error)) (*Network, error) {
	if _, err := runtimeid.New(instances); err != nil {
		return nil, err
	}
	if len(instances) == 0 || runs == nil {
		return nil, errors.New("takeover requires a monitored inventory")
	}
	n := &Network{slots: make(map[string]binding, len(instances))}
	ok := false
	defer func() {
		if !ok {
			n.Close()
		}
	}()
	for _, v := range instances {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		live := runs.RunContext(v.VM, v.Run)
		if live == nil || live.Err() != nil {
			return nil, fmt.Errorf("VM %s has no live owner", v.VM)
		}
		ep, err := open(v)
		if err != nil {
			return nil, fmt.Errorf("pin VM %s: %w", v.VM, err)
		}
		for _, other := range n.slots {
			if os.SameFile(ep.identity(), other.identity()) {
				ep.Close()
				return nil, errors.New("two runs refer to the same namespace")
			}
		}
		n.slots[v.Slot.NetNS] = binding{v, live, ep}
		if err := ep.owner(); err != nil {
			return nil, fmt.Errorf("VM %s ownership: %w", v.VM, err)
		}
	}
	for _, v := range instances {
		b := n.slots[v.Slot.NetNS]
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if b.live.Err() != nil {
			return nil, fmt.Errorf("VM %s retired before takeover", v.VM)
		}
		if err := b.install(b.live); err != nil {
			return nil, fmt.Errorf("VM %s takeover: %w", v.VM, err)
		}
	}
	if err := n.Verify(ctx); err != nil {
		return nil, err
	}
	ok = true
	return n, nil
}

// Verify checks the pinned identities and kernel state even when the policy
// generation has not changed. A pidfd exit already retires just that run.
func (n *Network) Verify(ctx context.Context) error {
	for _, b := range n.slots {
		if err := ctx.Err(); err != nil {
			return err
		}
		if b.live.Err() != nil {
			continue
		}
		err := b.owner()
		if err == nil {
			var counts ingress.DropCounters
			counts, err = b.verify(ctx)
			if err == nil && b.live.Err() == nil && ctx.Err() == nil {
				n.publishDrops(b, counts)
			}
		}
		if err != nil {
			if confirmedExit(ctx, b.live) {
				continue
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return fmt.Errorf("VM %s ingress drift: %w", b.instance.VM, err)
		}
	}
	return ctx.Err()
}

// The kernel can remove /proc entries or the last TAP queue before the pidfd
// watcher runs. Only that run's original lifetime may confirm an exit. A
// shared cancellation or an unconfirmed mismatch remains fatal.
const exitNotificationWait = 50 * time.Millisecond

func confirmedExit(ctx, live context.Context) bool {
	select {
	case <-ctx.Done():
		return false
	case <-live.Done():
		return ctx.Err() == nil
	case <-time.After(exitNotificationWait):
		return false
	}
}

// TCP accepts transparent traffic on the slot's wildcard listener. DNS
// receives datagrams only on the configured IPv4 gateway.
func listenerMatches(s ingress.Slot, tcp bool, local netip.AddrPort, accepting int) bool {
	if !local.Addr().Is4() || local.Port() == 0 {
		return false
	}
	if tcp {
		return accepting == 1 && local.Addr().IsUnspecified() && local.Port() == s.Port
	}
	return accepting == 0 && local.Addr().String() == s.DNS && local.Port() == 53
}

func (n *Network) lookup(s ingress.Slot) (endpoint, error) {
	b, ok := n.slots[s.NetNS]
	if !ok || b.instance.Slot != s || b.live.Err() != nil {
		return nil, errors.New("unowned or changed ingress slot")
	}
	return b.endpoint, nil
}

// Listen opens the transparent listener in the original pinned namespace.
func (n *Network) Listen(s ingress.Slot) (net.Listener, error) {
	e, err := n.lookup(s)
	if err != nil {
		return nil, err
	}
	return e.listen()
}

// ListenDNS binds the configured gateway in the same namespace as TCP.
func (n *Network) ListenDNS(s ingress.Slot) (*net.UDPConn, error) {
	e, err := n.lookup(s)
	if err != nil {
		return nil, err
	}
	return e.dns()
}

// Close releases handles without removing default-deny rules or routes. A
// failed installation is quarantined until the platform tears down the slot.
func (n *Network) Close() error {
	var err error
	for name, b := range n.slots {
		err = errors.Join(err, b.Close())
		delete(n.slots, name)
	}
	return err
}
