// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package runtimeid

import (
	"errors"
	"os"
	"slices"
	"sync"
)

// A multiqueue VMM can hold several descriptors for one interface. Every
// queue must be attached to that same TAP in the pinned network namespace.
type tapQueue struct {
	fd        int
	name      string
	attached  bool
	namespace os.FileInfo
}

// Require two consistent observations. The orchestrator still has to exclude
// hotplug, handoff and other owners for the duration of the binding: procfs
// does not provide an atomic snapshot of another process's descriptor table.
func checkTAPs(want string, namespace os.FileInfo, observe func() ([]tapQueue, error)) error {
	var previous []tapQueue
	for range 2 {
		queues, err := observe()
		if err != nil {
			return err
		}
		if len(queues) == 0 {
			return errors.New("VMM has no TAP")
		}
		for _, q := range queues {
			if !q.attached || q.name != want || !os.SameFile(namespace, q.namespace) {
				return errors.New("VMM has an unbound or unexpected TUN/TAP")
			}
		}
		if previous != nil && !slices.EqualFunc(previous, queues, func(a, b tapQueue) bool { return a.fd == b.fd }) {
			return errors.New("VMM TAP descriptors changed during verification")
		}
		previous = queues
	}
	return nil
}

// OwnerPin remembers the first verified process, namespace and TAP queue set
// for one run. There is no in-place handoff. A new run needs a fresh pin.
type OwnerPin struct {
	mu        sync.Mutex
	owner     Instance
	namespace os.FileInfo
	fds       []int
}

// The TAP must be checked twice in this inspection before comparing it
// against the registration time baseline. File numbers alone never prove
// ownership. Do not hold duplicated queues, which could outlive the VMM.
func (p *OwnerPin) confirm(v Instance, ns os.FileInfo, queues []tapQueue) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(queues) == 0 || ns == nil {
		return errors.New("missing TAP ownership observation")
	}
	if p.namespace == nil {
		p.owner = v
		p.namespace = ns
		for _, q := range queues {
			p.fds = append(p.fds, q.fd)
		}
		return nil
	}
	if v != p.owner || !os.SameFile(p.namespace, ns) || !slices.EqualFunc(p.fds, queues, func(fd int, q tapQueue) bool { return fd == q.fd }) {
		return errors.New("registered VMM, namespace or TAP queue set changed")
	}
	return nil
}
