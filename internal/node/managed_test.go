// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package node

import (
	"context"
	"errors"
	"net"
	"testing"

	"github.com/gojue/agentnetfence/internal/ingress"
)

type stagedNetwork struct{ listener *stagedListener }

func (n *stagedNetwork) Listen(ingress.Slot) (net.Listener, error)    { return n.listener, nil }
func (n *stagedNetwork) ListenDNS(ingress.Slot) (*net.UDPConn, error) { panic("unexpected DNS bind") }
func (n *stagedNetwork) Verify(context.Context) error                 { return errors.New("post-bind drift") }

type registeredRuns struct{ testLifetimes }

func (registeredRuns) CheckBindings(Config) error { return nil }

func TestManagedReadbackBeforeActivation(t *testing.T) {
	l := &stagedListener{&fakeListener{accept: make(chan net.Conn), done: make(chan struct{})}, make(chan struct{})}
	n := &stagedNetwork{l}
	m := NewManaged(registeredRuns{testLifetimes{{"a", "run-1"}: t.Context()}}, n)
	defer m.Close()
	cfg := testConfig()
	cfg.Bindings = cfg.Bindings[:1]
	if err := m.Apply(t.Context(), cfg, nil); err == nil || m.Active() != 0 {
		t.Fatal("accepted failed readback")
	}
	select {
	case <-l.done:
	default:
		t.Fatal("socket leaked")
	}
	select {
	case <-l.accepted:
		t.Fatal("unverified listener served requests")
	default:
	}
}
