// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"net/netip"
	"sync/atomic"

	"github.com/gojue/agentnetfence/internal/logging"
	"github.com/gojue/agentnetfence/internal/policy"
)

var connections, requests atomic.Uint64

func (g *Gateway) startTrace(dst netip.AddrPort, transport string) {
	if g.Trace == nil {
		return
	}
	basis := "default_deny"
	if transport == "udp" || g.DNS.IsValid() && dst.Addr() == g.DNS && dst.Port() == 53 {
		basis = "controlled_dns"
	} else {
		switch g.Policy.Route(dst) {
		case policy.Relay:
			basis = "raw_tcp"
		case policy.HTTP:
			basis = "exact_http"
		case policy.HTTPS:
			basis = "exact_https"
		}
	}
	g.observation = logging.Traffic{
		Connection: connections.Add(1), Original: dst, Transport: transport, Basis: basis,
		Dial: "none", Response: "none",
	}
	if g.Exit != nil {
		g.observation.Exit = g.Exit.Name
	}
}

// Each HTTP or DNS message has a private gateway view and request ID. No
// previous request's peer or response may leak into an early rejection.
func (g *Gateway) requestTrace(dst netip.AddrPort, transport string) *Gateway {
	if g.Trace == nil {
		return g
	}
	view := *g
	if view.observation.Connection == 0 {
		view.startTrace(dst, transport)
	}
	// Malformed or over-budget requests can fail before authorize updates
	// the gateway view. Attribute those attempts to the current version.
	if f := view.flow; f != nil {
		f.owner.mu.Lock()
		view.Trace = f.owner.current.Trace
		f.owner.mu.Unlock()
	}
	view.observation.Request = requests.Add(1)
	return &view
}

// detail refines the next decision on a private request view. With tracing
// disabled the caller can be a shared Gateway and must stay immutable.
func (g *Gateway) detail(key string) {
	if g.Trace != nil {
		g.observation.Detail = key
	}
}

func (g *Gateway) audit(event string, dst netip.AddrPort) {
	if g.Trace != nil {
		t := g.observation
		t.Event = event
		g.Trace(t)
	} else if g.Audit != nil {
		g.Audit(event, dst)
	}
}

func (g *Gateway) reply(event, source string, status int) {
	if g.Trace == nil {
		return
	}
	t := g.observation
	t.Event, t.Response, t.Status = event, source, status
	g.Trace(t)
}
