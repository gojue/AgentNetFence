// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/gojue/agentnetfence/internal/policy"
)

// Sessions serializes admission, request/peer selection and policy changes
// for one run. Network I/O and waiting for a cancellation never hold mu.
type Sessions struct {
	mu       sync.Mutex
	current  *Gateway
	pending  *policy.Policy
	retiring bool
	active   map[*flow]struct{}
}

// A relay never changes into an inspected connection, or vice versa. The
// validated answer set stays with a request until the next authority check.
type flow struct {
	owner            *Sessions
	dst              netip.AddrPort
	relay, dns       bool
	host             string
	target           *policy.RequestTarget
	answers          []netip.Addr
	ctx              context.Context
	cancel           context.CancelFunc
	done             chan struct{}
	started, revoked time.Time
}

// NewSessions creates a per-run registry. Its gateways are immutable.
func NewSessions(g *Gateway) *Sessions {
	return &Sessions{current: g, active: make(map[*flow]struct{})}
}

func (f *flow) allowed(p *policy.Policy) bool {
	if f.relay {
		return p.Route(f.dst) == policy.Relay
	}
	if !f.dns && p.Route(f.dst) == policy.Deny {
		return false
	}
	if f.host == "" || !p.SameDomain(f.owner.current.Policy, f.host) {
		return false
	}
	if f.target != nil && !p.AllowsTarget(f.host, *f.target) {
		return false
	}
	if len(f.answers) > 0 {
		if _, err := p.Select(f.host, f.answers); err != nil {
			return false
		}
	}
	return true
}

// Count reports registered connections, HTTP/2 streams and queued datagrams.
func (s *Sessions) Count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.active)
}

// stillAllowed verifies the existing mode against both sides of a handoff.
// No registry lock may be held across dialing, logging, or a callback.
func (g *Gateway) stillAllowed() bool {
	f := g.flow
	if f == nil {
		return true
	}
	s := f.owner
	s.mu.Lock()
	defer s.mu.Unlock()
	return f.ctx.Err() == nil && f.allowed(s.current.Policy) && (s.pending == nil || f.allowed(s.pending))
}

// Revocation collects completions across the entire snapshot. Restrict every
// affected run before waiting on even one slow endpoint.
type Revocation struct {
	done     []<-chan struct{}
	retained int
}

// Counts reports flows selected for cancellation and retention, respectively.
// A successful Wait is required before reporting a completed cancellation.
func (r *Revocation) Counts() (revoked, retained int) { return len(r.done), r.retained }

// Wait confirms that all retired handlers have returned and closed both ends.
func (r *Revocation) Wait(ctx context.Context) error {
	for _, done := range r.done {
		select {
		case <-done:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return ctx.Err()
}

// Restrict blocks lost grants immediately and reports whether any existing
// flow still needs this worker. New work cannot race onto a retiring slot.
func (s *Sessions) Restrict(next *policy.Policy, r *Revocation) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pending = next
	keep := false
	for f := range s.active {
		if next != nil && f.ctx.Err() == nil && f.allowed(next) {
			r.retained++
			keep = true
			continue
		}
		if f.revoked.IsZero() {
			f.revoked = time.Now()
		}
		f.cancel()
		r.done = append(r.done, f.done)
	}
	s.retiring = !keep
	return keep
}

// Publish enables new grants only after the complete snapshot is staged.
// The node manager is the sole writer and never swaps identities in place.
func (s *Sessions) Publish(g *Gateway) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.current = g
	s.pending = nil
}

func (s *Sessions) begin(parent context.Context, dst netip.AddrPort, dns bool) (*Gateway, *flow) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if parent.Err() != nil || s.retiring {
		return nil, nil
	}
	g := *s.current
	if dns {
		dst = netip.AddrPortFrom(g.DNS, 53)
		g.startTrace(dst, "udp")
	} else {
		g.startTrace(dst, "tcp")
	}
	dns = dns || g.DNS.IsValid() && dst.Addr() == g.DNS && dst.Port() == 53
	f := &flow{owner: s, started: time.Now(), dst: dst, dns: dns, relay: !dns && g.Policy.Route(dst) == policy.Relay, done: make(chan struct{})}
	// No new unclassified traffic is admitted during a handoff.
	if s.pending != nil && !f.allowed(s.pending) {
		return nil, nil
	}
	f.ctx, f.cancel = context.WithCancel(parent)
	g.flow = f
	s.active[f] = struct{}{}
	return &g, f
}

func (f *flow) finish(g *Gateway) {
	f.owner.mu.Lock()
	delete(f.owner.active, f)
	canceled := f.ctx.Err() != nil
	trace := f.owner.current.Trace
	f.owner.mu.Unlock()
	f.cancel()
	defer close(f.done)
	if trace != nil {
		t := g.observation
		t.Closed, t.Lifetime, t.Event = true, time.Since(f.started), "closed"
		if !f.revoked.IsZero() {
			t.Event, t.Drain = "revoked", time.Since(f.revoked)
		} else if canceled {
			t.Event = "canceled"
		}
		trace(t)
	}
}

// Accept registers TCP before dispatch, so a queued task cannot inherit a
// later grant. The caller must run the returned handler exactly once.
func (s *Sessions) Accept(ctx context.Context, c net.Conn, dst netip.AddrPort) func() {
	g, f := s.begin(ctx, dst, false)
	if f == nil {
		return func() { c.Close() }
	}
	return func() {
		defer f.finish(g)
		g.Handle(f.ctx, c, dst)
	}
}

// Query registers a DNS datagram through its response write. Dispatch the
// returned handler once, including when the run has since been canceled.
func (s *Sessions) Query(ctx context.Context, packet []byte, send func([]byte)) func() {
	g, f := s.begin(ctx, netip.AddrPort{}, true)
	if f == nil {
		return func() {}
	}
	return func() {
		defer f.finish(g)
		if f.ctx.Err() != nil {
			return
		}
		if !g.Budget.TryBytes(len(packet)) {
			g.audit("bandwidth_limit", netip.AddrPortFrom(g.DNS, 53))
			return
		}
		if answer := g.DNSAnswer(f.ctx, packet); len(answer) > 0 && f.ctx.Err() == nil {
			if !g.Budget.TryBytes(len(answer)) {
				g.audit("bandwidth_limit", netip.AddrPortFrom(g.DNS, 53))
				return
			}
			send(answer)
		}
	}
}

// authorize takes a fresh view on every HTTP request, SNI and DNS question.
// Admission and revocation use the same lock, including on keep-alive sockets.
func (g *Gateway) authorize(host string) (*Gateway, bool) {
	f := g.flow
	if f == nil {
		return g, g.Policy.AllowsDomain(host)
	}
	s := f.owner
	s.mu.Lock()
	defer s.mu.Unlock()
	view := *s.current
	view.flow = f
	view.observation = g.observation
	if f.ctx.Err() != nil || !s.current.Policy.AllowsDomain(host) ||
		s.pending != nil && !s.pending.SameDomain(s.current.Policy, host) {
		return &view, false
	}
	f.host, f.answers, f.target = host, nil, nil
	return &view, true
}

// Admit and record an exchange under the same lock as Restrict. A stream
// may have passed the host check just before a new API list was staged.
func (g *Gateway) admitAPI(host string, target policy.RequestTarget) bool {
	if !g.Policy.AllowsTarget(host, target) {
		return false
	}
	f := g.flow
	if f == nil {
		return true
	}
	s := f.owner
	s.mu.Lock()
	defer s.mu.Unlock()
	if f.ctx.Err() != nil || f.host != host || !s.current.Policy.AllowsTarget(host, target) ||
		s.pending != nil && !s.pending.AllowsTarget(host, target) {
		return false
	}
	f.target = &target
	return true
}

// A resolver may have started under an older snapshot. Recheck all answers
// under the live and staged boundaries before the first dial or DNS reply.
func (g *Gateway) selectPeer(host string, ips []netip.Addr) (netip.Addr, error) {
	f := g.flow
	if f == nil {
		return g.Policy.Select(host, ips)
	}
	s := f.owner
	s.mu.Lock()
	defer s.mu.Unlock()
	if f.ctx.Err() != nil || host != f.host {
		return netip.Addr{}, errors.New("retired request")
	}
	if s.pending != nil {
		if _, err := s.pending.Select(host, ips); err != nil {
			return netip.Addr{}, err
		}
	}
	ip, err := s.current.Policy.Select(host, ips)
	if err == nil {
		f.answers = ips
	}
	return ip, err
}
