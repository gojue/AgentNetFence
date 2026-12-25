// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gojue/agentnetfence/internal/policy"
	dns "golang.org/x/net/dns/dnsmessage"
)

func TestCancelPendingAuthorization(t *testing.T) {
	for _, kind := range []string{"dial", "dns"} {
		t.Run(kind, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			started := make(chan struct{})
			finished := make(chan struct{})
			var writes atomic.Int32
			const name = "hold.example"
			target := netip.MustParseAddrPort("10.30.1.8:443")
			g := &Gateway{Policy: sessionPolicy(t, policy.Rules{Domains: []string{name}, TCP: []policy.TCPRule{{CIDR: "10.30.1.8", Port: 443}}}),
				dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
					close(started)
					<-ctx.Done()
					close(finished)
					return nil, ctx.Err()
				},
				lookup: func(ctx context.Context, _, _ string) ([]netip.Addr, error) {
					close(started)
					<-ctx.Done()
					close(finished)
					// A late successful response must not escape.
					return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
				}}
			s := NewSessions(g)
			if kind == "dial" {
				c, other := net.Pipe()
				defer c.Close()
				go s.Accept(ctx, other, target)()
			} else {
				query := dnsQuery(t, name+".", dns.TypeA, dns.ClassINET)
				go s.Query(ctx, query, func([]byte) { writes.Add(1) })()
			}
			select {
			case <-started:
			case <-ctx.Done():
				t.Fatal("work did not start")
			}
			if restrict(t, s, sessionPolicy(t, policy.Rules{})) {
				t.Fatal("kept withdrawn grant")
			}
			select {
			case <-finished:
			default:
				t.Fatal("acknowledged before cancellation")
			}
			if ctx.Err() != nil || writes.Load() != 0 {
				t.Fatal("late completion or response")
			}
		})
	}
}

// A queued task registered under the old version must not turn into a
// direct relay just because a new snapshot adds TCP permission on 443.
func TestQueuedFlowRevokedBeforeDispatch(t *testing.T) {
	dst := netip.MustParseAddrPort("93.184.216.34:443")
	s := NewSessions(&Gateway{Policy: sessionPolicy(t, policy.Rules{Domains: []string{"hello.example"}})})
	guest, server := net.Pipe()
	defer guest.Close()
	handle := s.Accept(t.Context(), server, dst)
	next := sessionPolicy(t, policy.Rules{TCP: []policy.TCPRule{{CIDR: dst.Addr().String(), Port: 443}}})
	var revoked Revocation
	if s.Restrict(next, &revoked) {
		t.Fatal("kept unknown identity")
	}
	expired, stop := context.WithCancel(t.Context())
	stop()
	if revoked.Wait(expired) == nil || len(revoked.done) != 1 {
		t.Fatal("queued connection not tracked")
	}
	handle()
	if err := revoked.Wait(t.Context()); err != nil {
		t.Fatal(err)
	}
	expectSessionEOF(t, guest)
}

func TestRevocationDoesNotAdmitLateRelay(t *testing.T) {
	dst := netip.MustParseAddrPort("10.40.1.2:6379")
	grant := sessionPolicy(t, policy.Rules{TCP: []policy.TCPRule{{CIDR: dst.Addr().String(), Port: dst.Port()}}})
	s := NewSessions(&Gateway{Policy: grant, dial: func(context.Context, string, string) (net.Conn, error) {
		t.Fatal("retiring listener admitted a new connection")
		return nil, net.ErrClosed
	}})
	var revoked Revocation
	if s.Restrict(grant, &revoked) {
		t.Fatal("no existing session to retain")
	}
	guest, server := net.Pipe()
	defer guest.Close()
	s.Accept(t.Context(), server, dst)()
	expectSessionEOF(t, guest)
}
