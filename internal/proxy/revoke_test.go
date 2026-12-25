// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gojue/agentnetfence/internal/policy"
)

func sessionPolicy(t *testing.T, rules policy.Rules) *policy.Policy {
	t.Helper()
	p, err := policy.Compile(rules, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func restrict(t *testing.T, s *Sessions, p *policy.Policy) bool {
	t.Helper()
	var revoked Revocation
	keep := s.Restrict(p, &revoked)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if err := revoked.Wait(ctx); err != nil {
		t.Fatal(err)
	}
	return keep
}

func sessionClient(t *testing.T, s *Sessions, dst netip.AddrPort) net.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	client, server := net.Pipe()
	end, _ := ctx.Deadline()
	_ = client.SetDeadline(end)
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.Accept(ctx, server, dst)()
	}()
	t.Cleanup(func() {
		cancel()
		client.Close()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Error("session failed to drain")
		}
	})
	return client
}

func expectSessionEOF(t *testing.T, c net.Conn) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(time.Second))
	if n, err := c.Read(make([]byte, 1)); n != 0 || err != io.EOF {
		t.Fatalf("revocation failed: read %d bytes, err=%v", n, err)
	}
}

// T06 uses the very same pipes before and after the update. A replacement
// connection to a still-allowed target cannot count as continuity.
func TestSessionsSelectiveRevoke(t *testing.T) {
	broad := policy.TCPRule{CIDR: "10.30.1.0/24", Port: 443}
	narrow := policy.TCPRule{CIDR: "10.30.1.6", Port: 443}
	rules := policy.Rules{TCP: []policy.TCPRule{broad, narrow}, Domains: []string{tlsTestHost}}
	origins := make(chan net.Conn, 1)
	var calls atomic.Int32
	g := &Gateway{Policy: sessionPolicy(t, rules), dial: func(ctx context.Context, network, address string) (net.Conn, error) {
		calls.Add(1)
		up, svc := net.Pipe()
		_ = svc.SetDeadline(time.Now().Add(8 * time.Second))
		select {
		case origins <- svc:
			return simulatedPeer{up, netip.MustParseAddrPort(address)}, nil
		case <-ctx.Done():
			up.Close()
			svc.Close()
			return nil, ctx.Err()
		}
	}}
	a, b := NewSessions(g), NewSessions(g)
	type pair struct{ guest, origin net.Conn }
	probe := func(p pair) {
		t.Helper()
		for _, direction := range [][2]net.Conn{{p.guest, p.origin}, {p.origin, p.guest}} {
			if _, err := direction[0].Write([]byte{42}); err != nil {
				t.Fatal(err)
			}
			var buf [1]byte
			if _, err := io.ReadFull(direction[1], buf[:]); err != nil || buf[0] != 42 {
				t.Fatalf("relay failed: %v", err)
			}
		}
	}
	open := func(s *Sessions, dst string, count int) []pair {
		t.Helper()
		var list []pair
		for range count {
			c := sessionClient(t, s, netip.MustParseAddrPort(dst))
			select {
			case svc := <-origins:
				t.Cleanup(func() { svc.Close() })
				p := pair{c, svc}
				probe(p)
				list = append(list, p)
			case <-time.After(2 * time.Second):
				t.Fatal("missing upstream")
			}
		}
		return list
	}
	revoked := open(a, "10.30.1.5:443", 8)
	kept := open(a, "10.30.1.6:443", 6)
	neighbor := open(b, "10.30.1.5:443", 12)
	rules.TCP = []policy.TCPRule{narrow}
	next := *g
	next.Policy = sessionPolicy(t, rules)
	if !restrict(t, a, next.Policy) {
		t.Fatal("lost connections still covered by the narrower grant")
	}
	for _, p := range revoked {
		// The new 443 route permits domain inspection only. A raw relay
		// cannot acquire that permission in the middle of a byte stream.
		expectSessionEOF(t, p.guest)
		expectSessionEOF(t, p.origin)
	}
	// While the replacement snapshot is staged, neither a new connection
	// nor an existing relay may keep using the removed grant.
	expectSessionEOF(t, sessionClient(t, a, netip.MustParseAddrPort("10.30.1.5:443")))
	probe(kept[0])
	a.Publish(&next)
	for _, p := range append(kept, neighbor...) {
		probe(p)
	}
	if calls.Load() != 26 {
		t.Fatalf("unexpected dials: %d", calls.Load())
	}
}

func sessionRequest(t *testing.T, c net.Conn, r *bufio.Reader, host string, code int) {
	t.Helper()
	if _, err := fmt.Fprintf(c, "GET /info?q=1 HTTP/1.1\r\nHost: %s\r\n\r\n", host); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(r, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != code || (code == 200 && string(body) != "ok") {
		t.Fatalf("host %s: status=%d body=%q err=%v", host, resp.StatusCode, body, err)
	}
}

func TestSessionsHTTPRecheck(t *testing.T) {
	testSessionsHTTPRecheck(t, []string{tlsTestHost, "other.example.test"}, false)
}

func TestSessionsHTTPWildcardRecheck(t *testing.T) {
	testSessionsHTTPRecheck(t, []string{"*.example.test"}, false)
}

func TestAPISessionRevocation(t *testing.T) {
	testSessionsHTTPRecheck(t, []string{tlsTestHost, "other.example.test"}, true)
}

func testSessionsHTTPRecheck(t *testing.T, domains []string, restrictAPI bool) {
	const other = "other.example.test"
	dst := netip.MustParseAddrPort("93.184.216.10:80")
	originIP := netip.MustParseAddr("93.184.216.34")
	rules := policy.Rules{Domains: domains}
	var calls atomic.Int32
	g := &Gateway{Policy: sessionPolicy(t, rules),
		lookup: func(context.Context, string, string) ([]netip.Addr, error) { return []netip.Addr{originIP}, nil },
		dial: func(_ context.Context, network, address string) (net.Conn, error) {
			calls.Add(1)
			up, svc := net.Pipe()
			go func() {
				defer svc.Close()
				_ = svc.SetDeadline(time.Now().Add(4 * time.Second))
				req, err := http.ReadRequest(bufio.NewReader(svc))
				if err == nil {
					req.Body.Close()
					io.WriteString(svc, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
				}
			}()
			return simulatedPeer{up, netip.MustParseAddrPort(address)}, nil
		},
	}
	s := NewSessions(g)
	for _, host := range []string{"example.test", "*.example.test"} {
		denied := sessionClient(t, s, dst)
		sessionRequest(t, denied, bufio.NewReader(denied), host, 403)
	}
	client := sessionClient(t, s, dst)
	reader := bufio.NewReader(client)
	sessionRequest(t, client, reader, tlsTestHost, 200)
	revoked := sessionClient(t, s, dst)
	sessionRequest(t, revoked, bufio.NewReader(revoked), other, 200)
	if restrictAPI {
		// Both sites acquire new limits. The first request is still allowed.
		rules.API = []policy.APISite{
			{Host: tlsTestHost, Allow: []policy.APIRule{{Method: "GET", Path: "/info"}}},
			{Host: other, Allow: []policy.APIRule{{Method: "POST", Path: "/info"}}},
		}
	} else {
		// New connections can relay directly, but this existing HTTP session
		// must still check every request against the new domain permissions.
		rules.Domains = []string{tlsTestHost}
		rules.TCP = []policy.TCPRule{{CIDR: dst.Addr().String(), Port: dst.Port()}}
	}
	next := *g
	next.Policy = sessionPolicy(t, rules)
	if !restrict(t, s, next.Policy) {
		t.Fatal("retained host lost its HTTP connection")
	}
	s.Publish(&next)
	expectSessionEOF(t, revoked)
	sessionRequest(t, client, reader, tlsTestHost, 200)
	sessionRequest(t, client, reader, other, 403)
	if calls.Load() != 3 {
		t.Fatalf("unexpected dials: %d", calls.Load())
	}
}

func TestSessionsTLSRevoke(t *testing.T) {
	dst := netip.MustParseAddrPort("93.184.216.10:443")
	guestCert, guestRoots := tlsTestPair(t, tlsTestHost)
	originCert, originRoots := tlsTestPair(t, tlsTestHost)
	recorder := &tlsTestRecorder{cert: guestCert}
	rules := policy.Rules{Domains: []string{tlsTestHost}}
	receipts := make(chan error, 2)
	g := &Gateway{Policy: sessionPolicy(t, rules), Signer: recorder, Hooks: recorder, roots: originRoots,
		lookup: func(context.Context, string, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
		},
		dial: func(_ context.Context, network, address string) (net.Conn, error) {
			up, svc := net.Pipe()
			_ = svc.SetDeadline(time.Now().Add(4 * time.Second))
			go func() { receipts <- tlsTestOrigin(t.Context(), svc, originCert) }()
			return tlsTestPeer{up, netip.MustParseAddrPort(address), bufio.NewReaderSize(up, 32<<10)}, nil
		},
	}
	s := NewSessions(g)
	raw := sessionClient(t, s, dst)
	client := tls.Client(raw, &tls.Config{RootCAs: guestRoots, ServerName: tlsTestHost, NextProtos: []string{"http/1.1"}})
	reader := bufio.NewReader(client)
	request := func() {
		t.Helper()
		sessionRequest(t, client, reader, tlsTestHost, 200)
		if err := <-receipts; err != nil {
			t.Fatal(err)
		}
	}
	request()
	rules.TCP = []policy.TCPRule{{CIDR: dst.Addr().String(), Port: dst.Port()}}
	next := *g
	next.Policy = sessionPolicy(t, rules)
	if !restrict(t, s, next.Policy) {
		t.Fatal("adding TCP permission disrupted TLS inspection")
	}
	s.Publish(&next)
	request()
	if recorder.signed.Load() != 1 || recorder.injected.Load() != 2 {
		t.Fatal("expected one guest handshake and two inspected requests")
	}
	rules.Domains = nil
	if restrict(t, s, sessionPolicy(t, rules)) {
		t.Fatal("lost SNI authorization but kept TLS session")
	}
	expectSessionEOF(t, raw)
}

// A single out-of-bounds DNS candidate invalidates the entire answer, even
// if the first IPv4 address is still eligible and was the one actually dialed.
func TestSessionsHTTPRevokesMixedAnswerInFlight(t *testing.T) {
	dst := netip.MustParseAddrPort("93.184.216.10:80")
	selected := netip.MustParseAddrPort("93.184.216.34:80")
	other := netip.MustParseAddr("93.184.216.35")
	rules := policy.Rules{Domains: []string{tlsTestHost}}
	up, origin := net.Pipe()
	defer origin.Close()
	_ = origin.SetDeadline(time.Now().Add(4 * time.Second))
	g := &Gateway{
		Policy: sessionPolicy(t, rules),
		lookup: func(context.Context, string, string) ([]netip.Addr, error) {
			return []netip.Addr{selected.Addr(), other}, nil
		},
		dial: func(_ context.Context, network, address string) (net.Conn, error) {
			if address != selected.String() {
				return nil, fmt.Errorf("unexpected target %q", address)
			}
			return simulatedPeer{up, selected}, nil
		},
	}
	s := NewSessions(g)
	guest := sessionClient(t, s, dst)
	if _, err := fmt.Fprintf(guest, "GET / HTTP/1.1\r\nHost: %s\r\n\r\n", tlsTestHost); err != nil {
		t.Fatal(err)
	}
	req, err := http.ReadRequest(bufio.NewReader(origin))
	if err != nil {
		t.Fatal(err)
	}
	req.Body.Close()
	if req.Host != tlsTestHost {
		t.Fatalf("unexpected authority %s", req.Host)
	}
	// Hold the response until the policy changes. The client did not close
	// its end and the origin has not been asked to end the exchange.
	next, err := policy.Compile(rules, []string{other.String()}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if restrict(t, s, next) {
		t.Fatal("in-flight request retained a prohibited DNS answer")
	}
	expectSessionEOF(t, origin)
	expectSessionEOF(t, guest)
}
