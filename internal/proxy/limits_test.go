// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gojue/agentnetfence/internal/budget"
	"github.com/gojue/agentnetfence/internal/policy"
	dns "golang.org/x/net/dns/dnsmessage"
)

func TestHandshakeInputAndTimeout(t *testing.T) {
	for _, name := range []string{"bytes", "timeout"} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				cfg := budget.Config{HandshakeMS: 50, Run: budget.Limits{TLS: 1}}
				if name == "bytes" {
					cfg.HandshakeBytes = 5
				}
				rec := &tlsTestRecorder{}
				events := make(chan string, 1)
				g := &Gateway{Policy: sessionPolicy(t, policy.Rules{Domains: []string{tlsTestHost}}),
					Signer: rec, Budget: budget.New(cfg).For("group", "vm", "run"),
					Audit: func(event string, _ netip.AddrPort) { events <- event }}
				start := time.Now()
				client, _ := exercise(t, g, "93.184.216.34:443")
				// A valid record header, with the rest of the message withheld.
				if _, err := client.Write([]byte{22, 3, 1, 0, 128}); err != nil {
					t.Fatal(err)
				}
				expectSessionEOF(t, client)
				want := time.Duration(0)
				if name == "timeout" {
					want = 50 * time.Millisecond
				}
				if time.Since(start) != want || <-events != "tls_limit" || rec.signed.Load() != 0 {
					t.Fatalf("unexpected handshake denial after %v", time.Since(start))
				}
				release, _, ok := g.Budget.TryTLS()
				if !ok {
					t.Fatal("failed handshake retained its reservation")
				}
				release()
			})
		})
	}
}

func TestRevocationUnderHandshakeLoad(t *testing.T) {
	pool := budget.New(budget.Config{Run: budget.Limits{TLS: 1}})
	g := &Gateway{Policy: sessionPolicy(t, policy.Rules{Domains: []string{tlsTestHost}}),
		Signer: &tlsTestRecorder{}, Budget: pool.For("team", "a", "one")}
	s := NewSessions(g)
	dst := netip.MustParseAddrPort("93.184.216.34:443")
	slow := sessionClient(t, s, dst)
	if _, err := slow.Write([]byte{22}); err != nil {
		t.Fatal(err)
	}
	expectSessionEOF(t, sessionClient(t, s, dst))
	other, _, ok := pool.For("team", "b", "two").TryTLS()
	if !ok {
		t.Fatal("stalled run consumed a neighbor's allowance")
	}
	defer other()
	if restrict(t, s, sessionPolicy(t, policy.Rules{})) {
		t.Fatal("kept an unclassified handshake")
	}
	expectSessionEOF(t, slow)
	release, _, ok := g.Budget.TryTLS()
	if !ok {
		t.Fatal("revocation acknowledged before handshake release")
	}
	release()
}

// Break the guest's TLS records and HTTP traffic into small fragments.
type fragmentedConn struct{ net.Conn }

func (c fragmentedConn) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		n, err := c.Conn.Write(p[:min(17, len(p))])
		total += n
		if err != nil {
			return total, err
		}
		p = p[n:]
	}
	return total, nil
}

type checkFragmentedHeader struct {
	Hooks
	want string
}

func (h checkFragmentedHeader) Mark(ctx context.Context, host string, header http.Header) error {
	if v := header.Values("X-Fill"); len(v) != 1 || v[0] != h.want {
		return errors.New("fragmented header lost or duplicated")
	}
	return h.Hooks.Mark(ctx, host, header)
}

func TestFragmentedTLSAndHTTP(t *testing.T) {
	cert, roots := tlsTestPair(t, tlsTestHost)
	originCert, originRoots := tlsTestPair(t, tlsTestHost)
	rec := &tlsTestRecorder{cert: cert}
	fill := strings.Repeat("abcd", 3<<10)
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	finished := make(chan error, 1)
	g := &Gateway{
		Policy: sessionPolicy(t, policy.Rules{Domains: []string{tlsTestHost}}),
		Signer: rec, Hooks: checkFragmentedHeader{rec, fill}, roots: originRoots,
		Budget: budget.New(budget.Config{HandshakeBytes: 8192, Run: budget.Limits{TLS: 1}}).For("team", "a", "run"),
		lookup: func(context.Context, string, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("93.184.216.35")}, nil
		},
		dial: func(_ context.Context, _, addr string) (net.Conn, error) {
			up, origin := net.Pipe()
			deadline, _ := ctx.Deadline()
			_ = origin.SetDeadline(deadline)
			go func() { finished <- tlsTestOrigin(ctx, origin, originCert) }()
			return simulatedPeer{up, netip.MustParseAddrPort(addr)}, nil
		},
	}
	client, _ := exercise(t, g, "93.184.216.34:443")
	conn := tls.Client(fragmentedConn{client}, &tls.Config{RootCAs: roots, ServerName: tlsTestHost})
	if err := conn.HandshakeContext(ctx); err != nil {
		t.Fatal(err)
	}
	// A header larger than the handshake budget must pass unmodified.
	// The only TLS slot needs to be available again for the origin.
	for _, part := range []string{"GET /info?q=1 HTTP/1.1\r\nHo", "st: " + tlsTestHost, "\r\nX-Fill: " + fill, "\r\n\r\n"} {
		if _, err := io.WriteString(conn, part); err != nil {
			t.Fatal(err)
		}
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != http.StatusOK || string(body) != "ok" {
		t.Fatalf("fragmented request status=%d body=%q err=%v", resp.StatusCode, body, err)
	}
	select {
	case err := <-finished:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("origin did not receive the complete request")
	}
}

func TestHTTPHeaderBounds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g, calls := dnsGateway(t, "93.184.216.34")
		g.Budget = budget.New(budget.Config{}).For("", "vm", "run")
		slow, _ := exercise(t, g, "93.184.216.34:80")
		start := time.Now()
		_ = slow.SetDeadline(start.Add(connectTimeout + time.Second))
		if _, err := io.WriteString(slow, "GET / HTTP/1.1\r\nHost: "); err != nil {
			t.Fatal(err)
		}
		if _, err := slow.Read(make([]byte, 1)); err != io.EOF || time.Since(start) != connectTimeout {
			t.Fatalf("slow header: %v after %v", err, time.Since(start))
		}
		large, _ := exercise(t, g, "93.184.216.34:80")
		go func() {
			_, _ = io.WriteString(large, "GET / HTTP/1.1\r\nHost: api.example\r\nX: "+strings.Repeat("x", 40<<10)+"\r\n\r\n")
		}()
		resp, err := http.ReadResponse(bufio.NewReader(large), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusRequestHeaderFieldsTooLarge || calls.Load() != 0 {
			t.Fatalf("header denial: code=%d lookups=%d", resp.StatusCode, calls.Load())
		}
	})
}

func TestHTTPOverloadBeforeDial(t *testing.T) {
	for _, event := range []string{"request_limit", "dns_limit", "tls_limit"} {
		t.Run(event, func(t *testing.T) {
			g, lookups := dnsGateway(t, "93.184.216.34")
			g.Budget = budget.New(budget.Config{Run: budget.Limits{Requests: 1, DNS: 1, TLS: 1}}).For("", "vm", "run")
			var release func()
			var ok bool
			var sni string
			switch event {
			case "request_limit":
				release, ok = g.Budget.TryRequest()
			case "dns_limit":
				release, ok = g.Budget.TryDNS()
			case "tls_limit":
				sni = "api.example"
				release, _, ok = g.Budget.TryTLS()
			}
			if !ok {
				t.Fatal("initial reservation failed")
			}
			defer release()
			var decision string
			g.Audit = func(e string, _ netip.AddrPort) { decision = e }
			g.dial = func(context.Context, string, string) (net.Conn, error) {
				t.Fatal("overloaded request dialed origin")
				return nil, net.ErrClosed
			}
			w := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.Host = "api.example"
			g.forward(w, req, netip.MustParseAddrPort("93.184.216.34:443"), sni)
			if decision != event || w.Code != http.StatusServiceUnavailable || w.Header().Get("Connection") != "close" {
				t.Fatalf("unexpected overload: event=%s status=%d", decision, w.Code)
			}
			if sni == "" && lookups.Load() != 0 {
				t.Fatal("resolution started under overload")
			}
		})
	}
}

func TestDNSBudgetAndDatagramTraffic(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g, calls := dnsGateway(t, "93.184.216.34")
		packet := dnsQuery(t, "api.example.", dns.TypeA, dns.ClassINET)
		g.Budget = budget.New(budget.Config{Run: budget.Limits{DNS: 1, BytesPerSecond: int64(len(packet))}}).For("", "vm", "run")
		held, ok := g.Budget.TryDNS()
		if !ok {
			t.Fatal("DNS reservation failed")
		}
		expectSessionEOF(t, dnsPipe(t, g))
		held()
		s := NewSessions(g)
		for range 2 {
			s.Query(t.Context(), packet, func([]byte) { t.Fatal("over-budget datagram sent") })()
		}
		if calls.Load() != 1 {
			t.Fatalf("expected one lookup, got %d", calls.Load())
		}
	})
}

func TestMeteredRelay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		target := netip.MustParseAddrPort("10.30.1.5:443")
		up, service := net.Pipe()
		defer service.Close()
		var denied atomic.Int32
		g := &Gateway{Policy: sessionPolicy(t, policy.Rules{TCP: []policy.TCPRule{{CIDR: target.Addr().String(), Port: 443}}}),
			Budget: budget.New(budget.Config{Run: budget.Limits{BytesPerSecond: 6}}).For("", "vm", "run"),
			dial: func(context.Context, string, string) (net.Conn, error) {
				return simulatedPeer{up, target}, nil
			},
			Audit: func(event string, _ netip.AddrPort) {
				if event == "bandwidth_limit" {
					denied.Add(1)
				}
			}}
		client, _ := exercise(t, g, target.String())
		for _, pair := range [][2]net.Conn{{service, client}, {client, service}} {
			if _, err := io.WriteString(pair[0], "raw"); err != nil {
				t.Fatal(err)
			}
			var buf [3]byte
			if _, err := io.ReadFull(pair[1], buf[:]); err != nil || string(buf[:]) != "raw" {
				t.Fatalf("relay corrupted bytes: %q %v", buf, err)
			}
		}
		if _, err := io.WriteString(client, "over"); err != nil {
			t.Fatal(err)
		}
		expectSessionEOF(t, service)
		expectSessionEOF(t, client)
		synctest.Wait()
		if denied.Load() != 1 {
			t.Fatal("missing or duplicate traffic denial")
		}
	})
}
