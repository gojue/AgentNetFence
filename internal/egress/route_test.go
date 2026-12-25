// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package egress

import (
	"context"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gojue/agentnetfence/internal/policy"
)

func fixture(t *testing.T) Route {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	r := Route{Name: "trusted", Node: "edge", VM: "a", Run: "run", Mode: "delegate", Source: "10.20.30.1", Socket: filepath.Join(dir, "exit"),
		Rules: policy.Rules{Domains: []string{"example.com"}}, ExpiresAt: time.Now().Add(time.Minute)}
	for _, p := range []string{"first", "next", "bad", "large", "loop"} {
		r.Targets = append(r.Targets, Target{"https://example.com/" + p, "93.184.216.34"})
	}
	return r
}

func TestExitAdmission(t *testing.T) {
	r := fixture(t)
	if _, err := Compile("other", []Route{r}, nil, nil); err == nil {
		t.Fatal("wrong node")
	}
	if _, err := Compile("edge", []Route{r}, []string{"93.184.216.34"}, nil); err == nil {
		t.Fatal("prohibited final target")
	}
	reg, err := Compile("edge", []Route{r}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reg.Bind("a", "other", r.Rules, r.ExpiresAt, nil); err == nil {
		t.Fatal("wrong run")
	}
	if _, err := reg.Bind("a", "run", r.Rules, r.ExpiresAt.Add(time.Second), nil); err == nil {
		t.Fatal("lease beyond approval")
	}
	if _, err := reg.Bind("a", "run", r.Rules, r.ExpiresAt, nil); err != nil {
		t.Fatal(err)
	}
	r.Mode = "direct"
	r.Socket, r.Targets = "", nil
	reg, err = Compile("edge", []Route{r}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	raw := policy.Rules{TCP: []policy.TCPRule{{CIDR: "93.184.216.34", Port: 443}}}
	if _, err := reg.Bind("a", "run", raw, r.ExpiresAt, nil); err == nil {
		t.Fatal("site approval enabled opaque TLS")
	}
	r.Rules = raw
	reg, err = Compile("edge", []Route{r}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reg.Bind("a", "run", raw, r.ExpiresAt, nil); err != nil {
		t.Fatal(err)
	}
}

// Only the address adapter is simulated. The Unix hop, independent route
// checks, TLS verification, redirects and final response all use real sockets.
type translated struct {
	net.Conn
	addr net.Addr
}

func (c translated) RemoteAddr() net.Addr { return c.addr }

func TestExitE2E(t *testing.T) {
	r := fixture(t)
	reg, err := Compile("edge", []Route{r}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	var receipts atomic.Int32
	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		receipts.Add(1)
		if req.Host != "example.com" || req.TLS == nil || req.Header.Get("Authorization") != "" {
			t.Error("unsafe origin request")
		}
		switch req.URL.Path {
		case "/first":
			http.Redirect(w, req, "/next", 302)
		case "/next":
			_, _ = w.Write([]byte("receipt"))
		case "/bad":
			http.Redirect(w, req, "https://other.test/next", 302)
		case "/large":
			_, _ = w.Write(make([]byte, maxBody+1))
		case "/loop":
			http.Redirect(w, req, "/loop", 302)
		default:
			t.Error("unexpected request")
		}
	}))
	origin.StartTLS()
	defer origin.Close()
	roots := x509.NewCertPool()
	roots.AddCert(origin.Certificate())
	listener, err := net.Listen("unix", r.Socket)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(r.Socket, 0600); err != nil {
		t.Fatal(err)
	}
	var mismatch atomic.Bool
	s := &service{reg: reg, roots: roots, slots: make(chan struct{}, 2), dial: func(ctx context.Context, _ *Route, dst netip.AddrPort) (net.Conn, error) {
		c, err := (&net.Dialer{}).DialContext(ctx, "tcp4", origin.Listener.Addr().String())
		if err != nil || mismatch.Load() {
			return c, err
		}
		return translated{c, net.TCPAddrFromAddrPort(dst)}, nil
	}}
	server := http.Server{Handler: s}
	defer server.Close()
	go server.Serve(listener)
	dst := netip.MustParseAddrPort("93.184.216.34:443")
	fetch := func(path string, count int32, live, allowed bool) {
		t.Helper()
		before := receipts.Load()
		data, err := r.Fetch(t.Context(), "GET", "example.com", path, dst, func() bool { return live })
		if (err == nil) != allowed || allowed && string(data) != "receipt" || receipts.Load() != before+count {
			t.Fatal(path, err, string(data), receipts.Load()-before)
		}
	}
	fetch("/first", 2, true, true)
	fetch("/bad", 1, true, false)
	fetch("/large", 1, true, false)
	fetch("/other", 0, true, false)
	fetch("/loop", 5, true, false)
	fetch("/next", 0, false, false)
	mismatch.Store(true)
	fetch("/next", 0, true, false)
	mismatch.Store(false)
	r.Run = "other"
	fetch("/next", 0, true, false)
	r.Run = "run"
	if err := server.Close(); err != nil {
		t.Fatal(err)
	}
	fetch("/next", 0, true, false)
}

func TestExitCancelDuringDial(t *testing.T) {
	r := fixture(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	started, stopped := make(chan struct{}), make(chan struct{})
	s := service{reg: Registry{"a": &r}, dial: func(op context.Context, _ *Route, _ netip.AddrPort) (net.Conn, error) {
		close(started)
		select {
		case <-op.Done():
			close(stopped)
			return nil, op.Err()
		case <-time.After(2 * time.Second):
			return nil, denied
		}
	}}
	done := make(chan error, 1)
	go func() {
		_, err := s.fetch(ctx, request{r.Node, r.VM, r.Run, r.Name, "GET", r.Targets[0].URL, r.Targets[0].IP})
		done <- err
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("missing dial")
	}
	cancel()
	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Fatal("dial continued after revocation")
	}
	if <-done == nil {
		t.Fatal("canceled exit allowed")
	}
}

func TestWildcardExit(t *testing.T) {
	r := fixture(t)
	r.Rules.Domains = []string{"*.example.com"}
	r.Targets = []Target{{"https://api.example.com/first", "93.184.216.34"}}
	if _, err := Compile("edge", []Route{r}, nil, nil); err == nil {
		t.Fatal("delegated URL should require an exact site")
	}
	r.Mode, r.Socket, r.Targets = "direct", "", nil
	reg, err := Compile("edge", []Route{r}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reg.Bind("a", "run", policy.Rules{Domains: []string{"api.example.com"}}, r.ExpiresAt, nil); err != nil {
		t.Fatal(err)
	}
}
