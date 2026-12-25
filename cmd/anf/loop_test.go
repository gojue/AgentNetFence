// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/gojue/agentnetfence/internal/authority/testpki"
	"github.com/gojue/agentnetfence/internal/node"
	"github.com/gojue/agentnetfence/internal/source"
)

// A finite source lets each SIGHUP drive one real Manager commit without TAP.
type snapshots []node.Config

func (s *snapshots) Fetch(context.Context) (node.Config, error) {
	if len(*s) == 0 {
		return node.Config{}, os.ErrNotExist
	}
	cfg := (*s)[0]
	*s = (*s)[1:]
	return cfg, nil
}

func TestLocalReload(t *testing.T) {
	initial := node.Config{Generation: 4, Bindings: []node.Binding{}}
	next, conflict := initial, initial
	next.Generation++
	conflict.Deny = []string{"10.0.0.0/8"}
	for _, tc := range []struct {
		name  string
		data  snapshots
		stale bool
	}{
		{"missing initial file", nil, false},
		{"unavailable after startup", snapshots{initial}, false},
		{"update before missing file", snapshots{initial, next}, false},
		{"duplicate version", snapshots{initial, initial}, true},
		{"changed rules at same version", snapshots{initial, conflict}, true},
		{"rollback", snapshots{next, initial}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := node.New()
			defer m.Close()
			hup := make(chan os.Signal, len(tc.data))
			for range tc.data {
				hup <- syscall.SIGHUP
			}
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			err := runLocal(ctx, &tc.data, m, hup)
			if len(tc.data) != 0 || err == nil || (tc.stale && !strings.Contains(err.Error(), "strictly increase")) || (!tc.stale && !errors.Is(err, os.ErrNotExist)) {
				t.Fatalf("unexpected reload outcome: %v", err)
			}
		})
	}
}

// Keep one provisioned client across listener restarts. Closing the actual
// loopback port exercises dial classification without a simulated transport.
type pollEndpoint struct {
	client *source.Lifecycle
	addr   string
	tls    *tls.Config
	reply  atomic.Value
	calls  atomic.Int32
}

func newPollEndpoint(t *testing.T) *pollEndpoint {
	t.Helper()
	dir := t.TempDir()
	ids, ca := testpki.Issue(t, dir, "n")
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "bootstrap.json")
	raw, err := json.Marshal(source.Bootstrap{Node: "n", TLS: ids["n"].Files, URL: "https://" + addr + "/v2/current", MinGeneration: 7,
		Deny: []string{}, Internal: []string{}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	client, err := source.OpenLifecycle(path)
	if err != nil {
		t.Fatal(err)
	}
	return &pollEndpoint{client: client, addr: addr, tls: &tls.Config{Certificates: []tls.Certificate{ids["server"].Pair},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: ca, MinVersion: tls.VersionTLS13}}
}

func (p *pollEndpoint) start(t *testing.T) func() {
	t.Helper()
	l, err := net.Listen("tcp4", p.addr)
	if err != nil {
		t.Fatal(err)
	}
	s := &http.Server{TLSConfig: p.tls, ErrorLog: log.New(io.Discard, "", 0), Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.calls.Add(1)
		if r.Method != "GET" || r.RequestURI != "/v2/current" || len(r.TLS.VerifiedChains) == 0 {
			t.Error("invalid poll request")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(p.reply.Load())
	})}
	done := make(chan error, 1)
	go func() { done <- s.ServeTLS(l, "", "") }()
	stop := sync.OnceFunc(func() {
		if err := s.Close(); err != nil {
			t.Error(err)
		}
		if err := <-done; !errors.Is(err, http.ErrServerClosed) {
			t.Error(err)
		}
	})
	t.Cleanup(stop)
	return stop
}

func (p *pollEndpoint) reject(t *testing.T, offline bool) {
	t.Helper()
	snap, err := p.client.Pull(t.Context())
	if err == nil || errors.Is(err, source.ErrUnavailable) != offline || snap.Generation != 0 || snap.Bindings != nil {
		t.Fatalf("poll error %v, generation %d, expected unavailable=%v", err, snap.Generation, offline)
	}
}

func (p *pollEndpoint) accept(t *testing.T, response source.Current) {
	t.Helper()
	p.reply.Store(response)
	got, err := p.client.Pull(t.Context())
	if err != nil || got.Generation != response.Generation || got.Node != response.Node || got.Bindings == nil || len(got.Bindings) != len(response.Bindings) {
		t.Fatalf("unexpected poll result: %+v, %v", got, err)
	}
}

func TestPollRecovery(t *testing.T) {
	p := newPollEndpoint(t)
	p.reject(t, true)
	stop := p.start(t)
	initial := source.Current{Node: "n", Generation: 7, Deny: []string{}, Bindings: []source.Assignment{}}
	p.accept(t, initial)
	stop()
	p.reject(t, true)
	stop = p.start(t)
	initial.Generation++
	p.accept(t, initial)
	stop()
	// The same endpoint can come back with an untrusted TLS identity. This
	// error must never be mistaken for a temporary reachability failure.
	foreign, _ := testpki.Issue(t, t.TempDir())
	p.tls = p.tls.Clone()
	p.tls.Certificates = []tls.Certificate{foreign["server"].Pair}
	p.start(t)
	p.reject(t, false)
	if p.calls.Load() != 2 {
		t.Fatal("unexpected request or retry", p.calls.Load())
	}
}

func TestPollVersions(t *testing.T) {
	p := newPollEndpoint(t)
	p.start(t)
	initial := source.Current{Node: "n", Generation: 7, Deny: []string{}, Bindings: []source.Assignment{}}
	p.accept(t, initial)
	stale := initial
	stale.Generation--
	p.reply.Store(stale)
	p.reject(t, false)
	foreign := initial
	foreign.Node = "other"
	p.reply.Store(foreign)
	p.reject(t, false)
	grant := source.Assignment{Placement: source.Placement{Tenant: "t", Sandbox: "job", Epoch: 1, Operation: "new"}, Run: "r", State: "warm"}
	for _, ttl := range []time.Duration{-time.Second, source.MaxLease + time.Minute} {
		grant.Expires = time.Now().Add(ttl)
		bad := initial
		bad.Bindings = []source.Assignment{grant}
		p.reply.Store(bad)
		p.reject(t, false)
	}
	initial.Generation++
	grant.Expires = time.Now().Add(15 * time.Second)
	initial.Bindings = []source.Assignment{grant}
	p.accept(t, initial)
	if p.calls.Load() != 6 {
		t.Fatal("missing check or unexpected retry", p.calls.Load())
	}
}
