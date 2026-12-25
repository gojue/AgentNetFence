// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package node

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"os"
	"testing"
	"time"
)

// Keep a real TLS session open through Manager.Apply, using synthetic trust
// and net.Pipe. No host resolver or upstream connection is involved.
func inboundSession(t *testing.T, w *worker, roots *x509.CertPool, host string) *tls.Conn {
	t.Helper()
	guest, server := net.Pipe()
	t.Cleanup(func() { guest.Close(); server.Close() })
	_ = guest.SetDeadline(time.Now().Add(4 * time.Second))
	select {
	case w.listener.(*fakeListener).accept <- fakeTCP{server}:
	case <-time.After(time.Second):
		t.Fatal("no accept")
	}
	c := tls.Client(guest, &tls.Config{RootCAs: roots, ServerName: host, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}})
	if err := c.HandshakeContext(t.Context()); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestSelectiveReload(t *testing.T) {
	m, cfg := testManager(t), testConfig()
	cfg.CA = testCA(t)
	pem, err := os.ReadFile(cfg.CA.Cert)
	roots := x509.NewCertPool()
	if err != nil || !roots.AppendCertsFromPEM(pem) {
		t.Fatal("bad host CA", err)
	}
	a := &cfg.Bindings[0]
	a.ExpiresAt = time.Now().Add(8 * time.Second)
	a.Rules.Domains = []string{"keep.example", "gone.example"}
	apply(t, m, cfg)
	w, b := m.active["a"], m.active["b"]
	good := inboundSession(t, w, roots, "keep.example")
	gone := inboundSession(t, w, roots, "gone.example")
	unknown := pendingTLS(t, w)
	cfg.Generation++
	a.ExpiresAt = a.ExpiresAt.Add(time.Minute)
	a.Rules.Domains = []string{"keep.example"}
	apply(t, m, cfg)
	expectClosed(t, gone)
	expectClosed(t, unknown)
	if m.active["a"] != w || m.active["b"] != b || expired(w) || !w.spec.ExpiresAt.Equal(a.ExpiresAt) || w.gateway.Policy.AllowsDomain("gone.example") {
		t.Fatal("reload failed to preserve healthy sessions and update policy")
	}
	// Prove the existing TLS session still works with the same pair of
	// endpoints. A conflicting Host must be rejected before upstream DNS.
	if _, err := io.WriteString(good, "GET / HTTP/1.1\r\nHost: gone.example\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(good), nil)
	if err != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("old stream not usable: %v %v", resp, err)
	}
	resp.Body.Close()
	good.NetConn().Close()

	old := inboundSession(t, w, roots, "keep.example")
	cfg.Generation++
	cfg.Deny = []string{"93.184.216.34"}
	apply(t, m, cfg)
	expectClosed(t, old)
}
