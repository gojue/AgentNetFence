// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package publication

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/websocket"
)

func testCredentials(t *testing.T, dir string) (credentials, *x509.CertPool, []tls.Certificate) {
	t.Helper()
	newKey := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	write := func(name, typ string, data []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: data}), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	now := time.Now()
	ca := &x509.Certificate{Subject: pkix.Name{CommonName: "fixture root"}, IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	signer := newKey()
	raw, err := x509.CreateCertificate(rand.Reader, ca, ca, &signer.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	ca, err = x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	creds := credentials{Root: write("root.pem", "CERTIFICATE", raw)}
	var clients []tls.Certificate
	for i := range 3 {
		k := newKey()
		spec := &x509.Certificate{Subject: pkix.Name{CommonName: "same-subject"}, KeyUsage: x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, NotBefore: ca.NotBefore, NotAfter: ca.NotAfter}
		if i == 0 {
			spec.DNSNames = []string{"a.example", "b.example", "other.example"}
			spec.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		}
		der, err := x509.CreateCertificate(rand.Reader, spec, ca, &k.PublicKey, signer)
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			private, err := x509.MarshalECPrivateKey(k)
			if err != nil {
				t.Fatal(err)
			}
			creds.Cert = write("server.pem", "CERTIFICATE", der)
			creds.Key = write("server.key", "EC PRIVATE KEY", private)
		} else {
			clients = append(clients, tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k})
		}
	}
	return creds, roots, clients
}

func testApplication(t *testing.T, label string, accepted *atomic.Int32) uint16 {
	t.Helper()
	srv := httptest.NewUnstartedServer(websocket.Handler(func(ws *websocket.Conn) {
		for {
			var msg string
			if websocket.Message.Receive(ws, &msg) != nil {
				return
			}
			if websocket.Message.Send(ws, label+msg) != nil {
				return
			}
		}
	}))
	srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			accepted.Add(1)
		}
	}
	srv.Start()
	t.Cleanup(srv.Close)
	return uint16(srv.Listener.Addr().(*net.TCPAddr).Port)
}

func loopback(t *testing.T) net.Listener {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

func TestPublicationE2E(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	creds, roots, clients := testCredentials(t, dir)
	front, echo := loopback(t), loopback(t)
	var accepted atomic.Int32
	oldPort := testApplication(t, "old:", &accepted)
	newPort := testApplication(t, "new:", &accepted)
	echoPort := uint16(echo.Addr().(*net.TCPAddr).Port)
	go func() {
		c, err := echo.Accept()
		if err == nil {
			defer c.Close()
			accepted.Add(1)
			io.Copy(c, c)
		}
	}()
	a, b := placement{"node-a", "t1", "a", "run-1"}, placement{"node-b", "t2", "b", "run-2"}
	one, two := digest(clients[0].Certificate[0]), digest(clients[1].Certificate[0])
	end := time.Now().Add(time.Minute).UTC()
	cfg := config{Generation: 9, Listen: front.Addr().String(), TLS: creds, Ledger: filepath.Join(dir, "ledger"),
		ManagementPorts: []uint16{17001}, Visitors: []visitor{{"t1", one}, {"t2", two}},
		Services: []service{{a, "127.0.0.1", []uint16{oldPort}, end}, {b, "127.0.0.1", []uint16{echoPort}, end}},
		Routes:   []grant{{a, "a.example", one, oldPort, end}, {b, "b.example", two, echoPort, end}}}
	path := filepath.Join(dir, "routes.json")
	write := func() {
		t.Helper()
		raw, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(path+".next", raw, 0600); err != nil {
			t.Fatal(err)
		}
		if err = os.Rename(path+".next", path); err != nil {
			t.Fatal(err)
		}
	}
	for _, edit := range []func(*grant){
		func(r *grant) { r.Fingerprint = two }, func(r *grant) { r.Tenant = "t2" }, func(r *grant) { r.VM = "b" },
		func(r *grant) { r.Run = "stale" }, func(r *grant) { r.Node = "previous" }, func(r *grant) { r.Port = newPort },
		func(r *grant) { r.ExpiresAt = time.Now().Add(-time.Second) }, func(r *grant) { r.ExpiresAt = end.Add(time.Second) },
	} {
		candidate := cfg
		candidate.Routes = append([]grant{}, cfg.Routes...)
		edit(&candidate.Routes[0])
		if _, err := compile(candidate, time.Now()); err == nil {
			t.Fatal("invalid visitor, service or lease accepted")
		}
	}
	for _, p := range []uint16{22, 2375, 6443, 10250, 17001} {
		cfg.Services[0].Ports[0], cfg.Routes[0].Port = p, p
		if _, err := compile(cfg, time.Now()); err == nil {
			t.Fatal("published management port", p)
		}
	}
	cfg.Services[0].Ports[0], cfg.Routes[0].Port = oldPort, oldPort
	write()
	if _, err := Open(path); err == nil {
		t.Fatal("missing ledger accepted")
	}
	if err := Init(path); err != nil {
		t.Fatal(err)
	}
	if err := Check(path); err != nil {
		t.Fatal(err)
	}
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, front) }()
	stop := sync.OnceFunc(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	})
	t.Cleanup(stop)
	if _, err := Open(path); err == nil {
		t.Fatal("second writer accepted")
	}
	connect := func(host string, who int) (*tls.Conn, error) {
		t.Helper()
		tc := &tls.Config{RootCAs: roots, ServerName: host, MinVersion: tls.VersionTLS13}
		if who >= 0 {
			tc.Certificates = []tls.Certificate{clients[who]}
		}
		c, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp4", cfg.Listen, tc)
		if err == nil {
			t.Cleanup(func() { c.Close() })
			_ = c.SetDeadline(time.Now().Add(4 * time.Second))
		}
		return c, err
	}
	openWS := func() *websocket.Conn {
		t.Helper()
		c, err := connect("a.example", 0)
		if err != nil {
			t.Fatal(err)
		}
		options, err := websocket.NewConfig("wss://a.example/chat", "https://a.example/")
		if err != nil {
			t.Fatal(err)
		}
		ws, err := websocket.NewClient(options, c)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ws.Close() })
		return ws
	}
	assertClosed := func(c net.Conn) {
		t.Helper()
		_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
		var timeout net.Error
		if n, err := c.Read(make([]byte, 1)); n != 0 || err == nil || errors.As(err, &timeout) && timeout.Timeout() {
			t.Fatalf("expected disconnect, got %d bytes and %v", n, err)
		}
	}
	deny := func(name string, who int) {
		t.Helper()
		before := accepted.Load()
		if c, err := connect(name, who); err == nil {
			_, _ = c.Write([]byte("GET / HTTP/1.1\r\nHost: a.example\r\n\r\n"))
			assertClosed(c)
		}
		if accepted.Load() != before {
			t.Fatal("denied request reached backend")
		}
	}
	ack := func(ws *websocket.Conn, want string) {
		t.Helper()
		var got string
		if err := websocket.Message.Send(ws, "probe"); err != nil {
			t.Fatal(err)
		}
		if err := websocket.Message.Receive(ws, &got); err != nil || got != want+":probe" {
			t.Fatal("wrong owner receipt", got, err)
		}
	}
	neighbor, err := connect("b.example", 1)
	if err != nil {
		t.Fatal(err)
	}
	echoCheck := func() {
		t.Helper()
		_ = neighbor.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := neighbor.Write([]byte("tcp")); err != nil {
			t.Fatal(err)
		}
		var reply [3]byte
		if _, err := io.ReadFull(neighbor, reply[:]); err != nil || string(reply[:]) != "tcp" {
			t.Fatal("neighbor lost", err)
		}
	}
	echoCheck()
	old := openWS()
	ack(old, "old")
	deny("a.example", -1)
	deny("a.example", 1)
	deny("other.example", 0)
	reload := func() {
		t.Helper()
		cfg.Generation++
		write()
		if err := s.Reload(); err != nil {
			t.Fatal(err)
		}
	}
	// Move ownership and port together. The old socket may never reach
	// the replacement, while the unrelated TCP stream must survive.
	newOwner := placement{"node-c", "t1", "a", "run-3"}
	cfg.Services[0] = service{newOwner, "127.0.0.1", []uint16{newPort}, end}
	cfg.Routes[0] = grant{newOwner, "a.example", one, newPort, end}
	reload()
	assertClosed(old)
	fresh := openWS()
	ack(fresh, "new")
	echoCheck()
	next := cfg.Routes[0]
	cfg.Routes = cfg.Routes[1:]
	reload()
	assertClosed(fresh)
	deny("a.example", 0)
	echoCheck()
	next.ExpiresAt = time.Now().Add(time.Second)
	cfg.Routes = append(cfg.Routes, next)
	reload()
	limited := openWS()
	ack(limited, "new")
	assertClosed(limited)
	if time.Now().Before(next.ExpiresAt) {
		t.Fatal("premature lease expiry")
	}
	deny("a.example", 0)
	echoCheck()
	cfg.Routes = []grant{}
	reload()
	assertClosed(neighbor)
	deny("a.example", 0)
	stop()
	if _, err := Open(path); err == nil {
		t.Fatal("replayed generation after restart")
	}
}
