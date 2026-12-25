// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package node

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gojue/agentnetfence/internal/ingress"
	"github.com/gojue/agentnetfence/internal/policy"
)

func TestConfigValidation(t *testing.T) {
	const valid = `{"generation":1,"bindings":[{"vm":"vm1","run":"r1",
		"slot":{"netns":"ns1","tap":"tap0","guest_ip":"10.0.0.2","guest_mac":"02:00:00:00:00:01","listen_port":15001,"dns":"10.0.0.1"},
		"rules":{"tcp":[{"cidr":"10.0.0.0/8","port":443}]}}]}`
	cfg, err := parse([]byte(valid))
	if err != nil {
		t.Fatal(err)
	}
	_, p, err := cfg.Find("vm1")
	if err != nil {
		t.Fatal(err)
	}
	for dst, want := range map[string]policy.Action{
		"10.0.0.1:443": policy.Deny, "10.0.0.2:443": policy.Deny, "10.0.0.3:443": policy.Relay,
	} {
		if got := p.Route(netip.MustParseAddrPort(dst)); got != want {
			t.Errorf("%s: got %s, want %s", dst, got, want)
		}
	}
	if _, _, err := cfg.Find("vm2"); err == nil {
		t.Error("unknown VM accepted")
	}
	for _, edit := range [][2]string{
		{`"generation":1`, `"generation":1,"generation":2`},
		{`"generation":1`, `"generation":0`},
		{`"generation":1`, `"generation":1,"ca":{"cert":"missing-key"}`},
		{`"bindings"`, `"Bindings"`},
		{`"vm1"`, `"../bad"`},
		{`"r1"`, `""`},
		{`"r1"`, `"r1","expires_at":"0001-01-01T00:00:00Z"`},
		{`"ns1"`, `"../ns1"`},
		{`"tap0"`, `"lo"`},
		{`"port":443`, `"port":443,"port":80`},
		{`"port":443`, `"port":65536`},
		{`"port":443`, `"port":0`},
		{`"port":443`, `"port":443,"method":"GET"`},
		{`"tcp"`, `"path":"/docs","tcp"`},
		{`"tcp"`, `"udp"`},
		{`"tcp"`, `"domains":null,"tcp"`},
		{`"tcp"`, `"domains":["*.example"],"tcp"`},
		{`"10.0.0.0/8"`, `"not-an-ip"`},
	} {
		input := strings.Replace(valid, edit[0], edit[1], 1)
		if _, err := parse([]byte(input)); err == nil {
			t.Errorf("accepted %s", edit[1])
		}
	}
	for _, input := range []string{`{}`, `{"generation":1}`, valid + `{}`, valid[:len(valid)-1]} {
		if _, err := parse([]byte(input)); err == nil {
			t.Error("accepted incomplete or trailing JSON")
		}
	}
}

// Only the synthetic intermediate and its key enter this test's private
// temporary directory. No network service or guest is needed.
func testCA(t *testing.T) CA {
	t.Helper()
	key := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	host := key()
	ca := &x509.Certificate{
		Subject: pkix.Name{CommonName: "Test host"}, IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	root := &x509.Certificate{Subject: pkix.Name{CommonName: "Test root"}}
	cert, err := x509.CreateCertificate(rand.Reader, ca, root, &host.PublicKey, key())
	if err != nil {
		t.Fatal(err)
	}
	pk, err := x509.MarshalPKCS8PrivateKey(host)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write := func(file, kind string, data []byte) string {
		path := filepath.Join(dir, file)
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: data}), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	return CA{Cert: write("cert.pem", "CERTIFICATE", cert), Key: write("key.pem", "PRIVATE KEY", pk)}
}

func testConfig() Config {
	bind := func(id string) Binding {
		return Binding{VM: id, Run: "run-1", Slot: ingress.Slot{
			NetNS: "ns-" + id, TAP: "tap0", GuestIP: "10.0.0.2", GuestMAC: "02:00:00:00:00:01", Port: 15001,
		}, Rules: policy.Rules{TCP: []policy.TCPRule{{CIDR: "10.2.3.4", Port: 6379}}}}
	}
	return Config{Generation: 2, Bindings: []Binding{bind("a"), bind("b")}}
}

type fakeListener struct {
	accept chan net.Conn
	done   chan struct{}
	once   sync.Once
}

func (l *fakeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.accept:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}
func (l *fakeListener) Addr() net.Addr { return &net.TCPAddr{} }
func (l *fakeListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func testManager(t *testing.T) *Manager {
	m := New()
	m.open = func(s ingress.Slot) (net.Listener, error) {
		if s.DNS != "" {
			return nil, errors.New("real DNS listeners forbidden in this fixture")
		}
		return &fakeListener{accept: make(chan net.Conn), done: make(chan struct{})}, nil
	}
	t.Cleanup(m.Close)
	return m
}

type fakeTCP struct{ net.Conn }

func (fakeTCP) LocalAddr() net.Addr  { return &net.TCPAddr{IP: net.IPv4(93, 184, 216, 34), Port: 443} }
func (fakeTCP) RemoteAddr() net.Addr { return &net.TCPAddr{IP: net.IPv4(10, 0, 0, 2), Port: 43210} }

// A partial TLS record keeps the connection in the inbound handshake. The
// successful write proves the worker received it before we revoke the grant.
func pendingTLS(t *testing.T, w *worker) net.Conn {
	t.Helper()
	client, server := net.Pipe()
	t.Cleanup(func() { client.Close(); server.Close() })
	if err := client.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
		t.Fatal(err)
	}
	select {
	case w.listener.(*fakeListener).accept <- fakeTCP{server}:
	case <-time.After(2 * time.Second):
		t.Fatal("worker did not accept")
	}
	if _, err := client.Write([]byte{0x16}); err != nil {
		t.Fatal(err)
	}
	return client
}

func expectClosed(t *testing.T, c net.Conn) {
	t.Helper()
	if _, err := c.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Errorf("expected closed connection, got %v", err)
	}
}

func apply(t *testing.T, m *Manager, cfg Config) {
	t.Helper()
	if err := m.Apply(t.Context(), cfg, nil); err != nil {
		t.Fatal(err)
	}
}

func TestManagerRevokeAndRemove(t *testing.T) {
	m, cfg := testManager(t), testConfig()
	cfg.CA = testCA(t)
	for i := range cfg.Bindings {
		cfg.Bindings[i].Rules.Domains = []string{"api.example"}
	}
	apply(t, m, cfg)
	a, b := m.active["a"], m.active["b"]
	ca, cb := pendingTLS(t, a), pendingTLS(t, b)
	cfg.Generation++
	cfg.Bindings[0].Rules.Domains[0] = "other.example"
	apply(t, m, cfg)
	expectClosed(t, ca)
	if !expired(a) || m.active["a"].gateway.Policy.AllowsDomain("api.example") ||
		!m.active["a"].gateway.Policy.AllowsDomain("other.example") {
		t.Error("old domain grant survived update")
	}
	if m.active["b"] != b || expired(b) {
		t.Fatal("unchanged worker was replaced")
	}
	if _, err := cb.Write([]byte{0x03}); err != nil {
		t.Fatal("unrelated TLS connection interrupted:", err)
	}
	cfg.Generation++
	cfg.Bindings = cfg.Bindings[:1]
	apply(t, m, cfg)
	expectClosed(t, cb)
	if !expired(b) || m.active["b"] != nil || len(m.shared) != 0 {
		t.Fatal("removed VM not drained")
	}
}

func TestManagerExpiry(t *testing.T) {
	m, cfg := testManager(t), testConfig()
	cfg.CA = testCA(t)
	cfg.Bindings[0].Rules.Domains = []string{"api.example"}
	cfg.Bindings[0].ExpiresAt = time.Now().Add(500 * time.Millisecond)
	apply(t, m, cfg)
	w := m.active["a"]
	c := pendingTLS(t, w)
	select {
	case <-w.stopped:
	case <-time.After(3 * time.Second):
		t.Fatal("expired worker did not stop")
	}
	expectClosed(t, c)
	if expired(m.active["b"]) || len(m.shared) != 0 {
		t.Error("expiry affected another VM or leaked a connection")
	}
}

func TestManagerPlatformAndRunChanges(t *testing.T) {
	m, cfg := testManager(t), testConfig()
	cfg.Deny = []string{"10.2.3.5"}
	apply(t, m, cfg)
	a, b := m.active["a"], m.active["b"]
	dst := netip.MustParseAddrPort("10.2.3.4:6379")
	if a.gateway.Policy.Route(dst) != policy.Relay {
		t.Fatal("expected initial grant")
	}
	cfg.Generation++
	cfg.Deny[0] = "10.2.3.4"
	apply(t, m, cfg)
	if !expired(a) || !expired(b) || m.active["a"].gateway.Policy.Route(dst) != policy.Deny {
		t.Fatal("platform deny did not supersede both workers")
	}
	a, b = m.active["a"], m.active["b"]
	cfg.Generation++
	cfg.Bindings[0].Run = "run-2"
	apply(t, m, cfg)
	if !expired(a) || m.active["a"].spec.Run != "run-2" || m.active["b"] != b {
		t.Error("slot handoff failed")
	}
	cfg.Generation++
	cfg.Bindings = []Binding{}
	apply(t, m, cfg)
	if len(m.active) != 0 || !expired(b) {
		t.Error("empty snapshot did not remove all workers")
	}
}

func TestManagerFailClosed(t *testing.T) {
	for name, change := range map[string]func(*Config){
		"replay":              func(c *Config) { c.Generation = 2 },
		"rollback":            func(c *Config) { c.Generation = 1 },
		"expired":             func(c *Config) { c.Bindings[0].ExpiresAt = time.Now().Add(-time.Hour) },
		"invalid policy":      func(c *Config) { c.Deny = []string{"invalid"} },
		"duplicate VM":        func(c *Config) { c.Bindings[1].VM = "a" },
		"duplicate namespace": func(c *Config) { c.Bindings[1].Slot.NetNS = "ns-a" },
		"missing CA":          func(c *Config) { c.Bindings[0].Rules.Domains = []string{"api.example"} },
		"failed replacement":  func(c *Config) { c.Bindings[0].Run = "replacement" },
		"canceled parent":     func(c *Config) {},
	} {
		t.Run(name, func(t *testing.T) {
			m := testManager(t)
			apply(t, m, testConfig())
			a, b := m.active["a"], m.active["b"]
			cfg := testConfig()
			cfg.Generation++
			change(&cfg)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			switch name {
			case "failed replacement":
				m.open = func(ingress.Slot) (net.Listener, error) { return nil, errors.New("synthetic failure") }
			case "canceled parent":
				cancel()
			}
			if err := m.Apply(ctx, cfg, nil); err == nil {
				t.Fatal("invalid or incomplete snapshot accepted")
			}
			if len(m.active) != 0 || !expired(a) || !expired(b) || m.cfg.Generation != 2 {
				t.Fatal("failed snapshot left workers running or advanced generation")
			}
		})
	}
}

type stagedListener struct {
	*fakeListener
	accepted chan struct{}
}

func (l *stagedListener) Accept() (net.Conn, error) {
	close(l.accepted)
	return l.fakeListener.Accept()
}

func TestBindingFailureNeverStartsPartialSnapshot(t *testing.T) {
	m := testManager(t)
	var first *stagedListener
	m.open = func(ingress.Slot) (net.Listener, error) {
		if first != nil {
			return nil, errors.New("second bind failed")
		}
		first = &stagedListener{&fakeListener{accept: make(chan net.Conn), done: make(chan struct{})}, make(chan struct{})}
		return first, nil
	}
	if err := m.Apply(t.Context(), testConfig(), nil); err == nil {
		t.Fatal("unexpected success")
	}
	select {
	case <-first.done:
	default:
		t.Fatal("partially opened listener leaked")
	}
	select {
	case <-first.accepted:
		t.Fatal("uncommitted listener accepted a connection")
	default:
	}
	if len(m.active) > 0 || m.cfg.Generation != 0 {
		t.Fatal("partial generation activated")
	}
}
