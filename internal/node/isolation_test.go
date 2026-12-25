// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package node

import (
	"bufio"
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gojue/agentnetfence/internal/ingress"
	"github.com/gojue/agentnetfence/internal/logging"
	"github.com/gojue/agentnetfence/internal/proxy"

	dns "golang.org/x/net/dns/dnsmessage"
)

type faultListener struct {
	*fakeListener
	fail chan error
}

func (l *faultListener) Accept() (net.Conn, error) {
	select {
	case err := <-l.fail:
		return nil, err
	case c := <-l.accept:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *faultListener) inject(t *testing.T, err error) {
	t.Helper()
	select {
	case l.fail <- err:
	case <-l.done:
		t.Fatal("listener stopped before injected failure")
	case <-time.After(time.Second):
		t.Fatal("listener did not retry Accept")
	}
}

// Only the first listener of a can fail. The TLS helpers use its underlying
// fakeListener to deliver the server end of each connection to the real worker.
func isolationFixture(t *testing.T, out io.Writer) (*Manager, Config, *faultListener) {
	t.Helper()
	m, cfg := testManager(t), testConfig()
	m.logger = logging.New(out)
	cfg.CA = testCA(t)
	for i := range cfg.Bindings {
		cfg.Bindings[i].Rules.Domains = []string{"keep.example"}
	}
	open := m.open
	var l *faultListener
	m.open = func(slot ingress.Slot) (net.Listener, error) {
		ln, err := open(slot)
		if err == nil && l == nil && slot == cfg.Bindings[0].Slot {
			l = &faultListener{ln.(*fakeListener), make(chan error)}
			return l, nil
		}
		return ln, err
	}
	apply(t, m, cfg)
	return m, cfg, l
}

type temporaryAcceptError struct{ error }

func (temporaryAcceptError) Timeout() bool   { return false }
func (temporaryAcceptError) Temporary() bool { return true }

func TestAcceptBackoffAndRevocation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, cfg, l := isolationFixture(t, io.Discard)
		a, b := m.active["a"], m.active["b"]
		endpoint := &worker{listener: l.fakeListener}
		err := temporaryAcceptError{errors.New("transient accept failure")}
		start := time.Now()
		for range 3 {
			l.inject(t, err)
		}
		first := pendingTLS(t, endpoint)
		if elapsed := time.Since(start); elapsed != 35*time.Millisecond {
			t.Fatalf("unexpected cumulative backoff: %v", elapsed)
		}
		start = time.Now()
		l.inject(t, err)
		second := pendingTLS(t, endpoint)
		if elapsed := time.Since(start); elapsed != 5*time.Millisecond {
			t.Fatalf("successful Accept did not reset backoff: %v", elapsed)
		}

		// Let the worker arm the next timer without advancing virtual time.
		l.inject(t, err)
		synctest.Wait()
		if expired(a) {
			t.Fatal("transient failure prematurely stopped the run")
		}
		start = time.Now()
		cfg.Generation++
		cfg.Bindings = cfg.Bindings[1:]
		apply(t, m, cfg)
		if !expired(a) || time.Since(start) != 0 || m.active["b"] != b || m.Active() != 1 {
			t.Fatal("revocation failed to interrupt backoff or disturbed the neighbor")
		}
		expectClosed(t, first)
		expectClosed(t, second)
	})
}

func TestAcceptFailureIsolation(t *testing.T) {
	for _, tc := range []struct {
		name     string
		err      error
		attempts int
		elapsed  time.Duration
	}{
		{"permanent", errors.New("listener failure"), 1, 0},
		{"exhaustion", &net.OpError{Op: "accept", Net: "tcp", Err: syscall.EMFILE}, 7, 315 * time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var audit bytes.Buffer
				m, cfg, l := isolationFixture(t, &audit)
				a, b := m.active["a"], m.active["b"]
				pem, err := os.ReadFile(cfg.CA.Cert)
				roots := x509.NewCertPool()
				if err != nil || !roots.AppendCertsFromPEM(pem) {
					t.Fatal("bad host CA", err)
				}
				endpoint := &worker{listener: l.fakeListener}
				old := inboundSession(t, endpoint, roots, "keep.example")
				pending := pendingTLS(t, endpoint)
				neighbor := inboundSession(t, b, roots, "keep.example")

				start := time.Now()
				for range tc.attempts {
					l.inject(t, tc.err)
				}
				select {
				case <-a.stopped:
				case <-time.After(time.Second):
					t.Fatal("faulty run did not stop")
				}
				if elapsed := time.Since(start); elapsed != tc.elapsed || m.Active() != 1 || expired(b) {
					t.Fatalf("isolation took %v, active runs: %d", elapsed, m.Active())
				}
				expectClosed(t, old)
				expectClosed(t, pending)
				synctest.Wait()
				checkIsolationEvent(t, audit.Bytes(), "tcp", tc.err, tc.attempts-1)

				cfg.Generation++
				apply(t, m, cfg)
				if m.Active() != 2 || m.active["a"] == a || m.active["b"] != b {
					t.Fatal("higher generation did not replace only the faulty listener")
				}
				pendingTLS(t, m.active["a"])

				// Exercise the original TLS connection without any upstream DNS or dial.
				if _, err := io.WriteString(neighbor, "GET / HTTP/1.1\r\nHost: other.example\r\n\r\n"); err != nil {
					t.Fatal(err)
				}
				resp, err := http.ReadResponse(bufio.NewReader(neighbor), nil)
				if err != nil || resp.StatusCode != http.StatusForbidden {
					t.Fatalf("neighbor's original TLS session failed: %v %v", resp, err)
				}
				resp.Body.Close()
			})
		})
	}
}

func checkIsolationEvent(t *testing.T, records []byte, transport string, cause error, retries int) {
	t.Helper()
	if bytes.Contains(records, []byte(cause.Error())) {
		t.Fatal("listener logs exposed the raw error")
	}
	var count int
	decoder := json.NewDecoder(bytes.NewReader(records))
	for decoder.More() {
		var record struct {
			Event, Level, VM, Run, Transport string
			Retries                          *int
		}
		if err := decoder.Decode(&record); err != nil {
			t.Fatal(err)
		}
		if record.Event == "listener_isolated" {
			count++
			if record.Level != "ERROR" || record.VM != "a" || record.Run != "run-1" || record.Transport != transport || record.Retries == nil || *record.Retries != retries {
				t.Fatalf("unexpected listener isolation event in %s", records)
			}
		}
	}
	if count != 1 {
		t.Fatalf("expected exactly one isolation event, got %d", count)
	}
}

type listenerEvents chan []byte

func (events listenerEvents) Write(p []byte) (int, error) {
	select {
	case events <- bytes.Clone(p):
	default:
	}
	return len(p), nil
}

func (events listenerEvents) next(t *testing.T) []byte {
	t.Helper()
	select {
	case record := <-events:
		return record
	case <-time.After(2 * time.Second):
		t.Fatal("missing listener event")
		return nil
	}
}

func TestUDPQuotaReleaseAndListenerIsolation(t *testing.T) {
	m, cfg := testManager(t), testConfig()
	events := make(listenerEvents, 8)
	m.logger = logging.New(events)
	cfg.CA = testCA(t)
	cfg.Limits.Node.DNS = 1
	cfg.Bindings[1].Rules.Domains = []string{"keep.example"}
	cfg.Bindings[0].Slot.DNS = "10.0.0.1"
	spec, p, err := cfg.Find("a")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Bindings = cfg.Bindings[1:]
	apply(t, m, cfg)
	b := m.active["b"]
	neighbor := pendingTLS(t, b)

	// Start a's receive loop directly. Real ingress forbids loopback guest
	// identities, so only the test socket's source check uses 127.0.0.1.
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	spec.Slot.GuestIP = "127.0.0.1"
	gw := m.gateway(spec, p, nil, cfg.Generation, cfg.Node)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	a := &worker{
		spec: spec, gateway: gw, flows: proxy.NewSessions(gw), account: gw.Budget,
		listener: &fakeListener{accept: make(chan net.Conn), done: make(chan struct{})},
		dns:      server, stopped: make(chan struct{}), cancel: cancel,
	}
	m.active["a"] = a
	m.start(ctx, a)

	client, err := net.DialUDP("udp4", nil, server.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if err := client.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	// An unlisted name gets a local REFUSED response without upstream DNS.
	query := dns.Message{Questions: []dns.Question{{
		Name: dns.MustNewName("denied.example."), Type: dns.TypeA, Class: dns.ClassINET,
	}}}
	send := func(id uint16) {
		t.Helper()
		query.ID = id
		wire, err := query.Pack()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := client.Write(wire); err != nil {
			t.Fatal(err)
		}
	}
	release, ok := b.account.TryDNS()
	if !ok {
		t.Fatal("could not fill node DNS quota")
	}
	defer release()
	send(1)
	if first := events.next(t); !bytes.Contains(first, []byte(`"event":"dns_limit"`)) {
		t.Fatalf("expected DNS quota warning, got %s", first)
	}
	release()
	send(2)
	var answer [4096]byte
	n, err := client.Read(answer[:])
	if err != nil {
		t.Fatal(err)
	}
	var msg dns.Message
	if err := msg.Unpack(answer[:n]); err != nil || !msg.Response || msg.ID != 2 || msg.RCode != dns.RCodeRefused {
		t.Fatalf("unexpected DNS response after release: %+v, %v", msg.Header, err)
	}

	// Simulate loss of just the UDP socket, with the run context still live.
	if err := server.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-a.stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("UDP failure did not drain the faulty run")
	}
	checkIsolationEvent(t, events.next(t), "udp", net.ErrClosed, 0)
	if m.Active() != 1 || expired(b) || len(m.shared) != 1 {
		t.Fatal("UDP isolation disturbed the neighbor or leaked a shared slot")
	}
	if _, err := neighbor.Write([]byte{0x03}); err != nil {
		t.Fatal("neighbor lost its original session", err)
	}
	release, ok = b.account.TryDNS()
	if !ok {
		t.Fatal("UDP handler leaked the node DNS reservation")
	}
	release()
}

func TestIsolatedListenerRecovery(t *testing.T) {
	for _, mode := range []string{"recover", "shared verification", "slot handoff"} {
		t.Run(mode, func(t *testing.T) {
			m, cfg, l := isolationFixture(t, io.Discard)
			a, b := m.active["a"], m.active["b"]
			old := pendingTLS(t, b)
			l.inject(t, net.ErrClosed)
			select {
			case <-a.stopped:
			case <-time.After(time.Second):
				t.Fatal("fault did not drain")
			}
			open := m.open
			m.open = func(ingress.Slot) (net.Listener, error) { return nil, syscall.EMFILE }
			cfg.Generation++
			if mode != "recover" {
				if mode == "shared verification" {
					m.verify = func(context.Context) error { return errors.New("lost trusted boundary") }
				} else {
					cfg.Bindings[0].Run = "new-run"
				}
				if m.Apply(t.Context(), cfg, nil) == nil || m.Active() != 0 {
					t.Fatal("isolated marker hid a shared verification or handoff failure")
				}
				expectClosed(t, old)
				return
			}
			apply(t, m, cfg)
			if m.Active() != 1 || m.active["b"] != b || !expired(m.active["a"]) {
				t.Fatal("recovery attempt disturbed healthy worker")
			}
			if _, err := old.Write([]byte{3}); err != nil {
				t.Fatal(err)
			}
			m.open = open
			cfg.Generation++
			cfg.Bindings[0].Rules.Domains = []string{"new.example"}
			apply(t, m, cfg)
			if m.Active() != 2 || m.active["a"] == a || m.active["a"].gateway.Policy.AllowsDomain("keep.example") || m.active["b"] != b {
				t.Fatal("recovery restored stale permissions")
			}
		})
	}
}

func TestIsolationDuringRenewal(t *testing.T) {
	m, cfg := testManager(t), testConfig()
	cfg.Bindings[0].ExpiresAt = time.Now().Add(time.Minute)
	apply(t, m, cfg)
	a, open := m.active["a"], m.open
	m.open = func(slot ingress.Slot) (net.Listener, error) {
		// A listener disappears after the renewal was staged, before commit.
		a.listener.Close()
		select {
		case <-a.stopped:
		case <-time.After(time.Second):
			t.Fatal("worker did not isolate")
		}
		return open(slot)
	}
	cfg.Generation++
	cfg.Bindings[0].ExpiresAt = cfg.Bindings[0].ExpiresAt.Add(time.Minute)
	cfg.Bindings[1].Rules.TCP = nil
	apply(t, m, cfg)
	if !a.isolated.Load() || m.Active() != 1 || expired(m.active["b"]) {
		t.Fatal("listener loss during renewal affected the healthy neighbor")
	}
}
