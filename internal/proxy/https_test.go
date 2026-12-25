// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gojue/agentnetfence/internal/logging"
	"github.com/gojue/agentnetfence/internal/policy"
)

const tlsTestHost = "app.example.test"

// Each call creates an independent, in-memory trust domain.
func tlsTestPair(t *testing.T, name string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	caKey, leafKey := key(), key()
	now := time.Now()
	ca := &x509.Certificate{
		Subject:   pkix.Name{CommonName: "Synthetic CA"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err = x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	leaf := &x509.Certificate{
		NotBefore: ca.NotBefore, NotAfter: ca.NotAfter,
		DNSNames: []string{name}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err = x509.CreateCertificate(rand.Reader, leaf, ca, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: leafKey}, roots
}

type tlsTestPeer struct {
	net.Conn
	addr   netip.AddrPort
	reader *bufio.Reader
}

// Read ahead the origin's whole TLS flight. A synchronous net.Pipe cannot
// drain its last records while the client is sending a certificate alert.
func (p tlsTestPeer) Read(b []byte) (int, error) { return p.reader.Read(b) }

func (p tlsTestPeer) RemoteAddr() net.Addr { return net.TCPAddrFromAddrPort(p.addr) }

type tlsTestRecorder struct {
	cert                                              tls.Certificate
	signed, lookups, dials, marked, injected, cleaned atomic.Int32
}

func (r *tlsTestRecorder) Certificate(host string) (*tls.Certificate, error) {
	r.signed.Add(1)
	if host != tlsTestHost {
		return nil, errors.New("unexpected signing request")
	}
	return &r.cert, nil
}

func (r *tlsTestRecorder) Mark(_ context.Context, host string, h http.Header) error {
	r.marked.Add(1)
	if host != tlsTestHost || h.Get("X-Agent-Mark") != "" {
		return errors.New("wrong host or untrusted mark retained")
	}
	h.Set("X-Agent-Mark", "verified")
	return nil
}

func (r *tlsTestRecorder) Inject(_ context.Context, host string, h http.Header) error {
	r.injected.Add(1)
	if host != tlsTestHost || h.Get("X-Agent-Mark") != "verified" {
		return errors.New("incorrect injection context")
	}
	h.Set("Authorization", "synthetic")
	return nil
}

func (r *tlsTestRecorder) Clean(_ context.Context, host string, resp *http.Response) error {
	r.cleaned.Add(1)
	if host != tlsTestHost || resp.Header.Get("X-Test-Private") != "synthetic" {
		return errors.New("unexpected upstream response")
	}
	resp.Header.Del("X-Test-Private")
	return nil
}

// Exactly one synthetic origin exchange. Close the pipe directly so neither
// end waits for close_notify on a synchronous in-memory transport.
func tlsTestOrigin(ctx context.Context, c net.Conn, cert tls.Certificate) error {
	defer c.Close()
	conn := tls.Server(c, &tls.Config{
		Certificates: []tls.Certificate{cert}, SessionTicketsDisabled: true,
		NextProtos: []string{"http/1.1"}, MinVersion: tls.VersionTLS12,
	})
	if err := conn.HandshakeContext(ctx); err != nil {
		return err
	}
	req, err := http.ReadRequest(bufio.NewReader(conn))
	if err != nil {
		return err
	}
	defer req.Body.Close()
	if conn.ConnectionState().ServerName != tlsTestHost || req.Host != tlsTestHost ||
		req.Method != http.MethodGet || req.RequestURI != "/info?q=1" ||
		req.Header.Get("X-Agent-Mark") != "verified" || req.Header.Get("Authorization") != "synthetic" {
		return errors.New("unexpected TLS origin or request")
	}
	_, err = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-Test-Private: synthetic\r\nConnection: close\r\n\r\nok")
	return err
}

func TestHTTPSGateway(t *testing.T) {
	const other = "other.example.test"
	exact := sessionPolicy(t, policy.Rules{Domains: []string{tlsTestHost, other}})
	wildcard := sessionPolicy(t, policy.Rules{Domains: []string{"*.example.test"}})
	// The guest's original destination differs from the trusted DNS answer.
	dst := netip.MustParseAddrPort("93.184.216.10:443")
	resolved := netip.MustParseAddrPort("93.184.216.34:443")
	guestCert, guestRoots := tlsTestPair(t, tlsTestHost)
	originCert, originRoots := tlsTestPair(t, tlsTestHost)
	wrongName, wrongNameRoots := tlsTestPair(t, other)

	for _, tc := range []struct {
		name, sni, host string
		policy          *policy.Policy
		origin          tls.Certificate
		roots           *x509.CertPool
		status          int // zero means TLS must fail before an HTTP request
	}{
		{"independent TLS legs", tlsTestHost, tlsTestHost, exact, originCert, originRoots, 200},
		{"allowed SNI but conflicting allowed Host", tlsTestHost, other, exact, originCert, originRoots, 403},
		{"wrong origin SAN", tlsTestHost, tlsTestHost, exact, wrongName, wrongNameRoots, 502},
		{"untrusted origin CA", tlsTestHost, tlsTestHost, exact, originCert, wrongNameRoots, 502},
		{"unlisted SNI", "denied.example.test", tlsTestHost, exact, originCert, originRoots, 0},
		{"wildcard signs concrete SNI", tlsTestHost, tlsTestHost, wildcard, originCert, originRoots, 200},
		{"wildcard conflicting Host", tlsTestHost, other, wildcard, originCert, originRoots, 403},
		{"wildcard excludes apex", "example.test", tlsTestHost, wildcard, originCert, originRoots, 0},
		{"literal wildcard SNI", "*.example.test", tlsTestHost, wildcard, originCert, originRoots, 0},
		{"wildcard wrong origin SAN", tlsTestHost, tlsTestHost, wildcard, wrongName, wrongNameRoots, 502},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
			defer cancel()
			deadline, _ := ctx.Deadline()
			r := &tlsTestRecorder{cert: guestCert}
			var audits bytes.Buffer
			q := logging.NewQueue(&audits, 8)
			defer q.Close(t.Context())
			if err := q.SetDomainMode("plain"); err != nil {
				t.Fatal(err)
			}
			originDone := make(chan error, 1)
			g := &Gateway{
				Policy: tc.policy, Signer: r, Hooks: r, roots: tc.roots, Trace: q.For("vm", "run", 42),
				lookup: func(_ context.Context, network, name string) ([]netip.Addr, error) {
					r.lookups.Add(1)
					if network != "ip" || name != tlsTestHost+"." {
						return nil, errors.New("unexpected DNS lookup")
					}
					return []netip.Addr{resolved.Addr()}, nil
				},
				dial: func(_ context.Context, network, address string) (net.Conn, error) {
					if r.dials.Add(1) != 1 || network != "tcp4" || address != resolved.String() {
						return nil, errors.New("unexpected origin dial")
					}
					up, origin := net.Pipe()
					_ = origin.SetDeadline(deadline)
					go func() { originDone <- tlsTestOrigin(ctx, origin, tc.origin) }()
					return tlsTestPeer{up, resolved, bufio.NewReaderSize(up, 32<<10)}, nil
				},
			}
			guest, incoming := net.Pipe()
			defer guest.Close()
			_ = guest.SetDeadline(deadline)
			done := make(chan struct{})
			go func() {
				defer close(done)
				g.Handle(ctx, incoming, dst)
			}()
			client := tls.Client(guest, &tls.Config{
				RootCAs: guestRoots, ServerName: tc.sni, MinVersion: tls.VersionTLS12,
				NextProtos: []string{"http/1.1"},
			})
			err := client.HandshakeContext(ctx)
			if tc.status == 0 {
				if err == nil || ctx.Err() != nil {
					t.Fatalf("expected immediate TLS denial, got %v", err)
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				if _, err := fmt.Fprintf(client, "GET /info?q=1 HTTP/1.1\r\nHost: %s\r\nX-Agent-Mark: forged\r\nConnection: close\r\n\r\n", tc.host); err != nil {
					t.Fatal(err)
				}
				resp, err := http.ReadResponse(bufio.NewReader(client), nil)
				if err != nil {
					t.Fatal(err)
				}
				body, err := io.ReadAll(resp.Body)
				resp.Body.Close()
				if err != nil || resp.StatusCode != tc.status || resp.Header.Get("X-Test-Private") != "" || tc.status == 200 && string(body) != "ok" {
					t.Fatalf("status=%d body=%q err=%v", resp.StatusCode, body, err)
				}
			}
			guest.Close()
			select {
			case <-done:
			case <-ctx.Done():
				t.Fatal("gateway did not finish")
			}
			if err := q.Close(t.Context()); err != nil {
				t.Fatal(err)
			}
			var row map[string]any
			if err := json.NewDecoder(&audits).Decode(&row); err != nil {
				t.Fatal(err)
			}
			var name, sni any = tc.host, tc.sni
			action, reason, stage := "allow", "DOMAIN_ALLOWED", "http_forward"
			switch tc.status {
			case 0:
				name, action, reason, stage = tc.sni, "deny", "DOMAIN_NOT_ALLOWED", "tls_sni"
				if tc.sni == "*.example.test" {
					name, sni, reason = nil, nil, "SNI_INVALID"
				}
			case 403:
				action, reason, stage = "deny", "SNI_HOST_MISMATCH", "http_host"
			case 502:
				action, reason, stage = "error", "CERT_VERIFY_FAILED", "upstream_tls"
			}
			if row["domain"] != name || row["sni"] != sni || row["action"] != action ||
				row["reason_code"] != reason || row["stage"] != stage {
				t.Fatal(row)
			}
			var signing, dialing, hooks int32
			if tc.status != 0 {
				signing = 1
			}
			if tc.status == 200 || tc.status == 502 {
				dialing = 1
				select {
				case err := <-originDone:
					if (err == nil) != (tc.status == 200) {
						t.Fatalf("unexpected origin result: %v", err)
					}
				case <-ctx.Done():
					t.Fatal("origin did not finish")
				}
			}
			if tc.status == 200 {
				hooks = 1
			}
			got := [6]int32{r.signed.Load(), r.lookups.Load(), r.dials.Load(), r.marked.Load(), r.injected.Load(), r.cleaned.Load()}
			if want := [6]int32{signing, dialing, dialing, hooks, hooks, hooks}; got != want {
				t.Fatalf("sign/resolve/dial/mark/inject/clean = %v, want %v", got, want)
			}
		})
	}
}
