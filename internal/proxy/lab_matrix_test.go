// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gojue/agentnetfence/internal/issuer"
	"github.com/gojue/agentnetfence/internal/policy"
	dns "golang.org/x/net/dns/dnsmessage"
)

// The opt-in matrix replays the lab requests against the real policy engine
// and application proxy in memory. It does not test TAP, nftables or KVM.
type labCase struct {
	VM, Phase string
	Allow     bool
	Request   struct {
		ID, Kind, Host, Method, Path string
		Port                         uint16
	}
}

func TestLabMatrix(t *testing.T) {
	dir := os.Getenv("ANF_LAB_FIXTURES")
	if dir == "" {
		t.Skip("set ANF_LAB_FIXTURES to an isolated fixture directory")
	}
	read := func(base string) []byte {
		data, err := os.ReadFile(filepath.Join(dir, base))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	trusted := func(name string) *x509.CertPool {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(read(name)) {
			t.Fatal(name)
		}
		return pool
	}
	leaf, err := tls.X509KeyPair(read("origin.crt"), read("origin.key"))
	if err != nil {
		t.Fatal(err)
	}
	signer, err := issuer.Load(filepath.Join(dir, "host.crt"), filepath.Join(dir, "host.key"))
	if err != nil {
		t.Fatal(err)
	}
	roots := trusted("origin-ca.crt")
	guest := trusted("ca.pem")
	var plan []labCase
	if err := json.Unmarshal(read("plan.json"), &plan); err != nil || len(plan) != 53 {
		t.Fatalf("plan: %v (%d)", err, len(plan))
	}
	var records []map[string]any
	for i, c := range plan {
		req := c.Request
		t.Run(fmt.Sprintf("%02d_%s_%s_%s", i, c.Phase, c.VM, req.Kind), func(t *testing.T) {
			var cfg struct {
				Deny, Internal []string
				Bindings       []struct {
					VM    string
					Rules policy.Rules
				}
			}
			if err := json.Unmarshal(read(c.Phase+".json"), &cfg); err != nil {
				t.Fatal(err)
			}
			var p *policy.Policy
			for _, b := range cfg.Bindings {
				if b.VM == c.VM {
					var e error
					p, e = policy.Compile(b.Rules, cfg.Deny, cfg.Internal)
					if e != nil {
						t.Fatal(e)
					}
				}
			}
			if p == nil {
				t.Fatal("unknown VM")
			}
			dst := netip.AddrPortFrom(netip.MustParseAddr("10.77.0.2"), req.Port)
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			deadline, _ := ctx.Deadline()
			hit := make(chan string, 2)
			dialed := make(chan string, 2)
			g := &Gateway{Policy: p, Signer: signer, roots: roots,
				lookup: func(_ context.Context, network, name string) ([]netip.Addr, error) {
					if name != req.Host+"." {
						return nil, errors.New("unexpected DNS query")
					}
					return []netip.Addr{dst.Addr()}, nil
				},
				dial: func(_ context.Context, network, address string) (net.Conn, error) {
					dialed <- address
					if address != dst.String() {
						return nil, errors.New("unexpected target")
					}
					up, service := net.Pipe()
					_ = service.SetDeadline(deadline)
					go func() {
						defer service.Close()
						var s net.Conn = service
						if req.Kind == "https" {
							s = tls.Server(service, &tls.Config{Certificates: []tls.Certificate{leaf}})
						}
						reader := bufio.NewReader(s)
						if req.Kind == "tcp" {
							id, e := reader.ReadString('\n')
							if e == nil {
								hit <- strings.TrimSpace(id)
								io.WriteString(s, id)
							}
							return
						}
						r, e := http.ReadRequest(reader)
						if e != nil {
							return
						}
						hit <- r.Header.Get("X-Test-ID")
						r.Body.Close()
						if r.RequestURI != req.Path || r.Method != req.Method || r.Host != req.Host {
							return
						}
						io.WriteString(s, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
					}()
					return tlsTestPeer{up, dst, bufio.NewReaderSize(up, 32<<10)}, nil
				}}
			route := string(p.Route(dst))
			allowed := false
			if req.Kind == "dns" {
				route = "local_dns"
				query := dnsQuery(t, req.Host+".", dns.TypeA, dns.ClassINET)
				var msg dns.Message
				if err := msg.Unpack(g.DNSAnswer(ctx, query)); err != nil {
					t.Fatal(err)
				}
				if msg.RCode != dns.RCodeRefused && msg.RCode != dns.RCodeSuccess {
					t.Fatal(msg.RCode)
				}
				allowed = msg.RCode == dns.RCodeSuccess
				if allowed {
					if len(msg.Answers) != 1 || msg.Answers[0].Body.(*dns.AResource).A != dst.Addr().As4() {
						t.Fatal("bad DNS answer")
					}
				}
			} else {
				client, server := net.Pipe()
				_ = client.SetDeadline(deadline)
				done := make(chan struct{})
				go func() { defer close(done); g.Handle(ctx, server, dst) }()
				var wire net.Conn = client
				if req.Kind == "https" {
					wire = tls.Client(client, &tls.Config{ServerName: req.Host, RootCAs: guest, NextProtos: []string{"http/1.1"}})
				}
				if req.Kind == "tcp" {
					if _, e := io.WriteString(wire, req.ID+"\n"); e == nil {
						line, e := bufio.NewReader(wire).ReadString('\n')
						allowed = e == nil && line == req.ID+"\n"
					}
				} else {
					_, e := fmt.Fprintf(wire, "%s %s HTTP/1.1\r\nHost: %s\r\nX-Test-ID: %s\r\nConnection: close\r\n\r\n", req.Method, req.Path, req.Host, req.ID)
					if e == nil {
						r, e := http.ReadResponse(bufio.NewReader(wire), nil)
						if e == nil {
							body, e := io.ReadAll(r.Body)
							r.Body.Close()
							allowed = e == nil && r.StatusCode == 200 && string(body) == "ok"
						}
					}
				}
				client.Close()
				select {
				case <-done:
				case <-ctx.Done():
					t.Fatal("no completion")
				}
			}
			expected := 0
			if c.Allow && req.Kind != "dns" {
				expected = 1
			}
			ok := ctx.Err() == nil && allowed == c.Allow && len(hit) == expected && len(dialed) == expected
			n := len(hit)
			if n == 1 {
				ok = ok && <-hit == req.ID
			}
			records = append(records, map[string]any{"mode": "memory", "case": c, "route": route, "allowed": allowed, "upstream_dials": len(dialed), "receipts": n, "passed": ok})
			if !ok {
				t.Errorf("allowed=%v want=%v dials=%d receipts=%d", allowed, c.Allow, len(dialed), n)
			}
		})
	}
	result, err := json.MarshalIndent(records, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "memory-results.json"), result, 0600); err != nil {
		t.Fatal(err)
	}
}
