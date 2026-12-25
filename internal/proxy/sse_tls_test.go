// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gojue/agentnetfence/internal/logging"
	"github.com/gojue/agentnetfence/internal/policy"
)

func TestManagedSSETLS(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		t.Run(fmt.Sprintf("h2=%t", h2), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			const path = "/v1/chat/completions"
			s, token := syntheticService(t)
			s.Response = "sse-v1"
			s.API = []policy.APIRule{{Method: http.MethodPost, Path: path}}
			services, err := NewServices([]Service{s})
			if err != nil {
				t.Fatal(err)
			}
			replaceToken(t, s, token)

			delta := func(content string) string {
				return "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"" + content + "\"}}]}\n\n"
			}
			first := delta("ready!")
			last := delta("你好") + "data: [DONE]\n\n"
			// Each origin is blocked until the guest has read its entire first
			// event. Collecting either response until EOF would deadlock.
			safe, echo := make(chan struct{}), make(chan struct{})
			origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.URL.Path != path || (r.ProtoMajor == 2) != h2 ||
					r.Header.Get("Authorization") != "Bearer "+token.Bearer || r.Header.Get("Accept-Encoding") != "identity" {
					t.Error("unexpected upstream request or missing service credential")
				}
				if _, err := io.Copy(io.Discard, r.Body); err != nil {
					t.Error(err)
					return
				}
				w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
				w.Header().Set("X-Private-Header", "must-not-pass")
				flush := func(s string) {
					io.WriteString(w, s)
					w.(http.Flusher).Flush()
				}
				flush(first)
				bad := r.Header.Get("X-Test-Stream") == "echo"
				gate := safe
				if bad {
					gate = echo
				}
				select {
				case <-gate:
				case <-ctx.Done():
					return
				case <-r.Context().Done():
					return
				}
				if bad {
					// The credential spans events, JSON escapes and wire writes.
					flush(delta("synthetic"))
					next := delta("\\u002dcredential-")
					cut := strings.Index(next, "\\u") + 4
					flush(next[:cut])
					flush(next[cut:])
					flush(delta("1"))
				}
				io.WriteString(w, last)
			}))
			guestCert, guestRoots := tlsTestPair(t, s.Host)
			originCert, originRoots := tlsTestPair(t, s.Host)
			origin.EnableHTTP2 = h2
			origin.TLS = &tls.Config{Certificates: []tls.Certificate{originCert}}
			origin.Config.ErrorLog = discardLog
			origin.StartTLS()
			t.Cleanup(origin.Close)
			var logs bytes.Buffer
			q := logging.NewQueue(&logs, 64)
			t.Cleanup(func() { q.Close(t.Context()) })
			sessions := NewSessions(&Gateway{
				Services: services, Policy: sessionPolicy(t, policy.Rules{Domains: []string{s.Host}}),
				Signer: &tlsTestRecorder{cert: guestCert}, HTTP2: h2, roots: originRoots, Trace: q.For(s.VM, s.Run, 1),
				lookup: func(context.Context, string, string) ([]netip.Addr, error) {
					return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
				},
				dial: func(ctx context.Context, network, address string) (net.Conn, error) {
					c, err := (&net.Dialer{}).DialContext(ctx, network, origin.Listener.Addr().String())
					if err != nil {
						return nil, err
					}
					return simulatedPeer{c, netip.MustParseAddrPort(address)}, nil
				},
			})
			var client http.RoundTripper
			if h2 {
				client = connectH2(t, ctx, sessions, guestRoots)
			} else {
				transport := &http.Transport{
					TLSClientConfig: &tls.Config{RootCAs: guestRoots},
					DialContext: func(context.Context, string, string) (net.Conn, error) {
						return sessionClient(t, sessions, netip.MustParseAddrPort("93.184.216.10:443")), nil
					},
				}
				defer transport.CloseIdleConnections()
				client = transport
			}
			open := func(name string) io.ReadCloser {
				t.Helper()
				req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+s.Host+path, strings.NewReader("{\"stream\":true}"))
				if err != nil {
					t.Fatal(err)
				}
				req.Header.Set("Accept", "text/event-stream")
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("X-Test-Stream", name)
				resp, err := client.RoundTrip(req)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { resp.Body.Close() })
				if resp.StatusCode != http.StatusOK || (resp.ProtoMajor == 2) != h2 ||
					!strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") || resp.Header.Get("X-Private-Header") != "" {
					t.Fatal("unexpected SSE response headers", resp.StatusCode)
				}
				buf := make([]byte, len(first))
				if _, err := io.ReadFull(resp.Body, buf); err != nil || string(buf) != first {
					t.Fatal("first complete SSE event unavailable while upstream still open", err)
				}
				return resp.Body
			}

			// For h2 both requests share the very same guest TLS connection.
			good, bad := open("safe"), open("echo")
			// Rotation must not change the secret being checked in flight.
			rotated := token
			rotated.Bearer = "synthetic-credential-2"
			replaceToken(t, s, rotated)
			close(echo)
			if body, err := io.ReadAll(bad); len(body) != 0 || err == nil || ctx.Err() != nil {
				t.Fatal("expected stream interruption without any secret fragments or subsequent events")
			}
			close(safe)
			if body, err := io.ReadAll(good); err != nil || string(body) != last {
				t.Fatal("sibling stream lost its remaining content or completion marker", err)
			}
			if err := q.Close(ctx); err != nil || q.Lost() != 0 || !strings.Contains(logs.String(), "managed_response_denied") ||
				strings.Contains(logs.String(), "synthetic") || strings.Contains(logs.String(), "ready!") {
				t.Fatal("missing managed response denial or unsafe audit")
			}
		})
	}
}

// A model can pause longer than the upstream dial timeout between tokens.
// Use in-memory TLS and a virtual clock so this test needs no wall-time sleep.
func TestManagedSSELifetime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, token := syntheticService(t)
		s.Response = "sse-v1"
		s.API = []policy.APIRule{{Method: http.MethodPost, Path: "/chat"}}
		services, err := NewServices([]Service{s})
		if err != nil {
			t.Fatal(err)
		}
		replaceToken(t, s, token)
		cert, roots := tlsTestPair(t, s.Host)
		const first, last = "data: hello\n\n", "data: [DONE]\n\n"
		g := &Gateway{
			Services: services, Policy: sessionPolicy(t, policy.Rules{Domains: []string{s.Host}}), roots: roots,
			lookup: func(context.Context, string, string) ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
			},
			dial: func(_ context.Context, _, address string) (net.Conn, error) {
				client, origin := net.Pipe()
				go func() {
					defer origin.Close()
					conn := tls.Server(origin, &tls.Config{Certificates: []tls.Certificate{cert}})
					req, err := http.ReadRequest(bufio.NewReader(conn))
					if err != nil {
						t.Error(err)
						return
					}
					req.Body.Close()
					io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n"+first)
					time.Sleep(connectTimeout + time.Second)
					io.WriteString(conn, last)
				}()
				return simulatedPeer{client, netip.MustParseAddrPort(address)}, nil
			},
		}
		req := httptest.NewRequest(http.MethodPost, "/chat", nil)
		req.Host = s.Host
		rec := httptest.NewRecorder()
		g.forward(rec, req, netip.MustParseAddrPort("93.184.216.10:443"), s.Host)
		if rec.Code != 200 || rec.Body.String() != first+last || !rec.Flushed {
			t.Fatal("stream lost after dial timeout", rec.Code)
		}
	})
}
