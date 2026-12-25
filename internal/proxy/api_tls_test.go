// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gojue/agentnetfence/internal/logging"
	"github.com/gojue/agentnetfence/internal/policy"
)

func TestManagedAPITLS(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		t.Run(fmt.Sprintf("h2=%t", h2), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			t.Cleanup(cancel)
			s, token := syntheticService(t)
			s.Response, s.Injection = "api-v1", "x-api-key"
			s.API = []policy.APIRule{{Method: "GET", Path: "/v1/item"}}
			rules := policy.Rules{Domains: []string{s.Host}}
			if h2 {
				// Require both approvals. The run denies DELETE and the service
				// denies nested paths, even on subsequent streams of the same TLS session.
				s.Injection = "bearer"
				s.API = append(s.API, policy.APIRule{Method: "DELETE", Path: "/v1/item"})
				rules.API = []policy.APISite{{Host: s.Host, Allow: []policy.APIRule{{Method: "GET", PathPrefix: "/v1"}}}}
			}
			services, err := NewServices([]Service{s})
			if err != nil {
				t.Fatal(err)
			}
			replaceToken(t, s, token)
			next := s
			next.TokenFile += ".next"
			token.Bearer = "synthetic-credential-2"
			replaceToken(t, next, token)

			const path = "/v1/item?filter=private-query"
			const payload = `{"value":42}`
			var hits, lookups atomic.Int32
			origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				n := hits.Add(1)
				key, other, prefix := "X-Api-Key", "Authorization", ""
				if h2 {
					key, other, prefix = other, key, "Bearer "
				}
				injected := r.Header.Get(key)
				want := prefix + "synthetic-credential-1"
				if n == 3 {
					want = prefix + "synthetic-credential-2"
				}
				if r.Method != "GET" || r.URL.RequestURI() != path || r.Host != s.Host || (r.ProtoMajor == 2) != h2 ||
					r.Header.Get("X-Anf-Run") != s.Run || r.Header.Get("Cookie") != "" || r.Header.Get(other) != "" ||
					len(r.Header.Values(key)) != 1 || injected != want || r.Header.Get("Accept-Encoding") != "identity" || r.Header.Get("X_Api_Key") != "" || r.Header.Get("Api-Key") != "" {
					t.Error("unexpected API route, guest credentials or injected identity")
				}
				switch n {
				case 1:
					w.Header().Set("Content-Type", "application/json")
					io.WriteString(w, payload)
				case 2:
					// The response must be checked against the exact value used by
					// this request even if the file is replaced before the reply.
					if err := os.Rename(next.TokenFile, s.TokenFile); err != nil {
						t.Error(err)
					}
					w.Header().Set("Content-Type", "text/plain")
					io.WriteString(w, "private-prefix ")
					w.(http.Flusher).Flush()
					io.WriteString(w, injected)
				case 3:
					w.Header().Set("Content-Type", "text/plain")
					io.WriteString(w, "updated")
				}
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
				Services: services, Policy: sessionPolicy(t, rules),
				Signer: &tlsTestRecorder{cert: guestCert}, HTTP2: h2, roots: originRoots, Trace: q.For(s.VM, s.Run, 1),
				lookup: func(context.Context, string, string) ([]netip.Addr, error) {
					lookups.Add(1)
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
			for _, tc := range []struct {
				method, route string
				status        int
				body          string
			}{
				{"GET", path, 200, payload},
				{"GET", path, 502, ""},
				{"DELETE", path, 403, ""},
				{"GET", "/v1/item/private", 403, ""},
				{"GET", path, 200, "updated"},
			} {
				req, err := http.NewRequestWithContext(ctx, tc.method, "https://"+s.Host+tc.route, nil)
				if err != nil {
					t.Fatal(err)
				}
				for _, name := range []string{"X-Anf-Run", "Authorization", "X-Api-Key", "X_Api_Key", "Api-Key", "Cookie"} {
					req.Header.Set(name, "forged")
				}
				resp, err := client.RoundTrip(req)
				if err != nil {
					t.Fatal(err)
				}
				body, err := io.ReadAll(resp.Body)
				resp.Body.Close()
				if err != nil || resp.StatusCode != tc.status || tc.status == 200 && string(body) != tc.body ||
					bytes.Contains(body, []byte("private-prefix")) || bytes.Contains(body, []byte("synthetic")) ||
					strings.Contains(fmt.Sprint(resp.Header, resp.Trailer), "synthetic") {
					t.Fatalf("unexpected response or leaked data, got %d want %d", resp.StatusCode, tc.status)
				}
			}
			if hits.Load() != 3 || lookups.Load() != 3 {
				t.Fatal("denied API request reached DNS or origin")
			}
			if err := q.Close(ctx); err != nil || q.Lost() != 0 || !strings.Contains(logs.String(), "managed_response_denied") ||
				strings.Contains(logs.String(), "synthetic") || strings.Contains(logs.String(), "private-") {
				t.Fatal("missing response denial or unsafe API audit")
			}
		})
	}
}
