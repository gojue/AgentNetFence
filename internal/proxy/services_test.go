// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gojue/agentnetfence/internal/logging"
	"github.com/gojue/agentnetfence/internal/policy"
)

func syntheticService(t *testing.T) (Service, serviceToken) {
	t.Helper()
	s := Service{VM: "vm-test", Run: "run-test", Ref: "ref", Host: tlsTestHost, Scope: "ack", Response: "ack-v1", TokenFile: filepath.Join(t.TempDir(), "private"), Check: "allow"}
	return s, serviceToken{VM: s.VM, Run: s.Run, Audience: s.Host, Scope: s.Scope, NotBefore: time.Now().Add(-time.Minute), ExpiresAt: time.Now().Add(time.Minute), Bearer: "synthetic-credential-1"}
}

func replaceToken(t *testing.T, s Service, token serviceToken) {
	t.Helper()
	data, err := json.Marshal(token)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.TokenFile+".tmp", data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(s.TokenFile+".tmp", s.TokenFile); err != nil {
		t.Fatal(err)
	}
}

func TestManagedCredentialBoundary(t *testing.T) {
	s, original := syntheticService(t)
	for label, change := range map[string]func(*serviceToken){
		"vm":       func(t *serviceToken) { t.VM = "other" },
		"run":      func(t *serviceToken) { t.Run = "other" },
		"audience": func(t *serviceToken) { t.Audience = h2Other },
		"scope":    func(t *serviceToken) { t.Scope = "other" },
		"early":    func(t *serviceToken) { t.NotBefore = time.Now().Add(time.Hour) },
		"expired":  func(t *serviceToken) { t.ExpiresAt = time.Now().Add(-time.Second) },
		"invalid":  func(t *serviceToken) { t.Bearer += "\r\nX-Other: forged" },
	} {
		t.Run(label, func(t *testing.T) {
			token := original
			change(&token)
			replaceToken(t, s, token)
			header := make(http.Header)
			if _, err := s.inject(t.Context(), header); err != errCredential || len(header) != 0 {
				t.Fatal("invalid credential produced identity headers")
			}
		})
	}
	replaceToken(t, s, original)
	if err := os.Chmod(s.TokenFile, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := s.inject(t.Context(), make(http.Header)); err != errCredential {
		t.Fatal("world-readable file accepted")
	}
	replaceToken(t, s, original)
	if err := os.Rename(s.TokenFile, s.TokenFile+".source"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(s.TokenFile+".source", s.TokenFile); err != nil {
		t.Fatal(err)
	}
	if _, err := s.inject(t.Context(), make(http.Header)); err != errCredential {
		t.Fatal("symlink accepted")
	}
}

func TestManagedResponseContract(t *testing.T) {
	s, _ := syntheticService(t)
	for label, change := range map[string]func(*http.Response){
		"cookie":        func(r *http.Response) { r.Header.Set("Set-Cookie", "session=synthetic") },
		"authorization": func(r *http.Response) { r.Header.Set("Authorization", "Bearer synthetic") },
		"new token":     func(r *http.Response) { r.Header.Set("X-Token", "synthetic") },
		"redirect":      func(r *http.Response) { r.StatusCode = 302; r.Header.Set("Location", "/other") },
		"error":         func(r *http.Response) { r.StatusCode = 500 },
		"encoded":       func(r *http.Response) { r.Header.Set("Content-Encoding", "gzip") },
		"stream":        func(r *http.Response) { r.ContentLength = -1 },
		"trailer":       func(r *http.Response) { r.Trailer = http.Header{"X-Token": {"secret"}} },
		"body":          func(r *http.Response) { r.Body = io.NopCloser(strings.NewReader("no")) },
		"echo":          func(r *http.Response) { r.Body = io.NopCloser(strings.NewReader("oksynthetic-credential")) },
	} {
		t.Run(label, func(t *testing.T) {
			r := &http.Response{StatusCode: 200, ContentLength: 2, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("ok"))}
			change(r)
			defer r.Body.Close()
			if s.clean(r) != errResponse {
				t.Fatal("unsupported response accepted")
			}
		})
	}
}

func TestManagedCheck(t *testing.T) {
	for _, tc := range []struct {
		name, mode string
		result     CheckResult
		status     int
	}{
		{"direct", "reply_204", CheckReply, 204},
		{"not approved", "allow", CheckReply, 403},
		{"unknown output", "allow", "rewrite", 403},
		{"denied", "allow", CheckDeny, 403},
		{"panic", "allow", CheckAllow, 403},
		{"timeout", "allow", CheckAllow, 403},
		{"error", "allow", CheckAllow, 403},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _ := syntheticService(t)
			s.Check = tc.mode
			reg, err := NewServices([]Service{s})
			if err != nil {
				t.Fatal(err)
			}
			var calls atomic.Int32
			checked := reg.WithChecker(func(ctx context.Context, in CheckInput) (CheckResult, error) {
				calls.Add(1)
				if in.VM != s.VM || in.Run != s.Run || in.Host != s.Host || in.Scope != s.Scope || in.Method != "GET" {
					return CheckDeny, errors.New("wrong identity")
				}
				in.Host = h2Other // Value only. The caller's authority must not change.
				switch tc.name {
				case "timeout":
					<-ctx.Done()
				case "panic":
					panic("private")
				case "error":
					return CheckAllow, errors.New("private")
				}
				return tc.result, nil
			})
			var trace []logging.Traffic
			g := &Gateway{Services: checked, Policy: sessionPolicy(t, policy.Rules{Domains: []string{s.Host}}),
				Trace: func(row logging.Traffic) { trace = append(trace, row) },
				lookup: func(context.Context, string, string) ([]netip.Addr, error) {
					t.Fatal("nonforwarding check reached DNS")
					return nil, nil
				}}
			req := httptest.NewRequest("GET", "/", nil)
			req.Host = s.Host
			w := httptest.NewRecorder()
			g.forward(w, req, netip.MustParseAddrPort("93.184.216.10:443"), s.Host)
			if w.Code != tc.status || req.Host != s.Host || calls.Load() != 1 || strings.Contains(w.Body.String(), "private") ||
				len(trace) != 1 || trace[0].Request == 0 || trace[0].Response != "gateway" || trace[0].Dial != "none" ||
				trace[0].Status != tc.status || tc.status == 204 && (trace[0].Event != "managed_reply" || w.Body.Len() != 0) {
				t.Fatal("check was repeated, unbounded or changed the request", w.Code, trace)
			}
		})
	}
}

func TestManagedTLS(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		t.Run(fmt.Sprintf("h2=%t", h2), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
			t.Cleanup(cancel)
			s, token := syntheticService(t)
			services, err := NewServices([]Service{s})
			if err != nil {
				t.Fatal(err)
			}
			guestCert, guestRoots := tlsTestPair(t, s.Host)
			originCert, originRoots := tlsTestPair(t, s.Host)
			var active atomic.Int32
			origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				n := active.Add(1)
				stamp, err := time.Parse(time.RFC3339Nano, r.Header.Get("X-Anf-Time"))
				if err != nil || time.Since(stamp) > time.Minute || r.Host != s.Host || r.URL.RequestURI() != "/ok?test=1" ||
					r.Header.Get("X-Anf-Run") != s.Run || r.Header.Get("X-Anf-Vm") != s.VM || r.Header.Get("X-Anf-Scope") != s.Scope ||
					r.Header.Get("X-Anf-Extra") != "" || r.Header.Get("X_Anf_Run") != "" || r.Header.Get("Cookie") != "" || r.Header.Get("X-Agent-Mark") != "" ||
					r.Header.Get("Authorization") != fmt.Sprintf("Bearer synthetic-credential-%d", n) || (r.ProtoMajor == 2) != h2 {
					t.Error("wrong identity, credential, routing or protocol")
				}
				if n == 2 {
					w.Header().Set("Set-Cookie", "synthetic")
					io.WriteString(w, "synthetic-credential-2")
					return
				}
				w.Header().Set("Content-Length", "2")
				io.WriteString(w, "ok")
			}))
			origin.EnableHTTP2 = h2
			origin.TLS = &tls.Config{Certificates: []tls.Certificate{originCert}}
			origin.Config.ErrorLog = discardLog
			origin.StartTLS()
			t.Cleanup(origin.Close)
			var logs bytes.Buffer
			q := logging.NewQueue(&logs, 64)
			t.Cleanup(func() { q.Close(t.Context()) })
			g := &Gateway{Services: services, Policy: sessionPolicy(t, policy.Rules{Domains: []string{s.Host}}),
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
				}}
			sessions := NewSessions(g)
			var client http.RoundTripper
			if h2 {
				client = connectH2(t, ctx, sessions, guestRoots)
			} else {
				raw := sessionClient(t, sessions, netip.MustParseAddrPort("93.184.216.10:443"))
				secure := tls.Client(raw, &tls.Config{RootCAs: guestRoots, ServerName: s.Host, NextProtos: []string{"http/1.1"}})
				if err := secure.HandshakeContext(ctx); err != nil {
					t.Fatal(err)
				}
				reader := bufio.NewReader(secure)
				client = roundTrip(func(req *http.Request) (*http.Response, error) {
					if err := req.Write(secure); err != nil {
						return nil, err
					}
					return http.ReadResponse(reader, req)
				})
			}
			for i, status := range []int{200, 502} {
				token.Bearer = fmt.Sprintf("synthetic-credential-%d", i+1)
				replaceToken(t, s, token)
				req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+s.Host+"/ok?test=1", nil)
				if err != nil {
					t.Fatal(err)
				}
				for _, name := range []string{"X-Anf-Run", "X_Anf_Run", "X-Anf-Extra", "X-Agent-Mark", "Authorization", "Cookie"} {
					req.Header.Set(name, "forged")
				}
				resp, err := client.RoundTrip(req)
				if err != nil {
					t.Fatal(err)
				}
				body, err := io.ReadAll(resp.Body)
				resp.Body.Close()
				if err != nil || resp.StatusCode != status || resp.Header.Get("Set-Cookie") != "" || bytes.Contains(body, []byte("synthetic")) ||
					i == 0 && string(body) != "ok" {
					t.Fatal("missing clean acknowledgement or private data returned", resp.StatusCode, err)
				}
			}
			if active.Load() != 2 {
				t.Fatal("unexpected credential delivery count")
			}
			if err := q.Close(ctx); err != nil || q.Lost() != 0 || bytes.Contains(logs.Bytes(), []byte("synthetic")) ||
				!bytes.Contains(logs.Bytes(), []byte("managed_response_denied")) {
				t.Fatal("missing response denial or unsafe audit")
			}
		})
	}
}

func TestAPIContractAdmission(t *testing.T) {
	s, tok := syntheticService(t)
	s.Response = "api-v1"
	if err := s.Validate(); err == nil {
		t.Fatal("unscoped credential")
	}
	s.API = []policy.APIRule{{Method: "POST", Path: "/v1/run"}}
	s.Injection = "untrusted-header"
	if err := s.Validate(); err == nil {
		t.Fatal("unsupported injection target")
	}
	s.Injection = "api-key"
	reg, err := NewServices([]Service{s})
	if err != nil {
		t.Fatal(err)
	}
	s.API[0].Method = "DELETE"
	if !reg.AllowsRequest(s.Host, httptest.NewRequest("POST", "/v1/run", nil)) || reg.AllowsRequest(s.Host, httptest.NewRequest("DELETE", "/v1/run", nil)) {
		t.Fatal("service approval mutated after installation")
	}
	replaceToken(t, s, tok)
	h := http.Header{"Api_key": {"guest"}, "Authorization": {"guest"}}
	secret, err := s.inject(t.Context(), h)
	if err != nil || h.Get("Api-Key") != tok.Bearer || secret != tok.Bearer || h.Get("Authorization") != "" || h.Get("Api_key") != "" {
		t.Fatal("API key delivery failed")
	}
}
