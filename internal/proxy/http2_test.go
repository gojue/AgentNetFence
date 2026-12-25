// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gojue/agentnetfence/internal/budget"
	"github.com/gojue/agentnetfence/internal/logging"
	"github.com/gojue/agentnetfence/internal/policy"
	"golang.org/x/net/http2"
)

const h2Other = "other.example.test"

// A single uncompressed gRPC message with an empty protobuf payload.
var grpcFrame = []byte{0, 0, 0, 0, 0}

type h2Recorder struct {
	*tlsTestRecorder
	trailers atomic.Int32
}

func (h *h2Recorder) Inject(_ context.Context, host string, header http.Header) error {
	if host != tlsTestHost || header.Get("X-Agent-Mark") != "verified" {
		return errors.New("injection on wrong request")
	}
	header.Set("Authorization", fmt.Sprintf("synthetic-%d", h.injected.Add(1)))
	return nil
}

func (h *h2Recorder) Clean(_ context.Context, host string, resp *http.Response) error {
	if host != tlsTestHost {
		return errors.New("invalid cleanup context")
	}
	if resp.Header.Get("Grpc-Status") != "" {
		h.trailers.Add(1)
	} else {
		h.cleaned.Add(1)
	}
	resp.Header.Del("X-Private")
	resp.Header.Del("X-Private-Header")
	return nil
}

type h2Fixture struct {
	ctx     context.Context
	g       *Gateway
	s       *Sessions
	client  *http2.ClientConn
	hooks   *h2Recorder
	hits    atomic.Int32
	stopped chan string
	mu      sync.Mutex
	rows    []logging.Traffic
}

// Both TLS legs use real IPv4 loopback TCP. Only the transparent destination,
// trusted DNS answers and corresponding peer addresses are simulated.
func newH2Fixture(t *testing.T, upstreamH2 bool, requests int) *h2Fixture {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	guestCert, guestRoots := tlsTestPair(t, tlsTestHost)
	originCert, originRoots := tlsTestPair(t, tlsTestHost)
	h := &h2Fixture{ctx: ctx, hooks: &h2Recorder{tlsTestRecorder: &tlsTestRecorder{cert: guestCert}}, stopped: make(chan string, 8)}
	svc := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := h.hits.Add(1)
		body, err := io.ReadAll(r.Body)
		if r.ProtoMajor != 2 || r.TLS == nil || r.TLS.NegotiatedProtocol != "h2" || r.TLS.ServerName != tlsTestHost ||
			r.Host != tlsTestHost || r.Header.Get("X-Agent-Mark") != "verified" || r.Header.Get("X-Sandbox-Identity") != "" ||
			r.Header.Get("Authorization") != fmt.Sprintf("synthetic-%d", id) || r.Header.Get("Te") != "trailers" ||
			err != nil || !bytes.Equal(body, grpcFrame) {
			t.Error("unexpected upstream stream, credential or message")
			http.Error(w, "refused", 400)
			return
		}
		w.Header().Set("Content-Type", "application/grpc")
		w.Header().Set("X-Private-Header", "synthetic")
		w.Header().Set("Trailer", "Grpc-Status, Grpc-Message, X-Private")
		w.Write(grpcFrame)
		w.(http.Flusher).Flush()
		if strings.HasPrefix(r.URL.Path, "/hold") {
			select {
			case <-r.Context().Done():
				h.stopped <- r.URL.Path
			case <-ctx.Done():
			}
			return
		}
		w.Header().Set("Grpc-Status", "0")
		w.Header().Set("Grpc-Message", "completed")
		w.Header().Set("X-Private", "synthetic-tail")
	}))
	svc.EnableHTTP2 = upstreamH2
	svc.TLS = &tls.Config{Certificates: []tls.Certificate{originCert}, MinVersion: tls.VersionTLS12}
	svc.Config.ErrorLog = discardLog
	svc.StartTLS()
	t.Cleanup(svc.Close)
	t.Cleanup(cancel)
	h.g = &Gateway{
		HTTP2: true, Policy: sessionPolicy(t, policy.Rules{Domains: []string{tlsTestHost, h2Other}}),
		Budget: budget.New(budget.Config{Run: budget.Limits{Requests: requests}}).For("tenant", "vm", "run"),
		Signer: h.hooks, Hooks: h.hooks, roots: originRoots,
		Trace: func(row logging.Traffic) {
			h.mu.Lock()
			defer h.mu.Unlock()
			h.rows = append(h.rows, row)
		},
		lookup: func(_ context.Context, network, name string) ([]netip.Addr, error) {
			if network != "ip" || name != tlsTestHost+"." {
				return nil, errors.New("unexpected DNS lookup")
			}
			ip := "93.184.216.35"
			if h.hooks.lookups.Add(1) == 1 {
				ip = "93.184.216.34"
			}
			return []netip.Addr{netip.MustParseAddr(ip)}, nil
		},
		dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			h.hooks.dials.Add(1)
			if network != "tcp4" || address != "93.184.216.34:443" && address != "93.184.216.35:443" {
				return nil, errors.New("unexpected peer")
			}
			c, err := (&net.Dialer{}).DialContext(ctx, network, svc.Listener.Addr().String())
			if err != nil {
				return nil, err
			}
			return simulatedPeer{c, netip.MustParseAddrPort(address)}, nil
		},
	}
	h.s = NewSessions(h.g)
	h.client = connectH2(t, ctx, h.s, guestRoots)
	return h
}

func connectH2(t *testing.T, parent context.Context, sessions *Sessions, guestRoots *x509.CertPool) *http2.ClientConn {
	t.Helper()
	ctx, cancel := context.WithCancel(parent)
	t.Cleanup(cancel)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	raw, err := (&net.Dialer{}).DialContext(ctx, "tcp4", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { raw.Close() })
	conn, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	handle := sessions.Accept(ctx, conn, netip.MustParseAddrPort("93.184.216.10:443"))
	go func() { defer close(done); handle() }()
	t.Cleanup(func() {
		cancel()
		raw.Close()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Error("h2 connection did not drain")
		}
	})
	secure := tls.Client(raw, &tls.Config{ServerName: tlsTestHost, RootCAs: guestRoots, NextProtos: []string{"h2", "http/1.1"}})
	if err := secure.HandshakeContext(ctx); err != nil || secure.ConnectionState().NegotiatedProtocol != "h2" {
		t.Fatal("missing guest-side h2 negotiation", err)
	}
	client, err := (&http2.Transport{}).NewClientConn(secure)
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func (h *h2Fixture) request(t *testing.T, ctx context.Context, host, path string, status int) *http.Response {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+tlsTestHost+path, bytes.NewReader(grpcFrame))
	if err != nil {
		t.Fatal(err)
	}
	req.Host = host
	req.Header.Set("Content-Type", "application/grpc+proto")
	req.Header.Set("Te", "trailers")
	req.Header.Set("X-Agent-Mark", "forged")
	req.Header.Set("X-Sandbox-Identity", "forged")
	req.Header.Set("Authorization", "forged")
	resp, err := h.client.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	if resp.ProtoMajor != 2 || resp.StatusCode != status || resp.Header.Get("X-Private-Header") != "" {
		t.Fatalf("unexpected h2 result %d, want %d, or dirty headers", resp.StatusCode, status)
	}
	if status == 200 {
		var frame [5]byte
		if _, err := io.ReadFull(resp.Body, frame[:]); err != nil || !bytes.Equal(frame[:], grpcFrame) {
			t.Fatal("gRPC message not streamed", err)
		}
	}
	if status != 200 || !strings.HasPrefix(path, "/hold") {
		if _, err := io.Copy(io.Discard, resp.Body); err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if status == 200 && (resp.Trailer.Get("Grpc-Status") != "0" || resp.Trailer.Get("Grpc-Message") != "completed" ||
			resp.Trailer.Get("X-Private") != "") {
			t.Fatal("gRPC trailers lost or not cleaned")
		}
	}
	return resp
}

func (h *h2Fixture) stoppedStream(t *testing.T, want string) {
	t.Helper()
	select {
	case path := <-h.stopped:
		if path != want {
			t.Fatalf("stopped %q, want %q", path, want)
		}
	case <-h.ctx.Done():
		t.Fatal("cancellation did not reach origin")
	}
}

func TestHTTP2Streams(t *testing.T) {
	h := newH2Fixture(t, true, 2)
	ctx, cancel := context.WithCancel(h.ctx)
	defer cancel()
	h.request(t, ctx, tlsTestHost, "/hold", 200)
	for _, authority := range []string{h2Other, "missing.example.test", tlsTestHost + ":8443"} {
		h.request(t, h.ctx, authority, "/denied", 403)
	}
	h.request(t, h.ctx, tlsTestHost+":443", "/ok", 200)
	cancel()
	h.stoppedStream(t, "/hold")
	h.request(t, h.ctx, tlsTestHost, "/after", 200)
	if h.hooks.signed.Load() != 1 || h.hooks.lookups.Load() != 3 || h.hooks.dials.Load() != 3 ||
		h.hooks.marked.Load() != 3 || h.hooks.injected.Load() != 3 || h.hooks.cleaned.Load() != 3 ||
		h.hooks.trailers.Load() != 2 || h.hits.Load() != 3 {
		t.Fatal("denial reached upstream or stream hooks were not isolated")
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	var conn uint64
	accepted := map[uint64]bool{}
	denials := map[uint64]bool{}
	for _, row := range h.rows {
		if conn == 0 {
			conn = row.Connection
		}
		if row.Connection != conn || conn == 0 || row.Request == 0 || row.Basis != "exact_https_h2" {
			t.Fatal(row)
		}
		switch row.Event {
		case "domain_forward":
			accepted[row.Request] = true
		case "domain_denied":
			if row.Dial != "none" || row.Status != 403 || row.Peer.IsValid() {
				t.Fatal(row)
			}
			denials[row.Request] = true
		case "upstream_headers":
			if !accepted[row.Request] || row.Status != 200 || row.Dial != "verified" {
				t.Fatal(row)
			}
		}
	}
	if len(accepted) != 3 || len(denials) != 3 {
		t.Fatal("expected independent stream identifiers")
	}
}

func TestHTTP2WildcardAuthority(t *testing.T) {
	h := newH2Fixture(t, true, 2)
	next := *h.g
	next.Policy = sessionPolicy(t, policy.Rules{Domains: []string{"*.example.test"}})
	var change Revocation
	if !h.s.Restrict(next.Policy, &change) || change.Wait(h.ctx) != nil {
		t.Fatal("wildcard covering the original SNI retired the session")
	}
	h.s.Publish(&next)
	// Both names are granted, but a stream may not switch the TLS identity.
	h.request(t, h.ctx, h2Other, "/denied", 403)
	h.request(t, h.ctx, tlsTestHost, "/ok", 200)
	if h.hooks.lookups.Load() != 1 || h.hits.Load() != 1 {
		t.Fatal("mismatched authority reached DNS or origin")
	}
}

func TestHTTP2Revocation(t *testing.T) {
	h := newH2Fixture(t, true, 2)
	h.request(t, h.ctx, tlsTestHost, "/hold-a", 200)
	h.request(t, h.ctx, tlsTestHost, "/hold-b", 200)
	h.request(t, h.ctx, tlsTestHost, "/overload", 503)
	if h.hooks.dials.Load() != 2 {
		t.Fatal("request limit did not stop a new stream before dialing")
	}
	next := *h.g
	var err error
	next.Policy, err = policy.Compile(policy.Rules{Domains: []string{tlsTestHost}}, []string{"93.184.216.34"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var partial Revocation
	if !h.s.Restrict(next.Policy, &partial) {
		t.Fatal("allowed h2 session was retired")
	}
	if err := partial.Wait(h.ctx); err != nil {
		t.Fatal(err)
	}
	if revoked, kept := partial.Counts(); revoked != 1 || kept != 2 {
		t.Fatalf("wanted one retired stream plus retained TLS and sibling, got %d and %d", revoked, kept)
	}
	h.s.Publish(&next)
	h.stoppedStream(t, "/hold-a")
	h.request(t, h.ctx, tlsTestHost, "/hold-c", 200)
	var all Revocation
	if h.s.Restrict(nil, &all) {
		t.Fatal("run retained after revocation")
	}
	if err := all.Wait(h.ctx); err != nil {
		t.Fatal(err)
	}
	if revoked, kept := all.Counts(); revoked != 3 || kept != 0 || h.s.Count() != 0 {
		t.Fatal("whole run did not drain both streams and parent")
	}
	paths := map[string]bool{}
	for range 2 {
		select {
		case path := <-h.stopped:
			paths[path] = true
		case <-h.ctx.Done():
			t.Fatal("upstream survived run revocation")
		}
	}
	if !paths["/hold-b"] || !paths["/hold-c"] {
		t.Fatal(paths)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	retired := map[uint64]bool{}
	for _, row := range h.rows {
		if row.Closed && row.Event == "revoked" && row.Request != 0 {
			retired[row.Request] = true
		}
	}
	if len(retired) != 3 {
		t.Fatal("missing per-stream revocation receipts", retired)
	}
}

func TestHTTP2UpstreamALPN(t *testing.T) {
	h := newH2Fixture(t, false, 2)
	h.request(t, h.ctx, tlsTestHost, "/rpc", 502)
	if h.hits.Load() != 0 || h.hooks.marked.Load() != 0 || h.hooks.injected.Load() != 0 || h.hooks.dials.Load() != 1 {
		t.Fatal("h2 negotiation failure retried, injected or sent a request")
	}
}

func TestHTTP2RejectCleartext(t *testing.T) {
	g := &Gateway{HTTP2: true, Policy: sessionPolicy(t, policy.Rules{Domains: []string{tlsTestHost}}),
		lookup: func(context.Context, string, string) ([]netip.Addr, error) {
			t.Error("unsupported framing reached resolution")
			return nil, errors.New("unexpected DNS lookup")
		}}
	for i, wire := range []string{
		"GET / HTTP/1.1\r\nHost: " + tlsTestHost + "\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n",
		"POST / HTTP/1.1\r\nHost: " + tlsTestHost + "\r\nContent-Type: application/grpc\r\nContent-Length: 0\r\n\r\n",
		http2.ClientPreface,
	} {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			c, _ := exercise(t, g, "93.184.216.10:80")
			if _, err := io.WriteString(c, wire); err != nil {
				t.Fatal(err)
			}
			resp, err := http.ReadResponse(bufio.NewReader(c), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode < 400 || resp.StatusCode >= 500 {
				t.Fatal("accepted unsupported framing", resp.Status)
			}
		})
	}
}

func TestHTTP2DefaultAndCompatibility(t *testing.T) {
	cert, roots := tlsTestPair(t, tlsTestHost)
	for _, enabled := range []bool{false, true} {
		t.Run(strconv.FormatBool(enabled), func(t *testing.T) {
			g := &Gateway{HTTP2: enabled, Signer: &tlsTestRecorder{cert: cert}, Policy: sessionPolicy(t, policy.Rules{Domains: []string{tlsTestHost}})}
			raw := sessionClient(t, NewSessions(g), netip.MustParseAddrPort("93.184.216.10:443"))
			offered := []string{"http/1.1"}
			if !enabled {
				offered = []string{"h2", "http/1.1"}
			}
			client := tls.Client(raw, &tls.Config{ServerName: tlsTestHost, RootCAs: roots, NextProtos: offered})
			if err := client.HandshakeContext(t.Context()); err != nil || client.ConnectionState().NegotiatedProtocol != "http/1.1" {
				t.Fatal("HTTP/1.1 was not retained", err)
			}
			if _, err := io.WriteString(client, "GET / HTTP/1.1\r\nHost: other.example.test\r\nConnection: close\r\n\r\n"); err != nil {
				t.Fatal(err)
			}
			resp, err := http.ReadResponse(bufio.NewReader(client), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.ProtoMajor != 1 || resp.StatusCode != 403 {
				t.Fatal("HTTP/1.1 authority checks missing")
			}
		})
	}
}

func TestHTTP2InvalidAuthorityAndScheme(t *testing.T) {
	g := &Gateway{HTTP2: true, Policy: sessionPolicy(t, policy.Rules{Domains: []string{tlsTestHost}}),
		lookup: func(context.Context, string, string) ([]netip.Addr, error) {
			t.Fatal("invalid stream reached DNS")
			return nil, nil
		}}
	for name, change := range map[string]func(*http.Request){
		"missing authority":      func(r *http.Request) { r.Host = "" },
		"regular host conflicts": func(r *http.Request) { r.Header.Set("Host", h2Other) },
		"regular host fallback":  func(r *http.Request) { r.Header.Set("Host", tlsTestHost) },
		"plain scheme":           func(r *http.Request) { r.TLS = nil },
		"tunnel":                 func(r *http.Request) { r.Method = http.MethodConnect },
		"extended protocol":      func(r *http.Request) { r.Header[":protocol"] = []string{"websocket"} },
		"request proof trailer":  func(r *http.Request) { r.Trailer = http.Header{"X-Anf-Run": {"forged"}} },
	} {
		t.Run(name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.Proto, req.ProtoMajor, req.ProtoMinor = "HTTP/2.0", 2, 0
			req.Host = tlsTestHost
			req.TLS = &tls.ConnectionState{NegotiatedProtocol: "h2", ServerName: tlsTestHost}
			change(req)
			w := httptest.NewRecorder()
			g.stream(w, req, netip.MustParseAddrPort("93.184.216.10:443"), tlsTestHost)
			if w.Code != 403 || w.Header().Get("Connection") != "" {
				t.Fatal("invalid stream was admitted or terminated the shared connection", w.Code)
			}
		})
	}
}
