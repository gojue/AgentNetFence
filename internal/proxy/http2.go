// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/http2"
)

// Keep the framing and flow-control windows bounded even before a stream
// acquires its request reservation. The account also limits work across TCP
// connections, runs and tenants.
func h2Limits() *http.HTTP2Config {
	return &http.HTTP2Config{
		MaxConcurrentStreams: 32, MaxReadFrameSize: 16 << 10,
		MaxReceiveBufferPerStream: 32 << 10, MaxReceiveBufferPerConnection: 64 << 10,
		WriteByteTimeout: 30 * time.Second,
	}
}

func (g *Gateway) serveH2(parent context.Context, conn *tls.Conn, dst netip.AddrPort, sni string) {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	var handlers sync.RWMutex
	// ServeConn dispatches directly. This preserves a nil Request.TLS for
	// :scheme=http, unlike the automatic net/http ALPN handler which fills
	// it in from the socket even for an inconsistent scheme.
	server := http2.Server{IdleTimeout: 30 * time.Second}
	server.ServeConn(conn, &http2.ServeConnOpts{
		Context:    ctx,
		BaseConfig: &http.Server{HTTP2: h2Limits(), MaxHeaderBytes: 32 << 10, ErrorLog: discardLog},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			handlers.RLock()
			defer handlers.RUnlock()
			if ctx.Err() == nil && r.Context().Err() == nil {
				g.stream(w, r, dst, sni)
			}
		}),
	})
	// The frame loop can return while handlers are still releasing their
	// upstreams. Late dispatch observes cancellation before doing any work.
	cancel()
	handlers.Lock()
	handlers.Unlock()
}

// A parent TLS flow owns only the SNI. Each concurrent request has its own
// answer set, cancellation, policy view and completion in the run registry.
func (g *Gateway) stream(w http.ResponseWriter, r *http.Request, dst netip.AddrPort, sni string) {
	g = g.requestTrace(dst, "tcp")
	if g.Trace != nil {
		g.observation.Basis = "exact_https_h2"
	}
	if parent := g.flow; parent != nil {
		s := parent.owner
		s.mu.Lock()
		if s.retiring || parent.ctx.Err() != nil || r.Context().Err() != nil || !s.current.HTTP2 ||
			!parent.allowed(s.current.Policy) || s.pending != nil && !parent.allowed(s.pending) {
			s.mu.Unlock()
			g.detail("stream_inactive")
			g.reply("domain_denied", "gateway", http.StatusForbidden)
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		f := &flow{owner: s, started: time.Now(), dst: dst, host: sni, done: make(chan struct{})}
		f.ctx, f.cancel = context.WithCancel(r.Context())
		s.active[f] = struct{}{}
		view := *s.current
		view.flow, view.observation = f, g.observation
		s.mu.Unlock()
		g = &view
		defer f.finish(g)
		r = r.WithContext(f.ctx)

		// An individual answer can become prohibited while peer streams
		// keep the connection. Interrupt even a blocked body read or write
		// with stream deadlines, never a deadline on the shared TCP socket.
		done := make(chan struct{})
		stop := context.AfterFunc(f.ctx, func() {
			defer close(done)
			rc := http.NewResponseController(w)
			_ = rc.SetReadDeadline(time.Now())
			_ = rc.SetWriteDeadline(time.Now())
		})
		defer func() {
			if !stop() {
				<-done
			}
		}()
	}
	g.forward(w, r, dst, sni)
}

func nativeGRPC(header http.Header) bool {
	for _, value := range header.Values("Content-Type") {
		kind, _, _ := strings.Cut(value, ";")
		kind = strings.ToLower(strings.TrimSpace(kind))
		if kind == "application/grpc" || strings.HasPrefix(kind, "application/grpc+") {
			return true
		}
	}
	return false
}

// Trailers arrive only when the upstream body reaches EOF. Run the same
// trusted cleaner before ReverseProxy sees any trailing metadata. A refusal
// after response headers have been sent must abort the stream.
type cleanedBody struct {
	io.ReadCloser
	ctx   context.Context
	host  string
	hooks Hooks
	resp  *http.Response
}

func (b *cleanedBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err == io.EOF && len(b.resp.Trailer) > 0 {
		tail := *b.resp
		tail.Header, tail.Trailer, tail.Body = b.resp.Trailer, nil, http.NoBody
		if failed := b.hooks.Clean(b.ctx, b.host, &tail); failed != nil {
			b.resp.Trailer = nil
			return 0, failed
		}
		b.resp.Trailer = tail.Header
	}
	return n, err
}
