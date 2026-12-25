// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

// Package proxy enforces one run's egress policy on intercepted TCP and gateway DNS.
package proxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/gojue/agentnetfence/internal/budget"
	"github.com/gojue/agentnetfence/internal/egress"
	"github.com/gojue/agentnetfence/internal/logging"
	"github.com/gojue/agentnetfence/internal/policy"
	"github.com/gojue/agentnetfence/internal/resolver"
)

const (
	connectTimeout = 8 * time.Second
	maxLifetime    = 15 * time.Minute
)

// Signer issues a leaf for an already authorized TLS server name.
type Signer interface {
	Certificate(string) (*tls.Certificate, error)
}

// Gateway belongs to one immutable VM run. The slot supplies the destination
// from its accepted transparent socket, never a guest-supplied routing header.
type Gateway struct {
	Exit        *egress.Route
	Services    *Services
	Policy      *policy.Policy
	Budget      *budget.Account
	DNS         netip.Addr
	Resolver    *resolver.Resolver
	Signer      Signer
	HTTP2       bool // Trusted host opt-in for inspected TLS only.
	Hooks       Hooks
	Audit       func(event string, dst netip.AddrPort)
	Trace       func(logging.Traffic)
	observation logging.Traffic
	lookup      func(context.Context, string, string) ([]netip.Addr, error)
	dial        func(context.Context, string, string) (net.Conn, error)
	roots       *x509.CertPool
	flow        *flow
}

func (g *Gateway) resolve(ctx context.Context, name string) (netip.Addr, error) {
	if g.Resolver != nil {
		ips, err := g.Resolver.Lookup(ctx, g.Policy, name)
		if err != nil {
			return netip.Addr{}, err
		}
		// A concurrent update can narrow the allowed networks while the
		// upstream is answering. Never retry a live-policy rejection.
		ip, err := g.selectPeer(name, ips)
		if err != nil {
			return netip.Addr{}, resolver.ErrBoundary
		}
		return ip, nil
	}
	if !g.Policy.AllowsDomain(name) {
		return netip.Addr{}, errors.New("unlisted domain")
	}
	lookup := g.lookup
	if lookup == nil {
		lookup = net.DefaultResolver.LookupNetIP
	}
	// Rooted queries avoid the host's search suffix. Convert the mapped
	// IPv4 representation used by the Go resolver before policy checks.
	candidates, err := lookup(ctx, "ip", name+".")
	if err != nil {
		return netip.Addr{}, err
	}
	ips := make([]netip.Addr, len(candidates))
	for i, a := range candidates {
		ips[i] = a.Unmap()
	}
	ip, err := g.selectPeer(name, ips)
	if err != nil && len(ips) != 0 && ctx.Err() == nil {
		return netip.Addr{}, resolver.ErrBoundary
	}
	return ip, err
}

func (g *Gateway) connect(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// The policy that admitted the request still has to permit this exact
	// destination. A raw TCP grant never substitutes for a lost domain.
	if g.Policy.Route(dst) == policy.Deny || !g.stillAllowed() {
		return nil, errors.New("prohibited or retired destination")
	}
	if g.Trace != nil {
		g.observation.Target, g.observation.Dial = dst, "failed"
	}
	if g.Exit != nil && (g.Exit.Delegated() || !time.Now().Before(g.Exit.ExpiresAt)) {
		return nil, errors.New("direct dial not authorized")
	}
	dial := g.dial
	if dial == nil {
		d := &net.Dialer{Timeout: connectTimeout}
		if g.Exit != nil {
			d.LocalAddr = &net.TCPAddr{IP: net.ParseIP(g.Exit.Source)}
		}
		dial = d.DialContext
	}
	c, err := dial(ctx, "tcp4", dst.String())
	if err != nil {
		if c != nil {
			c.Close()
		}
		return nil, err
	}
	if c == nil {
		return nil, errors.New("dial returned no peer")
	}
	// Inspect the socket before sending any application data. Compare the
	// actual address with the checked literal and recheck pending revocation
	// in case ownership or a platform exclusion changed during Dial.
	var peer netip.AddrPort
	if tcp, ok := c.RemoteAddr().(*net.TCPAddr); ok && tcp != nil && tcp.Port > 0 && tcp.Port <= 65535 && tcp.Zone == "" {
		peer = netip.AddrPortFrom(tcp.AddrPort().Addr().Unmap(), uint16(tcp.Port))
	}
	if g.Trace != nil {
		g.observation.Peer, g.observation.Dial = peer, "peer_rejected"
	}
	if g.Exit != nil {
		local, ok := c.LocalAddr().(*net.TCPAddr)
		if !ok || local == nil || local.IP.String() != g.Exit.Source || !time.Now().Before(g.Exit.ExpiresAt) {
			c.Close()
			return nil, errors.New("wrong or expired exit")
		}
	}
	if peer != dst || g.Policy.Route(peer) == policy.Deny || !g.stillAllowed() || ctx.Err() != nil {
		c.Close()
		return nil, errors.New("unexpected peer or revoked")
	}
	if g.Trace != nil {
		g.observation.Dial = "verified"
	}
	return c, nil
}

// Handle owns both halves of one intercepted connection. The slot DNS service
// terminates locally. Raw TCP grants take precedence over application inspection.
func (g *Gateway) Handle(parent context.Context, c net.Conn, dst netip.AddrPort) {
	if g.Trace != nil && g.observation.Connection == 0 {
		view := *g
		view.startTrace(dst, "tcp")
		g = &view
	}
	ctx, cancel := context.WithTimeout(parent, maxLifetime)
	defer cancel()
	if g.Budget != nil {
		// Both copy directions can exhaust the window. Retain the immutable
		// admission record, independent of request and dial observations.
		admission := *g
		c = &meteredConn{Conn: c, account: g.Budget, stop: sync.OnceFunc(func() {
			cancel()
			admission.audit("bandwidth_limit", dst)
		})}
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	if ctx.Err() != nil {
		return
	}
	if g.DNS.IsValid() && dst.Addr() == g.DNS && dst.Port() == 53 {
		release, ok := g.Budget.TryDNS()
		if !ok {
			g.audit("dns_limit", dst)
			return
		}
		defer release()
		g.dnsTCP(ctx, c)
		return
	}
	switch g.Policy.Route(dst) {
	case policy.Relay:
		up, err := g.connect(ctx, dst)
		if err != nil {
			g.audit("relay_failed", dst)
			return
		}
		defer up.Close()
		stopUp := context.AfterFunc(ctx, func() { up.Close() })
		defer stopUp()
		g.audit("relay", dst)
		sent, received := relay(c, up)
		if g.Trace != nil {
			g.observation.Sent, g.observation.Received = sent, received
			if received > 0 {
				g.observation.Response = "upstream"
			}
		}
	case policy.HTTP:
		g.serveHTTP(ctx, c, dst, "")
	case policy.HTTPS:
		if g.Signer == nil {
			g.audit("tls_unavailable", dst)
			return
		}
		release, limits, ok := g.Budget.TryTLS()
		if !ok {
			g.audit("tls_limit", dst)
			return
		}
		protocols := []string{"http/1.1"}
		if g.HTTP2 {
			protocols = []string{"h2", "http/1.1"}
		}
		tc, err := handshake(ctx, c, &tls.Config{
			MinVersion: tls.VersionTLS12, NextProtos: protocols,
			SessionTicketsDisabled: true,
			GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
				host, err := policy.CanonicalDomain(hello.ServerName)
				if g.Trace != nil {
					g.observation.Domain, g.observation.SNI = host, host
				}
				if err != nil {
					g.detail("sni_invalid")
					return nil, errors.New("domain denied")
				}
				if _, ok := g.authorize(host); !ok {
					g.detail("sni_unlisted")
					return nil, errors.New("domain denied")
				}
				cert, err := g.Signer.Certificate(host)
				if err != nil || cert == nil {
					g.detail("sni_sign_failed")
				}
				return cert, err
			},
		}, tls.Server, limits)
		release()
		if errors.Is(err, errHandshake) || errors.Is(err, context.DeadlineExceeded) {
			g.audit("tls_limit", dst)
			return
		}
		if err != nil {
			g.audit("tls_denied", dst)
			return
		}
		sni, err := policy.CanonicalDomain(tc.ConnectionState().ServerName)
		if _, ok := g.authorize(sni); err != nil || !ok {
			if err != nil {
				g.detail("sni_invalid")
			} else {
				g.detail("sni_unlisted")
			}
			g.audit("tls_denied", dst)
			return
		}
		if tc.ConnectionState().NegotiatedProtocol == "h2" {
			g.serveH2(ctx, tc, dst, sni)
			return
		}
		g.serveHTTP(ctx, tc, dst, sni)
	default:
		g.audit("denied", dst)
	}
}

// Preserve a TCP half-close so a service can reply after the client finishes.
func relay(a, b net.Conn) (sent, received int64) {
	done := make(chan struct{})
	pump := func(to, from net.Conn) int64 {
		n, err := io.Copy(to, from)
		if cw, ok := to.(interface{ CloseWrite() error }); ok && err == nil {
			if cw.CloseWrite() == nil {
				return n
			}
		}
		to.Close()
		from.Close()
		return n
	}
	go func() { defer close(done); received = pump(a, b) }()
	sent = pump(b, a)
	<-done
	return sent, received
}
