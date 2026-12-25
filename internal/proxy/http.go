// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/gojue/agentnetfence/internal/budget"
	"github.com/gojue/agentnetfence/internal/policy"
)

// Hooks is an extension boundary for a trusted integration bound to a run.
// Native method/path restrictions run before hooks. Managed services use a separate provider.
// Inject is called only on a verified TLS link to an authorized host.
// With HTTP/2 enabled, callbacks may run concurrently. Clean is invoked
// again for nonempty response trailers, passed as Header with Body=NoBody.
type Hooks interface {
	Mark(context.Context, string, http.Header) error
	Inject(context.Context, string, http.Header) error
	Clean(context.Context, string, *http.Response) error
}

type oneConn struct {
	net.Conn
	accepted bool
}

func (l *oneConn) Addr() net.Addr { return l.LocalAddr() }
func (l *oneConn) Accept() (net.Conn, error) {
	if l.accepted {
		return nil, net.ErrClosed
	}
	l.accepted = true
	return l.Conn, nil
}

// Serve closes the listener after the second Accept. The active socket
// belongs to net/http until StateClosed.
func (*oneConn) Close() error { return nil }

// net/http requires *log.Logger here. Its raw diagnostics can include
// request data, so only send explicit decision events to the audit logger.
var discardLog = log.New(io.Discard, "", 0)

func (g *Gateway) serveHTTP(ctx context.Context, conn net.Conn, dst netip.AddrPort, sni string) {
	done := make(chan struct{})
	server := http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			g.forward(w, r, dst, sni)
		}),
		BaseContext: func(net.Listener) context.Context { return ctx },
		ConnState: func(_ net.Conn, s http.ConnState) {
			if s == http.StateClosed || s == http.StateHijacked {
				close(done)
			}
		},
		DisableGeneralOptionsHandler: true,
		ReadHeaderTimeout:            connectTimeout, IdleTimeout: 30 * time.Second,
		MaxHeaderBytes: 32 << 10, ErrorLog: discardLog,
	}
	_ = server.Serve(&oneConn{Conn: conn})
	<-done
}

func authority(raw string, port uint16) (string, error) {
	name, p, hasPort := strings.Cut(raw, ":")
	if hasPort && p != strconv.Itoa(int(port)) {
		return "", errors.New("unexpected port")
	}
	return policy.CanonicalDomain(name)
}

// Each request gets a fresh authority check and verified upstream, including
// subsequent requests on the same guest connection.
func (g *Gateway) forward(w http.ResponseWriter, r *http.Request, dst netip.AddrPort, sni string) {
	h2 := r.ProtoMajor == 2
	if !h2 || g.observation.Request == 0 {
		g = g.requestTrace(dst, "tcp")
	}
	fail := func(status int, event string) {
		if g.Trace != nil {
			g.reply(event, "gateway", status)
		} else {
			g.audit(event, dst)
		}
		if !h2 {
			w.Header().Set("Connection", "close")
		}
		http.Error(w, http.StatusText(status), status)
	}
	overload := func(event string) {
		// Bound work on an already saturated gateway, including a guest
		// that never reads the rejection or finishes sending a body.
		rc := http.NewResponseController(w)
		_ = rc.SetReadDeadline(time.Now())
		_ = rc.SetWriteDeadline(time.Now().Add(time.Second))
		fail(http.StatusServiceUnavailable, event)
	}
	// Managed service contracts cannot change without draining this worker.
	// Reserve the bounded body and JSON scratch space before opening a peer.
	var extra int64
	if g.Services != nil {
		switch g.Services.byHost[sni].Response {
		case "api-v1", "sse-v1":
			extra = 4 * maxAPIResponseBytes
		}
	}
	release, ok := g.Budget.TryBufferedRequest(extra)
	if !ok {
		overload("request_limit")
		return
	}
	defer release()
	host, err := authority(r.Host, dst.Port())
	if g.Trace != nil {
		g.observation.Domain, g.observation.SNI = host, sni
	}
	// The h2 decoder promotes :authority into Host but may fall back to
	// a regular Host field. Reject that field even if it looks equivalent.
	// Neither protocol may turn a site permit into a tunnel or h2c.
	valid := r.ProtoMajor == 1 && !nativeGRPC(r.Header)
	if h2 {
		valid = g.HTTP2 && sni != "" && r.TLS != nil && r.TLS.NegotiatedProtocol == "h2" &&
			len(r.Header["Host"]) == 0 && len(r.Header[":protocol"]) == 0
	}
	if !valid || r.Method == http.MethodConnect || r.URL.IsAbs() || r.URL.Host != "" ||
		len(r.Header["Upgrade"]) > 0 || len(r.Header["Http2-Settings"]) > 0 || len(r.Trailer) > 0 ||
		err != nil || (sni != "" && host != sni) {
		switch {
		case err != nil:
			g.detail("host_invalid")
		case sni != "" && host != sni:
			g.detail("host_conflict")
		default:
			g.detail("http_invalid")
		}
		fail(http.StatusForbidden, "domain_denied")
		return
	}

	g, ok = g.authorize(host)
	if !ok {
		fail(http.StatusForbidden, "domain_denied")
		return
	}
	if !g.admitAPI(host, policy.InspectTarget(r)) || g.Services != nil && !g.Services.AllowsRequest(host, r) {
		fail(http.StatusForbidden, "api_denied")
		return
	}
	// Managed requests have a single checker and a pre-approved response
	// contract. No guest fields, plaintext, opaque streams or delegated
	// exits can serve as a fallback if that contract is unavailable.
	var svc Service
	if g.Services != nil {
		if sni == "" || g.Hooks != nil || g.Exit != nil && g.Exit.Delegated() || nativeGRPC(r.Header) {
			fail(http.StatusForbidden, "managed_denied")
			return
		}
		var action CheckResult
		svc, action = g.Services.decide(r.Context(), host, r.Method)
		switch action {
		case CheckAllow:
			g.audit("managed_allowed", dst)
		case CheckReply:
			reply := &http.Response{StatusCode: http.StatusNoContent, Header: make(http.Header), Body: http.NoBody}
			// A locally generated, empty 204 is safe under all contracts.
			if r.Context().Err() != nil || !g.stillAllowed() {
				fail(http.StatusForbidden, "managed_denied")
				return
			}
			clear(w.Header())
			if g.Trace != nil {
				g.reply("managed_reply", "gateway", reply.StatusCode)
			} else {
				g.audit("managed_reply", dst)
			}
			w.WriteHeader(reply.StatusCode)
			return
		default:
			fail(http.StatusForbidden, "managed_denied")
			return
		}
		// Fixed contracts must finish within the original request timeout.
		// SSE keeps the connection lifetime, cancellation and revocation
		// deadlines, without imposing the dial timeout on the whole stream.
		if svc.Response != "sse-v1" {
			bounded, finish := context.WithTimeout(r.Context(), connectTimeout)
			defer finish()
			r = r.WithContext(bounded)
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), connectTimeout)
	defer cancel()
	releaseDNS, ok := g.Budget.TryDNS()
	if !ok {
		overload("dns_limit")
		return
	}
	ip, err := g.resolve(ctx, host)
	releaseDNS()
	if err != nil {
		failure, _ := resolutionFailure(err)
		g.detail(resolutionDetail(failure))
		fail(http.StatusForbidden, "destination_denied")
		return
	}
	target := netip.AddrPortFrom(ip, dst.Port())
	if g.Exit != nil && g.Exit.Delegated() {
		g.delegate(w, r, host, sni, target)
		return
	}
	// Reserve handshake space before dialing. The request continues to
	// hold its own slot once the verified TLS session has been established.
	var releaseTLS func()
	var limits budget.Handshake
	if sni != "" {
		releaseTLS, limits, ok = g.Budget.TryTLS()
		if !ok {
			overload("tls_limit")
			return
		}
	}
	peer, err := g.connect(ctx, target)
	if err != nil {
		if releaseTLS != nil {
			releaseTLS()
		}
		fail(http.StatusBadGateway, "connect_failed")
		return
	}
	defer peer.Close()
	stop := context.AfterFunc(r.Context(), func() { peer.Close() })
	defer stop()
	scheme := "http"
	var upstream net.Conn = peer
	if sni != "" {
		scheme = "https"
		protocol := "http/1.1"
		if h2 {
			protocol = "h2"
		}
		secure, err := handshake(ctx, peer, &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host,
			RootCAs: g.roots, NextProtos: []string{protocol}}, tls.Client, limits)
		releaseTLS()
		if errors.Is(err, errHandshake) || errors.Is(err, context.DeadlineExceeded) {
			fail(http.StatusBadGateway, "tls_limit")
			return
		}
		if err != nil || h2 && secure.ConnectionState().NegotiatedProtocol != "h2" {
			var certError *tls.CertificateVerificationError
			switch {
			case errors.As(err, &certError):
				g.detail("cert_verify_failed")
			case err == nil:
				g.detail("alpn_failed")
			}
			fail(http.StatusBadGateway, "peer_failed")
			return
		}
		upstream = secure
	}
	if ctx.Err() != nil {
		fail(http.StatusGatewayTimeout, "connection_timeout")
		return
	}
	cancel()

	// Pass exactly this verified socket to the transport. No HTTP_PROXY,
	// automatic redirect, cross-request connection pool or second resolution.
	fixed := func(_ context.Context, network, address string) (net.Conn, error) {
		if address != net.JoinHostPort(host, strconv.Itoa(int(dst.Port()))) || r.Context().Err() != nil {
			return nil, errors.New("target changed")
		}
		return upstream, nil
	}
	transport := &http.Transport{
		DialContext: fixed, DialTLSContext: fixed, DisableKeepAlives: true,
		DisableCompression: true, ResponseHeaderTimeout: 60 * time.Second,
		MaxResponseHeaderBytes: 64 << 10,
	}
	defer transport.CloseIdleConnections()
	var sender http.RoundTripper = transport
	if h2 {
		// Exactly one verified, unpooled connection per outbound RPC. Do
		// not allow transparent retries or a fallback to a different ALPN.
		transport.DisableKeepAlives = false
		transport.Protocols = new(http.Protocols)
		transport.Protocols.SetHTTP2(true)
		transport.HTTP2 = h2Limits()
		client, err := transport.NewClientConn(r.Context(), scheme, net.JoinHostPort(host, strconv.Itoa(int(dst.Port()))))
		if err != nil {
			g.detail("h2_peer_failed")
			fail(http.StatusBadGateway, "peer_failed")
			return
		}
		defer client.Close()
		sender = client
	}
	proxy := httputil.ReverseProxy{
		Rewrite: func(p *httputil.ProxyRequest) {
			p.Out.URL.Scheme = scheme
			p.Out.URL.Host = host
			p.Out.Host = host
			p.Out.URL.RawQuery = p.In.URL.RawQuery
			stripProof(p.Out.Header)
			// Do not replay late request trailers as a second identity.
			p.Out.Trailer = nil
		},
		Transport: roundTrip(func(out *http.Request) (*http.Response, error) {
			if h2 || g.Services != nil {
				// Drop ReverseProxy's automatic forwarding of uncleaned
				// informational headers. Retain the stream cancellation.
				out = out.WithContext(r.Context())
			}
			if g.Hooks != nil {
				if err := out.Context().Err(); err != nil {
					return nil, err
				}
				if err := g.Hooks.Mark(out.Context(), host, out.Header); err != nil {
					return nil, err
				}
				if sni != "" {
					if err := out.Context().Err(); err != nil {
						return nil, err
					}
					if err := g.Hooks.Inject(out.Context(), host, out.Header); err != nil {
						return nil, err
					}
				}
			}
			if err := out.Context().Err(); err != nil {
				return nil, err
			}
			if !g.stillAllowed() {
				return nil, errors.New("retired request")
			}
			var secret string
			if g.Services != nil {
				var err error
				out.Header.Del("Te")
				secret, err = svc.inject(out.Context(), out.Header)
				if err != nil {
					return nil, err
				}
				if out.Context().Err() != nil || !g.stillAllowed() {
					return nil, errCredential
				}
			}
			g.audit("domain_forward", target)
			resp, err := sender.RoundTrip(out)
			// Check the original response, before ReverseProxy can remove
			// hop-by-hop fields or deliver a header or partial body.
			if err != nil {
				return nil, err
			}
			switch svc.Response {
			case "api-v1":
				err = cleanAPIResponse(resp, secret)
			case "sse-v1":
				stream, e := checkedSSE(resp, secret, func() bool {
					return out.Context().Err() == nil && g.stillAllowed()
				}, func() { g.audit("managed_response_denied", dst) })
				if e == nil {
					return stream, nil
				}
				err = e
			}
			if err != nil {
				resp.Body.Close()
				return nil, errResponse
			}
			return resp, nil
		}),
		ModifyResponse: func(resp *http.Response) error {
			if resp.StatusCode == http.StatusSwitchingProtocols || h2 && resp.ProtoMajor != 2 {
				return errors.New("unsupported switch")
			}
			if g.Hooks != nil {
				if err := g.Hooks.Clean(r.Context(), host, resp); err != nil {
					return err
				}
				if h2 {
					resp.Body = &cleanedBody{resp.Body, r.Context(), host, g.Hooks, resp}
				}
			}
			if g.Services != nil {
				if svc.Response == "ack-v1" && svc.clean(resp) != nil || r.Context().Err() != nil || !g.stillAllowed() {
					return errResponse
				}
			}
			// Header receipt is distinct from the forwarding decision. Do
			// not claim that the guest received the body or the service
			// committed an operation.
			g.reply("upstream_headers", "upstream", resp.StatusCode)
			return nil
		},
		ErrorHandler: func(_ http.ResponseWriter, _ *http.Request, err error) {
			switch {
			case errors.Is(err, errResponse):
				fail(http.StatusBadGateway, "managed_response_denied")
			case errors.Is(err, errCredential):
				fail(http.StatusBadGateway, "credential_denied")
			default:
				fail(http.StatusBadGateway, "forward_failed")
			}
		},
		ErrorLog: discardLog,
	}
	if h2 || svc.Response == "sse-v1" {
		proxy.FlushInterval = -1 // Flush each approved SSE event or gRPC fragment.
	}
	proxy.ServeHTTP(w, r)
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
