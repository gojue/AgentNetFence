// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package egress

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/gojue/agentnetfence/internal/strictjson"
)

const maxBody = 256 << 10

type request struct {
	Node   string `json:"node"`
	VM     string `json:"vm"`
	Run    string `json:"run"`
	Exit   string `json:"exit"`
	Method string `json:"method"`
	URL    string `json:"url"`
	IP     string `json:"ip"`
}
type result struct {
	Peer     string `json:"peer"`
	Redirect string `json:"redirect,omitempty"`
	Body     []byte `json:"body,omitempty"`
}

func privateParent(path string) bool {
	d, err := os.Lstat(filepath.Dir(path))
	return err == nil && d.IsDir() && d.Mode().Perm()&0077 == 0 && d.Sys().(*syscall.Stat_t).Uid == uint32(os.Geteuid())
}

// Fetch allows only a bounded GET/HEAD against an explicitly registered URL.
// Never forward client credentials, headers or request bodies. Every redirect
// is a new authorization on both sides and must stay on the same origin+peer.
func (r *Route) Fetch(ctx context.Context, method, host, path string, target netip.AddrPort, live func() bool) ([]byte, error) {
	if target.Port() != 443 || !privateParent(r.Socket) {
		return nil, denied
	}
	info, err := os.Lstat(r.Socket)
	if err != nil || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm()&0077 != 0 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return nil, denied
	}
	q := request{r.Node, r.VM, r.Run, r.Name, method, "https://" + host + path, target.Addr().String()}
	tr := &http.Transport{DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 8192,
		DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", r.Socket)
		}}
	defer tr.CloseIdleConnections()
	for hop := 0; hop < 5; hop++ {
		u, err := url.Parse(q.URL)
		if err != nil || u.Host != host || !r.permits(q) || !live() {
			return nil, denied
		}
		data, err := json.Marshal(q)
		if err != nil {
			return nil, denied
		}
		req, err := http.NewRequestWithContext(ctx, "POST", "http://exit/fetch", bytes.NewReader(data))
		if err != nil {
			return nil, denied
		}
		resp, err := tr.RoundTrip(req)
		if err != nil {
			return nil, denied
		}
		raw, err := io.ReadAll(io.LimitReader(resp.Body, 2*maxBody+1))
		resp.Body.Close()
		var v result
		if !r.permits(q) || err != nil || resp.StatusCode != 200 || len(raw) > 2*maxBody || strictjson.Decode(raw, &v) != nil || v.Peer != target.String() || len(v.Body) > maxBody || !live() || ctx.Err() != nil {
			return nil, denied
		}
		if v.Redirect == "" {
			return v.Body, nil
		}
		q.URL = v.Redirect
	}
	return nil, denied
}

// Authority is installed independently on a trusted exit. Its rules and
// exclusions are checked again without trusting the sending process.
type Authority struct {
	Node     string   `json:"node"`
	Socket   string   `json:"socket"`
	Routes   []Route  `json:"routes"`
	Internal []string `json:"internal"`
	Deny     []string `json:"deny"`
}

type service struct {
	reg   Registry
	roots *x509.CertPool
	dial  func(context.Context, *Route, netip.AddrPort) (net.Conn, error)
	slots chan struct{}
}

func (s *service) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	fail := func() { w.WriteHeader(http.StatusForbidden) }
	if req.Method != "POST" || req.RequestURI != "/fetch" || req.Host != "exit" || req.ContentLength < 1 || req.ContentLength > 8192 {
		fail()
		return
	}
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		fail()
		return
	}
	raw, err := io.ReadAll(io.LimitReader(req.Body, 8193))
	var q request
	if err != nil || int64(len(raw)) != req.ContentLength || strictjson.Decode(raw, &q) != nil || !s.reg[q.VM].permits(q) {
		fail()
		return
	}
	res, err := s.fetch(req.Context(), q)
	if err != nil || !s.reg[q.VM].permits(q) {
		fail()
		return
	}
	_ = json.NewEncoder(w).Encode(res)
}

func (s *service) fetch(ctx context.Context, q request) (result, error) {
	r := s.reg[q.VM]
	ctx, cancel := context.WithDeadline(ctx, minTime(time.Now().Add(8*time.Second), r.ExpiresAt))
	defer cancel()
	target := netip.AddrPortFrom(netip.MustParseAddr(q.IP), 443)
	req, err := http.NewRequestWithContext(ctx, q.Method, q.URL, nil)
	if err != nil {
		return result{}, denied
	}
	tr := &http.Transport{DisableCompression: true, DisableKeepAlives: true, MaxResponseHeaderBytes: 32 << 10,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: s.roots, ServerName: req.URL.Hostname()},
		DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			// Transports can detach their internal dial context from request
			// cancellation. Use the operation lifetime for this one-shot dial.
			if ctx.Err() != nil || !r.permits(q) {
				return nil, denied
			}
			c, err := s.dial(ctx, r, target)
			if err != nil {
				return nil, err
			}
			peer, ok := c.RemoteAddr().(*net.TCPAddr)
			if ctx.Err() != nil || !ok || peer == nil || peer.AddrPort() != target || !r.permits(q) {
				c.Close()
				return nil, denied
			}
			return c, nil
		}}
	defer tr.CloseIdleConnections()
	resp, err := tr.RoundTrip(req)
	if err != nil {
		return result{}, denied
	}
	defer resp.Body.Close()
	res := result{Peer: target.String()}
	switch resp.StatusCode {
	case 301, 302, 303, 307, 308:
		u, err := resp.Location()
		if err != nil || u.Host != req.URL.Host {
			return result{}, denied
		}
		q.URL = u.String()
		if !r.permits(q) {
			return result{}, denied
		}
		res.Redirect = q.URL
	case 200:
		if resp.Header.Get("Content-Encoding") != "" || len(resp.Trailer) != 0 {
			return result{}, denied
		}
		res.Body, err = io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
		if err != nil || len(res.Body) > maxBody {
			return result{}, denied
		}
	default:
		return result{}, denied
	}
	return res, nil
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// Serve runs in a private host directory. The trusted supervisor owns
// assignments and must stop the process to withdraw its authority early.
func Serve(ctx context.Context, a Authority) error {
	if a.Deny == nil || a.Internal == nil || !privateParent(a.Socket) || len(a.Routes) == 0 {
		return denied
	}
	ips, err := net.InterfaceAddrs()
	if err != nil {
		return err
	}
	for _, raw := range ips {
		if n, ok := raw.(*net.IPNet); ok {
			a.Deny = append(a.Deny, n.IP.String())
		}
	}
	reg, err := Compile(a.Node, a.Routes, a.Deny, a.Internal)
	if err != nil {
		return err
	}
	for _, r := range reg {
		if !r.Delegated() || r.Socket != a.Socket || !time.Now().Before(r.ExpiresAt) {
			return denied
		}
	}
	l, err := net.Listen("unix", a.Socket)
	if err != nil {
		return err
	}
	defer l.Close()
	if err := os.Chmod(a.Socket, 0600); err != nil {
		return err
	}
	s := &service{reg: reg, slots: make(chan struct{}, 32), dial: func(ctx context.Context, r *Route, dst netip.AddrPort) (net.Conn, error) {
		d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(r.Source)}}
		return d.DialContext(ctx, "tcp4", dst.String())
	}}
	base, stop := context.WithCancel(ctx)
	defer stop()
	server := http.Server{Handler: s, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, MaxHeaderBytes: 8192,
		BaseContext: func(net.Listener) context.Context { return base }}
	done := context.AfterFunc(ctx, func() { _ = server.Close() })
	defer done()
	err = server.Serve(l)
	if errors.Is(err, http.ErrServerClosed) && ctx.Err() != nil {
		return nil
	}
	return err
}
