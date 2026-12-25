// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gojue/agentnetfence/internal/policy"
)

type simulatedPeer struct {
	net.Conn
	addr netip.AddrPort
}

func (c simulatedPeer) RemoteAddr() net.Addr { return net.TCPAddrFromAddrPort(c.addr) }

func exercise(t *testing.T, g *Gateway, dst string) (net.Conn, context.CancelFunc) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	client, server := net.Pipe()
	_ = client.SetDeadline(time.Now().Add(4 * time.Second))
	done := make(chan struct{})
	go func() {
		defer close(done)
		g.Handle(ctx, server, netip.MustParseAddrPort(dst))
	}()
	t.Cleanup(func() {
		cancel()
		client.Close()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Error("slot failed to drain")
		}
	})
	return client, cancel
}

func TestTCPGrantOnHTTPSPortAndRevocation(t *testing.T) {
	p, err := policy.Compile(policy.Rules{
		TCP: []policy.TCPRule{{CIDR: "10.30.1.5", Port: 443}}, Domains: []string{"example.test"},
	}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	const endpoint = "10.30.1.5:443"
	up, service := net.Pipe()
	defer service.Close()
	_ = service.SetDeadline(time.Now().Add(4 * time.Second))
	g := &Gateway{Policy: p, dial: func(_ context.Context, network, address string) (net.Conn, error) {
		if address != endpoint || network != "tcp4" {
			return nil, fmt.Errorf("wrong destination %q", address)
		}
		return simulatedPeer{up, netip.MustParseAddrPort(endpoint)}, nil
	}}
	client, cancel := exercise(t, g, endpoint)
	for _, pair := range [][2]net.Conn{{service, client}, {client, service}} {
		if _, err := io.WriteString(pair[0], "raw"); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 3)
		if _, err := io.ReadFull(pair[1], buf); err != nil || string(buf) != "raw" {
			t.Fatal("relay failed", err)
		}
	}
	cancel()
	for _, c := range []net.Conn{client, service} {
		if _, err := c.Read(make([]byte, 1)); err != io.EOF {
			t.Fatalf("after revoke: %v", err)
		}
	}
}

func TestHTTPOnlyDomainAndEveryRequest(t *testing.T) {
	p, err := policy.Compile(policy.Rules{Domains: []string{"docs.example.test"}}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	const target = "93.184.216.34:80"
	seen := make(chan string, 8)
	g := &Gateway{Policy: p, lookup: func(_ context.Context, network, name string) ([]netip.Addr, error) {
		if name != "docs.example.test." {
			return nil, fmt.Errorf("unexpected name %q", name)
		}
		return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
	}, dial: func(_ context.Context, network, address string) (net.Conn, error) {
		calls.Add(1)
		if address != target {
			return nil, fmt.Errorf("used unchecked target %s", address)
		}
		up, svc := net.Pipe()
		go func() {
			defer svc.Close()
			req, e := http.ReadRequest(bufio.NewReader(svc))
			if e != nil {
				return
			}
			body, _ := io.ReadAll(req.Body)
			req.Body.Close()
			seen <- strings.Join([]string{req.Method, req.RequestURI, req.Host, string(body), req.Header.Get("X-Agent-Mark")}, "|")
			io.WriteString(svc, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")
		}()
		return simulatedPeer{up, netip.MustParseAddrPort(address)}, nil
	}}
	client, _ := exercise(t, g, "93.184.216.35:80")
	reader := bufio.NewReader(client)
	for _, step := range []struct {
		method, path, host string
		code               int
	}{
		{"GET", "/one", "docs.example.test", 200},
		{"POST", "/other?q=1", "DOCS.example.test:80", 200},
		{"PATCH", "/items/%2F", "docs.example.test", 200},
		{"DELETE", "/anything", "docs.example.test", 200},
		{"GET", "/one", "sub.docs.example.test", 403},
	} {
		_, err := fmt.Fprintf(client, "%s %s HTTP/1.1\r\nHost: %s\r\nContent-Length: 3\r\nX-Agent-Mark: fake\r\n\r\nabc", step.method, step.path, step.host)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(reader, nil)
		if err != nil {
			t.Fatal(step.method, err)
		}
		_, err = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if err != nil || resp.StatusCode != step.code {
			t.Fatal(step.method, resp.StatusCode, err)
		}
		if step.code == 200 {
			if got := <-seen; got != step.method+"|"+step.path+"|docs.example.test|abc|" {
				t.Fatalf("unexpected upstream %q", got)
			}
		}
	}
	if calls.Load() != 4 {
		t.Fatal("denied request reached origin")
	}
}

func TestNoDialForForbiddenDestinations(t *testing.T) {
	p, err := policy.Compile(policy.Rules{Domains: []string{"docs.example.test"}}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	g := &Gateway{Policy: p, lookup: func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("169.254.169.254")}, nil
	}, dial: func(context.Context, string, string) (net.Conn, error) { calls.Add(1); return nil, io.EOF }}
	for _, host := range []string{"docs.example.test", "docs.example.test:8080", "wrong.example.test", "93.184.216.34"} {
		client, _ := exercise(t, g, "93.184.216.35:80")
		_, err := fmt.Fprintf(client, "GET / HTTP/1.1\r\nHost: %s\r\n\r\n", host)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(client), nil)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 403 {
			t.Fatal(resp.Status)
		}
	}
	if calls.Load() != 0 {
		t.Fatal("dialed prohibited destination")
	}
}
