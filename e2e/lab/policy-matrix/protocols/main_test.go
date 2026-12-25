// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"net/http"
	"strings"
	"testing"
)

const testID = "00112233445566778899aabbccddeeff"

func TestPublicTLSRejectsLabChains(t *testing.T) {
	cfg, err := (endpoint{host: "example.org"}).tlsConfig()
	if err != nil {
		t.Fatal(err)
	}
	cert := func(cn string) *x509.Certificate {
		return &x509.Certificate{Subject: pkix.Name{CommonName: cn}}
	}
	public := []*x509.Certificate{cert("example.org"), cert("Public CA")}
	if err := cfg.VerifyConnection(tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{public}}); err != nil {
		t.Fatal(err)
	}
	if cfg.VerifyConnection(tls.ConnectionState{}) == nil {
		t.Fatal("accepted unverified connection")
	}
	for _, brand := range []string{"AgentNetFence", "EarlierProject"} {
		for _, role := range []string{" lab only host", " lab service root", " lab only root"} {
			lab := []*x509.Certificate{public[0], cert(brand + role)}
			for _, chains := range [][][]*x509.Certificate{{lab}, {public, lab}} {
				if cfg.VerifyConnection(tls.ConnectionState{VerifiedChains: chains}) == nil {
					t.Fatalf("accepted lab chain for %q", brand+role)
				}
			}
		}
	}
}

// Verify the fixed route table and outgoing metadata without any network I/O.
func TestDestinationsAndHeaders(t *testing.T) {
	for _, tc := range []struct{ host, h2, udp string }{
		{"alpha.test", "", "10.77.0.2"},
		{"beta.test", "", "10.77.0.2"},
		{"example.com", "104.20.23.154", "172.66.147.243"},
		{"example.org", "172.66.157.237", "104.20.26.136"},
	} {
		for kind, ip := range map[string]string{"quic": tc.udp, "h3": tc.udp, "h2": tc.h2} {
			e, err := target(kind, tc.host)
			if ip == "" {
				if err == nil {
					t.Fatal("accepted internal h2")
				}
				continue
			}
			if err != nil || e.ip != ip || e.internal != (ip == "10.77.0.2") {
				t.Fatalf("unexpected endpoint %v: %v", e, err)
			}
			req, err := e.request(context.Background(), testID)
			if err != nil || req.Method != "GET" || req.URL.String() != "https://"+tc.host+"/" {
				t.Fatalf("unexpected request: %v", err)
			}
			if e.internal {
				if req.Header.Get("X-Test-ID") != testID {
					t.Fatal("missing internal echo ID")
				}
			} else if len(req.Header) != 1 || req.Header.Get("User-Agent") != "" || req.Header.Get("X-Test-ID") != "" {
				t.Fatal("unexpected public request metadata")
			}
		}
	}
}

func TestRejectInvalidArguments(t *testing.T) {
	for _, args := range [][]string{
		nil, {"h3", "example.org", ""}, {"h2", "example.com", strings.Repeat("x", 32)},
		{"h2", "alpha.test", testID}, {"quic", "example.net", testID},
		{"http", "example.com", testID}, {"h2", "example.com:443", testID},
	} {
		if r := run(args); r.OK || r.Error == "" || r.IP != "" {
			t.Fatalf("accepted invalid arguments: %v", args)
		}
	}
}

func TestRequireExpectedReply(t *testing.T) {
	for _, tc := range []struct {
		local  bool
		proto  string
		status int
		body   string
		ok     bool
	}{
		{false, "HTTP/2.0", 200, "<title>Example Domain</title>", true},
		{false, "HTTP/1.1", 200, "Example Domain", false},
		{false, "HTTP/2.0", 302, "Example Domain", false},
		{false, "HTTP/2.0", 200, "unexpected", false},
		{true, "HTTP/3.0", 200, testID, true},
		{true, "HTTP/3.0", 200, "wrong", false},
	} {
		e := endpoint{internal: tc.local}
		want := "HTTP/2.0"
		if e.internal {
			want = "HTTP/3.0"
		}
		resp := &http.Response{Proto: tc.proto, StatusCode: tc.status, Body: io.NopCloser(strings.NewReader(tc.body))}
		err := e.check(new(result), resp, testID, want)
		if (err == nil) != tc.ok {
			t.Fatalf("unexpected result for %+v: %v", tc, err)
		}
	}
}
