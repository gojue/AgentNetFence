// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"

	"github.com/gojue/agentnetfence/internal/logging"
	"github.com/gojue/agentnetfence/internal/policy"
	"github.com/gojue/agentnetfence/internal/resolver"

	dns "golang.org/x/net/dns/dnsmessage"
)

// Observe the gateway's actual DNS traffic. Business dialing stays in memory.
// A changing A record tests that the guest's earlier answer grants no access.
func TestResolverGatewayE2E(t *testing.T) {
	server, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var leaked, rebinding atomic.Int32
	done := make(chan struct{})
	t.Cleanup(func() { server.Close(); <-done })
	go func() {
		defer close(done)
		var buf [512]byte
		for {
			n, peer, err := server.ReadFrom(buf[:])
			if err != nil {
				return
			}
			var m dns.Message
			if m.Unpack(buf[:n]) != nil || len(m.Questions) != 1 {
				t.Error("malformed upstream request")
				continue
			}
			q := m.Questions[0]
			m.Response = true
			name := q.Name.String()
			switch name {
			case "fail.example.":
				m.RCode = dns.RCodeServerFailure
			case "slow.example.":
				continue
			case "denied.example.":
				m.RCode = dns.RCodeRefused
			case "missing.example.":
				m.RCode = dns.RCodeNameError
			case "empty.example.":
			case "bad.example.":
				m.ID++
			case "api.example.", "mixed.example.", "change.example.":
				h := dns.ResourceHeader{Name: q.Name, Class: dns.ClassINET}
				if q.Type == dns.TypeA {
					a := [4]byte{93, 184, 216, 34}
					if name == "change.example." && rebinding.Add(1) > 1 {
						a = [4]byte{10, 2, 3, 4}
					}
					m.Answers = []dns.Resource{{Header: h, Body: &dns.AResource{A: a}}}
				} else if name == "mixed.example." {
					m.Answers = []dns.Resource{{Header: h, Body: &dns.AAAAResource{AAAA: netip.MustParseAddr("fd12::1").As16()}}}
				}
			default:
				leaked.Add(1)
				m.RCode = dns.RCodeRefused
			}
			wire, err := m.Pack()
			if err != nil {
				t.Error(err)
				continue
			}
			_, _ = server.WriteTo(wire, peer)
		}
	}()

	g, legacy := dnsGateway(t, "93.184.216.34")
	g.Policy, err = policy.Compile(policy.Rules{
		Domains:         []string{"api.example", "mixed.example", "change.example", "fail.example", "slow.example", "missing.example", "empty.example", "denied.example", "bad.example"},
		InternalDomains: []string{"db.example"},
	}, nil, []string{"10.0.0.0/8"})
	if err != nil {
		t.Fatal(err)
	}
	g.Resolver, err = (&resolver.Config{Public: []string{server.LocalAddr().String()}, TimeoutMS: 250}).Compile()
	if err != nil {
		t.Fatal(err)
	}

	var event logging.Traffic
	g.Trace = func(row logging.Traffic) { event = row }
	for _, tc := range []struct {
		host  string
		code  dns.RCode
		event string
		count int
	}{
		{"api.example.", dns.RCodeSuccess, "dns_answer", 1},
		{"change.example.", dns.RCodeSuccess, "dns_answer", 1},
		{"db.example.", dns.RCodeRefused, "dns_refused", 0},
		{"unknown.example.", dns.RCodeRefused, "dns_refused", 0},
		{"denied.example.", dns.RCodeRefused, "dns_refused", 0},
		{"missing.example.", dns.RCodeNameError, "dns_no_records", 0},
		{"empty.example.", dns.RCodeSuccess, "dns_no_records", 0},
		{"mixed.example.", dns.RCodeServerFailure, "dns_boundary", 0},
		{"bad.example.", dns.RCodeServerFailure, "dns_invalid", 0},
		{"fail.example.", dns.RCodeServerFailure, "dns_failure", 0},
		{"slow.example.", dns.RCodeServerFailure, "dns_timeout", 0},
	} {
		event = logging.Traffic{}
		query := dnsQuery(t, tc.host, dns.TypeA, dns.ClassINET)
		dnsResponse(t, g.DNSAnswer(t.Context(), query), tc.code, tc.count)
		if event.Event != tc.event || event.Status != int(tc.code) || event.Dial != "none" {
			t.Fatalf("%s: unexpected audit %+v", tc.host, event)
		}
	}

	g.Trace = nil
	var dials int
	g.dial = func(_ context.Context, network, address string) (net.Conn, error) {
		dials++
		if network != "tcp4" || address != "93.184.216.34:80" {
			t.Error("unexpected business dial")
		}
		return nil, errors.New("synthetic failure")
	}
	for _, host := range []string{"change.example", "mixed.example", "db.example", "api.example"} {
		request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
		request.Host = host
		response := httptest.NewRecorder()
		g.forward(response, request, netip.MustParseAddrPort("93.184.216.34:80"), "")
		if host == "api.example" {
			if dials != 1 || response.Code != http.StatusBadGateway {
				t.Fatal("positive control never reached the dialer", dials, response.Code)
			}
		} else if dials != 0 || response.Code != http.StatusForbidden {
			t.Fatalf("unusable DNS answer for %s reached the dialer: %d, %d", host, dials, response.Code)
		}
	}

	// A framed guest request takes the same resolver path as a datagram.
	conn := dnsPipe(t, g)
	query := dnsQuery(t, "api.example.", dns.TypeA, dns.ClassINET)
	if _, err := conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(query))), query...)); err != nil {
		t.Fatal(err)
	}
	var length [2]byte
	if _, err := io.ReadFull(conn, length[:]); err != nil {
		t.Fatal(err)
	}
	wire := make([]byte, binary.BigEndian.Uint16(length[:]))
	if _, err := io.ReadFull(conn, wire); err != nil {
		t.Fatal(err)
	}
	dnsResponse(t, wire, dns.RCodeSuccess, 1)
	if legacy.Load() != 0 || leaked.Load() != 0 || rebinding.Load() != 2 {
		t.Fatal("system fallback, zone leak, or stale permission", legacy.Load(), leaked.Load(), rebinding.Load())
	}
}
