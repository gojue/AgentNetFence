// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	dns "golang.org/x/net/dns/dnsmessage"

	"github.com/gojue/agentnetfence/internal/policy"
)

func dnsGateway(t *testing.T, answers ...string) (*Gateway, *atomic.Int32) {
	t.Helper()
	p, err := policy.Compile(policy.Rules{Domains: []string{"api.example"}}, []string{"9.9.9.9"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var ips []netip.Addr
	for _, a := range answers {
		ips = append(ips, netip.MustParseAddr(a))
	}
	var calls atomic.Int32
	g := &Gateway{Policy: p, DNS: netip.MustParseAddr("10.1.0.1")}
	g.lookup = func(ctx context.Context, network, host string) ([]netip.Addr, error) {
		calls.Add(1)
		if network != "ip" || host != "api.example." {
			t.Errorf("unexpected lookup %q %q", network, host)
		}
		return ips, ctx.Err()
	}
	return g, &calls
}

func dnsQuery(t *testing.T, host string, typ dns.Type, class dns.Class) []byte {
	t.Helper()
	msg := dns.Message{
		Header:    dns.Header{ID: 0x1234, RecursionDesired: true},
		Questions: []dns.Question{{Name: dns.MustNewName(host), Type: typ, Class: class}},
	}
	wire, err := msg.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

func dnsResponse(t *testing.T, wire []byte, code dns.RCode, count int) dns.Message {
	t.Helper()
	var msg dns.Message
	if err := msg.Unpack(wire); err != nil {
		t.Fatal(err)
	}
	if !msg.Response || msg.ID != 0x1234 || !msg.RecursionDesired || !msg.RecursionAvailable ||
		msg.RCode != code || len(msg.Questions) != 1 || len(msg.Answers) != count ||
		len(msg.Authorities) != 0 || len(msg.Additionals) != 0 {
		t.Fatalf("unexpected DNS response %+v", msg)
	}
	return msg
}

func TestDNSDatagram(t *testing.T) {
	g, calls := dnsGateway(t, "2606:4700::1", "::ffff:93.184.216.34", "1.1.1.1")
	query := dnsQuery(t, "Api.Example.", dns.TypeA, dns.ClassINET)
	msg := dnsResponse(t, g.DNSAnswer(t.Context(), query), dns.RCodeSuccess, 1)
	rr := msg.Answers[0]
	a, ok := rr.Body.(*dns.AResource)
	if !ok || a.A != [4]byte{93, 184, 216, 34} || rr.Header.TTL != 0 ||
		rr.Header.Type != dns.TypeA || rr.Header.Class != dns.ClassINET ||
		rr.Header.Name.String() != "Api.Example." || rr.Header.Name != msg.Questions[0].Name {
		t.Fatalf("unexpected DNS answer %+v", rr)
	}
	if calls.Load() != 1 {
		t.Fatalf("lookup count %d, want 1", calls.Load())
	}
}

func TestDNSWildcard(t *testing.T) {
	g := &Gateway{Policy: sessionPolicy(t, policy.Rules{Domains: []string{"*.example.test"}})}
	var calls int
	g.lookup = func(_ context.Context, _, name string) ([]netip.Addr, error) {
		calls++
		if name != "api.eu.example.test." {
			t.Errorf("unexpected lookup %q", name)
		}
		return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
	}
	query := dnsQuery(t, "API.eu.example.test.", dns.TypeA, dns.ClassINET)
	dnsResponse(t, g.DNSAnswer(t.Context(), query), dns.RCodeSuccess, 1)
	for _, name := range []string{"example.test.", "notexample.test.", "*.example.test."} {
		query := dnsQuery(t, name, dns.TypeA, dns.ClassINET)
		dnsResponse(t, g.DNSAnswer(t.Context(), query), dns.RCodeRefused, 0)
	}
	if calls != 1 {
		t.Fatalf("lookup count %d, want 1", calls)
	}
}

func TestDNSNoLookup(t *testing.T) {
	g, calls := dnsGateway(t, "93.184.216.34")
	for _, tc := range []struct {
		host  string
		typ   dns.Type
		class dns.Class
		code  dns.RCode
	}{
		{"api.example.", dns.TypeAAAA, dns.ClassINET, dns.RCodeSuccess},
		{"api.example.", dns.TypeTXT, dns.ClassINET, dns.RCodeRefused},
		{"api.example.", dns.TypeA, dns.ClassCHAOS, dns.RCodeRefused},
		{"sub.api.example.", dns.TypeA, dns.ClassINET, dns.RCodeRefused},
		{"other.example.", dns.TypeAAAA, dns.ClassINET, dns.RCodeRefused},
		{"127.0.0.1.", dns.TypeA, dns.ClassINET, dns.RCodeRefused},
		{"localhost.", dns.TypeA, dns.ClassINET, dns.RCodeRefused},
	} {
		query := dnsQuery(t, tc.host, tc.typ, tc.class)
		dnsResponse(t, g.DNSAnswer(t.Context(), query), tc.code, 0)
	}
	if calls.Load() != 0 {
		t.Fatalf("unexpected lookups: %d", calls.Load())
	}
}

func TestDNSInvalidAnswerSet(t *testing.T) {
	query := dnsQuery(t, "api.example.", dns.TypeA, dns.ClassINET)
	for _, ips := range [][]string{
		nil, {"2606:4700::1"}, {"93.184.216.34", "10.0.0.1"},
		{"9.9.9.9", "93.184.216.34"}, {"93.184.216.34", "fd00::1"},
		{"93.184.216.34", "::ffff:169.254.169.254"},
	} {
		g, calls := dnsGateway(t, ips...)
		dnsResponse(t, g.DNSAnswer(t.Context(), query), dns.RCodeServerFailure, 0)
		if calls.Load() != 1 {
			t.Fatalf("answers %v had %d lookups", ips, calls.Load())
		}
	}
}

func TestDNSMalformed(t *testing.T) {
	g, calls := dnsGateway(t)
	query := dnsQuery(t, "api.example.", dns.TypeA, dns.ClassINET)
	for _, pkt := range [][]byte{nil, query[:11], query[:12], query[:len(query)-1],
		append(query[:12:12], 0xc0, 0x0c), append(query, make([]byte, 4096)...)} {
		if g.DNSAnswer(t.Context(), pkt) != nil {
			t.Errorf("unexpected response to malformed packet of %d bytes", len(pkt))
		}
	}
	for _, edit := range []struct{ index, value int }{{2, 0x80}, {2, 0x08}, {5, 0}, {5, 2}} {
		pkt := append([]byte(nil), query...)
		pkt[edit.index] = byte(edit.value)
		if g.DNSAnswer(t.Context(), pkt) != nil {
			t.Errorf("accepted bad DNS header %x", pkt[:12])
		}
	}
	if calls.Load() != 0 {
		t.Fatalf("unexpected lookups: %d", calls.Load())
	}
}

// Use the gateway entry point so the configured DNS socket reaches dnsTCP
// even though the test policy has no TCP relay grants.
func dnsPipe(t *testing.T, g *Gateway) net.Conn {
	t.Helper()
	client, server := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		g.Handle(t.Context(), server, netip.AddrPortFrom(g.DNS, 53))
	}()
	t.Cleanup(func() {
		client.Close()
		<-done
	})
	if err := client.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return client
}

func TestDNSTCPFraming(t *testing.T) {
	g, calls := dnsGateway(t, "93.184.216.34")
	c := dnsPipe(t, g)
	for i := 0; i < 8; i++ {
		host, code, count := "api.example.", dns.RCodeSuccess, 1
		if i%2 != 0 {
			host, code, count = "other.example.", dns.RCodeRefused, 0
		}
		query := dnsQuery(t, host, dns.TypeA, dns.ClassINET)
		var length [2]byte
		binary.BigEndian.PutUint16(length[:], uint16(len(query)))
		for _, chunk := range [][]byte{length[:1], length[1:], query[:4], query[4:]} {
			if _, err := c.Write(chunk); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := io.ReadFull(c, length[:]); err != nil {
			t.Fatal(err)
		}
		packet := make([]byte, binary.BigEndian.Uint16(length[:]))
		if _, err := io.ReadFull(c, packet); err != nil {
			t.Fatal(err)
		}
		dnsResponse(t, packet, code, count)
	}
	if _, err := c.Read(make([]byte, 1)); err != io.EOF || calls.Load() != 4 {
		t.Fatalf("expected EOF after eight requests, got %v and %d lookups", err, calls.Load())
	}
}

func TestDNSTCPBadLength(t *testing.T) {
	g, calls := dnsGateway(t)
	for _, size := range []uint16{0, 11, 4097, 65535} {
		c := dnsPipe(t, g)
		if _, err := c.Write(binary.BigEndian.AppendUint16(nil, size)); err != nil {
			t.Fatal(err)
		}
		if _, err := c.Read(make([]byte, 1)); err != io.EOF {
			t.Errorf("length %d: expected EOF, got %v", size, err)
		}
	}
	if calls.Load() != 0 {
		t.Fatalf("unexpected lookups: %d", calls.Load())
	}
}
