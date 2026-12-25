// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package resolver

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gojue/agentnetfence/internal/policy"

	dns "golang.org/x/net/dns/dnsmessage"
)

func TestResolverConfig(t *testing.T) {
	var omitted *Config
	if got, err := omitted.Compile(); err != nil || got != nil || omitted.Clone() != nil {
		t.Fatal("unexpected resolver for omitted configuration")
	}
	valid := &Config{Public: []string{"[2001:db8::1]:53"}, Internal: []string{"10.0.0.1:53"}}
	clone := valid.Clone()
	valid.Public[0], valid.Internal[0] = "", ""
	if err := clone.Validate(); err != nil {
		t.Fatal("clone retained original arrays", err)
	}
	for _, bad := range []Config{
		{},
		{Public: []string{"resolver.example:53"}},
		{Public: []string{"127.0.0.1:0"}},
		{Public: []string{"0.0.0.0:53"}},
		{Public: []string{"224.0.0.1:53"}},
		{Public: []string{"[::ffff:127.0.0.1]:53"}},
		{Public: []string{"[fe80::1%eth0]:53"}},
		{Public: []string{"127.0.0.1:53"}, TimeoutMS: 2001},
		{Public: []string{"127.0.0.1:53"}, TimeoutMS: -1},
		{Public: []string{"[::1]:53"}, Internal: []string{"[0:0:0:0:0:0:0:1]:53"}},
		{Internal: []string{"127.0.0.1:53", "127.0.0.1:53"}},
		{Internal: []string{"127.0.0.1:1", "127.0.0.1:2", "127.0.0.1:3", "127.0.0.1:4", "127.0.0.1:5"}},
	} {
		if bad.Validate() == nil {
			t.Errorf("accepted invalid config %+v", bad)
		}
	}
}

// Both transports terminate on loopback. Count requests before answering so
// the client can check which server saw each name without using sleeps.
type testDNS struct {
	addr     string
	backup   bool
	udp, tcp atomic.Int32
	started  chan struct{}
}

func runDNS(t *testing.T, backup bool) *testDNS {
	t.Helper()
	stream, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	datagrams, err := net.ListenPacket("udp4", stream.Addr().String())
	if err != nil {
		stream.Close()
		t.Fatal(err)
	}
	s := &testDNS{addr: stream.Addr().String(), backup: backup, started: make(chan struct{}, 1)}
	var wg sync.WaitGroup
	t.Cleanup(func() {
		stream.Close()
		datagrams.Close()
		wg.Wait()
	})
	wg.Go(func() {
		buf := make([]byte, 512)
		for {
			n, peer, err := datagrams.ReadFrom(buf)
			if err != nil {
				return
			}
			s.udp.Add(1)
			if reply := s.respond(buf[:n], false); reply != nil {
				_, _ = datagrams.WriteTo(reply, peer)
			}
		}
	})
	wg.Go(func() {
		for {
			conn, err := stream.Accept()
			if err != nil {
				return
			}
			s.tcp.Add(1)
			s.serveTCP(conn)
		}
	})
	return s
}

func (s *testDNS) serveTCP(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(time.Second))
	var length [2]byte
	if _, err := io.ReadFull(c, length[:]); err != nil {
		return
	}
	data := make([]byte, binary.BigEndian.Uint16(length[:]))
	if _, err := io.ReadFull(c, data); err != nil {
		return
	}
	reply := s.respond(data, true)
	_, _ = c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(reply))), reply...))
}

func (s *testDNS) respond(data []byte, tcp bool) []byte {
	var msg dns.Message
	if msg.Unpack(data) != nil || len(msg.Questions) != 1 || msg.Response || !msg.RecursionDesired || len(msg.Additionals) != 0 {
		return nil
	}
	q := msg.Questions[0]
	msg.Response = true
	name := q.Name.String()
	owner := q.Name
	add := func(body dns.ResourceBody) {
		msg.Answers = append(msg.Answers, dns.Resource{Header: dns.ResourceHeader{Name: owner, Class: dns.ClassINET}, Body: body})
	}
	pack := func() []byte { out, _ := msg.Pack(); return out }
	if name == "db-fail.example." {
		msg.RCode = dns.RCodeServerFailure
		return pack()
	}
	if !s.backup {
		switch name {
		case "slow.example.":
			return nil
		case "cancel.example.":
			select {
			case s.started <- struct{}{}:
			default:
			}
			return nil
		case "refused.example.":
			msg.RCode = dns.RCodeRefused
			return pack()
		case "none.example.":
			msg.RCode = dns.RCodeNameError
			return pack()
		case "empty.example.":
			return pack()
		case "fail.example.":
			msg.RCode = dns.RCodeServerFailure
			return pack()
		case "partial.example.":
			if q.Type == dns.TypeAAAA {
				msg.RCode = dns.RCodeServerFailure
				return pack()
			}
		case "tcp.example.":
			if !tcp {
				msg.Truncated = true
				return pack()
			}
		case "spoof.example.":
			msg.ID++
		case "unrelated.example.":
			owner = dns.MustNewName("other.example.")
		case "cycle.example.":
			add(&dns.CNAMEResource{CNAME: owner})
		case "alias.example.":
			next := dns.MustNewName("edge.example.")
			add(&dns.CNAMEResource{CNAME: next})
			owner = next
		}
	}
	if q.Type == dns.TypeA {
		ip := [4]byte{93, 184, 216, 34}
		if s.backup {
			ip = [4]byte{1, 1, 1, 1}
		}
		if name == "db.example." {
			ip = [4]byte{10, 2, 3, 4}
		}
		add(&dns.AResource{A: ip})
		if !s.backup && name == "mixed.example." {
			add(&dns.AResource{A: [4]byte{10, 2, 3, 4}})
		}
	} else if q.Type == dns.TypeAAAA {
		ip := "2606:4700::1"
		if name == "db.example." || !s.backup && name == "mixed6.example." {
			ip = "fd12::1"
		}
		if !s.backup && name == "mapped.example." {
			ip = "::ffff:1.1.1.1"
		}
		add(&dns.AAAAResource{AAAA: netip.MustParseAddr(ip).As16()})
	}
	return pack()
}

func TestResolverE2E(t *testing.T) {
	primary, second := runDNS(t, false), runDNS(t, true)
	p, err := policy.Compile(policy.Rules{Domains: []string{
		"ok.example", "tcp.example", "alias.example", "cycle.example", "unrelated.example", "spoof.example",
		"slow.example", "fail.example", "partial.example", "refused.example", "none.example", "empty.example",
		"mixed.example", "mixed6.example", "mapped.example", "cancel.example",
	}, InternalDomains: []string{"db.example", "db-fail.example"}}, nil, []string{"10.0.0.0/8", "fd12::/32"})
	if err != nil {
		t.Fatal(err)
	}
	cfg := &Config{Public: []string{primary.addr}, Internal: []string{second.addr}, TimeoutMS: 250}
	r, err := cfg.Compile()
	if err != nil {
		t.Fatal(err)
	}
	// Mutation of the caller's inventory cannot cross-wire a compiled zone.
	cfg.Public[0], cfg.Internal[0] = cfg.Internal[0], cfg.Public[0]
	check := func(name string, wantErr error, first string, a, b, tcp int32) {
		t.Helper()
		x, y, z := primary.udp.Load(), second.udp.Load(), primary.tcp.Load()
		got, err := r.Lookup(t.Context(), p, name)
		if err != wantErr || wantErr != nil && len(got) != 0 || wantErr == nil && (len(got) != 2 || got[0].String() != first || !got[1].Is6()) {
			t.Fatalf("%s: got %v, %v; want %s, %v", name, got, err, first, wantErr)
		}
		if dx, dy, dz := primary.udp.Load()-x, second.udp.Load()-y, primary.tcp.Load()-z; dx != a || dy != b || dz != tcp || second.tcp.Load() != 0 {
			t.Fatalf("%s: unexpected queries %d %d %d, want %d %d %d", name, dx, dy, dz, a, b, tcp)
		}
	}
	check("OK.Example.", nil, "93.184.216.34", 2, 0, 0)
	check("db.example", nil, "10.2.3.4", 0, 2, 0)
	check("unknown.example", ErrRefused, "", 0, 0, 0)
	check("db-fail.example", ErrFailure, "", 0, 1, 0)
	check("slow.example", ErrTimeout, "", 1, 0, 0)
	check("tcp.example", nil, "93.184.216.34", 2, 0, 2)
	check("alias.example", nil, "93.184.216.34", 2, 0, 0)
	// Reconfigure the two endpoints as servers of one zone. The internal
	// zone is now absent, which must never fall back to these servers.
	r, err = (&Config{Public: []string{primary.addr, second.addr}, TimeoutMS: 250}).Compile()
	if err != nil {
		t.Fatal(err)
	}
	check("db.example", ErrRefused, "", 0, 0, 0)
	check("refused.example", ErrRefused, "", 1, 0, 0)
	check("none.example", ErrNoName, "", 1, 0, 0)
	check("empty.example", ErrNoRecords, "", 1, 0, 0)
	check("mixed.example", ErrBoundary, "", 1, 0, 0)
	check("mixed6.example", ErrBoundary, "", 2, 0, 0)
	check("mapped.example", ErrBoundary, "", 2, 0, 0)
	check("spoof.example", ErrInvalid, "", 1, 0, 0)
	check("unrelated.example", ErrInvalid, "", 1, 0, 0)
	check("cycle.example", ErrInvalid, "", 1, 0, 0)
	check("fail.example", nil, "1.1.1.1", 1, 2, 0)
	check("slow.example", nil, "1.1.1.1", 1, 2, 0)
	check("partial.example", nil, "1.1.1.1", 2, 2, 0)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	result := make(chan error, 1)
	before := second.udp.Load()
	go func() { _, err := r.Lookup(ctx, p, "cancel.example"); result <- err }()
	select {
	case <-primary.started:
		cancel()
	case <-time.After(time.Second):
		t.Fatal("query did not reach the primary")
	}
	select {
	case err := <-result:
		if err != context.Canceled || second.udp.Load() != before {
			t.Fatal("cancelled lookup reached backup", err)
		}
	case <-time.After(time.Second):
		t.Fatal("resolver did not honor cancellation")
	}
}
