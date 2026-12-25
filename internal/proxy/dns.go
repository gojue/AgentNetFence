// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"time"

	"github.com/gojue/agentnetfence/internal/policy"
	"github.com/gojue/agentnetfence/internal/resolver"

	dns "golang.org/x/net/dns/dnsmessage"
)

// DNSAnswer accepts one bounded question. No guest extensions, additional
// sections or arbitrary names are forwarded to the trusted host resolver.
func (g *Gateway) DNSAnswer(parent context.Context, pkt []byte) []byte {
	g = g.requestTrace(netip.AddrPortFrom(g.DNS, 53), "udp")
	event, source, code := "dns_malformed", "none", -1
	if g.Trace != nil {
		defer func() { g.reply(event, source, code) }()
	}
	if len(pkt) > 4096 || len(pkt) < 12 || binary.BigEndian.Uint16(pkt[4:6]) != 1 {
		return nil
	}
	var q dns.Parser
	h, err := q.Start(pkt)
	if err != nil || h.Response || h.OpCode != 0 {
		return nil
	}
	question, err := q.Question()
	if err != nil {
		return nil
	}
	msg := dns.Message{Header: dns.Header{ID: h.ID, Response: true, RecursionDesired: h.RecursionDesired,
		RecursionAvailable: true}, Questions: []dns.Question{question}}
	host, err := policy.CanonicalDomain(question.Name.String())
	if g.Trace != nil {
		g.observation.Domain = host
	}
	g, allowed := g.authorize(host)
	var failure string
	switch {
	case err != nil || question.Class != dns.ClassINET || !allowed:
		msg.RCode = dns.RCodeRefused
	case question.Type == dns.TypeAAAA:
		// No AAAA records on this IPv4-only slot.
	case question.Type == dns.TypeA:
		ctx, cancel := context.WithTimeout(parent, connectTimeout)
		defer cancel()
		ip, e := g.resolve(ctx, host)
		if e != nil {
			failure, msg.RCode = resolutionFailure(e)
			break
		}
		msg.Answers = []dns.Resource{{Header: dns.ResourceHeader{Name: question.Name, Class: dns.ClassINET,
			Type: dns.TypeA, TTL: 0}, Body: &dns.AResource{A: ip.As4()}}}
	default:
		msg.RCode = dns.RCodeRefused
	}
	wire, err := msg.Pack()
	if parent.Err() != nil {
		event = "dns_canceled"
		return nil
	}
	if err != nil {
		return nil
	}
	event, source, code = "dns_answer", "gateway", int(msg.RCode)
	switch msg.RCode {
	case dns.RCodeRefused:
		event = "dns_refused"
	}
	if failure != "" {
		g.detail(resolutionDetail(failure))
		event = failure
	}
	return wire
}

// A resolver refusal differs from local denial despite the same RCODE.
func resolutionDetail(event string) string {
	if event == "dns_refused" {
		return "dns_upstream_refused"
	}
	return event
}

// Preserve the ordinary guest DNS codes while giving the host a precise,
// fixed reason independent of the upstream server's response text.
func resolutionFailure(err error) (string, dns.RCode) {
	switch err {
	case resolver.ErrRefused:
		return "dns_refused", dns.RCodeRefused
	case resolver.ErrNoName:
		return "dns_no_records", dns.RCodeNameError
	case resolver.ErrNoRecords:
		return "dns_no_records", dns.RCodeSuccess
	case resolver.ErrBoundary:
		return "dns_boundary", dns.RCodeServerFailure
	case resolver.ErrTimeout:
		return "dns_timeout", dns.RCodeServerFailure
	case resolver.ErrInvalid:
		return "dns_invalid", dns.RCodeServerFailure
	default:
		return "dns_failure", dns.RCodeServerFailure
	}
}

func (g *Gateway) dnsTCP(ctx context.Context, c net.Conn) {
	_ = c.SetDeadline(time.Now().Add(12 * time.Second))
	var buf [4098]byte
	for range 8 {
		if _, err := io.ReadFull(c, buf[:2]); err != nil {
			return
		}
		size := int(binary.BigEndian.Uint16(buf[:2]))
		if size > 4096 || size < 12 {
			return
		}
		if _, err := io.ReadFull(c, buf[2:size+2]); err != nil {
			return
		}
		ans := g.DNSAnswer(ctx, buf[2:size+2])
		if len(ans) == 0 {
			return
		}
		binary.BigEndian.PutUint16(buf[:2], uint16(len(ans)))
		copy(buf[2:], ans)
		if _, err := c.Write(buf[:2+len(ans)]); err != nil {
			return
		}
	}
}
