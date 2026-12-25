// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package resolver

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"

	"github.com/gojue/agentnetfence/internal/policy"

	dns "golang.org/x/net/dns/dnsmessage"
)

const (
	maxUDP     = 4096
	maxTCP     = 16 << 10
	maxRecords = 64
)

func query(ctx context.Context, server netip.AddrPort, host string, typ dns.Type) ([]netip.Addr, error) {
	var nonce [2]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, ErrFailure
	}
	id := binary.BigEndian.Uint16(nonce[:])
	name, err := dns.NewName(host + ".")
	if err != nil {
		return nil, ErrRefused
	}
	q := dns.Question{Name: name, Type: typ, Class: dns.ClassINET}
	request := dns.Message{Header: dns.Header{ID: id, RecursionDesired: true}, Questions: []dns.Question{q}}
	wire, err := request.Pack()
	if err != nil {
		return nil, ErrRefused
	}
	for _, network := range []string{"udp", "tcp"} {
		raw, err := exchange(ctx, network, server, wire)
		if err != nil {
			if ctx.Err() != nil {
				return nil, contextError(ctx)
			}
			if errors.Is(err, ErrInvalid) {
				return nil, ErrInvalid
			}
			var e net.Error
			if errors.As(err, &e) && e.Timeout() {
				return nil, ErrTimeout
			}
			return nil, ErrFailure
		}
		// Check the envelope before acting on TC or RCODE. A truncated
		// datagram can have an incomplete answer section.
		var parser dns.Parser
		h, err := parser.Start(raw)
		if err != nil || h.ID != id || !h.Response || h.OpCode != 0 || binary.BigEndian.Uint16(raw[4:6]) != 1 {
			return nil, ErrInvalid
		}
		got, err := parser.Question()
		if err != nil || got.Type != typ || got.Class != dns.ClassINET || !strings.EqualFold(got.Name.String(), name.String()) {
			return nil, ErrInvalid
		}
		if h.Truncated {
			if network != "udp" || h.RCode != dns.RCodeSuccess {
				return nil, ErrInvalid
			}
			continue
		}
		var msg dns.Message
		count := 0
		for _, off := range []int{6, 8, 10} {
			count += int(binary.BigEndian.Uint16(raw[off:]))
		}
		if count > maxRecords || msg.Unpack(raw) != nil {
			return nil, ErrInvalid
		}
		switch h.RCode {
		case dns.RCodeSuccess:
			return addresses(msg.Answers, host, typ)
		case dns.RCodeNameError:
			return nil, ErrNoName
		case dns.RCodeRefused:
			return nil, ErrRefused
		case dns.RCodeServerFailure:
			if len(msg.Answers) != 0 {
				return nil, ErrInvalid
			}
			return nil, ErrFailure
		default:
			return nil, ErrInvalid
		}
	}
	return nil, ErrInvalid
}

// A connected socket restricts replies to the configured literal peer. Closing
// it interrupts reads immediately on revocation, even before the I/O deadline.
func exchange(ctx context.Context, network string, server netip.AddrPort, request []byte) ([]byte, error) {
	conn, err := (&net.Dialer{}).DialContext(ctx, network, server.String())
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, err
	}
	if network == "tcp" {
		request = append(binary.BigEndian.AppendUint16(nil, uint16(len(request))), request...)
	}
	if n, err := conn.Write(request); err != nil {
		return nil, err
	} else if n != len(request) {
		return nil, io.ErrShortWrite
	}
	if network == "udp" {
		buf := make([]byte, maxUDP+1)
		n, err := conn.Read(buf)
		if n > maxUDP {
			return nil, ErrInvalid
		}
		return buf[:n], err
	}
	var length [2]byte
	if _, err := io.ReadFull(conn, length[:]); err != nil {
		return nil, err
	}
	size := int(binary.BigEndian.Uint16(length[:]))
	if size < 12 || size > maxTCP {
		return nil, ErrInvalid
	}
	buf := make([]byte, size)
	_, err = io.ReadFull(conn, buf)
	return buf, err
}

// Accept only the queried name's complete chain as returned by this recursive
// server. Never issue a second lookup for an alias or consume glue as answers.
func addresses(records []dns.Resource, host string, typ dns.Type) ([]netip.Addr, error) {
	aliases := map[string]string{}
	var owner string
	var ips []netip.Addr
	for _, rr := range records {
		name, err := policy.CanonicalDomain(rr.Header.Name.String())
		if err != nil || rr.Header.Class != dns.ClassINET {
			return nil, ErrInvalid
		}
		if c, ok := rr.Body.(*dns.CNAMEResource); ok {
			target, err := policy.CanonicalDomain(c.CNAME.String())
			if err != nil || aliases[name] != "" {
				return nil, ErrInvalid
			}
			aliases[name] = target
			continue
		}
		if rr.Header.Type != typ || owner != "" && owner != name {
			return nil, ErrInvalid
		}
		owner = name
		switch body := rr.Body.(type) {
		case *dns.AResource:
			ips = append(ips, netip.AddrFrom4(body.A))
		case *dns.AAAAResource:
			ips = append(ips, netip.AddrFrom16(body.AAAA))
		default:
			return nil, ErrInvalid
		}
	}
	visited := map[string]bool{}
	for hops := 0; aliases[host] != ""; hops++ {
		if hops >= 8 || visited[host] {
			return nil, ErrInvalid
		}
		visited[host] = true
		host = aliases[host]
	}
	if len(aliases) != len(visited) || owner != "" && owner != host {
		return nil, ErrInvalid
	}
	return ips, nil
}
