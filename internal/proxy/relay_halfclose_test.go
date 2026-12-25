// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/gojue/agentnetfence/internal/budget"
	"github.com/gojue/agentnetfence/internal/logging"
	"github.com/gojue/agentnetfence/internal/policy"
)

// Only the transparent destination and its matching peer address are
// synthetic. Preserve the real TCPConn.CloseWrite and both TCP byte streams.
type halfClosePeer struct {
	*net.TCPConn
	target netip.AddrPort
}

func (c halfClosePeer) RemoteAddr() net.Addr { return net.TCPAddrFromAddrPort(c.target) }

func TestRelayHalfClose(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	pair := func() (*net.TCPConn, *net.TCPConn) {
		t.Helper()
		listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		if err := listener.SetDeadline(deadline); err != nil {
			t.Fatal(err)
		}
		conn, err := (&net.Dialer{}).DialContext(ctx, "tcp4", listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		accepted, err := listener.AcceptTCP()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { accepted.Close() })
		for _, c := range []net.Conn{conn, accepted} {
			if err := c.SetDeadline(deadline); err != nil {
				t.Fatal(err)
			}
		}
		return conn.(*net.TCPConn), accepted
	}

	client, incoming := pair()
	peer, origin := pair()
	dst := netip.MustParseAddrPort("10.30.1.8:6379")
	var events []logging.Traffic
	g := &Gateway{
		Policy: sessionPolicy(t, policy.Rules{TCP: []policy.TCPRule{{CIDR: dst.Addr().String(), Port: dst.Port()}}}),
		Budget: budget.New(budget.Config{}).For("tenant", "vm", "run"),
		Trace:  func(row logging.Traffic) { events = append(events, row) },
		dial: func(_ context.Context, network, address string) (net.Conn, error) {
			if network != "tcp4" || address != dst.String() {
				return nil, net.ErrClosed
			}
			return halfClosePeer{peer, dst}, nil
		},
	}
	handle := NewSessions(g).Accept(ctx, incoming, dst)
	done := make(chan struct{})
	go func() { defer close(done); handle() }()

	// A server-first protocol must not need a guest byte to start the relay.
	banner := []byte("ready\n")
	if _, err := origin.Write(banner); err != nil {
		t.Fatal(err)
	}
	hello := make([]byte, len(banner))
	if _, err := io.ReadFull(client, hello); err != nil || !bytes.Equal(hello, banner) {
		t.Fatal("server greeting not delivered before client data", err)
	}
	request := []byte("transaction-73\n")
	if _, err := client.Write(request); err != nil {
		t.Fatal(err)
	}
	if err := client.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(origin)
	if err != nil || !bytes.Equal(got, request) {
		t.Fatal("origin did not observe complete request and EOF", err)
	}
	// The reply is larger than a relay buffer and cannot start before EOF.
	reply := append(bytes.Clone(got), bytes.Repeat([]byte("complete\n"), 8192)...)
	sent := make(chan error, 1)
	go func() {
		_, err := origin.Write(reply)
		if err == nil {
			err = origin.CloseWrite()
		}
		sent <- err
	}()
	body, err := io.ReadAll(client)
	if err != nil || !bytes.Equal(body, reply) {
		t.Fatal("client lost reply after CloseWrite", len(body), err)
	}
	if err := <-sent; err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("relay did not close after both write halves ended")
	}
	if len(events) != 2 || events[0].Event != "relay" || events[1].Event != "closed" ||
		events[1].Sent != int64(len(request)) || events[1].Received != int64(len(banner)+len(reply)) {
		t.Fatal("unexpected relay completion", events)
	}
}
