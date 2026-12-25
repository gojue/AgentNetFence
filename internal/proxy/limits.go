// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"crypto/tls"
	"errors"
	"net"

	"github.com/gojue/agentnetfence/internal/budget"
)

var (
	errBandwidth = errors.New("traffic budget exhausted")
	errHandshake = errors.New("TLS handshake input limit exceeded")
)

// Account only on the guest-facing wire, including TLS records. Exposing
// ReaderFrom or WriterTo here would allow io.Copy to skip the byte checks.
type meteredConn struct {
	net.Conn
	account *budget.Account
	stop    func()
}

func (c *meteredConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if !c.account.TryBytes(n) {
		c.stop()
		return 0, errBandwidth
	}
	return n, err
}

func (c *meteredConn) Write(p []byte) (int, error) {
	if !c.account.TryBytes(len(p)) {
		c.stop()
		return 0, errBandwidth
	}
	return c.Conn.Write(p)
}

func (c *meteredConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errors.ErrUnsupported
}

// Limit bytes before the TLS parser, including fragmented records. Return
// exactly the bytes read; crypto/tls keeps any buffered application data.
type handshakeInput struct {
	net.Conn
	remaining int
}

func (c *handshakeInput) Read(p []byte) (int, error) {
	if c.remaining < 0 {
		return c.Conn.Read(p)
	}
	if c.remaining == 0 {
		return 0, errHandshake
	}
	n, err := c.Conn.Read(p[:min(len(p), c.remaining)])
	c.remaining -= n
	return n, err
}

func handshake(parent context.Context, raw net.Conn, config *tls.Config,
	start func(net.Conn, *tls.Config) *tls.Conn, limits budget.Handshake) (*tls.Conn, error) {
	ctx, cancel := context.WithTimeout(parent, limits.Timeout)
	defer cancel()
	input := &handshakeInput{Conn: raw, remaining: limits.Bytes}
	secure := start(input, config)
	if err := secure.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	// The application can start reading only after this function returns.
	input.remaining = -1
	return secure, nil
}
