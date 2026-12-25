// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

// Package budget accounts for proxy work across runs, tenants and the node.
// Admission is all-or-nothing. No caller queues behind a saturated scope.
package budget

import (
	"cmp"
	"errors"
	"sync"
	"time"
)

// Limits caps concurrent work, reserved buffer space and the combined
// guest-facing traffic in both directions for a single accounting scope.
type Limits struct {
	TCP            int   `json:"tcp,omitempty"`
	DNS            int   `json:"dns,omitempty"`
	TLS            int   `json:"tls,omitempty"`
	Requests       int   `json:"requests,omitempty"`
	BufferBytes    int64 `json:"buffer_bytes,omitempty"`
	BytesPerSecond int64 `json:"bytes_per_second,omitempty"`
}

// Config is host policy. Zero fields select individual defaults.
type Config struct {
	Run            Limits `json:"run,omitzero"`
	Tenant         Limits `json:"tenant,omitzero"`
	Node           Limits `json:"node,omitzero"`
	HandshakeBytes int    `json:"handshake_bytes,omitempty"`
	HandshakeMS    int    `json:"handshake_ms,omitempty"`
}

// Validate rejects invalid budgets before installing a configuration.
func (c Config) Validate() error {
	for _, l := range []Limits{c.Run, c.Tenant, c.Node} {
		if l.TCP < 0 || l.DNS < 0 || l.TLS < 0 || l.Requests < 0 || l.BufferBytes < 0 || l.BytesPerSecond < 0 {
			return errors.New("resource limits cannot be negative")
		}
	}
	if c.HandshakeBytes < 0 || c.HandshakeBytes > 1<<20 || c.HandshakeMS < 0 || c.HandshakeMS > 8000 {
		return errors.New("invalid TLS handshake limit (maximum 1 MiB and 8000 ms)")
	}
	return nil
}

// Handshake is a per-attempt snapshot taken when reserving a TLS slot.
type Handshake struct {
	Bytes   int
	Timeout time.Duration
}

const (
	tcp = iota
	dns
	tls
	request
	kinds
)

type key struct{ tenant, vm, run string }

type usage struct {
	open   [kinds]int
	buffer int64
}

type scope struct {
	capacity usage
	rate     int64
	active   map[key]usage
	traffic  map[key]int64
}

func (s *scope) configure(l, defaults Limits) {
	s.capacity.open = [kinds]int{
		tcp: cmp.Or(l.TCP, defaults.TCP), dns: cmp.Or(l.DNS, defaults.DNS),
		tls: cmp.Or(l.TLS, defaults.TLS), request: cmp.Or(l.Requests, defaults.Requests),
	}
	s.capacity.buffer = cmp.Or(l.BufferBytes, defaults.BufferBytes)
	s.rate = cmp.Or(l.BytesPerSecond, defaults.BytesPerSecond)
}

// Pool belongs to one manager and survives policy updates. Its mutex only
// protects counters. No I/O, audit, cancellation or drain holds the lock.
type Pool struct {
	mu        sync.Mutex
	scopes    [3]scope
	handshake Handshake
	window    time.Time
}

// New creates a shared pool from a validated host configuration.
func New(c Config) *Pool {
	p := &Pool{}
	for i := range p.scopes {
		p.scopes[i].active = make(map[key]usage)
		p.scopes[i].traffic = make(map[key]int64)
	}
	p.Reconfigure(c)
	return p
}

// Reconfigure replaces validated limits without resetting active reservations
// or spent bytes. Reduced caps apply at the next admission or transfer.
func (p *Pool) Reconfigure(c Config) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.scopes[0].configure(c.Run, Limits{TCP: 128, DNS: 16, TLS: 16, Requests: 32, BufferBytes: 16 << 20, BytesPerSecond: 64 << 20})
	p.scopes[1].configure(c.Tenant, Limits{TCP: 512, DNS: 64, TLS: 64, Requests: 128, BufferBytes: 64 << 20, BytesPerSecond: 256 << 20})
	p.scopes[2].configure(c.Node, Limits{TCP: 4096, DNS: 512, TLS: 256, Requests: 1024, BufferBytes: 512 << 20, BytesPerSecond: 1024 << 20})
	p.handshake = Handshake{Bytes: cmp.Or(c.HandshakeBytes, 128<<10), Timeout: time.Duration(cmp.Or(c.HandshakeMS, 8000)) * time.Millisecond}
}

// Account identifies one trusted binding. A nil account is for standalone
// gateways without node accounting. Handshake bounds still apply.
type Account struct {
	pool *Pool
	keys [3]key
}

// For binds accounting to the host's identity tuple. Reopening the same
// identity shares its reservations and bytes, including across policy reloads.
func (p *Pool) For(tenant, vm, run string) *Account {
	return &Account{pool: p, keys: [3]key{{tenant, vm, run}, {tenant: tenant}, {}}}
}

func (a *Account) reserve(kind int, buffer int64) (func(), Handshake, bool) {
	if a == nil {
		return func() {}, Handshake{Bytes: 128 << 10, Timeout: 8 * time.Second}, true
	}
	p := a.pool
	p.mu.Lock()
	defer p.mu.Unlock()
	if kind == tls {
		buffer = int64(p.handshake.Bytes)
	}
	for i, k := range a.keys {
		s := &p.scopes[i]
		u := s.active[k]
		if u.open[kind] >= s.capacity.open[kind] || buffer > s.capacity.buffer-u.buffer {
			return nil, Handshake{}, false
		}
	}
	for i, k := range a.keys {
		active := p.scopes[i].active
		u := active[k]
		u.open[kind]++
		u.buffer += buffer
		active[k] = u
	}
	return sync.OnceFunc(func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		for i, k := range a.keys {
			active := p.scopes[i].active
			u := active[k]
			u.open[kind]--
			u.buffer -= buffer
			if u == (usage{}) {
				delete(active, k)
			} else {
				active[k] = u
			}
		}
	}), p.handshake, true
}

// TryTCP reserves a stream and two 32 KiB copy buffers before dispatch.
func (a *Account) TryTCP() (release func(), ok bool) {
	release, _, ok = a.reserve(tcp, 64<<10)
	return
}

// TryDNS reserves one UDP query or bounded TCP DNS session and its buffers.
func (a *Account) TryDNS() (release func(), ok bool) {
	release, _, ok = a.reserve(dns, 8<<10)
	return
}

// TryTLS reserves a handshake and its configured input allowance.
func (a *Account) TryTLS() (release func(), limits Handshake, ok bool) {
	return a.reserve(tls, 0)
}

// TryRequest reserves one HTTP/1 exchange plus header and body copy buffers.
func (a *Account) TryRequest() (release func(), ok bool) {
	return a.TryBufferedRequest(0)
}

// TryBufferedRequest charges a response inspection buffer in the same atomic
// reservation as the HTTP request. No partial reservations survive failure.
func (a *Account) TryBufferedRequest(extra int64) (release func(), ok bool) {
	if extra < 0 || extra > 1<<30 {
		return nil, false
	}
	release, _, ok = a.reserve(request, (128<<10)+extra)
	return
}

// TryBytes charges a complete guest-side read or attempted write to a shared
// one-second window. Closing a flow cannot refund bytes for another connection.
func (a *Account) TryBytes(n int) bool {
	if n < 0 {
		return false
	}
	if n == 0 || a == nil {
		return true
	}
	p := a.pool
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	if now.Sub(p.window) >= time.Second {
		for i := range p.scopes {
			clear(p.scopes[i].traffic)
		}
		p.window = now
	}
	for i, k := range a.keys {
		s := &p.scopes[i]
		if int64(n) > s.rate-s.traffic[k] {
			return false
		}
	}
	for i, k := range a.keys {
		p.scopes[i].traffic[k] += int64(n)
	}
	return true
}
