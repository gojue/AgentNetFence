// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package budget

import (
	"encoding/json"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestConfig(t *testing.T) {
	var c Config
	if err := json.Unmarshal([]byte(`{"run":{"tcp":5},"tenant":{"tls":7},"node":{"bytes_per_second":15},"handshake_ms":80,"handshake_bytes":1024}`), &c); err != nil {
		t.Fatal(err)
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	p := New(c)
	if p.scopes[0].capacity.open != [kinds]int{5, 16, 16, 32} || p.scopes[1].capacity.open[tls] != 7 ||
		p.scopes[2].rate != 15 || p.handshake != (Handshake{1024, 80 * time.Millisecond}) {
		t.Fatal("incorrect overrides or defaults")
	}
	for _, c := range []Config{
		{Run: Limits{TCP: -1}}, {Run: Limits{Requests: -1}}, {Tenant: Limits{DNS: -1}},
		{Node: Limits{TLS: -1}}, {Tenant: Limits{BufferBytes: -1}}, {Node: Limits{BytesPerSecond: -1}},
		{HandshakeBytes: -1}, {HandshakeBytes: 1<<20 + 1}, {HandshakeMS: -1}, {HandshakeMS: 8001},
	} {
		if err := c.Validate(); err == nil {
			t.Errorf("invalid limits accepted: %+v", c)
		}
	}
}

func assertDrained(t *testing.T, p *Pool) {
	t.Helper()
	for i := range p.scopes {
		if n := len(p.scopes[i].active); n != 0 {
			t.Fatalf("scope %d retained %d reservations", i, n)
		}
	}
}

func TestHierarchy(t *testing.T) {
	limits := func(n int) Limits { return Limits{TCP: n, DNS: n, TLS: n, Requests: n} }
	for name, admit := range map[string]func(*Account) (func(), bool){
		"TCP":     (*Account).TryTCP,
		"DNS":     (*Account).TryDNS,
		"request": (*Account).TryRequest,
		"TLS": func(a *Account) (func(), bool) {
			done, _, ok := a.TryTLS()
			return done, ok
		},
	} {
		t.Run(name, func(t *testing.T) {
			p := New(Config{Run: limits(1), Tenant: limits(2), Node: limits(3)})
			reserve := func(tenant, vm, run string, want bool) func() {
				t.Helper()
				release, ok := admit(p.For(tenant, vm, run))
				if ok != want || (release != nil) != want {
					t.Fatalf("%q/%q/%q: admitted=%t, want %t", tenant, vm, run, ok, want)
				}
				return release
			}
			one := reserve("", "a", "1", true)
			reserve("", "a", "1", false)
			two := reserve("", "b", "1", true)
			reserve("", "c", "2", false)
			three := reserve("other", "a", "1", true)
			reserve("third", "a", "1", false)
			one()
			four := reserve("", "b", "2", true)
			one() // A stale duplicate release must not recover another slot.
			reserve("third", "a", "1", false)
			two()
			three()
			four()
			assertDrained(t, p)
		})
	}
}

func TestSharedBuffersAndReload(t *testing.T) {
	const total = (64 + 8 + 128 + 1) << 10
	p := New(Config{Tenant: Limits{BufferBytes: total}, HandshakeBytes: 1024})
	a, b := p.For("tenant", "a", "one"), p.For("tenant", "b", "two")
	stream, ok1 := a.TryTCP()
	query, ok2 := b.TryDNS()
	req, ok3 := a.TryRequest()
	hs, limits, ok4 := b.TryTLS()
	if !ok1 || !ok2 || !ok3 || !ok4 || limits.Bytes != 1024 {
		t.Fatal("exact buffer boundary rejected")
	}
	if _, _, ok := a.TryTLS(); ok {
		t.Fatal("exceeded the tenant's remaining buffer allowance")
	}
	p.Reconfigure(Config{Tenant: Limits{BufferBytes: 8 << 10}})
	if _, ok := b.TryDNS(); ok {
		t.Fatal("update forgot pending reservations")
	}
	hs()
	query()
	req()
	stream()
	assertDrained(t, p)
	query, ok2 = b.TryDNS()
	if !ok2 {
		t.Fatal("limits did not recover after old reservations ended")
	}
	query()
	assertDrained(t, p)
}

func TestTrafficWindow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := Config{Run: Limits{BytesPerSecond: 4}, Tenant: Limits{BytesPerSecond: 6}, Node: Limits{BytesPerSecond: 9}}
		p := New(c)
		a, b, x := p.For("a", "1", "r"), p.For("a", "2", "r"), p.For("x", "1", "r")
		if a.TryBytes(-1) || !a.TryBytes(0) || !a.TryBytes(4) || a.TryBytes(1) || b.TryBytes(3) || !b.TryBytes(2) {
			t.Fatal("run or tenant boundary not enforced atomically")
		}
		p.Reconfigure(c)
		if p.For("a", "1", "r").TryBytes(1) || x.TryBytes(4) || !x.TryBytes(3) {
			t.Fatal("node budget reset or partially charged after rejection")
		}
		time.Sleep(time.Second - 1)
		if x.TryBytes(1) {
			t.Fatal("window rolled early")
		}
		time.Sleep(1)
		if !x.TryBytes(4) || len(p.scopes[0].traffic) != 1 {
			t.Fatal("stale window not reclaimed")
		}
		assertDrained(t, p)
	})
}

func TestConcurrentAdmission(t *testing.T) {
	p := New(Config{Node: Limits{Requests: 5, BytesPerSecond: 11}})
	var wg sync.WaitGroup
	var traffic atomic.Int32
	var releases = make(chan func(), 64)
	for i := range 64 {
		wg.Go(func() {
			a := p.For("tenant", string(rune('a'+i)), "run")
			if release, ok := a.TryRequest(); ok {
				releases <- release
			}
			if a.TryBytes(1) {
				traffic.Add(1)
			}
		})
	}
	wg.Wait()
	close(releases)
	if len(releases) != 5 || traffic.Load() != 11 {
		t.Fatalf("admissions=%d, bytes=%d", len(releases), traffic.Load())
	}
	for release := range releases {
		wg.Go(release)
	}
	wg.Wait()
	assertDrained(t, p)
}

func TestAPIResponseBudget(t *testing.T) {
	a := New(Config{Run: Limits{BufferBytes: (4 << 20) + (128 << 10), Requests: 2}}).For("t", "a", "r")
	done, ok := a.TryBufferedRequest(4 << 20)
	if !ok {
		t.Fatal("first request did not fit")
	}
	if _, ok := a.TryRequest(); ok {
		t.Fatal("ignored reserved response memory")
	}
	done()
	if release, ok := a.TryBufferedRequest(4 << 20); !ok {
		t.Fatal("reservation not released")
	} else {
		release()
	}
}
