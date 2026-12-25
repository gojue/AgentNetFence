// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package logging

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rs/zerolog"
)

// Traffic is a value-only observation of one connection or request. Only Domain
// and SNI may contain canonical client names, subject to host disclosure policy.
type Traffic struct {
	Event, Basis, Transport, Exit string
	Detail                        string
	NodeID, TenantID, PolicyID    string
	Domain, SNI                   string `json:"-"`
	Connection, Request           uint64
	Sent, Received                int64
	Original, Target, Peer        netip.AddrPort
	Dial, Response                string
	Status                        int
	Closed                        bool
	Lifetime, Drain               time.Duration
}

type entry struct {
	when          time.Time
	vm, run, slot string
	installed     uint64
	traffic       Traffic
	domainMode    string
	drops         any
}

// Queue isolates admission, cancellation and authorization from slow audit I/O.
// One consumer serializes records. No producer waits for a free queue slot.
type Queue struct {
	mu          sync.RWMutex
	closed      bool
	domainMode  string
	rows        chan entry
	control     chan []byte
	done        chan struct{}
	lost        atomic.Uint64
	controlLost atomic.Uint64
	err         error // written only by the consumer, read after done
}

// NewQueue starts a bounded audit sink. The caller owns out and must call
// Close after stopping producers. Negative or zero capacities select one slot.
func NewQueue(out io.Writer, capacity int) *Queue {
	q := &Queue{
		rows:    make(chan entry, max(1, capacity)),
		control: make(chan []byte, max(1, min(64, capacity/8))),
		done:    make(chan struct{}),
	}
	go q.run(out)
	return q
}

// Control returns a logger for trusted management events. Its reserved slots
// keep a burst of traffic decisions from displacing revocation receipts.
func (q *Queue) Control() Logger {
	return New(controlWriter{q})
}

type controlWriter struct{ q *Queue }

func (w controlWriter) Write(data []byte) (int, error) {
	q := w.q
	if q == nil {
		return len(data), nil
	}
	q.mu.RLock()
	defer q.mu.RUnlock()
	if !q.closed {
		// zerolog reuses its event buffer as soon as Write returns.
		select {
		case q.control <- bytes.Clone(data):
		default:
			q.controlLost.Add(1)
		}
	}
	// Report loss via the queue. Returning an error would let zerolog
	// synchronously write diagnostics to the same stalled stderr.
	return len(data), nil
}

// For pins the trusted owner and installed policy version to a worker.
// A nil queue selects the synchronous legacy callback in standalone gateways.
func (q *Queue) For(vm, run string, installed uint64) func(Traffic) {
	if q == nil {
		return nil
	}
	return func(t Traffic) {
		q.offer(entry{vm: vm, run: run, installed: installed, traffic: t})
	}
}

// Drop publishes an immutable snapshot of the host's fixed kernel counters.
// The caller owns the sampling interval and must not pass raw command output.
func (q *Queue) Drop(vm, run, slot string, counters any) {
	q.offer(entry{vm: vm, run: run, slot: slot, drops: counters, traffic: Traffic{Event: "kernel_drop"}})
}

// Unassigned records a source mismatch at this slot. The VM and run identify
// the expected slot owner only. The unknown sender never selects a policy.
func (q *Queue) Unassigned(vm, run, transport string) {
	q.offer(entry{vm: vm, run: run, traffic: Traffic{Event: "unassigned", Transport: transport}})
}

func (q *Queue) offer(row entry) {
	if q == nil {
		return
	}
	q.mu.RLock()
	defer q.mu.RUnlock()
	if q.closed {
		return
	}
	row.when = time.Now()
	row.domainMode = q.domainMode
	if row.domainMode != "plain" && row.domainMode != "sha256" {
		row.traffic.Domain, row.traffic.SNI = "", ""
	}
	select {
	case q.rows <- row:
	default:
		q.lost.Add(1)
	}
}

// Lost is the cumulative number of events dropped on saturation or write error.
func (q *Queue) Lost() uint64 {
	if q == nil {
		return 0
	}
	return q.lost.Load() + q.controlLost.Load()
}

// Close stops admission and waits up to the caller's deadline for the last
// records and loss notice. A stuck sink cannot hold a run's revocation open.
func (q *Queue) Close(ctx context.Context) error {
	if q == nil {
		return nil
	}
	q.mu.Lock()
	if !q.closed {
		q.closed = true
		close(q.rows)
		close(q.control)
	}
	q.mu.Unlock()
	select {
	case <-q.done:
		return q.err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (q *Queue) run(out io.Writer) {
	defer close(q.done)
	timer := time.NewTimer(time.Second)
	defer timer.Stop()
	var buf bytes.Buffer
	// Monotonic connection and request numbers are local to this process.
	log := zerolog.New(&buf).With().Str("audit_session", rand.Text()).Logger()
	write := func(data []byte) bool {
		n, err := out.Write(data)
		return err == nil && n == len(data)
	}
	flush := func() bool {
		ok := write(buf.Bytes())
		buf.Reset()
		return ok
	}
	var reported uint64
	warn := func() bool {
		controlLost := q.controlLost.Load()
		total := q.lost.Load() + controlLost
		if total == reported {
			return true
		}
		log.Warn().Timestamp().Str("event", "audit_lost").Uint64("lost", total-reported).
			Uint64("lost_total", total).Uint64("control_lost_total", controlLost).Msg("audit records lost")
		if !flush() {
			return false
		}
		reported = total
		return true
	}

	// Start the retry interval after the write returns. A slow, failing
	// sink must not keep a periodic tick ready ahead of every queued row.
	report := func() {
		warn()
		timer.Reset(time.Second)
	}
	rows, control := q.rows, q.control
	for rows != nil || control != nil {
		// Prefer already queued control lines between writes. Neither lane
		// can interrupt an in-progress write on the shared output.
		var line []byte
		var ok bool
		select {
		case <-timer.C:
			report()
			continue
		case line, ok = <-control:
		default:
			select {
			case <-timer.C:
				report()
				continue
			case line, ok = <-control:
			case row, open := <-rows:
				if !open {
					rows = nil
					continue
				}
				row.encode(log)
				if !flush() {
					q.lost.Add(1)
				}
				continue
			}
		}
		if !ok {
			control = nil
		} else if !write(line) {
			q.controlLost.Add(1)
		}
	}
	if !warn() {
		q.err = errors.New("audit loss could not be reported")
	}
}

func (r entry) encode(log zerolog.Logger) {
	t := r.traffic
	e := log.Info().Time("time", r.when).Str("vm", r.vm).Str("run", r.run).Str("event", t.Event)
	t.annotate(e, r.domainMode)
	switch t.Event {
	case "kernel_drop":
		e.Str("slot", r.slot).Interface("counters", r.drops).Msg("kernel drops")
		return
	case "unassigned":
		e.Str("transport", t.Transport).Bool("assigned", false).Str("dial", "none").Msg("source refused")
		return
	}
	e.Uint64("installed", r.installed).Bool("assigned", true).
		Uint64("connection_id", t.Connection).Str("basis", t.Basis).Str("transport", t.Transport)
	if t.Exit != "" {
		e.Str("exit", t.Exit)
	}
	if t.Original.IsValid() {
		e.Str("original", t.Original.String())
	}
	if t.Request != 0 {
		e.Uint64("request_id", t.Request)
	}
	if t.Closed {
		e.Int64("lifetime_us", t.Lifetime.Microseconds())
		if t.Basis == "raw_tcp" {
			e.Int64("sent", t.Sent).Int64("received", t.Received).Str("response", t.Response)
		}
		if t.Event == "revoked" {
			e.Int64("drain_us", t.Drain.Microseconds())
		}
		e.Msg("flow closed")
		return
	}
	if t.Target.IsValid() {
		e.Str("target", t.Target.String())
	}
	if t.Peer.IsValid() {
		e.Str("peer", t.Peer.String())
	}
	e.Str("dial", t.Dial).Str("response", t.Response)
	if t.Basis == "controlled_dns" {
		if t.Response == "gateway" {
			e.Int("rcode", t.Status)
		}
		e.Msg("dns decision")
		return
	}
	if t.Status != 0 {
		e.Int("status", t.Status)
	}
	if t.Event == "upstream_headers" {
		e.Msg("http response")
		return
	}
	// The legacy lab correlates decisions using vm/run/port. Additional
	// observations intentionally do not masquerade as new decisions.
	e.Uint16("port", t.Original.Port()).Msg("decision")
}
