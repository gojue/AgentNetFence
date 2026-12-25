// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package logging

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"sync"
	"testing"
	"time"
)

func auditRows(t *testing.T, out []byte) []map[string]any {
	t.Helper()
	var rows []map[string]any
	d := json.NewDecoder(bytes.NewReader(out))
	for {
		var row map[string]any
		if err := d.Decode(&row); err == io.EOF {
			return rows
		} else if err != nil {
			t.Fatal(err)
		}
		if row["time"] == nil || row["audit_session"] == nil {
			t.Fatal("missing time or audit session", row)
		}
		rows = append(rows, row)
	}
}

func TestTrafficQueue(t *testing.T) {
	var out bytes.Buffer
	q := NewQueue(&out, 8)
	emit := q.For("a", "boot", 42)
	endpoint := netip.MustParseAddrPort("10.5.0.20:443")
	emit(Traffic{Connection: 1, Original: endpoint, Target: endpoint, Peer: endpoint, Basis: "raw_tcp", Transport: "tcp", Event: "relay", Dial: "verified", Response: "none"})
	emit(Traffic{Connection: 1, Original: endpoint, Basis: "raw_tcp", Transport: "tcp", Event: "revoked", Closed: true, Lifetime: 2 * time.Millisecond, Drain: time.Millisecond})
	q.Unassigned("a", "boot", "udp")
	q.Drop("a", "boot", "slot-a", map[string]uint64{"tap_drop": 5})
	if err := q.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	emit(Traffic{Event: "late"})
	rows := auditRows(t, out.Bytes())
	if len(rows) != 4 || q.Lost() != 0 {
		t.Fatal(rows)
	}
	for _, row := range rows {
		if row["vm"] != "a" || row["run"] != "boot" || row["audit_session"] != rows[0]["audit_session"] {
			t.Fatal(row)
		}
	}
	if r := rows[0]; r["msg"] != "decision" || r["installed"] != 42.0 || r["port"] != 443.0 || r["connection_id"] != 1.0 ||
		r["original"] != endpoint.String() || r["target"] != endpoint.String() || r["peer"] != endpoint.String() ||
		r["assigned"] != true || r["dial"] != "verified" || r["basis"] != "raw_tcp" {
		t.Fatal(r)
	}
	if r := rows[1]; r["msg"] != "flow closed" || r["port"] != nil || r["event"] != "revoked" || r["drain_us"] != 1000.0 || r["lifetime_us"] != 2000.0 {
		t.Fatal(r)
	}
	if r := rows[2]; r["assigned"] != false || r["dial"] != "none" || r["peer"] != nil || r["original"] != nil || r["installed"] != nil {
		t.Fatal(r)
	}
	if r := rows[3]; r["event"] != "kernel_drop" || r["slot"] != "slot-a" || r["counters"].(map[string]any)["tap_drop"] != 5.0 {
		t.Fatal(r)
	}
}

type stuckSink struct {
	out              bytes.Buffer
	entered, release chan struct{}
	once             sync.Once
}

func (w *stuckSink) Write(data []byte) (int, error) {
	w.once.Do(func() { close(w.entered); <-w.release })
	return w.out.Write(data)
}

func TestBoundedQueueAndLoss(t *testing.T) {
	blocked := &stuckSink{entered: make(chan struct{}), release: make(chan struct{})}
	release := sync.OnceFunc(func() { close(blocked.release) })
	defer release()
	q := NewQueue(blocked, 1)
	emit := q.For("a", "r", 7)
	emit(Traffic{Event: "denied"})
	select {
	case <-blocked.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("sink not called")
	}
	var writers sync.WaitGroup
	for range 16 {
		writers.Go(func() {
			for range 16 {
				emit(Traffic{Event: "denied"})
			}
		})
	}
	writers.Wait()
	if q.Lost() != 255 {
		t.Fatal("queue grew or miscounted losses", q.Lost())
	}
	ctx, stop := context.WithCancel(t.Context())
	stop()
	if !errors.Is(q.Close(ctx), context.Canceled) {
		t.Fatal("stuck close ignored cancellation")
	}
	release()
	if err := q.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	rows := auditRows(t, blocked.out.Bytes())
	var losses, delivered float64
	for _, r := range rows {
		if r["event"] == "audit_lost" {
			if r["level"] != "WARN" {
				t.Fatal(r)
			}
			losses += r["lost"].(float64)
		} else {
			delivered++
		}
	}
	if losses != 255 || delivered != 2 {
		t.Fatal(rows)
	}
}

type failedSink struct {
	out      bytes.Buffer
	recover  bool
	attempts int
}

func (w *failedSink) Write(data []byte) (int, error) {
	w.attempts++
	if w.attempts == 1 || !w.recover {
		return 0, errors.New("sensitive diagnostic")
	}
	return w.out.Write(data)
}

func TestAuditSinkFailure(t *testing.T) {
	for _, recover := range []bool{false, true} {
		out := &failedSink{recover: recover}
		q := NewQueue(out, 2)
		q.Unassigned("a", "r", "tcp")
		if err := q.Close(t.Context()); q.Lost() != 1 || (err == nil) != recover || err != nil && err.Error() == "sensitive diagnostic" {
			t.Fatal("write loss not safely reported", q.Lost(), err)
		}
		if recover {
			rows := auditRows(t, out.out.Bytes())
			if len(rows) != 1 || rows[0]["event"] != "audit_lost" || rows[0]["lost_total"] != 1.0 || bytes.Contains(out.out.Bytes(), []byte("sensitive")) {
				t.Fatal(rows)
			}
		}
	}
}

func TestControlQueuePriorityAndLoss(t *testing.T) {
	blocked := &stuckSink{entered: make(chan struct{}), release: make(chan struct{})}
	release := sync.OnceFunc(func() { close(blocked.release) })
	defer release()
	q := NewQueue(blocked, 16)
	control := q.Control()
	q.Unassigned("a", "r", "tcp")
	select {
	case <-blocked.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("sink not called")
	}

	done := make(chan error, 1)
	go func() {
		// One excess event in each lane. The queued control lines must
		// survive reuse of zerolog's event buffer by subsequent calls.
		for range 17 {
			q.Unassigned("b", "r", "udp")
		}
		control.SnapshotActive(7, 2)
		control.SnapshotActive(8, 1)
		control.SnapshotActive(9, 0)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		done <- q.Close(ctx)
	}()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) || q.Lost() != 2 {
			t.Fatal("unexpected close or loss count", err, q.Lost())
		}
	case <-time.After(2 * time.Second):
		t.Fatal("control logging or shutdown blocked behind the sink")
	}

	release()
	if err := q.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	var rows []map[string]any
	var losses, controlLosses float64
	for _, line := range bytes.Split(bytes.TrimSpace(blocked.out.Bytes()), []byte{'\n'}) {
		var row map[string]any
		if err := json.Unmarshal(line, &row); err != nil || row["time"] == nil {
			t.Fatal("invalid log line", err, string(line))
		}
		if row["event"] == "audit_lost" {
			losses += row["lost"].(float64)
			controlLosses = row["control_lost_total"].(float64)
			continue
		}
		rows = append(rows, row)
	}
	if len(rows) != 19 || rows[0]["vm"] != "a" || losses != 2 || controlLosses != 1 {
		t.Fatal(rows, losses, controlLosses)
	}
	for i, row := range rows[1:3] {
		if row["msg"] != "snapshot active" || row["generation"] != float64(7+i) || row["bindings"] != float64(2-i) {
			t.Fatal("control line damaged or delayed behind data backlog", row)
		}
	}
	for _, row := range rows[3:] {
		if row["vm"] != "b" || row["transport"] != "udp" {
			t.Fatal(row)
		}
	}
}

func TestControlQueueConcurrentClose(t *testing.T) {
	blocked := &stuckSink{entered: make(chan struct{}), release: make(chan struct{})}
	release := sync.OnceFunc(func() { close(blocked.release) })
	defer release()
	q := NewQueue(blocked, 8)
	control := q.Control()
	control.RunExpired("a", "r")
	select {
	case <-blocked.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("control sink not called")
	}

	start := make(chan struct{})
	var writers sync.WaitGroup
	for range 16 {
		writers.Go(func() {
			<-start
			for range 32 {
				control.SnapshotActive(1, 1)
				q.Unassigned("a", "r", "tcp")
			}
		})
	}
	close(start)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := q.Close(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal("stalled control sink did not respect close deadline", err)
	}
	writers.Wait()
	release()
	if err := q.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	size := blocked.out.Len()
	control.RunExpired("late", "late")
	if size == 0 || blocked.out.Len() != size || !bytes.Contains(blocked.out.Bytes(), []byte(`"msg":"run expired"`)) {
		t.Fatal("control events not drained at shutdown")
	}
}

func TestControlQueueWriteFailure(t *testing.T) {
	out := &failedSink{recover: true}
	q := NewQueue(out, 1)
	q.Control().SnapshotActive(7, 2)
	if err := q.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	rows := auditRows(t, out.out.Bytes())
	if q.Lost() != 1 || len(rows) != 1 || rows[0]["event"] != "audit_lost" ||
		rows[0]["control_lost_total"] != 1.0 || rows[0]["lost_total"] != 1.0 {
		t.Fatal(rows, q.Lost())
	}
}
