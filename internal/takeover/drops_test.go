// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package takeover

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gojue/agentnetfence/internal/ingress"
	"github.com/gojue/agentnetfence/internal/runtimeid"
)

func TestDropReportsArePerSlotAndBounded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := &mockSlot{}, &mockSlot{}
		active, stop := context.WithCancel(t.Context())
		defer stop()
		slot := func(id string, live context.Context, m *mockSlot) binding {
			return binding{runtimeid.Instance{VM: id, Run: "run-" + id, Slot: ingress.Slot{NetNS: "slot-" + id}}, live, m}
		}
		n := Network{slots: map[string]binding{"a": slot("a", active, a), "b": slot("b", t.Context(), b)}}
		reports := []DropReport{}
		n.SetDropReporter(func(d DropReport) { reports = append(reports, d) })
		verify := func(want int) {
			t.Helper()
			if err := n.Verify(t.Context()); err != nil || len(reports) != want {
				t.Fatal(err, reports)
			}
		}
		verify(0)
		a.counts.OtherProtocol.Packets = 2
		verify(1)
		a.counts.OtherProtocol.Packets = 3
		b.counts.Fragments.Packets = 7
		verify(2)
		time.Sleep(2*time.Second - time.Nanosecond)
		verify(2)
		time.Sleep(time.Nanosecond)
		verify(3)
		if reports[0].Counters.OtherProtocol.Packets != 2 || reports[1].Slot != "slot-b" || reports[1].Counters.Fragments.Packets != 7 ||
			reports[2].VM != "a" || reports[2].Run != "run-a" || reports[2].Counters.OtherProtocol.Packets != 3 {
			t.Fatalf("incorrect counters or attribution: %+v", reports)
		}
		time.Sleep(2 * time.Second)
		verify(3)
		stop()
		a.counts.Identity.Packets = 1
		verify(3)
		b.drift = errors.New("unverified counters")
		b.counts.Fragments.Packets = 8
		if n.Verify(t.Context()) == nil || len(reports) != 3 {
			t.Fatal("emitted unverified counters")
		}
	})
}

func TestConcurrentDropReports(t *testing.T) {
	b := binding{runtimeid.Instance{Slot: ingress.Slot{NetNS: "slot-a"}}, t.Context(), &mockSlot{}}
	var n Network
	var count atomic.Int32
	n.SetDropReporter(func(DropReport) { count.Add(1) })
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() { n.publishDrops(b, ingress.DropCounters{Identity: ingress.DropCount{Packets: 1}}) })
	}
	wg.Wait()
	if count.Load() != 1 || len(n.samples) != 1 {
		t.Fatal("unbounded sample count")
	}
}
