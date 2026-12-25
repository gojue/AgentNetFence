// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package takeover

import (
	"time"

	"github.com/gojue/agentnetfence/internal/ingress"
)

// DropReport is one verified slot's cumulative counters since installation.
// The identifiers always come from the pinned host inventory.
type DropReport struct {
	VM       string               `json:"vm"`
	Run      string               `json:"run"`
	Slot     string               `json:"slot"`
	Counters ingress.DropCounters `json:"counters"`
}

type sample struct {
	at       time.Time
	counters ingress.DropCounters
}

// SetDropReporter installs a nonblocking callback for changed kernel totals.
// The callback may be called concurrently by policy installation and monitoring.
// A nil callback disables reporting without changing validation.
func (n *Network) SetDropReporter(report func(DropReport)) {
	n.sampleMu.Lock()
	defer n.sampleMu.Unlock()
	n.report = report
	n.samples = make(map[string]sample)
}

func (n *Network) publishDrops(b binding, counters ingress.DropCounters) {
	slot := b.instance.Slot.NetNS
	n.sampleMu.Lock()
	report := n.report
	last := n.samples[slot]
	now := time.Now()
	if report == nil || counters == last.counters || now.Sub(last.at) < 2*time.Second {
		n.sampleMu.Unlock()
		return
	}
	n.samples[slot] = sample{now, counters}
	n.sampleMu.Unlock()
	report(DropReport{VM: b.instance.VM, Run: b.instance.Run, Slot: slot, Counters: counters})
}
