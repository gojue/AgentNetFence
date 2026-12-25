// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package node

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/gojue/agentnetfence/internal/issuer"
)

// Only immutable state crosses from the configuration loop into the safety
// monitor. Detection cancels the same parent as process and ingress monitors.
type trustBoundary struct {
	local  []string
	node   string
	ca     CA
	issuer *issuer.Issuer
}

func (t *trustBoundary) verify(now time.Time) error {
	if t.issuer == nil {
		return nil
	}
	return t.issuer.VerifyHost(t.node, t.ca.Trust, now)
}

func clockSafe(start, now time.Time) bool {
	// Sub uses the monotonic component. Round(0) strips it for wall time.
	delta := now.Round(0).Sub(start.Round(0)) - now.Sub(start)
	return delta.Abs() < time.Second
}

// MonitorTrust checks trust even while a network fetch blocks. Host address
// drift invalidates the installed exclusions and needs a fresh activation.
func (m *Manager) MonitorTrust(ctx context.Context, cancel context.CancelCauseFunc) {
	start := time.Now()
	for {
		now := time.Now()
		if !clockSafe(start, now) {
			cancel(errors.New("unsafe host clock change"))
			return
		}
		delay := time.Second
		if current := m.safety.Load(); current != nil {
			local, err := LocalIPs()
			if err != nil || !slices.Equal(local, current.local) {
				cancel(errors.New("host interface set changed"))
				return
			}
			if current.issuer != nil {
				end, err := current.issuer.VerifyHostUntil(current.node, current.ca.Trust, now)
				if err != nil {
					if current != m.safety.Load() {
						continue
					}
					cancel(err)
					return
				}
				delay = min(delay, time.Until(end))
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		case <-m.checkTrust:
		}
	}
}
