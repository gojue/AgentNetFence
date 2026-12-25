// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package node

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"time"

	"github.com/gojue/agentnetfence/internal/policy"
)

// Batch is a complete local snapshot for review. Snapshot includes host-local
// paths, so do not include it in operational summaries or logs.
type Batch struct {
	Generation uint64          `json:"generation"`
	Selected   []string        `json:"selected"`
	Pending    []string        `json:"pending"`
	Snapshot   json.RawMessage `json:"-"`
}

// PrepareBatch selects the next full snapshot. Shared boundaries are atomic,
// and a deferred run must not postpone any loss of an existing permission.
func PrepareBatch(old, next Config, vms []string, now time.Time) (Batch, error) {
	if err := preparePair(&old, &next); err != nil {
		return Batch{}, err
	}
	report, err := comparePrepared(old, next, policy.Hints{}, now)
	if err != nil {
		return Batch{}, err
	}
	a, b := old, next
	a.Generation, b.Generation = 0, 0
	a.Bindings, b.Bindings = nil, nil
	if !reflect.DeepEqual(a, b) {
		return Batch{}, errors.New("shared settings require one atomic full rollout")
	}
	if len(vms) == 0 {
		return Batch{}, errors.New("empty batch")
	}
	selected := map[string]bool{}
	for _, vm := range vms {
		if !validID.MatchString(vm) || selected[vm] {
			return Batch{}, errors.New("invalid or duplicate batch VM")
		}
		selected[vm] = true
	}
	result := Batch{Generation: next.Generation, Selected: slices.Clone(vms), Pending: []string{}}
	changed := map[string]bool{}
	for _, c := range report.Changes {
		if slices.Contains(c.Conflicts, "run_identity") || slices.Contains(c.Conflicts, "expired_lease") {
			return Batch{}, fmt.Errorf("candidate conflicts with run identity or lease for %s", c.VM)
		}
		if !selected[c.VM] && c.FirstBatch {
			return Batch{}, fmt.Errorf("cannot defer withdrawal for %s", c.VM)
		}
		if !selected[c.VM] && !changed[c.VM] {
			result.Pending = append(result.Pending, c.VM)
		}
		changed[c.VM] = true
	}
	for _, vm := range vms {
		if !changed[vm] {
			return Batch{}, fmt.Errorf("unknown or unchanged VM %s", vm)
		}
	}
	if len(result.Pending) > 0 {
		result.Generation = old.Generation + 1
		if result.Generation >= next.Generation {
			return Batch{}, errors.New("no intermediate generation available")
		}
	}

	// Validate the whole intermediate state. An otherwise valid assignment
	// can reuse a slot that is still occupied during an earlier wave.
	batch := next
	batch.Generation = result.Generation
	batch.Bindings = []Binding{}
	for i, c := range []Config{old, next} {
		for _, b := range c.Bindings {
			if selected[b.VM] != (i == 1) {
				continue
			}
			if b.Enabled() && !activeAt(b, now) {
				return Batch{}, fmt.Errorf("expired intermediate lease for %s", b.VM)
			}
			batch.Bindings = append(batch.Bindings, b)
		}
	}
	data, err := batch.Encode()
	if err != nil {
		return Batch{}, fmt.Errorf("invalid intermediate snapshot: %w", err)
	}
	result.Snapshot = data
	return result, nil
}
