// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"cmp"
	"slices"
	"time"
)

type record struct {
	operation
	Fingerprint string    `json:"fingerprint"`
	ReadyUntil  time.Time `json:"ready_until,omitzero"`
	Longest     time.Time `json:"longest,omitzero"`
	Issued      []grant   `json:"issued,omitempty"`
	Isolated    bool      `json:"isolated"`
	Detached    bool      `json:"detached"`
	Verified    bool      `json:"verified"`
	FromPause   bool      `json:"from_pause,omitempty"`
}

type ledger struct {
	Cluster    string             `json:"cluster_id"`
	Generation uint64             `json:"generation"`
	Recorded   time.Time          `json:"recorded"`
	Floors     map[string]floor   `json:"floors"`
	Owners     map[string]string  `json:"owners"`
	Operations map[string]*record `json:"operations"`
	Runs       map[string]bool    `json:"runs"`
	Requests   map[string]string  `json:"requests"`
}

func (db *ledger) current(t target) *record {
	return db.Operations[db.Owners[key(t.Tenant, t.Sandbox)]]
}
func (db *ledger) lookup(t target) *record {
	r := db.Operations[key(t.Tenant, t.Operation)]
	if r == nil || r.Sandbox != t.Sandbox {
		return nil
	}
	return r
}
func (r *record) live() bool { return r.Action == "create" || r.Action == "resume" }

func (r *record) eligible(now time.Time) bool {
	if r.Phase == "failed" {
		return false
	}
	if r.Generation != 0 {
		return now.Before(r.Expires)
	}
	if len(r.Issued) > 0 {
		return now.Before(r.Longest)
	}
	return now.Before(r.ReadyUntil)
}

func (r *record) refresh(now time.Time, cat catalog) {
	if !r.live() || r.Phase == "failed" {
		return
	}
	p := cat[key(r.Tenant, r.Policy)]
	switch {
	case p.Version == 0:
		r.Phase, r.Reason = "failed", "POLICY_REVOKED"
	case !r.eligible(now):
		if !r.Longest.IsZero() {
			r.Phase, r.Reason = "failed", "LEASE_EXPIRED"
		} else {
			r.Phase = "preparing"
		}
	case !r.Blocked.IsZero() && !now.After(r.Blocked):
		r.Phase = "waiting_lease"
	case r.Version == p.Version:
		r.Phase = "active"
	default:
		r.Phase = "applying"
	}
}

func (db *ledger) progress(r *record, now time.Time, cat catalog) operation {
	out := r.operation
	if db.current(r.target) != r {
		out.Phase, out.Reason = "failed", "SUPERSEDED"
	} else {
		r.refresh(now, cat)
		out = r.operation
	}
	if out.Phase != "active" {
		out.grant = grant{}
	}
	if out.Phase != "waiting_lease" {
		out.Blocked = time.Time{}
	}
	return out
}

func (s scope) allowed(n, p string) bool {
	return (n == "" || slices.Contains(s.Nodes, n)) && (p == "" || slices.Contains(s.Policies, p))
}

// The caller is authenticated and tenant-scoped before this transaction.
// Dedupe before the CAS so a lost response cannot allocate a second epoch.
func (db *ledger) submit(c config, s scope, t target, v command, cat catalog) (*record, string) {
	t.Operation = v.Operation
	if !s.allowed(v.Node, v.Policy) {
		return nil, denied
	}
	k := key(t.Tenant, t.Operation)
	req := key("operation", t.Tenant, t.Operation)
	signature := key(s.Fingerprint, t.Sandbox, v)
	if prev := db.Operations[k]; prev != nil {
		if !s.allowed(prev.Node, prev.Policy) {
			return nil, denied
		}
		if db.Requests[req] != signature {
			return nil, conflict
		}
		return prev, ""
	}
	prev := db.current(t)
	if prev != nil {
		if !s.allowed(prev.Node, prev.Policy) {
			return nil, denied
		}
		if prev.Epoch != v.Expected {
			return nil, stale
		}
		if prev.Phase == "destroyed" || prev.Action == "destroy" {
			return nil, transition
		}
	} else if v.Expected != 0 {
		return nil, stale
	}
	t.Run, t.Epoch = v.Run, v.Expected
	r := &record{operation: operation{target: t, Node: v.Node, Policy: v.Policy, Action: v.Action}}
	if prev != nil {
		r.Policy = prev.Policy
		if !r.live() {
			r.Fingerprint = prev.Fingerprint
		}
	}
	if r.live() {
		if v.Action == "resume" {
			if prev == nil || prev.Phase != "paused" || prev.Snapshot != v.Snapshot {
				return nil, transition
			}
			if !prev.Longest.IsZero() {
				r.Blocked = prev.Longest.Add(time.Duration(c.Skew) * time.Second)
			}
			r.Snapshot = v.Snapshot
		} else if prev != nil {
			return nil, transition
		}
		if db.Runs[key(v.Run)] {
			return nil, transition
		}
		if cat[key(t.Tenant, r.Policy)].Version == 0 {
			return nil, denied
		}
		for _, n := range c.Nodes {
			if n.ID == v.Node {
				r.Fingerprint = n.Fingerprint
			}
		}
		if r.Fingerprint == "" {
			return nil, denied
		}
		r.Epoch++
		r.Phase = "preparing"
		db.Runs[key(v.Run)] = true
	} else {
		if prev == nil {
			return nil, transition
		}
		r.Longest = prev.Longest
		if prev.Phase == "paused" && v.Action == "destroy" && v.Node == "" {
			r.Phase = "destroyed"
		} else {
			if prev.Phase == "paused" || v.Node != prev.Node || v.Run != prev.Run {
				return nil, transition
			}
			// A previously admitted run may need to stop while its
			// approval is changing, withdrawn, expired or unreadable.
			if v.Action == "pause" && (!prev.live() || prev.Generation == 0) {
				return nil, transition
			}
			r.Phase = "revoking"
			r.ReadyUntil = prev.ReadyUntil
			// A failed snapshot may leave the original pause without proof.
			// Finish both local actions under their original operation ID.
			// A detached agent cannot repeat them for a replacement command.
			if v.Action == "destroy" && prev.Action == "pause" {
				if !prev.Isolated || !prev.Detached {
					return nil, transition
				}
				r.FromPause, r.Isolated, r.Detached = true, true, true
				r.release()
			}
		}
	}
	db.Operations[k] = r
	db.Owners[key(t.Tenant, t.Sandbox)] = k
	db.Requests[req] = signature
	return r, ""
}

func (r *record) release() {
	switch {
	case r.Verified && r.Detached && r.Isolated:
		if r.Action == "pause" {
			r.Phase = "paused"
		} else {
			r.Phase = "destroyed"
		}
	case r.Detached:
		r.Phase = "releasing"
	case r.Isolated:
		r.Phase = "isolated"
	}
}

// A fenced proof may replace local receipts, but never shortens Longest.
func (db *ledger) prove(c config, s scope, r *record, p proof) string {
	if !s.allowed(p.Node, r.Policy) {
		return denied
	}
	req := key("proof", r.Tenant, p.ID)
	signature := key(s.Fingerprint, r.target, p)
	if old := db.Requests[req]; old != "" {
		if old != signature {
			return conflict
		}
		return ""
	}
	if db.current(r.target) != r || p.Epoch != r.Epoch {
		return stale
	}
	if r.live() || r.Verified || p.Node != r.Node || p.Run != r.Run || r.Phase == "destroyed" || r.Phase == "paused" {
		return transition
	}
	if r.FromPause && p.Kind != "stopped" {
		return transition
	}
	if (r.Action == "pause") != (p.Snapshot != "") {
		return invalid
	}
	e, ok := c.verify(r.target, p)
	if !ok {
		return denied
	}
	if e.NeverStarted && (r.Action != "destroy" || p.Kind != "stopped" || !r.ReadyUntil.IsZero() || !r.Longest.IsZero()) {
		return transition
	}
	if e.NeverStarted || p.Kind == "fenced" {
		r.Isolated = true
		r.Detached = true
	}
	r.Verified, r.Snapshot = true, p.Snapshot
	r.release()
	db.Requests[req] = signature
	return ""
}

func (db *ledger) ack(n node, v receipt, now time.Time, cat catalog) string {
	r := db.lookup(v.target)
	// Unknown and unowned runs must be indistinguishable to node clients.
	if r == nil || r.Node != n.ID || r.Fingerprint != n.Fingerprint || r.Run != v.Run {
		return denied
	}
	req := key("receipt", v.Tenant, v.ID)
	signature := key(n.Fingerprint, v)
	if old := db.Requests[req]; old != "" {
		if old != signature {
			return conflict
		}
		return ""
	}
	if db.current(v.target) != r || v.Epoch != r.Epoch {
		return stale
	}
	if r.Phase == "destroyed" || r.Phase == "paused" || r.Phase == "failed" {
		return transition
	}
	switch v.Event {
	case "ready":
		if !r.live() || !r.Longest.IsZero() {
			return transition
		}
		if !now.Before(r.ReadyUntil) {
			r.ReadyUntil = now.Add(30 * time.Second)
		}
		r.refresh(now, cat)
	case "applied":
		if !r.live() || !r.eligible(now) || v.Generation <= r.Generation || r.Policy != v.Policy || cat[key(r.Tenant, r.Policy)].Version != v.Version {
			return transition
		}
		i := slices.IndexFunc(r.Issued, func(g grant) bool {
			return g.Generation == v.Generation && g.Version == v.Version && now.Before(g.Expires)
		})
		if i < 0 {
			return transition
		}
		r.grant = r.Issued[i]
		r.Issued = slices.Delete(r.Issued, 0, i+1)
		r.Phase = "active"
	case "isolated", "detached":
		if r.live() {
			return transition
		}
		if v.Event == "isolated" {
			r.Isolated = true
		} else {
			r.Detached = true
		}
		r.release()
	case "failed":
		if r.live() {
			r.Phase, r.Reason = "failed", v.Reason
		}
	}
	db.Requests[req] = signature
	return ""
}

// Record a grant before sending any bytes, including a response lost in
// transit. Polling alone must not roll forward an unacknowledged deadline.
func (db *ledger) pull(c config, n node, cat catalog, now time.Time) snapshot {
	db.Generation++
	out := snapshot{Node: n.ID, Generation: db.Generation, Deny: c.Deny, Bindings: []binding{}}
	deadline := now.Add(time.Duration(c.Lease) * time.Second)
	for _, op := range db.Owners {
		r := db.Operations[op]
		if r.Node != n.ID || r.Fingerprint != n.Fingerprint || r.Isolated || r.Detached || r.Phase == "destroyed" || r.Phase == "paused" {
			continue
		}
		r.refresh(now, cat)
		b := binding{target: r.target, Expires: deadline}
		switch r.Phase {
		case "preparing", "failed":
			continue
		case "revoking":
			b.State = "paused"
		case "waiting_lease":
			b.State = "warm"
		case "applying", "active":
			p := cat[key(r.Tenant, r.Policy)]
			b.State, b.Policy, b.Version, b.Rules, b.Refs = "active", r.Policy, p.Version, &p.Rules, p.Refs
			if r.Generation == 0 && r.ReadyUntil.Before(b.Expires) {
				b.Expires = r.ReadyUntil
			}
			if r.Longest.After(r.Expires) {
				b.Expires = r.Longest
			}
			g := grant{Generation: out.Generation, Version: p.Version, Expires: b.Expires}
			r.Issued = append(r.Issued, g)
			if r.Longest.Before(b.Expires) {
				r.Longest = b.Expires
			}
		default:
			continue
		}
		out.Bindings = append(out.Bindings, b)
	}
	slices.SortFunc(out.Bindings, func(a, b binding) int { return cmp.Compare(a.Run, b.Run) })
	return out
}
