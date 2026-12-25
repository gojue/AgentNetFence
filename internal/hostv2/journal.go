// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

// Package hostv2 owns the durable Worker API and v2 controller reconciliation.
// Checkpoints contain identities and pending acknowledgments, never rules or
// credentials. Traffic can start only after a newly authenticated snapshot.
package hostv2

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"regexp"
	"slices"
	"time"

	"github.com/gojue/agentnetfence/internal/ingress"
	"github.com/gojue/agentnetfence/internal/node"
	"github.com/gojue/agentnetfence/internal/runtimeid"
	"github.com/gojue/agentnetfence/internal/source"
	"github.com/gojue/agentnetfence/internal/statefile"
	"github.com/gojue/agentnetfence/internal/strictjson"
)

const journalKind = "anf-v2"

var id = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)
var mac = regexp.MustCompile(`^([a-fA-F0-9]{2}:){5}[a-fA-F0-9]{2}$`)

// Omission retains the original unscoped launch format. Reject an explicit
// empty identifier rather than silently stripping a requested restriction.
type optionalID string

func (v *optionalID) UnmarshalJSON(raw []byte) error {
	var name string
	if json.Unmarshal(raw, &name) != nil || !id.MatchString(name) {
		return errors.New("invalid local restriction identifier")
	}
	*v = optionalID(name)
	return nil
}

type attach struct {
	source.Placement
	Template    optionalID   `json:"template,omitempty"`
	Environment optionalID   `json:"environment,omitempty"`
	OnlineOnly  bool         `json:"online_only,omitempty"`
	Runtime     string       `json:"runtime"`
	PID         int          `json:"pid"`
	Ticks       uint64       `json:"start_ticks"`
	Boot        string       `json:"boot_id"`
	Slot        ingress.Slot `json:"slot"`
}

func (a attach) instance(run string) runtimeid.Instance {
	return runtimeid.Instance{
		VM: a.Sandbox, Run: run, Tenant: a.Tenant, Template: string(a.Template),
		Environment: string(a.Environment), OnlineOnly: a.OnlineOnly,
		Runtime: a.Runtime, PID: a.PID, StartTicks: a.Ticks, BootID: a.Boot, Slot: a.Slot,
	}
}
func (a attach) valid(run string) bool {
	if !a.Valid() || a.Runtime != "firecracker" || a.PID < 2 || !id.MatchString(a.Slot.NetNS) || !mac.MatchString(a.Slot.GuestMAC) {
		return false
	}
	_, err := runtimeid.New([]runtimeid.Instance{a.instance(run)})
	return err == nil
}

type record struct {
	Attach     attach    `json:"attach"`
	Run        string    `json:"run"`
	State      string    `json:"state"`
	Stop       string    `json:"stop_operation,omitempty"`
	Generation uint64    `json:"generation"`
	Installed  uint64    `json:"installed"`
	Policy     string    `json:"policy_id,omitempty"`
	Version    uint64    `json:"policy_version"`
	Digest     string    `json:"digest,omitempty"`
	Lease      time.Time `json:"expires_at,omitzero"`
	Ready      time.Time `json:"ready,omitzero"`
}

func (r *record) match(p source.Placement) bool {
	return r.Attach.Sandbox == p.Sandbox && r.Attach.Tenant == p.Tenant && r.Attach.Epoch == p.Epoch
}
func (r *record) eligible() bool {
	return r.State == "active" || r.State == "warm" || r.State == "preparing"
}

// An interrupted restart can leave a previously active record preparing.
// A never-authorized candidate is already closed and still needs a fresh pull.
// For an ordinary live run the manager's original lease timer remains in force.
func (r *record) disconnectReason(now time.Time) string {
	if !r.eligible() || r.Version == 0 {
		return ""
	}
	if !now.Before(r.Lease) {
		return "LEASE_EXPIRED"
	}
	if r.Attach.OnlineOnly || r.Attach.Environment != "" {
		return "MANAGEMENT_UNAVAILABLE"
	}
	return ""
}

// Keep tombstones after detach. Reusing the same run or epoch must not
// resurrect a closing run, even if the host agent has restarted.
type journal struct {
	Kind       string           `json:"kind"`
	Node       string           `json:"node"`
	Generation uint64           `json:"generation"`
	Entries    []*record        `json:"entries"`
	Pending    []source.Receipt `json:"pending"`
	Rejected   []rejection      `json:"rejected,omitempty"`
	Observed   time.Time        `json:"observed"`
	Lost       uint64           `json:"audit_lost"`
}

func (j *journal) lookup(run string) *record {
	for _, r := range j.Entries {
		if r.Run == run {
			return r
		}
	}
	return nil
}
func (j *journal) admit(a attach, run string) string {
	if !a.valid(run) {
		return "INVALID_REQUEST"
	}
	for _, r := range j.Entries {
		if r.Run == run {
			if r.Attach != a {
				return "IDEMPOTENCY_CONFLICT"
			}
			if !r.eligible() {
				return "INVALID_TRANSITION"
			}
			return "RETRY"
		}
		prev := r.Attach
		if prev.Tenant == a.Tenant && prev.Sandbox == a.Sandbox {
			if prev.Epoch >= a.Epoch {
				return "STALE_EPOCH"
			}
			if r.State != "detached" {
				return "INVALID_TRANSITION"
			}
		}
		if r.State != "detached" && (prev.PID == a.PID || prev.Slot.NetNS == a.Slot.NetNS) {
			return "INVALID_TRANSITION"
		}
	}
	return ""
}

func (j *journal) enqueue(r *record, event, reason string) {
	var random [16]byte
	rand.Read(random[:])
	ack := source.Receipt{Placement: r.Attach.Placement, ID: "ack-" + hex.EncodeToString(random[:]), Run: r.Run, Event: event}
	switch event {
	case "applied":
		ack.Generation, ack.Policy, ack.Version = r.Generation, r.Policy, r.Version
	case "ready":
		r.Ready = time.Now().UTC()
	case "failed":
		ack.Reason = reason
	case "isolated", "detached":
		ack.Operation = r.Stop
		if event == "isolated" {
			ack.Closed, ack.Withdrawn, ack.Flows = true, true, new(int)
		}
	}
	j.Pending = append(j.Pending, ack)
}

// A refused release must remain available for reconciliation. Moving it
// out of the delivery queue and preserving its exact contents are committed
// atomically so one rejected stop cannot block unrelated acknowledgments.
type rejection struct {
	Receipt    source.Receipt `json:"receipt"`
	Status     int            `json:"status"`
	RejectedAt time.Time      `json:"rejected_at"`
}

func (j *journal) settle(p source.Receipt, status int) {
	j.Pending = slices.DeleteFunc(j.Pending, func(q source.Receipt) bool { return p.ID == q.ID })
	if (status == 403 || status == 409) && (p.Event == "isolated" || p.Event == "detached") {
		j.Rejected = append(j.Rejected, rejection{Receipt: p, Status: status, RejectedAt: time.Now().UTC()})
	}
}

func (j *journal) validate(node string) error {
	invalid := errors.New("invalid v2 journal")
	if j.Kind != journalKind || !id.MatchString(j.Node) || j.Node != node || j.Entries == nil || j.Pending == nil || j.Observed.IsZero() || j.Observed.After(time.Now().Add(time.Second)) {
		return invalid
	}
	seen := map[string]bool{}
	for _, r := range j.Entries {
		if r == nil || !r.Attach.valid(r.Run) || seen[r.Run] || r.Generation > j.Generation {
			return invalid
		}
		switch r.State {
		case "active":
			if !id.MatchString(r.Policy) || r.Generation == 0 || r.Version == 0 || r.Lease.IsZero() || r.Stop != "" {
				return invalid
			}
		case "preparing", "warm":
			if r.Stop != "" {
				return invalid
			}
		case "detached", "isolated":
			if !id.MatchString(r.Stop) {
				return invalid
			}
		case "failed":
		default:
			return invalid
		}
		seen[r.Run] = true
	}
	for _, entry := range j.Rejected {
		p := entry.Receipt
		r := j.lookup(p.Run)
		if r == nil || !r.match(p.Placement) || r.Stop != p.Operation || !id.MatchString(p.ID) || !p.Valid() ||
			(p.Event != "isolated" && p.Event != "detached") || (entry.Status != 403 && entry.Status != 409) || entry.RejectedAt.IsZero() {
			return invalid
		}
	}
	for _, a := range j.Pending {
		r := j.lookup(a.Run)
		if r == nil || !r.match(a.Placement) || !id.MatchString(a.ID) || !a.Valid() {
			return invalid
		}
	}
	return nil
}

func openJournal(path, node string) (*statefile.File, *journal, error) {
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		initial := journal{Kind: journalKind, Node: node, Entries: []*record{}, Pending: []source.Receipt{}, Observed: time.Now().UTC()}
		if err := statefile.Init(path, initial); err != nil {
			return nil, nil, err
		}
	}
	f, err := statefile.Open(path)
	if err != nil {
		return nil, nil, err
	}
	var j journal
	if err = f.Read(&j); err == nil {
		err = j.validate(node)
	}
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	return f, &j, nil
}

// Status reports durable, redacted observations. A local checkpoint alone
// is never sufficient to deliver a sandbox to a user.
func Status(path string) (any, error) {
	// Dispatch and validate the same owner-only bytes, even if a writer
	// replaces the checkpoint concurrently. Both schemas enforce their kind.
	data, err := statefile.ReadBytes(path)
	if err != nil {
		return nil, err
	}
	var header struct{ Kind string }
	if err := json.Unmarshal(data, &header); err != nil {
		return nil, err
	}
	if header.Kind != journalKind {
		return node.DecodeReceipt(data)
	}
	var j journal
	if err := strictjson.Decode(data, &j); err != nil {
		return nil, err
	}
	if err := j.validate(j.Node); err != nil {
		return nil, err
	}
	runs := []map[string]any{}
	for _, r := range j.Entries {
		if r.State == "detached" {
			continue
		}
		phase := r.State
		if phase == "active" && !r.Lease.After(time.Now()) {
			phase = "expired"
		}
		row := map[string]any{"vm": r.Attach.Sandbox, "tenant_id": r.Attach.Tenant, "run": r.Run, "slot": r.Attach.Slot.NetNS, "placement_epoch": r.Attach.Epoch, "generation": r.Generation, "installed": r.Installed, "state": phase, "policy_id": r.Policy, "policy_version": r.Version}
		if r.Attach.Template != "" {
			row["template"] = string(r.Attach.Template)
		}
		if r.Attach.Environment != "" {
			row["environment"] = string(r.Attach.Environment)
		}
		if r.Attach.OnlineOnly {
			row["online_only"] = true
		}
		runs = append(runs, row)
	}
	return map[string]any{"node": j.Node, "generation": j.Generation, "runs": runs, "audit_lost": j.Lost, "pending": len(j.Pending), "rejected": len(j.Rejected), "observed": j.Observed}, nil
}
