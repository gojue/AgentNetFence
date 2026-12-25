// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"slices"
	"time"

	"github.com/gojue/agentnetfence/internal/policy"
	"github.com/gojue/agentnetfence/internal/strictjson"
)

const (
	invalid     = "INVALID_REQUEST"
	denied      = "SCOPE_DENIED"
	stale       = "STALE_EPOCH"
	conflict    = "IDEMPOTENCY_CONFLICT"
	transition  = "INVALID_TRANSITION"
	unavailable = "AUTHORITY_UNAVAILABLE"
	absent      = "NOT_FOUND"
)

var id = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127}$`)
var fingerprint = regexp.MustCompile(`^[0-9a-f]{64}$`)

func digest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// Stable typed encodings bind retries to the subject, path and full request.
// The prefix also makes the key a legal strictjson member name for opaque IDs.
func key(parts ...any) string {
	raw, err := json.Marshal(parts)
	if err != nil {
		panic(err)
	}
	return "h" + digest(raw)
}

type command struct {
	Operation string `json:"operation_id"`
	Action    string `json:"action"`
	Expected  uint64 `json:"expected_epoch"`
	Node      string `json:"node_id,omitempty"`
	Run       string `json:"run_id,omitempty"`
	Policy    string `json:"policy_id,omitempty"`
	Snapshot  string `json:"snapshot_id,omitempty"`
}

type target struct {
	Tenant    string `json:"tenant_id"`
	Sandbox   string `json:"sandbox_id"`
	Operation string `json:"operation_id"`
	Epoch     uint64 `json:"placement_epoch"`
	Run       string `json:"run_id,omitempty"`
}

type grant struct {
	Generation uint64    `json:"generation,omitempty"`
	Version    uint64    `json:"policy_version,omitempty"`
	Expires    time.Time `json:"expires_at,omitzero"`
}

type operation struct {
	target
	Action   string    `json:"action"`
	Node     string    `json:"node_id,omitempty"`
	Phase    string    `json:"phase"`
	Policy   string    `json:"policy_id,omitempty"`
	Snapshot string    `json:"snapshot_id,omitempty"`
	Reason   string    `json:"reason_code,omitempty"`
	Blocked  time.Time `json:"blocked_until,omitzero"`
	grant
}

type proofFields struct {
	Kind     string `json:"kind"`
	Node     string `json:"node_id"`
	Run      string `json:"run_id"`
	Epoch    uint64 `json:"placement_epoch"`
	Evidence string `json:"evidence_id"`
	Snapshot string `json:"snapshot_id,omitempty"`
}
type proof struct {
	ID string `json:"proof_id"`
	proofFields
}
type evidence struct {
	proofFields
	Cluster      string `json:"cluster_id"`
	Tenant       string `json:"tenant_id"`
	Sandbox      string `json:"sandbox_id"`
	Operation    string `json:"operation_id"`
	Network      bool   `json:"network_isolated"`
	Storage      bool   `json:"storage_isolated"`
	NeverStarted bool   `json:"never_started,omitempty"`
}

type receipt struct {
	target
	ID         string  `json:"receipt_id"`
	Event      string  `json:"event"`
	Generation uint64  `json:"generation,omitempty"`
	Policy     string  `json:"policy_id,omitempty"`
	Version    uint64  `json:"policy_version,omitempty"`
	Reason     string  `json:"reason_code,omitempty"`
	Closed     bool    `json:"ingress_closed,omitempty"`
	Withdrawn  bool    `json:"inbound_withdrawn,omitempty"`
	Flows      *uint64 `json:"remaining_flows,omitempty"`
}
type binding struct {
	target
	State   string        `json:"state"`
	Expires time.Time     `json:"expires_at"`
	Policy  string        `json:"policy_id,omitempty"`
	Version uint64        `json:"policy_version,omitempty"`
	Rules   *policy.Rules `json:"rules,omitempty"`
	Refs    []string      `json:"credential_refs,omitempty"`
}
type snapshot struct {
	Node       string    `json:"node_id"`
	Generation uint64    `json:"generation"`
	Deny       []string  `json:"deny"`
	Bindings   []binding `json:"bindings"`
}

// Presence matters even for zero and false in the disjoint request shapes.
// Each optional member has a non-zero constraint except remaining_flows.
func decode(body []byte, out any) bool {
	if strictjson.Decode(body, out) != nil {
		return false
	}
	var submitted, canonical map[string]json.RawMessage
	encoded, err := json.Marshal(out)
	if err != nil || json.Unmarshal(body, &submitted) != nil || json.Unmarshal(encoded, &canonical) != nil || len(submitted) != len(canonical) {
		return false
	}
	for name := range canonical {
		if _, ok := submitted[name]; !ok {
			return false
		}
	}
	for name, raw := range submitted {
		if name == "action" || name == "kind" || name == "event" || raw[0] != '"' {
			continue
		}
		var v string
		if json.Unmarshal(raw, &v) != nil || !id.MatchString(v) {
			return false
		}
	}
	switch v := out.(type) {
	case *command:
		pair := v.Node != "" && v.Run != ""
		switch v.Action {
		case "create":
			return v.Expected == 0 && pair && v.Policy != "" && v.Snapshot == ""
		case "pause":
			return v.Expected > 0 && pair && v.Policy == "" && v.Snapshot == ""
		case "resume":
			return v.Expected > 0 && pair && v.Policy == "" && v.Snapshot != ""
		case "destroy":
			return v.Expected > 0 && (v.Node == "") == (v.Run == "") && v.Policy == "" && v.Snapshot == ""
		}
	case *proof:
		return v.Epoch > 0 && (v.Kind == "stopped" || v.Kind == "fenced")
	case *receipt:
		if v.Epoch == 0 || v.Run == "" {
			return false
		}
		none := v.Policy == "" && v.Version == 0 && v.Reason == ""
		if v.Event == "isolated" {
			return v.Closed && v.Withdrawn && v.Flows != nil && *v.Flows == 0 && none
		}
		if v.Closed || v.Withdrawn || v.Flows != nil {
			return false
		}
		switch v.Event {
		case "ready":
			return none && v.Generation == 0
		case "applied":
			return v.Generation > 0 && v.Policy != "" && v.Version > 0 && v.Reason == ""
		case "detached":
			return none
		case "failed":
			return v.Reason != ""
		}
	}
	return false
}

func validIDs(list []string) bool {
	for i, v := range list {
		if !id.MatchString(v) || slices.Contains(list[:i], v) {
			return false
		}
	}
	return true
}
