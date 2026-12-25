// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package source

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"sync/atomic"
	"time"

	"github.com/gojue/agentnetfence/internal/node"
	"github.com/gojue/agentnetfence/internal/policy"
	"github.com/gojue/agentnetfence/internal/runtimeid"
	"github.com/gojue/agentnetfence/internal/strictjson"
)

// Lifecycle is the pinned v2 transport. Its bootstrap contains no process
// inventory. Only authenticated local Worker calls may provide those details.
type Lifecycle struct {
	host     Bootstrap
	client   *management
	receipts string
}

// Node returns the locally provisioned audience.
func (l *Lifecycle) Node() string { return l.host.Node }

// ExpiresAt returns the management certificate's hard deadline.
func (l *Lifecycle) ExpiresAt() time.Time { return l.client.expires }

// Placement describes the remote authority, never the host-local ingress.
type Placement struct {
	Tenant    string `json:"tenant_id"`
	Sandbox   string `json:"sandbox_id"`
	Epoch     uint64 `json:"placement_epoch"`
	Operation string `json:"operation_id"`
}

// Valid identifies a fully specified operation and logical owner.
func (p Placement) Valid() bool {
	return p.Epoch > 0 && nodeName.MatchString(p.Tenant) && nodeName.MatchString(p.Sandbox) && nodeName.MatchString(p.Operation)
}

// Assignment is one member of a node-wide generation. Only an active member
// can contain business policy fields.
type Assignment struct {
	Placement
	Run     string        `json:"run_id"`
	State   string        `json:"state"`
	Expires time.Time     `json:"expires_at"`
	Policy  *string       `json:"policy_id,omitempty"`
	Version *uint64       `json:"policy_version,omitempty"`
	Rules   *policy.Rules `json:"rules,omitempty"`
	Refs    []string      `json:"credential_refs,omitempty"`
}

// Current carries the complete authenticated v2 response.
type Current struct {
	Node       string       `json:"node_id"`
	Generation uint64       `json:"generation"`
	Deny       []string     `json:"deny"`
	Bindings   []Assignment `json:"bindings"`
}

func (s Current) validate(host Bootstrap, now time.Time) error {
	invalid := errors.New("invalid v2 policy snapshot")
	if s.Node != host.Node || s.Generation < host.MinGeneration || s.Deny == nil || s.Bindings == nil {
		return invalid
	}
	if _, err := policy.Compile(policy.Rules{}, s.Deny, host.Internal); err != nil {
		return invalid
	}
	seen := map[[2]string]bool{}
	runs := map[string]bool{}
	for _, b := range s.Bindings {
		id := [2]string{b.Tenant, b.Sandbox}
		if !b.Valid() || !nodeName.MatchString(b.Run) || runs[b.Run] || seen[id] || !b.Expires.After(now) || b.Expires.Sub(now) > MaxLease {
			return invalid
		}
		seen[id], runs[b.Run] = true, true
		switch b.State {
		case "active":
			if b.Policy == nil || !nodeName.MatchString(*b.Policy) || b.Version == nil || *b.Version == 0 || b.Rules == nil || b.Rules.Domains == nil || b.Rules.InternalDomains == nil || b.Rules.TCP == nil {
				return invalid
			}
			refs := map[string]bool{}
			for _, ref := range b.Refs {
				if !nodeName.MatchString(ref) || refs[ref] {
					return invalid
				}
				refs[ref] = true
			}
		case "warm", "paused", "retired":
			if b.Rules != nil || b.Policy != nil || b.Version != nil || b.Refs != nil {
				return invalid
			}
		default:
			return invalid
		}
	}
	return nil
}

// Pull authenticates and bounds the full snapshot before any run is touched.
func (l *Lifecycle) Pull(ctx context.Context) (Current, error) {
	if !time.Now().Before(l.ExpiresAt()) {
		return Current{}, errors.New("management identity expired")
	}
	data, err := download(ctx, l.client.client, l.host.URL)
	if err != nil {
		return Current{}, err
	}
	var snap Current
	if strictjson.Decode(data, &snap) != nil {
		return Current{}, errors.New("malformed v2 response")
	}
	if err := snap.validate(l.host, time.Now()); err != nil {
		return Current{}, err
	}
	return snap, nil
}

// Inspect checks the rule syntax without assuming a live inventory. The
// host's per-run ceilings and slot constraints are applied by ForRun.
func (l *Lifecycle) Inspect(ctx context.Context) (uint64, int, error) {
	s, err := l.Pull(ctx)
	if err != nil {
		return 0, 0, err
	}
	// Template and environment names come only from the trusted local
	// Worker. An inspection cannot infer them from a tenant or policy ID.
	catalog, err := policy.NewHostCatalog(nil, slices.Concat(l.host.Deny, s.Deny), l.host.Internal)
	if err != nil {
		return 0, 0, errors.New("invalid policy boundaries")
	}
	for _, b := range s.Bindings {
		if b.State != "active" {
			continue
		}
		if err := catalog.Authorize(b.Tenant, "", *b.Rules); err != nil {
			return 0, 0, errors.New("invalid policy rules")
		}
		if len(b.Rules.Domains)+len(b.Rules.InternalDomains) != 0 && l.host.CA.Key == "" {
			return 0, 0, errors.New("domain grant requires a host intermediate CA")
		}
	}
	return s.Generation, len(s.Bindings), nil
}

// InventoryFor binds a trusted local launch to a new pidfd watcher.
func (l *Lifecycle) InventoryFor(inst runtimeid.Instance) (*Inventory, error) {
	instances := []runtimeid.Instance{inst}
	r, err := runtimeid.New(instances)
	if err != nil {
		return nil, err
	}
	if (l.host.Environments != nil || inst.Environment != "") && !slices.ContainsFunc(l.host.Environments, func(e node.Environment) bool {
		return e.Name == inst.Environment
	}) {
		return nil, errors.New("unknown or missing environment")
	}
	catalog, err := policy.NewCatalog(l.host.Tenants, l.host.Internal)
	if err != nil {
		return nil, err
	}
	if err := catalog.Authorize(inst.Tenant, inst.Template, policy.Rules{}); err != nil {
		return nil, err
	}
	return &Inventory{node: l.Node(), instances: instances, registry: r}, nil
}

type installedSource struct {
	remote *Lifecycle
	inv    *Inventory
	snap   Current
}

func (s installedSource) Fetch(ctx context.Context) (node.Config, error) {
	if err := ctx.Err(); err != nil {
		return node.Config{}, err
	}
	cfg, err := s.remote.host.resolve(s.snap, s.inv.registry, time.Now())
	cfg.ManagementKeyID = s.remote.client.keyID
	return cfg, err
}

// ForRun joins one active grant to local resources after the caller verifies
// operation and epoch. Reuse normal policy ceilings and proxy credential gates.
func (l *Lifecycle) ForRun(s Current, b Assignment, inv *Inventory) Source {
	s.Bindings = []Assignment{b}
	return installedSource{l, inv, s}
}

// Receipt is a durable, idempotent acknowledgment. The controller derives
// the issuing node from the TLS session, never a client-supplied header.
type Receipt struct {
	Placement
	ID         string `json:"receipt_id"`
	Run        string `json:"run_id"`
	Event      string `json:"event"`
	Generation uint64 `json:"generation,omitempty"`
	Policy     string `json:"policy_id,omitempty"`
	Version    uint64 `json:"policy_version,omitempty"`
	Reason     string `json:"reason_code,omitempty"`
	Closed     bool   `json:"ingress_closed,omitempty"`
	Withdrawn  bool   `json:"inbound_withdrawn,omitempty"`
	Flows      *int   `json:"remaining_flows,omitempty"`
}

// Send returns the authenticated HTTP result. A transport failure never
// constitutes a receipt acknowledgment, even if the write reached the peer.
func (l *Lifecycle) Send(ctx context.Context, ack Receipt) (int, error) {
	if !time.Now().Before(l.ExpiresAt()) {
		return 0, errors.New("management identity expired")
	}
	raw, err := json.Marshal(ack)
	if err != nil {
		return 0, err
	}
	var requested atomic.Bool
	req, err := http.NewRequestWithContext(context.WithValue(ctx, requestKey{}, &requested), http.MethodPost, l.receipts, bytes.NewReader(raw))
	if err != nil {
		return 0, errors.New("invalid receipt endpoint")
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := l.client.client.Do(req)
	if err != nil {
		return 0, classifyTransport(ctx, err)
	}
	defer res.Body.Close()
	if !requested.Load() {
		return 0, errors.New("missing client authentication")
	}
	return res.StatusCode, nil
}
