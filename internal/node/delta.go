// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package node

import (
	"encoding/json"
	"errors"
	"io"
	"slices"
	"time"

	"github.com/gojue/agentnetfence/internal/policy"
	"github.com/gojue/agentnetfence/internal/statefile"
	"github.com/gojue/agentnetfence/internal/strictjson"
)

// Encode emits a validated local snapshot. Missing slices stay omitted so an
// omitted tenant catalog never turns into a deny-all empty catalog or vice versa.
func (c Config) Encode() ([]byte, error) {
	if c.ManagementKeyID != "" {
		return nil, errors.New("cannot export remote identity to local snapshot")
	}
	raw, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	if len(raw) > 8<<20 {
		return nil, errors.New("snapshot too large")
	}
	if _, err := parse(raw); err != nil {
		return nil, err
	}
	return raw, nil
}

// A delta is a compare-and-swap of exactly one already assigned run. Identity,
// ceilings, deadlines (except an explicit renewal) and host settings are fixed.
type delta struct {
	Base       uint64        `json:"base_generation"`
	Generation uint64        `json:"generation"`
	Node       string        `json:"node"`
	VM         string        `json:"vm"`
	Run        string        `json:"run"`
	Op         string        `json:"op"`
	Rules      *policy.Rules `json:"rules,omitempty"`
	Refs       []string      `json:"credential_refs,omitempty"`
	End        *time.Time    `json:"expires_at,omitempty"`
}

func (d delta) apply(c Config, now time.Time) (Config, error) {
	if d.Base != c.Generation || d.Generation <= d.Base || d.Node != c.Node {
		return Config{}, errors.New("wrong node, stale base or non-increasing version")
	}
	index := slices.IndexFunc(c.Bindings, func(b Binding) bool { return b.VM == d.VM && b.Run == d.Run })
	if index < 0 {
		return Config{}, errors.New("unknown run")
	}
	c.Bindings = slices.Clone(c.Bindings)
	b := &c.Bindings[index]
	if d.Refs != nil && d.Op != "resume" || (d.Op == "renew") != (d.End != nil) || (d.Op == "replace" || d.Op == "resume") != (d.Rules != nil) {
		return Config{}, errors.New("incomplete or unexpected operation payload")
	}
	if d.Op != "delete" && !b.ExpiresAt.IsZero() && !b.ExpiresAt.After(now) {
		return Config{}, errors.New("expired target lease")
	}
	switch d.Op {
	case "replace":
		if !b.Enabled() {
			return Config{}, errors.New("replace requires active run")
		}
		b.Rules = d.Rules.Clone()
	case "renew":
		if !b.Enabled() || b.ExpiresAt.IsZero() || !d.End.After(b.ExpiresAt) {
			return Config{}, errors.New("renew requires an extension of an active finite lease")
		}
		b.ExpiresAt = *d.End
	case "pause":
		if !b.Enabled() {
			return Config{}, errors.New("pause requires active run")
		}
		b.CredentialRefs = nil
		b.State, b.Rules = "paused", policy.Rules{}
	case "resume":
		if b.State != "paused" && b.State != "warm" {
			return Config{}, errors.New("resume requires paused or warm run")
		}
		b.State, b.Rules = "active", d.Rules.Clone()
		b.CredentialRefs = slices.Clone(d.Refs)
	case "delete":
		c.Bindings = slices.Delete(c.Bindings, index, index+1)
	default:
		return Config{}, errors.New("unknown delta operation")
	}
	c.Generation = d.Generation
	for _, row := range c.Bindings {
		if row.Enabled() && !row.ExpiresAt.IsZero() && !row.ExpiresAt.After(now) {
			return Config{}, errors.New("snapshot has an expired lease")
		}
	}
	return c, c.Validate()
}

// PublishDelta serializes read/validate/rename under the snapshot's writer
// lock. Only a full, revalidated snapshot is made visible to a serving reader.
// The returned generation is a publication receipt, not an activation receipt.
func PublishDelta(path string, input io.Reader) (uint64, error) {
	raw, err := strictjson.Read(input)
	if err != nil {
		return 0, err
	}
	var d delta
	if err := strictjson.Decode(raw, &d); err != nil {
		return 0, err
	}
	file, err := statefile.Open(path)
	if err != nil {
		return 0, err
	}
	defer file.Close()
	c, err := Load(path)
	if err != nil {
		return 0, err
	}
	c, err = d.apply(c, time.Now())
	if err != nil {
		return 0, err
	}
	encoded, err := c.Encode()
	if err != nil {
		return 0, err
	}
	if err := file.Write(json.RawMessage(encoded)); err != nil {
		return 0, err
	}
	return c.Generation, nil
}
