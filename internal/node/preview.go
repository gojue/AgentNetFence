// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package node

import (
	"errors"
	"fmt"
	"time"

	"github.com/gojue/agentnetfence/internal/policy"
	"github.com/gojue/agentnetfence/internal/proxy"
)

// BindingPreview describes the permissions of one identified run. An expired
// binding has no usable grants, even if its original request was authorized.
type BindingPreview struct {
	Managed     []proxy.ServicePreview `json:"managed,omitempty"`
	VM          string                 `json:"vm"`
	Run         string                 `json:"run"`
	ExpiresAt   time.Time              `json:"expires_at,omitzero"`
	State       string                 `json:"state"`
	Environment string                 `json:"environment,omitempty"`
	Check       string                 `json:"required_check,omitempty"`
	Expired     bool                   `json:"expired"`
	policy.Preview
}

// Preview evaluates a validated snapshot at one instant. The caller can
// restrict the output to a VM, but cannot skip validation of other bindings.
func (c Config) Preview(vm string, hints policy.Hints, now time.Time) ([]BindingPreview, error) {
	if err := c.bindServices(); err != nil {
		return nil, err
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	profiles, err := compileProfiles(c.Environments, c.Internal)
	if err != nil {
		return nil, err
	}
	catalog, err := c.hostCatalog(c.excluded())
	if err != nil {
		return nil, err
	}
	previewer, err := catalog.NewPreviewer(hints)
	if err != nil {
		return nil, err
	}
	out := []BindingPreview{}
	// Bound aggregate expansion even if many VMs each have a small request.
	remaining := 1 << 16
	for _, b := range c.Bindings {
		if vm != "" && vm != b.VM {
			continue
		}
		expired := !b.ExpiresAt.IsZero() && !b.ExpiresAt.After(now)
		rules := b.Rules
		if expired || !b.Enabled() {
			rules = policy.Rules{}
		}
		scope, err := profiles.validate(b)
		if err != nil {
			return nil, err
		}
		view, err := previewer.ScopedBinding(b.Tenant, b.Template, rules, b.exclusions(), scope)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", b.VM, err)
		}
		remaining -= 1 + len(view.TCP) + len(view.Domains) + len(view.Warnings)
		var managed []proxy.ServicePreview
		if !expired && b.Enabled() {
			managed = b.services.Preview()
			for _, svc := range managed {
				remaining -= 1 + len(svc.API)
			}
		}
		for _, site := range view.API {
			remaining -= 1 + len(site.Allow)
		}
		for _, r := range view.TCP {
			remaining -= len(r.Effective) + len(r.Excluded) + len(r.BlockedByService)
		}
		if remaining < 0 {
			return nil, errors.New("snapshot preview exceeds 65536 items")
		}
		out = append(out, BindingPreview{Managed: managed, VM: b.VM, Run: b.Run, State: b.Phase(), Check: b.RequiredCheck(), Environment: b.Environment, ExpiresAt: b.ExpiresAt, Expired: expired, Preview: view})
	}
	if vm != "" && len(out) == 0 {
		return nil, fmt.Errorf("unregistered VM %q", vm)
	}
	return out, nil
}
