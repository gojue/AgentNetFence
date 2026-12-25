// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

// Package source loads complete snapshots. Only a trusted local inventory can
// assign a process, a network namespace or a signing key to a remote grant.
package source

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"slices"
	"time"

	"github.com/gojue/agentnetfence/internal/budget"
	"github.com/gojue/agentnetfence/internal/egress"
	"github.com/gojue/agentnetfence/internal/node"
	"github.com/gojue/agentnetfence/internal/policy"
	"github.com/gojue/agentnetfence/internal/proxy"
	"github.com/gojue/agentnetfence/internal/resolver"
	"github.com/gojue/agentnetfence/internal/runtimeid"
	"github.com/gojue/agentnetfence/internal/strictjson"
)

// Source is consumed serially by the node's configuration loop. Fetch never
// mutates the live policy or activates listeners.
type Source interface {
	Fetch(context.Context) (node.Config, error)
}

// Bootstrap is provisioned locally and pinned for the lifetime of the daemon.
// The scheduler supplies a version floor at startup, including after recovery.
type Bootstrap struct {
	Services      []proxy.Service    `json:"services,omitzero"`
	Exits         []egress.Route     `json:"exits,omitzero"`
	HTTP2         bool               `json:"http2,omitempty"`
	Resolvers     *resolver.Config   `json:"resolvers,omitempty"`
	Node          string             `json:"node"`
	URL           string             `json:"url"`
	MinGeneration uint64             `json:"min_generation"`
	TLS           Credentials        `json:"tls"`
	CA            node.CA            `json:"ca,omitempty"`
	Deny          []string           `json:"deny"`
	Internal      []string           `json:"internal"`
	Environments  []node.Environment `json:"environments,omitzero"`
	Relays        []string           `json:"relays,omitempty"`
	Tenants       []policy.Tenant    `json:"tenants,omitzero"`
	Limits        budget.Config      `json:"limits,omitzero"`
}

// MaxLease bounds every authorization returned by the controller.
const MaxLease = 30 * time.Second

// Inventory is a host-provisioned launch record shared by both policy sources.
// It is never refreshed by SIGHUP or populated from a remote snapshot.
type Inventory struct {
	node      string
	instances []runtimeid.Instance
	registry  *runtimeid.Registry
	runs      map[runKey]context.Context
}

type runKey struct{ vm, run string }

// Instances returns a private copy of the scheduler's fixed launch records.
func (r *Inventory) Instances() []runtimeid.Instance { return slices.Clone(r.instances) }

// OpenInventory loads a trusted local manifest for managed file mode.
func OpenInventory(path string) (*Inventory, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := strictjson.Read(f)
	if err != nil {
		return nil, err
	}
	var manifest struct {
		Node      string               `json:"node"`
		Instances []runtimeid.Instance `json:"instances"`
	}
	if strictjson.Decode(raw, &manifest) != nil || !nodeName.MatchString(manifest.Node) {
		return nil, errors.New("invalid local launch manifest")
	}
	reg, err := runtimeid.New(manifest.Instances)
	if err != nil {
		return nil, err
	}
	return &Inventory{node: manifest.Node, instances: manifest.Instances, registry: reg}, nil
}

// CheckBindings prevents a reloaded local snapshot from swapping two live
// runs' slots. Matching one VM or one namespace alone is insufficient.
func (r *Inventory) CheckBindings(cfg node.Config) error {
	if cfg.Node != "" && cfg.Node != r.node {
		return errors.New("wrong inventory node")
	}
	for _, b := range cfg.Bindings {
		v, ok := r.registry.Lookup(b.VM, b.Run)
		if !ok || v.Slot != b.Slot || v.Tenant != b.Tenant || v.Template != b.Template || v.Environment != b.Environment || v.OnlineOnly != b.OnlineOnly {
			return fmt.Errorf("VM %s does not match launch manifest", b.VM)
		}
	}
	return nil
}

// RunContext returns the lifetime of exactly one pinned process. A retired
// identity stays canceled even if a newer policy includes its old grant.
func (r *Inventory) RunContext(vm, run string) context.Context {
	return r.runs[runKey{vm, run}]
}

var nodeName = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127}$`)

// OpenLifecycle pins the current API, local policy limits and the node's
// management identity. Only a trusted Worker can supply launch records.
func OpenLifecycle(path string) (*Lifecycle, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := strictjson.Read(f)
	if err != nil {
		return nil, err
	}
	var b Bootstrap
	if strictjson.Decode(raw, &b) != nil {
		return nil, errors.New("invalid remote bootstrap JSON")
	}
	u, err := url.Parse(b.URL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil, errors.New("policy service requires an HTTPS URL without credentials, query or fragment")
	}
	if u.EscapedPath() != "/v2/current" {
		return nil, errors.New("remote bootstrap requires /v2/current")
	}
	if !nodeName.MatchString(b.Node) || b.MinGeneration == 0 || b.Deny == nil || b.Internal == nil {
		return nil, errors.New("missing node, positive min_generation or explicit local network boundaries")
	}
	if _, err := policy.Compile(policy.Rules{}, b.Deny, b.Internal); err != nil {
		return nil, err
	}
	if (b.CA.Key == "") != (b.CA.Cert == "") || (b.CA.Key != "" && b.CA.Key == b.TLS.Key) {
		return nil, errors.New("invalid or shared signing and management credentials")
	}
	if err := (node.Config{Generation: 1, Node: b.Node, CA: b.CA, Internal: b.Internal, Deny: b.Deny, Exits: egress.Clone(b.Exits), Services: proxy.CloneServices(b.Services), HTTP2: b.HTTP2, Resolvers: b.Resolvers, Relays: b.Relays, Environments: b.Environments, Tenants: b.Tenants, Limits: b.Limits, Bindings: []node.Binding{}}).Validate(); err != nil {
		return nil, err
	}
	for _, service := range b.Services {
		if service.TokenFile == b.TLS.Key {
			return nil, errors.New("service and management keys must be distinct")
		}
	}
	client, err := newClient(b.TLS)
	if err != nil {
		return nil, err
	}
	u.Path = "/v2/receipts"
	return &Lifecycle{host: b, client: client, receipts: u.String()}, nil
}

// Watch binds one independent context per process before serving traffic.
// An unknown monitoring failure cancels the whole pinned inventory.
func (r *Inventory) Watch(ctx context.Context) (context.Context, error) {
	if r.runs != nil {
		return nil, errors.New("process inventory already pinned")
	}
	live, cancel := context.WithCancelCause(ctx)
	r.runs = make(map[runKey]context.Context)
	stops := make(map[runKey]context.CancelFunc)
	for _, v := range r.instances {
		key := runKey{v.VM, v.Run}
		r.runs[key], stops[key] = context.WithCancel(live)
	}
	events, err := r.registry.Watch(live, func(vm, run string) {
		if stop := stops[runKey{vm, run}]; stop != nil {
			stop()
		} else {
			cancel(errors.New("process monitor reported unknown ownership"))
		}
	})
	if err != nil {
		cancel(err)
		return nil, err
	}
	go func() {
		select {
		case <-live.Done():
		case err := <-events:
			if err == nil {
				err = errors.New("process monitor stopped")
			}
			cancel(err)
		}
	}()
	return live, nil
}

func (b Bootstrap) resolve(s Current, inventory runtimeid.Resolver, now time.Time) (node.Config, error) {
	if err := s.validate(b, now); err != nil {
		return node.Config{}, err
	}
	cfg := node.Config{Node: b.Node, Environments: node.CloneEnvironments(b.Environments), Exits: egress.Clone(b.Exits), Services: proxy.CloneServices(b.Services), HTTP2: b.HTTP2, Resolvers: b.Resolvers.Clone(), Relays: slices.Clone(b.Relays), Generation: s.Generation, CA: b.CA, Internal: slices.Clone(b.Internal), Tenants: policy.CloneTenants(b.Tenants), Limits: b.Limits,
		Deny: slices.Concat(b.Deny, s.Deny), Bindings: make([]node.Binding, 0, len(s.Bindings))}
	for i, g := range s.Bindings {
		inst, ok := inventory.Lookup(g.Sandbox, g.Run)
		if !ok || inst.VM != g.Sandbox || inst.Run != g.Run || inst.Tenant != g.Tenant || g.State != "active" {
			return node.Config{}, fmt.Errorf("grant %d has no matching active host run", i)
		}
		binding := node.Binding{VM: g.Sandbox, Run: g.Run, Environment: inst.Environment, OnlineOnly: inst.OnlineOnly, State: g.State, PolicyID: *g.Policy, CredentialRefs: slices.Clone(g.Refs), Tenant: inst.Tenant, Template: inst.Template, Slot: inst.Slot, Rules: g.Rules.Clone(), ExpiresAt: g.Expires}
		if binding.HasDomains() && b.CA.Key == "" {
			return node.Config{}, errors.New("domain grant requires a host intermediate CA")
		}
		cfg.Bindings = append(cfg.Bindings, binding)
	}
	if err := cfg.Validate(); err != nil {
		var denied *policy.CeilingError
		if errors.As(err, &denied) {
			return node.Config{}, fmt.Errorf("invalid resolved policy: %s exceeds %s ceiling", denied.Field, denied.Scope)
		}
		return node.Config{}, errors.New("invalid resolved policy")
	}
	return cfg, nil
}
