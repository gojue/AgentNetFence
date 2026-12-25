// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

// Package node validates and installs host-scoped MicroVM snapshots.
package node

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"time"

	"github.com/gojue/agentnetfence/internal/budget"
	"github.com/gojue/agentnetfence/internal/egress"
	"github.com/gojue/agentnetfence/internal/ingress"
	"github.com/gojue/agentnetfence/internal/policy"
	"github.com/gojue/agentnetfence/internal/proxy"
	"github.com/gojue/agentnetfence/internal/resolver"
	"github.com/gojue/agentnetfence/internal/strictjson"
)

// Binding is the result of joining one run's policy to a trusted ingress slot.
type Binding struct {
	services       *proxy.Services
	exit           *egress.Route
	VM             string       `json:"vm"`
	Run            string       `json:"run"`
	PolicyID       string       `json:"policy_id,omitempty"`
	State          string       `json:"state,omitempty"`
	Environment    string       `json:"environment,omitempty"`
	OnlineOnly     bool         `json:"online_only,omitempty"`
	CredentialRefs []string     `json:"credential_refs,omitempty"`
	Tenant         string       `json:"tenant,omitempty"`
	Template       string       `json:"template,omitempty"`
	Slot           ingress.Slot `json:"slot"`
	Rules          policy.Rules `json:"rules"`
	ExpiresAt      time.Time    `json:"expires_at,omitzero"`
}

// CA contains paths to host-local signing material, never a remote policy field.
type CA struct {
	Cert  string `json:"cert"`
	Key   string `json:"key"`
	Trust string `json:"trust,omitempty"`
}

// Config describes all active bindings for one host generation. Removing a
// binding from the next snapshot withdraws its entire grant.
type Config struct {
	Services       []proxy.Service `json:"services,omitzero"`
	Exits          []egress.Route  `json:"exits,omitzero"`
	TemplateSource *TemplateSource `json:"template_source,omitempty"`
	resolved       *resolvedCatalog
	HTTP2          bool             `json:"http2,omitempty"`
	Resolvers      *resolver.Config `json:"resolvers,omitempty"`
	// ManagementKeyID is pinned by the authenticated client, never by JSON.
	ManagementKeyID string          `json:"-"`
	Node            string          `json:"node,omitempty"`
	Environments    []Environment   `json:"environments,omitzero"`
	Relays          []string        `json:"relays,omitempty"`
	Generation      uint64          `json:"generation"`
	Deny            []string        `json:"deny,omitzero"`
	Internal        []string        `json:"internal,omitzero"`
	CA              CA              `json:"ca"`
	Tenants         []policy.Tenant `json:"tenants,omitzero"`
	Limits          budget.Config   `json:"limits,omitzero"`
	Bindings        []Binding       `json:"bindings"`
}

var validID = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)

// Load reads a bounded local snapshot and validates it before any slot is opened.
func Load(path string) (Config, error) {
	return loadWithCache(path, nil)
}

func loadWithCache(path string, manager *Manager) (Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return Config{}, err
	}
	defer f.Close()
	data, err := strictjson.Read(f)
	if err != nil {
		return Config{}, err
	}
	return parseWithCache(data, manager)
}

func parse(data []byte) (Config, error) {
	return parseWithCache(data, nil)
}

func parseWithCache(data []byte, manager *Manager) (Config, error) {
	var cfg Config
	if err := strictjson.Decode(data, &cfg); err != nil {
		return Config{}, err
	}
	if err := cfg.resolveCatalog(manager); err != nil {
		return Config{}, err
	}
	if err := cfg.bindServices(); err != nil {
		return Config{}, err
	}
	if _, err := cfg.compile(nil); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// Validate checks the entire resolved snapshot before a source publishes it.
func (c Config) Validate() error { _, err := c.compile(nil); return err }

func (c Config) compile(local []string) (map[string]*policy.Policy, error) {
	if c.Generation == 0 || c.Bindings == nil {
		return nil, errors.New("expected positive generation and bindings array")
	}
	if c.Node != "" && !validID.MatchString(c.Node) || c.CA.Trust != "" && (c.Node == "" || c.CA.Cert == "") {
		return nil, errors.New("host signing trust requires a valid node and CA")
	}
	if (c.CA.Cert == "") != (c.CA.Key == "") {
		return nil, errors.New("specify both CA certificate and key")
	}
	if err := c.Resolvers.Validate(); err != nil {
		return nil, err
	}
	if err := c.Limits.Validate(); err != nil {
		return nil, err
	}
	profiles, err := compileProfiles(c.Environments, c.Internal)
	if err != nil {
		return nil, err
	}
	if err := c.bindServices(); err != nil {
		return nil, err
	}
	deny := append(c.excluded(), local...)
	routes, err := egress.Compile(c.Node, c.Exits, deny, c.Internal)
	if err != nil {
		return nil, err
	}
	catalog, err := c.hostCatalog(deny)
	if err != nil {
		return nil, err
	}
	// Internal assignments cannot be recast as public names by a neighboring run.
	zones := policy.DomainRules{}
	for _, env := range profiles {
		for name := range env.domains {
			zones[name] = true
		}
	}
	if c.Resolvers != nil {
		for _, b := range c.Bindings {
			for _, raw := range b.Rules.InternalDomains {
				if err := zones.Add(raw, true); err != nil {
					return nil, err
				}
			}
		}
	}
	compiled := map[string]*policy.Policy{}
	usedNS := map[string]bool{}
	for _, b := range c.Bindings {
		if !validID.MatchString(b.VM) || !validID.MatchString(b.Run) {
			return nil, errors.New("invalid VM or run id")
		}
		if b.PolicyID != "" && !validID.MatchString(b.PolicyID) {
			return nil, errors.New("invalid policy id")
		}
		if compiled[b.VM] != nil || usedNS[b.Slot.NetNS] {
			return nil, errors.New("VM and netns must be unique")
		}
		if err := b.Slot.Validate(); err != nil {
			return nil, fmt.Errorf("%s: %w", b.VM, err)
		}
		usedNS[b.Slot.NetNS] = true
		for _, raw := range b.Rules.Domains {
			if err := zones.Add(raw, false); err != nil {
				return nil, fmt.Errorf("%s: %w", b.VM, err)
			}
		}
		scope, err := profiles.validate(b)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", b.VM, err)
		}
		p, err := catalog.Compile(b.Tenant, b.Template, b.Rules, b.exclusions())
		if err != nil {
			return nil, fmt.Errorf("%s: %w", b.VM, err)
		}
		if err := profiles.checkTCP(b, p); err != nil {
			return nil, fmt.Errorf("%s: %w", b.VM, err)
		}
		if b.Enabled() {
			if _, err := routes.Bind(b.VM, b.Run, b.Rules, b.ExpiresAt, c.Internal); err != nil {
				return nil, err
			}
		}
		if !b.Enabled() {
			p, err = catalog.Compile(b.Tenant, b.Template, policy.Rules{}, b.exclusions())
			if err != nil {
				return nil, err
			}
		}
		compiled[b.VM] = p.Scoped(scope)
	}
	if err := zones.ValidateZones(); err != nil {
		return nil, err
	}
	return compiled, nil
}

// Find resolves a VM in this snapshot for offline checks and rule generation.
func (c Config) Find(vm string) (Binding, *policy.Policy, error) {
	if err := c.bindServices(); err != nil {
		return Binding{}, nil, err
	}
	m, err := c.compile(nil)
	if err != nil {
		return Binding{}, nil, err
	}
	for _, b := range c.Bindings {
		if b.VM == vm {
			return b, m[vm], nil
		}
	}
	return Binding{}, nil, fmt.Errorf("unregistered VM %q", vm)
}

// DNSAddress returns an invalid address when the per-slot DNS service is off.
func (b Binding) DNSAddress() netip.Addr {
	addr, _ := netip.ParseAddr(b.Slot.DNS)
	return addr
}

// HasDomains reports whether the gateway needs a host signing certificate.
func (b Binding) HasDomains() bool { return len(b.Rules.Domains)+len(b.Rules.InternalDomains) > 0 }

// The offline preview and serving path use the same slot exclusions. Only
// serve can also incorporate the current host interfaces at activation.
func (b Binding) exclusions() []string {
	blocked := []string{b.Slot.GuestIP}
	if b.Slot.DNS != "" {
		blocked = append(blocked, b.Slot.DNS)
	}
	return blocked
}
