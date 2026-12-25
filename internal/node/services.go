// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package node

import (
	"errors"
	"net/http"
	"net/url"
	"path/filepath"
	"slices"

	"github.com/gojue/agentnetfence/internal/egress"
	"github.com/gojue/agentnetfence/internal/policy"
	"github.com/gojue/agentnetfence/internal/proxy"
)

// bindServices joins host-only definitions to a fresh copy of the bindings.
// No token is opened by validation, preview, rollout or credential lookup.
// A subsequent generation can never inherit a previous resolution.
func (c *Config) bindServices() error {
	type key struct{ vm, run, name string }
	refs := make(map[key]proxy.Service, len(c.Services))
	hosts := make(map[identity]map[string]bool)
	files := make(map[string]bool, len(c.Services))
	for _, svc := range c.Services {
		ref, owner := key{svc.VM, svc.Run, svc.Ref}, identity{svc.VM, svc.Run}
		if err := svc.Validate(); err != nil {
			return err
		}
		if _, duplicate := refs[ref]; duplicate || hosts[owner][svc.Host] || files[svc.TokenFile] || svc.TokenFile == filepath.Clean(c.CA.Key) {
			return errors.New("credential reference, service or private file must have a unique owner")
		}
		if hosts[owner] == nil {
			hosts[owner] = make(map[string]bool)
		}
		refs[ref], hosts[owner][svc.Host], files[svc.TokenFile] = svc, true, true
	}
	exits := map[identity]*egress.Route{}
	for i := range c.Exits {
		e := &c.Exits[i]
		exits[identity{e.VM, e.Run}] = e
	}
	c.Bindings = slices.Clone(c.Bindings)
	for i := range c.Bindings {
		b := &c.Bindings[i]
		b.exit = exits[identity{b.VM, b.Run}]
		b.services = nil
		if len(c.Services) == 0 {
			continue // Unresolved credential references remain blocked.
		}
		names, err := b.Rules.DomainRules()
		if err != nil {
			return err
		}
		if len(b.CredentialRefs) == 0 {
			for host := range hosts[identity{b.VM, b.Run}] {
				if _, covered := names.Match(host); covered {
					return errors.New("managed host requires its credential reference")
				}
			}
			continue
		}
		if !b.OnlineOnly || b.ExpiresAt.IsZero() || len(b.Rules.TCP) != 0 || len(names) != len(b.CredentialRefs) {
			return errors.New("managed runs require online_only, expiry and exactly the bound sites without TCP grants")
		}
		if b.exit != nil && b.exit.Delegated() {
			return errors.New("managed service requires a verified direct TLS peer")
		}
		selected := make([]proxy.Service, 0, len(b.CredentialRefs))
		for _, ref := range b.CredentialRefs {
			svc, ok := refs[key{b.VM, b.Run, ref}]
			// Credentials require an exact audience, never a wildcard.
			if _, exact := names[svc.Host]; !ok || !exact {
				return errors.New("credential reference outside its run or audience")
			}
			delete(names, svc.Host)
			selected = append(selected, svc)
		}
		services, err := proxy.NewServices(selected)
		if err != nil {
			return err
		}
		b.services = services
	}
	return nil
}

// RequiredCheck names the live check that an offline site or DNS match
// cannot satisfy. Neither service may be reached over plaintext.
func (b Binding) RequiredCheck() string {
	if b.services != nil {
		return "service_check"
	}
	if b.exit != nil && b.exit.Delegated() {
		return "exit_check"
	}
	return ""
}

// APIAccess checks the two static allowlists for offline tools. Missing
// method/path evidence is inconclusive only if a rule requires it.
func (b Binding) APIAccess(p *policy.Policy, host, method, path string) (allowed, known bool) {
	name, err := policy.CanonicalDomain(host)
	if err != nil || !p.AllowsDomain(name) {
		return false, true
	}
	if method == "" && path == "" {
		if p.RequiresAPI(name) || b.services.RequiresAPI(name) {
			return false, false
		}
		return true, true
	}
	req := &http.Request{Method: method, URL: &url.URL{Path: path}}
	return p.AllowsRequest(name, req) && (b.services == nil || b.services.AllowsRequest(name, req)), true
}
