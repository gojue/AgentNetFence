// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
)

// APISite narrows an existing public or internal grant. It cannot add a host.
type APISite struct {
	Host  string    `json:"host"`
	Allow []APIRule `json:"allow"`
}

func (p *Policy) compileAPI(sites []APISite) error {
	if sites == nil {
		return nil
	}
	if len(sites) == 0 || len(p.tcp[80])+len(p.tcp[443]) != 0 {
		return errors.New("api requires sites and cannot coexist with raw TCP 80 or 443")
	}
	p.api = make(map[string][]APIRule, len(sites))
	for i, site := range sites {
		key, err := CanonicalDomainPattern(site.Host)
		if _, granted := p.domainInternal[key]; err != nil || !granted || p.api[key] != nil {
			return fmt.Errorf("api[%d]: expected one unique, explicitly granted domain", i)
		}
		if err := ValidateAPIRules(site.Allow); err != nil {
			return fmt.Errorf("api[%d]: %w", i, err)
		}
		p.api[key] = slices.Clone(site.Allow)
	}
	// Do not let an unrestricted parent or child shadow a restricted site.
	// This also makes containment of wildcard grants unambiguous at admission.
	for key := range p.domainInternal {
		if parent, ok := p.domainInternal.parent(key); ok && (p.api[key] != nil || p.api[parent] != nil) {
			return errors.New("an API-restricted site overlaps another domain rule")
		}
	}
	return nil
}

func (p *Policy) siteAPI(host string) []APIRule {
	if len(p.api) == 0 {
		return nil
	}
	key, _ := p.domainInternal.Match(host)
	return p.api[key]
}

// RequiresAPI reports whether a concrete site has method and path restrictions.
func (p *Policy) RequiresAPI(host string) bool {
	name, err := CanonicalDomain(host)
	return err == nil && p != nil && p.siteAPI(name) != nil
}

// AllowsRequest checks the concrete host, method and path before any DNS
// or upstream work. Address and TLS checks remain independently required.
func (p *Policy) AllowsRequest(host string, req *http.Request) bool {
	return req != nil && p.AllowsTarget(host, InspectTarget(req))
}

// AllowsTarget applies the current site restrictions to one saved request.
func (p *Policy) AllowsTarget(host string, t RequestTarget) bool {
	name, err := CanonicalDomain(host)
	if p == nil || err != nil {
		return false
	}
	key, granted := p.domainInternal.Match(name)
	return granted && (p.api[key] == nil || t.allowed(p.api[key]))
}
