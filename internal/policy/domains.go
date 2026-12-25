// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"errors"
	"fmt"
	"strings"
)

// CanonicalDomainPattern accepts a concrete name or a complete leading "*."
// label in configuration. Wire names must always use CanonicalDomain.
func CanonicalDomainPattern(raw string) (string, error) {
	suffix, wild := strings.CutPrefix(raw, "*.")
	name, err := CanonicalDomain(suffix)
	if err != nil || !wild {
		return name, err
	}
	if len(name)+2 > 253 {
		return "", errors.New("domain pattern too long")
	}
	return "*." + name, nil
}

// DomainRules maps canonical grants to their trust zone (true for internal).
// Call ValidateZones after collecting all grants, before using them.
type DomainRules map[string]bool

// DomainRules compiles the site grants without evaluating address ranges.
func (r Rules) DomainRules() (DomainRules, error) {
	d := make(DomainRules, len(r.Domains)+len(r.InternalDomains))
	for _, group := range []struct {
		names    []string
		internal bool
	}{
		{r.Domains, false},
		{r.InternalDomains, true},
	} {
		for _, raw := range group.names {
			if err := d.Add(raw, group.internal); err != nil {
				return nil, err
			}
		}
	}
	if err := d.ValidateZones(); err != nil {
		return nil, err
	}
	return d, nil
}

// Add validates and records a grant, rejecting contradictory declarations.
func (d DomainRules) Add(raw string, internal bool) error {
	name, err := CanonicalDomainPattern(raw)
	if err != nil {
		return fmt.Errorf("domain %q: %w", raw, err)
	}
	if previous, ok := d[name]; ok && previous != internal {
		return fmt.Errorf("domain %q registered as both public and internal", name)
	}
	d[name] = internal
	return nil
}

// Match returns the most specific grant covering a canonical host or an
// entire canonical rule. An exact grant can never authorize a wildcard.
func (d DomainRules) Match(name string) (string, bool) {
	if _, ok := d[name]; ok {
		return name, true
	}
	return d.parent(name)
}

// Only proper suffixes match. Walk label boundaries, never the rule list.
func (d DomainRules) parent(name string) (string, bool) {
	name = strings.TrimPrefix(name, "*.")
	for {
		_, suffix, found := strings.Cut(name, ".")
		if !found {
			return "", false
		}
		key := "*." + suffix
		if _, ok := d[key]; ok {
			return key, true
		}
		name = suffix
	}
}

// ValidateZones detects overlaps independently of insertion order. Checking
// the nearest parent for every rule also covers chains of nested wildcards.
func (d DomainRules) ValidateZones() error {
	for name, internal := range d {
		if key, ok := d.parent(name); ok && d[key] != internal {
			return fmt.Errorf("overlapping public and internal domains %q and %q", name, key)
		}
	}
	return nil
}
