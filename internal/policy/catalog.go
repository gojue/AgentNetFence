// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"cmp"
	"encoding/binary"
	"errors"
	"fmt"
	"iter"
	"net/netip"
	"regexp"
	"slices"
	"sort"
)

// Tenant limits all requests made under one host-registered tenant.
type Tenant struct {
	Name      string     `json:"name"`
	Rules     Rules      `json:"rules"`
	Templates []Template `json:"templates,omitzero"`
}

// Template is an additional ceiling scoped to its tenant. Neither ceiling
// contributes grants to an empty or partial request.
type Template struct {
	Name  string `json:"name"`
	Rules Rules  `json:"rules"`
}

// Catalog is an immutable index of the trusted ceilings for a snapshot.
type Catalog struct {
	legacy  bool
	base    boundary
	tenants map[string]tenantLimits
}

type tenantLimits struct {
	limit     ceiling
	templates map[string]ceiling
}

type ceiling struct {
	source  string
	tcp     map[uint16][]span
	domains DomainRules
	api     map[string][]APIRule
}

var catalogID = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)

// NewCatalog validates all ceilings, including unused ones. Only an omitted
// tenants list enables legacy snapshots. An explicit empty list admits no run.
func NewCatalog(tenants []Tenant, internal []string) (*Catalog, error) {
	return NewHostCatalog(tenants, nil, internal)
}

// NewHostCatalog compiles the shared host boundaries once for every binding
// in a snapshot. Per-slot exclusions are still independently enforced.
func NewHostCatalog(tenants []Tenant, deny, internal []string) (*Catalog, error) {
	base, err := compileBoundary(deny, internal)
	if err != nil {
		return nil, err
	}
	c := &Catalog{legacy: tenants == nil, base: base, tenants: make(map[string]tenantLimits)}
	for i, t := range tenants {
		if _, duplicate := c.tenants[t.Name]; duplicate || !catalogID.MatchString(t.Name) {
			return nil, fmt.Errorf("tenants[%d]: invalid or duplicate tenant name", i)
		}
		limit, err := newCeiling(fmt.Sprintf("tenant %q", t.Name), t.Rules, base)
		if err != nil {
			return nil, err
		}
		templates := make(map[string]ceiling)
		for j, tpl := range t.Templates {
			if _, duplicate := templates[tpl.Name]; duplicate || !catalogID.MatchString(tpl.Name) {
				return nil, fmt.Errorf("%s templates[%d]: invalid or duplicate template name", limit.source, j)
			}
			source := fmt.Sprintf("%s template %q", limit.source, tpl.Name)
			templates[tpl.Name], err = newCeiling(source, tpl.Rules, base)
			if err != nil {
				return nil, err
			}
		}
		c.tenants[t.Name] = tenantLimits{limit, templates}
	}
	return c, nil
}

func newCeiling(source string, r Rules, base boundary) (ceiling, error) {
	p, err := base.compile(r, nil)
	if err != nil {
		return ceiling{}, fmt.Errorf("%s: %w", source, err)
	}
	l := ceiling{source, make(map[uint16][]span), p.domainInternal, p.api}
	for port, prefixes := range p.tcp {
		l.tcp[port] = merged(prefixes)
	}
	return l, nil
}

// Authorize rejects a whole request if either ceiling fails to cover any
// entry. Platform exclusions are applied separately and never relax a ceiling.
func (c *Catalog) Authorize(tenant, template string, requested Rules) error {
	_, _, err := c.check(tenant, template, requested, nil)
	return err
}

// Compile builds a policy for only the requested permissions, constrained by both
// ceilings and by the host and slot exclusions supplied by the caller.
func (c *Catalog) Compile(tenant, template string, requested Rules, deny []string) (*Policy, error) {
	p, _, err := c.check(tenant, template, requested, deny)
	return p, err
}

func (c *Catalog) check(tenant, template string, requested Rules, deny []string) (*Policy, []string, error) {
	if c == nil {
		return nil, nil, errors.New("policy catalog unavailable")
	}
	p, err := c.base.compile(requested, deny)
	if err != nil {
		return nil, nil, fmt.Errorf("request: %w", err)
	}
	if c.legacy {
		if template != "" {
			return nil, nil, errors.New("template requires a configured tenant catalog")
		}
		if tenant != "" && !catalogID.MatchString(tenant) {
			return nil, nil, errors.New("invalid tenant name")
		}
		return p, []string{}, nil
	}
	t, ok := c.tenants[tenant]
	if !ok {
		return nil, nil, errors.New("unknown or missing tenant")
	}
	tpl, ok := t.templates[template]
	if !ok {
		return nil, nil, fmt.Errorf("%s: unknown or missing template", t.limit.source)
	}
	if err := t.limit.covers(requested, p, "tenant"); err != nil {
		return nil, nil, err
	}
	if err := tpl.covers(requested, p, "template"); err != nil {
		return nil, nil, err
	}
	return p, []string{t.limit.source, tpl.source}, nil
}

// CeilingError separates safe diagnostics about a remote request from the
// detailed local explanation, which may include a destination.
type CeilingError struct {
	Scope  string
	Field  string
	detail string
}

func (e *CeilingError) Error() string { return e.detail }

// covers receives rules already validated by Compile. Adjacent grants on
// the same port may jointly cover a request, but any gap denies the whole CIDR.
func (l ceiling) covers(requested Rules, compiled *Policy, scope string) error {
	for i, r := range requested.TCP {
		prefix, _ := parseNetwork(r.CIDR)
		s := ipv4Span(prefix)
		ranges := l.tcp[r.Port]
		j := sort.Search(len(ranges), func(j int) bool { return ranges[j].end > s.start })
		if j == len(ranges) || ranges[j].start > s.start || ranges[j].end < s.end {
			return &CeilingError{scope, fmt.Sprintf("rules.tcp[%d]", i), fmt.Sprintf("rules.tcp[%d] %s:%d exceeds %s ceiling", i, r.CIDR, r.Port, l.source)}
		}
	}
	var checked map[string]bool
	if len(l.api) > 0 {
		checked = make(map[string]bool)
	}
	for d := range requested.domainEntries() {
		key, exists := l.domains.Match(d.name)
		if !exists {
			return &CeilingError{scope, d.source(), fmt.Sprintf("%s %q absent from %s ceiling", d.source(), d.name, l.source)}
		}
		if l.api[key] != nil && !checked[d.name] {
			if !CoversAPI(l.api[key], compiled.api[d.name]) {
				return &CeilingError{scope, d.source(), fmt.Sprintf("%s API access exceeds %s ceiling", d.source(), l.source)}
			}
			checked[d.name] = true
		}
		if l.domains[key] != d.internal {
			return &CeilingError{scope, d.source(), fmt.Sprintf("%s %q conflicts with %s network zone", d.source(), d.name, l.source)}
		}
	}
	return nil
}

type domainEntry struct {
	field    string
	index    int
	name     string
	internal bool
}

func (d domainEntry) source() string { return fmt.Sprintf("rules.%s[%d]", d.field, d.index) }

// domainEntries preserves source order after validation, including duplicates.
func (r Rules) domainEntries() iter.Seq[domainEntry] {
	return func(yield func(domainEntry) bool) {
		for _, group := range []struct {
			field    string
			names    []string
			internal bool
		}{{"domains", r.Domains, false}, {"internal_domains", r.InternalDomains, true}} {
			for i, raw := range group.names {
				name, _ := CanonicalDomainPattern(raw)
				d := domainEntry{group.field, i, name, group.internal}
				if !yield(d) {
					return
				}
			}
		}
	}
}

// IPv4 spans are half-open. uint64 keeps the exclusive end of /0 representable.
type span struct{ start, end uint64 }

func ipv4Span(prefix netip.Prefix) span {
	a := prefix.Addr().As4()
	start := uint64(binary.BigEndian.Uint32(a[:]))
	return span{start, start + 1<<(32-prefix.Bits())}
}

func merged(prefixes []netip.Prefix) []span {
	var spans []span
	for _, prefix := range prefixes {
		if prefix.Addr().Is4() {
			spans = append(spans, ipv4Span(prefix))
		}
	}
	slices.SortFunc(spans, func(a, b span) int { return cmp.Compare(a.start, b.start) })
	out := spans[:0]
	for _, s := range spans {
		if n := len(out); n != 0 && out[n-1].end >= s.start {
			out[n-1].end = max(out[n-1].end, s.end)
		} else {
			out = append(out, s)
		}
	}
	return out
}

// Clone returns independently owned request slices.
func (r Rules) Clone() Rules {
	r.TCP = slices.Clone(r.TCP)
	r.Domains = slices.Clone(r.Domains)
	r.InternalDomains = slices.Clone(r.InternalDomains)
	r.API = slices.Clone(r.API)
	for i := range r.API {
		r.API[i].Allow = slices.Clone(r.API[i].Allow)
	}
	return r
}

// CloneTenants detaches an installed or returned snapshot from trusted host
// ceilings. Preserve the distinction between an absent and an empty catalog.
func CloneTenants(in []Tenant) []Tenant {
	out := slices.Clone(in)
	for i, t := range out {
		out[i].Rules = t.Rules.Clone()
		out[i].Templates = slices.Clone(t.Templates)
		for j, tpl := range t.Templates {
			out[i].Templates[j].Rules = tpl.Rules.Clone()
		}
	}
	return out
}

// WithExclusions reuses only immutable ceilings and internal network metadata.
// Always extend the original exclusions. A new node address or emergency deny
// must take effect even when a template version is unchanged.
func (c *Catalog) WithExclusions(deny []string) (*Catalog, error) {
	if c == nil {
		return nil, errors.New("policy catalog unavailable")
	}
	extra, err := compileBoundary(deny, nil)
	if err != nil {
		return nil, err
	}
	view := *c
	view.base.excluded = slices.Concat(c.base.excluded, extra.excluded)
	return &view, nil
}
