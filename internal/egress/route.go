// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

// Package egress binds a run to one approved local address or a trusted
// last-hop process. Its registry is a host ceiling, never a grant by itself.
package egress

import (
	"errors"
	"net/netip"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"time"

	"github.com/gojue/agentnetfence/internal/policy"
)

// Target is one exact HTTPS URL and its approved final IPv4 address.
type Target struct {
	URL string `json:"url"`
	IP  string `json:"ip"`
}

// Route binds exactly one VM run on one node to a named exit. Direct TCP
// requires a separate address+port ceiling. Delegated reads cannot tunnel.
type Route struct {
	Name      string       `json:"name"`
	Node      string       `json:"node"`
	VM        string       `json:"vm"`
	Run       string       `json:"run"`
	Mode      string       `json:"mode"`
	Source    string       `json:"source"`
	Socket    string       `json:"socket,omitempty"`
	Targets   []Target     `json:"targets,omitempty"`
	Rules     policy.Rules `json:"rules"`
	ExpiresAt time.Time    `json:"expires_at"`
}

// Clone detaches the immutable route set from its publisher.
func Clone(routes []Route) []Route {
	out := slices.Clone(routes)
	for i, r := range routes {
		out[i].Rules = r.Rules.Clone()
		out[i].Targets = slices.Clone(r.Targets)
	}
	return out
}

// Delegated reports whether only mediated HTTPS reads are available.
func (r Route) Delegated() bool { return r.Mode == "delegate" }

var id = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127}$`)
var denied = errors.New("exit not authorized")

// Registry indexes immutable exit assignments by VM on a single host.
type Registry map[string]*Route

// Compile validates all host assignments, even if no current run uses one.
func Compile(node string, routes []Route, deny, internal []string) (Registry, error) {
	if routes == nil {
		return nil, nil
	}
	if !id.MatchString(node) {
		return nil, denied
	}
	reg := Registry{}
	for i := range routes {
		r := &routes[i]
		source, err := netip.ParseAddr(r.Source)
		if err != nil || !source.Is4() || !source.IsGlobalUnicast() || r.Node != node || !id.MatchString(r.Name) || !id.MatchString(r.VM) || !id.MatchString(r.Run) || reg[r.VM] != nil || r.ExpiresAt.IsZero() {
			return nil, denied
		}
		p, err := policy.Compile(r.Rules, deny, internal)
		if err != nil {
			return nil, err
		}
		switch r.Mode {
		case "direct":
			if r.Socket != "" || len(r.Targets) > 0 {
				return nil, denied
			}
		case "delegate":
			if r.Rules.API != nil || len(r.Rules.TCP) != 0 || !filepath.IsAbs(r.Socket) || filepath.Clean(r.Socket) != r.Socket || len(r.Targets) == 0 {
				return nil, denied
			}
			seen := map[string]bool{}
			covered := map[string]bool{}
			for _, t := range r.Targets {
				u, err := url.Parse(t.URL)
				if err != nil || len(t.URL) > 2048 || u.Scheme != "https" || u.User != nil || u.Host != u.Hostname() || u.Fragment != "" || u.RawQuery != "" || u.ForceQuery || u.Path == "" || u.String() != t.URL || seen[t.URL] {
					return nil, denied
				}
				host, err := policy.CanonicalDomain(u.Host)
				if err != nil || host != u.Host {
					return nil, denied
				}
				ip, err := netip.ParseAddr(t.IP)
				if err != nil || !ip.Is4() {
					return nil, denied
				}
				if _, err = p.Select(host, []netip.Addr{ip}); err != nil {
					return nil, denied
				}
				seen[t.URL], covered[host] = true, true
			}
			for _, name := range slices.Concat(r.Rules.Domains, r.Rules.InternalDomains) {
				// A finite set of delegated URLs cannot cover a wildcard.
				h, err := policy.CanonicalDomain(name)
				if err != nil || !covered[h] {
					return nil, denied
				}
			}
		default:
			return nil, denied
		}
		reg[r.VM] = r
	}
	return reg, nil
}

// Bind checks the requested rules against an independent exit ceiling. Run
// cancellation owns the earlier deadline, including during a control outage.
func (reg Registry) Bind(vm, run string, rules policy.Rules, until time.Time, internal []string) (*Route, error) {
	if reg == nil {
		return nil, nil
	}
	r := reg[vm]
	if r == nil || r.Run != run || r.Delegated() && rules.API != nil || until.IsZero() || until.After(r.ExpiresAt) {
		return nil, denied
	}
	c, err := policy.NewCatalog([]policy.Tenant{{Name: "exit", Rules: r.Rules, Templates: []policy.Template{{Name: "route", Rules: r.Rules}}}}, internal)
	if err != nil {
		return nil, err
	}
	if err := c.Authorize("exit", "route", rules); err != nil {
		return nil, denied
	}
	return r, nil
}

func (r *Route) permits(q request) bool {
	if r == nil || !r.Delegated() || q.Exit != r.Name || r.VM != q.VM || r.Node != q.Node || r.Run != q.Run || !time.Now().Before(r.ExpiresAt) ||
		(q.Method != "GET" && q.Method != "HEAD") {
		return false
	}
	return slices.Contains(r.Targets, Target{URL: q.URL, IP: q.IP})
}
