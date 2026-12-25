// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package node

import (
	"cmp"
	"encoding/binary"
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/gojue/agentnetfence/internal/policy"
)

// Rollout compares effective permissions at one instant. It never opens an
// issuer, enumerates local addresses or consults a running manager.
type Rollout struct {
	Offline             bool         `json:"offline"`
	Current             uint64       `json:"current"`
	Candidate           uint64       `json:"candidate"`
	AsOf                time.Time    `json:"as_of"`
	Shared              []string     `json:"shared_changes"`
	Changes             []runChange  `json:"changes"`
	CurrentExceptions   []approval   `json:"current_exceptions"`
	CandidateExceptions []approval   `json:"candidate_exceptions"`
	Trial               *TrialReport `json:"trial,omitempty"`
}

type approval struct {
	Environment string `json:"environment"`
	Exception
	Expired bool `json:"expired"`
}

type credentialScope struct {
	Ref   string `json:"ref"`
	Host  string `json:"host"`
	Scope string `json:"scope"`
}

type runView struct {
	Credentials []credentialScope `json:"credential_scopes,omitempty"`
	ExitName    string            `json:"exit,omitempty"`
	ExitMode    string            `json:"exit_mode,omitempty"`
	BindingPreview
	CredentialRefs []string `json:"credential_refs,omitempty"`
	OnlineOnly     bool     `json:"online_only"`
}

type runChange struct {
	VM          string   `json:"vm"`
	Run         string   `json:"run"`
	Before      *runView `json:"before,omitempty"`
	After       *runView `json:"after,omitempty"`
	Added       []target `json:"added"`
	Removed     []target `json:"removed"`
	Connections string   `json:"connections"`
	Fields      []string `json:"fields"`
	FirstBatch  bool     `json:"first_batch"`
	Conflicts   []string `json:"conflicts"`
}

// Only TCP ranges have a first and last address. Domains retain their trust
// zone even when a name appears on both sides of a change.
type target struct {
	Kind  string `json:"kind"`
	First string `json:"first,omitempty"`
	Last  string `json:"last,omitempty"`
	Port  uint16 `json:"port,omitempty"`
	Name  string `json:"name,omitempty"`
}

func preparePair(old, next *Config) error {
	if old.Generation >= next.Generation || old.Node != next.Node {
		return errors.New("candidate requires the same node and a higher generation")
	}
	if old.hasCatalog() && !next.hasCatalog() || old.Environments != nil && next.Environments == nil ||
		old.CA.Trust != "" && next.CA.Trust == "" || old.Resolvers != nil && next.Resolvers == nil ||
		old.Services != nil && next.Services == nil || old.Exits != nil && next.Exits == nil {
		return errors.New("candidate drops an installed catalog or trust requirement")
	}
	if err := old.templatePin().check(*next); err != nil {
		return err
	}
	for _, c := range []*Config{old, next} {
		if err := c.bindServices(); err != nil {
			return err
		}
	}
	return nil
}

// Return only field names. New host options must appear in the report
// without exposing private paths or serializing entire service definitions.
func changedFields[T Config | Binding](old, next T) []string {
	a, b := reflect.ValueOf(old), reflect.ValueOf(next)
	changes := []string{}
	for i := 0; i < a.NumField(); i++ {
		name, _, _ := strings.Cut(a.Type().Field(i).Tag.Get("json"), ",")
		if name == "" || name == "-" || name == "generation" || name == "bindings" {
			continue
		}
		if !reflect.DeepEqual(a.Field(i).Interface(), b.Field(i).Interface()) {
			changes = append(changes, name)
		}
	}
	return changes
}

func approvals(cfg Config, now time.Time) []approval {
	out := []approval{}
	for _, env := range cfg.Environments {
		for _, x := range env.Exceptions {
			out = append(out, approval{env.Name, x, !x.ExpiresAt.After(now)})
		}
	}
	return out
}

func bindingsByVM(cfg Config) map[string]Binding {
	result := make(map[string]Binding, len(cfg.Bindings))
	for _, b := range cfg.Bindings {
		result[b.VM] = b
	}
	return result
}

func activeAt(b Binding, now time.Time) bool {
	return b.VM != "" && b.Enabled() && (b.ExpiresAt.IsZero() || b.ExpiresAt.After(now))
}

// Match the manager's lease, slot and issuer-path checks. Replacing the
// certificate at the same path still requires live issuer verification.
func canFollow(a, b Binding, drain bool, now time.Time) bool {
	return activeAt(a, now) && activeAt(b, now) && sameRun(a, b) && !drain &&
		a.Tenant == b.Tenant && a.Environment == b.Environment
}

// Compare uses the same validated, bounded preview as the offline CLI.
// A replaced run is a removal and an addition, never a grant transfer.
func Compare(old, next Config, hints policy.Hints, now time.Time) (Rollout, error) {
	if err := preparePair(&old, &next); err != nil {
		return Rollout{}, err
	}
	return comparePrepared(old, next, hints, now)
}

func comparePrepared(old, next Config, hints policy.Hints, now time.Time) (Rollout, error) {
	before, err := old.Preview("", hints, now)
	if err != nil {
		return Rollout{}, err
	}
	after, err := next.Preview("", hints, now)
	if err != nil {
		return Rollout{}, err
	}
	r := Rollout{Offline: true, Current: old.Generation, Candidate: next.Generation, AsOf: now, Shared: changedFields(old, next), Changes: []runChange{},
		CurrentExceptions: approvals(old, now), CandidateExceptions: approvals(next, now)}
	type side struct {
		b    Binding
		view *runView
	}
	type pair struct{ a, b side }
	changes := map[identity]pair{}
	var keys []identity
	for i, views := range [][]BindingPreview{before, after} {
		cfg := old
		if i > 0 {
			cfg = next
		}
		scopes := map[identity][]credentialScope{}
		for _, svc := range cfg.Services {
			id := identity{svc.VM, svc.Run}
			scopes[id] = append(scopes[id], credentialScope{svc.Ref, svc.Host, svc.Scope})
		}
		for j, v := range views {
			b := cfg.Bindings[j]
			id := identity{v.VM, v.Run}
			p, ok := changes[id]
			if !ok {
				keys = append(keys, id)
			}
			x := side{b, &runView{BindingPreview: v, CredentialRefs: b.CredentialRefs, OnlineOnly: b.OnlineOnly}}
			if b.exit != nil {
				x.view.ExitName = b.exit.Name
				x.view.ExitMode = b.exit.Mode
			}
			if b.services != nil {
				refs := map[string]bool{}
				for _, ref := range b.CredentialRefs {
					refs[ref] = true
				}
				for _, s := range scopes[id] {
					if refs[s.Ref] {
						x.view.Credentials = append(x.view.Credentials, s)
					}
				}
			}
			if i == 0 {
				p.a = x
			} else {
				p.b = x
			}
			changes[id] = p
		}
	}
	slices.SortFunc(keys, func(i, j identity) int { return cmp.Or(cmp.Compare(i.VM, j.VM), cmp.Compare(i.Run, j.Run)) })
	drain := willDrain(old, next)
	boundary := !slices.Equal(old.Deny, next.Deny) || !slices.Equal(old.Internal, next.Internal) ||
		!slices.Equal(old.Relays, next.Relays) || !reflect.DeepEqual(old.Environments, next.Environments)
	for _, id := range keys {
		p := changes[id]
		a, b := p.a.b, p.b.b
		if len(r.Shared) == 0 && reflect.DeepEqual(a, b) && !(b.Enabled() && p.b.view.Expired) {
			continue
		}
		change := runChange{VM: id.VM, Run: id.Run, Before: p.a.view, After: p.b.view, Connections: "none", Fields: changedFields(a, b), Conflicts: []string{}}
		change.Added, change.Removed = effectiveDelta(change.Before, change.After)
		if a.VM != "" && b.VM != "" && (a.Environment != b.Environment || a.Tenant != b.Tenant ||
			a.Slot.NetNS != b.Slot.NetNS || a.State == "retired" && b.State != "retired") {
			change.Conflicts = append(change.Conflicts, "run_identity")
		}
		if b.VM != "" && b.Enabled() && change.After.Expired {
			change.Conflicts = append(change.Conflicts, "expired_lease")
		}
		if change.After != nil {
			for _, warn := range change.After.Warnings {
				if !slices.Contains(change.Conflicts, warn.Code) {
					change.Conflicts = append(change.Conflicts, warn.Code)
				}
			}
			if len(b.CredentialRefs) > 0 && !b.Enabled() {
				change.Conflicts = append(change.Conflicts, "credential_dependency")
			}
		}
		if activeAt(a, now) {
			switch {
			case !canFollow(a, b, drain, now):
				change.Connections = "close_all"
			case boundary || !sameGrant(a, b):
				change.Connections = "recheck"
			default:
				change.Connections = "retain"
			}
			change.FirstBatch = change.Connections == "close_all" || len(change.Removed) > 0 || apiWithdrawal(a.Rules, b.Rules) || !a.OnlineOnly && b.OnlineOnly
			for _, field := range change.Fields {
				switch field {
				case "rules", "template", "state", "expires_at", "online_only", "policy_id":
				default:
					change.FirstBatch = true
				}
			}
		}
		r.Changes = append(r.Changes, change)
	}
	return r, nil
}

// Domain removals are already reflected by effectiveDelta. Check for a
// smaller API surface on a retained site, including a new wildcard parent.
func apiWithdrawal(old, next policy.Rules) bool {
	if len(next.API) == 0 || reflect.DeepEqual(old.API, next.API) {
		return false
	}
	index := func(r policy.Rules) map[string][]policy.APIRule {
		out := make(map[string][]policy.APIRule, len(r.API))
		for _, site := range r.API {
			key, _ := policy.CanonicalDomainPattern(site.Host)
			out[key] = site.Allow
		}
		return out
	}
	a, b := index(old), index(next)
	limited := policy.DomainRules{}
	for key := range b {
		limited[key] = true
	}
	oldSites, _ := old.DomainRules()
	for key := range oldSites {
		if match, ok := limited.Match(key); ok && !policy.CoversAPI(b[match], a[key]) {
			return true
		}
	}
	return false
}

// Count coverage on half-open intervals per port. Comparing rule strings or
// individual prefixes would misreport overlapping permits as withdrawals.
// uint64 leaves room for an endpoint one past the last IPv4 address.
func effectiveDelta(before, after *runView) ([]target, []target) {
	type edge struct {
		port        uint16
		at          uint64
		side, delta int
	}
	var edges []edge
	sites := [2]policy.DomainRules{{}, {}}
	for i, v := range []*runView{before, after} {
		if v == nil {
			continue
		}
		for _, r := range v.TCP {
			for _, n := range r.Effective {
				ip := n.Addr().As4()
				lo := uint64(binary.BigEndian.Uint32(ip[:]))
				hi := lo + 1<<(32-n.Bits())
				edges = append(edges, edge{r.Port, lo, i, 1}, edge{r.Port, hi, i, -1})
			}
		}
		for _, d := range v.Domains {
			sites[i][d.Name] = d.Internal
		}
	}
	slices.SortFunc(edges, func(a, b edge) int { return cmp.Or(cmp.Compare(a.port, b.port), cmp.Compare(a.at, b.at)) })
	ipv4 := func(x uint64) string {
		var a [4]byte
		binary.BigEndian.PutUint32(a[:], uint32(x))
		return netip.AddrFrom4(a).String()
	}
	result := [2][]target{{}, {}}
	var counts [2]int
	var prev uint64
	for _, e := range edges {
		if prev < e.at && (counts[0] > 0) != (counts[1] > 0) {
			i := 0
			if counts[1] > 0 {
				i = 1
			}
			result[i] = append(result[i], target{Kind: "tcp", First: ipv4(prev), Last: ipv4(e.at - 1), Port: e.port})
		}
		counts[e.side] += e.delta
		prev = e.at
	}
	// A wider grant on the other side still covers this name or subtree.
	for i, grants := range sites {
		other := sites[1-i]
		for name, internal := range grants {
			if key, ok := other.Match(name); ok && other[key] == internal {
				continue
			}
			kind := "domain"
			if internal {
				kind = "internal_domain"
			}
			result[i] = append(result[i], target{Kind: kind, Name: name})
		}
	}
	for _, x := range result {
		slices.SortStableFunc(x, func(a, b target) int { return cmp.Or(cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.Name, b.Name)) })
	}
	return result[1], result[0]
}
