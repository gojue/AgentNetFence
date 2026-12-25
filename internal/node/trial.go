// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package node

import (
	"errors"
	"net/netip"
	"strings"
	"time"

	"github.com/gojue/agentnetfence/internal/policy"
)

// Observations belongs to exactly one installed generation on the named
// node. The records are evidence, never a source of authorization.
type Observations struct {
	Node       string        `json:"node,omitempty"`
	Generation uint64        `json:"generation"`
	Events     []Observation `json:"events"`
}

// Observation contains only the inputs already known to the decision maker.
// Omitted answers are unknown. An empty answer set is a dependency failure.
type Observation struct {
	Method       string         `json:"method,omitempty"`
	Path         string         `json:"path,omitempty"`
	VM           string         `json:"vm"`
	Run          string         `json:"run"`
	ConnectionID uint64         `json:"connection_id"`
	RequestID    uint64         `json:"request_id,omitempty"`
	Original     netip.AddrPort `json:"original"`
	Transport    string         `json:"transport,omitempty"`
	Host         string         `json:"host,omitempty"`
	Answers      []netip.Addr   `json:"answers,omitempty"`
	Actual       string         `json:"actual"`
	Open         bool           `json:"open,omitempty"`
}

// TrialReport includes one record per changed decision or affected open
// connection. It never echoes destinations, resolver answers or hostnames.
type TrialReport struct {
	Offline     bool          `json:"offline"`
	Current     uint64        `json:"current"`
	Candidate   uint64        `json:"candidate"`
	AsOf        time.Time     `json:"as_of"`
	Evaluated   int           `json:"evaluated"`
	Differences []trialChange `json:"differences"`
}

type trialChange struct {
	VM             string       `json:"vm"`
	Run            string       `json:"run"`
	ConnectionID   uint64       `json:"connection_id"`
	RequestID      uint64       `json:"request_id,omitempty"`
	Actual         string       `json:"actual"`
	Before         trialVerdict `json:"before"`
	After          trialVerdict `json:"after"`
	Classification string       `json:"classification"`
	WouldClose     bool         `json:"would_close"`
}

type trialVerdict struct {
	Result string `json:"result"`
	Reason string `json:"reason"`
}

func (e Observation) valid() bool {
	if e.ConnectionID == 0 || !e.Original.Addr().Is4() || e.Original.Port() == 0 ||
		e.Transport != "" && e.Transport != "tcp" && e.Transport != "udp" ||
		e.Host == "" && e.Answers != nil || len(e.Answers) > 64 || e.Open && e.Actual != "allow" {
		return false
	}
	if (e.Method != "" || e.Path != "") && (e.Host == "" || e.Method == "" || e.Path == "" || len(e.Path) > 2048 || len(e.Method) > 16 || strings.ContainsAny(e.Path, "?#")) {
		return false
	}
	if e.Host != "" {
		if _, err := policy.CanonicalDomain(e.Host); err != nil {
			return false
		}
	}
	for _, ip := range e.Answers {
		if !ip.IsValid() || ip.Zone() != "" {
			return false
		}
	}
	switch e.Actual {
	case "allow", "deny", "dependency_failed", "unknown":
		return true
	}
	return false
}

func (e Observation) evaluate(b Binding, p *policy.Policy, now time.Time) trialVerdict {
	switch {
	case b.VM == "" || e.Run != b.Run:
		return trialVerdict{"deny", "run_removed"}
	case b.Phase() == "credential_blocked":
		return trialVerdict{"dependency_failed", "credential_blocked"}
	case !b.Enabled():
		return trialVerdict{"deny", b.Phase()}
	case !activeAt(b, now):
		return trialVerdict{"deny", "expired"}
	}
	mode := "domain"
	if e.Original.Addr() == b.DNSAddress() && e.Original.Port() == 53 {
		mode = "dns"
	} else if e.Transport == "udp" {
		return trialVerdict{"deny", "udp"}
	} else {
		switch p.Route(e.Original) {
		case policy.Relay:
			return trialVerdict{"allow", "tcp"}
		case policy.Deny:
			return trialVerdict{"deny", "route"}
		}
	}
	managed := mode == "domain" && b.services != nil
	delegated := mode == "domain" && b.exit != nil && b.exit.Delegated()
	switch {
	case (managed || delegated) && e.Original.Port() != 443:
		return trialVerdict{"deny", "https_required"}
	case e.Host == "":
		return trialVerdict{"unknown", "missing_host"}
	case !p.AllowsDomain(e.Host):
		return trialVerdict{"deny", "domain_not_granted"}
	}
	if mode == "domain" {
		if allowed, known := b.APIAccess(p, e.Host, e.Method, e.Path); !known {
			return trialVerdict{"unknown", "missing_api_request"}
		} else if !allowed {
			return trialVerdict{"deny", "api_denied"}
		}
	}
	switch {
	case e.Answers == nil:
		return trialVerdict{"unknown", "missing_answers"}
	case len(e.Answers) == 0:
		return trialVerdict{"dependency_failed", "empty_answers"}
	}
	if _, err := p.Select(e.Host, e.Answers); err != nil {
		return trialVerdict{"deny", "unsafe_answers"}
	}
	// With no trusted extension decision or approved URL, a valid domain
	// and safe address set alone cannot authorize a managed request.
	if managed {
		return trialVerdict{"unknown", "managed_check_required"}
	}
	if delegated {
		return trialVerdict{"unknown", "exit_check_required"}
	}
	return trialVerdict{"allow", mode}
}

// Keep the original authorization mode, just as the session registry does.
// In particular, adding raw TCP cannot save a revoked domain connection.
func (e Observation) closes(drain bool, a, b Binding, previous, current *policy.Policy, v, w trialVerdict, now time.Time) bool {
	if !e.Open {
		return false
	}
	if !canFollow(a, b, drain, now) || w.Result == "deny" {
		return true
	}
	if v.Result != "allow" {
		return false
	}
	if w.Result != "allow" {
		return true
	}
	if v.Reason == "tcp" {
		return w.Reason != "tcp"
	}
	if !current.SameDomain(previous, e.Host) {
		return true
	}
	if w.Reason == "tcp" {
		_, err := current.Select(e.Host, e.Answers)
		return err != nil
	}
	return false
}

func (d trialChange) classify() string {
	switch {
	case d.Actual == "dependency_failed" || d.Before.Result == "dependency_failed" || d.After.Result == "dependency_failed":
		return "dependency_failed"
	case d.Actual == "unknown" || d.Before.Result == "unknown" || d.After.Result == "unknown" || d.Before.Result != d.Actual:
		return "insufficient"
	case d.Actual == "deny":
		return "actual_denial"
	case d.After.Result == "deny":
		return "would_deny"
	case d.WouldClose:
		return "would_close"
	default:
		return "basis_changed"
	}
}

// Trial compares both policies against the same immutable inputs. Only a
// local policy and already observed address literals are needed. Never retry
// a resolver, call a gateway, use credentials or mutate the installed policy.
func Trial(old, next Config, input Observations, now time.Time) (TrialReport, error) {
	if err := preparePair(&old, &next); err != nil {
		return TrialReport{}, err
	}
	if input.Node != old.Node || input.Generation != old.Generation || len(input.Events) == 0 || len(input.Events) > 4096 {
		return TrialReport{}, errors.New("observations require the current node, generation and 1..4096 events")
	}
	p, err := old.compile(nil)
	if err != nil {
		return TrialReport{}, err
	}
	q, err := next.compile(nil)
	if err != nil {
		return TrialReport{}, err
	}
	before, after := bindingsByVM(old), bindingsByVM(next)
	report := TrialReport{Offline: true, Current: old.Generation, Candidate: next.Generation, AsOf: now, Evaluated: len(input.Events), Differences: []trialChange{}}
	type key struct {
		vm                  string
		connection, request uint64
	}
	seen := map[key]bool{}
	// Include both full prefix sets in the work bound. An address may need
	// checks against host, environment and slot ranges before it is usable.
	cost := func(c Config) int64 {
		n := len(c.Internal) + len(c.Deny) + len(c.Relays) + 1
		for _, e := range c.Environments {
			n += len(e.Networks)
		}
		return int64(n)
	}
	drain := willDrain(old, next)
	prefixes := cost(old) + cost(next)
	left := int64(1 << 24)
	for _, e := range input.Events {
		a, b := before[e.VM], after[e.VM]
		k := key{e.VM, e.ConnectionID, e.RequestID}
		if !e.valid() || seen[k] || a.VM == "" || a.Run != e.Run {
			return TrialReport{}, errors.New("invalid, duplicate or stale observation")
		}
		seen[k] = true
		left -= int64(1+len(e.Answers))*prefixes + int64(len(a.Rules.TCP)+len(b.Rules.TCP))
		if left < 0 {
			return TrialReport{}, errors.New("trial exceeds address comparison budget")
		}
		v, w := e.evaluate(a, p[e.VM], now), e.evaluate(b, q[e.VM], now)
		closeFlow := e.closes(drain, a, b, p[e.VM], q[e.VM], v, w, now)
		if v == w && !closeFlow {
			continue
		}
		d := trialChange{VM: e.VM, Run: e.Run, ConnectionID: e.ConnectionID, RequestID: e.RequestID, Actual: e.Actual, Before: v, After: w, WouldClose: closeFlow}
		d.Classification = d.classify()
		report.Differences = append(report.Differences, d)
	}
	return report, nil
}
