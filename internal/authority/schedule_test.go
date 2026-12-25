// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gojue/agentnetfence/internal/logging"
	"github.com/gojue/agentnetfence/internal/statefile"
)

// The scheduler chooses placements, while the independent catalog is the
// only source of rules, policy versions and credential references.
func TestScheduleBoundaries(t *testing.T) {
	f := newFixture(t)
	for _, edit := range []func(*config){
		func(c *config) { c.Lease = 0 },
		func(c *config) { c.Lease = 31 },
		func(c *config) { c.Skew = 0 },
		func(c *config) { c.Nodes = append(c.Nodes, node{"x", f.n.Fingerprint}) },
		func(c *config) { c.Nodes = append(c.Nodes, node{"n", digest([]byte("new"))}) },
		func(c *config) { c.Nodes = append(c.Nodes, node{"x", f.scope.Fingerprint}) },
		func(c *config) { s := f.scope; s.Nodes = []string{"other"}; c.Schedulers = []scope{s} },
	} {
		c := f.cfg
		edit(&c)
		if c.valid() {
			t.Errorf("invalid config accepted: %+v", c)
		}
	}
	const base = `{"policies":[{"tenant_id":"tenant","policy_id":"web","policy_version":2,"rules":{}}]}`
	for _, test := range []struct{ from, to string }{
		{`"policies"`, `"policies":[],"policies"`},
		{`"web"`, `"bad id"`},
		{`"policy_version":2`, `"policy_version":0`},
		{`"rules"`, `"key":"forbidden","rules"`},
		{`"rules"`, `"credential_refs":["../leak"],"rules"`},
		{`"rules"`, `"credential_refs":["x","x"],"rules"`},
		{`"rules"`, `"state":"unknown","rules"`},
		{`"rules":{}`, `"rules":{"tcp":[{"cidr":"10.0.0.1","port":0}]}`},
		{`"policies":[`, `"policies":[{"tenant_id":"tenant","policy_id":"web","policy_version":3,"rules":{}},`},
	} {
		raw := strings.Replace(base, test.from, test.to, 1)
		if err := os.WriteFile(f.cfg.Catalog, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := f.cfg.catalog(&f.db); !errors.Is(err, errCatalog) {
			t.Errorf("catalog %s: %v", raw, err)
		}
	}
	f.approve(t, 2)
	req := create()
	req.Node = "other"
	f.issue(t, req, denied)
	req = create()
	req.Policy = "outside"
	f.issue(t, req, denied)
	r := f.issue(t, create(), "")
	invalidRun := r.target
	invalidRun.Run = "other"
	f.ack(t, receipt{target: invalidRun, ID: "ready", Event: "ready"}, denied)
	f.ack(t, receipt{target: r.target, ID: "ready", Event: "ready"}, "")
	b := f.pull().Bindings[0]
	if b.Policy != "web" || b.Rules == nil || b.Rules.TCP == nil || len(b.Rules.TCP) > 0 || b.Rules.Domains == nil || len(b.Rules.Domains) > 0 || b.Rules.InternalDomains == nil || len(b.Rules.InternalDomains) > 0 {
		t.Fatal("empty authorization was not explicit")
	}
}

func TestLeaseHandoff(t *testing.T) {
	f := newFixture(t)
	b := node{"b", digest([]byte("b"))}
	f.cfg.Nodes = append(f.cfg.Nodes, b)
	f.scope.Nodes = append(f.scope.Nodes, b.ID)
	f.cfg.Schedulers = []scope{f.scope}
	start := f.activate(t)
	// A response can be lost after issuance. Lowering the lease duration or
	// pausing must preserve the longest issued deadline, even after restart.
	renewal := f.pull().Bindings[0]
	if !renewal.Expires.After(start.Expires) {
		t.Fatal("missing renewal window")
	}
	f.cfg.Lease = 1
	if f.pull().Bindings[0].Expires != renewal.Expires {
		t.Fatal("shortened outstanding lease")
	}
	replacement := node{f.n.ID, digest([]byte("replacement"))}
	if len(f.db.pull(f.cfg, replacement, f.cat, f.now).Bindings) != 0 {
		t.Fatal("new certificate inherited old grants")
	}
	old := f.n
	pause := f.pause(t)
	f.proof(t, pause, "fenced")
	req := command{Action: "resume", Operation: "resume", Node: b.ID, Run: start.Run, Expected: 1, Snapshot: "snap"}
	f.issue(t, req, transition)
	req.Run = "second"
	resumed := f.issue(t, req, "")
	barrier := renewal.Expires.Add(time.Second)
	if resumed.Blocked != barrier {
		t.Fatal("lost longest lease or skew")
	}
	f.n = b
	f.ack(t, receipt{target: resumed.target, Event: "ready", ID: "b-ready"}, "")
	f.db.Recorded = f.now
	if err := statefile.Init(f.cfg.Ledger, image(f.db)); err != nil {
		t.Fatal(err)
	}
	restored, err := load(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	f.db = restored
	for _, when := range []time.Time{renewal.Expires, barrier} {
		f.now = when
		snap := f.pull()
		if len(snap.Bindings) != 1 || snap.Bindings[0].State != "warm" || snap.Bindings[0].Rules != nil || snap.Bindings[0].Refs != nil {
			t.Fatal("early handoff")
		}
	}
	f.now = barrier.Add(time.Nanosecond)
	if current := f.pull(); len(current.Bindings) != 1 || current.Bindings[0].State != "active" || current.Bindings[0].Epoch != 2 {
		t.Fatal("handoff failed")
	}
	f.n = old
	if len(f.pull().Bindings) != 0 {
		t.Fatal("old owner retained access")
	}
	f.ack(t, receipt{target: start.target, Event: "ready", ID: "late"}, stale)
}

func TestLostPolicyState(t *testing.T) {
	f := newService(t)
	if _, err := Init(f.path); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(f.cfg.TLS.Key, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := Check(f.path); !errors.Is(err, errConfig) {
		t.Fatal("shared key accepted", err)
	}
	if err := os.Chmod(f.cfg.TLS.Key, 0600); err != nil {
		t.Fatal(err)
	}
	logger := logging.New(io.Discard)
	s, err := Open(f.path, logger)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.file.Close(); err != nil {
		t.Fatal(err)
	}
	if result, code := s.transact(&request{route: "current", node: f.cfg.Nodes[0]}); result != nil || code != unavailable || !s.failed {
		t.Fatal("failed checkpoint left writer usable")
	}
	bad := s.db
	bad.Recorded = time.Now().UTC().Add(time.Hour)
	replace(t, f.cfg.Ledger, image(bad))
	if _, err := Check(f.path); !errors.Is(err, errLedger) {
		t.Fatal("accepted time regression", err)
	}
	replace(t, f.cfg.Ledger, struct{}{})
	if s, err := Open(f.path, logger); !errors.Is(err, errLedger) {
		if s != nil {
			s.Close()
		}
		t.Fatal("damaged ledger accepted", err)
	}
}
