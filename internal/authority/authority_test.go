// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gojue/agentnetfence/internal/logging"
	"github.com/gojue/agentnetfence/internal/policy"
	"github.com/gojue/agentnetfence/internal/statefile"
)

// Direct state-machine tests, with an explicit clock. Hardware lifecycle
// coverage belongs to the two distinct Linux hosts in the cluster lab.
type fixture struct {
	cfg   config
	db    ledger
	cat   catalog
	t     target
	n     node
	scope scope
	now   time.Time
}

func replace(t *testing.T, file string, v any) {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(file+".tmp", b, 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.Rename(file+".tmp", file); err != nil {
		t.Fatal(err)
	}
}
func newFixture(t *testing.T) *fixture {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	n := node{"n", digest([]byte("client"))}
	s := scope{digest([]byte("scheduler")), []string{"tenant"}, []string{"n"}, []string{"web"}}
	c := config{Cluster: "lab", Listen: "127.0.0.1:8443", Nodes: []node{n}, Schedulers: []scope{s}, Catalog: filepath.Join(dir, "catalog.json"), Ledger: filepath.Join(dir, "ledger.json"), Evidence: dir, Deny: []string{}, Internal: []string{}, Lease: 20, Skew: 1}
	if !c.valid() {
		t.Fatal("invalid config")
	}
	now := time.Now().UTC().Add(-time.Minute)
	db := ledger{Cluster: c.Cluster, Generation: 1, Recorded: now, Owners: map[string]string{}, Operations: map[string]*record{}, Runs: map[string]bool{}, Requests: map[string]string{}}
	f := &fixture{cfg: c, db: db, t: target{Tenant: "tenant", Sandbox: "job"}, n: n, scope: s, now: now}
	f.approve(t, 1, "alpha.test", "beta.test")
	return f
}
func (f *fixture) approve(t *testing.T, v uint64, names ...string) {
	t.Helper()
	replace(t, f.cfg.Catalog, map[string]any{"policies": []approval{{Tenant: "tenant", Policy: "web", Version: v, Rules: policy.Rules{Domains: names}}}})
	cat, err := f.cfg.catalog(&f.db)
	if err != nil {
		t.Fatal(err)
	}
	f.cat = cat
}
func (f *fixture) issue(t *testing.T, v command, want string) *record {
	t.Helper()
	r, code := f.db.submit(f.cfg, f.scope, f.t, v, f.cat)
	if code != want {
		t.Fatalf("%s got %q want %q", v.Action, code, want)
	}
	return r
}
func (f *fixture) ack(t *testing.T, v receipt, want string) {
	t.Helper()
	if code := f.db.ack(f.n, v, f.now, f.cat); code != want {
		t.Fatalf("%s got %q want %q", v.Event, code, want)
	}
}
func (f *fixture) pull() snapshot { return f.db.pull(f.cfg, f.n, f.cat, f.now) }
func create() command {
	return command{Operation: "new", Action: "create", Node: "n", Run: "first", Policy: "web"}
}
func (f *fixture) activate(t *testing.T) *record {
	t.Helper()
	r := f.issue(t, create(), "")
	if r.Phase != "preparing" || r.Epoch != 1 || len(f.pull().Bindings) != 0 {
		t.Fatal("access before ready")
	}
	ready := receipt{target: r.target, ID: "ready", Event: "ready"}
	if f.db.ack(node{"other", "other"}, ready, f.now, f.cat) != denied {
		t.Fatal("foreign ready")
	}
	f.ack(t, ready, "")
	first := f.pull()
	if len(first.Bindings) != 1 || first.Bindings[0].State != "active" || first.Bindings[0].Version != 1 {
		t.Fatal(first)
	}
	f.now = f.now.Add(time.Second)
	probe := f.pull()
	if probe.Generation <= first.Generation || probe.Bindings[0].Expires != first.Bindings[0].Expires {
		t.Fatal("polling extended an unconfirmed lease")
	}
	ack := receipt{target: r.target, ID: "apply", Event: "applied", Generation: first.Generation, Policy: "web", Version: 1}
	bad := ack
	bad.Generation += 10
	f.ack(t, bad, transition)
	f.ack(t, ack, "")
	f.ack(t, ack, "")
	bad.ID = "ready"
	f.ack(t, bad, conflict)
	if r.Phase != "active" || r.Generation != first.Generation {
		t.Fatal("missing installation")
	}
	return r
}
func (f *fixture) pause(t *testing.T) *record {
	return f.issue(t, command{Operation: "pause", Action: "pause", Expected: 1, Run: "first", Node: "n"}, "")
}
func (f *fixture) proof(t *testing.T, r *record, kind string) proof {
	t.Helper()
	p := proof{ID: "platform", proofFields: proofFields{Node: r.Node, Epoch: r.Epoch, Run: r.Run, Kind: kind, Evidence: "proof"}}
	if r.Action == "pause" {
		p.Snapshot = "snap"
	}
	if f.db.prove(f.cfg, f.scope, r, p) != denied {
		t.Fatal("accepted self-asserted proof")
	}
	e := evidence{proofFields: p.proofFields, Cluster: f.cfg.Cluster, Tenant: r.Tenant, Sandbox: r.Sandbox, Operation: r.Operation, Network: true}
	path := filepath.Join(f.cfg.Evidence, "proof.json")
	replace(t, path, e)
	if f.db.prove(f.cfg, f.scope, r, p) != denied {
		t.Fatal("missing storage evidence")
	}
	e.Storage = true
	replace(t, path, e)
	if code := f.db.prove(f.cfg, f.scope, r, p); code != "" {
		t.Fatal(code)
	}
	return p
}

func TestV2LifecycleLedger(t *testing.T) {
	f := newFixture(t)
	start := f.activate(t)
	if f.issue(t, create(), "") != start {
		t.Fatal("create retry")
	}
	changed := create()
	changed.Run = "other"
	f.issue(t, changed, conflict)
	original := start.target
	pause := f.pause(t)
	if f.db.progress(start, f.now, f.cat).Reason != "SUPERSEDED" {
		t.Fatal("old creation active")
	}
	snap := f.pull()
	if len(snap.Bindings) != 1 || snap.Bindings[0].State != "paused" || snap.Bindings[0].Rules != nil {
		t.Fatal("revocation leak")
	}
	f.ack(t, receipt{target: pause.target, ID: "isolate", Event: "isolated", Flows: new(uint64), Withdrawn: true, Closed: true}, "")
	if pause.Phase != "isolated" || len(f.pull().Bindings) != 0 {
		t.Fatal("missing isolation")
	}
	p := f.proof(t, pause, "stopped")
	if pause.Phase == "paused" {
		t.Fatal("paused before detach")
	}
	f.ack(t, receipt{target: pause.target, ID: "detach", Event: "detached"}, "")
	if pause.Phase != "paused" || f.db.prove(f.cfg, f.scope, pause, p) != "" {
		t.Fatal("paused state")
	}
	f.approve(t, 2, "alpha.test")
	v := command{Operation: "resume", Action: "resume", Expected: 1, Node: "n", Run: "first", Snapshot: p.Snapshot}
	f.issue(t, v, transition)
	v.Run = "second"
	r := f.issue(t, v, "")
	if r.Epoch != 2 {
		t.Fatal("epoch not incremented")
	}
	f.ack(t, receipt{target: r.target, ID: "r2", Event: "ready"}, "")
	warm := f.pull()
	if len(warm.Bindings) != 1 || warm.Bindings[0].State != "warm" || warm.Bindings[0].Rules != nil || warm.Bindings[0].Policy != "" || r.Phase != "waiting_lease" || !r.Blocked.After(pause.Longest) {
		t.Fatal("unsafe warm-up")
	}
	f.ack(t, receipt{target: original, ID: "old", Event: "ready"}, stale)
	f.ack(t, receipt{target: original, ID: "ready", Event: "ready"}, "")
	f.db.Recorded = f.now
	if err := statefile.Init(f.cfg.Ledger, image(f.db)); err != nil {
		t.Fatal(err)
	}
	restored, err := load(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	f.db = restored
	if restored.current(r.target).Blocked != r.Blocked {
		t.Fatal("lost barrier")
	}
	f.now = r.Blocked
	if f.pull().Bindings[0].State != "warm" {
		t.Fatal("released exactly at barrier")
	}
	f.now = f.now.Add(time.Millisecond)
	renewed := f.pull()
	b := renewed.Bindings[0]
	if b.State != "active" || b.Version != 2 || b.Epoch != 2 || len(b.Rules.Domains) != 1 {
		t.Fatal("old approval on resume")
	}
	f.ack(t, receipt{target: r.target, ID: "apply2", Event: "applied", Generation: renewed.Generation, Policy: "web", Version: 2}, "")
	if f.db.progress(f.db.current(r.target), f.now, f.cat).Phase != "active" {
		t.Fatal("resume did not complete")
	}
}

func TestV2ProofAndRetirement(t *testing.T) {
	f := newFixture(t)
	old := f.activate(t)
	pause := f.pause(t)
	f.proof(t, pause, "fenced")
	if pause.Phase != "paused" || pause.Longest != old.Longest {
		t.Fatal("fence shortened lease")
	}
	stop := f.issue(t, command{Operation: "remove", Expected: 1, Action: "destroy"}, "")
	if stop.Phase != "destroyed" || len(f.pull().Bindings) != 0 {
		t.Fatal("paused destruction")
	}
	f.issue(t, command{Operation: "revive", Action: "resume", Expected: 1, Node: "n", Run: "new", Snapshot: "snap"}, transition)
	f = newFixture(t)
	r := f.issue(t, create(), "")
	stop = f.issue(t, command{Operation: "cancel", Expected: 1, Action: "destroy", Run: r.Run, Node: r.Node}, "")
	f.ack(t, receipt{target: r.target, ID: "late", Event: "ready"}, stale)
	f.ack(t, receipt{target: stop.target, ID: "detach", Event: "detached"}, "")
	f.proof(t, stop, "stopped")
	if stop.Phase != "releasing" {
		t.Fatal("bypassed isolation receipt")
	}
	f.ack(t, receipt{target: stop.target, ID: "close", Event: "isolated", Withdrawn: true, Closed: true, Flows: new(uint64)}, "")
	if stop.Phase != "destroyed" {
		t.Fatal("release incomplete")
	}
}

func TestV2LeaseAndApproval(t *testing.T) {
	f := newFixture(t)
	r := f.activate(t)
	f.approve(t, 2, "alpha.test")
	if f.db.progress(r, f.now, f.cat).Phase != "applying" {
		t.Fatal("old version remains active")
	}
	replace(t, f.cfg.Catalog, map[string]any{"policies": []approval{{Tenant: "tenant", Policy: "web", Version: 2}}})
	if _, err := f.cfg.catalog(&f.db); err == nil {
		t.Fatal("same version rewrite")
	}
	f.now = r.Expires
	if len(f.pull().Bindings) != 0 || r.Reason != "LEASE_EXPIRED" {
		t.Fatal("expired lease revived")
	}
	f.ack(t, receipt{target: r.target, ID: "re-ready", Event: "ready"}, transition)
	f = newFixture(t)
	r = f.issue(t, create(), "")
	f.ack(t, receipt{target: r.target, ID: "fresh", Event: "ready"}, "")
	f.now = f.now.Add(31 * time.Second)
	if len(f.pull().Bindings) != 0 {
		t.Fatal("stale readiness")
	}
	f.ack(t, receipt{target: r.target, ID: "fresh2", Event: "ready"}, "")
	if len(f.pull().Bindings) != 1 {
		t.Fatal("renewed readiness ignored")
	}
}

func TestV2RequestScope(t *testing.T) {
	f := newFixture(t)
	now := time.Now()
	leaf := &x509.Certificate{NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), RawSubjectPublicKeyInfo: []byte("server")}
	s := &Server{cfg: f.cfg, logger: logging.New(io.Discard), tls: &tls.Config{Certificates: []tls.Certificate{{Leaf: leaf}}}}
	const path = "/v2/tenants/tenant/sandboxes/job/operations"
	for _, x := range []struct {
		client, path, method, body, header string
		status                             int
	}{
		{"client", path, "POST", "broken", "", 403},
		{"client", "/v2/current?node=other", "GET", "", "", 400},
		{"client", "/v2/current", "GET", "", "other", 400},
		{"client", "/v2/current", "GET", "body", "", 400},
		{"scheduler", "/v2/current", "GET", "", "", 403},
		{"not-registered", "/v2/current", "GET", "", "", 403},
		{"scheduler", "/v2/tenants/unknown/sandboxes/job/operations", "POST", "broken", "", 403},
		{"scheduler", path, "POST", `{"operation_id":"new","action":"create","node_id":"n","run_id":"r","policy_id":"web"}`, "", 400},
		{"scheduler", path, "POST", `{"operation_id":"new","expected_epoch":0,"action":"create","node_id":"n","run_id":"r","policy_id":"web","rules":{}}`, "", 400},
	} {
		req := httptest.NewRequest(x.method, x.path, strings.NewReader(x.body))
		client := &x509.Certificate{Raw: []byte(x.client), RawSubjectPublicKeyInfo: []byte(x.client), NotBefore: leaf.NotBefore, NotAfter: leaf.NotAfter, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
		req.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{client}}}
		if x.header != "" {
			req.Header.Set("X-Node-ID", x.header)
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, req)
		if w.Code != x.status || w.Header().Get("Cache-Control") != "no-store" || strings.Contains(w.Body.String(), "bindings") {
			t.Errorf("bad response %d %s", w.Code, w.Body.String())
		}
	}
	raw := `{"receipt_id":"id","tenant_id":"tenant","sandbox_id":"job","operation_id":"op","placement_epoch":1,"run_id":"r","event":"isolated","ingress_closed":true,"inbound_withdrawn":true,"remaining_flows":0}`
	if !decode([]byte(raw), &receipt{}) {
		t.Fatal("valid isolation receipt")
	}
	for _, bad := range []string{strings.Replace(raw, ":0}", ":1}", 1), strings.Replace(raw, ":true", ":false", 1), strings.Replace(raw, "isolated", "ready", 1), strings.Replace(raw, "{", `{"generation":0,`, 1), strings.Replace(raw, "{", `{"run_id":"r",`, 1)} {
		if decode([]byte(bad), &receipt{}) {
			t.Fatal("malformed isolation receipt accepted")
		}
	}
}

func TestV2ConcurrentOwnership(t *testing.T) {
	f := newFixture(t)
	f.activate(t)
	pause := f.pause(t)
	f.proof(t, pause, "fenced")
	if err := statefile.Init(f.cfg.Ledger, image(f.db)); err != nil {
		t.Fatal(err)
	}
	file, err := statefile.Open(f.cfg.Ledger)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{cfg: f.cfg, file: file, db: f.db, started: time.Now()}
	defer s.Close()
	if other, err := statefile.Open(f.cfg.Ledger); err == nil {
		other.Close()
		t.Fatal("second authority writer")
	}
	var wg sync.WaitGroup
	codes := make(chan string, 2)
	for _, run := range []string{"r1", "r2"} {
		wg.Go(func() {
			v := command{Operation: run, Action: "resume", Node: "n", Run: run, Snapshot: "snap", Expected: 1}
			_, code := s.transact(&request{route: "submit", scope: f.scope, target: f.t, command: v})
			codes <- code
		})
	}
	wg.Wait()
	close(codes)
	seen := map[string]int{}
	for code := range codes {
		seen[code]++
	}
	if seen[""] != 1 || seen[stale] != 1 {
		t.Fatal(seen)
	}
	restored, err := load(f.cfg)
	if err != nil || restored.current(f.t).Epoch != 2 {
		t.Fatal("CAS was not durable", err)
	}
	s.db.Recorded = time.Now().Add(time.Hour)
	if _, code := s.transact(&request{route: "current", node: f.n}); code != unavailable {
		t.Fatal("unsafe clock accepted")
	}
}

func TestV2DestroyInterruptedPause(t *testing.T) {
	for _, detachFirst := range []bool{false, true} {
		f := newFixture(t)
		old := f.activate(t)
		pause := f.pause(t)
		stop := command{Operation: "cancel", Expected: 1, Action: "destroy", Run: pause.Run, Node: pause.Node}
		isolate := receipt{target: pause.target, ID: "isolate", Event: "isolated", Withdrawn: true, Closed: true, Flows: new(uint64)}
		detach := receipt{target: pause.target, ID: "detach", Event: "detached"}
		if detachFirst {
			isolate, detach = detach, isolate
		}
		f.issue(t, stop, transition)
		f.ack(t, isolate, "")
		f.issue(t, stop, transition)
		f.ack(t, detach, "")
		wrong := stop
		wrong.Run = "other"
		f.issue(t, wrong, transition)
		r := f.issue(t, stop, "")
		if r.Phase != "releasing" || !r.Isolated || !r.Detached || r.Verified || r.Longest != old.Longest || len(f.pull().Bindings) != 0 {
			t.Fatal("interrupted pause lost local receipts or lease barrier")
		}
		if f.issue(t, stop, "") != r {
			t.Fatal("non-idempotent destroy")
		}
		p := proof{ID: "fence", proofFields: proofFields{Node: r.Node, Epoch: r.Epoch, Run: r.Run, Kind: "fenced", Evidence: "untrusted"}}
		if f.db.prove(f.cfg, f.scope, r, p) != transition {
			t.Fatal("expected fresh stopped evidence")
		}
		f.proof(t, r, "stopped")
		if r.Phase != "destroyed" || f.db.progress(pause, f.now, f.cat).Reason != "SUPERSEDED" {
			t.Fatal("incomplete destroy after failed snapshot")
		}
	}
}
