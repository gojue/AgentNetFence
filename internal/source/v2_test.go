// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package source

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gojue/agentnetfence/internal/ingress"
	"github.com/gojue/agentnetfence/internal/node"
	"github.com/gojue/agentnetfence/internal/policy"
	"github.com/gojue/agentnetfence/internal/runtimeid"
	"github.com/gojue/agentnetfence/internal/strictjson"
)

func TestV2SnapshotBoundary(t *testing.T) {
	host := Bootstrap{Node: "local", MinGeneration: 2}
	now := time.Now()
	id := "web"
	version := uint64(1)
	valid := Assignment{Placement: Placement{Sandbox: "sandbox", Tenant: "lab", Operation: "create", Epoch: 1}, Run: "run-a", State: "active",
		Expires: now.Add(20 * time.Second), Policy: &id, Version: &version, Rules: &policy.Rules{TCP: []policy.TCPRule{}, Domains: []string{"ok.test"}, InternalDomains: []string{}}}
	snap := Current{Node: "local", Generation: 2, Deny: []string{}, Bindings: []Assignment{valid}}
	if err := snap.validate(host, now); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*Current){
		func(s *Current) { s.Node = "other" }, func(s *Current) { s.Generation = 1 }, func(s *Current) { s.Bindings = nil },
		func(s *Current) { s.Bindings = append(s.Bindings, valid) }, func(s *Current) { s.Bindings[0].State = "warm" },
		func(s *Current) { s.Bindings[0].Epoch = 0 }, func(s *Current) { s.Bindings[0].Version = nil },
		func(s *Current) { s.Bindings[0].Expires = now }, func(s *Current) { s.Bindings[0].Expires = now.Add(time.Minute) },
		func(s *Current) { s.Bindings[0].Refs = []string{"duplicate", "duplicate"} },
		func(s *Current) { s.Bindings[0].Rules = &policy.Rules{} },
	} {
		c := snap
		c.Bindings = []Assignment{valid}
		change(&c)
		if c.validate(host, now) == nil {
			t.Fatal("invalid scope, version or grant accepted")
		}
	}
	for _, state := range []string{"warm", "retired", "paused"} {
		idle := Assignment{Placement: valid.Placement, Run: valid.Run, State: state, Expires: valid.Expires}
		snap.Bindings = []Assignment{idle}
		if err := snap.validate(host, now); err != nil {
			t.Fatal(err)
		}
		snap.Bindings[0].Refs = []string{}
		if snap.validate(host, now) == nil {
			t.Fatal("nonactive binding contains credential field")
		}
	}
}

type lifecycleResponse struct {
	authenticated bool
	cache         []string
	body          string
}

func (r lifecycleResponse) RoundTrip(req *http.Request) (*http.Response, error) {
	if r.authenticated {
		req.Context().Value(requestKey{}).(*atomic.Bool).Store(true)
	}
	return &http.Response{StatusCode: 200, Header: http.Header{"Cache-Control": r.cache}, Body: io.NopCloser(strings.NewReader(r.body))}, nil
}

func TestV2CurrentRequiresPrivateTransport(t *testing.T) {
	for _, tc := range []struct {
		auth     bool
		headers  []string
		accepted bool
	}{
		{true, []string{"no-store"}, true},
		{false, []string{"no-store"}, false},
		{true, nil, false},
		{true, []string{"no-store", "public"}, false},
	} {
		client := &http.Client{Transport: lifecycleResponse{authenticated: tc.auth, cache: tc.headers, body: "{}"}}
		_, err := download(t.Context(), client, "https://policy.test/v2/current")
		if (err == nil) != tc.accepted {
			t.Fatalf("transport boundary: %v", err)
		}
	}
}

func TestV2TemplateSummary(t *testing.T) {
	allowed := policy.Rules{TCP: []policy.TCPRule{{CIDR: "93.184.216.1", Port: 443}}, Domains: []string{}, InternalDomains: []string{}}
	tenant := policy.Tenant{Name: "lab", Rules: allowed, Templates: []policy.Template{{Name: "strict", Rules: policy.Rules{}}, {Name: "web", Rules: allowed}}}
	host := Bootstrap{Node: "local", URL: "https://policy.test/v2/current", MinGeneration: 2, Tenants: []policy.Tenant{tenant}, Environments: []node.Environment{{Name: "prod"}}}
	grant := Assignment{
		Placement: Placement{Tenant: "lab", Sandbox: "job", Operation: "create", Epoch: 1}, Run: "run-a", State: "active",
		Expires: time.Now().Add(20 * time.Second), Policy: new("site"), Version: new(uint64(2)), Rules: &allowed,
	}
	s := Current{Node: "local", Generation: 3, Deny: []string{}, Bindings: []Assignment{grant}}
	data, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	resp := lifecycleResponse{authenticated: true, cache: []string{"no-store"}, body: string(data)}
	l := Lifecycle{host: host, client: &management{client: &http.Client{Transport: resp}, expires: time.Now().Add(time.Hour)}}
	if gen, count, err := l.Inspect(t.Context()); err != nil || gen != 3 || count != 1 {
		t.Fatal("summary requires unavailable Worker template", err)
	}
	// The authenticated controller cannot populate host-local restrictions.
	for _, field := range []string{`"template":"web"`, `"environment":"prod"`, `"online_only":false`} {
		var decoded Current
		body := strings.Replace(string(data), `"run_id"`, field+`,"run_id"`, 1)
		if strictjson.Decode([]byte(body), &decoded) == nil {
			t.Fatal("controller supplied", field)
		}
	}
	inst := runtimeid.Instance{VM: "job", Run: "run-a", Runtime: "firecracker", BootID: "9562cb1d-902f-412b-a3c5-5368326ef9b7", PID: 42, StartTicks: 11,
		Tenant: "lab", Template: "web", Environment: "prod", OnlineOnly: true, Slot: ingress.Slot{NetNS: "slot-a", TAP: "tap0", GuestIP: "10.0.0.2", GuestMAC: "02:00:00:00:01:02", Port: 15001}}
	for _, edit := range []func(*runtimeid.Instance){
		func(i *runtimeid.Instance) { i.Environment = "dev" },
		func(i *runtimeid.Instance) { i.Environment = "" },
		func(i *runtimeid.Instance) { i.Template = "unknown" },
		func(i *runtimeid.Instance) { i.Template = "" },
	} {
		bad := inst
		edit(&bad)
		if _, err := l.InventoryFor(bad); err == nil {
			t.Fatal("trusted registration ignored missing or unknown restriction")
		}
	}
	inv, err := l.InventoryFor(inst)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := l.ForRun(s, grant, inv).Fetch(t.Context())
	if err != nil || len(cfg.Bindings) != 1 || inv.CheckBindings(cfg) != nil || !cfg.Bindings[0].OnlineOnly || cfg.Bindings[0].Environment != "prod" || cfg.Bindings[0].Template != "web" {
		t.Fatal("lost Worker restrictions", err)
	}
	// A remote exact request must retain the local method/path ceiling.
	limited := policy.Rules{TCP: []policy.TCPRule{}, Domains: []string{"orders.example.test"}, InternalDomains: []string{},
		API: []policy.APISite{{Host: "orders.example.test", Allow: []policy.APIRule{{Method: "GET", PathPrefix: "/v1"}}}}}
	web := l
	web.host.CA = node.CA{Cert: "host.crt", Key: "host.key"}
	web.host.Tenants = []policy.Tenant{{Name: "lab", Rules: limited, Templates: []policy.Template{{Name: "web", Rules: limited}}}}
	request := limited.Clone()
	request.API[0].Allow[0] = policy.APIRule{Method: "GET", Path: "/v1/info"}
	update := grant
	update.Rules = &request
	snapshot := s
	snapshot.Bindings = []Assignment{update}
	approved, err := web.ForRun(snapshot, update, inv).Fetch(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	request.API[0].Allow[0].Method = "POST"
	if approved.Bindings[0].Rules.API[0].Allow[0].Method != "GET" {
		t.Fatal("installed API permission mutated with its source")
	}
	if _, err := web.ForRun(snapshot, update, inv).Fetch(t.Context()); err == nil {
		t.Fatal("remote method widened host ceiling")
	}
	request.API = nil
	if _, err := web.ForRun(snapshot, update, inv).Fetch(t.Context()); err == nil {
		t.Fatal("remote request dropped host API limits")
	}

	inst.Template = "strict"
	inv, err = l.InventoryFor(inst)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.ForRun(s, grant, inv).Fetch(t.Context()); err == nil {
		t.Fatal("summary bypassed host template")
	}
}
