// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gojue/agentnetfence/internal/authority/testpki"
	"github.com/gojue/agentnetfence/internal/logging"
	"github.com/gojue/agentnetfence/internal/policy"
	"github.com/gojue/agentnetfence/internal/source"
	"github.com/gojue/agentnetfence/internal/strictjson"
)

type auditBuffer struct {
	sync.Mutex
	data bytes.Buffer
}

func (e *auditBuffer) Write(p []byte) (int, error) {
	e.Lock()
	defer e.Unlock()
	return e.data.Write(p)
}
func (e *auditBuffer) String() string { e.Lock(); defer e.Unlock(); return e.data.String() }

type serviceFixture struct {
	cfg      config
	path     string
	ids      map[string]testpki.Identity
	clients  map[string]*http.Client
	audit    auditBuffer
	endpoint string
}

func newService(t *testing.T) *serviceFixture {
	t.Helper()
	c := newFixture(t).cfg
	ids, pool := testpki.Issue(t, c.Evidence, "a", "b", "scheduler", "unknown")
	c.TLS = ids["server"].Files
	c.Nodes = []node{{"a", ids["a"].Fingerprint}, {"b", ids["b"].Fingerprint}}
	c.Schedulers = []scope{{ids["scheduler"].Fingerprint, []string{"tenant"}, []string{"a", "b"}, []string{"web", "internal"}}}
	c.Deny = []string{"10.2.0.0/16"}
	f := &serviceFixture{cfg: c, path: filepath.Join(c.Evidence, "server.json"), ids: ids, clients: map[string]*http.Client{}}
	for _, name := range []string{"anonymous", "a", "b", "scheduler", "unknown"} {
		conf := &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}
		if name != "anonymous" {
			conf.Certificates = []tls.Certificate{ids[name].Pair}
		}
		f.clients[name] = &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, TLSClientConfig: conf}}
	}
	replace(t, f.path, c)
	return f
}

func (f *serviceFixture) listen(t *testing.T) func() {
	t.Helper()
	logger := logging.New(&f.audit)
	s, err := Open(f.path, logger)
	if err != nil {
		t.Fatal(err)
	}
	if other, err := Open(f.path, logger); err == nil {
		other.Close()
		t.Fatal("ledger opened twice")
	}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		s.Close()
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, l) }()
	stop := sync.OnceFunc(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	})
	f.endpoint = "https://" + l.Addr().String()
	t.Cleanup(stop)
	return stop
}

func (f *serviceFixture) call(t *testing.T, who, path string, body any, status int, out any) {
	t.Helper()
	method := http.MethodGet
	var payload io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		method, payload = http.MethodPost, bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(t.Context(), method, f.endpoint+path, payload)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "sensitive-header")
	res, err := f.clients[who].Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(res.Body)
	if err != nil || res.StatusCode != status || res.Header.Get("Cache-Control") != "no-store" || res.TLS.Version != tls.VersionTLS13 {
		t.Fatalf("%s %s: HTTP %d expected %d: %v", who, path, res.StatusCode, status, err)
	}
	if status >= 400 {
		var problem struct {
			Code      string `json:"code"`
			Retryable bool   `json:"retryable"`
		}
		if strictjson.Decode(raw, &problem) != nil || problem.Code == "" || problem.Retryable != (status == 503) {
			t.Fatal("malformed rejection or disclosed content")
		}
	} else if out != nil {
		if err := strictjson.Decode(raw, out); err != nil {
			t.Fatal(err)
		}
	} else if len(raw) != 0 {
		t.Fatal("unexpected response content")
	}
}

func (f *serviceFixture) client(t *testing.T, who string) *source.Lifecycle {
	t.Helper()
	name := f.path + "." + who
	replace(t, name, map[string]any{
		"node": who, "url": f.endpoint + "/v2/current", "tls": f.ids[who].Files,
		"min_generation": 1, "deny": []string{}, "internal": []string{},
	})
	cli, err := source.OpenLifecycle(name)
	if err != nil {
		t.Fatal(err)
	}
	return cli
}

// TestPolicyServerE2E exercises both API roles through a real mTLS listener
// and the node client. Only successful committed writes may issue grants.
func TestPolicyServerE2E(t *testing.T) {
	f := newService(t)
	web := approval{Tenant: "tenant", Policy: "web", Version: 2, Rules: policy.Rules{TCP: []policy.TCPRule{{CIDR: "93.184.216.34", Port: 8001}}}}
	other := approval{Tenant: "tenant", Policy: "internal", Version: 1, Refs: []string{"sensitive-alias"}}
	publish := func() { replace(t, f.cfg.Catalog, map[string]any{"policies": []approval{web, other}}) }
	publish()
	if _, err := Check(f.path); err == nil {
		t.Fatal("uninitialized server accepted")
	}
	if n, err := Init(f.path); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	if _, err := Init(f.path); err == nil {
		t.Fatal("ledger reinitialized")
	}
	if n, err := Check(f.path); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	stop := f.listen(t)
	const current = "/v2/current"
	const operations = "/v2/tenants/tenant/sandboxes/"
	f.call(t, "a", current+"?node=b&token=sensitive-url", nil, 400, nil)
	f.call(t, "a", "/v1/current", nil, 400, nil)
	f.call(t, "unknown", current, nil, 403, nil)
	f.call(t, "scheduler", current, nil, 403, nil)
	f.call(t, "a", operations+"job/operations", create(), 403, nil)
	if res, err := f.clients["anonymous"].Get(f.endpoint + current); err == nil {
		res.Body.Close()
		t.Fatal("request without client authentication accepted")
	}
	a, b := f.client(t, "a"), f.client(t, "b")
	alloc := func(who, policyID string) operation {
		t.Helper()
		var op operation
		req := command{Action: "create", Node: who, Run: "run-" + who, Policy: policyID, Operation: "create-" + who}
		f.call(t, "scheduler", operations+"job-"+who+"/operations", req, 202, &op)
		if op.Phase != "preparing" || op.Epoch != 1 || op.Run != req.Run || op.Policy != policyID {
			t.Fatal("unexpected initial operation", op)
		}
		return op
	}
	opA, opB := alloc("a", "web"), alloc("b", "internal")
	ready := func(op operation) source.Receipt {
		return source.Receipt{Placement: source.Placement{Tenant: op.Tenant, Sandbox: op.Sandbox, Operation: op.Operation, Epoch: op.Epoch},
			ID: "ready-" + op.Node, Run: op.Run, Event: "ready"}
	}
	send := func(client *source.Lifecycle, r source.Receipt, want int) {
		t.Helper()
		if status, err := client.Send(t.Context(), r); err != nil || status != want {
			t.Fatalf("receipt %s: %d want %d: %v", r.ID, status, want, err)
		}
	}
	send(b, ready(opA), 403)
	if empty, err := a.Pull(t.Context()); err != nil || len(empty.Bindings) != 0 {
		t.Fatal("access before ready", err)
	}
	send(a, ready(opA), 204)
	send(b, ready(opB), 204)
	first, err := a.Pull(t.Context())
	if err != nil || len(first.Bindings) != 1 || first.Bindings[0].Sandbox != "job-a" || len(first.Bindings[0].Rules.TCP) != 1 || first.Bindings[0].Rules.TCP[0].Port != 8001 || len(first.Bindings[0].Refs) != 0 {
		t.Fatal("missing isolated grant", err)
	}
	second, err := a.Pull(t.Context())
	if err != nil || len(second.Bindings) != 1 || second.Generation <= first.Generation || second.Bindings[0].Expires != first.Bindings[0].Expires {
		t.Fatal("poll renewed unacknowledged lease", err)
	}
	theirs, err := b.Pull(t.Context())
	if err != nil || len(theirs.Bindings) != 1 || theirs.Bindings[0].Sandbox != "job-b" || len(theirs.Bindings[0].Refs) != 1 || theirs.Bindings[0].Refs[0] != "sensitive-alias" {
		t.Fatal("cross-node disclosure", err)
	}
	ack := ready(opA)
	ack.ID, ack.Event, ack.Generation, ack.Policy, ack.Version = "a-applied", "applied", first.Generation, "web", web.Version
	send(a, ack, 204)
	stop()

	stop = f.listen(t)
	var op operation
	f.call(t, "scheduler", operations+"job-a/operations/create-a", nil, 200, &op)
	if op.Phase != "active" || op.Generation != first.Generation || op.Expires != first.Bindings[0].Expires {
		t.Fatal("lost installation on restart", op)
	}
	// Deleting an approval withdraws it, including after reopening. It cannot
	// be reintroduced at an old version or under a different policy body.
	replace(t, f.cfg.Catalog, map[string]any{"policies": []approval{other}})
	if empty, err := f.client(t, "a").Pull(t.Context()); err != nil || len(empty.Bindings) != 0 {
		t.Fatal("old grant retained", err)
	}
	publish()
	f.call(t, "a", current, nil, 503, nil)
	web.Version++
	publish()
	f.call(t, "a", current, nil, 200, &snapshot{})
	web.Rules.TCP[0].Port++
	publish()
	f.call(t, "b", current, nil, 503, nil)
	replace(t, f.cfg.Catalog, map[string]any{"secret": "sensitive-file"})
	f.call(t, "b", current, nil, 503, nil)
	web.Version--
	publish()
	f.call(t, "b", current, nil, 503, nil)
	stop()
	if _, err := Check(f.path); !errors.Is(err, errCatalog) {
		t.Fatal("rollback survived restart", err)
	}
	logs := f.audit.String()
	for _, secret := range []string{"sensitive-", "93.184.216.34", "10.2.0.0", f.cfg.Nodes[0].Fingerprint} {
		if strings.Contains(logs, secret) {
			t.Fatal("sensitive policy context leaked into audit")
		}
	}
	for _, reason := range []string{invalid, denied, unavailable, "transport_error", "applied"} {
		if !strings.Contains(logs, reason) {
			t.Errorf("missing audit reason %s", reason)
		}
	}
}
