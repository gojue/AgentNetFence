// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gojue/agentnetfence/internal/ingress"
	"github.com/gojue/agentnetfence/internal/node"
	"github.com/gojue/agentnetfence/internal/policy"
	"github.com/gojue/agentnetfence/internal/runtimeid"
	"github.com/gojue/agentnetfence/internal/source"
)

// TestRemotePolicyE2E runs the real fetch command against a loopback policy
// service. The generated client CA and key never leave the test directory.
func TestRemotePolicyE2E(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, raw []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	id := func() *ecdsa.PrivateKey {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	now := time.Now()
	caKey, key := id(), id()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test nodes"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, caKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "node-a"}, NotBefore: ca.NotBefore, NotAfter: ca.NotAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	certDER, err := x509.CreateCertificate(rand.Reader, leaf, ca, key.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	rawKey, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := func(kind string, raw []byte) []byte { return pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: raw}) }
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pemBytes("CERTIFICATE", caDER))

	valid := fmt.Sprintf(`{"node_id":"node-a","generation":7,"deny":[],"bindings":[{"tenant_id":"team","sandbox_id":"vm-a","run_id":"run-a","operation_id":"op-a","placement_epoch":1,"policy_id":"db","policy_version":2,"state":"active","expires_at":%q,"rules":{"domains":[],"internal_domains":[],"tcp":[{"cidr":"10.0.0.0/8","port":6379}]}}]}`, now.Add(25*time.Second).UTC().Format(time.RFC3339Nano))
	var calls atomic.Int32
	var response atomic.Value
	response.Store(valid)
	svc := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != "GET" || r.RequestURI != "/v2/current" || len(r.TLS.VerifiedChains) == 0 || r.TLS.PeerCertificates[0].Subject.CommonName != "node-a" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		switch body := response.Load().(string); body {
		case "redirect":
			http.Redirect(w, r, "/v2/current", http.StatusTemporaryRedirect)
		case "unavailable":
			w.WriteHeader(http.StatusServiceUnavailable)
		case "cacheable":
			w.Header().Del("Cache-Control")
			fmt.Fprint(w, valid)
		default:
			fmt.Fprint(w, body)
		}
	}))
	svc.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool, MinVersion: tls.VersionTLS13}
	svc.StartTLS()
	defer svc.Close()
	plain := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		fmt.Fprint(w, valid)
	}))
	defer plain.Close()
	slot := ingress.Slot{NetNS: "slot-a", TAP: "tap0", GuestIP: "10.20.0.2", GuestMAC: "02:00:00:00:01:02", Port: 15001}
	inst := runtimeid.Instance{VM: "vm-a", Run: "run-a", Tenant: "team", Runtime: "firecracker", PID: 10, StartTicks: 42, BootID: "ced4aa91-1368-4744-a7c7-ed89cce74d26", Slot: slot}
	b := source.Bootstrap{Node: "node-a", MinGeneration: 7, URL: svc.URL + "/v2/current", Deny: []string{"10.1.0.0/16"}, Internal: []string{},
		TLS: source.Credentials{Root: write("root.pem", pemBytes("CERTIFICATE", svc.Certificate().Raw)), Cert: write("client.pem", pemBytes("CERTIFICATE", certDER)), Key: write("client.key", pemBytes("EC PRIVATE KEY", rawKey))}}
	config := func(b any) string {
		raw, err := json.Marshal(b)
		if err != nil {
			t.Fatal(err)
		}
		return write("bootstrap.json", raw)
	}
	path := config(b)
	var out bytes.Buffer
	if err := run([]string{"fetch", "-remote", path}, &out); err != nil {
		t.Fatal(err)
	}
	var summary map[string]any
	if json.Unmarshal(out.Bytes(), &summary) != nil || summary["generation"] != float64(7) || summary["bindings"] != float64(1) || summary["applied"] != false || summary["processes_verified"] != false || summary["policy_valid"] != true || len(summary) != 5 {
		t.Fatalf("unexpected metadata: %s", out.String())
	}
	remote, err := source.OpenLifecycle(path)
	if err != nil {
		t.Fatal(err)
	}
	// Only a trusted Worker supplies the process, slot and local template.
	// The controller cannot reassign them through the node snapshot.
	resolve := func(client *source.Lifecycle, inv *source.Inventory) (node.Config, error) {
		s, err := client.Pull(t.Context())
		if err != nil {
			return node.Config{}, err
		}
		return client.ForRun(s, s.Bindings[0], inv).Fetch(t.Context())
	}
	inv, err := remote.InventoryFor(inst)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := resolve(remote, inv)
	if err != nil {
		t.Fatal(err)
	}
	binding, p, err := cfg.Find("vm-a")
	if err != nil || binding.Slot != slot || binding.Run != "run-a" {
		t.Fatal("lost trusted run mapping", err)
	}
	if p.Route(netip.MustParseAddrPort("10.2.0.1:6379")) != policy.Relay || p.Route(netip.MustParseAddrPort("10.1.0.1:6379")) != policy.Deny {
		t.Fatal("local deny must override the fetched grant")
	}
	for _, field := range []string{"team", "run-a", "vm-a"} {
		response.Store(strings.Replace(valid, field, "wrong", 1))
		if _, err := resolve(remote, inv); err == nil {
			t.Fatalf("wrong host placement accepted: %s", field)
		}
	}
	response.Store(valid)

	restricted := b
	inst.Template = "db"
	restricted.Limits.Tenant.TCP = 7
	ceiling := policy.Rules{TCP: []policy.TCPRule{{CIDR: "10.0.0.0/8", Port: 6379}}, Domains: []string{}, InternalDomains: []string{}}
	restricted.Tenants = []policy.Tenant{{Name: "team", Rules: ceiling, Templates: []policy.Template{{Name: "db", Rules: ceiling}}}}
	trusted, err := source.OpenLifecycle(config(restricted))
	if err != nil {
		t.Fatal(err)
	}
	inv, err = trusted.InventoryFor(inst)
	if err != nil {
		t.Fatal(err)
	}
	resolved, err := resolve(trusted, inv)
	if err != nil || len(resolved.Bindings) != 1 || resolved.Bindings[0].Tenant != "team" ||
		resolved.Bindings[0].Template != "db" || resolved.Limits.Tenant.TCP != 7 || inv.CheckBindings(resolved) != nil {
		t.Fatal("host ceilings or limits lost", err)
	}
	resolved.Tenants[0].Rules.TCP[0].CIDR = "invalid"
	resolved.Tenants[0].Templates[0].Rules.TCP = nil
	if _, err := resolve(trusted, inv); err != nil {
		t.Fatal("caller changed the host ceilings through an earlier result", err)
	}
	resolved.Bindings[0].Template = "other"
	if inv.CheckBindings(resolved) == nil {
		t.Fatal("inventory allowed template reassignment")
	}
	restricted.Tenants[0].Templates[0].Rules.TCP = []policy.TCPRule{{CIDR: "10.0.0.0/9", Port: 6379}}
	trusted, err = source.OpenLifecycle(config(restricted))
	if err != nil {
		t.Fatal(err)
	}
	inv, err = trusted.InventoryFor(inst)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := resolve(trusted, inv); err == nil || strings.Contains(err.Error(), "10.0.0.0") || !strings.Contains(err.Error(), "rules.tcp[0] exceeds template ceiling") {
		t.Fatal("overbroad remote request accepted or disclosed", err)
	}
	inst.Template = "unregistered"
	before := calls.Load()
	if _, err := trusted.InventoryFor(inst); err == nil || calls.Load() != before {
		t.Fatal("missing local ceiling must fail before remote I/O")
	}
	reject := func(input source.Bootstrap, expected int32) {
		t.Helper()
		before := calls.Load()
		out.Reset()
		err := run([]string{"fetch", "-remote", config(input)}, &out)
		if err == nil || out.Len() != 0 || strings.Contains(err.Error(), "private") || strings.Contains(err.Error(), input.URL) || calls.Load()-before != expected {
			t.Fatalf("unsafe response or follow-up request: %v (calls %d)", err, calls.Load()-before)
		}
	}
	for _, body := range []string{"redirect", "unavailable", "cacheable", `{"credential":"response-must-stay-private"}`,
		strings.Replace(valid, "node-a", "wrong", 1), strings.Replace(valid, `"generation":7`, `"generation":6`, 1),
		strings.Replace(valid, "10.0.0.0/8", "private", 1), strings.Replace(valid, `"placement_epoch":1`, `"placement_epoch":0`, 1),
		strings.Replace(valid, `"policy_version":2`, `"policy_version":0`, 1),
		strings.Replace(valid, now.Add(25*time.Second).UTC().Format(time.RFC3339Nano), now.Add(-time.Minute).UTC().Format(time.RFC3339Nano), 1),
		`{"node":"node-a","generation":7,"bindings":[],"deny":[]}`} {
		response.Store(body)
		reject(b, 1)
	}
	response.Store(valid)
	for _, target := range []string{svc.URL + "/v1/current", svc.URL + "/other", svc.URL + "/v2/%63urrent", plain.URL + "/v2/current", "http://localhost/v2/current", b.URL + "?token=private"} {
		wrong := b
		wrong.URL = target
		reject(wrong, 0)
	}
	// Even an empty static inventory is invalid in dynamic mode. Reject it
	// locally before contacting the controller or advancing a lease.
	for _, records := range [][]runtimeid.Instance{nil, {}, {inst}} {
		stale := struct {
			source.Bootstrap
			Instances []runtimeid.Instance `json:"instances"`
		}{b, records}
		before := calls.Load()
		out.Reset()
		err := run([]string{"fetch", "-remote", config(stale)}, &out)
		if err == nil || out.Len() != 0 || calls.Load() != before {
			t.Fatalf("static instances must be rejected before remote I/O: %v", err)
		}
	}
}

func TestRemoteCommandExclusivity(t *testing.T) {
	for _, args := range [][]string{
		{"fetch"}, {"serve", "-remote", "remote", "-config", "local"}, {"check", "-remote", "remote"},
		{"fetch", "-remote", "remote", "-vm", "vm-a"}, {"fetch", "-remote", "remote", "-worker-socket", "/x"},
		{"serve", "-remote", "remote", "-state", "state"}, {"serve", "-remote", "remote", "-takeover"},
		{"serve", "-remote", "remote", "-state", "state", "-takeover", "-config", "local"},
		{"serve", "-remote", "remote", "-state", "state", "-takeover", "-worker-socket", ""},
		{"serve", "-config", "local", "-worker-socket", "/x"}, {"serve", "-config", "local", "-remote", ""},
	} {
		var out bytes.Buffer
		if err := run(args, &out); err == nil || out.Len() > 0 {
			t.Errorf("accepted %v", args)
		}
	}
}

func TestLifecycleDispatch(t *testing.T) {
	for _, command := range []string{"serve", "status"} {
		var output bytes.Buffer
		err := run([]string{command + "-v2", "-state", "absent"}, &output)
		if err == nil || !strings.Contains(err.Error(), "unknown command") || output.Len() != 0 {
			t.Errorf("deprecated command reached a loader: %s %v", command, err)
		}
	}
	// A valid remote invocation reaches the Worker API even without a
	// pre-registered inventory. The fixture has no privileged resources.
	dir := t.TempDir()
	for _, socket := range [][]string{nil, {"-worker-socket", filepath.Join(dir, "worker.sock")}} {
		args := []string{"serve", "-remote", filepath.Join(dir, "absent"), "-takeover", "-state", filepath.Join(dir, "state")}
		var output bytes.Buffer
		err := run(append(args, socket...), &output)
		if err == nil || output.Len() != 0 || !(errors.Is(err, os.ErrNotExist) || strings.Contains(err.Error(), "requires Linux") || strings.Contains(err.Error(), "requires root")) {
			t.Errorf("remote serve was not dispatched to Worker API: %v", err)
		}
	}
}
