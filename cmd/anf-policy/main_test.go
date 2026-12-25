// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"maps"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gojue/agentnetfence/internal/authority/testpki"
	"github.com/gojue/agentnetfence/internal/logging"
)

func TestPolicyCLIRejectsInvalidInput(t *testing.T) {
	const usage = "usage: anf-policy init|check|serve -config FILE"
	for _, args := range [][]string{
		nil, {"serve"}, {"serve", "-remote", "no"}, {"check", "-config", ""},
		{"unknown", "-config", "no"}, {"serve", "-config", "no", "extra"},
		{"init", "--config="}, {"check", "--config", "one", "-config", "two"},
	} {
		var out bytes.Buffer
		if err := run(t.Context(), args, &out, logging.New(io.Discard)); err == nil || err.Error() != usage || out.Len() != 0 {
			t.Errorf("bad command %q: %v", args, err)
		}
	}
	for _, action := range []string{"init", "check", "serve"} {
		var out bytes.Buffer
		if err := run(t.Context(), []string{action + "-v2", "-config", "no"}, &out, logging.New(io.Discard)); err == nil || err.Error() != usage || out.Len() != 0 {
			t.Errorf("unexpected suffixed command for %q", action)
		}
		if err := run(t.Context(), []string{action, "-config", "no"}, &out, logging.New(io.Discard)); err == nil || err.Error() == usage || out.Len() != 0 {
			t.Errorf("missing config accepted or wrong usage for %q", action)
		}
	}
}

func TestPolicyCommandHelp(t *testing.T) {
	for _, args := range [][]string{{"--help"}, {"help", "init"}, {"check", "-h"}, {"serve", "--help"}} {
		var out bytes.Buffer
		if err := run(t.Context(), args, &out, logging.New(io.Discard)); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), "anf-policy") || len(args) > 1 && !strings.Contains(out.String(), "--config") {
			t.Fatalf("missing help for %q: %s", args, out.String())
		}
	}
}

func TestPolicyCLI(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	ids, _ := testpki.Issue(t, dir, "node", "scheduler")
	write := func(file string, v any) string {
		t.Helper()
		path := filepath.Join(dir, file)
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	config := map[string]any{
		"cluster_id": "lab", "listen": l.Addr().String(), "tls": ids["server"].Files,
		"nodes":      []any{map[string]string{"node_id": "a", "fingerprint": ids["node"].Fingerprint}},
		"schedulers": []any{map[string]any{"fingerprint": ids["scheduler"].Fingerprint, "nodes": []string{"a"}, "tenants": []string{"t"}, "policies": []string{"web"}}},
		"catalog":    write("catalog.json", map[string]any{"policies": []any{}}),
		"ledger":     filepath.Join(dir, "ledger.json"), "evidence_dir": dir,
		"deny": []string{}, "internal": []string{}, "lease_seconds": 20, "skew_seconds": 1,
	}
	cfg := write("config.json", config)
	// A flat file-schedule ledger must never be adopted, reset or converted.
	t.Run("reject-file-schedule-ledger", func(t *testing.T) {
		flat := json.RawMessage(`{"generation":9,"recorded":"2025-01-01T00:00:00Z","digest":"` + strings.Repeat("a", 64) + `","leases":[]}`)
		path := write("flat.json", flat)
		bad := maps.Clone(config)
		bad["ledger"] = path
		input := write("flat-config.json", bad)
		for _, action := range []string{"check", "serve", "init"} {
			var out bytes.Buffer
			err := run(t.Context(), []string{action, "-config", input}, &out, logging.New(io.Discard))
			if err == nil || out.Len() != 0 || (action != "init" && err.Error() != "invalid v2 ownership ledger") {
				t.Fatalf("%s did not reject the incompatible ledger: %v", action, err)
			}
			if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, flat) {
				t.Fatalf("%s modified the incompatible ledger: %v", action, err)
			}
		}
	})
	// A leftover schedule field must fail validation before a ledger is
	// created, even if all current configuration fields are present.
	config["schedule"] = filepath.Join(dir, "schedule.json")
	mixed := write("mixed.json", config)
	var rejected bytes.Buffer
	if err := run(t.Context(), []string{"init", "-config", mixed}, &rejected, logging.New(io.Discard)); err == nil || rejected.Len() != 0 {
		t.Fatal("accepted mixed schedule and catalog configuration")
	}
	for _, action := range []string{"init", "check"} {
		var out bytes.Buffer
		if err := run(t.Context(), []string{action, "-config", cfg}, &out, logging.New(io.Discard)); err != nil {
			t.Fatal(err)
		}
		var reply struct {
			Generation uint64
			Operation  string
		}
		if json.Unmarshal(out.Bytes(), &reply) != nil || reply.Generation != 1 || reply.Operation != action {
			t.Fatal(out.String())
		}
	}
	var result bytes.Buffer
	if err := run(t.Context(), []string{"check", "--config=" + cfg}, &result, logging.New(io.Discard)); err != nil ||
		!strings.Contains(result.String(), `"operation":"check"`) {
		t.Fatalf("check --config: %v, %s", err, result.String())
	}
	// A bind failure must release the ledger for another start. Cancel the
	// next service immediately so the test never depends on sleeps or SIGTERM.
	args := []string{"serve", "-config", cfg}
	var out, logs bytes.Buffer
	if err := run(t.Context(), args, &out, logging.New(io.Discard)); err == nil || err.Error() != "policy listener unavailable" {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := run(ctx, args, &out, logging.New(&logs)); err != nil || out.Len() != 0 || !strings.Contains(logs.String(), "policy server ready") {
		t.Fatalf("serve: %v, %s", err, logs.String())
	}
}
