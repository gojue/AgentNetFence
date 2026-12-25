// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gojue/agentnetfence/internal/authority/testpki"
	"github.com/gojue/agentnetfence/internal/logging"
)

func TestIngressRequiresConfiguration(t *testing.T) {
	for _, args := range [][]string{nil, {"serve"}, {"serve", "-config", ""}, {"check", "-config", "missing"}, {"init", "-config", "missing"}, {"wrong", "-config", "missing"}} {
		var out bytes.Buffer
		if err := run(t.Context(), args, &out, logging.New(io.Discard)); err == nil || out.Len() != 0 {
			t.Fatalf("accepted %v", args)
		}
	}
}

func TestIngressCLI(t *testing.T) {
	dir := t.TempDir()
	ids, _ := testpki.Issue(t, dir)
	cfg := filepath.Join(dir, "routes.json")
	data, err := json.Marshal(map[string]any{
		"generation": 1, "listen": "127.0.0.1:9443", "tls": ids["server"].Files,
		"ledger": filepath.Join(dir, "ledger.json"), "management_ports": []int{},
		"visitors": []any{}, "services": []any{}, "routes": []any{},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg, data, 0600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"-h"}, {"init", "--config", cfg, "--help"}, {"help", "check"}, {"serve", "--help"}} {
		var out bytes.Buffer
		if err := run(t.Context(), args, &out, logging.New(io.Discard)); err != nil ||
			!strings.Contains(out.String(), "anf-ingress") || len(args) > 1 && !strings.Contains(out.String(), "--config") {
			t.Fatalf("help for %q: %v, %s", args, err, out.String())
		}
	}
	// Neither help nor invalid syntax may have initialized the ledger.
	for _, args := range [][]string{
		{"init", "-config", cfg, "--config", cfg}, {"init", "--config", cfg, "extra"},
		{"--config", cfg, "init", "--config", cfg},
	} {
		var out bytes.Buffer
		if err := run(t.Context(), args, &out, logging.New(io.Discard)); err == nil || out.Len() != 0 {
			t.Fatalf("accepted %q", args)
		}
	}
	for _, args := range [][]string{{"init", "--config", cfg}, {"check", "-config", cfg}} {
		var out bytes.Buffer
		if err := run(t.Context(), args, &out, logging.New(io.Discard)); err != nil {
			t.Fatal(err)
		}
		var reply struct {
			Operation string
			Valid     bool
		}
		if json.Unmarshal(out.Bytes(), &reply) != nil || !reply.Valid || reply.Operation != args[0] {
			t.Fatalf("bad response to %q: %s", args, out.String())
		}
	}
}
