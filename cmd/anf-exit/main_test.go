// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gojue/agentnetfence/internal/cli"
)

func TestExitRequiresAuthority(t *testing.T) {
	if err := run(t.Context(), nil); err == nil {
		t.Fatal("missing config")
	}
	dir := t.TempDir()
	f := filepath.Join(dir, "authority.json")
	if err := os.WriteFile(f, []byte(`{"routes":[],"listen":"0.0.0.0:8080"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := run(t.Context(), []string{"serve", "-config", f}); err == nil {
		t.Fatal("unrecognized public address")
	}
}

func TestExitCLI(t *testing.T) {
	for _, args := range [][]string{{"--help"}, {"serve", "-h"}, {"help", "serve"}} {
		var out bytes.Buffer
		if err := cli.Execute(t.Context(), exitCommand(), args, &out); err != nil ||
			!strings.Contains(out.String(), "anf-exit") || len(args) > 1 && !strings.Contains(out.String(), "--config") {
			t.Fatalf("help for %q: %v, %s", args, err, out.String())
		}
	}
	missing := filepath.Join(t.TempDir(), "missing.json")
	for _, args := range [][]string{{"serve", "--config", missing}, {"serve", "-config", missing}} {
		if err := run(t.Context(), args); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected configuration file lookup for %q, got %v", args, err)
		}
	}
	for _, args := range [][]string{
		{"serve", "--config="}, {"serve", "--config", missing, "extra"},
		{"serve", "--config", missing, "-config", missing}, {"check", "--config", missing},
	} {
		if err := run(t.Context(), args); err == nil || errors.Is(err, os.ErrNotExist) {
			t.Fatalf("invalid syntax reached configuration lookup: %q, %v", args, err)
		}
	}
}
