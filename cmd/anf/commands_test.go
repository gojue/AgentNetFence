// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
)

func TestCommandHelp(t *testing.T) {
	help := func(args ...string) string {
		t.Helper()
		var out bytes.Buffer
		if err := run(args, &out); err != nil || !strings.Contains(out.String(), "Usage:") {
			t.Fatalf("help for %q: %v %s", args, err, out.String())
		}
		if !strings.HasPrefix(out.String(), "AgentNetFence - Network Firewall and Credential Protection for Agent Sandboxes\n") {
			t.Fatalf("missing AgentNetFence description for %q: %s", args, out.String())
		}
		return out.String()
	}
	root := help("--help")
	if root != help("-h") || root != help("help") {
		t.Fatal("inconsistent root help")
	}
	for name, flags := range map[string][]string{
		"check": {"config"}, "rules": {"vm", "config"}, "preview": {"vm", "hints", "config"},
		"decide": {"vm", "dst", "domain", "method", "path", "answers", "config"},
		"serve":  {"config", "state", "remote", "worker-socket", "inventory", "takeover", "audit-domain"},
		"status": {"state"}, "fetch": {"remote"}, "update": {"config", "delta"},
		"diff": {"config", "candidate", "hints", "observations"}, "trial": {"config", "candidate", "observations"},
		"batch": {"config", "candidate", "vms", "out"},
	} {
		text := help(name, "--help")
		if !strings.Contains(root, "  "+name+" ") || text != help("help", name) || text != help(name, "-h") {
			t.Errorf("inconsistent help for %s", name)
		}
		for _, flag := range flags {
			if !strings.Contains(text, "--"+flag+" ") {
				t.Errorf("%s missing --%s", name, flag)
			}
		}
		if name != "serve" && strings.Contains(text, "--takeover") {
			t.Errorf("service flags leaked into %s", name)
		}
	}
}

func TestCommandFlags(t *testing.T) {
	const cfg = "../../examples/slots.json"
	var original string
	for _, args := range [][]string{
		{"check", "--config", cfg}, {"check", "--config=" + cfg}, {"check", "-config", cfg}, {"check", "-config=" + cfg},
	} {
		var out bytes.Buffer
		before := slices.Clone(args)
		if err := run(args, &out); err != nil || !json.Valid(out.Bytes()) || !slices.Equal(args, before) {
			t.Fatalf("bad flag parsing: %v %v", args, err)
		}
		if original != "" && original != out.String() {
			t.Fatal("inconsistent policy result")
		}
		original = out.String()
	}
	const private = "synthetic-private-argument"
	for _, args := range [][]string{
		nil, {"help", private}, {"-config", cfg, "check"}, {"--help", "update"},
		{"check", "--config", cfg, "-config=" + cfg}, {"check", "--config", cfg, "--", private},
		{"check", "--config", cfg, "--" + private}, {"check", "--config", cfg, "--takeover=false"},
		{"serve", "--remote=", "-config", cfg, "--takeover=false"},
		{"serve", "--config", cfg, "--takeover=" + private},
		{"serve", "--remote", private, "--state", private, "--takeover=false"},
		{"decide", "--config", private, "--vm", "a", "--dst", "1.1.1.1:443", "--method", "POST"},
		{"update", "--config", private}, {"batch", "--config", private, "--candidate", private},
	} {
		var out bytes.Buffer
		if err := run(args, &out); err == nil || out.Len() != 0 || strings.Contains(err.Error(), private) || errors.Is(err, os.ErrNotExist) {
			t.Errorf("unsafe command %v: %v %q", args, err, out.String())
		}
	}
	// A dash-prefixed value is data, even if it spells another valid flag.
	var out bytes.Buffer
	var pathErr *os.PathError
	err := run([]string{"check", "-config", "-config"}, &out)
	if !errors.As(err, &pathErr) || pathErr.Path != "-config" {
		t.Fatalf("rewrote a flag value: %v", err)
	}
}
