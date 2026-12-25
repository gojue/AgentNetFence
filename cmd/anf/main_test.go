// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gojue/agentnetfence/internal/node"
)

func TestOfflineDecisions(t *testing.T) {
	const cfg = "../../examples/slots.json"
	for _, x := range []struct{ vm, dst, name, ip, want string }{
		{"vm-a", "10.60.1.10:6379", "", "", "allow_tcp"},
		{"vm-b", "10.60.1.10:6379", "", "", "deny"},
		{"vm-a", "10.60.2.1:443", "other.example.test", "", "allow_tcp"},
		{"vm-a", "93.184.216.34:443", "", "", "await_domain"},
		{"vm-a", "93.184.216.34:443", "github.com", "93.184.216.35", "allow_domain"},
		{"vm-b", "93.184.216.34:443", "github.com", "93.184.216.35", "deny"},
		{"vm-c", "93.184.216.34:443", "github.com", "93.184.216.35", "deny"},
		{"vm-a", "93.184.216.34:443", "github.com", "10.0.0.1", "deny"},
		{"vm-a", "93.184.216.34:443", "example.test", "93.184.216.34", "deny"},
		{"vm-a", "10.60.1.2:443", "docs.example.test", "10.60.2.10", "allow_domain"},
		{"vm-b", "10.60.1.2:443", "fetch.example.test", "10.60.2.10", "allow_domain"},
		{"vm-a", "10.250.1.1:53", "", "", "inspect_query"},
		{"vm-a", "10.200.1.1:443", "github.com", "93.184.216.35", "deny"},
	} {
		var buf bytes.Buffer
		if err := run([]string{"decide", "-config", cfg, "-vm", x.vm, "-dst", x.dst, "-domain", x.name, "-answers", x.ip}, &buf); err != nil {
			t.Fatal(err)
		}
		var result struct{ Decision string }
		if err := json.Unmarshal(buf.Bytes(), &result); err != nil || result.Decision != x.want {
			t.Errorf("%+v: %s", x, buf.String())
		}
	}
}

func TestGenerateOnly(t *testing.T) {
	const cfg = "../../examples/slots.json"
	var buf bytes.Buffer
	if err := run([]string{"rules", "-config", cfg, "-vm", "vm-a"}, &buf); err != nil || !strings.Contains(buf.String(), "ip protocol tcp tproxy ip to :15001") {
		t.Fatal("rules", err)
	}
	buf.Reset()
	if err := run([]string{"check", "-config", cfg}, &buf); err != nil || !strings.Contains(buf.String(), `"bindings":3`) {
		t.Fatal("check", err)
	}
	if err := run([]string{"decide", "-config", cfg, "-vm", "unknown", "-dst", "1.1.1.1:80"}, &buf); err == nil {
		t.Fatal("unknown VM")
	}
}

func TestPreviewInvalidInput(t *testing.T) {
	const cfg = "../../examples/templates.json"
	write := func(body string) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), "input.json")
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	empty := write(`{"generation":1,"bindings":[]}`)
	invalid := write(`{"domains":[{"name":"malformed","addresses":[]}]}`)
	for _, args := range [][]string{
		{"preview", "-config", empty, "-hints", invalid},
		{"preview", "-config", cfg, "-hints", write(`{"relays":[],"relays":[]}`)},
		{"preview", "-config", cfg, "-hints", write(`{"rules":{}}`)},
		{"preview", "-config", cfg, "-vm", "missing"},
		{"preview", "-config", cfg, "-domain", "api.example"},
		{"preview", "-remote", "unused"},
		{"check", "-config", cfg, "-hints", invalid},
		{"preview", "-config", cfg, "-takeover"},
	} {
		var out bytes.Buffer
		if err := run(args, &out); err == nil || out.Len() != 0 {
			t.Errorf("unexpected preview output %q: %s", args, out.String())
		}
	}
}

func TestAuditFlagBoundaries(t *testing.T) {
	for _, args := range [][]string{{"check", "-audit-domain", "plain"}, {"serve", "-audit-domain", "raw"}, {"fetch", "-audit-domain", "sha256"}} {
		var out bytes.Buffer
		if err := run(args, &out); err == nil || !strings.Contains(err.Error(), "audit-domain") || out.Len() != 0 {
			t.Fatal(err)
		}
	}
}

func TestStatusFormats(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "state")
	var output bytes.Buffer
	read := func() error {
		output.Reset()
		return run([]string{"status", "-state", path}, &output)
	}
	manager := node.New()
	defer manager.Close()
	if err := manager.OpenCheckpoint(path); err != nil {
		t.Fatal(err)
	}
	if err := read(); err != nil || !strings.Contains(output.String(), `"phase":"new"`) || strings.Contains(output.String(), "retired") {
		t.Fatal("local status exposes internal fields or fails", err, output.String())
	}
	if err := manager.ReleaseCheckpoint(); err != nil {
		t.Fatal(err)
	}
	// Report only the public Worker summary, never raw launch records.
	worker := fmt.Sprintf(`{"kind":"anf-v2","node":"node-a","generation":15,"entries":[],"pending":[],"observed":%q,"audit_lost":1}`, time.Now().UTC().Format(time.RFC3339Nano))
	write := func(record string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(record), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(worker)
	var summary map[string]any
	if err := read(); err != nil || json.Unmarshal(output.Bytes(), &summary) != nil || summary["node"] != "node-a" || summary["generation"] != float64(15) || summary["audit_lost"] != float64(1) || summary["pending"] != float64(0) || len(summary) != 7 {
		t.Fatal("invalid Worker summary", err, output.String())
	}
	for _, bad := range []string{
		strings.Replace(worker, "anf-v2", "unknown", 1),
		strings.Replace(worker, "node-a", "../bad", 1),
		strings.Replace(worker, `"entries":[]`, `"runs":[]`, 1),
		strings.Replace(worker, `"kind":"anf-v2"`, `"kind":"other","kind":"anf-v2"`, 1),
		strings.Replace(worker, `"pending":[]`, `"pending":[],"secret":"sensitive"`, 1),
	} {
		write(bad)
		if err := read(); err == nil || output.Len() != 0 {
			t.Fatal("invalid or mixed checkpoint accepted", err, output.String())
		}
	}
	write(worker)
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if err := read(); err == nil || output.Len() != 0 {
		t.Fatal("public journal accepted")
	}
}
