// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gojue/agentnetfence/internal/node"
	"github.com/gojue/agentnetfence/internal/policy"
)

func TestRolloutCLI(t *testing.T) {
	const current = "../../examples/slots.json"
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	write := func(name string, data []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	next, err := node.Load(current)
	if err != nil {
		t.Fatal(err)
	}
	next.Generation = 3
	next.Bindings[0].Rules.TCP = next.Bindings[0].Rules.TCP[1:]
	next.Bindings[2].Rules.TCP = []policy.TCPRule{{CIDR: "10.60.1.10", Port: 6379}}
	data, err := next.Encode()
	if err != nil {
		t.Fatal(err)
	}
	candidate := write("candidate.json", data)
	const events = `{"generation":1,"events":[{"vm":"vm-a","run":"run-101","connection_id":7,"original":"10.60.1.10:6379","actual":"allow","open":true}]}`
	observed := write("observed.json", []byte(events))
	outfile := filepath.Join(dir, "intermediate.json")
	execute := func(command string, wantSuccess bool, flags ...string) string {
		t.Helper()
		var out bytes.Buffer
		args := append([]string{command, "-config", current, "-candidate", candidate}, flags...)
		err := run(args, &out)
		if wantSuccess {
			if err != nil || !json.Valid(out.Bytes()) {
				t.Fatal(command, out.String(), err)
			}
		} else if err == nil || out.Len() != 0 || strings.Contains(err.Error(), "secret") {
			t.Fatal("unsafe response", command, out.String(), err)
		}
		return out.String()
	}
	trial := execute("trial", true, "-observations", observed)
	if !strings.Contains(trial, `"would_close":true`) || !strings.Contains(trial, `"classification":"would_deny"`) ||
		strings.Contains(trial, "10.60.") {
		t.Fatal(trial)
	}
	report := execute("diff", true, "-observations", observed, "-hints", "../../examples/hints.json")
	if !strings.Contains(report, `"trial":`) || !strings.Contains(report, `"first_batch":true`) ||
		!strings.Contains(report, `"removed":[{"kind":"tcp"`) || !strings.Contains(report, `"added":[{"kind":"tcp"`) {
		t.Fatal(report)
	}
	execute("batch", false, "-vms", "vm-c", "-out", outfile)
	if _, err := os.Stat(outfile); !os.IsNotExist(err) {
		t.Fatal("rejected wave wrote a file")
	}
	summary := execute("batch", true, "-vms", "vm-a", "-out", outfile)
	if !strings.Contains(summary, `"pending":["vm-c"]`) || strings.Contains(summary, "bindings") {
		t.Fatal(summary)
	}
	if fi, err := os.Stat(outfile); err != nil || fi.Mode().Perm() != 0600 {
		t.Fatal("unsafe snapshot permissions", err)
	}
	wave, err := node.Load(outfile)
	if err != nil || wave.Generation != 2 || len(wave.Bindings) != 3 {
		t.Fatal(wave, err)
	}
	execute("batch", false, "-vms", "vm-a,vm-c", "-out", outfile)
	if wave, err := node.Load(outfile); err != nil || wave.Generation != 2 {
		t.Fatal("overwrote existing file", err)
	}
	execute("trial", false)
	execute("trial", false, "-observations", observed, "-out", outfile)
	execute("batch", false, "-out", outfile)
	execute("diff", false, "-observations", write("duplicate.json", []byte(`{"generation":1,"generation":1,"events":[]}`)))
	execute("trial", false, "-observations", write("forged.json", []byte(strings.Replace(events, `"open"`, `"secret":"secret","open"`, 1))))
}
