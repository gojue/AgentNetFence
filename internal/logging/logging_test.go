// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package logging

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/rs/zerolog"
)

// The lab consumes JSON by key. Protect names, numeric types and timestamp
// precision without imposing any ordering on object fields.
func TestEventSchema(t *testing.T) {
	now := time.Date(2026, 12, 24, 1, 2, 3, 123456789, time.UTC)
	clock := zerolog.TimestampFunc
	zerolog.TimestampFunc = func() time.Time { return now }
	t.Cleanup(func() { zerolog.TimestampFunc = clock })
	var out bytes.Buffer
	log := New(&out)
	const generation = uint64(1<<63 + 1)
	log.SnapshotActive(generation, 2)
	log.Decision("a", "boot-a", generation, "domain_denied", 443)
	log.Decision("b", "boot-b", generation, "tcp_limit", 6379)
	log.Decision("b", "boot-b", generation, "relay", 6380)
	log.RunExpired("a", "boot-a")
	log.Error().Err(errors.New("bad configuration")).Msg("anf")

	id := json.Number("9223372036854775809")
	want := []map[string]any{
		{"level": "INFO", "msg": "snapshot active", "generation": id, "bindings": json.Number("2")},
		{"level": "INFO", "msg": "decision", "vm": "a", "run": "boot-a", "installed": id,
			"event": "domain_denied", "port": json.Number("443"), "action": "deny", "reason_code": "DOMAIN_NOT_ALLOWED", "stage": "http_host"},
		{"level": "INFO", "msg": "decision", "vm": "b", "run": "boot-b", "installed": id,
			"event": "tcp_limit", "port": json.Number("6379"), "action": "deny", "reason_code": "QUOTA_EXCEEDED", "stage": "budget"},
		{"level": "INFO", "msg": "decision", "vm": "b", "run": "boot-b", "installed": id,
			"event": "relay", "port": json.Number("6380"), "action": "allow", "reason_code": "TCP_ALLOWED", "stage": "route"},
		{"level": "WARN", "msg": "run expired", "vm": "a", "run": "boot-a",
			"action": "revoke", "reason_code": "POLICY_EXPIRED", "stage": "lease"},
		{"level": "ERROR", "msg": "anf", "error": "bad configuration"},
	}
	decoder := json.NewDecoder(&out)
	decoder.UseNumber()
	for _, expected := range want {
		expected["time"] = now.Format(time.RFC3339Nano)
		var row map[string]any
		if err := decoder.Decode(&row); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(row, expected) {
			t.Errorf("got %v, want %v", row, expected)
		}
	}
	if decoder.More() {
		t.Fatal("unexpected extra event")
	}
}

func TestConcurrentDecisionsStayOnSeparateLines(t *testing.T) {
	var out bytes.Buffer
	log := New(&out)
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Go(func() {
			log.Decision("a", "run", uint64(i+1), "relay", 6379)
		})
	}
	wg.Wait()
	lines := bytes.Split(out.Bytes(), []byte("\n"))
	if len(lines) != 17 || len(lines[16]) != 0 {
		t.Fatalf("expected 16 newline-terminated records, got %q", out.String())
	}
	for _, line := range lines[:16] {
		if !json.Valid(line) {
			t.Errorf("torn decision event %q", line)
		}
	}
}
