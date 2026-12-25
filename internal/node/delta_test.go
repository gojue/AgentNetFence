// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package node

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gojue/agentnetfence/internal/resolver"
)

func TestDeltaPublication(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "snapshot.json")
	c := testConfig()
	c.Node = "test"
	c.Bindings[0].ExpiresAt = time.Now().UTC().Add(time.Minute)
	c.HTTP2 = true
	c.Resolvers = &resolver.Config{Internal: []string{"10.60.0.3:53"}}
	initial, err := c.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, initial, 0600); err != nil {
		t.Fatal(err)
	}
	makeOp := func(base int, operation string) string {
		return fmt.Sprintf(`{"node":"test","base_generation":%d,"generation":%d,"vm":"a","run":"run-1",%s}`, base, base+1, operation)
	}
	write := func(base int, operation string) {
		t.Helper()
		gen, err := PublishDelta(path, strings.NewReader(makeOp(base, operation)))
		if err != nil || gen != uint64(base+1) {
			t.Fatal(gen, err)
		}
	}
	reject := func(input string) {
		t.Helper()
		prev, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := PublishDelta(path, strings.NewReader(input)); err == nil {
			t.Fatalf("accepted %s", input)
		}
		got, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(got, prev) {
			t.Fatal("failed update visible")
		}
	}
	for _, op := range []string{
		`"op":"renew"`, `"op":"renew","expires_at":"2000-01-01T00:00:00Z"`,
		`"op":"replace"`, `"op":"replace","rules":null`, `"op":"replace","rules":{"tcp":[{"port":0,"cidr":"10.0.0.1"}]}`,
		`"op":"resume","rules":{}`, `"op":"pause","rules":{}`, `"op":"pause","vm":"a"`,
		`"op":"delete","tenant":"new"`, `"op":"restart"`,
	} {
		reject(makeOp(2, op))
	}
	reject(makeOp(1, `"op":"delete"`))
	reject(strings.Replace(makeOp(2, `"op":"pause"`), "run-1", "run-2", 1))
	reject(strings.Replace(makeOp(2, `"op":"pause"`), "test", "other", 1))
	write(2, `"op":"replace","rules":{"tcp":[{"cidr":"10.2.3.4","port":6380}]}`)
	write(3, `"op":"renew","expires_at":"`+time.Now().Add(time.Hour).UTC().Format(time.RFC3339)+`"`)
	write(4, `"op":"pause"`)
	reject(makeOp(5, `"op":"replace","rules":{}`))
	write(5, `"op":"resume","rules":{}`)
	snapshot, err := Load(path)
	if err != nil || !snapshot.Bindings[0].Enabled() || len(snapshot.Bindings[0].Rules.TCP) != 0 || !snapshot.HTTP2 ||
		!reflect.DeepEqual(c.Resolvers, snapshot.Resolvers) || !reflect.DeepEqual(snapshot.Bindings[1], c.Bindings[1]) {
		t.Fatal(snapshot, err)
	}

	var wg sync.WaitGroup
	wins := make(chan bool, 12)
	for range cap(wins) {
		wg.Go(func() {
			_, err := PublishDelta(path, strings.NewReader(makeOp(6, `"op":"delete"`)))
			if err == nil {
				wins <- true
			}
		})
	}
	wg.Wait()
	snapshot, err = Load(path)
	if err != nil || len(wins) != 1 || snapshot.Generation != 7 || len(snapshot.Bindings) != 1 || snapshot.Bindings[0].VM != "b" {
		t.Fatal("lost update", len(wins), snapshot, err)
	}
	reject(makeOp(7, `"op":"resume","rules":{}`))
}

func TestResolverBinding(t *testing.T) {
	cfg := environmentConfig()
	cfg.Bindings[0].Rules.TCP = nil
	cfg.Bindings[0].Rules.Domains = []string{"DB.EXAMPLE"}
	if cfg.Validate() == nil {
		t.Fatal("internal name assigned public DNS")
	}
	cfg = testConfig()
	m := testManager(t)
	cfg.Resolvers = &resolver.Config{Public: []string{"192.0.2.1:53"}}
	apply(t, m, cfg)
	old := m.active["a"]
	cfg.Generation++
	cfg.Resolvers.Public[0] = "192.0.2.2:53"
	apply(t, m, cfg)
	if !expired(old) || m.active["a"].gateway.Resolver == nil {
		t.Fatal("kept old DNS authority")
	}
	cfg.Generation++
	cfg.Resolvers = nil
	if m.Apply(t.Context(), cfg, nil) == nil || m.Active() != 0 {
		t.Fatal("downgraded to host DNS")
	}
}

func TestDeltaManagedPause(t *testing.T) {
	c := managedServiceConfig(t)
	if err := c.bindServices(); err != nil {
		t.Fatal(err)
	}
	b := c.Bindings[0]
	op := delta{VM: b.VM, Run: b.Run, Base: c.Generation, Generation: c.Generation + 1, Op: "pause"}
	paused, err := op.apply(c, time.Now())
	if err != nil || paused.Bindings[0].Enabled() || len(paused.Bindings[0].CredentialRefs) > 0 {
		t.Fatal("pause", err)
	}
	op.Base++
	op.Generation++
	op.Op, op.Rules = "resume", &b.Rules
	if _, err := op.apply(paused, time.Now()); err == nil {
		t.Fatal("resumed without required service")
	}
	op.Refs = b.CredentialRefs
	next, err := op.apply(paused, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	raw, err := next.Encode()
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := parse(raw)
	if err != nil || loaded.Bindings[0].RequiredCheck() != "service_check" {
		t.Fatal("lost credential check", err)
	}
}
