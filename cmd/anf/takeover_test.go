// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gojue/agentnetfence/internal/node"
	"github.com/gojue/agentnetfence/internal/source"
)

func TestTakeoverAdmission(t *testing.T) {
	for _, args := range [][]string{
		{"serve", "-config", "x", "-takeover"},
		{"serve", "-config", "x", "-inventory", "i"},
		{"fetch", "-remote", "x", "-takeover"},
		{"serve", "-remote", "x", "-inventory", "i", "-takeover"},
		{"rules", "-config", "x", "-takeover"},
	} {
		if err := run(args, io.Discard); err == nil || errors.Is(err, os.ErrNotExist) {
			t.Fatal("unsafe combination reached loader", args, err)
		}
	}
	dir := t.TempDir()
	manifest, config := filepath.Join(dir, "inventory"), filepath.Join(dir, "policy")
	const slot = `{"netns":"slot","tap":"tap0","guest_ip":"10.0.0.2","guest_mac":"02:00:00:00:01:02","listen_port":15001}`
	write := func(path, data string) {
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(manifest, `{"node":"n","instances":[{"vm":"a","run":"r","runtime":"test","pid":1,"boot_id":"11111111-2222-4333-8444-555555555555","start_ticks":10,"slot":`+slot+`}]}`)
	inv, err := source.OpenInventory(manifest)
	if err != nil {
		t.Fatal(err)
	}
	write(config, `{"generation":1,"bindings":[{"vm":"a","run":"r","slot":`+slot+`}]}`)
	cfg, err := node.Load(config)
	if err != nil || inv.CheckBindings(cfg) != nil {
		t.Fatal("valid join failed", err)
	}
	cfg.Bindings[0].Slot.Port++
	if inv.CheckBindings(cfg) == nil {
		t.Error("reload could change slot")
	}
	write(config, `{"generation":1,"bindings":[{"vm":"a","run":"old","slot":`+slot+`}]}`)
	if err := run([]string{"serve", "-config", config, "-inventory", manifest, "-takeover"}, io.Discard); err == nil || !strings.Contains(err.Error(), "launch manifest") {
		t.Fatal("stale assignment not rejected before setup", err)
	}
}

func TestDriftStopsServing(t *testing.T) {
	ctx, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	child, stop := context.WithCancel(ctx)
	defer stop()
	drift := errors.New("unexpected routing")
	go monitor(ctx, func(context.Context) error { return drift }, cancel, time.Millisecond)
	select {
	case <-child.Done():
		if !errors.Is(context.Cause(child), drift) {
			t.Error("lost drift event")
		}
	case <-time.After(time.Second):
		t.Fatal("drift did not stop worker")
	}
}
