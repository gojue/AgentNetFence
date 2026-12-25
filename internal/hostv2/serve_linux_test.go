// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package hostv2

import (
	"context"
	"encoding/json"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gojue/agentnetfence/internal/logging"
	"github.com/gojue/agentnetfence/internal/node"
	"github.com/gojue/agentnetfence/internal/source"
)

// No network setup or privileges are required here. Exercise the handler's
// identity checks and journal barriers independently of the real UTM run.
func TestV2WorkerBoundary(t *testing.T) {
	ctx, stop := context.WithCancelCause(t.Context())
	defer stop(nil)
	f, j, err := openJournal(filepath.Join(privateJournalDir(t), "local.state"), "local")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	a := &agent{root: ctx, stop: stop, file: f, j: j, log: logging.New(io.Discard), wake: make(chan struct{}, 1)}
	x := launchFixture()
	p := x.Placement
	p.Operation = "pause"
	payload, _ := json.Marshal(p)
	const route = "/v2/runs/run-a/isolate"
	test := func(trusted bool, path, body string, code int) {
		req := httptest.NewRequest("POST", path, strings.NewReader(body))
		if trusted {
			req = req.WithContext(context.WithValue(req.Context(), peer{}, true))
		}
		w := httptest.NewRecorder()
		a.ServeHTTP(w, req)
		if w.Code != code {
			t.Errorf("%s got %d, expected %d", path, w.Code, code)
		}
	}
	test(false, route, string(payload), 403)
	test(true, route+"?node_id=other", string(payload), 400)
	test(true, route, strings.Replace(string(payload), "{", `{"privileged":true,`, 1), 400)
	test(true, route, strings.Replace(string(payload), "{", `{"operation_id":"pause",`, 1), 400)
	test(true, route, string(payload), 404)
	// Previous boot and isolated kernel is represented by an already-stopped
	// launch. No current pid, open socket or namespace is acquired by this test.
	row := &record{Attach: x, Run: "run-a", State: "failed"}
	j.Entries = append(j.Entries, row)
	test(true, route, strings.Replace(string(payload), `"placement_epoch":1`, `"placement_epoch":2`, 1), 409)
	test(true, route, string(payload), 204)
	if row.State != "isolated" || len(j.Pending) != 1 {
		t.Fatal("isolation missing")
	}
	test(true, route, strings.Replace(string(payload), `"operation_id":"pause"`, `"operation_id":"late"`, 1), 409)
	if row.Stop != "pause" || len(j.Pending) != 1 {
		t.Fatal("late isolate replaced original stop")
	}
	// Local isolation blocks a delayed controller reply and concurrent retries.
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() { test(true, route, string(payload), 204) })
	}
	wg.Wait()
	if len(j.Pending) != 1 {
		t.Fatal("duplicate isolation")
	}
	snap := source.Current{Node: "local", Generation: 12, Bindings: []source.Assignment{{Placement: x.Placement, Run: "run-a", State: "active"}}}
	if err = a.reconcile(snap); err != nil || row.State != "isolated" {
		t.Fatal("reinstalled isolated run", err)
	}
	if err = a.reconcile(snap); err == nil {
		t.Fatal("accepted repeated generation")
	}
	snap.Generation--
	if err = a.reconcile(snap); err == nil {
		t.Fatal("accepted lower generation")
	}
	test(true, "/v2/runs/run-a/detach", string(payload), 204)
	if row.State != "detached" || len(j.Pending) != 2 {
		t.Fatal("lost detach")
	}
	test(true, "/v2/runs/run-a/detach", string(payload), 204)
	if len(j.Pending) != 2 {
		t.Fatal("duplicate detach")
	}
}

func TestV2LiveOwnerBlocksDetach(t *testing.T) {
	// Use the test process only as an exit witness, never a managed slot.
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		t.Fatal(err)
	}
	stat, err := os.ReadFile("/proc/self/stat")
	if err != nil {
		t.Fatal(err)
	}
	values := strings.Fields(string(stat[strings.LastIndexByte(string(stat), ')')+1:]))
	x := launchFixture()
	x.PID = os.Getpid()
	x.Boot = strings.TrimSpace(string(boot))
	if err = json.Unmarshal([]byte(values[19]), &x.Ticks); err != nil {
		t.Fatal(err)
	}
	a := agent{}
	if a.detach(&record{Attach: x, Run: "run-a", Stop: "pause", State: "isolated"}, "pause") != "INVALID_TRANSITION" {
		t.Fatal("accepted release while original process still live")
	}
}

func TestV2DisconnectRecovery(t *testing.T) {
	ctx, stop := context.WithCancelCause(t.Context())
	defer stop(nil)
	path := filepath.Join(privateJournalDir(t), "local.state")
	f, j, err := openJournal(path, "local")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	a := &agent{root: ctx, stop: stop, file: f, j: j, log: logging.New(io.Discard), guards: map[string]*guard{}}
	j.Generation = 11
	const count = 3
	for i, run := range []string{"strict", "prod", "normal"} {
		x := launchFixture()
		x.Sandbox = run
		x.Slot.NetNS = run
		x.PID += i
		if i == 0 {
			x.OnlineOnly = true
		}
		if i == 1 {
			x.Environment = "prod"
		}
		r := &record{Attach: x, Run: run, State: "active", Generation: 11, Version: 1, Policy: "web", Lease: time.Now().Add(20 * time.Second)}
		j.Entries = append(j.Entries, r)
		j.enqueue(r, "applied", "")
		a.guards[run] = &guard{manager: node.New()}
	}
	end := j.lookup("normal").Lease
	for range 2 {
		if err := a.disconnect(); err != nil {
			t.Fatal(err)
		}
	}
	var saved journal
	if err = f.Read(&saved); err != nil || saved.validate("local") != nil {
		t.Fatal("bad persisted outage journal", err)
	}
	if len(saved.Pending) != count || saved.Pending[0].Run != "normal" || saved.Pending[0].Event != "applied" || saved.lookup("normal").State != "active" || !saved.lookup("normal").Lease.Equal(end) {
		t.Fatal("neighbor lease or pending receipt changed")
	}
	for _, ack := range saved.Pending[1:] {
		if ack.Event != "failed" || ack.Reason != "MANAGEMENT_UNAVAILABLE" || saved.lookup(ack.Run).State != "failed" {
			t.Fatal("retained stale activation or failed to record outage")
		}
	}
	// Once the ordinary grant reaches its original deadline it also
	// becomes terminal. A delayed active snapshot cannot re-open any run.
	a.j = &saved
	saved.lookup("normal").Lease = time.Now().UTC()
	if err = a.disconnect(); err != nil || len(saved.Pending) != count ||
		saved.Pending[count-1].Run != "normal" || saved.Pending[count-1].Reason != "LEASE_EXPIRED" {
		t.Fatal("expired neighbor survived outage", err)
	}
	snap := source.Current{Node: "local", Generation: 12}
	for _, r := range saved.Entries {
		snap.Bindings = append(snap.Bindings, source.Assignment{Placement: r.Attach.Placement, Run: r.Run, State: "active"})
	}
	if err := a.reconcile(snap); err != nil {
		t.Fatal(err)
	}
	for _, r := range saved.Entries {
		if r.State != "failed" || saved.admit(r.Attach, r.Run) != "INVALID_TRANSITION" {
			t.Fatal("reconnection restored a failed run")
		}
	}
}
