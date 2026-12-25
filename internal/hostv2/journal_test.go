// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package hostv2

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gojue/agentnetfence/internal/ingress"
	"github.com/gojue/agentnetfence/internal/source"
	"github.com/gojue/agentnetfence/internal/strictjson"
)

func privateJournalDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func launchFixture() attach {
	return attach{Placement: source.Placement{Tenant: "lab", Sandbox: "one", Operation: "create", Epoch: 1},
		Runtime: "firecracker", Boot: "9562cb1d-902f-412b-a3c5-5368326ef9b7", PID: 31, Ticks: 22,
		Slot: ingress.Slot{NetNS: "slot-a", TAP: "tap0", GuestIP: "10.0.0.2", GuestMAC: "02:00:00:00:01:02", Port: 15001}}
}

func TestV2JournalReplay(t *testing.T) {
	path := filepath.Join(privateJournalDir(t), "agent.state")
	f, j, err := openJournal(path, "local")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = openJournal(path, "local"); err == nil {
		t.Fatal("two writers")
	}
	x := launchFixture()
	if code := j.admit(x, "run-a"); code != "" {
		t.Fatal(code)
	}
	row := &record{Attach: x, Run: "run-a", State: "preparing"}
	j.Entries = append(j.Entries, row)
	if j.admit(x, "run-a") != "RETRY" {
		t.Fatal("not idempotent")
	}
	changed := x
	changed.PID++
	if j.admit(changed, "run-a") != "IDEMPOTENCY_CONFLICT" {
		t.Fatal("replaced process in place")
	}
	changed = x
	changed.Epoch++
	if j.admit(changed, "run-b") != "INVALID_TRANSITION" {
		t.Fatal("parallel replacement")
	}
	row.State, row.Stop = "isolated", "pause"
	j.enqueue(row, "isolated", "")
	row.State = "detached"
	j.enqueue(row, "detached", "")
	j.Generation = 41
	if err = f.Write(j); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if _, _, err = openJournal(path, "different"); err == nil {
		t.Fatal("foreign node journal accepted")
	}
	reopened, next, err := openJournal(path, "local")
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if next.Generation != 41 || len(next.Pending) != 2 || next.Pending[0].ID != j.Pending[0].ID || next.Pending[1].ID != j.Pending[1].ID || next.Pending[0].Operation != "pause" || !next.Pending[0].Closed || !next.Pending[0].Withdrawn || *next.Pending[0].Flows != 0 {
		t.Fatal("lost receipt, isolation or generation")
	}
	if next.admit(x, "run-a") != "INVALID_TRANSITION" || next.admit(x, "run-b") != "STALE_EPOCH" || next.admit(changed, "run-b") != "" {
		t.Fatal("reused old run or epoch")
	}
	out, err := Status(path)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(out)
	if !strings.Contains(string(raw), `"runs":[]`) || strings.Contains(string(raw), x.Boot) || strings.Contains(string(raw), "receipt_id") {
		t.Fatal("sensitive or detached state exposed", string(raw))
	}
	next.Observed = time.Now().Add(time.Hour)
	if next.validate("local") == nil {
		t.Fatal("future checkpoint accepted")
	}
}

func TestV2LocalIdentity(t *testing.T) {
	for _, change := range []func(*attach){
		func(x *attach) { x.Sandbox = "../bad" }, func(x *attach) { x.Epoch = 0 }, func(x *attach) { x.Operation = "" },
		func(x *attach) { x.PID = 1 }, func(x *attach) { x.Ticks = 0 }, func(x *attach) { x.Runtime = "other" },
		func(x *attach) { x.Boot = "foreign" }, func(x *attach) { x.Slot.GuestMAC = "02-00-00-00-01-02" }, func(x *attach) { x.Slot.NetNS = "../slot" },
	} {
		x := launchFixture()
		change(&x)
		if x.valid("run-a") {
			t.Fatal("malformed launch accepted")
		}
	}
}

func TestV2RejectedReleaseSurvivesRestart(t *testing.T) {
	path := filepath.Join(privateJournalDir(t), "agent.state")
	f, j, err := openJournal(path, "local")
	if err != nil {
		t.Fatal(err)
	}
	r := &record{Attach: launchFixture(), Run: "run-a", State: "detached", Stop: "pause"}
	j.Entries = append(j.Entries, r)
	j.enqueue(r, "isolated", "")
	j.enqueue(r, "detached", "")
	first, last := j.Pending[0], j.Pending[1]
	j.settle(first, 403)
	if len(j.Pending) != 1 || j.Pending[0].ID != last.ID {
		t.Fatal("rejection blocked next receipt")
	}
	j.settle(last, 409)
	if err = f.Write(j); err != nil {
		t.Fatal(err)
	}
	f.Close()
	f, restored, err := openJournal(path, "local")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if len(restored.Pending) != 0 || len(restored.Rejected) != 2 || restored.Rejected[0].Receipt.ID != first.ID ||
		restored.Rejected[1].Receipt.ID != last.ID || restored.Rejected[0].Status != 403 || restored.Rejected[1].Status != 409 ||
		restored.Rejected[0].Receipt.Flows == nil || *restored.Rejected[0].Receipt.Flows != 0 {
		t.Fatal("incomplete rejected receipts")
	}
	status, err := Status(path)
	if err != nil || status.(map[string]any)["rejected"] != 2 {
		t.Fatal("missing rejected count", err)
	}
}

func TestV2WorkerOptions(t *testing.T) {
	x := launchFixture()
	raw, err := json.Marshal(x)
	if err != nil || strings.Contains(string(raw), "template") || strings.Contains(string(raw), "environment") || strings.Contains(string(raw), "online_only") {
		t.Fatal("unexpected change to unscoped launch", err)
	}
	with := func(fields string) []byte {
		return []byte(strings.Replace(string(raw), "{", "{"+fields+",", 1))
	}
	for _, fields := range []string{
		`"template":""`, `"environment":""`, `"template":"../test"`, `"environment":"bad/env"`,
		`"template":null`, `"environment":null`, `"online_only":null`, `"online_only":"true"`,
		`"template":"db","template":"web"`,
	} {
		var bad attach
		if strictjson.Decode(with(fields), &bad) == nil && bad.valid("run-a") {
			t.Errorf("accepted %s", fields)
		}
	}
	var old, explicit, current attach
	if strictjson.Decode(raw, &old) != nil || strictjson.Decode(with(`"online_only":false`), &explicit) != nil || old != explicit || old != x {
		t.Fatal("old launch or explicit false no longer has default restrictions")
	}
	if err := strictjson.Decode(with(`"template":"web","environment":"prod","online_only":true`), &current); err != nil || !current.valid("run-a") {
		t.Fatal("restricted launch rejected", err)
	}
	inst := current.instance("run-a")
	if inst.Template != "web" || inst.Environment != "prod" || !inst.OnlineOnly {
		t.Fatal("lost local restrictions")
	}
	path := filepath.Join(privateJournalDir(t), "worker.state")
	f, j, err := openJournal(path, "local")
	if err != nil {
		t.Fatal(err)
	}
	j.Entries = []*record{{Attach: current, Run: "run-a", State: "preparing"}}
	if err = f.Write(j); err != nil {
		t.Fatal(err)
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	f, j, err = openJournal(path, "local")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if j.admit(current, "run-a") != "RETRY" {
		t.Fatal("lost immutable identity on restart")
	}
	for _, edit := range []func(*attach){
		func(a *attach) { a.Template = "other" },
		func(a *attach) { a.Environment = "" },
		func(a *attach) { a.OnlineOnly = false },
	} {
		changed := current
		edit(&changed)
		if j.admit(changed, "run-a") != "IDEMPOTENCY_CONFLICT" {
			t.Fatal("replaced restriction on retry")
		}
	}
	status, err := Status(path)
	if err != nil {
		t.Fatal(err)
	}
	run := status.(map[string]any)["runs"].([]map[string]any)[0]
	if run["template"] != "web" || run["environment"] != "prod" || run["online_only"] != true {
		t.Fatal("status missing Worker restrictions")
	}
}

func TestV2DisconnectBoundary(t *testing.T) {
	now := time.Now().UTC()
	ordinary := record{Attach: launchFixture(), Run: "run-a", State: "active", Version: 1, Lease: now.Add(time.Second)}
	ordinary.Attach.Template = "enterprise"
	if ordinary.disconnectReason(now) != "" || ordinary.disconnectReason(ordinary.Lease) != "LEASE_EXPIRED" {
		t.Fatal("ordinary assignment must stop exactly at the existing deadline")
	}
	for _, edit := range []func(*attach){
		func(a *attach) { a.OnlineOnly = true },
		func(a *attach) { a.Environment = "prod" },
	} {
		r := ordinary
		edit(&r.Attach)
		for _, state := range []string{"active", "preparing"} {
			r.State = state
			if r.disconnectReason(now) != "MANAGEMENT_UNAVAILABLE" {
				t.Fatalf("left %s online during outage", state)
			}
		}
		for _, state := range []string{"failed", "isolated", "detached"} {
			r.State = state
			if r.disconnectReason(now) != "" {
				t.Fatal("changed terminal state", state)
			}
		}
		r.State, r.Version, r.Lease = "warm", 0, time.Time{}
		if r.disconnectReason(now) != "" {
			t.Fatal("unprivileged candidate has no grant to revoke")
		}
	}
}
