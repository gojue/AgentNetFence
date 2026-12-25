// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package hostv2

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/gojue/agentnetfence/internal/logging"
	"github.com/gojue/agentnetfence/internal/node"
	"github.com/gojue/agentnetfence/internal/runtimeid"
	"github.com/gojue/agentnetfence/internal/source"
	"github.com/gojue/agentnetfence/internal/statefile"
	"github.com/gojue/agentnetfence/internal/takeover"
)

type guard struct {
	ctx     context.Context
	cancel  context.CancelCauseFunc
	inv     *source.Inventory
	net     *takeover.Network
	manager *node.Manager
	wg      sync.WaitGroup
}

func (g *guard) close() error {
	g.cancel(context.Canceled)
	g.manager.Close()
	g.wg.Wait()
	return errors.Join(g.manager.CleanupError(), g.net.Close())
}

// All durable changes and data-plane transitions share mu. Controller I/O
// never holds it, so a local isolation can outrun an in-flight pull.
type agent struct {
	mu          sync.Mutex
	root        context.Context
	stop        context.CancelCauseFunc
	remote      *source.Lifecycle
	queue       *logging.Queue
	log         logging.Logger
	parent      *node.Manager
	file        *statefile.File
	j           *journal
	initialLost uint64
	guards      map[string]*guard
	wake        chan struct{}
}

func (a *agent) signal() {
	select {
	case a.wake <- struct{}{}:
	default:
	}
}

func (a *agent) commit() error {
	if err := context.Cause(a.root); err != nil {
		return err
	}
	a.j.Observed = time.Now().UTC()
	a.j.Lost = a.initialLost + a.queue.Lost()
	if err := a.file.Write(a.j); err != nil {
		// The rename may have succeeded. Never rewrite with an older watermark.
		a.stop(errors.New("v2 checkpoint unavailable"))
		return err
	}
	return nil
}

func (a *agent) prepare(r *record, recovering bool) error {
	inst := r.Attach.instance(r.Run)
	inv, err := a.remote.InventoryFor(inst)
	if err != nil {
		return err
	}
	parent, cancel := context.WithCancelCause(a.root)
	live, err := inv.Watch(parent)
	if err != nil {
		cancel(err)
		return err
	}
	var network *takeover.Network
	if recovering {
		network, err = takeover.Recover(live, inst, inv)
	} else {
		network, err = takeover.Prepare(live, inv.Instances(), inv)
	}
	if err != nil {
		cancel(err)
		return err
	}
	network.SetDropReporter(func(d takeover.DropReport) { a.queue.Drop(d.VM, d.Run, d.Slot, d.Counters) })
	m := a.parent.NewRunManager(inv)
	m.SetAudit(a.queue)
	m.SetIngress(inv.CheckBindings, network)
	g := &guard{ctx: live, cancel: cancel, inv: inv, net: network, manager: m}
	a.guards[r.Run] = g
	context.AfterFunc(inv.RunContext(inst.VM, inst.Run), a.signal)
	g.wg.Go(func() { m.MonitorTrust(live, cancel) })
	g.wg.Go(func() {
		tick := time.NewTicker(2 * time.Second)
		defer tick.Stop()
		for {
			select {
			case <-live.Done():
				return
			case <-tick.C:
				if err := network.Verify(live); err != nil {
					cancel(err)
					return
				}
			}
		}
	})
	return nil
}

func (a *agent) start(x attach, run string) string {
	switch code := a.j.admit(x, run); code {
	case "RETRY":
		if g := a.guards[run]; g == nil || g.ctx.Err() != nil || g.inv.RunContext(x.Sandbox, run).Err() != nil || g.net.Verify(g.ctx) != nil {
			return "INVALID_TRANSITION"
		}
		return ""
	case "":
	default:
		return code
	}
	r := &record{Attach: x, Run: run, State: "preparing"}
	if err := a.prepare(r, false); err != nil {
		a.log.Warn().Err(err).Str("run", run).Msg("attach refused")
		return "INVALID_TRANSITION"
	}
	a.j.Entries = append(a.j.Entries, r)
	a.j.enqueue(r, "ready", "")
	return ""
}

func (a *agent) discardActivation(run string) {
	a.j.Pending = slices.DeleteFunc(a.j.Pending, func(p source.Receipt) bool {
		return p.Run == run && (p.Event == "applied" || p.Event == "ready")
	})
}

// Isolation is terminal for this launch. Close waits for every listener,
// queued handler and live connection before a zero-flow receipt is queued.
// The nftables default drop remains installed independently of the sockets.
func (a *agent) isolate(r *record, op string) string {
	if r.Attach.Operation == op {
		return "INVALID_TRANSITION"
	}
	if r.State == "detached" || r.State == "isolated" {
		if r.Stop == op {
			return ""
		}
		return "INVALID_TRANSITION"
	}
	if g := a.guards[r.Run]; g != nil {
		g.manager.Close()
		if g.manager.CleanupError() != nil || g.manager.Active() != 0 {
			a.stop(errors.New("isolation could not drain worker"))
			return "AUTHORITY_UNAVAILABLE"
		}
		if g.ctx.Err() != nil || g.net.Verify(g.ctx) != nil {
			// Do not permit a request racing this failed readback to restart a
			// listener. No isolation receipt can be issued until trust is restored.
			a.stop(errors.New("isolation readback failed"))
			return "AUTHORITY_UNAVAILABLE"
		}
	} else {
		// A failed recovery may have lost its live pin. Never claim isolation
		// for an unverified still-running VMM.
		gone, err := runtimeid.Exited(r.Attach.instance(r.Run))
		if err != nil || !gone {
			return "AUTHORITY_UNAVAILABLE"
		}
	}
	a.discardActivation(r.Run)
	r.State, r.Stop = "isolated", op
	a.j.enqueue(r, "isolated", "")
	return ""
}

func (a *agent) detach(r *record, op string) string {
	if r.Stop != op {
		return "INVALID_TRANSITION"
	}
	if r.State == "detached" {
		return ""
	}
	if r.State != "isolated" {
		return "INVALID_TRANSITION"
	}
	gone, err := runtimeid.Exited(r.Attach.instance(r.Run))
	if err != nil || !gone {
		return "INVALID_TRANSITION"
	}
	if g := a.guards[r.Run]; g != nil {
		if err = g.close(); err != nil {
			a.stop(err)
			return "AUTHORITY_UNAVAILABLE"
		}
		delete(a.guards, r.Run)
	}
	r.State = "detached"
	a.j.enqueue(r, "detached", "")
	return ""
}

func (a *agent) fail(r *record, reason string) {
	if !r.eligible() {
		return
	}
	if g := a.guards[r.Run]; g != nil {
		g.manager.Close()
		if err := g.manager.CleanupError(); err != nil {
			a.stop(err)
		}
	}
	a.discardActivation(r.Run)
	r.State = "failed"
	a.j.enqueue(r, "failed", reason)
	a.log.Warn().Str("run", r.Run).Str("reason_code", reason).Msg("run failed closed")
}

// The state file pins the original launch. A restart never installs a stored
// grant. Recheck pidfd, TAP and the existing kernel policy read-only before
// accepting a strictly newer full snapshot. Never re-queue obsolete success.
func (a *agent) recover() error {
	for _, r := range a.j.Entries {
		if r.State == "detached" {
			continue
		}
		if r.eligible() {
			a.j.Pending = slices.DeleteFunc(a.j.Pending, func(p source.Receipt) bool { return p.Run == r.Run && p.Event == "applied" })
		}
		if err := a.prepare(r, true); err != nil {
			a.fail(r, "OWNER_LOST")
			continue
		}
		if r.State == "active" {
			if !r.Lease.After(time.Now()) {
				a.fail(r, "LEASE_EXPIRED")
				continue
			}
			r.State = "preparing"
		}
	}
	return a.commit()
}

func (a *agent) preflight() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	changed := false
	for _, r := range a.j.Entries {
		if !r.eligible() {
			continue
		}
		g := a.guards[r.Run]
		switch {
		case g == nil || g.ctx.Err() != nil || g.inv.RunContext(r.Attach.Sandbox, r.Run).Err() != nil:
			a.fail(r, "OWNER_LOST")
		case !r.Lease.IsZero() && !time.Now().Before(r.Lease):
			a.fail(r, "LEASE_EXPIRED")
		case r.State == "active" && g.manager.Active() != 1:
			a.fail(r, "WORKER_STOPPED")
		case r.Version == 0 && time.Since(r.Ready) >= 30*time.Second:
			// Refresh only a never-activated candidate after another ingress check.
			if g.net.Verify(g.ctx) != nil {
				a.fail(r, "INGRESS_LOST")
			} else {
				a.discardActivation(r.Run)
				a.j.enqueue(r, "ready", "")
			}
		default:
			continue
		}
		changed = true
	}
	if changed {
		return a.commit()
	}
	return nil
}

func (a *agent) install(r *record, g *guard, s source.Current, b source.Assignment, local []string) error {
	if g == nil || b.Placement != r.Attach.Placement || r.Stop != "" || g.ctx.Err() != nil || g.inv.RunContext(r.Attach.Sandbox, r.Run).Err() != nil {
		return errors.New("stale ownership")
	}
	if err := g.net.Verify(g.ctx); err != nil {
		return err
	}
	if b.State == "warm" {
		if r.Version != 0 || g.manager.Active() != 0 {
			return errors.New("cannot demote active to candidate")
		}
		r.State, r.Generation = "warm", s.Generation
		return nil
	}
	if b.State != "active" || !r.Lease.IsZero() && !time.Now().Before(r.Lease) {
		return errors.New("invalid or expired lease")
	}
	content, _ := json.Marshal(struct{ Rules, Refs any }{b.Rules, b.Refs})
	digest := fmt.Sprintf("%x", sha256.Sum256(content))
	if r.Version != 0 && (r.Policy != *b.Policy || r.Version > *b.Version || r.Version == *b.Version && r.Digest != digest) {
		return errors.New("changed policy identity, version or digest")
	}
	src := a.remote.ForRun(s, b, g.inv)
	cfg, err := src.Fetch(g.ctx)
	if err != nil {
		return err
	}
	if err = g.manager.Apply(g.ctx, cfg, local); err != nil {
		return err
	}
	if err = g.net.Verify(g.ctx); err != nil {
		return err
	}
	installed := g.manager.InstalledGeneration(r.Attach.Sandbox)
	if installed == 0 || !b.Expires.After(time.Now()) || g.inv.RunContext(r.Attach.Sandbox, r.Run).Err() != nil {
		return errors.New("worker not active")
	}
	r.Generation, r.Policy, r.Version, r.Digest = s.Generation, *b.Policy, *b.Version, digest
	r.Installed, r.Lease, r.State = installed, b.Expires, "active"
	a.j.enqueue(r, "applied", "")
	return nil
}

func (a *agent) reconcile(s source.Current) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if s.Generation <= a.j.Generation {
		return errors.New("stale controller generation")
	}
	a.j.Generation = s.Generation
	// Consume the watermark before enabling anything. Crash recovery always
	// requires a new pull, including after partial activation.
	if err := a.commit(); err != nil {
		return err
	}
	local, err := node.LocalIPs()
	if err != nil {
		return err
	}
	assignments := map[string]source.Assignment{}
	for _, b := range s.Bindings {
		r := a.j.lookup(b.Run)
		if r == nil || !r.match(b.Placement) {
			a.log.Warn().Str("run", b.Run).Msg("ignored unregistered placement")
			continue
		}
		assignments[r.Run] = b
	}
	// Revoke removed bindings before installing any expansion. A grant racing
	// local isolate/detach can never clear that durable local barrier.
	for _, r := range a.j.Entries {
		b, found := assignments[r.Run]
		if r.State == "detached" {
			continue
		}
		if found && b.State == "paused" && r.State != "isolated" {
			if code := a.isolate(r, b.Operation); code != "" {
				a.fail(r, code)
			}
			continue
		}
		if !r.eligible() {
			continue
		}
		if !found {
			if r.Version != 0 {
				a.fail(r, "WITHDRAWN")
			}
			continue
		}
		if b.State == "retired" {
			a.fail(r, "RETIRED")
			continue
		}
	}
	for _, r := range a.j.Entries {
		b, found := assignments[r.Run]
		if !r.eligible() || !found {
			continue
		}
		if err = a.install(r, a.guards[r.Run], s, b, local); err != nil {
			a.log.Warn().Err(err).Str("run", r.Run).Msg("v2 installation refused")
			a.fail(r, "INSTALL_FAILED")
		}
	}
	if err = a.commit(); err != nil {
		return err
	}
	for _, r := range a.j.Entries {
		if r.Generation == s.Generation && r.eligible() {
			a.log.Info().Str("vm", r.Attach.Sandbox).Str("run", r.Run).Str("state", r.State).Uint64("generation", s.Generation).Uint64("installed", r.Installed).Str("policy_id", r.Policy).Uint64("policy_version", r.Version).Uint64("audit_lost", a.j.Lost).Msg("snapshot active")
		}
	}
	return nil
}

// flush preserves original receipt IDs across connection loss. Isolation and
// detach requests may be recorded concurrently while the transport is blocked.
func (a *agent) flush() error {
	for {
		a.mu.Lock()
		if len(a.j.Pending) == 0 {
			a.mu.Unlock()
			return nil
		}
		p := a.j.Pending[0]
		a.mu.Unlock()
		status, err := a.remote.Send(a.root, p)
		if err != nil {
			return err
		}
		if status >= 500 {
			return source.ErrUnavailable
		}
		if status != 204 && status != 409 && status != 403 {
			return errors.New("invalid controller acknowledgment")
		}
		a.mu.Lock()
		a.j.settle(p, status)
		r := a.j.lookup(p.Run)
		if status != 204 {
			// Stale acknowledgments cannot be retried as another event or epoch.
			// Refusal of a live admission closes this run without disturbing peers.
			if p.Event == "ready" || p.Event == "applied" {
				a.fail(r, "RECEIPT_REFUSED")
			}
		}
		a.log.Info().Str("tenant_id", p.Tenant).Str("sandbox_id", p.Sandbox).Str("run", p.Run).Uint64("placement_epoch", p.Epoch).Str("operation_id", p.Operation).Str("receipt_id", p.ID).Str("event", p.Event).Uint64("generation", p.Generation).Int("status", status).Msg("controller receipt")
		err = a.commit()
		a.mu.Unlock()
		if err != nil {
			return err
		}
	}
}

func (a *agent) sync() error {
	if err := a.preflight(); err != nil {
		return err
	}
	if err := a.flush(); err != nil {
		return err
	}
	a.mu.Lock()
	live := slices.ContainsFunc(a.j.Entries, func(r *record) bool { return r.eligible() })
	a.mu.Unlock()
	if !live {
		return nil
	}
	s, err := a.remote.Pull(a.root)
	if err != nil {
		return err
	}
	if err = a.reconcile(s); err != nil {
		return err
	}
	return a.flush()
}

// Both receipt and snapshot outages invalidate grants that require an
// online controller. Persist the failure and discard outstanding admission
// receipts before retrying, so reconnection cannot reinstall this launch.
func (a *agent) disconnect() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now()
	changed := false
	for _, r := range a.j.Entries {
		if reason := r.disconnectReason(now); reason != "" {
			a.fail(r, reason)
			changed = true
		}
	}
	if changed {
		return a.commit()
	}
	return nil
}

func (a *agent) loop(hup <-chan os.Signal) error {
	for {
		err := a.sync()
		if a.root.Err() != nil {
			return context.Cause(a.root)
		}
		if err != nil {
			if !errors.Is(err, source.ErrUnavailable) {
				return err
			}
			if closeErr := a.disconnect(); closeErr != nil {
				return closeErr
			}
		}
		a.mu.Lock()
		delay := 6 * time.Second
		for _, r := range a.j.Entries {
			if r.State == "active" {
				delay = min(delay, max(100*time.Millisecond, time.Until(r.Lease)/3))
			}
		}
		if err != nil || len(a.j.Pending) > 0 || slices.ContainsFunc(a.j.Entries, func(r *record) bool { return r.State == "warm" || r.State == "preparing" }) {
			delay = min(delay, time.Second)
		}
		a.mu.Unlock()
		select {
		case <-a.root.Done():
			return context.Cause(a.root)
		case <-time.After(delay):
		case <-hup:
		case <-a.wake:
		}
	}
}
