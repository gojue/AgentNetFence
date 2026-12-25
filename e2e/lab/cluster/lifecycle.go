// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"
)

func (s *scenario) syncRun(w *worker, phase string, after uint64) (fields, error) {
	row, err := s.do(w, "sync", fields{"state": phase, "after": after})
	if err != nil {
		return nil, err
	}
	gen, ok := row["generation"].(float64)
	if !ok || gen <= float64(after) || row["phase"] != phase || row["audit_lost"] != float64(0) {
		return nil, errors.New("missing installation checkpoint")
	}
	s.generation = uint64(gen)
	s.update("")
	return row, nil
}

func (c *control) fetchNode(w *worker, test string, status int, receipt fields) (fields, error) {
	params := fields{"attack": test}
	if receipt != nil {
		params["receipt"] = receipt
	}
	r, err := c.do(w, "fetch", params)
	if err != nil {
		return nil, err
	}
	if err := checkRead(r, w.node, status, c.generation); err != nil {
		return nil, fmt.Errorf("node %s fetch %q: %w", w.node, test, err)
	}
	return r, nil
}

// Compare the controller's fresh read with the last verified installation.
// Negative probes must never return even the node audience or generation.
func checkRead(r fields, node string, status int, floor uint64) error {
	rows, ok := r["bindings"].([]any)
	if !ok || r["http"] != float64(status) {
		return fmt.Errorf("expected HTTP %d with a binding list", status)
	}
	if status != 200 {
		if len(rows) != 0 || r["audience"] != "" || r["generation"] != float64(0) {
			return errors.New("rejection disclosed node information")
		}
		return nil
	}
	gen, ok := r["generation"].(float64)
	if !ok || gen <= 0 || gen < float64(floor) || r["audience"] != node {
		return errors.New("wrong node audience or stale generation")
	}
	return nil
}

func (c *control) checkSnapshot(w *worker, op *operation, phase string, version uint64) error {
	r, err := c.fetchNode(w, "", 200, nil)
	if err != nil {
		return err
	}
	return checkBindings(w.node, r["bindings"].([]any), op, phase, version)
}

func checkBindings(node string, bindings []any, op *operation, phase string, version uint64) error {
	if op == nil {
		if len(bindings) != 0 {
			return errors.New("unassigned node received a binding")
		}
		return nil
	}
	if len(bindings) != 1 {
		return errors.New("wrong number of node bindings")
	}
	b, ok := bindings[0].(map[string]any)
	if !ok || (node != nodeA && node != nodeB) || op.Node != node || b["operation_id"] != op.ID || b["tenant_id"] != tenant || b["sandbox_id"] != op.Sandbox ||
		b["run_id"] != op.Run || b["placement_epoch"] != float64(op.Epoch) || b["state"] != phase {
		return errors.New("wrong snapshot identity")
	}
	if phase == "warm" {
		for _, key := range []string{"rules", "policy_id", "policy_version", "credential_refs"} {
			if _, ok := b[key]; ok {
				return errors.New("warm grant disclosed privileges")
			}
		}
		return nil
	}
	if phase != "active" || version == 0 || b["policy_id"] != policyID || b["policy_version"] != float64(version) {
		return errors.New("unexpected policy revision")
	}
	expires, _ := b["expires_at"].(string)
	deadline, err := time.Parse(time.RFC3339Nano, expires)
	if err != nil || !time.Now().Before(deadline) {
		return errors.New("missing or expired grant")
	}
	// Only the initial run may access beta. A resumed run needs a fresh
	// snapshot reflecting the operator's change during suspension.
	expected := []any{alpha}
	if node == nodeA {
		expected = append(expected, beta)
	}
	rules, _ := b["rules"].(map[string]any)
	sites, _ := rules["internal_domains"].([]any)
	tcp, tcpOK := rules["tcp"].([]any)
	domains, domainsOK := rules["domains"].([]any)
	if !tcpOK || !domainsOK || len(tcp)+len(domains) != 0 || !slices.Equal(sites, expected) {
		return errors.New("unexpected grant scope")
	}
	return nil
}

func (c *control) rejectReceipt(w *worker, op operation, stale bool) error {
	suffix, code, status := "-wrong-owner", "SCOPE_DENIED", 403
	if stale {
		suffix, code, status = "-late", "STALE_EPOCH", 409
	}
	receipt := fields{"receipt_id": op.ID + suffix, "operation_id": op.ID, "tenant_id": tenant,
		"sandbox_id": op.Sandbox, "run_id": op.Run, "placement_epoch": op.Epoch, "event": "ready"}
	r, err := c.fetchNode(w, "receipt", status, receipt)
	if err != nil {
		return err
	}
	if r["code"] != code {
		return errors.New("wrong receipt rejection reason")
	}
	return nil
}

func (c *control) checkAccess(owner, other *worker, op operation, version uint64) error {
	if err := c.checkSnapshot(owner, &op, "active", version); err != nil {
		return err
	}
	if err := c.checkSnapshot(other, nil, "", 0); err != nil {
		return err
	}
	for _, probe := range []struct {
		name   string
		status int
	}{{"header", 400}, {"query", 400}, {"foreign", 403}, {"scheduler", 403}} {
		if _, err := c.fetchNode(other, probe.name, probe.status, nil); err != nil {
			return err
		}
	}
	return c.rejectReceipt(other, op, false)
}

func (c *control) attach(w *worker, op operation, images map[string]string) (fields, error) {
	params := fields{"operation_id": op.ID, "vm": op.Sandbox, "run": op.Run, "placement_epoch": op.Epoch,
		"mode": c.plan.Mode, "storage": c.plan.Storage, "restore": images != nil}
	if images != nil {
		params["images"] = images
	}
	return c.do(w, "start", params)
}

func (c *control) confirmActive(w *worker, op operation, version, after uint64) error {
	state, err := c.syncRun(w, "active", after)
	if err != nil {
		return err
	}
	if state["policy_version"] != float64(version) {
		return errors.New("node installed stale policy")
	}
	ack, err := c.wait(op, "active")
	if err != nil {
		return err
	}
	if ack.Generation < c.generation || ack.Policy != policyID || ack.Version != version || !time.Now().Before(ack.Expires) {
		return errors.New("missing current applied receipt")
	}
	return nil
}

// Never treat EOF or VM exit as equivalent to the controller's isolated
// receipt. Check isolation first, freeze and stop second, prove release last.
func (c *control) release(w *worker, p placement, epoch uint64, save bool) (map[string]string, string, error) {
	action, stop, terminal := "destroy", "destroy", "destroyed"
	if save {
		action, stop, terminal = "pause", "save", "paused"
	}
	op, err := c.submit(c.command(action, p, epoch, ""))
	if err != nil {
		return nil, "", err
	}
	if op.Phase != "revoking" {
		return nil, "", errors.New("unexpected release state")
	}
	if _, err = c.do(w, "isolate", fields{"operation_id": op.ID}); err != nil {
		return nil, "", err
	}
	if _, err = c.do(w, "closed", nil); err != nil {
		return nil, "", err
	}
	if _, err = c.wait(op, "isolated"); err != nil {
		return nil, "", err
	}
	if err = c.probe(w, alpha, "removed"); err != nil {
		return nil, "", err
	}
	result, err := c.do(w, stop, nil)
	if err != nil {
		return nil, "", err
	}
	if result["stopped"] != true {
		return nil, "", errors.New("missing stopped receipt")
	}
	if _, err = c.wait(op, "releasing"); err != nil {
		return nil, "", err
	}
	var images map[string]string
	snapshot := ""
	if save {
		images, err = imageDigests(result)
		if err != nil {
			return nil, "", err
		}
		snapshot = "snap-" + c.plan.ID
		// A reference without a trusted record must not substitute for proof.
		fake := fields{"proof_id": op.ID + "-bogus", "kind": "fenced", "node_id": op.Node, "run_id": op.Run, "placement_epoch": op.Epoch,
			"snapshot_id": snapshot, "evidence_id": "nonexistent-" + op.ID}
		if _, err = c.call(c.path()+"/"+op.ID+"/proofs", fake, 403); err != nil {
			return nil, "", err
		}
	}
	if err = c.stopped(op, snapshot); err != nil {
		return nil, "", err
	}
	ack, err := c.wait(op, terminal)
	if err != nil {
		return nil, "", err
	}
	if save && ack.Snapshot != snapshot {
		return nil, "", errors.New("controller acknowledged wrong snapshot")
	}
	return images, snapshot, nil
}

func (c *control) admit(p placement, action string, prior uint64, snapshot string) (operation, error) {
	cmd := c.command(action, p, prior, snapshot)
	op, err := c.submit(cmd)
	if err != nil {
		return op, err
	}
	if op.Phase != "preparing" {
		return op, errors.New("unexpected initial phase")
	}
	replay, err := c.submit(cmd)
	if err != nil {
		return op, err
	}
	if replay != op {
		return op, errors.New("non-idempotent operation replay")
	}
	conflict := maps.Clone(cmd)
	conflict["run_id"] = p.Run + "-replacement"
	rejected, err := c.call(c.path(), conflict, 409)
	if err != nil {
		return op, err
	}
	if rejected.Reason != "IDEMPOTENCY_CONFLICT" {
		return op, errors.New("wrong conflict reason")
	}
	return op, nil
}

func (s *scenario) runLifecycle(a, b *worker) (err error) {
	c, err := s.controller()
	if err != nil {
		return err
	}
	defer c.client.CloseIdleConnections()
	for _, w := range []*worker{a, b} {
		if err = c.checkSnapshot(w, nil, "", 0); err != nil {
			return err
		}
	}
	if _, err = c.call("/v2/current", nil, 403); err != nil {
		return err
	}
	version, err := s.revise(alpha, beta)
	if err != nil {
		return err
	}
	p := placement{nodeA, s.plan.ID + "-a"}
	dest := placement{nodeB, s.plan.ID + "-b"}
	source, err := c.admit(p, "create", 0, "")
	if err != nil {
		return err
	}
	// A failure must never fabricate a stop proof. Stop renewing even if the
	// worker or transport has already gone away. Leave the record for recovery.
	current, epoch := p, source.Epoch
	defer func() {
		if err != nil && current.Run != "" {
			cmd := c.command("destroy", current, epoch, "")
			cmd["operation_id"] = s.plan.ID + "-abort"
			_, abortErr := c.submit(cmd)
			err = errors.Join(err, abortErr)
		}
	}()
	if err = c.checkSnapshot(a, nil, "", 0); err != nil {
		return err
	}
	start, err := c.attach(a, source, nil)
	if err != nil {
		return err
	}
	if err = c.confirmActive(a, source, version, 0); err != nil {
		return err
	}
	if err = c.checkAccess(a, b, source, version); err != nil {
		return err
	}
	for _, tc := range []struct{ site, expect string }{{alpha, nodeA}, {beta, nodeA}, {"forbidden.test", "denied"}, {"10.77.0.2", "denied"}} {
		if err = s.probe(a, tc.site, tc.expect); err != nil {
			return err
		}
	}
	if err = s.gate("running", "pause", a); err != nil {
		return err
	}
	if err = s.phase("pausing"); err != nil {
		return err
	}
	if _, err = s.do(a, "open", nil); err != nil {
		return err
	}
	if err = c.confirmActive(a, source, version, s.generation); err != nil {
		return err
	}
	if _, err = s.do(a, "again", nil); err != nil {
		return err
	}
	images, snapshot, err := c.release(a, p, epoch, true)
	if err != nil {
		return err
	}
	current = placement{}
	if err = c.checkSnapshot(a, nil, "", 0); err != nil {
		return err
	}
	if s.plan.DestroyPaused {
		if err = s.phase("destroying"); err != nil {
			return err
		}
		ack, e := c.submit(c.command("destroy", placement{}, epoch, ""))
		if e != nil {
			return e
		}
		if ack.Phase != "destroyed" {
			return errors.New("destroy of a paused sandbox did not complete")
		}
		if _, err = s.do(a, "purge", nil); err != nil {
			return err
		}
	} else {
		if err = s.gate("paused", "resume", nil); err != nil {
			return err
		}
		version, err = s.revise(alpha)
		if err != nil {
			return err
		}
		if err = s.phase("restoring"); err != nil {
			return err
		}
		resume, e := c.admit(dest, "resume", epoch, snapshot)
		if e != nil {
			return e
		}
		current, epoch = dest, resume.Epoch
		if err = c.resumeOnB(a, b, source, resume, start, images, version); err != nil {
			return err
		}
		if err = s.gate("restored", "destroy", b); err != nil {
			return err
		}
		if err = s.phase("destroying"); err != nil {
			return err
		}
		if _, err = s.do(b, "open", nil); err != nil {
			return err
		}
		if _, _, err = c.release(b, dest, epoch, false); err != nil {
			return err
		}
		current = placement{}
	}
	disallowed := c.command("resume", dest, epoch, snapshot)
	disallowed["operation_id"] = s.plan.ID + "-revive"
	if _, err = c.call(c.path(), disallowed, 409); err != nil {
		return err
	}
	for _, w := range []*worker{a, b} {
		if err = c.checkSnapshot(w, nil, "", 0); err != nil {
			return err
		}
	}
	return s.phase("destroyed")
}

func (c *control) resumeOnB(a, b *worker, old, op operation, start fields, images map[string]string, version uint64) error {
	rival := c.command("resume", placement{nodeA, c.plan.ID + "-other"}, old.Epoch, op.Snapshot)
	rival["operation_id"] = c.plan.ID + "-rival"
	rejected, err := c.call(c.path(), rival, 409)
	if err != nil {
		return err
	}
	if rejected.Reason != "STALE_EPOCH" {
		return errors.New("wrong response to stale resume")
	}
	if err = c.rejectReceipt(a, old, true); err != nil {
		return err
	}
	ready, err := c.do(b, "prepare", nil)
	if err != nil {
		return err
	}
	if ready["prepared"] != true {
		return errors.New("destination not ready")
	}
	if err = transfer(c.ctx, c.cfg.A, c.cfg.B, images); err != nil {
		return err
	}
	restored, err := c.attach(b, op, images)
	if err != nil {
		return err
	}
	if err = verifyRestore(start, restored, images, c.plan.Storage == "memory"); err != nil {
		return err
	}
	if _, err = c.do(a, "purge", nil); err != nil {
		return err
	}
	// A human may leave a paused experiment idle longer than the old lease.
	// Automatic runs always require a real waiting window, with guest traffic.
	status, err := c.call(c.path()+"/"+op.ID, nil, 200)
	if err != nil {
		return err
	}
	if !c.plan.Manual || status.Phase == "waiting_lease" {
		blocked, err := c.wait(op, "waiting_lease")
		if err != nil {
			return err
		}
		if !time.Now().Before(blocked.Blocked) {
			return errors.New("missing blocked_until")
		}
		if _, err = c.syncRun(b, "warm", 0); err != nil {
			return err
		}
		if err = c.checkSnapshot(b, &op, "warm", 0); err != nil {
			return err
		}
		if err = c.probe(b, alpha, "empty"); err != nil {
			return err
		}
		if err = c.confirmActive(b, op, version, 0); err != nil {
			return err
		}
		if time.Now().Before(blocked.Blocked) {
			return errors.New("early activation")
		}
	} else if err = c.confirmActive(b, op, version, 0); err != nil {
		return err
	}
	if c.plan.Mode == "intermediate" {
		if err = c.probe(b, alpha, "unknown_ca"); err != nil {
			return err
		}
		if _, err = c.do(b, "trust", nil); err != nil {
			return err
		}
	}
	if err = c.checkAccess(b, a, op, version); err != nil {
		return err
	}
	for _, tc := range []struct{ site, expect string }{{alpha, nodeB}, {beta, "withdrawn"}, {"10.77.0.2", "denied"}} {
		if err = c.probe(b, tc.site, tc.expect); err != nil {
			return err
		}
	}
	return nil
}
