// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

// Command anf runs the AgentNetFence firewall and protects credentials for agent sandboxes.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/gojue/agentnetfence/internal/cli"
	"github.com/gojue/agentnetfence/internal/logging"
	"github.com/gojue/agentnetfence/internal/node"
	"github.com/gojue/agentnetfence/internal/policy"
	"github.com/gojue/agentnetfence/internal/source"
	"github.com/gojue/agentnetfence/internal/strictjson"
	"github.com/gojue/agentnetfence/internal/takeover"
)

// Keep stdout reserved for machine-readable CLI results.
var logger = logging.New(os.Stderr)

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		done := make(chan struct{})
		go func() { defer close(done); logger.Error().Err(err).Msg("anf") }()
		select {
		case <-done:
		case <-time.After(time.Second):
		}
		os.Exit(1)
	}
}

func run(args []string, out io.Writer) error {
	return cli.Execute(context.Background(), newRootCommand(), args, out)
}

// serveLocal pins one process inventory per daemon. Replacing the inventory requires
// a drained handover, so an old watcher cannot revoke a successor's policy.
func serveLocal(path string, inv *source.Inventory, state, auditDomain string) (result error) {
	parent, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	reload := make(chan os.Signal, 1)
	signal.Notify(reload, syscall.SIGHUP)
	defer signal.Stop(reload)
	root, cancel := context.WithCancelCause(parent)
	defer cancel(nil)
	ctx := root
	m := node.New()
	if inv != nil {
		live, err := inv.Watch(root)
		if err != nil {
			return err
		}
		ctx = live
		m = node.NewForRuns(inv)
	}
	if err := m.OpenCheckpoint(state); err != nil {
		return err
	}
	defer func() { result = errors.Join(result, m.ReleaseCheckpoint()) }()
	queue := logging.NewQueue(os.Stderr, 1024)
	m.SetAudit(queue)

	defer func() {
		drain, stop := context.WithTimeout(context.Background(), time.Second)
		defer stop()
		result = errors.Join(result, queue.Close(drain))
	}()
	if err := queue.SetDomainMode(auditDomain); err != nil {
		return err
	}
	if inv != nil {
		for _, inst := range inv.Instances() {
			if err := m.CheckSlot(inst.Slot.NetNS); err != nil {
				return err
			}
		}
		network, err := takeover.Prepare(ctx, inv.Instances(), inv)
		if err != nil {
			return err
		}
		defer network.Close()
		m.SetIngress(inv.CheckBindings, network)
		network.SetDropReporter(func(d takeover.DropReport) { queue.Drop(d.VM, d.Run, d.Slot, d.Counters) })
		// A drift error cancels the same root that owns pidfds and workers,
		// including while a policy fetch blocks. Drain checks before closing FDs.
		done := make(chan struct{})
		go func() { defer close(done); monitor(ctx, network.Verify, cancel, 2*time.Second) }()
		defer func() { cancel(nil); <-done }()
		control := queue.Control()
		control.Info().Int("slots", len(inv.Instances())).Msg("ingress verified")
	}
	stopped := make(chan struct{})
	go func() { defer close(stopped); m.MonitorTrust(ctx, cancel) }()
	defer func() { cancel(nil); <-stopped }()
	err := runLocal(ctx, m.Local(path), m, reload)
	if ctx.Err() != nil {
		err = context.Cause(ctx)
	}
	if parent.Err() != nil {
		err = nil
	}
	// The caller may have gone away. Drain under our own lifetime and only
	// then publish a stopped receipt. A failed install never gets an ACK.
	m.Close()
	err = errors.Join(err, m.CleanupError())
	phase := "stopped"
	if err != nil {
		phase = "failed"
	}
	return errors.Join(err, m.Sample(phase))
}

// runLocal installs the initial file and each explicit SIGHUP revision.
// A failed read or installation ends the service without reusing stale policy.
func runLocal(ctx context.Context, src source.Source, m *node.Manager, reload <-chan os.Signal) error {
	log := logger
	if m.Queue != nil {
		log = m.Queue.Control()
	}
	apply := func() error {
		cfg, err := src.Fetch(ctx)
		if err != nil {
			return err
		}
		local, err := node.LocalIPs()
		if err != nil {
			return err
		}
		if err := m.Apply(ctx, cfg, local); err != nil {
			return err
		}
		log.SnapshotActive(cfg.Generation, m.Active())
		return nil
	}
	if err := apply(); err != nil {
		return err
	}
	heartbeat := time.NewTicker(5 * time.Second)
	defer heartbeat.Stop()
	for {
		select {
		case <-ctx.Done():
			return context.Cause(ctx)
		case <-heartbeat.C:
			if err := m.Sample("active"); err != nil {
				return err
			}
		case <-reload:
			if err := apply(); err != nil {
				return err
			}
		}
	}
}

// monitor is independent of refreshes, including in local file mode.
func monitor(ctx context.Context, verify func(context.Context) error, cancel context.CancelCauseFunc, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := verify(ctx); err != nil {
				cancel(err)
				return
			}
		}
	}
}

// preview uses only the local snapshot and explicitly supplied observations.
// Do not expose CA paths or emit a partial report when a later VM fails.
func preview(cfg node.Config, vm, path string, out io.Writer) error {
	var hints policy.Hints
	if path != "" {
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		data, err := strictjson.Read(f)
		if err != nil {
			return err
		}
		if err := strictjson.Decode(data, &hints); err != nil {
			return fmt.Errorf("invalid preview hints: %w", err)
		}
	}
	bindings, err := cfg.Preview(vm, hints, time.Now())
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(map[string]any{
		"generation": cfg.Generation, "offline": true, "bindings": bindings,
		"host_interfaces_checked": false,
	})
}
