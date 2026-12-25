// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"crypto/tls"
	"sync"
	"time"

	"github.com/gojue/agentnetfence/internal/logging"
	"github.com/gojue/agentnetfence/internal/statefile"
)

// This implementation is a single strongly serialized authority. A standby
// must acquire the same statefile lock and reopen the latest checkpoint.
type checkpoint struct {
	Data   ledger `json:"data"`
	Digest string `json:"digest"`
}

func image(db ledger) checkpoint { return checkpoint{db, key(db)} }

// Init provisions an empty cluster once, without overwriting old leases.
func Init(path string) (uint64, error) {
	c, _, err := bootstrap(path)
	if err != nil {
		return 0, err
	}
	db := ledger{Cluster: c.Cluster, Generation: 1, Recorded: time.Now().UTC(), Owners: map[string]string{}, Operations: map[string]*record{}, Runs: map[string]bool{}, Requests: map[string]string{}}
	if _, err = c.catalog(&db); err != nil {
		return 0, err
	}
	if err = statefile.Init(c.Ledger, image(db)); err != nil {
		return 0, err
	}
	return db.Generation, nil
}

func load(c config) (ledger, error) {
	var cp checkpoint
	if statefile.Inspect(c.Ledger, &cp) != nil {
		return ledger{}, errLedger
	}
	b := cp.Data
	if cp.Digest != key(b) || b.Cluster != c.Cluster || b.Generation == 0 || b.Recorded.IsZero() || time.Now().Before(b.Recorded) ||
		b.Owners == nil || b.Operations == nil || b.Floors == nil || b.Runs == nil || b.Requests == nil {
		return ledger{}, errLedger
	}
	for k, op := range b.Owners {
		r := b.Operations[op]
		if r == nil || r.Epoch == 0 || r.Generation > b.Generation || op != key(r.Tenant, r.Operation) || k != key(r.Tenant, r.Sandbox) ||
			r.Longest.After(b.Recorded.Add(30*time.Second)) {
			return ledger{}, errLedger
		}
	}
	return b, nil
}

// Check inspects the durable state and current approvals without modifying either.
func Check(path string) (uint64, error) {
	c, _, err := bootstrap(path)
	if err != nil {
		return 0, err
	}
	db, err := load(c)
	if err != nil {
		return 0, err
	}
	if _, err = c.catalog(&db); err != nil {
		return 0, err
	}
	return db.Generation, nil
}

// Server serves the scheduler and node protocols over mutually authenticated TLS.
type Server struct {
	cfg     config
	tls     *tls.Config
	logger  logging.Logger
	mu      sync.Mutex
	file    *statefile.File
	db      ledger
	failed  bool
	started time.Time
}

// Open requires a previously initialized cluster and exclusive ledger lock.
func Open(path string, logger logging.Logger) (*Server, error) {
	c, t, err := bootstrap(path)
	if err != nil {
		return nil, err
	}
	f, err := statefile.Open(c.Ledger)
	if err != nil {
		return nil, err
	}
	db, err := load(c)
	if err == nil {
		_, err = c.catalog(&db)
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return &Server{cfg: c, tls: t, logger: logger, file: f, db: db, started: time.Now()}, nil
}

// Address returns the configured listening endpoint.
func (s *Server) Address() string { return s.cfg.Listen }

// Close disallows new transactions and releases the sole writer lock.
func (s *Server) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failed = true
	return s.file.Close()
}

func (s *Server) transact(a *request) (any, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	drift := now.Round(0).Sub(s.started.Round(0)) - now.Sub(s.started)
	if s.failed || now.Before(s.db.Recorded) || drift > time.Second || drift < -time.Second || s.db.Generation >= 1<<53-1 {
		s.failed = true
		return nil, unavailable
	}
	// A broken approval feed may never grant access, but operators must still
	// be able to revoke or finish an independently verified shutdown.
	cat, err := s.cfg.catalog(&s.db)
	if err != nil && (a.route == "current" || a.command.Action == "create" || a.command.Action == "resume" ||
		a.receipt.Event == "ready" || a.receipt.Event == "applied") {
		return nil, unavailable
	}
	result, code := s.dispatch(a, cat, now.UTC())
	if code != "" {
		return nil, code
	}
	s.db.Recorded = now.UTC()
	// A failed fsync can leave a renamed checkpoint visible. Poison this
	// writer instead of rolling back to an in-memory, possibly older lease.
	if s.file.Write(image(s.db)) != nil {
		s.failed = true
		return nil, unavailable
	}
	return result, ""
}

func (s *Server) dispatch(a *request, cat catalog, now time.Time) (any, string) {
	db := &s.db
	switch a.route {
	case "current":
		// A broken or abusive client cannot fill the shared ledger with
		// speculative generations. Allow earlier receipts to drain normally.
		for _, k := range db.Owners {
			r := db.Operations[k]
			if r.Node == a.node.ID && r.live() && r.eligible(now) && len(r.Issued) >= 256 {
				return nil, unavailable
			}
		}
		return db.pull(s.cfg, a.node, cat, now), ""
	case "receipts":
		return nil, db.ack(a.node, a.receipt, now, cat)
	case "submit":
		r, code := db.submit(s.cfg, a.scope, a.target, a.command, cat)
		if code != "" {
			return nil, code
		}
		if r.live() && cat == nil {
			return nil, unavailable
		}
		return db.progress(r, now, cat), ""
	case "query", "proofs":
		r := db.lookup(a.target)
		if r == nil {
			return nil, absent
		}
		if !a.scope.allowed(r.Node, r.Policy) {
			return nil, denied
		}
		if r.live() && cat == nil {
			return nil, unavailable
		}
		if a.route == "proofs" {
			if code := db.prove(s.cfg, a.scope, r, a.proof); code != "" {
				return nil, code
			}
		}
		return db.progress(r, now, cat), ""
	}
	return nil, invalid
}
