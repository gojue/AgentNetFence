// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package node

import (
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"time"

	"github.com/gojue/agentnetfence/internal/statefile"
	"github.com/gojue/agentnetfence/internal/strictjson"
)

type identity struct {
	VM  string `json:"vm"`
	Run string `json:"run"`
}

// RunStatus is a redacted readback, never an authorization or credential.
type RunStatus struct {
	VM          string    `json:"vm"`
	Run         string    `json:"run"`
	Slot        string    `json:"slot"`
	Tenant      string    `json:"tenant,omitempty"`
	Environment string    `json:"environment,omitempty"`
	State       string    `json:"state"`
	Connections int       `json:"connections"`
	ExpiresAt   time.Time `json:"expires_at,omitzero"`
	Installed   uint64    `json:"installed,omitempty"`
}

// Receipt is a sample at Observed. An interrupted installation consumes its
// version but cannot be interpreted as a successful publication.
type Receipt struct {
	Templates   *TemplateStats `json:"templates,omitempty"`
	Kind        string         `json:"kind"`
	Node        string         `json:"node,omitempty"`
	Generation  uint64         `json:"generation"`
	Phase       string         `json:"phase"`
	Observed    time.Time      `json:"observed"`
	Runs        []RunStatus    `json:"runs"`
	AuditLost   uint64         `json:"audit_lost"`
	Quarantined []string       `json:"quarantined,omitempty"`
}

type record struct {
	Template *templatePin `json:"template_pin,omitempty"`
	Receipt
	Retired         []identity `json:"retired"`
	HasTenants      bool       `json:"has_tenants"`
	HasEnvironments bool       `json:"has_environments"`
	HasServices     bool       `json:"has_services"`
	HasExits        bool       `json:"has_exits"`
	HasResolvers    bool       `json:"has_resolvers"`
	HasTrust        bool       `json:"has_trust"`
}

const format = "anf-node-v1"

func (r record) validate() error {
	if r.Template != nil && (!r.HasTenants || r.Node == "" || !r.Template.valid()) {
		return errors.New("invalid template watermark")
	}
	if r.Kind != format || r.Runs == nil || r.Retired == nil || r.Observed.IsZero() ||
		r.Observed.After(time.Now().Add(time.Second)) || r.Node != "" && !validID.MatchString(r.Node) {
		return errors.New("invalid node checkpoint or unsafe clock")
	}
	switch r.Phase {
	case "new":
		if r.Generation != 0 || len(r.Runs)+len(r.Retired) > 0 {
			return errors.New("invalid initial checkpoint")
		}
	case "installing", "active", "offline", "stopped", "failed":
		if r.Generation == 0 {
			return errors.New("missing checkpoint generation")
		}
	default:
		return errors.New("unknown checkpoint phase")
	}
	for _, slot := range r.Quarantined {
		if slot == "" {
			return errors.New("invalid quarantined slot")
		}
	}
	for _, v := range r.Retired {
		if !validID.MatchString(v.VM) || !validID.MatchString(v.Run) {
			return errors.New("invalid retired identity")
		}
	}
	for _, v := range r.Runs {
		if !validID.MatchString(v.VM) || !validID.MatchString(v.Run) || v.Slot == "" || v.State == "" {
			return errors.New("invalid checkpoint run")
		}
	}
	return nil
}

// ReadReceipt reads the most recently committed sample, including shutdown
// and failure states. A receipt is not a liveness guarantee.
func ReadReceipt(path string) (Receipt, error) {
	data, err := statefile.ReadBytes(path)
	if err != nil {
		return Receipt{}, err
	}
	return DecodeReceipt(data)
}

// DecodeReceipt checks and redacts one local checkpoint from statefile.ReadBytes.
func DecodeReceipt(data []byte) (Receipt, error) {
	var r record
	if err := strictjson.Decode(data, &r); err != nil {
		return Receipt{}, err
	}
	if err := r.validate(); err != nil {
		return Receipt{}, err
	}
	return r.Receipt, nil
}

// OpenCheckpoint holds an exclusive writer lock for the entire serve lifetime.
// The lock file doubles as a first-use marker: losing only the data file must
// never reset a previously initialized node.
func (m *Manager) OpenCheckpoint(path string) error {
	if m.file != nil || m.cfg.Generation != 0 {
		return errors.New("checkpoint must precede serving")
	}
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		initial := record{Receipt: Receipt{Kind: format, Phase: "new", Observed: time.Now(), Runs: []RunStatus{}}, Retired: []identity{}}
		if err := statefile.Init(path, initial); err != nil {
			return err
		}
	}
	file, err := statefile.Open(path)
	if err != nil {
		return err
	}
	var prev record
	if err = file.Read(&prev); err == nil {
		err = prev.validate()
	}
	if err != nil {
		file.Close()
		return err
	}
	m.file = file
	m.record = prev
	return nil
}

// ReleaseCheckpoint is called only after all workers have drained.
func (m *Manager) ReleaseCheckpoint() error {
	if m.file == nil {
		return nil
	}
	defer func() { m.file = nil }()
	return m.file.Close()
}

func (m *Manager) persist(next record) error {
	if m.stateFailed {
		return errors.New("checkpoint storage unavailable")
	}
	if m.file != nil {
		if err := m.file.Write(next); err != nil {
			// A failed directory sync may already have published the next
			// generation. Never overwrite it with the previous watermark.
			m.stateFailed = true
			return fmt.Errorf("checkpoint: %w", err)
		}
	}
	m.record = next
	return nil
}

func (m *Manager) reserve(cfg Config) error {
	prev := m.record
	if cfg.Generation <= prev.Generation {
		return errors.New("generation must strictly increase across restarts")
	}
	if prev.Node != "" && cfg.Node != prev.Node {
		return errors.New("checkpoint belongs to a different node")
	}
	if prev.HasExits && cfg.Exits == nil || prev.HasServices && cfg.Services == nil ||
		prev.HasResolvers && cfg.Resolvers == nil || prev.HasTenants && !cfg.hasCatalog() ||
		prev.HasEnvironments && cfg.Environments == nil || prev.HasTrust && cfg.CA.Trust == "" {
		return errors.New("cannot drop an installed catalog or trust requirement")
	}
	if err := prev.Template.check(cfg); err != nil {
		return err
	}
	next := record{Template: cfg.templatePin(), Receipt: Receipt{Kind: format, Node: cfg.Node, Quarantined: slices.Clone(prev.Quarantined), Generation: cfg.Generation, Phase: "installing", Observed: time.Now(), Runs: []RunStatus{}},
		HasServices: cfg.Services != nil, HasExits: cfg.Exits != nil,
		HasResolvers: cfg.Resolvers != nil, HasTenants: cfg.hasCatalog(), HasEnvironments: cfg.Environments != nil, HasTrust: cfg.CA.Trust != "", Retired: append([]identity{}, prev.Retired...)}
	dead := map[identity]bool{}
	for _, v := range prev.Retired {
		dead[v] = true
	}
	retire := func(v identity) {
		if !dead[v] {
			dead[v] = true
			next.Retired = append(next.Retired, v)
		}
	}
	old := map[string]RunStatus{}
	for _, r := range prev.Runs {
		old[r.VM] = r
	}
	for _, b := range cfg.Bindings {
		if err := m.CheckSlot(b.Slot.NetNS); err != nil {
			return err
		}
		id := identity{b.VM, b.Run}
		if dead[id] && b.State != "retired" {
			return errors.New("retired run cannot be reactivated")
		}
		if o, ok := old[b.VM]; ok {
			if o.Run != b.Run {
				retire(identity{o.VM, o.Run})
			} else if o.Tenant != b.Tenant || o.Environment != b.Environment || o.Slot != b.Slot.NetNS {
				return errors.New("tenant, environment or slot cannot change within a run")
			}
		}
		delete(old, b.VM)
		if b.State == "retired" {
			retire(id)
		}
		next.Runs = append(next.Runs, RunStatus{VM: b.VM, Run: b.Run, Slot: b.Slot.NetNS, Tenant: b.Tenant, Environment: b.Environment, State: b.Phase(), ExpiresAt: b.ExpiresAt})
	}
	// An omission from a complete snapshot is a terminal withdrawal.
	// Temporary stops keep their binding and explicitly request paused.
	for _, r := range prev.Runs {
		if _, removed := old[r.VM]; removed {
			retire(identity{r.VM, r.Run})
		}
	}
	if err := m.persist(next); err != nil {
		return err
	}
	m.started = true
	return nil
}

// Sample reads only on the serial configuration loop. A stopped, isolated or
// expired worker cannot be reported as serving a live grant.
func (m *Manager) Sample(phase string) error {
	if m.record.Generation == 0 || !m.started {
		return nil
	}
	m.releaseUnusedCatalog()
	r := m.record
	if r.Template != nil {
		stats := m.TemplateStats()
		r.Templates = &stats
	}
	r.Phase, r.Observed, r.AuditLost = phase, time.Now(), m.Queue.Lost()
	r.Runs = append([]RunStatus{}, r.Runs...)
	for i := range r.Runs {
		row := &r.Runs[i]
		w := m.active[row.VM]
		row.Connections = 0
		switch {
		case phase == "failed" || phase == "stopped":
			row.State = phase
		case w != nil && w.isolated.Load():
			row.State = "isolated"
		case w != nil && !expired(w):
			row.State = "active"
			row.Installed = w.installed
			row.Connections = w.flows.Count()
		case row.State == "active" && !row.ExpiresAt.IsZero() && !r.Observed.Before(row.ExpiresAt):
			row.State = "expired"
		case row.State == "active":
			row.State = "inactive"
		}
	}
	return m.persist(r)
}

// Disconnect withdraws online-only work while ordinary remote leases keep
// their original independent deadlines. No removed worker may be recreated by
// an identical poll. Offline mode never installs, extends or caches a grant.
func (m *Manager) Disconnect() error {
	now := time.Now()
	for _, w := range m.active {
		b := w.spec
		if b.ExpiresAt.IsZero() || !now.Before(b.ExpiresAt) || b.OnlineOnly || b.Environment != "" {
			w.cancel()
		}
	}
	for id, w := range m.active {
		b := w.spec
		if b.ExpiresAt.IsZero() || !now.Before(b.ExpiresAt) || b.OnlineOnly || b.Environment != "" {
			m.wait(w)
			delete(m.active, id)
		}
	}
	if m.cleanupErr != nil {
		return m.cleanupErr
	}
	return m.Sample("offline")
}

// CheckSlot rejects reuse before takeover can touch a quarantined namespace.
func (m *Manager) CheckSlot(slot string) error {
	if slices.Contains(m.record.Quarantined, slot) {
		return fmt.Errorf("slot %q quarantined after cleanup failure", slot)
	}
	return nil
}

// CleanupError reports failures after draining, including failed persistence.
func (m *Manager) CleanupError() error { return m.cleanupErr }

func (w *worker) closeSockets() {
	check := func(err error) {
		if err != nil && !errors.Is(err, net.ErrClosed) {
			w.closeErr = errors.Join(w.closeErr, err)
		}
	}
	check(w.listener.Close())
	if w.dns != nil {
		check(w.dns.Close())
	}
}

func (m *Manager) discard(w *worker) error {
	w.closeSockets()
	return m.checkCleanup(w)
}

func (m *Manager) wait(w *worker) error {
	<-w.stopped
	return m.checkCleanup(w)
}

// Only the serial manager writes the quarantine list. The worker shutdown
// path runs independently of caller cancellation and publishes via stopped.
func (m *Manager) checkCleanup(w *worker) error {
	if w.closeErr == nil {
		return nil
	}
	slot := w.spec.Slot.NetNS
	r := m.record
	r.Quarantined = append(slices.Clone(r.Quarantined), slot)
	r.Phase, r.Observed = "failed", time.Now()
	err := errors.Join(fmt.Errorf("slot %q cleanup: %w", slot, w.closeErr), m.persist(r))
	m.cleanupErr = errors.Join(m.cleanupErr, err)
	return err
}

// NewRunManager isolates one dynamically attached run while preserving the
// parent's tenant and node admission caps. All siblings use one pinned set
// of resource limits for their entire lifetime.
func (m *Manager) NewRunManager(runs Lifetimes) *Manager {
	child := NewForRuns(runs)
	child.pool, child.shared = m.pool, m.shared
	return child
}

// InstalledGeneration identifies the effective rules used for audit. An
// equivalent lease extension acknowledges a newer generation without
// replacing the gateway or changing the version attached to open streams.
func (m *Manager) InstalledGeneration(vm string) uint64 {
	w := m.active[vm]
	if w == nil || expired(w) {
		return 0
	}
	return w.installed
}
