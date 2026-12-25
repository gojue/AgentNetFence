// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package node

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/gojue/agentnetfence/internal/budget"
	"github.com/gojue/agentnetfence/internal/egress"
	"github.com/gojue/agentnetfence/internal/ingress"
	"github.com/gojue/agentnetfence/internal/issuer"
	"github.com/gojue/agentnetfence/internal/logging"
	"github.com/gojue/agentnetfence/internal/policy"
	"github.com/gojue/agentnetfence/internal/proxy"
	"github.com/gojue/agentnetfence/internal/statefile"
)

// Lifetimes maps a trusted process identity to a context derived from the
// serving context. A missing run must return nil and a retired one stays done.
type Lifetimes interface {
	RunContext(vm, run string) context.Context
}

// Manager has one owner: the configuration loop. No endpoint accepts
// guest-provided VM IDs. Run replacement drains every connection. Policy
// changes retain only flows that still have their original authorization.
type Manager struct {
	catalogStats TemplateStats
	stateFailed  bool
	cleanupErr   error
	started      bool
	checkTrust   chan struct{}
	safety       atomic.Pointer[trustBoundary]
	Queue        *logging.Queue
	file         *statefile.File
	record       record
	cfg          Config
	local        []string
	active       map[string]*worker
	pool         *budget.Pool
	open         func(ingress.Slot) (net.Listener, error)
	openDNS      func(ingress.Slot) (*net.UDPConn, error)
	verify       func(context.Context) error
	check        func(Config) error
	shared       chan struct{}
	logger       logging.Logger
	runs         Lifetimes
}

type worker struct {
	installed    uint64
	closeErr     error // published by closing stopped
	unassigned   atomic.Int64
	spec         Binding
	lease        *time.Timer
	gateway      *proxy.Gateway
	flows        *proxy.Sessions
	listener     net.Listener
	dns          *net.UDPConn
	cancel       context.CancelFunc
	stopped      chan struct{}
	wg           sync.WaitGroup
	account      *budget.Account
	isolated     atomic.Bool
	quotaWarning atomic.Int64
}

// New creates an empty manager. Only Apply may activate a binding.
func New() *Manager {
	return &Manager{checkTrust: make(chan struct{}, 1), active: map[string]*worker{}, pool: budget.New(budget.Config{}),
		open: ingress.Slot.Listen, openDNS: ingress.Slot.ListenDNS, shared: make(chan struct{}, 4096), logger: logging.New(os.Stderr)}
}

// SetAudit reserves a separate bounded queue for lifecycle events. Configure
// this before serving so even a blocked log pipe cannot delay cancellation.
func (m *Manager) SetAudit(q *logging.Queue) {
	m.Queue, m.logger = q, q.Control()
}

// NewForRuns additionally binds each worker to a host process lifetime.
func NewForRuns(runs Lifetimes) *Manager {
	m := New()
	m.runs = runs
	return m
}

// ManagedIngress supplies sockets opened in the verified namespace, plus a
// final readback after bind and before any new worker can forward data.
type ManagedIngress interface {
	Listen(ingress.Slot) (net.Listener, error)
	ListenDNS(ingress.Slot) (*net.UDPConn, error)
	Verify(context.Context) error
}

// NewManaged enforces the scheduler's mapping on every policy replacement.
func NewManaged(runs interface {
	Lifetimes
	CheckBindings(Config) error
}, network ManagedIngress) *Manager {
	m := NewForRuns(runs)
	m.SetIngress(runs.CheckBindings, network)
	return m
}

// SetIngress attaches a prepared network before the first activation. The
// caller must own the checkpoint lock before changing any host network state.
func (m *Manager) SetIngress(check func(Config) error, network ManagedIngress) {
	m.check = check
	m.open, m.openDNS, m.verify = network.Listen, network.ListenDNS, network.Verify
}

// Active excludes quarantined slots even while their last flows are draining.
func (m *Manager) Active() int {
	n := 0
	for _, w := range m.active {
		if !expired(w) {
			n++
		}
	}
	return n
}

// Close stops and drains all workers before the orchestrator is allowed to reuse the slot.
func (m *Manager) Close() {
	m.cfg.resolved = nil
	for _, w := range m.active {
		w.cancel()
	}
	for id, w := range m.active {
		m.wait(w)
		delete(m.active, id)
	}
}

// LocalIPs collects host addresses to exclude from each slot's destinations.
func LocalIPs() ([]string, error) {
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	var ips []string
	for _, a := range addresses {
		if ip, ok := a.(*net.IPNet); ok {
			ips = append(ips, ip.IP.String())
		}
	}
	sort.Strings(ips)
	return ips, nil
}

// Audit labels are never an authorization input. For legacy snapshots the
// local label identifies the requested binding, independent of lease renewals.
// The node, run and installed version identify the full platform boundaries.
func (b Binding) auditPolicyID() string {
	if b.PolicyID != "" {
		return b.PolicyID
	}
	b.ExpiresAt = time.Time{}
	raw, _ := json.Marshal(b)
	return fmt.Sprintf("local-%x", sha256.Sum256(raw))
}

func (m *Manager) gateway(b Binding, p *policy.Policy, signer proxy.Signer, generation uint64, nodeID string) *proxy.Gateway {
	// Avoid retaining the whole snapshot from the audit callback.
	vm, run := b.VM, b.Run
	// Only fixed internal event names have counters. Do not let repeated
	// over-budget datagrams monopolize the shared decision log.
	limits := map[string]*atomic.Int64{
		"dns_limit": {}, "tls_limit": {}, "request_limit": {}, "bandwidth_limit": {},
	}
	g := &proxy.Gateway{Exit: b.exit, Services: b.services, Policy: p, DNS: b.DNSAddress(), Signer: signer, Budget: m.pool.For(b.Tenant, vm, run),
		Audit: func(event string, dst netip.AddrPort) {
			if last := limits[event]; last != nil && !firstThisSecond(last) {
				return
			}
			m.logger.Decision(vm, run, generation, event, dst.Port())
		}}
	if trace := m.Queue.For(vm, run, generation); trace != nil {
		policyID, tenant := b.auditPolicyID(), b.Tenant
		g.Trace = func(t logging.Traffic) {
			t.PolicyID, t.NodeID, t.TenantID = policyID, nodeID, tenant
			if last := limits[t.Event]; !t.Closed && last != nil && !firstThisSecond(last) {
				return
			}
			trace(t)
		}
	}
	return g
}

// Apply accepts only full snapshots. An error is fatal for the caller:
// any partially changed generation must be closed rather than rolled back.
func (m *Manager) Apply(parent context.Context, cfg Config, local []string) (err error) {
	defer func() {
		if err != nil {
			m.Close()
			err = errors.Join(err, m.cleanupErr)
		}
	}()
	if err := parent.Err(); err != nil {
		return err
	}
	if m.check != nil {
		if err := m.check(cfg); err != nil {
			return err
		}
	}
	if cfg.Generation <= m.cfg.Generation {
		return errors.New("generation must strictly increase")
	}
	// Dropping an installed ceiling must not silently switch to legacy mode.
	if m.cfg.hasCatalog() && !cfg.hasCatalog() {
		return errors.New("cannot remove tenant catalog during reload")
	}
	// Callers may reuse their input after Apply. An aliased comparison
	// would miss an in-place revocation on the next generation.
	cfg.Exits = egress.Clone(cfg.Exits)
	cfg.Services = proxy.CloneServices(cfg.Services)
	cfg.Resolvers = cfg.Resolvers.Clone()
	cfg.Relays = slices.Clone(cfg.Relays)
	cfg.Environments = CloneEnvironments(cfg.Environments)
	cfg.Deny = slices.Clone(cfg.Deny)
	cfg.Internal = slices.Clone(cfg.Internal)
	cfg.Tenants = policy.CloneTenants(cfg.Tenants)
	if err := m.record.Template.check(cfg); err != nil {
		return err
	}
	if cfg.TemplateSource != nil {
		ref := *cfg.TemplateSource
		cfg.TemplateSource = &ref
	}
	cfg.Bindings = slices.Clone(cfg.Bindings)
	for i := range cfg.Bindings {
		cfg.Bindings[i].CredentialRefs = slices.Clone(cfg.Bindings[i].CredentialRefs)
		cfg.Bindings[i].Rules = cfg.Bindings[i].Rules.Clone()
	}
	if err := cfg.bindServices(); err != nil {
		return err
	}
	policies, err := cfg.compile(local)
	if err != nil {
		return err
	}
	dns, err := cfg.Resolvers.Compile()
	if err != nil {
		return err
	}
	trust := &trustBoundary{local: slices.Clone(local), node: cfg.Node, ca: cfg.CA}
	var signer proxy.Signer
	if cfg.CA.Cert != "" {
		trust.issuer, err = issuer.Load(cfg.CA.Cert, cfg.CA.Key)
		if err != nil {
			return err
		}
		if trust.issuer.PublicKeyID() == cfg.ManagementKeyID {
			return errors.New("proxy and management credentials share a key")
		}
		if err := trust.verify(time.Now()); err != nil {
			return err
		}
		signer = trust.issuer
	}
	desired := make(map[string]Binding)
	parents := make(map[string]context.Context, len(cfg.Bindings))
	for _, b := range cfg.Bindings {
		lifetime := parent
		if m.runs != nil {
			lifetime = m.runs.RunContext(b.VM, b.Run)
			if lifetime == nil {
				return errors.New("missing monitored runtime identity")
			}
			if lifetime.Err() != nil {
				// An authenticated but late update cannot resurrect a dead VMM.
				delete(policies, b.VM)
				continue
			}
		}
		parents[b.VM] = lifetime
		if !b.Enabled() {
			delete(policies, b.VM)
			continue
		}
		if b.HasDomains() && signer == nil {
			return errors.New("serve requires a host intermediate CA for domain rules")
		}
		if !b.ExpiresAt.IsZero() && !b.ExpiresAt.After(time.Now()) {
			return fmt.Errorf("expired run for %s", b.VM)
		}
		desired[b.VM] = b
	}
	drain := willDrain(m.cfg, cfg)
	sameBoundary := slices.Equal(cfg.Relays, m.cfg.Relays) && reflect.DeepEqual(cfg.Environments, m.cfg.Environments) && slices.Equal(cfg.Deny, m.cfg.Deny) && slices.Equal(cfg.Internal, m.cfg.Internal) &&
		slices.Equal(local, m.local)
	// Stop lost permissions before staging sockets. A live connection may only
	// follow a new grant within the same run, ingress, trust and lease lifetime.
	renewals := make(map[*worker]time.Time)
	updates := make(map[*worker]Binding)
	started := time.Now()
	var revoked proxy.Revocation
	for id, w := range m.active {
		b, ok := desired[id]
		if ok && !drain && sameRun(w.spec, b) && !expired(w) && sameIssuer(w.gateway.Signer, signer) {
			changed := !sameBoundary || !sameGrant(w.spec, b)
			if !changed || w.flows.Restrict(policies[id], &revoked) {
				if changed || w.spec.PolicyID != b.PolicyID || m.cfg.Node != cfg.Node {
					updates[w] = b
				}
				if !b.ExpiresAt.Equal(w.spec.ExpiresAt) {
					renewals[w] = b.ExpiresAt
				}
				delete(desired, id)
				continue
			}
		} else {
			w.flows.Restrict(nil, &revoked)
		}
		w.cancel()
	}
	// Revoke first. A slow checkpoint must never delay withdrawal.
	if err := m.reserve(cfg); err != nil {
		return err
	}
	// A stuck response must not leave revoked permissions live on another
	// run. On timeout the caller closes the whole group, never acknowledges.
	drainCtx, stopDrain := context.WithTimeout(parent, 5*time.Second)
	err = revoked.Wait(drainCtx)
	stopDrain()
	if err != nil {
		return fmt.Errorf("drain revoked sessions: %w", err)
	}
	for id, w := range m.active {
		if b, pending := desired[id]; pending || policies[id] == nil {
			if err := m.wait(w); err != nil {
				delete(m.active, id)
				return err
			}
			// Keep only an already quarantined, identical run and slot as
			// a marker until its replacement is committed or it is removed.
			if pending && w.isolated.Load() && w.spec.Run == b.Run && w.spec.Slot == b.Slot {
				continue
			}
			delete(m.active, id)
		}
	}
	// Bind every changed slot first. A later bind failure must not
	// briefly expose a new permission on a previously bound slot.
	staged := make([]*worker, 0, len(desired))
	defer func() {
		for _, w := range staged {
			m.discard(w)
		}
	}()
	for _, b := range desired {
		if parent.Err() != nil {
			return parent.Err()
		}
		if parents[b.VM].Err() != nil {
			continue
		}
		listener, e := m.open(b.Slot)
		if e != nil {
			if parents[b.VM].Err() != nil || m.stillIsolated(b, "tcp", e) {
				continue
			}
			return fmt.Errorf("%s listen: %w", b.VM, e)
		}
		gw := m.gateway(b, policies[b.VM], signer, cfg.Generation, cfg.Node)
		gw.Resolver, gw.HTTP2 = dns, cfg.HTTP2
		w := &worker{spec: b, installed: cfg.Generation, gateway: gw, flows: proxy.NewSessions(gw), listener: listener, stopped: make(chan struct{}),
			account: gw.Budget}
		if b.Slot.DNS != "" {
			w.dns, e = m.openDNS(b.Slot)
			if e != nil {
				if err := m.discard(w); err != nil {
					return err
				}
				if parents[b.VM].Err() != nil || m.stillIsolated(b, "udp", e) {
					continue
				}
				return fmt.Errorf("%s dns: %w", b.VM, e)
			}
		}
		staged = append(staged, w)
	}
	if m.verify != nil && len(desired) > 0 {
		if err := m.verify(parent); err != nil {
			return err
		}
	}
	// The last trust read may block. Never extend an existing lease before
	// it succeeds. Re-evaluate all deadlines after the read, including the
	// earlier deadline of the certificate and its host assignment.
	var trustEnd time.Time
	if trust.issuer != nil {
		trustEnd, err = trust.issuer.VerifyHostUntil(trust.node, trust.ca.Trust, time.Now())
		if err != nil {
			return err
		}
		if !time.Now().Before(trustEnd) {
			return errors.New("signing authorization expired while preparing")
		}
	}
	if err := parent.Err(); err != nil {
		return err
	}
	for _, w := range staged {
		if end := w.spec.ExpiresAt; !end.IsZero() && !end.After(time.Now()) {
			return fmt.Errorf("expired while preparing %s", w.spec.VM)
		}
	}
	// Commit extensions only after every changed slot is ready. Stop returning
	// false means expiration already won. Never revive that worker.
	for w, end := range renewals {
		if !w.spec.ExpiresAt.After(time.Now()) || !w.lease.Stop() {
			// An exit or a listener fault can cancel the worker while a
			// neighboring socket is staged. Never renew that worker.
			if parent.Err() == nil && (parents[w.spec.VM].Err() != nil || w.isolated.Load()) {
				continue
			}
			return errors.New("lease expired during renewal")
		}
		w.spec.ExpiresAt = end
		w.lease.Reset(time.Until(end))
		if parents[w.spec.VM].Err() != nil || w.isolated.Load() {
			w.lease.Stop()
		}
	}
	if err := parent.Err(); err != nil {
		return err
	}
	// No expansion becomes visible until all new sockets and leases are ready.
	// Existing flows keep their reservations, even when a cap is reduced.
	m.safety.Store(trust)
	select {
	case m.checkTrust <- struct{}{}:
	default:
	}
	m.pool.Reconfigure(cfg.Limits)
	for w, b := range updates {
		if parents[b.VM].Err() != nil {
			continue
		}
		gw := m.gateway(b, policies[b.VM], signer, cfg.Generation, cfg.Node)
		gw.Resolver, gw.HTTP2 = dns, cfg.HTTP2
		w.spec.PolicyID = b.PolicyID
		w.spec.Rules, w.spec.Template, w.spec.OnlineOnly, w.spec.State = b.Rules, b.Template, b.OnlineOnly, b.State
		w.installed = cfg.Generation
		w.gateway = gw
		w.flows.Publish(gw)
	}
	for len(staged) > 0 {
		w := staged[0]
		b := w.spec
		now := time.Now()
		if !b.ExpiresAt.IsZero() && !now.Before(b.ExpiresAt) || !trustEnd.IsZero() && !now.Before(trustEnd) {
			return errors.New("expired before worker activation")
		}
		staged = staged[1:]
		if parents[b.VM].Err() != nil {
			if err := m.discard(w); err != nil {
				return err
			}
			continue
		}
		ctx, cancel := context.WithCancelCause(parents[b.VM])
		w.cancel = func() { cancel(context.Canceled) }
		if !b.ExpiresAt.IsZero() {
			w.lease = time.AfterFunc(time.Until(b.ExpiresAt), func() { cancel(context.DeadlineExceeded) })
		}
		m.active[b.VM] = w
		m.start(ctx, w)
	}
	staged = nil
	m.cfg = cfg
	m.releaseUnusedCatalog()
	m.local = slices.Clone(local)
	if err := m.Sample("active"); err != nil {
		return err
	}
	if n, kept := revoked.Counts(); n != 0 || kept != 0 {
		m.logger.Info().Uint64("generation", cfg.Generation).Int("revoked", n).Int("retained", kept).
			Int64("elapsed_us", time.Since(started).Microseconds()).Msg("revocation complete")
	}
	return nil
}

// Changes to transport or trust cannot preserve already negotiated sessions.
func willDrain(old, next Config) bool {
	return old.CA != next.CA || old.HTTP2 != next.HTTP2 || !reflect.DeepEqual(old.Resolvers, next.Resolvers)
}

// A shortened, removed or newly imposed deadline always drains the old run.
func sameRun(old, next Binding) bool {
	return reflect.DeepEqual(old.exit, next.exit) && reflect.DeepEqual(old.services, next.services) && slices.Equal(old.CredentialRefs, next.CredentialRefs) && old.VM == next.VM && old.Run == next.Run && old.Slot == next.Slot &&
		(next.ExpiresAt.Equal(old.ExpiresAt) || !old.ExpiresAt.IsZero() && next.ExpiresAt.After(old.ExpiresAt))
}

// Equivalent renewal does not disturb pending handshakes or active flows.
func sameGrant(old, next Binding) bool {
	// An audit label change refreshes tracing without revoking unclassified flows.
	next.PolicyID = old.PolicyID
	if !old.ExpiresAt.IsZero() && next.ExpiresAt.After(old.ExpiresAt) {
		next.ExpiresAt = old.ExpiresAt
	}
	return reflect.DeepEqual(old, next)
}

func expired(w *worker) bool {
	if w.isolated.Load() {
		return true
	}
	select {
	case <-w.stopped:
		return true
	default:
		return false
	}
}

func sameIssuer(a, b proxy.Signer) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.(*issuer.Issuer).SameCertificate(b.(*issuer.Issuer))
}

func (m *Manager) start(ctx context.Context, w *worker) {
	guest := netip.MustParseAddr(w.spec.Slot.GuestIP)
	w.wg.Go(func() {
		retries := 0
		for {
			c, err := w.listener.Accept()
			if err != nil {
				if m.retry(ctx, w, "tcp", err, &retries) {
					continue
				}
				return
			}
			retries = 0
			src, ok := c.RemoteAddr().(*net.TCPAddr)
			dst, valid := c.LocalAddr().(*net.TCPAddr)
			if ctx.Err() != nil || !ok || !valid || src.AddrPort().Addr().Unmap() != guest {
				if ctx.Err() == nil && firstThisSecond(&w.unassigned) {
					m.Queue.Unassigned(w.spec.VM, w.spec.Run, "tcp")
				}
				c.Close()
				continue
			}
			release, admitted := m.admit(w, "tcp_limit", w.account.TryTCP)
			if !admitted {
				c.Close()
				continue
			}
			a := dst.AddrPort()
			handle := w.flows.Accept(ctx, c, netip.AddrPortFrom(a.Addr().Unmap(), a.Port()))
			w.wg.Go(func() {
				defer release()
				handle()
			})
		}
	})
	if w.dns != nil {
		w.wg.Go(func() {
			var buf [4097]byte
			retries := 0
			for {
				n, addr, err := w.dns.ReadFromUDPAddrPort(buf[:])
				if err != nil {
					if m.retry(ctx, w, "udp", err, &retries) {
						continue
					}
					return
				}
				retries = 0
				if ctx.Err() != nil || addr.Addr().Unmap() != guest || n > 4096 {
					if ctx.Err() == nil && addr.Addr().Unmap() != guest && firstThisSecond(&w.unassigned) {
						m.Queue.Unassigned(w.spec.VM, w.spec.Run, "udp")
					}
					continue
				}
				release, admitted := m.admit(w, "dns_limit", w.account.TryDNS)
				if !admitted {
					continue
				}
				packet := slices.Clone(buf[:n])
				handle := w.flows.Query(ctx, packet, func(ans []byte) {
					if w.dns.SetWriteDeadline(time.Now().Add(time.Second)) == nil {
						_, _ = w.dns.WriteToUDPAddrPort(ans, addr)
					}
				})
				w.wg.Go(func() {
					defer release()
					handle()
				})
			}
		})
	}
	go func() {
		<-ctx.Done()
		if w.lease != nil {
			w.lease.Stop()
		}
		w.closeSockets()
		w.wg.Wait()
		if context.Cause(ctx) == context.DeadlineExceeded {
			m.logger.RunExpired(w.spec.VM, w.spec.Run)
		}
		close(w.stopped)
	}()
}

// retry handles only a verified slot's receive path. Authority, inventory,
// initial bind and shared network verification failures still stop the group.
func (m *Manager) retry(ctx context.Context, w *worker, transport string, err error, retries *int) bool {
	if ctx.Err() != nil {
		return false
	}
	if *retries < 6 && transient(err) {
		delay := 5 * time.Millisecond << *retries
		*retries++
		select {
		case <-ctx.Done():
			return false
		case <-time.After(delay):
			return ctx.Err() == nil
		}
	}
	if w.isolated.CompareAndSwap(false, true) {
		w.cancel()
		m.logger.Error().Str("event", "listener_isolated").Str("vm", w.spec.VM).Str("run", w.spec.Run).
			Str("transport", transport).Int("retries", *retries).Msg("run isolated")
	}
	return false
}

// Reopening a previously drained slot may still hit the same resource
// pressure. Never apply this exception to a new slot, a handoff or a failure
// of ownership or trust. Managed ingress still requires the shared readback.
func (m *Manager) stillIsolated(b Binding, transport string, err error) bool {
	w := m.active[b.VM]
	if w == nil || !w.isolated.Load() || !exhausted(err) {
		return false
	}
	m.logger.Error().Str("event", "listener_unavailable").Str("vm", b.VM).Str("run", b.Run).
		Str("transport", transport).Msg("run remains isolated")
	return true
}

func exhausted(err error) bool {
	return errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE) ||
		errors.Is(err, syscall.ENOBUFS) || errors.Is(err, syscall.ENOMEM)
}

func transient(err error) bool {
	var temporary interface{ Temporary() bool }
	return exhausted(err) ||
		errors.Is(err, syscall.EINTR) || errors.Is(err, syscall.EAGAIN) ||
		errors.Is(err, syscall.ECONNABORTED) || errors.As(err, &temporary) && temporary.Temporary()
}

// Keep the original combined 4096 slot ceiling across TCP and UDP. Acquire
// before allocating packet copies or starting goroutines. Control-plane work
// never waits for a guest reservation.
func (m *Manager) admit(w *worker, event string, reserve func() (func(), bool)) (func(), bool) {
	select {
	case m.shared <- struct{}{}:
		if release, ok := reserve(); ok {
			return func() { release(); <-m.shared }, true
		}
		<-m.shared
	default:
	}
	// Rate-limit per worker so a flood of dropped datagrams cannot flood logs.
	if firstThisSecond(&w.quotaWarning) {
		m.logger.Warn().Str("event", event).Str("vm", w.spec.VM).Str("run", w.spec.Run).Str("action", "deny").Str("reason_code", "QUOTA_EXCEEDED").Str("stage", "budget").Msg("admission denied")
	}
	return nil, false
}

func firstThisSecond(last *atomic.Int64) bool {
	now := time.Now().Unix()
	prev := last.Load()
	return prev != now && last.CompareAndSwap(prev, now)
}
