// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package node

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"time"

	"github.com/gojue/agentnetfence/internal/policy"
	"github.com/gojue/agentnetfence/internal/statefile"
	"github.com/gojue/agentnetfence/internal/strictjson"
)

// TemplateSource pins a local immutable catalog. It is deliberately absent
// from the remote bootstrap and grant formats.
type TemplateSource struct {
	Path    string `json:"path"`
	Scope   string `json:"scope"`
	Version uint64 `json:"version"`
	SHA256  string `json:"sha256"`
}

type templateDocument struct {
	Node    string          `json:"node"`
	Scope   string          `json:"scope"`
	Version uint64          `json:"version"`
	Tenants []policy.Tenant `json:"tenants"`
}

// Persist only the monotonic version and a binding to all source metadata.
// Source paths and template contents are never returned by status.
type templatePin struct {
	Version uint64 `json:"version"`
	Stamp   string `json:"stamp"`
}

func digestOf(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func canonicalDigest(s string) bool {
	if len(s) != sha256.Size*2 {
		return false
	}
	p, err := hex.DecodeString(s)
	return err == nil && hex.EncodeToString(p) == s
}

func (c Config) templatePin() *templatePin {
	if c.TemplateSource == nil {
		return nil
	}
	// A TemplateSource has only primitive fields, so encoding cannot fail.
	raw, _ := json.Marshal(c.TemplateSource)
	return &templatePin{Version: c.TemplateSource.Version, Stamp: digestOf(raw)}
}

func (p *templatePin) valid() bool { return p.Version > 0 && canonicalDigest(p.Stamp) }

func (p *templatePin) check(c Config) error {
	if p == nil {
		return nil
	}
	n := c.templatePin()
	if n == nil || n.Version < p.Version || n.Version == p.Version && n.Stamp != p.Stamp {
		return errors.New("cannot remove, replay or redefine a pinned catalog")
	}
	return nil
}

type resolvedCatalog struct {
	node     string
	ref      TemplateSource
	internal []string
	catalog  *policy.Catalog
}

func (r *resolvedCatalog) matches(c Config) bool {
	return r != nil && c.TemplateSource != nil && r.ref == *c.TemplateSource && r.node == c.Node &&
		slices.Equal(r.internal, c.Internal)
}

func (c Config) hasCatalog() bool { return c.Tenants != nil || c.TemplateSource != nil }

func (c Config) hostCatalog(deny []string) (*policy.Catalog, error) {
	if c.TemplateSource == nil && c.resolved == nil {
		return policy.NewHostCatalog(c.Tenants, deny, c.Internal)
	}
	if c.ManagementKeyID != "" || c.Tenants != nil || !c.resolved.matches(c) {
		return nil, errors.New("unresolved or mismatched local template source")
	}
	return c.resolved.catalog.WithExclusions(deny)
}

// Fetch once per explicit local refresh. Check that the dependency is still
// present and intact even on a compilation cache hit. A missing or replaced
// source cannot silently grant a new run permission from the last snapshot.
func (c *Config) resolveCatalog(m *Manager) error {
	if m != nil {
		if err := m.record.Template.check(*c); err != nil {
			return err
		}
	}
	if c.TemplateSource == nil {
		return nil
	}
	ref := *c.TemplateSource
	if c.Tenants != nil || c.ManagementKeyID != "" || !validID.MatchString(c.Node) ||
		!validID.MatchString(ref.Scope) || !filepath.IsAbs(ref.Path) || ref.Version == 0 || !canonicalDigest(ref.SHA256) {
		return errors.New("invalid or ambiguous template source")
	}
	if m != nil {
		m.catalogStats.Reads++
		m.releaseUnusedCatalog()
	}
	data, err := statefile.ReadBytes(ref.Path)
	if err != nil || digestOf(data) != ref.SHA256 {
		return errors.New("template source unavailable or digest mismatch")
	}
	if m != nil && m.cfg.resolved.matches(*c) {
		m.catalogStats.Reuses++
		c.resolved = m.cfg.resolved
		return nil
	}
	var doc templateDocument
	if err := strictjson.Decode(data, &doc); err != nil || doc.Node != c.Node || doc.Scope != ref.Scope ||
		doc.Version != ref.Version || doc.Tenants == nil {
		return errors.New("invalid template document, owner, scope or version")
	}
	if m != nil {
		m.catalogStats.Compilations++
	}
	catalog, err := policy.NewCatalog(doc.Tenants, c.Internal)
	if err != nil {
		return err
	}
	c.resolved = &resolvedCatalog{c.Node, ref, slices.Clone(c.Internal), catalog}
	return nil
}

// TemplateStats counts explicit refreshes and shared ceiling compilations
// for this process. Per-run validation and rule compilation are never shared.
type TemplateStats struct {
	Version      uint64 `json:"version"`
	Reads        uint64 `json:"reads"`
	Compilations uint64 `json:"compilations"`
	Reuses       uint64 `json:"reuses"`
	Subscribers  int    `json:"subscribers"`
}

// TemplateStats samples subscriptions from the same worker lifetimes that
// enforce revocation. Call only on the serial configuration loop.
func (m *Manager) TemplateStats() TemplateStats {
	s := m.catalogStats
	if m.cfg.TemplateSource == nil {
		return s
	}
	s.Version = m.cfg.TemplateSource.Version
	now := time.Now()
	for _, w := range m.active {
		if expired(w) || !activeAt(w.spec, now) {
			continue
		}
		if m.runs != nil {
			ctx := m.runs.RunContext(w.spec.VM, w.spec.Run)
			if ctx == nil || ctx.Err() != nil {
				continue
			}
		}
		s.Subscribers++
	}
	return s
}

func (m *Manager) releaseUnusedCatalog() {
	if m.cfg.resolved != nil && m.TemplateStats().Subscribers == 0 {
		m.cfg.resolved = nil
	}
}

type localSnapshot struct {
	manager *Manager
	path    string
}

// Local reads ordinary local snapshots and shares an immutable catalog only
// with live subscribers on this manager. The caller serializes Fetch and Apply.
func (m *Manager) Local(path string) localSnapshot { return localSnapshot{m, path} }

// Fetch resolves all dependencies synchronously. No delayed callback can
// install a policy after cancellation, withdrawal or a higher generation.
func (s localSnapshot) Fetch(ctx context.Context) (Config, error) {
	if err := ctx.Err(); err != nil {
		return Config{}, err
	}
	c, err := loadWithCache(s.path, s.manager)
	if err != nil {
		return Config{}, err
	}
	if err := ctx.Err(); err != nil {
		return Config{}, err
	}
	return c, nil
}
