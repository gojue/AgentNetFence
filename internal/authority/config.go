// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/gojue/agentnetfence/internal/pemfile"
	"github.com/gojue/agentnetfence/internal/policy"
	"github.com/gojue/agentnetfence/internal/source"
	"github.com/gojue/agentnetfence/internal/statefile"
)

type node struct {
	ID          string `json:"node_id"`
	Fingerprint string `json:"fingerprint"`
}
type scope struct {
	Fingerprint string   `json:"fingerprint"`
	Tenants     []string `json:"tenants"`
	Nodes       []string `json:"nodes"`
	Policies    []string `json:"policies"`
}

type config struct {
	Cluster    string             `json:"cluster_id"`
	Listen     string             `json:"listen"`
	TLS        source.Credentials `json:"tls"`
	Nodes      []node             `json:"nodes"`
	Schedulers []scope            `json:"schedulers"`
	Catalog    string             `json:"catalog"`
	Ledger     string             `json:"ledger"`
	Evidence   string             `json:"evidence_dir"`
	Deny       []string           `json:"deny"`
	Internal   []string           `json:"internal"`
	Lease      int                `json:"lease_seconds"`
	Skew       int                `json:"skew_seconds"`
}

var errConfig = errors.New("invalid v2 server configuration or identity")
var errCatalog = errors.New("invalid or stale v2 policy catalog")
var errLedger = errors.New("invalid v2 ownership ledger")

func (c config) valid() bool {
	addr, err := netip.ParseAddrPort(c.Listen)
	if err != nil || addr.Port() == 0 || !id.MatchString(c.Cluster) || len(c.Nodes) == 0 || len(c.Schedulers) == 0 ||
		c.Deny == nil || c.Internal == nil || c.Lease < 1 || c.Lease > 30 || c.Skew < 1 || c.Skew > 60 {
		return false
	}
	for _, p := range []string{c.Ledger, c.Evidence, c.Catalog} {
		if !filepath.IsAbs(p) || p != filepath.Clean(p) {
			return false
		}
	}
	dir, err := os.Lstat(c.Evidence)
	if err != nil || !dir.IsDir() || dir.Mode().Perm() != 0700 {
		return false
	}
	seen := map[string]bool{}
	nodes := map[string]bool{}
	for _, n := range c.Nodes {
		if !id.MatchString(n.ID) || nodes[n.ID] || !fingerprint.MatchString(n.Fingerprint) || seen[n.Fingerprint] {
			return false
		}
		nodes[n.ID] = true
		seen[n.Fingerprint] = true
	}
	for _, s := range c.Schedulers {
		if !fingerprint.MatchString(s.Fingerprint) || seen[s.Fingerprint] {
			return false
		}
		seen[s.Fingerprint] = true
		for _, list := range [][]string{s.Tenants, s.Nodes, s.Policies} {
			if len(list) == 0 || !validIDs(list) {
				return false
			}
		}
		for _, n := range s.Nodes {
			if !nodes[n] {
				return false
			}
		}
	}
	return true
}

func bootstrap(path string) (config, *tls.Config, error) {
	var c config
	if statefile.Inspect(path, &c) != nil || !c.valid() {
		return c, nil, errConfig
	}
	root, e1 := pemfile.Read(c.TLS.Root, false)
	cert, e2 := pemfile.Read(c.TLS.Cert, false)
	secret, e3 := pemfile.Read(c.TLS.Key, true)
	defer clear(secret)
	pool := x509.NewCertPool()
	if e1 != nil || e2 != nil || e3 != nil || !pool.AppendCertsFromPEM(root) {
		return c, nil, errConfig
	}
	pair, err := tls.X509KeyPair(cert, secret)
	if err != nil {
		return c, nil, errConfig
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	now := time.Now()
	if err != nil || leaf.IsCA || !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageServerAuth) || now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return c, nil, errConfig
	}
	pair.Leaf = leaf
	return c, &tls.Config{Certificates: []tls.Certificate{pair}, ClientCAs: pool, ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS13, SessionTicketsDisabled: true}, nil
}

type approval struct {
	Tenant  string       `json:"tenant_id"`
	Policy  string       `json:"policy_id"`
	Version uint64       `json:"policy_version"`
	Rules   policy.Rules `json:"rules"`
	Refs    []string     `json:"credential_refs,omitempty"`
}
type floor struct {
	Version uint64 `json:"version"`
	Digest  string `json:"digest"`
	Revoked bool   `json:"revoked"`
}

type catalog map[string]approval

// Read only the independent approver's file. Missing entries revoke the
// policy. Reintroducing it requires a strictly newer, explicit approval.
func (c config) catalog(db *ledger) (catalog, error) {
	var src struct {
		Policies []approval `json:"policies"`
	}
	if statefile.Inspect(c.Catalog, &src) != nil || src.Policies == nil {
		return nil, errCatalog
	}
	base, err := policy.NewHostCatalog(nil, c.Deny, c.Internal)
	if err != nil {
		return nil, errCatalog
	}
	next := catalog{}
	floors := make(map[string]floor, len(db.Floors))
	for k, old := range db.Floors {
		old.Revoked = true
		floors[k] = old
	}
	for _, p := range src.Policies {
		k := key(p.Tenant, p.Policy)
		old := db.Floors[k]
		f := floor{Version: p.Version, Digest: key(p)}
		if !id.MatchString(p.Tenant) || !id.MatchString(p.Policy) || p.Version == 0 || p.Version < old.Version ||
			(p.Version == old.Version && (old.Revoked || old.Digest != f.Digest)) || next[k].Version != 0 ||
			!validIDs(p.Refs) || base.Authorize("", "", p.Rules) != nil {
			return nil, errCatalog
		}
		if p.Rules.TCP == nil {
			p.Rules.TCP = []policy.TCPRule{}
		}
		if p.Rules.Domains == nil {
			p.Rules.Domains = []string{}
		}
		if p.Rules.InternalDomains == nil {
			p.Rules.InternalDomains = []string{}
		}
		floors[k], next[k] = f, p
	}
	db.Floors = floors
	return next, nil
}

// Evidence lives in a private directory fed by the platform, outside the
// scheduling API. An evidence ID alone never proves fencing or VM shutdown.
func (c config) verify(t target, p proof) (evidence, bool) {
	var e evidence
	if statefile.Inspect(filepath.Join(c.Evidence, p.Evidence+".json"), &e) != nil {
		return e, false
	}
	return e, e.proofFields == p.proofFields && e.Cluster == c.Cluster && e.Tenant == t.Tenant && e.Sandbox == t.Sandbox && e.Operation == t.Operation && e.Network && e.Storage
}
