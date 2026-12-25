// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

// Package publication publishes explicit guest services through a separate
// mutual-TLS listener. No outbound grant creates inbound access.
package publication

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"syscall"
	"time"

	"github.com/gojue/agentnetfence/internal/pemfile"
	"github.com/gojue/agentnetfence/internal/policy"
	"github.com/gojue/agentnetfence/internal/strictjson"
)

type credentials struct {
	Root string `json:"root"`
	Cert string `json:"cert"`
	Key  string `json:"key"`
}
type visitor struct {
	Tenant      string `json:"tenant"`
	Fingerprint string `json:"fingerprint"`
}
type placement struct {
	Node   string `json:"node"`
	Tenant string `json:"tenant"`
	VM     string `json:"vm"`
	Run    string `json:"run"`
}
type service struct {
	placement
	IP        string    `json:"ip"`
	Ports     []uint16  `json:"ports"`
	ExpiresAt time.Time `json:"expires_at"`
}
type grant struct {
	placement
	Name        string    `json:"name"`
	Fingerprint string    `json:"fingerprint"`
	Port        uint16    `json:"port"`
	ExpiresAt   time.Time `json:"expires_at"`
}
type config struct {
	Generation      uint64      `json:"generation"`
	Listen          string      `json:"listen"`
	TLS             credentials `json:"tls"`
	Ledger          string      `json:"ledger"`
	ManagementPorts []uint16    `json:"management_ports"`
	Visitors        []visitor   `json:"visitors"`
	Services        []service   `json:"services"`
	Routes          []grant     `json:"routes"`
}
type key struct{ name, fingerprint string }
type target struct {
	placement
	addr netip.AddrPort
	end  time.Time
}
type snapshot struct {
	generation     uint64
	listen, ledger string
	tls            *tls.Config
	identity       [32]byte
	routes         map[key]target
}

var (
	id          = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)
	fingerprint = regexp.MustCompile(`^[a-f0-9]{64}$`)
	invalid     = errors.New("invalid inbound publication")
)

func digest(raw []byte) string {
	hash := sha256.Sum256(raw)
	return hex.EncodeToString(hash[:])
}

func load(path string) (*snapshot, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, invalid
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 {
		return nil, invalid
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Nlink != 1 || st.Uid != 0 && int(st.Uid) != os.Geteuid() {
		return nil, invalid
	}
	data, err := strictjson.Read(file)
	var c config
	if err != nil || strictjson.Decode(data, &c) != nil {
		return nil, invalid
	}
	return compile(c, time.Now())
}

func compile(c config, now time.Time) (*snapshot, error) {
	listen, err := netip.ParseAddrPort(c.Listen)
	if err != nil || !listen.Addr().Is4() || (!listen.Addr().IsGlobalUnicast() && !listen.Addr().IsLoopback()) ||
		listen.Port() == 0 || c.Generation == 0 || c.Generation == ^uint64(0) || c.Ledger == "" || c.ManagementPorts == nil ||
		c.Visitors == nil || c.Services == nil || c.Routes == nil {
		return nil, invalid
	}
	root, e1 := pemfile.Read(c.TLS.Root, false)
	cert, e2 := pemfile.Read(c.TLS.Cert, false)
	private, e3 := pemfile.Read(c.TLS.Key, true)
	defer clear(private)
	pool := x509.NewCertPool()
	if e1 != nil || e2 != nil || e3 != nil || !pool.AppendCertsFromPEM(root) {
		return nil, invalid
	}
	pair, err := tls.X509KeyPair(cert, private)
	if err != nil {
		return nil, invalid
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || leaf.IsCA || !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageServerAuth) ||
		now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return nil, invalid
	}
	pair.Leaf = leaf
	t := &tls.Config{Certificates: []tls.Certificate{pair}, ClientCAs: pool, ClientAuth: tls.RequireAndVerifyClientCert,
		MinVersion: tls.VersionTLS13, SessionTicketsDisabled: true}
	s := &snapshot{generation: c.Generation, listen: listen.String(), ledger: c.Ledger, tls: t,
		identity: sha256.Sum256(slices.Concat(root, cert)), routes: map[key]target{}}
	visitors := map[string]string{}
	for _, v := range c.Visitors {
		if !id.MatchString(v.Tenant) || !fingerprint.MatchString(v.Fingerprint) || visitors[v.Fingerprint] != "" {
			return nil, invalid
		}
		visitors[v.Fingerprint] = v.Tenant
	}
	// Explicit business ports are the only reachable backends. The local
	// scheduler also lists every deployment-specific management port.
	blocked := map[uint16]bool{2375: true, 2376: true, 2379: true, 2380: true, 3389: true, 5900: true, 6443: true, 10250: true, 10255: true}
	for _, port := range c.ManagementPorts {
		if port == 0 {
			return nil, invalid
		}
		blocked[port] = true
	}
	owners := map[string]service{}
	endpoints := map[netip.AddrPort]placement{}
	for _, v := range c.Services {
		ip, err := netip.ParseAddr(v.IP)
		// Production traffic goes only to dedicated private service IPs.
		// Loopback targets are restricted to a loopback-only listener.
		if err != nil || !ip.Is4() || !ip.IsPrivate() && !(listen.Addr().IsLoopback() && ip.IsLoopback()) ||
			!id.MatchString(v.Node) || !id.MatchString(v.Tenant) || !id.MatchString(v.VM) || !id.MatchString(v.Run) ||
			owners[v.VM].VM != "" || v.Ports == nil || !now.Before(v.ExpiresAt) {
			return nil, invalid
		}
		owners[v.VM] = v
		for _, port := range v.Ports {
			addr := netip.AddrPortFrom(ip, port)
			if port < 1024 || blocked[port] || addr == listen || endpoints[addr].VM != "" {
				return nil, invalid
			}
			endpoints[addr] = v.placement
		}
	}
	for _, r := range c.Routes {
		name, err := policy.CanonicalDomain(r.Name)
		v, ok := owners[r.VM]
		if err != nil || leaf.VerifyHostname(name) != nil || !ok || v.placement != r.placement ||
			visitors[r.Fingerprint] != r.Tenant || !now.Before(r.ExpiresAt) || r.ExpiresAt.After(v.ExpiresAt) {
			return nil, invalid
		}
		addr := netip.AddrPortFrom(netip.MustParseAddr(v.IP), r.Port)
		k := key{name, r.Fingerprint}
		if endpoints[addr] != v.placement || s.routes[k].VM != "" {
			return nil, invalid
		}
		s.routes[k] = target{v.placement, addr, r.ExpiresAt.UTC()}
	}
	return s, nil
}
