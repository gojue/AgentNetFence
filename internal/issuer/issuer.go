// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

// Package issuer issues short-lived TLS server certificates for an approved
// destination using a host-local intermediate CA. It never writes keys to disk.
package issuer

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/gojue/agentnetfence/internal/pemfile"
)

const (
	cacheLimit = 256
	leafTTL    = 15 * time.Minute
	renewEarly = time.Minute
)

// Issuer is safe for concurrent use. Replace it on CA rotation.
type Issuer struct {
	ca    tls.Certificate
	roots *x509.CertPool
	now   func() time.Time

	signMu sync.Mutex // Bound concurrent key generation on cache misses.
	mu     sync.Mutex
	cache  map[string]*tls.Certificate
	order  []string // FIFO, ordered by issuance time.
}

// SameCertificate allows unaffected VM workers to survive a policy reload.
func (i *Issuer) SameCertificate(other *Issuer) bool {
	return i != nil && other != nil && bytes.Equal(i.ca.Leaf.Raw, other.ca.Leaf.Raw)
}

// Load expects one intermediate certificate and its unencrypted PEM key.
// Provisioning must authenticate the intermediate and bind it to this host.
// Without a configured root, this component cannot establish that provenance.
func Load(certPath, keyPath string) (*Issuer, error) {
	certPEM, err := pemfile.Read(certPath, false)
	if err != nil {
		return nil, fmt.Errorf("read intermediate: %w", err)
	}
	keyPEM, err := pemfile.Read(keyPath, true)
	if err != nil {
		return nil, fmt.Errorf("read signing key: %w", err)
	}
	defer clear(keyPEM)
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("load intermediate key pair: %w", err)
	}
	ca, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, err
	}
	pair.Leaf = ca
	if !ca.BasicConstraintsValid || !ca.IsCA || ca.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil, errors.New("intermediate must be authorized for certificate signing")
	}
	if bytes.Equal(ca.RawIssuer, ca.RawSubject) || ca.CheckSignature(ca.SignatureAlgorithm, ca.RawTBSCertificate, ca.Signature) == nil {
		return nil, errors.New("self-issued or self-signed CA is forbidden")
	}
	if len(ca.UnhandledCriticalExtensions) > 0 || !allowsServerAuth(ca) {
		return nil, errors.New("intermediate does not support TLS server issuance")
	}
	if !validAt(ca, time.Now()) {
		return nil, errors.New("intermediate is outside its validity period")
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	return &Issuer{ca: pair, roots: roots, now: time.Now, cache: make(map[string]*tls.Certificate)}, nil
}

func allowsServerAuth(ca *x509.Certificate) bool {
	if len(ca.ExtKeyUsage)+len(ca.UnknownExtKeyUsage) == 0 {
		return true
	}
	for _, usage := range ca.ExtKeyUsage {
		if usage == x509.ExtKeyUsageAny || usage == x509.ExtKeyUsageServerAuth {
			return true
		}
	}
	return false
}

func validAt(cert *x509.Certificate, now time.Time) bool {
	return !now.Before(cert.NotBefore) && now.Before(cert.NotAfter)
}

// Certificate requires a canonical, already authorized DNS name. Callers must
// check current policy even on cache hits and treat the result as read-only.
func (i *Issuer) Certificate(host string) (*tls.Certificate, error) {
	if !validName(host) {
		return nil, errors.New("expected a single canonical DNS name")
	}
	if cert := i.lookup(host); cert != nil {
		return cert, nil
	}
	i.signMu.Lock()
	defer i.signMu.Unlock()
	if cert := i.lookup(host); cert != nil {
		return cert, nil
	}
	now := i.now()
	ca := i.ca.Leaf
	if !validAt(ca, now) {
		return nil, errors.New("intermediate is outside its validity period")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	start, end := now.Add(-time.Minute), now.Add(leafTTL)
	if start.Before(ca.NotBefore) {
		start = ca.NotBefore
	}
	if end.After(ca.NotAfter) {
		end = ca.NotAfter
	}
	// Go 1.24+ generates a random serial number for a nil SerialNumber.
	template := &x509.Certificate{
		NotBefore: start, NotAfter: end,
		DNSNames:              []string{host},
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca, &key.PublicKey, i.ca.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("sign TLS leaf: %w", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	// Enforce the intermediate's name constraints before publishing a leaf.
	checkTime := i.now()
	if !validAt(leaf, checkTime) {
		return nil, errors.New("leaf expired or clock changed while signing")
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: i.roots, DNSName: host, CurrentTime: checkTime}); err != nil {
		return nil, fmt.Errorf("verify issued TLS leaf: %w", err)
	}
	cert := &tls.Certificate{Certificate: [][]byte{der, ca.Raw}, PrivateKey: key, Leaf: leaf}
	i.mu.Lock()
	defer i.mu.Unlock()
	if len(i.order) == cacheLimit {
		i.evict()
	}
	i.cache[host] = cert
	i.order = append(i.order, host)
	return cert, nil
}

func (i *Issuer) lookup(host string) *tls.Certificate {
	i.mu.Lock()
	defer i.mu.Unlock()
	now := i.now()
	// A wall-clock rollback can invalidate a newer entry before the oldest.
	if cert := i.cache[host]; cert != nil && now.Before(cert.Leaf.NotBefore) {
		clear(i.cache)
		i.order = nil
	}
	// All leaves have the same lifetime, capped by this CA's expiration.
	for len(i.order) != 0 {
		leaf := i.cache[i.order[0]].Leaf
		if validAt(leaf, now) && (now.Add(renewEarly).Before(leaf.NotAfter) || leaf.NotAfter.Equal(i.ca.Leaf.NotAfter)) {
			break
		}
		i.evict()
	}
	return i.cache[host]
}

func (i *Issuer) evict() {
	delete(i.cache, i.order[0])
	i.order = i.order[1:]
}

func validName(host string) bool {
	if len(host) > 253 {
		return false
	}
	labels := strings.Split(host, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	// Exclude numeric hosts, including legacy decimal, octal and hex IPv4.
	last := labels[len(labels)-1]
	return len(labels) >= 2 && strings.Trim(last, "0123456789") != "" &&
		!(strings.HasPrefix(last, "0x") && strings.Trim(last[2:], "0123456789abcdef") == "")
}
