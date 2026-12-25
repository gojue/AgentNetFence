// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

// Keep policy transport separate from the guest-facing TLS issuer.
package source

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/gojue/agentnetfence/internal/pemfile"
	"github.com/gojue/agentnetfence/internal/strictjson"
)

// Credentials refers to single PEM files provisioned on this host.
type Credentials struct {
	Root string `json:"root"`
	Cert string `json:"cert"`
	Key  string `json:"key"`
}

type requestKey struct{}

type management struct {
	client  *http.Client
	keyID   string
	expires time.Time
}

// ErrUnavailable identifies reachability failures only. Certificate failures,
// incomplete responses, HTTP errors and policy rejections are always fatal.
var ErrUnavailable = errors.New("policy transport unavailable")

func newClient(files Credentials) (*management, error) {
	root, err := pemfile.Read(files.Root, false)
	if err != nil {
		return nil, fmt.Errorf("read policy trust anchor: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(root) {
		return nil, errors.New("invalid policy trust anchor")
	}
	cert, err := pemfile.Read(files.Cert, false)
	if err != nil {
		return nil, fmt.Errorf("read node certificate: %w", err)
	}
	key, err := pemfile.Read(files.Key, true)
	if err != nil {
		return nil, fmt.Errorf("read node key: %w", err)
	}
	defer clear(key)
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		return nil, errors.New("invalid node key pair")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || leaf.IsCA || !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageClientAuth) {
		return nil, errors.New("expected a node leaf certificate with client authentication usage")
	}
	pair.Leaf = leaf
	// Require a fresh certificate request on every read. Only the service
	// can ensure that it verifies the client and filters by node ownership.
	// Preserve a typed dial error before the overall exchange deadline.
	transport := &http.Transport{
		DialContext:       (&net.Dialer{Timeout: 3 * time.Second}).DialContext,
		DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 32 << 10,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS13, RootCAs: pool,
			GetClientCertificate: func(req *tls.CertificateRequestInfo) (*tls.Certificate, error) {
				requested, ok := req.Context().Value(requestKey{}).(*atomic.Bool)
				now := time.Now()
				if !ok || now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) || req.SupportsCertificate(&pair) != nil {
					return nil, errors.New("node certificate unavailable")
				}
				requested.Store(true)
				return &pair, nil
			},
		},
	}
	c := &http.Client{Transport: transport, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &management{c, fmt.Sprintf("%x", sha256.Sum256(leaf.RawSubjectPublicKeyInfo)), leaf.NotAfter}, nil
}

func download(ctx context.Context, c *http.Client, endpoint string) ([]byte, error) {
	var requested atomic.Bool
	req, err := http.NewRequestWithContext(context.WithValue(ctx, requestKey{}, &requested), http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, errors.New("invalid policy URL")
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		return nil, classifyTransport(ctx, err)
	}
	defer resp.Body.Close()
	if !requested.Load() {
		return nil, errors.New("policy server did not request a node certificate")
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("policy service returned HTTP %d", resp.StatusCode)
	}
	if !slices.Equal(resp.Header.Values("Cache-Control"), []string{"no-store"}) {
		return nil, errors.New("cacheable v2 policy response")
	}
	raw, err := strictjson.Read(resp.Body)
	if err != nil {
		return nil, errors.New("policy response incomplete or too large")
	}
	return raw, nil
}

// classifyTransport only preserves leases on a reachability failure. TLS,
// cancellation and ambiguous response failures never authorize fallback.
func classifyTransport(ctx context.Context, err error) error {
	var op *net.OpError
	if ctx.Err() == nil && errors.As(err, &op) && op.Op == "dial" &&
		(errors.Is(op, syscall.ECONNREFUSED) || errors.Is(op, syscall.ENETUNREACH) || errors.Is(op, syscall.EHOSTUNREACH) || op.Timeout()) {
		return ErrUnavailable
	}
	return errors.New("policy request failed")
}
