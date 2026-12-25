// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package issuer

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A nil parent creates the trust domain. Only the node keys leave memory,
// in temporary files so that Load exercises its normal admission checks.
func handoffCA(t *testing.T, name string, parent *x509.Certificate, signer *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		MaxPathLenZero:        parent != nil,
	}
	if parent == nil {
		template.MaxPathLen = 1
		parent, signer = template, key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

func TestIssuerTrustHandoffE2E(t *testing.T) {
	const site = "service.example.test"
	root, signer := handoffCA(t, "shared root", nil, nil)
	foreign, _ := handoffCA(t, "other domain", nil, nil)
	type host struct {
		issuer            *Issuer
		certPath, keyPath string
		leaf              *tls.Certificate
	}
	newHost := func(node string) host {
		t.Helper()
		ca, key := handoffCA(t, node, root, signer)
		dir := t.TempDir()
		write := func(name, kind string, data []byte) string {
			t.Helper()
			path := filepath.Join(dir, name)
			if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: data}), 0600); err != nil {
				t.Fatal(err)
			}
			return path
		}
		raw, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		certPath := write("ca.pem", "CERTIFICATE", ca.Raw)
		keyPath := write("key.pem", "PRIVATE KEY", raw)
		i, err := Load(certPath, keyPath)
		if err != nil {
			t.Fatal(err)
		}
		trust := filepath.Join(dir, "authorization.json")
		publishTrust(t, trust, strings.Replace(assertion(i, i.NotAfter()), "node-a", node, 1))
		if err := i.VerifyHost(node, trust, time.Now()); err != nil {
			t.Fatal(err)
		}
		leaf, err := i.Certificate(site)
		if err != nil {
			t.Fatal(err)
		}
		return host{i, certPath, keyPath, leaf}
	}
	a, b := newHost("node-a"), newHost("node-b")
	if a.issuer.PublicKeyID() == b.issuer.PublicKeyID() {
		t.Fatal("nodes reused a signing key")
	}
	if _, err := Load(b.certPath, a.keyPath); err == nil {
		t.Fatal("node B accepted node A's private key")
	}

	// Rebuild the client pool and connection on each boot. In pinned mode
	// adding B while retaining A (or the common root) would fail isolation.
	for _, tc := range []struct {
		name   string
		anchor *x509.Certificate
		server host
		dns    string
		want   string
	}{
		{"shared_before_stop", root, a, site, "ok"},
		{"shared_after_restore", root, b, site, "ok"},
		{"pin_a_before_stop", a.issuer.ca.Leaf, a, site, "ok"},
		{"pin_a_on_b", a.issuer.ca.Leaf, b, site, "unknown_ca"},
		{"pin_b_after_restore", b.issuer.ca.Leaf, b, site, "ok"},
		{"pin_b_rejects_a", b.issuer.ca.Leaf, a, site, "unknown_ca"},
		{"other_domain", foreign, b, site, "unknown_ca"},
		{"wrong_hostname", root, b, "wrong.example.test", "hostname"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pool := x509.NewCertPool()
			pool.AddCert(tc.anchor)
			left, right := net.Pipe()
			defer left.Close()
			defer right.Close()
			deadline := time.Now().Add(5 * time.Second)
			left.SetDeadline(deadline)
			right.SetDeadline(deadline)
			server := tls.Server(left, &tls.Config{
				Certificates:           []tls.Certificate{*tc.server.leaf},
				SessionTicketsDisabled: true,
			})
			client := tls.Client(right, &tls.Config{RootCAs: pool, ServerName: tc.dns})
			done := make(chan error, 1)
			go func() { done <- server.Handshake() }()
			err := client.Handshake()
			serverErr := <-done
			switch tc.want {
			case "ok":
				if err != nil || serverErr != nil {
					t.Fatalf("handshake: client=%v server=%v", err, serverErr)
				}
				s := client.ConnectionState()
				if s.DidResume || len(s.PeerCertificates) != 2 || len(s.VerifiedChains) != 1 ||
					!s.PeerCertificates[1].Equal(tc.server.issuer.ca.Leaf) {
					t.Fatal("expected a fresh verified handshake with the current intermediate")
				}
				chain := s.VerifiedChains[0]
				if !chain[len(chain)-1].Equal(tc.anchor) {
					t.Fatal("unexpected trust anchor")
				}
			case "unknown_ca":
				var cause x509.UnknownAuthorityError
				if !errors.As(err, &cause) {
					t.Fatalf("expected an unknown authority, got %v", err)
				}
			case "hostname":
				var cause x509.HostnameError
				if !errors.As(err, &cause) {
					t.Fatalf("expected a hostname mismatch, got %v", err)
				}
			default:
				t.Fatal("invalid handshake expectation")
			}
		})
	}

	// A shared trust anchor does not transfer a node's authority to sign.
	path := filepath.Join(t.TempDir(), "authorization.json")
	valid := assertion(a.issuer, a.issuer.NotAfter())
	publishTrust(t, path, valid)
	if a.issuer.VerifyHost("node-b", path, time.Now()) == nil ||
		b.issuer.VerifyHost("node-a", path, time.Now()) == nil {
		t.Fatal("accepted a different node or intermediate")
	}
	publishTrust(t, path, strings.Replace(valid, "false", "true", 1))
	if a.issuer.VerifyHost("node-a", path, time.Now()) == nil {
		t.Fatal("accepted revoked host authorization")
	}
}
