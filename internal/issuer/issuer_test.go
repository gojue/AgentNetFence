// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package issuer

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// Only synthetic intermediates and keys are placed in the test's temporary
// directory. The signing root stays in memory.
func fixture(t *testing.T, configure func(*x509.Certificate), selfSigned bool) (string, string) {
	t.Helper()
	genKey := func() *ecdsa.PrivateKey {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	key := genKey()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "Test host intermediate"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		BasicConstraintsValid: true, IsCA: true,
		KeyUsage:       x509.KeyUsageCertSign,
		MaxPathLenZero: true,
	}
	if configure != nil {
		configure(template)
	}
	parent := &x509.Certificate{Subject: pkix.Name{CommonName: "Test root"}}
	signer := genKey()
	if selfSigned {
		parent, signer = template, key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write := func(name, kind string, data []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: data}), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	return write("ca.pem", "CERTIFICATE", der), write("key.pem", "PRIVATE KEY", pk)
}

func testIssuer(t *testing.T) *Issuer {
	t.Helper()
	cert, key := fixture(t, nil, false)
	i, err := Load(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	return i
}

func TestCertificateScope(t *testing.T) {
	i, other := testIssuer(t), testIssuer(t)
	const host = "api.example.test"
	now := time.Now().Truncate(time.Second)
	i.now = func() time.Time { return now }
	cert, err := i.Certificate(host)
	if err != nil {
		t.Fatal(err)
	}
	leaf := cert.Leaf
	if len(cert.Certificate) != 2 || !bytes.Equal(cert.Certificate[0], leaf.Raw) || !bytes.Equal(cert.Certificate[1], i.ca.Leaf.Raw) {
		t.Fatal("expected exactly the leaf and this host's intermediate")
	}
	if len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != host || len(leaf.IPAddresses)+len(leaf.URIs)+len(leaf.EmailAddresses) != 0 || leaf.Subject.CommonName != "" {
		t.Fatal("leaf must have exactly one DNS identity")
	}
	if leaf.IsCA || leaf.KeyUsage != x509.KeyUsageDigitalSignature || len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth {
		t.Fatal("leaf must only authenticate TLS servers")
	}
	if !leaf.NotAfter.Equal(now.Add(leafTTL)) || !leaf.PublicKey.(*ecdsa.PublicKey).Equal(&cert.PrivateKey.(*ecdsa.PrivateKey).PublicKey) {
		t.Fatal("unexpected lifetime or mismatched leaf key")
	}
	opts := x509.VerifyOptions{Roots: i.roots, DNSName: host}
	if _, err := leaf.Verify(opts); err != nil {
		t.Fatal(err)
	}
	opts.Roots = other.roots
	if _, err := leaf.Verify(opts); err == nil {
		t.Fatal("other host trusted the leaf")
	}
	if err := leaf.VerifyHostname("other.example.test"); err == nil {
		t.Fatal("unexpected hostname match")
	}
}

func TestRejectInvalidNames(t *testing.T) {
	i := testIssuer(t)
	for _, name := range []string{"", "localhost", "*.example.test", "a*.example.test", "a.example.test.", ".test", "demo..test",
		"demo_test.org", "-a.test", "a-.test", "a.test:443", "https://a.test", "a.test\x00", "A.test", "例子.test",
		"127.0.0.1", "127.1", "001.002.003.004", "0x7f.0x1", "::1", "[::1]", "a.test,b.test",
		strings.Repeat("x", 64) + ".test", strings.Repeat("x.", 125) + "test"} {
		if _, err := i.Certificate(name); err == nil {
			t.Errorf("allowed invalid name %q", name)
		}
	}
	if len(i.cache) != 0 {
		t.Fatal("invalid names entered cache")
	}
}

func TestRejectInvalidCA(t *testing.T) {
	for name, configure := range map[string]func(*x509.Certificate){
		"self-signed":       nil,
		"not a CA":          func(c *x509.Certificate) { c.IsCA, c.MaxPathLenZero = false, false },
		"not a signing key": func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageDigitalSignature },
		"client only":       func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth} },
		"expired":           func(c *x509.Certificate) { c.NotAfter = time.Now().Add(-time.Minute) },
		"future":            func(c *x509.Certificate) { c.NotBefore = time.Now().Add(time.Minute) },
	} {
		t.Run(name, func(t *testing.T) {
			cert, key := fixture(t, configure, name == "self-signed")
			if _, err := Load(cert, key); err == nil {
				t.Fatal("unexpected valid issuer")
			}
		})
	}
}

func TestPrivateKeyFiles(t *testing.T) {
	cert, key := fixture(t, nil, false)
	_, wrong := fixture(t, nil, false)
	if _, err := Load(cert, wrong); err == nil {
		t.Fatal("accepted mismatched key")
	}
	link := key + ".link"
	if err := os.Symlink(key, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(cert, link); err == nil {
		t.Fatal("accepted symlink")
	}
	for _, mode := range []os.FileMode{0644, 0640, 0604, 0700, 0400, 0600} {
		if err := os.Chmod(key, mode); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(cert, key); (err == nil) != (mode == 0400 || mode == 0600) {
			t.Errorf("mode %#o: %v", mode, err)
		}
	}
	raw, err := os.ReadFile(cert)
	if err != nil {
		t.Fatal(err)
	}
	for _, data := range [][]byte{nil, []byte("garbage"), append(raw, raw...), append(raw, 'x')} {
		if err := os.WriteFile(cert, data, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(cert, key); err == nil {
			t.Fatal("accepted invalid certificate PEM or multiple certificates")
		}
	}
}

func TestNameConstraints(t *testing.T) {
	cert, key := fixture(t, func(c *x509.Certificate) {
		c.PermittedDNSDomainsCritical = true
		c.PermittedDNSDomains = []string{"allowed.test"}
	}, false)
	i, err := Load(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := i.Certificate("api.allowed.test"); err != nil {
		t.Fatal(err)
	}
	if _, err := i.Certificate("other.test"); err == nil {
		t.Fatal("ignored CA name constraints")
	}
}

func TestConcurrentReuseAndExpiration(t *testing.T) {
	const host = "docs.example.test"
	i := testIssuer(t)
	now := time.Now().Truncate(time.Second)
	i.now = func() time.Time { return now }
	var wg sync.WaitGroup
	results := make([]*tls.Certificate, 32)
	for n := range results {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cert, err := i.Certificate(host)
			if err != nil {
				t.Error(err)
			}
			results[n] = cert
		}()
	}
	wg.Wait()
	if t.Failed() {
		return
	}
	for _, cert := range results {
		if cert != results[0] {
			t.Fatal("concurrent cache miss signed more than once")
		}
	}
	now = results[0].Leaf.NotAfter.Add(-renewEarly)
	fresh, err := i.Certificate(host)
	if err != nil || fresh == results[0] {
		t.Fatalf("failed to renew near expiry: %v", err)
	}
	now = i.ca.Leaf.NotAfter.Add(-2 * time.Minute)
	final, err := i.Certificate(host)
	if err != nil || !final.Leaf.NotAfter.Equal(i.ca.Leaf.NotAfter) {
		t.Fatalf("issuer lifetime did not cap leaf: %v", err)
	}
	now = i.ca.Leaf.NotAfter
	if _, err := i.Certificate(host); err == nil {
		t.Fatal("returned cached leaf after issuer expiration")
	}
}

func TestBoundedCache(t *testing.T) {
	i := testIssuer(t)
	for n := 0; n <= cacheLimit; n++ {
		if _, err := i.Certificate(fmt.Sprintf("service-%d.test", n)); err != nil {
			t.Fatal(err)
		}
	}
	if len(i.cache) != cacheLimit || i.cache["service-0.test"] != nil {
		t.Fatal("cache eviction failed")
	}
}

func TestClockRollback(t *testing.T) {
	i := testIssuer(t)
	now := time.Now().Truncate(time.Second)
	i.now = func() time.Time { return now }
	if _, err := i.Certificate("first.test"); err != nil {
		t.Fatal(err)
	}
	now = now.Add(4 * time.Minute)
	future, err := i.Certificate("second.test")
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(-3 * time.Minute)
	fresh, err := i.Certificate("second.test")
	if err != nil || fresh == future || fresh.Leaf.NotBefore.After(now) {
		t.Fatalf("returned future-dated leaf: %v", err)
	}
}
