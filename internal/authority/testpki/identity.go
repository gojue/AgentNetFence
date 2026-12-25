// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

// Package testpki creates short-lived policy service identities in test directories.
package testpki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gojue/agentnetfence/internal/source"
)

// Identity holds the disk and in-memory forms of one test credential.
type Identity struct {
	Files       source.Credentials
	Fingerprint string
	Pair        tls.Certificate
}

// Issue creates a loopback server and independent client keys. Subject names
// intentionally coincide so tests can detect accidental CN-based authorization.
func Issue(t *testing.T, dir string, clients ...string) (map[string]Identity, *x509.CertPool) {
	t.Helper()
	write := func(file, kind string, data []byte) string {
		t.Helper()
		path := filepath.Join(dir, file)
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: data}), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	key := func() *ecdsa.PrivateKey {
		t.Helper()
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	now := time.Now().UTC()
	rootKey := key()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test root"}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	root := write("root.crt", "CERTIFICATE", der)
	pool := x509.NewCertPool()
	issuer, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool.AddCert(issuer)
	ids := make(map[string]Identity)
	for i, name := range append([]string{"server"}, clients...) {
		k := key()
		spec := &x509.Certificate{SerialNumber: big.NewInt(int64(i + 2)), Subject: pkix.Name{CommonName: "same-cn"}, NotBefore: ca.NotBefore, NotAfter: ca.NotAfter,
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
		if name == "server" {
			spec.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1)}
			spec.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		}
		leaf, err := x509.CreateCertificate(rand.Reader, spec, issuer, &k.PublicKey, rootKey)
		if err != nil {
			t.Fatal(err)
		}
		rawKey, err := x509.MarshalECPrivateKey(k)
		if err != nil {
			t.Fatal(err)
		}
		ids[name] = Identity{
			Files:       source.Credentials{Root: root, Cert: write(name+".crt", "CERTIFICATE", leaf), Key: write(name+".key", "EC PRIVATE KEY", rawKey)},
			Fingerprint: fmt.Sprintf("%x", sha256.Sum256(leaf)),
			Pair:        tls.Certificate{Certificate: [][]byte{leaf}, PrivateKey: k},
		}
	}
	return ids, pool
}
