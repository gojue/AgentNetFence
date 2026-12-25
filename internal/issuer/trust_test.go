// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package issuer

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func assertion(i *Issuer, end time.Time) string {
	return fmt.Sprintf(`{"node":"node-a","fingerprint":"%x","expires_at":%q,"revoked":false}`,
		sha256.Sum256(i.ca.Leaf.Raw), end.UTC().Format(time.RFC3339Nano))
}

func publishTrust(t *testing.T, path, value string) {
	t.Helper()
	if err := os.WriteFile(path+".next", []byte(value), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path+".next", path); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyHostTrust(t *testing.T) {
	i := testIssuer(t)
	path := filepath.Join(t.TempDir(), "sensitive-file-name")
	start := i.ca.Leaf.NotBefore
	end := start.Add(time.Minute)
	now := start.Add(time.Second)
	if !i.NotAfter().Equal(i.ca.Leaf.NotAfter) || i.VerifyHost("", "", start) != nil || i.VerifyHost("", "", start.Add(-1)) == nil || i.VerifyHost("", "", i.NotAfter()) == nil {
		t.Fatal("incorrect certificate boundary without an assignment")
	}
	if (*Issuer)(nil).VerifyHost("node-a", "", now) == nil || (&Issuer{}).VerifyHost("node-a", "", now) == nil {
		t.Fatal("missing issuer accepted")
	}
	valid := assertion(i, end)
	publishTrust(t, path, valid)
	if got, err := i.VerifyHostUntil("node-a", path, end.Add(-1)); err != nil || !got.Equal(end) {
		t.Fatal(got, err)
	}
	if i.VerifyHost("node-a", path, end) == nil || i.VerifyHost("node-b", path, now) == nil || i.VerifyHost("", path, now) == nil {
		t.Fatal("expired or incorrect assignment accepted")
	}
	publishTrust(t, path, assertion(i, i.NotAfter().Add(time.Hour)))
	if got, err := i.VerifyHostUntil("node-a", path, now); err != nil || !got.Equal(i.NotAfter()) {
		t.Fatal(got, err)
	}
	if i.VerifyHost("node-a", path, i.NotAfter()) == nil {
		t.Fatal("assignment outlived certificate")
	}
	for name, body := range map[string]string{
		"revoked":           strings.Replace(valid, "false", "true", 1),
		"absent revocation": strings.Replace(valid, `,"revoked":false`, "", 1),
		"absent deadline":   strings.Replace(valid, fmt.Sprintf(`,"expires_at":%q`, end.UTC().Format(time.RFC3339Nano)), "", 1),
		"null":              strings.Replace(valid, "false", "null", 1),
		"zero":              strings.Replace(valid, end.Format(time.RFC3339Nano), "0001-01-01T00:00:00Z", 1),
		"expired":           assertion(i, now),
		"wrong fingerprint": strings.Replace(valid, `"fingerprint":"`, `"fingerprint":"ff`, 1),
		"duplicate":         strings.Replace(valid, `"node":`, `"revoked":true,"node":`, 1),
		"case":              strings.Replace(valid, "node", "Node", 1),
		"unknown":           strings.Replace(valid, `"node":`, `"sensitive_field":"secret-value","node":`, 1),
		"trailing":          valid + `{}`,
	} {
		t.Run(name, func(t *testing.T) {
			publishTrust(t, path, body)
			deadline, err := i.VerifyHostUntil("node-a", path, now)
			if err == nil || !deadline.IsZero() {
				t.Fatal("missing verification failure")
			}
			if strings.Contains(err.Error(), "sensitive") || strings.Contains(err.Error(), "secret-value") {
				t.Fatalf("report disclosed file data: %v", err)
			}
		})
	}
}

func TestTrustFileAdmission(t *testing.T) {
	i := testIssuer(t)
	path := filepath.Join(t.TempDir(), "trust")
	now := time.Now()
	check := func(path string, valid bool) {
		t.Helper()
		if err := i.VerifyHost("node-a", path, now); (err == nil) != valid {
			t.Fatalf("file admission (%v): %v", valid, err)
		}
	}
	check(path, false)
	check(filepath.Dir(path), false)
	valid := assertion(i, i.NotAfter())
	publishTrust(t, path, valid+strings.Repeat(" ", maxTrustSize-len(valid)))
	check(path, true)
	publishTrust(t, path, valid+strings.Repeat(" ", maxTrustSize-len(valid)+1))
	check(path, false)
	publishTrust(t, path, valid)
	for _, mode := range []os.FileMode{0400, 0600, 0644, 0444, 0664, 0602, 0500, 0700, 0000} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		check(path, mode == 0400 || mode == 0600 || mode == 0644 || mode == 0444)
	}
	publishTrust(t, path, valid)
	if err := os.Symlink(path, path+".alias"); err != nil {
		t.Fatal(err)
	}
	check(path+".alias", false)
	if err := os.Link(path, path+".hard"); err != nil {
		t.Fatal(err)
	}
	check(path, false)
	check(path+".hard", false)
	if err := syscall.Mkfifo(path+".fifo", 0600); err != nil {
		t.Fatal(err)
	}
	check(path+".fifo", false)
}

func TestTrustRotationAndKeyIdentity(t *testing.T) {
	cert, key := fixture(t, nil, false)
	old, err := Load(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	fresh := testIssuer(t)
	want := fmt.Sprintf("%x", sha256.Sum256(old.ca.Leaf.RawSubjectPublicKeyInfo))
	if old.PublicKeyID() != want || fresh.PublicKeyID() == want || (*Issuer)(nil).PublicKeyID() != "" || !(*Issuer)(nil).NotAfter().IsZero() {
		t.Fatal("invalid public-key ID")
	}

	// Reissue the same public key under another certificate. Comparing
	// certificate paths or fingerprints cannot reliably detect key reuse.
	root, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	parent := &x509.Certificate{Subject: pkix.Name{CommonName: "test root"}}
	template := *old.ca.Leaf
	template.SerialNumber = big.NewInt(3)
	der, err := x509.CreateCertificate(rand.Reader, &template, parent, template.PublicKey, root)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	renewed, err := Load(cert, key)
	if err != nil || renewed.PublicKeyID() != want || old.SameCertificate(renewed) {
		t.Fatal("reissued certificate identity", err)
	}

	path := filepath.Join(t.TempDir(), "trust")
	now := time.Now()
	publishTrust(t, path, assertion(old, old.NotAfter()))
	if old.VerifyHost("node-a", path, now) != nil || renewed.VerifyHost("node-a", path, now) == nil {
		t.Fatal("accepted wrong certificate with same public key")
	}
	updated := assertion(renewed, renewed.NotAfter())
	publishTrust(t, path, updated)
	if old.VerifyHost("node-a", path, now) == nil || renewed.VerifyHost("node-a", path, now) != nil {
		t.Fatal("certificate rotation failed")
	}
	publishTrust(t, path, strings.Replace(updated, "false", "true", 1))
	if renewed.VerifyHost("node-a", path, now) == nil {
		t.Fatal("cached trust survived revocation")
	}
}
