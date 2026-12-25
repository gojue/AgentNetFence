// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func handoffChain(t *testing.T) (root, issuer, leaf *x509.Certificate, key *ecdsa.PrivateKey) {
	t.Helper()
	var parent *x509.Certificate
	var signer *ecdsa.PrivateKey
	for i, name := range []string{"test root", "test host", "alpha.test"} {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(int64(i + 1)),
			Subject:      pkix.Name{CommonName: name},
			NotBefore:    time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
			BasicConstraintsValid: true, IsCA: i < 2,
		}
		if tmpl.IsCA {
			tmpl.KeyUsage = x509.KeyUsageCertSign
		} else {
			tmpl.KeyUsage = x509.KeyUsageDigitalSignature
			tmpl.DNSNames = []string{name}
		}
		if i == 0 {
			parent, signer = tmpl, k
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &k.PublicKey, signer)
		if err != nil {
			t.Fatal(err)
		}
		parent, err = x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		signer = k
		root, issuer, leaf = issuer, leaf, parent
	}
	return root, issuer, leaf, signer
}

func handoffPEM(cert *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
}

func TestHandoffCommands(t *testing.T) {
	root, issuer, leaf, _ := handoffChain(t)
	dir := t.TempDir()
	active := filepath.Join(dir, "ca.pem")
	next := filepath.Join(dir, "next.pem")
	write := func(path string, data []byte) {
		t.Helper()
		if err := os.WriteFile(path, data, 0644); err != nil {
			t.Fatal(err)
		}
	}
	original, staged := handoffPEM(root), handoffPEM(issuer)
	write(active, original)
	info := []byte(`{"kind":"handoff-info","id":"1"}`)
	trust := []byte(`{"kind":"handoff-trust","id":"2"}`)
	reject := func(line, want []byte) {
		t.Helper()
		if out := handoffProbe(line, dir); out.OK || out.Error == "" {
			t.Fatalf("accepted %s: %+v", line, out)
		}
		if got, err := os.ReadFile(active); err != nil || !bytes.Equal(got, want) {
			t.Fatalf("active trust changed after rejection: %v", err)
		}
	}
	reject(info, original)
	write(next, staged)
	reject(trust, original)
	write(filepath.Join(dir, "handoff"), nil)
	id, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		t.Fatal(err)
	}
	if out := handoffProbe(info, dir); !out.OK || out.Body != string(bytes.TrimSpace(id)) {
		t.Fatalf("boot ID: %+v", out)
	}
	for _, line := range []string{
		`{"kind":"handoff-trust"}`,
		`{"kind":"handoff-trust","id":"1","path":"ca.pem"}`,
		`{"kind":"handoff-trust","id":"1","cert":"caller input"}`,
		`{"kind":"handoff-trust","id":"1","session":"start"}`,
		`{"kind":"handoff-trust","id":"1","id":"2"}`,
	} {
		reject([]byte(line), original)
	}
	if out := probe(bytes.NewReader(trust)); out.OK {
		t.Fatal("handoff must be vsock only")
	}
	for _, data := range [][]byte{[]byte("bad"), original, handoffPEM(leaf), bytes.Repeat(staged, 2), append(bytes.Clone(staged), []byte("extra data")...)} {
		write(next, data)
		reject(trust, original)
	}
	write(next, staged)
	if out := handoffProbe(trust, dir); !out.OK || out.Body != "replaced" {
		t.Fatalf("trust update: %+v", out)
	}
	if _, err := os.Lstat(next); !os.IsNotExist(err) {
		t.Fatal("staged certificate was not consumed")
	}
	reject(trust, staged)
}

func TestHandoffHTTPSIssuer(t *testing.T) {
	root, issuer, leaf, key := handoffChain(t)
	for _, sendIssuer := range []bool{true, false} {
		chain := [][]byte{leaf.Raw}
		anchor := issuer
		if sendIssuer {
			chain = append(chain, issuer.Raw)
			anchor = root
		}
		path := filepath.Join(t.TempDir(), "ca.pem")
		if err := os.WriteFile(path, handoffPEM(anchor), 0644); err != nil {
			t.Fatal(err)
		}
		t.Setenv("ANF_CA", path)
		server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }))
		server.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: chain, PrivateKey: key}}}
		server.StartTLS()
		out, err := (request{Host: "alpha.test", Port: 443, Kind: "https", Path: "/handoff", ID: "one"}).web(t.Context(), server.Listener.Addr().String())
		server.Close()
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(out)
		if err != nil {
			t.Fatal(err)
		}
		if sendIssuer {
			if !bytes.Equal(out.LeafDER, leaf.Raw) || !bytes.Contains(raw, []byte(fmt.Sprintf(`"issuer_sha256":"%x"`, sha256.Sum256(issuer.Raw)))) {
				t.Fatalf("wrong peer issuer: %s", raw)
			}
		} else if len(out.LeafDER) != 0 || bytes.Contains(raw, []byte("issuer_sha256")) {
			t.Fatalf("local trust anchor reported as peer issuer: %s", raw)
		}
	}
}

func TestHandoffSector(t *testing.T) {
	// Never open a device in unit tests.
	path := filepath.Join(t.TempDir(), "volume")
	disk, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer disk.Close()
	check := func(want []byte) {
		t.Helper()
		got, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("unexpected disk contents: %v", err)
		}
	}
	image := make([]byte, 1024)
	copy(image[512:], "second sector must stay intact")
	for _, prefix := range []string{"unrelated disk", handoffMagic + "bad record", handoffMagic} {
		clear(image[:512])
		copy(image, prefix)
		if _, err := disk.WriteAt(image, 0); err != nil {
			t.Fatal(err)
		}
		if _, err := handoffSector(disk, false); err == nil {
			t.Fatalf("read invalid boot ID from %q", prefix)
		}
		if prefix != handoffMagic {
			if _, err := handoffSector(disk, true); err == nil {
				t.Fatalf("wrote to unexpected volume %q", prefix)
			}
		}
		check(image)
	}
	id, err := guestBootID()
	if err != nil {
		t.Fatal(err)
	}
	if saved, err := handoffSector(disk, true); err != nil || saved != id {
		t.Fatalf("save: %q, %v", saved, err)
	}
	copy(image, handoffMagic+id+"\n")
	check(image)
	restored, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	if got, err := handoffSector(restored, false); err != nil || got != id {
		t.Fatalf("read: %q, %v", got, err)
	}
}
