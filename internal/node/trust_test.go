// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package node

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// Read the fixture independently from the issuer. The authorization pins DER,
// whereas management key separation compares SubjectPublicKeyInfo.
func signingCertificate(t *testing.T, ca CA) *x509.Certificate {
	t.Helper()
	data, err := os.ReadFile(ca.Cert)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		t.Fatal("missing test certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func publishAuthorization(t *testing.T, cfg Config, end time.Time, revoked bool) {
	t.Helper()
	fingerprint := sha256.Sum256(signingCertificate(t, cfg.CA).Raw)
	data := fmt.Sprintf(`{"node":%q,"fingerprint":"%x","expires_at":%q,"revoked":%t}`,
		cfg.Node, fingerprint, end.UTC().Format(time.RFC3339Nano), revoked)
	path := cfg.CA.Trust
	if err := os.WriteFile(path+".next", []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path+".next", path); err != nil {
		t.Fatal(err)
	}
}

func TestTrustMonitor(t *testing.T) {
	for _, scenario := range []string{
		"revoked", "authorization deadline", "certificate deadline",
		"rotation", "shared management key", "revoked before commit",
	} {
		t.Run(scenario, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) { checkTrustMonitor(t, scenario) })
		})
	}
}

func checkTrustMonitor(t *testing.T, scenario string) {
	m, cfg := testManager(t), testConfig()
	cfg.Node, cfg.CA = "node-a", testCA(t)
	cfg.CA.Trust = filepath.Join(t.TempDir(), "trust.json")
	for i := range cfg.Bindings {
		cfg.Bindings[i].Rules.Domains = []string{"api.example"}
	}
	local, err := LocalIPs()
	if err != nil {
		t.Fatal(err)
	}
	cert := signingCertificate(t, cfg.CA)
	end := cert.NotAfter.Add(time.Hour)
	const short = 350 * time.Millisecond
	switch scenario {
	case "authorization deadline", "rotation":
		end = time.Now().Add(short)
	case "certificate deadline":
		time.Sleep(time.Until(cert.NotAfter) - short)
	}
	publishAuthorization(t, cfg, end, false)
	ctx, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	go m.MonitorTrust(ctx, cancel)
	synctest.Wait() // Start monitoring before activation, as in serve.
	if scenario == "revoked before commit" {
		m.verify = func(context.Context) error {
			publishAuthorization(t, cfg, end, true)
			return nil
		}
		if err := m.Apply(ctx, cfg, local); err == nil || !strings.Contains(err.Error(), "revoked") || m.Active() != 0 {
			t.Fatal("authorization lost during staging", err)
		}
		return
	}
	if err := m.Apply(ctx, cfg, local); err != nil {
		t.Fatal(err)
	}
	synctest.Wait()
	if m.Active() != 2 || ctx.Err() != nil {
		t.Fatal("valid signing assignment rejected", context.Cause(ctx))
	}
	a, b := m.active["a"], m.active["b"]
	first, second := pendingTLS(t, a), pendingTLS(t, b)
	cfg.Generation++
	switch scenario {
	case "shared management key":
		cfg.ManagementKeyID = fmt.Sprintf("%x", sha256.Sum256(cert.RawSubjectPublicKeyInfo))
		if err := m.Apply(ctx, cfg, local); err == nil || !strings.Contains(err.Error(), "share a key") || m.Active() != 0 {
			t.Fatal("management key was accepted for signing", err)
		}
	case "rotation":
		// A no-op refresh preserves both connections. Replace the
		// certificate and key at the original paths, so detecting a
		// different signer cannot rely on comparing path strings.
		if err := m.Apply(ctx, cfg, local); err != nil || m.active["a"] != a || m.active["b"] != b {
			t.Fatal("unchanged signer interrupted workers", err)
		}
		if _, err := first.Write([]byte{0x03}); err != nil {
			t.Fatal("unchanged signer broke first handshake", err)
		}
		if _, err := second.Write([]byte{0x03}); err != nil {
			t.Fatal("unchanged signer broke second handshake", err)
		}
		synctest.Wait()
		next := testCA(t)
		for from, to := range map[string]string{next.Cert: cfg.CA.Cert, next.Key: cfg.CA.Key} {
			if err := os.Rename(from, to); err != nil {
				t.Fatal(err)
			}
		}
		publishAuthorization(t, cfg, time.Now().Add(time.Minute), false)
		cfg.Generation++
		if err := m.Apply(ctx, cfg, local); err != nil {
			t.Fatal(err)
		}
		time.Sleep(short)
		synctest.Wait()
		if ctx.Err() != nil || m.Active() != 2 || !expired(a) || !expired(b) ||
			sameIssuer(a.gateway.Signer, m.active["a"].gateway.Signer) {
			t.Fatal("old signer survived rotation or old deadline cancelled new signer", context.Cause(ctx))
		}
		pendingTLS(t, m.active["a"])
	default:
		// No reload follows. The shared monitor must cancel both
		// workers at the earlier deadline or the next revocation poll.
		delay, cause := short, "authorization expired"
		if scenario == "revoked" {
			publishAuthorization(t, cfg, end, true)
			delay, cause = time.Second, "revoked"
		} else if scenario == "certificate deadline" {
			cause = "validity period"
		}
		time.Sleep(delay - time.Nanosecond)
		synctest.Wait()
		if ctx.Err() != nil || m.Active() != 2 {
			t.Fatal("workers closed early", context.Cause(ctx))
		}
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		if err := context.Cause(ctx); err == nil || !strings.Contains(err.Error(), cause) || m.Active() != 0 {
			t.Fatal("trust loss did not drain both workers", err)
		}
	}
	expectClosed(t, first)
	expectClosed(t, second)
}

func TestTrustFailureBeforeRenewal(t *testing.T) {
	m, cfg := testManager(t), testConfig()
	cfg.CA, cfg.Node = testCA(t), "node"
	cfg.CA.Trust = filepath.Join(t.TempDir(), "trust.json")
	end := time.Now().Add(time.Minute)
	publishAuthorization(t, cfg, end, false)
	cfg.Bindings[0].ExpiresAt = end
	apply(t, m, cfg)
	old := m.active["a"]
	cfg.Generation++
	cfg.Bindings[0].ExpiresAt = end.Add(time.Minute)
	cfg.Bindings[1].Run = "replacement"
	m.verify = func(context.Context) error {
		publishAuthorization(t, cfg, end, true)
		return nil
	}
	if err := m.Apply(t.Context(), cfg, nil); err == nil || !strings.Contains(err.Error(), "revoked") ||
		m.Active() != 0 || !old.spec.ExpiresAt.Equal(end) {
		t.Fatal("failed trust check committed lease renewal", err)
	}
}
