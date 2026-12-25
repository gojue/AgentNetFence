// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package issuer

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"regexp"
	"syscall"
	"time"

	"github.com/gojue/agentnetfence/internal/strictjson"
)

const maxTrustSize = 16 << 10

var hostName = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127}$`)

// The platform provisions this assertion locally. Its fingerprint pins the
// entire intermediate certificate, not merely its subject or public key.
type hostTrust struct {
	Node        string    `json:"node"`
	Fingerprint string    `json:"fingerprint"`
	ExpiresAt   time.Time `json:"expires_at"`
	Revoked     *bool     `json:"revoked"`
}

// NotAfter returns the intermediate's exclusive validity deadline.
func (i *Issuer) NotAfter() time.Time {
	if i == nil || i.ca.Leaf == nil {
		return time.Time{}
	}
	return i.ca.Leaf.NotAfter
}

// PublicKeyID is the lowercase SHA-256 digest of the encoded SubjectPublicKeyInfo.
// Comparing it with management key IDs also detects reuse across certificates.
func (i *Issuer) PublicKeyID() string {
	if i == nil || i.ca.Leaf == nil {
		return ""
	}
	sum := sha256.Sum256(i.ca.Leaf.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(sum[:])
}

// VerifyHost checks the intermediate and any configured host assignment at
// now. An empty path is the local compatibility mode with no provenance check.
func (i *Issuer) VerifyHost(node, trustPath string, now time.Time) error {
	_, err := i.VerifyHostUntil(node, trustPath, now)
	return err
}

// VerifyHostUntil returns the earlier of the host assertion and certificate
// deadlines after one successful read. The caller must withdraw the signer
// and old connections on expiry, revocation, or any verification error.
func (i *Issuer) VerifyHostUntil(node, trustPath string, now time.Time) (time.Time, error) {
	if i == nil || i.ca.Leaf == nil || !validAt(i.ca.Leaf, now) {
		return time.Time{}, errors.New("intermediate is outside its validity period")
	}
	if trustPath == "" {
		return i.NotAfter(), nil
	}
	assertion, err := readHostTrust(trustPath)
	if err != nil {
		return time.Time{}, err
	}
	if !hostName.MatchString(node) || assertion.Node != node {
		return time.Time{}, errors.New("intermediate host assignment mismatch")
	}
	digest := sha256.Sum256(i.ca.Leaf.Raw)
	if assertion.Fingerprint != hex.EncodeToString(digest[:]) {
		return time.Time{}, errors.New("intermediate certificate fingerprint mismatch")
	}
	if assertion.Revoked == nil || *assertion.Revoked {
		return time.Time{}, errors.New("missing or revoked intermediate authorization")
	}
	if !now.Before(assertion.ExpiresAt) {
		return time.Time{}, errors.New("intermediate host authorization expired")
	}
	if assertion.ExpiresAt.Before(i.NotAfter()) {
		return assertion.ExpiresAt, nil
	}
	return i.NotAfter(), nil
}

func safeTrustFile(info os.FileInfo) bool {
	// Require a file owned by the daemon or root. No executable, set-ID,
	// group-writable, world-writable or hard-linked trust records.
	if !info.Mode().IsRegular() || info.Mode()&^0644 != 0 || info.Mode()&0400 == 0 || info.Size() > maxTrustSize {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Nlink == 1 && (st.Uid == 0 || int(st.Uid) == os.Geteuid())
}

func readHostTrust(path string) (hostTrust, error) {
	var trust hostTrust
	// Keep path, data and parser diagnostics out of operator logs. Use a
	// trusted parent directory and atomic rename, never an in-place rewrite.
	unavailable := errors.New("intermediate authorization file unavailable or unsafe")
	before, err := os.Lstat(path)
	if err != nil || !safeTrustFile(before) {
		return trust, unavailable
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return trust, unavailable
	}
	defer f.Close()
	current, err := f.Stat()
	if err != nil || !safeTrustFile(current) || !os.SameFile(before, current) {
		return trust, unavailable
	}
	data, err := io.ReadAll(io.LimitReader(f, maxTrustSize+1))
	if err != nil || int64(len(data)) != current.Size() {
		return trust, unavailable
	}
	after, err := os.Lstat(path)
	if err != nil || !safeTrustFile(after) || !os.SameFile(current, after) || current.Size() != after.Size() || !current.ModTime().Equal(after.ModTime()) {
		return trust, unavailable
	}
	if strictjson.Decode(data, &trust) != nil {
		return hostTrust{}, errors.New("invalid intermediate authorization JSON")
	}
	return trust, nil
}
