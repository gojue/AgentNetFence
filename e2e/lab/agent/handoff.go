// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/gojue/agentnetfence/internal/pemfile"
	"github.com/gojue/agentnetfence/internal/strictjson"
)

// Use the peer's actual chain, never an issuer found only in the guest trust store.
func intermediateFingerprint(state *tls.ConnectionState) string {
	if state == nil || len(state.PeerCertificates) < 2 {
		return ""
	}
	issuer := state.PeerCertificates[1]
	if !isIntermediate(issuer) || state.PeerCertificates[0].CheckSignatureFrom(issuer) != nil {
		return ""
	}
	return fmt.Sprintf("%x", sha256.Sum256(issuer.Raw))
}

func isIntermediate(cert *x509.Certificate) bool {
	return cert.IsCA && cert.BasicConstraintsValid && cert.KeyUsage&x509.KeyUsageCertSign != 0 &&
		!bytes.Equal(cert.RawSubject, cert.RawIssuer)
}

// Only the dedicated handoff initramfs opts into these one-shot vsock commands.
// The caller can neither choose a path nor supply new trust material.
func handoffProbe(line []byte, dir string) response {
	var cmd struct {
		Kind string `json:"kind"`
		ID   string `json:"id"`
	}
	if strictjson.Decode(line, &cmd) != nil || validateProbeID(cmd.ID) != nil {
		return response{Error: "invalid handoff request"}
	}
	marker, err := os.Lstat(filepath.Join(dir, "handoff"))
	if err != nil || !marker.Mode().IsRegular() {
		return response{Error: "handoff disabled"}
	}
	var body string
	switch cmd.Kind {
	case "handoff-info":
		body, err = guestBootID()
	case "handoff-save", "handoff-read":
		body, err = handoffDisk(cmd.Kind == "handoff-save")
	case "handoff-trust":
		body, err = "replaced", replaceTrust(dir)
	default:
		return response{Error: "unknown handoff command"}
	}
	if err != nil {
		return response{Error: err.Error()}
	}
	return response{OK: true, Body: body}
}

func replaceTrust(dir string) error {
	next := filepath.Join(dir, "next.pem")
	data, err := pemfile.Read(next, false)
	if err != nil {
		return err
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return errors.New("expected a public certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !isIntermediate(cert) {
		return errors.New("expected an intermediate CA")
	}
	// Both paths live in the trusted initramfs. Rename consumes the staged CA
	// and readers observe either the old bundle or the complete replacement.
	return os.Rename(next, filepath.Join(dir, "ca.pem"))
}

const handoffMagic = "ANF-HANDOFF-DISK-1\n"

var bootIDPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func guestBootID() (string, error) {
	raw, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	id := strings.TrimSpace(string(raw))
	if err != nil || !bootIDPattern.MatchString(id) {
		return "", errors.New("guest boot ID unavailable")
	}
	return id, nil
}

func handoffDisk(save bool) (string, error) {
	mode := os.O_RDONLY
	if save {
		mode = os.O_RDWR
	}
	// O_EXCL on Linux block devices also excludes mounted volumes.
	disk, err := os.OpenFile("/dev/vda", mode|unix.O_NOFOLLOW|unix.O_EXCL|unix.O_NONBLOCK, 0)
	if err != nil {
		return "", err
	}
	defer disk.Close()
	info, err := disk.Stat()
	if err != nil || info.Mode()&(os.ModeDevice|os.ModeCharDevice) != os.ModeDevice {
		return "", errors.New("handoff requires a block device")
	}
	return handoffSector(disk, save)
}

// Only sector zero of the marked synthetic volume carries a migration record.
// The guest supplies the saved ID. It is never an input to the vsock protocol.
func handoffSector(disk *os.File, save bool) (string, error) {
	var sector [512]byte
	if _, err := disk.ReadAt(sector[:], 0); err != nil {
		return "", err
	}
	if !bytes.HasPrefix(sector[:], []byte(handoffMagic)) {
		return "", errors.New("unmarked handoff volume")
	}
	payload := sector[len(handoffMagic):]
	record := strings.TrimRight(string(payload), "\x00")
	id, ok := strings.CutSuffix(record, "\n")
	if record != "" && (!ok || !bootIDPattern.MatchString(id)) {
		return "", errors.New("invalid handoff record")
	}
	if !save {
		if record == "" {
			return "", errors.New("no saved boot ID")
		}
		return id, nil
	}
	id, err := guestBootID()
	if err != nil {
		return "", err
	}
	copy(payload, id+"\n")
	if _, err := disk.WriteAt(sector[:], 0); err != nil {
		return "", err
	}
	if err := disk.Sync(); err != nil {
		return "", err
	}
	return id, nil
}
