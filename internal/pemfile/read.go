// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

// Package pemfile reads local credentials from the trusted provisioning directory.
package pemfile

import (
	"bytes"
	"encoding/pem"
	"errors"
	"io"
	"os"
)

const maxPEMSize = 128 << 10

// Read checks the opened file identity and restricts private keys to 0400 or 0600.
// Callers must clear private key buffers after parsing.
func Read(path string, private bool) ([]byte, error) {
	before, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !before.Mode().IsRegular() {
		return nil, errors.New("expected regular file, not symlink or device")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || !os.SameFile(before, info) {
		return nil, errors.New("file changed while opening")
	}
	if private && info.Mode() != 0400 && info.Mode() != 0600 {
		return nil, errors.New("key permissions must be 0400 or 0600")
	}
	if info.Mode().Perm()&0022 != 0 {
		return nil, errors.New("group or world writable file")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxPEMSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxPEMSize {
		return nil, errors.New("PEM file exceeds size limit")
	}
	data = bytes.TrimSpace(data)
	if !bytes.HasPrefix(data, []byte("-----BEGIN ")) || bytes.Count(data, []byte("-----BEGIN ")) != 1 {
		return nil, errors.New("expected one PEM block")
	}
	block, rest := pem.Decode(data)
	if block == nil || len(rest) != 0 || len(block.Headers) != 0 {
		return nil, errors.New("malformed or encrypted PEM block")
	}
	clear(block.Bytes)
	return data, nil
}
