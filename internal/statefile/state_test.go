// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package statefile

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCheckpoint(t *testing.T) {
	p := filepath.Join(t.TempDir(), "state")
	if err := os.Chmod(filepath.Dir(p), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(p); err == nil {
		t.Fatal("implicit reset")
	}
	type record struct {
		V uint64 `json:"version"`
	}
	if err := Init(p, record{1}); err != nil {
		t.Fatal(err)
	}
	if err := Init(p, record{}); err == nil {
		t.Fatal("reset existing state")
	}
	f, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Write(record{2}); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(p); err == nil {
		t.Fatal("second writer")
	}
	if f.Write(nil) == nil {
		t.Fatal("accepted null")
	}
	var r record
	if err := Inspect(p, &r); err != nil || r.V != 2 {
		t.Fatal(r, err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if f.Write(r) == nil {
		t.Fatal("closed file")
	}
	if err := os.Symlink(p, p+"link"); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(p + "link"); err == nil {
		t.Fatal("followed link")
	}
	if err := os.Chmod(p, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(p); err == nil {
		t.Fatal("unsafe permissions")
	}
}
