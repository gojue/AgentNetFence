// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package runtimeid

import (
	"errors"
	"os"
	"testing"
)

func TestCheckTAPs(t *testing.T) {
	// Separate directory inodes stand in for two pinned namespace files.
	a, b := t.TempDir(), t.TempDir()
	info := func(path string) os.FileInfo {
		t.Helper()
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		return fi
	}
	slot := info(a)
	q := tapQueue{fd: 6, name: "tap0", attached: true, namespace: info(a)}
	second, neighbor, wrong, detached := q, q, q, q
	second.fd = 7
	neighbor.fd, neighbor.namespace = 8, info(b)
	wrong.fd, wrong.name = 9, "tap1"
	detached.attached = false

	for _, tc := range []struct {
		name          string
		first, second []tapQueue
		allow         bool
	}{
		{"single", []tapQueue{q}, []tapQueue{q}, true},
		{"multiple queues", []tapQueue{q, second}, []tapQueue{q, second}, true},
		{"missing", nil, nil, false},
		{"same name other namespace", []tapQueue{neighbor}, []tapQueue{neighbor}, false},
		{"additional namespace", []tapQueue{q, neighbor}, []tapQueue{q, neighbor}, false},
		{"additional TAP", []tapQueue{q, wrong}, []tapQueue{q, wrong}, false},
		{"detached or TUN", []tapQueue{detached}, []tapQueue{detached}, false},
		{"ownership changed", []tapQueue{q}, []tapQueue{neighbor}, false},
		{"new descriptor", []tapQueue{q}, []tapQueue{second}, false},
		{"queue removed", []tapQueue{q, second}, []tapQueue{q}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			err := checkTAPs("tap0", slot, func() ([]tapQueue, error) {
				calls++
				if calls == 1 {
					return tc.first, nil
				}
				return tc.second, nil
			})
			if (err == nil) != tc.allow || (tc.allow && calls != 2) {
				t.Fatalf("observations=%d, error=%v", calls, err)
			}
		})
	}
	calls := 0
	err := checkTAPs("tap0", slot, func() ([]tapQueue, error) {
		calls++
		if calls == 1 {
			return []tapQueue{q}, nil
		}
		return nil, os.ErrPermission
	})
	if !errors.Is(err, os.ErrPermission) {
		t.Fatalf("incomplete second scan: %v", err)
	}
}

func TestOwnerPinRetainsAssignment(t *testing.T) {
	v := exampleProcess()
	ns, err := os.Stat(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	other, err := os.Stat(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	q := []tapQueue{{fd: 8}, {fd: 11}}
	var pin OwnerPin
	if pin.confirm(v, ns, nil) == nil {
		t.Fatal("accepted absent observation")
	}
	if err := pin.confirm(v, ns, q); err != nil {
		t.Fatal(err)
	}
	q[0].fd++
	replaced := v
	replaced.Run = "replacement"
	good := []tapQueue{{fd: 8}, {fd: 11}}
	if pin.confirm(v, ns, q) == nil || pin.confirm(v, ns, good[:1]) == nil || pin.confirm(v, other, good) == nil || pin.confirm(replaced, ns, good) == nil {
		t.Fatal("adopted a different assignment")
	}
	if err := pin.confirm(v, ns, good); err != nil {
		t.Fatalf("changed original baseline: %v", err)
	}
}
