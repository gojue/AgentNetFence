// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package runtimeid

import (
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestVerifyOwnerRejectsStaleAndWrongNamespace(t *testing.T) {
	v := localProcess(t, os.Getpid())
	f, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := VerifyOwner(v, nil); err == nil {
		t.Fatal("accepted a missing namespace")
	}
	oldBoot, oldProcess := v, v
	oldBoot.BootID = "00000000-0000-0000-0000-000000000000"
	oldProcess.StartTicks++
	for _, tc := range []struct {
		run  Instance
		want string
	}{
		{oldBoot, "host boot mismatch"},
		{oldProcess, "start identity mismatch"},
		{v, "network namespace mismatch"},
	} {
		if err := VerifyOwner(tc.run, f); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("want %q, got %v", tc.want, err)
		}
		if _, err := f.Stat(); err != nil {
			t.Fatalf("caller lost namespace fd: %v", err)
		}
	}
}

func TestTunDeviceFilter(t *testing.T) {
	st := unix.Stat_t{Mode: unix.S_IFCHR | 0600, Rdev: unix.Mkdev(10, 200)}
	if !isTun(&st) {
		t.Fatal("missed the TUN/TAP character device")
	}
	st.Mode = unix.S_IFREG
	if isTun(&st) {
		t.Fatal("accepted a regular file")
	}
	st.Mode = unix.S_IFCHR
	st.Rdev = unix.Mkdev(10, 201)
	if isTun(&st) {
		t.Fatal("accepted a different device")
	}
}

func TestAttachedTAP(t *testing.T) {
	if !attachedTAP(unix.IFF_TAP | unix.IFF_MULTI_QUEUE | unix.IFF_NO_PI | unix.IFF_VNET_HDR) {
		t.Fatal("refused attached multiqueue TAP")
	}
	for _, flags := range []uint16{0, unix.IFF_TUN, unix.IFF_TAP | unix.IFF_TUN, unix.IFF_TAP | unix.IFF_DETACH_QUEUE} {
		if attachedTAP(flags) {
			t.Fatalf("accepted flags %#x", flags)
		}
	}
}

func TestReadQueuesRequiresCompleteScan(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(dir+"/1", nil, 0600); err != nil {
		t.Fatal(err)
	}
	if qs, err := readQueues(-1, dir); err != nil || len(qs) != 0 {
		t.Fatalf("regular file treated as queue: %v, %v", qs, err)
	}
	if err := os.Symlink("gone", dir+"/2"); err != nil {
		t.Fatal(err)
	}
	if _, err := readQueues(-1, dir); err == nil {
		t.Fatal("accepted a disappeared descriptor")
	}
	if _, err := inspectQueue(-1, 2); err == nil {
		t.Fatal("accepted an invalid pidfd")
	}
}
