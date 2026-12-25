// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package runtimeid

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestParseStartTicks(t *testing.T) {
	prefix := "123 (name ) with spaces) S " + strings.Repeat("1 ", 18)
	if ticks, err := parseStartTicks(prefix + "512 4"); err != nil || ticks != 512 {
		t.Fatalf("ticks = %d, err = %v", ticks, err)
	}
	for _, bad := range []string{"invalid", "123 (short) S 1 2", prefix + "oops"} {
		if _, err := parseStartTicks(bad); err == nil {
			t.Fatalf("accepted bad stat %q", bad)
		}
	}
}

func localProcess(t *testing.T, pid int) Instance {
	t.Helper()
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		t.Fatal(err)
	}
	stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		t.Fatal(err)
	}
	ticks, err := parseStartTicks(string(stat))
	if err != nil {
		t.Fatal(err)
	}
	v := exampleProcess()
	v.PID, v.StartTicks, v.BootID = pid, ticks, strings.TrimSpace(string(boot))
	return v
}

func TestWatchRejectsStaleBinding(t *testing.T) {
	current := localProcess(t, os.Getpid())
	oldBoot, oldStart := current, current
	oldBoot.BootID = "00000000-0000-0000-0000-000000000000"
	oldStart.StartTicks++
	for _, stale := range []Instance{oldBoot, oldStart} {
		r, err := New([]Instance{stale})
		if err != nil {
			t.Fatal(err)
		}
		if ch, err := r.Watch(t.Context(), func(string, string) {}); err == nil || ch != nil {
			t.Fatal("watch accepted a stale boot or process identity")
		}
	}
}

func TestWatchCancellation(t *testing.T) {
	r, err := New([]Instance{localProcess(t, os.Getpid())})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ch, err := r.Watch(ctx, func(vm, run string) { t.Errorf("unexpected exit %s/%s", vm, run) })
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case _, open := <-ch:
		if open {
			t.Fatal("cancellation reported process failure")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("watch failed to stop")
	}
}

// A separate copy of this test binary models a VMM. Its lifetime is controlled
// by stdin so the test does not need a hypervisor or privileges.
func startVMM(t *testing.T) (Instance, io.Closer) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestWatchProcessExit$")
	cmd.Env = append(os.Environ(), "ANF_TEST_PROCESS=1")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Wait() })
	return localProcess(t, cmd.Process.Pid), stdin
}

func TestWatchProcessExit(t *testing.T) {
	if os.Getenv("ANF_TEST_PROCESS") == "1" {
		_, _ = io.Copy(io.Discard, os.Stdin)
		return
	}
	a, inputA := startVMM(t)
	b, inputB := startVMM(t)
	b.VM, b.Run, b.Slot.NetNS, b.Socket = "vm-b", "run-2", "slot-b", ""
	r, err := New([]Instance{a, b})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	exits := make(chan [2]string, 4)
	ch, err := r.Watch(ctx, func(vm, run string) { exits <- [2]string{vm, run} })
	if err != nil {
		t.Fatal(err)
	}
	// Retiring A must preserve the monitor for B. Retiring B must still
	// leave the watch open until explicit cancellation.
	for _, want := range []struct {
		Instance
		input io.Closer
	}{{a, inputA}, {b, inputB}} {
		if err := want.input.Close(); err != nil {
			t.Fatal(err)
		}
		select {
		case got := <-exits:
			if got != [2]string{want.VM, want.Run} {
				t.Fatalf("incorrect exit notification %v", got)
			}
		case err := <-ch:
			t.Fatalf("process exit stopped inventory: %v", err)
		case <-time.After(10 * time.Second):
			t.Fatalf("missing exit notification for %s", want.VM)
		}
	}
	select {
	case got := <-exits:
		t.Fatalf("duplicate exit notification %v", got)
	case err := <-ch:
		t.Fatalf("empty watch stopped before cancellation: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	// The exited children have not been reaped. Their stat files can
	// still match, but a new activation must reject them synchronously.
	if stale, err := r.Watch(ctx, func(string, string) {}); err == nil || stale != nil {
		t.Fatal("new inventory accepted an exited VMM")
	}
	cancel()
	select {
	case err, ok := <-ch:
		if ok {
			t.Fatalf("unexpected monitor failure: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("empty watch failed to stop")
	}
}

func TestInvalidProcessDescriptorFailsEntireWatch(t *testing.T) {
	// The negative first descriptor is ignored by poll. The second is
	// outside Linux's descriptor range and must report POLLNVAL.
	s := processSet{
		fds:    []unix.PollFd{{Fd: -1}, {Fd: 1<<31 - 1, Events: unix.POLLIN}},
		owners: []string{"", "vm-a"},
	}
	if err := s.poll(t.Context(), func(string) { t.Fatal("invalid descriptor treated as a clean process exit") }); err == nil {
		t.Fatal("invalid pidfd did not invalidate the inventory")
	}
}
