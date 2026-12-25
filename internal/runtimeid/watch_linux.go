// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package runtimeid

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// The comm field is parenthesized and can itself contain ')' and spaces.
// Starting after its last delimiter makes starttime (field 22) index 19.
func parseStartTicks(stat string) (uint64, error) {
	end := strings.LastIndexByte(stat, ')')
	if end < 0 {
		return 0, errors.New("malformed process stat")
	}
	fields := strings.Fields(stat[end+1:])
	if len(fields) < 20 {
		return 0, errors.New("incomplete process stat")
	}
	return strconv.ParseUint(fields[19], 10, 64)
}

// The monitor exclusively owns both slices. Entry zero is always the
// cancellation pipe, even after the last VMM has exited.
type processSet struct {
	fds    []unix.PollFd
	owners []string
}

func (r *Registry) watch(ctx context.Context, onExit func(vm, run string)) (<-chan error, error) {
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return nil, err
	}
	// Closing the writer wakes a blocking poll on cancellation without
	// closing any monitored descriptor while another thread is using it.
	reader, writer, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	set := processSet{
		fds:    []unix.PollFd{{Fd: int32(reader.Fd()), Events: unix.POLLIN}},
		owners: []string{""},
	}
	release := func() {
		reader.Close()
		writer.Close()
		for _, p := range set.fds[1:] {
			unix.Close(int(p.Fd))
		}
	}
	armed := false
	defer func() {
		if !armed {
			release()
		}
	}()
	for vm, v := range r.byVM {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if v.BootID != strings.TrimSpace(string(boot)) {
			return nil, fmt.Errorf("VM %s belongs to a different host boot", vm)
		}
		// Pin first. If the PID is recycled during procfs lookup, the
		// original pidfd remains bound to the process that exited.
		fd, err := unix.PidfdOpen(v.PID, 0)
		if err != nil {
			return nil, fmt.Errorf("VM %s: open pidfd: %w", vm, err)
		}
		set.fds = append(set.fds, unix.PollFd{Fd: int32(fd), Events: unix.POLLIN})
		set.owners = append(set.owners, vm)
		stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", v.PID))
		if err != nil {
			return nil, err
		}
		if ticks, err := parseStartTicks(string(stat)); err != nil || ticks != v.StartTicks {
			return nil, fmt.Errorf("VM %s process start identity mismatch", vm)
		}
	}
	// A zombie still has a stat record. Check every pidfd synchronously
	// before letting the caller install a policy.
	if err := set.poll(ctx, nil); err != nil {
		return nil, err
	}
	failed := make(chan error, 1)
	armed = true
	go func() {
		defer close(failed)
		defer release()
		stop := context.AfterFunc(ctx, func() { writer.Close() })
		defer stop()
		if err := set.poll(ctx, func(vm string) { onExit(vm, r.byVM[vm].Run) }); err != nil && ctx.Err() == nil {
			failed <- err
		}
	}()
	return failed, nil
}

// A nil callback selects the nonblocking preflight. Any ready descriptor
// invalidates the inventory before any policy may be installed.
func (s *processSet) poll(ctx context.Context, exit func(vm string)) error {
	timeout := -1
	if exit == nil {
		timeout = 0
	}
	for {
		n, err := unix.Poll(s.fds, timeout)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return fmt.Errorf("poll VMM processes: %w", err)
		}
		if n == 0 && exit == nil {
			return nil
		}
		if s.fds[0].Revents != 0 {
			return errors.New("runtime monitor interrupted")
		}
		// Work backwards so the last live entry can replace a retired slot
		// without hiding other exits delivered by this same poll.
		for i := len(s.fds) - 1; i > 0; i-- {
			p, vm := s.fds[i], s.owners[i]
			if p.Revents == 0 {
				continue
			}
			// A reaped process can report POLLHUP alongside POLLIN.
			if p.Revents != unix.POLLIN && p.Revents != unix.POLLIN|unix.POLLHUP {
				return fmt.Errorf("VM %s process monitor failed (events %#x)", vm, p.Revents)
			}
			if exit == nil {
				return fmt.Errorf("VM %s exited before activation", vm)
			}
			unix.Close(int(p.Fd))
			last := len(s.fds) - 1
			s.fds[i], s.owners[i] = s.fds[last], s.owners[last]
			s.fds, s.owners = s.fds[:last], s.owners[:last]
			exit(vm)
		}
	}
}

// Exited proves that the original owner is gone. Permission errors and
// malformed procfs results must never be interpreted as release evidence.
func Exited(v Instance) (bool, error) {
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return false, err
	}
	if strings.TrimSpace(string(boot)) != v.BootID {
		return true, nil
	}
	stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", v.PID))
	if errors.Is(err, os.ErrNotExist) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	start, err := parseStartTicks(string(stat))
	if err != nil {
		return false, err
	}
	return start != v.StartTicks, nil
}
