// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package runtimeid

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// VerifyOwner checks a monitored VMM and all its TUN/TAP descriptors against
// the caller's open, non-host network namespace. The caller retains the file
// and must keep Watch active until the binding and its connections are gone.
func VerifyOwner(v Instance, namespace *os.File) error {
	var pin OwnerPin
	return pin.Verify(v, namespace)
}

// Verify revalidates every property on every call. The initial observation
// becomes the expected assignment only after the final pidfd liveness check.
func (p *OwnerPin) Verify(v Instance, namespace *os.File) error {
	if _, err := New([]Instance{v}); err != nil {
		return err
	}
	if namespace == nil {
		return errors.New("missing slot namespace")
	}
	slot, err := namespace.Stat()
	if err != nil {
		return err
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return err
	}
	if strings.TrimSpace(string(boot)) != v.BootID {
		return errors.New("VMM host boot mismatch")
	}

	// Pin before consulting /proc by PID. A final poll also rejects zombies
	// and exits during inspection, even if the numeric PID has been recycled.
	pidfd, err := unix.PidfdOpen(v.PID, 0)
	if err != nil {
		return fmt.Errorf("pin VMM: %w", err)
	}
	defer unix.Close(pidfd)
	proc := "/proc/" + strconv.Itoa(v.PID)
	stat, err := os.ReadFile(proc + "/stat")
	if err != nil {
		return err
	}
	if ticks, err := parseStartTicks(string(stat)); err != nil || ticks != v.StartTicks {
		return errors.New("VMM process start identity mismatch")
	}
	checkNamespace := func() error {
		ns, err := os.Stat(proc + "/ns/net")
		if err != nil {
			return err
		}
		if !os.SameFile(slot, ns) {
			return errors.New("VMM network namespace mismatch")
		}
		return nil
	}
	if err := checkNamespace(); err != nil {
		return err
	}
	var observed []tapQueue
	err = checkTAPs(v.Slot.TAP, slot, func() ([]tapQueue, error) {
		var err error
		observed, err = readQueues(pidfd, proc+"/fd")
		return observed, err
	})
	if err != nil {
		return err
	}
	if err := checkNamespace(); err != nil {
		return err
	}
	poll := []unix.PollFd{{Fd: int32(pidfd), Events: unix.POLLIN}}
	if n, err := unix.Poll(poll, 0); err != nil {
		return fmt.Errorf("check VMM liveness: %w", err)
	} else if n != 0 {
		return errors.New("VMM exited during verification")
	}
	return p.confirm(v, slot, observed)
}

// Linux /dev/net/tun uses the misc character device 10:200. A jail may
// provide it under another name. Never issue device ioctls on other files.
func isTun(st *unix.Stat_t) bool {
	return st.Mode&unix.S_IFMT == unix.S_IFCHR && uint64(st.Rdev) == unix.Mkdev(10, 200)
}

func readQueues(pidfd int, dir string) ([]tapQueue, error) {
	entries, err := os.ReadDir(dir) // sorted, so descriptor sets compare deterministically
	if err != nil {
		return nil, err
	}
	var queues []tapQueue
	for _, e := range entries {
		var st unix.Stat_t
		if err := unix.Stat(dir+"/"+e.Name(), &st); err != nil {
			return nil, fmt.Errorf("inspect VMM descriptor: %w", err)
		}
		if !isTun(&st) {
			continue
		}
		fd, err := strconv.Atoi(e.Name())
		if err != nil {
			return nil, err
		}
		q, err := inspectQueue(pidfd, fd)
		if err != nil {
			return nil, fmt.Errorf("inspect VMM TUN/TAP: %w", err)
		}
		queues = append(queues, q)
	}
	return queues, nil
}

func inspectQueue(pidfd, target int) (tapQueue, error) {
	fd, err := unix.PidfdGetfd(pidfd, target, 0)
	if err != nil {
		return tapQueue{}, fmt.Errorf("pidfd_getfd: %w", err)
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return tapQueue{}, err
	}
	if !isTun(&st) {
		return tapQueue{}, errors.New("VMM descriptor changed before inspection")
	}
	var req unix.Ifreq
	if err := unix.IoctlIfreq(fd, unix.TUNGETIFF, &req); err != nil {
		return tapQueue{}, fmt.Errorf("TUNGETIFF: %w", err)
	}
	// The VMM may have inherited a descriptor from another namespace. Its
	// own namespace and the interface name alone cannot establish ownership.
	nsfd, err := unix.IoctlRetInt(fd, unix.TUNGETDEVNETNS)
	if err != nil {
		return tapQueue{}, fmt.Errorf("TUNGETDEVNETNS: %w", err)
	}
	ns := os.NewFile(uintptr(nsfd), "TAP namespace")
	defer ns.Close()
	info, err := ns.Stat()
	if err != nil {
		return tapQueue{}, err
	}
	return tapQueue{fd: target, name: req.Name(), attached: attachedTAP(req.Uint16()), namespace: info}, nil
}

func attachedTAP(flags uint16) bool {
	const mask = unix.IFF_TAP | unix.IFF_TUN | unix.IFF_DETACH_QUEUE
	return flags&mask == unix.IFF_TAP
}
