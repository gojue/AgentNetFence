// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package ingress

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"
)

// Listen returns a transparent socket in the slot namespace. Linux TPROXY
// preserves the original destination in each accepted connection's LocalAddr.
// The caller and its outbound connections stay in the host namespace.
func (s Slot) Listen() (net.Listener, error) {
	return s.ListenPinned(nil)
}

// ListenPinned binds using an already pinned namespace when supplied.
func (s Slot) ListenPinned(ns *os.File) (net.Listener, error) {
	return inSlot(s, enterPinned(ns), func() (net.Listener, error) {
		cfg := s.socketConfig(true)
		return cfg.Listen(context.Background(), "tcp4", "0.0.0.0:"+strconv.Itoa(int(s.Port)))
	})
}

// ListenDNS receives only traffic to the slot gateway on UDP/53. The TCP/53
// path uses Listen. No transparent bind or DNS forwarding is needed here.
func (s Slot) ListenDNS() (*net.UDPConn, error) {
	return s.ListenDNSPinned(nil)
}

// ListenDNSPinned binds using an already pinned namespace when supplied.
func (s Slot) ListenDNSPinned(ns *os.File) (*net.UDPConn, error) {
	if s.DNS == "" {
		return nil, errors.New("slot DNS is disabled")
	}
	return inSlot(s, enterPinned(ns), func() (*net.UDPConn, error) {
		cfg := s.socketConfig(false)
		pc, err := cfg.ListenPacket(context.Background(), "udp4", s.DNS+":53")
		if err != nil {
			return nil, err
		}
		udp, ok := pc.(*net.UDPConn)
		if !ok {
			_ = pc.Close()
			return nil, errors.New("unexpected DNS socket type")
		}
		return udp, nil
	})
}

func (s Slot) socketConfig(transparent bool) net.ListenConfig {
	return net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var sockErr error
		err := c.Control(func(fd uintptr) {
			sockErr = unix.BindToDevice(int(fd), s.TAP)
			if sockErr == nil && transparent {
				sockErr = unix.SetsockoptInt(int(fd), unix.SOL_IP, unix.IP_TRANSPARENT, 1)
			}
		})
		return errors.Join(err, sockErr)
	}}
}

// Call the returned restore function once on the same locked thread.
func enterPinned(ns *os.File) func(string) (func() error, error) {
	return func(name string) (func() error, error) {
		if ns != nil {
			return switchTo(name, int(ns.Fd()))
		}

		target, err := unix.Open("/var/run/netns/"+name,
			unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
		if err != nil {
			return nil, fmt.Errorf("open slot netns %q: %w", name, err)
		}
		defer unix.Close(target)
		return switchTo(name, target)
	}
}

// InNamespace runs work on a dedicated locked thread. Only the pinned file
// descriptor is used, even if the orchestrator subsequently replaces the name.
func (s Slot) InNamespace(ns *os.File, work func() error) error {
	if ns == nil {
		return errors.New("missing pinned namespace")
	}
	_, err := inSlot(s, enterPinned(ns), func() (noSocket, error) { return noSocket{}, work() })
	return err
}

type noSocket struct{}

func (noSocket) Close() error { return nil }

func switchTo(name string, target int) (func() error, error) {
	original, err := unix.Open("/proc/thread-self/ns/net", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open current thread netns: %w", err)
	}
	var host, slot unix.Stat_t
	if err = unix.Fstat(original, &host); err == nil {
		err = unix.Fstat(target, &slot)
	}
	if err == nil && host.Dev == slot.Dev && host.Ino == slot.Ino {
		err = errors.New("refusing to listen in the host netns")
	}
	if err == nil {
		err = unix.Setns(target, unix.CLONE_NEWNET)
	}
	if err != nil {
		_ = unix.Close(original)
		return nil, fmt.Errorf("enter slot netns %q: %w", name, err)
	}
	return func() error {
		defer unix.Close(original)
		return unix.Setns(original, unix.CLONE_NEWNET)
	}, nil
}
