// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//go:build linux

// PID 1 for the isolated Firecracker lab initramfs. No shell or external
// networking utilities are present in the image.
package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"

	"github.com/gojue/agentnetfence/internal/logging"
)

var logger = logging.New(os.Stderr).With().Str("component", "guestinit").Logger()

const guestMAC = "02:00:00:00:01:02"

type attr struct {
	kind uint16
	data []byte
}

// Use a fresh, unsubscribed NETLINK_ROUTE socket for each change. The kernel
// sends NLMSG_ERROR with errno zero for a successful ACK.
func change(kind, flags uint16, payload any, attrs ...attr) error {
	order := binary.NativeEndian
	b, err := binary.Append(make([]byte, unix.SizeofNlMsghdr), order, payload)
	if err != nil {
		return err
	}
	for _, a := range attrs {
		b = order.AppendUint16(b, uint16(unix.SizeofRtAttr+len(a.data)))
		b = order.AppendUint16(b, a.kind)
		b = append(b, a.data...)
		for len(b)%4 != 0 {
			b = append(b, 0)
		}
	}
	header := unix.NlMsghdr{
		Len: uint32(len(b)), Type: kind, Seq: 1,
		Flags: unix.NLM_F_REQUEST | unix.NLM_F_ACK | flags,
	}
	if _, err := binary.Encode(b, order, header); err != nil {
		return err
	}
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 2}); err != nil {
		return err
	}
	if err := unix.Sendto(fd, b, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}
	var reply [4096]byte
	n, from, err := unix.Recvfrom(fd, reply[:], 0)
	if err != nil {
		return err
	}
	peer, ok := from.(*unix.SockaddrNetlink)
	var ack unix.NlMsghdr
	if !ok || peer.Pid != 0 || n < unix.SizeofNlMsghdr+4 {
		return errors.New("invalid route acknowledgement")
	}
	if _, err := binary.Decode(reply[:n], order, &ack); err != nil ||
		ack.Seq != header.Seq || ack.Type != unix.NLMSG_ERROR {
		return errors.New("unexpected route message")
	}
	if code := int32(order.Uint32(reply[unix.SizeofNlMsghdr:])); code != 0 {
		return fmt.Errorf("rtnetlink type %d: %w", kind, unix.Errno(-code))
	}
	return nil
}

func up(index int) error {
	return change(unix.RTM_NEWLINK, 0, unix.IfInfomsg{
		Family: unix.AF_UNSPEC, Index: int32(index), Flags: unix.IFF_UP, Change: unix.IFF_UP,
	})
}

func configureNetwork() error {
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		return err
	}
	if err := up(lo.Index); err != nil {
		return fmt.Errorf("bring up lo: %w", err)
	}
	devices, err := net.Interfaces()
	if err != nil {
		return err
	}
	for _, dev := range devices {
		if dev.Flags&net.FlagLoopback != 0 || len(dev.HardwareAddr) != 6 {
			continue
		}
		driver, err := os.Readlink(filepath.Join("/sys/class/net", dev.Name, "device/driver"))
		if err != nil || filepath.Base(driver) != "virtio_net" {
			continue
		}
		// Do not silently mask a misconfigured Firecracker device.
		if dev.HardwareAddr.String() != guestMAC {
			return fmt.Errorf("%s has MAC %s, expected %s", dev.Name, dev.HardwareAddr, guestMAC)
		}
		if err := up(dev.Index); err != nil {
			return fmt.Errorf("bring up %s: %w", dev.Name, err)
		}
		const replace = unix.NLM_F_CREATE | unix.NLM_F_REPLACE
		addr := unix.IfAddrmsg{Family: unix.AF_INET, Prefixlen: 24, Index: uint32(dev.Index)}
		ip := []byte{10, 250, 1, 2}
		if err := change(unix.RTM_NEWADDR, replace, addr,
			attr{unix.IFA_LOCAL, ip}, attr{unix.IFA_ADDRESS, ip}); err != nil {
			return fmt.Errorf("assign IPv4: %w", err)
		}
		route := unix.RtMsg{
			Family: unix.AF_INET, Table: unix.RT_TABLE_MAIN, Protocol: unix.RTPROT_BOOT,
			Scope: unix.RT_SCOPE_UNIVERSE, Type: unix.RTN_UNICAST,
		}
		if err := change(unix.RTM_NEWROUTE, replace, route,
			attr{unix.RTA_GATEWAY, []byte{10, 250, 1, 1}},
			attr{unix.RTA_OIF, binary.NativeEndian.AppendUint32(nil, uint32(dev.Index))}); err != nil {
			return fmt.Errorf("default route: %w", err)
		}
		logger.Info().Str("interface", dev.Name).Msg("guest network ready")
		return nil
	}
	return errors.New("no virtio_net Ethernet device")
}

func vsockReady() error {
	// Minimal kernels without devtmpfs may support sockets without a /dev/vsock node.
	if fd, err := unix.Open("/dev/vsock", unix.O_RDONLY|unix.O_CLOEXEC, 0); err == nil {
		defer unix.Close(fd)
		cid, err := unix.IoctlGetUint32(fd, unix.IOCTL_VM_SOCKETS_GET_LOCAL_CID)
		if err != nil {
			return err
		}
		if cid <= unix.VMADDR_CID_HOST || cid == unix.VMADDR_CID_ANY {
			return fmt.Errorf("waiting for guest CID, got %d", cid)
		}
	}
	fd, err := unix.Socket(unix.AF_VSOCK, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	return unix.Bind(fd, &unix.SockaddrVM{CID: unix.VMADDR_CID_ANY, Port: unix.VMADDR_PORT_ANY})
}

func await(name string, f func() error) {
	for i := 0; ; i++ {
		err := f()
		if err == nil {
			return
		}
		if i%20 == 0 {
			logger.Warn().Str("resource", name).Err(err).Msg("waiting for guest resource")
		}
		time.Sleep(250 * time.Millisecond)
	}
}

func main() {
	if os.Getpid() != 1 {
		logger.Fatal().Msg("only run as PID 1 in the lab guest")
	}
	logger.Info().Msg("guest init started")
	for path, fs := range map[string]string{"/proc": "proc", "/sys": "sysfs"} {
		await(path, func() error {
			return unix.Mount(fs, path, fs, unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, "")
		})
	}
	if err := unix.Mount("devtmpfs", "/dev", "devtmpfs", unix.MS_NOSUID|unix.MS_NOEXEC, "mode=0755"); err != nil {
		logger.Warn().Err(err).Msg("using initramfs device nodes")
	}
	await("network", configureNetwork)
	for {
		await("vsock", vsockReady)
		cmd := exec.Command("/agent", "serve")
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
		err := cmd.Run()
		logger.Warn().Err(err).Msg("agent unexpectedly stopped, restarting in 1s")
		time.Sleep(time.Second)
	}
}
