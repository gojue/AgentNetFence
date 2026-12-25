// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//go:build linux && anf_isolated

package takeover

import (
	"encoding/binary"
	"net"
	"os"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// These fixed test vectors go only from a disposable child TAP to its own
// namespace's gateway. No external interface, DNS lookup or route is used.
func isolatedFrames(t *testing.T, tap *os.File) {
	t.Helper()
	dev, err := net.InterfaceByName("tap0")
	if err != nil {
		t.Fatal(err)
	}
	write := func(ethertype uint16, payload []byte) {
		frame := make([]byte, 14+len(payload))
		copy(frame, dev.HardwareAddr)
		copy(frame[6:], []byte{2, 0, 0, 0, 1, 2})
		binary.BigEndian.PutUint16(frame[12:], ethertype)
		copy(frame[14:], payload)
		if n, err := tap.Write(frame); err != nil || n != len(frame) {
			t.Fatalf("TAP frame incomplete: %d %v", n, err)
		}
	}
	ipv6 := make([]byte, 40)
	ipv6[0], ipv6[6], ipv6[7] = 0x60, 59, 1
	ipv6[8], ipv6[23], ipv6[24], ipv6[39] = 0xfd, 2, 0xfd, 1
	write(unix.ETH_P_IPV6, ipv6)

	// A final gateway DNS datagram is a positive control after the denied
	// UDP ports and IPv4 fragment. Its payload is an empty DNS question.
	for _, tc := range []struct{ port, flags uint16 }{
		{443, 0}, {123, 0}, {53, 0x2000}, {53, 0},
	} {
		msg := make([]byte, 44)
		msg[0], msg[8], msg[9] = 0x45, 64, unix.IPPROTO_UDP
		binary.BigEndian.PutUint16(msg[2:], uint16(len(msg)))
		binary.BigEndian.PutUint16(msg[6:], tc.flags)
		copy(msg[12:], []byte{10, 250, 1, 2, 10, 250, 1, 1})
		var sum uint32
		for i := 0; i < 20; i += 2 {
			sum += uint32(binary.BigEndian.Uint16(msg[i:]))
		}
		for sum > 0xffff {
			sum = sum>>16 + sum&0xffff
		}
		binary.BigEndian.PutUint16(msg[10:], ^uint16(sum))
		binary.BigEndian.PutUint16(msg[20:], 40321)
		binary.BigEndian.PutUint16(msg[22:], tc.port)
		binary.BigEndian.PutUint16(msg[24:], uint16(len(msg)-20))
		binary.BigEndian.PutUint16(msg[28:], tc.flags+tc.port)
		write(unix.ETH_P_IP, msg)
	}
}

func expectGatewayDatagram(t *testing.T, udp *net.UDPConn) {
	t.Helper()
	if err := udp.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var msg [32]byte
	n, from, err := udp.ReadFromUDPAddrPort(msg[:])
	if err != nil || n != 16 || from.String() != "10.250.1.2:40321" || binary.BigEndian.Uint16(msg[:]) != 53 {
		t.Fatalf("gateway datagram: %d, %v, %v", n, from, err)
	}
}

// A listener must retain IP_TRANSPARENT throughout its lifetime.
func changeTransparency(t *testing.T, listener syscall.Conn, value int) {
	t.Helper()
	raw, err := listener.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var changed error
	err = raw.Control(func(fd uintptr) { changed = unix.SetsockoptInt(int(fd), unix.SOL_IP, unix.IP_TRANSPARENT, value) })
	if err != nil || changed != nil {
		t.Fatal("change listener mode", err, changed)
	}
}
