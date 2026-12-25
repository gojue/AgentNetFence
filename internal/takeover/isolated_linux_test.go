// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//go:build linux && anf_isolated

package takeover

import (
	"bufio"
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/gojue/agentnetfence/internal/ingress"
	"github.com/gojue/agentnetfence/internal/runtimeid"

	"golang.org/x/sys/unix"
)

// Run only on a disposable Linux test host. Each synthetic VMM inherits a
// fresh, disconnected netns. Its nonpersistent TAP disappears on process exit.
func TestIsolatedTakeover(t *testing.T) {
	if os.Getenv("ANF_ISOLATED_VMM") == "1" {
		holdIsolatedTAP(t)
		return
	}
	a, send := isolatedInstance(t, "a")
	b, _ := isolatedInstance(t, "b")
	runs := isolatedRuns{a.VM: t.Context(), b.VM: t.Context()}
	wrong := a
	wrong.Slot = b.Slot
	if n, err := Prepare(t.Context(), []runtimeid.Instance{wrong}, runs); err == nil {
		n.Close()
		t.Fatal("accepted the other VMM's namespace with the same TAP name")
	}
	n, err := Prepare(t.Context(), []runtimeid.Instance{a, b}, runs)
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	var tcpA syscall.Conn
	var udpA *net.UDPConn
	for _, v := range []runtimeid.Instance{a, b} {
		tcp, err := n.Listen(v.Slot)
		if err != nil {
			t.Fatal(err)
		}
		defer tcp.Close()
		udp, err := n.ListenDNS(v.Slot)
		if err != nil {
			t.Fatal(err)
		}
		defer udp.Close()
		checkListener(t, tcp.(syscall.Conn), v.Slot, 1)
		checkListener(t, udp, v.Slot, 0)
		if v.VM == a.VM {
			tcpA = tcp.(syscall.Conn)
			udpA = udp
		}
	}
	if err := n.Verify(t.Context()); err != nil {
		t.Fatal(err)
	}
	reports := map[string]DropReport{}
	n.SetDropReporter(func(report DropReport) { reports[report.VM] = report })
	send()
	expectGatewayDatagram(t, udpA)
	if err := n.Verify(t.Context()); err != nil {
		t.Fatal(err)
	}
	drops := reports[a.VM]
	if drops.Run != a.Run || drops.Slot != a.Slot.NetNS ||
		drops.Counters.OtherProtocol.Packets != 2 || drops.Counters.Fragments.Packets != 1 ||
		drops.Counters.NonIPv4.Packets != 1 || drops.Counters.OtherProtocol.Bytes == 0 {
		t.Fatalf("unexpected slot A counters: %+v", drops)
	}
	if peer := reports[b.VM].Counters; peer.OtherProtocol.Packets != 0 || peer.Fragments.Packets != 0 || peer.NonIPv4.Packets != 0 {
		t.Fatal("neighbor charged for slot A drops", peer)
	}
	t.Logf("slot A confirmed gateway UDP and kernel drops: %+v", drops.Counters)
	changeTransparency(t, tcpA, 0)
	if err := n.Verify(t.Context()); err == nil || !strings.Contains(err.Error(), "transparency") {
		t.Fatalf("listener mode drift went unnoticed: %v", err)
	}
	// Restore the synthetic fault before testing an independent route failure.
	changeTransparency(t, tcpA, 1)
	if err := n.Verify(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := udpA.Close(); err != nil {
		t.Fatal(err)
	}
	if err := n.Verify(t.Context()); err != nil {
		t.Fatal("retired listener remained active", err)
	}
	isolatedIP(t, "-n", a.Slot.NetNS, "-4", "rule", "del", "priority", "1047")
	if err := n.Verify(t.Context()); err == nil {
		t.Fatal("missing fwmark rule did not invalidate the installation")
	}
}

func checkListener(t *testing.T, sock syscall.Conn, slot ingress.Slot, transparent int) {
	t.Helper()
	want, err := os.Stat("/var/run/netns/" + slot.NetNS)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := sock.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	if err := raw.Control(func(fd uintptr) {
		ns, err := unix.IoctlRetInt(int(fd), unix.SIOCGSKNS)
		if err != nil {
			t.Error(err)
			return
		}
		f := os.NewFile(uintptr(ns), "socket-netns")
		defer f.Close()
		if got, err := f.Stat(); err != nil || !os.SameFile(want, got) {
			t.Errorf("wrong socket namespace for %s: %v", slot.NetNS, err)
		}
		if dev, err := unix.GetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE); err != nil || dev != slot.TAP {
			t.Errorf("SO_BINDTODEVICE = %q: %v", dev, err)
		}
		if value, err := unix.GetsockoptInt(int(fd), unix.SOL_IP, unix.IP_TRANSPARENT); err != nil || value != transparent {
			t.Errorf("IP_TRANSPARENT = %d: %v", value, err)
		}
	}); err != nil {
		t.Fatal(err)
	}
}

type isolatedRuns map[string]context.Context

func (r isolatedRuns) RunContext(vm, run string) context.Context {
	if run != "run-"+vm {
		return nil
	}
	return r[vm]
}

func isolatedIP(t *testing.T, args ...string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(ctx, "/usr/sbin/ip", args...).CombinedOutput(); err != nil {
		t.Fatalf("ip %v: %v: %s", args, err, out)
	}
}

func holdIsolatedTAP(t *testing.T) {
	parent, err := os.Stat(fmt.Sprintf("/proc/%d/ns/net", os.Getppid()))
	self, selfErr := os.Stat("/proc/self/ns/net")
	if err != nil || selfErr != nil || os.SameFile(parent, self) {
		t.Fatal("refusing to create a TAP without a separate child network namespace")
	}
	tap, err := os.OpenFile("/dev/net/tun", os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer tap.Close()
	req, err := unix.NewIfreq("tap0")
	if err != nil {
		t.Fatal(err)
	}
	req.SetUint16(unix.IFF_TAP | unix.IFF_NO_PI | unix.IFF_TUN_EXCL)
	if err := unix.IoctlIfreq(int(tap.Fd()), unix.TUNSETIFF, req); err != nil {
		t.Fatal(err)
	}
	isolatedIP(t, "link", "set", "lo", "up")
	isolatedIP(t, "addr", "add", "10.250.1.1/30", "dev", "tap0")
	isolatedIP(t, "link", "set", "tap0", "up")
	fmt.Println("ready")
	scanner := bufio.NewScanner(os.Stdin)
	for scanner.Scan() {
		if scanner.Text() != "send" {
			t.Fatal("unexpected command")
		}
		isolatedFrames(t, tap)
		fmt.Println("sent")
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
}

func isolatedInstance(t *testing.T, vm string) (runtimeid.Instance, func()) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	t.Cleanup(cancel)
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestIsolatedTakeover$")
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNET}
	cmd.Env = append(os.Environ(), "ANF_ISOLATED_VMM=1")
	cmd.Stderr = os.Stderr
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		input.Close()
		if err := cmd.Wait(); err != nil {
			t.Errorf("synthetic VMM: %v", err)
		}
	})
	reader := bufio.NewReader(output)
	if line, err := reader.ReadString('\n'); err != nil || line != "ready\n" {
		input.Close()
		detail, _ := io.ReadAll(reader)
		t.Fatalf("TAP not ready: %s%s", line, detail)
	}

	pid := strconv.Itoa(cmd.Process.Pid)
	ns := "anf-test-" + rand.Text()
	isolatedIP(t, "netns", "attach", ns, pid)
	t.Cleanup(func() { isolatedIP(t, "netns", "delete", ns) })
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("/proc/" + pid + "/stat")
	if err != nil {
		t.Fatal(err)
	}
	stat := string(raw)
	ticks, err := strconv.ParseUint(strings.Fields(stat[strings.LastIndexByte(stat, ')')+1:])[19], 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	return runtimeid.Instance{
			VM: vm, Run: "run-" + vm, Runtime: "test", PID: cmd.Process.Pid, StartTicks: ticks, BootID: strings.TrimSpace(string(boot)),
			Slot: ingress.Slot{NetNS: ns, TAP: "tap0", GuestIP: "10.250.1.2", GuestMAC: "02:00:00:00:01:02", Port: 15001, DNS: "10.250.1.1"},
		}, func() {
			t.Helper()
			if _, err := io.WriteString(input, "send\n"); err != nil {
				t.Fatal(err)
			}
			if line, err := reader.ReadString('\n'); err != nil || line != "sent\n" {
				t.Fatalf("TAP write failed: %q %v", line, err)
			}
		}
}
