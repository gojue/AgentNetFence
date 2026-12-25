// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package takeover

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/gojue/agentnetfence/internal/ingress"
	"github.com/gojue/agentnetfence/internal/runtimeid"
	"golang.org/x/sys/unix"
)

type pinned struct {
	proof     runtimeid.OwnerPin
	v         runtimeid.Instance
	ns        *os.File
	info      os.FileInfo
	plan      *ingress.Plan
	socketsMu sync.Mutex
	tcp, udp  syscall.Conn
}

func pin(v runtimeid.Instance) (endpoint, error) {
	path := "/var/run/netns/" + v.Slot.NetNS
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err == nil {
		var host os.FileInfo
		host, err = os.Stat("/proc/thread-self/ns/net")
		if err == nil && os.SameFile(host, info) {
			err = errors.New("host namespace forbidden")
		}
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return &pinned{v: v, ns: f, info: info}, nil
}

func (p *pinned) identity() os.FileInfo { return p.info }
func (p *pinned) Close() error          { return p.ns.Close() }

func (p *pinned) owner() error {
	info, err := os.Lstat(p.ns.Name())
	if err != nil || !os.SameFile(info, p.info) {
		return errors.New("namespace name no longer matches pinned descriptor")
	}
	return p.proof.Verify(p.v, p.ns)
}

// Run only fixed system tools with no inherited loader, path, or proxy
// settings. The calling goroutine stays locked in this slot until Wait.
func run(ctx context.Context, stdin, tool string, args ...string) ([]byte, error) {
	if tool != "nft" && tool != "ip" {
		return nil, errors.New("unsupported ingress tool")
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/sbin/"+tool, args...)
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	cmd.Dir = "/"
	cmd.Stdin = strings.NewReader(stdin)
	// A configuration conflict must not allocate an unbounded ruleset in
	// the node process. Truncated diagnostic output is never trusted.
	var out toolOutput
	cmd.Stdout = &out
	cmd.WaitDelay = 250 * time.Millisecond
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("%s %s: %w", tool, strings.Join(args, " "), err)
	}
	return out.buf.Bytes(), nil
}

const maxOutput = 1 << 20

type toolOutput struct{ buf bytes.Buffer }

func (out *toolOutput) Write(chunk []byte) (int, error) {
	if len(chunk) > maxOutput-out.buf.Len() {
		return 0, errors.New("ingress tool output too large")
	}
	return out.buf.Write(chunk)
}

func (p *pinned) inside(fn func() error) error {
	return p.v.Slot.InNamespace(p.ns, func() error {
		for _, path := range []string{"/proc/sys/net/ipv4/ip_forward", "/proc/sys/net/ipv4/conf/" + p.v.Slot.TAP + "/forwarding"} {
			value, err := os.ReadFile(path)
			if err != nil || strings.TrimSpace(string(value)) != "0" {
				return errors.New("slot IPv4 forwarding must be disabled")
			}
		}
		return fn()
	})
}

func (p *pinned) install(ctx context.Context) error {
	if err := p.owner(); err != nil {
		return err
	}
	return p.inside(func() error {
		plan, err := ingress.Install(ctx, p.v.Slot, run)
		p.plan = plan
		return err
	})
}

func (p *pinned) verify(ctx context.Context) (ingress.DropCounters, error) {
	var counts ingress.DropCounters
	err := p.inside(func() error {
		var err error
		counts, err = p.plan.VerifyCounters(ctx, run)
		return err
	})
	if err != nil {
		return ingress.DropCounters{}, err
	}
	if err := p.verifyListeners(); err != nil {
		return ingress.DropCounters{}, err
	}
	return counts, nil
}

// Re-read the original socket descriptors, never fd numbers that could have
// been reused. The worker closes its own listener on lease expiry, isolation
// and replacement. Such a closed descriptor cannot forward and is retired;
// a still-open listener with changed properties fails the shared readback.
func (p *pinned) verifyListeners() error {
	p.socketsMu.Lock()
	defer p.socketsMu.Unlock()
	for index, socket := range []*syscall.Conn{&p.tcp, &p.udp} {
		if *socket == nil {
			continue
		}
		err := p.checkSocket(*socket, index == 0)
		if errors.Is(err, net.ErrClosed) {
			*socket = nil
			continue
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// Read the socket itself back before handing it to a worker. A successful
// bind does not establish the namespace, interface and transparent mode.
func (p *pinned) checkSocket(sock syscall.Conn, tcp bool) error {
	raw, err := sock.SyscallConn()
	if err != nil {
		return err
	}
	var check error
	err = raw.Control(func(rawfd uintptr) {
		fd := int(rawfd)
		ns, err := unix.IoctlRetInt(fd, unix.SIOCGSKNS)
		if err != nil {
			check = err
			return
		}
		f := os.NewFile(uintptr(ns), "socket network namespace")
		defer f.Close()
		if stat, err := f.Stat(); err != nil || !os.SameFile(stat, p.info) {
			check = errors.New("unexpected listener namespace")
			return
		}
		if dev, err := unix.GetsockoptString(fd, unix.SOL_SOCKET, unix.SO_BINDTODEVICE); err != nil || dev != p.v.Slot.TAP {
			check = errors.New("unexpected listener interface")
			return
		}
		kind, transparent := unix.SOCK_DGRAM, 0
		if tcp {
			kind, transparent = unix.SOCK_STREAM, 1
		}
		if value, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_TYPE); err != nil || value != kind {
			check = errors.New("unexpected listener socket type")
			return
		}
		if value, err := unix.GetsockoptInt(fd, unix.SOL_IP, unix.IP_TRANSPARENT); err != nil || value != transparent {
			check = errors.New("unexpected listener transparency")
			return
		}
		addr, err := unix.Getsockname(fd)
		v4, ok := addr.(*unix.SockaddrInet4)
		if err != nil || !ok {
			check = errors.New("expected an IPv4 listener")
			return
		}
		local := netip.AddrPortFrom(netip.AddrFrom4(v4.Addr), uint16(v4.Port))
		accepting, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_ACCEPTCONN)
		if err != nil || !listenerMatches(p.v.Slot, tcp, local, accepting) {
			check = errors.New("unexpected listener address, port or accept state")
		}
	})
	return errors.Join(err, check)
}

func (p *pinned) listen() (net.Listener, error) {
	l, err := p.v.Slot.ListenPinned(p.ns)
	if err != nil {
		return nil, err
	}
	sock, ok := l.(syscall.Conn)
	if !ok {
		l.Close()
		return nil, errors.New("cannot inspect TCP listener")
	}
	if err = p.checkSocket(sock, true); err != nil {
		l.Close()
		return nil, err
	}
	p.socketsMu.Lock()
	p.tcp = sock
	p.socketsMu.Unlock()
	return l, nil
}

func (p *pinned) dns() (*net.UDPConn, error) {
	c, err := p.v.Slot.ListenDNSPinned(p.ns)
	if err != nil {
		return nil, err
	}
	if err = p.checkSocket(c, false); err != nil {
		c.Close()
		return nil, err
	}
	p.socketsMu.Lock()
	p.udp = c
	p.socketsMu.Unlock()
	return c, nil
}

// Recover reopens a previously committed slot without changing kernel state.
// The caller must hold the original host journal and verify the same launch.
func Recover(ctx context.Context, v runtimeid.Instance, runs Runs) (*Network, error) {
	return prepare(ctx, []runtimeid.Instance{v}, runs, func(inst runtimeid.Instance) (endpoint, error) {
		e, err := pin(inst)
		if err != nil {
			return nil, err
		}
		return &recovered{e.(*pinned)}, nil
	})
}

type recovered struct{ *pinned }

func (p *recovered) install(ctx context.Context) error {
	if err := p.owner(); err != nil {
		return err
	}
	return p.inside(func() error {
		plan, err := ingress.Recover(ctx, p.v.Slot, run)
		p.plan = plan
		return err
	})
}
