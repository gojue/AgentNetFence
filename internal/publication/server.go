// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package publication

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/gojue/agentnetfence/internal/policy"
	"github.com/gojue/agentnetfence/internal/statefile"
)

const format = "anf_ingress_v1"

type checkpoint struct {
	Kind    string `json:"kind"`
	Minimum uint64 `json:"minimum"`
}

var stale = errors.New("inbound checkpoint unavailable or stale generation")

// Init creates a private version watermark without enabling any listener.
func Init(path string) error {
	s, err := load(path)
	if err != nil {
		return err
	}
	return statefile.Init(s.ledger, checkpoint{format, s.generation})
}

// Check validates a candidate without binding sockets or consuming its version.
func Check(path string) error {
	s, err := load(path)
	if err != nil {
		return err
	}
	var prev checkpoint
	if statefile.Inspect(s.ledger, &prev) != nil || prev.Kind != format || prev.Minimum == 0 || prev.Minimum > s.generation {
		return stale
	}
	return nil
}

type session struct {
	key    key
	target target
	cancel context.CancelFunc
	done   chan struct{}
}

// Server has one serial owner for Reload and Close. Workers register before
// dialing so a revocation also interrupts a pending backend connection.
type Server struct {
	path    string
	file    *statefile.File
	mu      sync.Mutex
	current *snapshot
	active  map[*session]bool
}

// Open takes the single-writer lock and persists the version before serving.
// Even a failed bind consumes the generation.
func Open(path string) (*Server, error) {
	s, err := load(path)
	if err != nil {
		return nil, err
	}
	f, err := statefile.Open(s.ledger)
	if err != nil {
		return nil, stale
	}
	var prev checkpoint
	if f.Read(&prev) != nil || prev.Kind != format || prev.Minimum == 0 || prev.Minimum > s.generation ||
		f.Write(checkpoint{format, s.generation + 1}) != nil {
		f.Close()
		return nil, stale
	}
	return &Server{path: path, file: f, current: s, active: map[*session]bool{}}, nil
}

// Address returns the exact listener address and installed version.
func (s *Server) Address() (string, uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.current == nil {
		return "", 0
	}
	return s.current.listen, s.current.generation
}

// Reload drains lost permissions before a replacement can become active.
// Failed validation or publication withdraws everything until a fresh start.
func (s *Server) Reload() error {
	next, err := load(s.path)
	s.mu.Lock()
	defer s.mu.Unlock()
	prev := s.current
	s.current = nil
	if err != nil || prev == nil || next.generation <= prev.generation || next.ledger != prev.ledger || next.listen != prev.listen {
		s.drain(nil)
		return stale
	}
	if prev.identity != next.identity {
		s.drain(nil)
	} else {
		s.drain(next)
	}
	if s.file.Write(checkpoint{format, next.generation + 1}) != nil {
		s.drain(nil)
		return stale
	}
	s.current = next
	return nil
}

func (s *Server) drain(next *snapshot) {
	var stopped []chan struct{}
	for stream := range s.active {
		if next != nil && next.routes[stream.key] == stream.target {
			continue
		}
		stream.cancel()
		stopped = append(stopped, stream.done)
	}
	for _, done := range stopped {
		<-done
	}
}

// Close releases the ledger after Serve stops and all clients drain.
func (s *Server) Close() error { return s.file.Close() }

// Serve accepts at most 128 concurrent handshakes and forwarded connections.
func (s *Server) Serve(parent context.Context, l net.Listener) error {
	ctx, cancel := context.WithCancel(parent)
	var workers sync.WaitGroup
	defer workers.Wait()
	defer cancel()
	defer l.Close()
	stop := context.AfterFunc(ctx, func() { l.Close() })
	defer stop()
	slots := make(chan struct{}, 128)
	for {
		raw, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return errors.New("inbound listener stopped")
		}
		select {
		case slots <- struct{}{}:
		default:
			raw.Close()
			continue
		}
		s.mu.Lock()
		view := s.current
		s.mu.Unlock()
		workers.Go(func() {
			defer func() { <-slots }()
			defer raw.Close()
			if view != nil {
				s.handle(ctx, view, raw)
			}
		})
	}
}

func (s *Server) handle(parent context.Context, view *snapshot, raw net.Conn) {
	wake := context.AfterFunc(parent, func() { raw.Close() })
	defer wake()
	if raw.SetDeadline(time.Now().Add(5*time.Second)) != nil {
		return
	}
	client := tls.Server(raw, view.tls)
	if client.HandshakeContext(parent) != nil {
		return
	}
	state := client.ConnectionState()
	name, err := policy.CanonicalDomain(state.ServerName)
	if err != nil || len(state.VerifiedChains) == 0 {
		return
	}
	visitor := state.PeerCertificates[0]
	if visitor.IsCA || !slices.Contains(visitor.ExtKeyUsage, x509.ExtKeyUsageClientAuth) {
		return
	}
	k := key{name, digest(visitor.Raw)}
	dest, ok := view.routes[k]
	if !ok {
		return
	}
	end := dest.end
	if expiry := view.tls.Certificates[0].Leaf.NotAfter; expiry.Before(end) {
		end = expiry
	}
	for _, cert := range state.VerifiedChains[0] {
		if cert.NotAfter.Before(end) {
			end = cert.NotAfter
		}
	}
	ctx, cancel := context.WithDeadline(parent, end)
	defer cancel()
	st := &session{k, dest, cancel, make(chan struct{})}
	s.mu.Lock()
	if s.current != view || ctx.Err() != nil {
		s.mu.Unlock()
		return
	}
	s.active[st] = true
	s.mu.Unlock()
	defer func() {
		raw.Close()
		// Reload holds the admission lock while waiting for both TCP
		// directions to drain. Signal completion before unregistering.
		close(st.done)
		s.mu.Lock()
		delete(s.active, st)
		s.mu.Unlock()
	}()
	up, err := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp4", dest.addr.String())
	if err != nil {
		return
	}
	defer up.Close()
	if peer, ok := up.RemoteAddr().(*net.TCPAddr); !ok || peer.AddrPort().Addr().Unmap() != dest.addr.Addr() || peer.Port != int(dest.addr.Port()) || ctx.Err() != nil ||
		raw.SetDeadline(end) != nil || up.SetDeadline(end) != nil {
		return
	}
	stop := context.AfterFunc(ctx, func() { raw.Close(); up.Close() })
	defer stop()
	// The SNI-selected, fixed TCP endpoint owns all application framing.
	// WebSocket upgrades are carried on the same cancellable connection.
	done := make(chan struct{})
	go func() {
		defer close(done)
		io.Copy(up, client)
		up.Close()
		raw.Close()
	}()
	io.Copy(client, up)
	raw.Close()
	up.Close()
	<-done
}
