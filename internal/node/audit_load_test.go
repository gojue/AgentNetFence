// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package node

import (
	"bufio"
	"bytes"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/gojue/agentnetfence/internal/logging"
)

type pausedAuditSink struct {
	entered, ready chan struct{}
	once           sync.Once
	out            bytes.Buffer
}

func (w *pausedAuditSink) Write(p []byte) (int, error) {
	w.once.Do(func() { close(w.entered); <-w.ready })
	return w.out.Write(p)
}

// Saturate both the audit writer and all inbound TCP reservations. The
// management loop must still be able to publish and acknowledge withdrawals.
func TestManagerAuditPressure(t *testing.T) {
	m, cfg := testManager(t), testConfig()
	var management bytes.Buffer
	m.logger = logging.New(&management)
	sink := &pausedAuditSink{entered: make(chan struct{}), ready: make(chan struct{})}
	m.Queue = logging.NewQueue(sink, 1)
	resume := sync.OnceFunc(func() { close(sink.ready) })
	defer func() { resume(); m.Close(); m.Queue.Close(t.Context()) }()
	m.Queue.Unassigned("a", "run-1", "tcp")
	select {
	case <-sink.entered:
	case <-time.After(time.Second):
		t.Fatal("failed to block sink")
	}
	m.Queue.Unassigned("b", "run-1", "udp")
	cfg.CA = testCA(t)
	pem, err := os.ReadFile(cfg.CA.Cert)
	roots := x509.NewCertPool()
	if err != nil || !roots.AppendCertsFromPEM(pem) {
		t.Fatal("missing test trust", err)
	}
	cfg.Limits.Node.TCP = 4
	cfg.Bindings[0].Rules.Domains = []string{"keep.example", "drop.example"}
	cfg.Bindings[1].Rules.Domains = []string{"keep.example"}
	apply(t, m, cfg)
	a, b := m.active["a"], m.active["b"]
	good := inboundSession(t, a, roots, "keep.example")
	revoked := inboundSession(t, a, roots, "drop.example")
	pending := pendingTLS(t, a)
	neighbor := pendingTLS(t, b)
	if a.flows.Count() != 3 || b.flows.Count() != 1 {
		t.Fatal("incorrect load")
	}
	if release, ok := a.account.TryTCP(); ok {
		release()
		t.Fatal("expected full node budget")
	}
	cfg.Generation++
	cfg.Bindings[0].Rules.Domains = []string{"keep.example"}
	apply(t, m, cfg)
	expectClosed(t, revoked)
	expectClosed(t, pending)
	if m.Queue.Lost() < 2 || a.flows.Count() != 1 || b.flows.Count() != 1 || m.active["a"] != a || m.active["b"] != b {
		t.Fatal("incorrect drain, missing audit saturation or replaced listener")
	}
	if _, err := neighbor.Write([]byte{3}); err != nil {
		t.Fatal("lost unrelated connection", err)
	}
	if _, err := io.WriteString(good, "GET / HTTP/1.1\r\nHost: drop.example\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	reply, err := http.ReadResponse(bufio.NewReader(good), nil)
	if err != nil || reply.StatusCode != http.StatusForbidden {
		t.Fatal("kept connection lost its policy", err)
	}
	reply.Body.Close()
	m.Close()
	// Read the management receipt before letting a single queued write complete.
	var ack struct {
		Msg               string
		Generation        uint64
		Revoked, Retained int
		Elapsed           *int64 `json:"elapsed_us"`
	}
	if err := json.Unmarshal(management.Bytes(), &ack); err != nil || ack.Msg != "revocation complete" || ack.Generation != cfg.Generation ||
		ack.Revoked != 2 || ack.Retained != 1 || ack.Elapsed == nil || *ack.Elapsed < 0 {
		t.Fatal("missing or incorrect revocation receipt", management.String(), err)
	}
	resume()
	if err := m.Queue.Close(t.Context()); err != nil || !bytes.Contains(sink.out.Bytes(), []byte(`"event":"audit_lost"`)) {
		t.Fatal("missing recovery loss notice", err)
	}
}
