// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/gojue/agentnetfence/internal/budget"
	"github.com/gojue/agentnetfence/internal/logging"
	"github.com/gojue/agentnetfence/internal/policy"

	dns "golang.org/x/net/dns/dnsmessage"
)

func TestAuditHTTPReuse(t *testing.T) {
	var out bytes.Buffer
	q := logging.NewQueue(&out, 16)
	defer q.Close(t.Context())
	g, _ := dnsGateway(t, "93.184.216.34")
	g.Trace = q.For("vm-a", "run-a", 1)
	g.dial = func(_ context.Context, _, address string) (net.Conn, error) {
		up, svc := net.Pipe()
		go func() {
			defer svc.Close()
			_ = svc.SetDeadline(time.Now().Add(3 * time.Second))
			if req, err := http.ReadRequest(bufio.NewReader(svc)); err == nil {
				io.Copy(io.Discard, req.Body)
				req.Body.Close()
				io.WriteString(svc, "HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\nsensitive!")
			}
		}()
		return simulatedPeer{up, netip.MustParseAddrPort(address)}, nil
	}
	s := NewSessions(g)
	guest, server := net.Pipe()
	defer guest.Close()
	_ = guest.SetDeadline(time.Now().Add(4 * time.Second))
	done := make(chan struct{})
	dst := netip.MustParseAddrPort("93.184.216.10:80")
	process := s.Accept(t.Context(), server, dst)
	go func() { defer close(done); process() }()
	reader := bufio.NewReader(guest)
	exchange := func(host string, want int) {
		t.Helper()
		_, err := fmt.Fprintf(guest, "POST /sensitive?q=sensitive HTTP/1.1\r\nHost: %s\r\nAuthorization: sensitive\r\nCookie: auth=sensitive\r\nContent-Length: 10\r\n\r\nsensitive!", host)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(reader, nil)
		if err != nil || resp.StatusCode != want {
			t.Fatal("response mismatch", err, resp)
		}
		if _, err := io.Copy(io.Discard, resp.Body); err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
	exchange("api.example", 200)
	next := *g
	next.Trace = q.For("vm-a", "run-a", 2)
	if !restrict(t, s, next.Policy) {
		t.Fatal("live HTTP connection lost")
	}
	s.Publish(&next)
	exchange("api.example", 200)
	exchange("other.example", 403)
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("connection not closed")
	}
	if err := q.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(out.Bytes(), []byte("sensitive")) || bytes.Contains(out.Bytes(), []byte(".example")) {
		t.Fatal("unexpected request or origin data in audit")
	}
	var rows []map[string]any
	for _, line := range bytes.Split(bytes.TrimSpace(out.Bytes()), []byte("\n")) {
		var r map[string]any
		if err := json.Unmarshal(line, &r); err != nil {
			t.Fatal(err)
		}
		rows = append(rows, r)
	}
	if len(rows) != 6 {
		t.Fatal("expected one decision per request, two origin responses and one close", rows)
	}
	for i, r := range rows {
		if r["connection_id"] != rows[0]["connection_id"] || r["connection_id"] == nil || r["basis"] != "exact_http" || r["original"] != dst.String() ||
			r["installed"] != float64(1+min(i/2, 1)) {
			t.Fatal("wrong identity", r)
		}
		if i < 4 && (r["dial"] != "verified" || r["peer"] != "93.184.216.34:80" || r["target"] != r["peer"]) {
			t.Fatal("actual peer missing", r)
		}
	}
	for _, i := range []int{0, 2} {
		decision, reply := rows[i], rows[i+1]
		if decision["event"] != "domain_forward" || reply["response"] != "upstream" || reply["status"] != 200.0 || reply["port"] != nil ||
			decision["request_id"] == nil || decision["request_id"] != reply["request_id"] || rows[i+2]["request_id"] == reply["request_id"] {
			t.Fatal("request correlation failed", rows)
		}
	}
	if r := rows[4]; r["action"] != "deny" || r["reason_code"] != "DOMAIN_NOT_ALLOWED" || r["stage"] != "http_host" ||
		r["dial"] != "none" || r["peer"] != nil || r["target"] != nil || r["response"] != "gateway" || r["status"] != 403.0 || r["request_id"] == nil {
		t.Fatal("stale or incorrect denial", r)
	}
	if rows[5]["msg"] != "flow closed" || rows[5]["port"] != nil {
		t.Fatal(rows[5])
	}
}

func TestAuditDNSQueries(t *testing.T) {
	g, calls := dnsGateway(t, "93.184.216.34")
	var rows []logging.Traffic
	g.Trace = func(row logging.Traffic) { rows = append(rows, row) }
	s := NewSessions(g)
	for _, host := range []string{"api.example.", "other.example."} {
		packet := dnsQuery(t, host, dns.TypeA, dns.ClassINET)
		s.Query(t.Context(), packet, func([]byte) {})()
	}
	s.Query(t.Context(), nil, func([]byte) { t.Fatal("malformed question replied") })()
	if calls.Load() != 1 || len(rows) != 6 || s.Count() != 0 {
		t.Fatal(rows)
	}
	for i, event := range []string{"dns_answer", "dns_refused", "dns_malformed"} {
		r, closed := rows[2*i], rows[2*i+1]
		if r.Event != event || r.Status != []int{0, 5, -1}[i] || r.Basis != "controlled_dns" || r.Dial != "none" || r.Original != netip.AddrPortFrom(g.DNS, 53) ||
			r.Connection == 0 || r.Request == 0 || r.Connection != closed.Connection || !closed.Closed || i > 0 && rows[2*i-2].Request == r.Request {
			t.Fatal(rows)
		}
	}
}

func TestPeerBoundaryAndAudit(t *testing.T) {
	dst := netip.MustParseAddrPort("10.30.1.5:6379")
	actual := netip.MustParseAddrPort("169.254.169.254:6379")
	rules := policy.Rules{TCP: []policy.TCPRule{{CIDR: "0.0.0.0/0", Port: 6379}}}
	up, origin := net.Pipe()
	defer origin.Close()
	events := make(chan logging.Traffic, 4)
	g := &Gateway{Policy: sessionPolicy(t, rules),
		dial:  func(context.Context, string, string) (net.Conn, error) { return simulatedPeer{up, actual}, nil },
		Trace: func(r logging.Traffic) { events <- r }}
	guest := sessionClient(t, NewSessions(g), dst)
	expectSessionEOF(t, guest)
	expectSessionEOF(t, origin)
	select {
	case r := <-events:
		if r.Event != "relay_failed" || r.Dial != "peer_rejected" || r.Peer != actual || r.Target != dst || r.Original != dst {
			t.Fatal(r)
		}
	case <-time.After(time.Second):
		t.Fatal("missing socket rejection")
	}
}

type blockedAudit struct {
	start, unblock chan struct{}
	once           sync.Once
}

func (b *blockedAudit) Write(p []byte) (int, error) {
	b.once.Do(func() { close(b.start); <-b.unblock })
	return len(p), nil
}

func TestRevocationUnderAuditLoad(t *testing.T) {
	// One worker can occupy the entire node TCP allowance while the same
	// audit consumer is stuck. Neither condition may prevent revocation.
	const total = 24
	sink := &blockedAudit{start: make(chan struct{}), unblock: make(chan struct{})}
	q := logging.NewQueue(sink, 1)
	defer func() {
		close(sink.unblock)
		if err := q.Close(t.Context()); err != nil {
			t.Error(err)
		}
	}()
	pool := budget.New(budget.Config{Node: budget.Limits{TCP: total}})
	active := pool.For("team", "a", "r1")
	broad := policy.Rules{TCP: []policy.TCPRule{{CIDR: "10.30.1.0/24", Port: 6379}}}
	peers := make(chan net.Conn, total)
	g := &Gateway{Policy: sessionPolicy(t, broad), Budget: active, Trace: q.For("a", "r1", 1),
		dial: func(_ context.Context, _, addr string) (net.Conn, error) {
			up, origin := net.Pipe()
			peers <- origin
			return simulatedPeer{up, netip.MustParseAddrPort(addr)}, nil
		}}
	s := NewSessions(g)
	type pair struct{ guest, origin net.Conn }
	var live []pair
	probe := func(p pair) {
		t.Helper()
		if _, err := p.origin.Write([]byte{42}); err != nil {
			t.Fatal(err)
		}
		var b [1]byte
		if _, err := io.ReadFull(p.guest, b[:]); err != nil || b[0] != 42 {
			t.Fatal("lost retained connection", err)
		}
	}
	for i := range total {
		release, ok := active.TryTCP()
		if !ok {
			t.Fatal("early TCP overload")
		}
		defer release()
		dst := netip.MustParseAddrPort(fmt.Sprintf("10.30.1.%d:6379", 1+i%2))
		guest := sessionClient(t, s, dst)
		select {
		case origin := <-peers:
			t.Cleanup(func() { origin.Close() })
			_ = origin.SetDeadline(time.Now().Add(4 * time.Second))
			live = append(live, pair{guest, origin})
			probe(live[i])
		case <-time.After(time.Second):
			t.Fatal("missing origin")
		}
	}
	select {
	case <-sink.start:
	case <-time.After(time.Second):
		t.Fatal("consumer not stalled")
	}
	if _, ok := pool.For("other", "b", "r2").TryTCP(); ok || s.Count() != total || q.Lost() == 0 {
		t.Fatal("expected saturation")
	}
	ctx, stop := context.WithTimeout(t.Context(), 2*time.Second)
	defer stop()
	next, err := policy.Compile(broad, []string{"10.30.1.1"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var revoked Revocation
	if !s.Restrict(next, &revoked) || revoked.Wait(ctx) != nil {
		t.Fatal("blocked audit stalled revocation or closed all flows")
	}
	if n, keep := revoked.Counts(); n != total/2 || keep != total/2 || s.Count() != keep {
		t.Fatal("incorrect revocation receipt", n, keep, s.Count())
	}
	for i, p := range live {
		if i%2 == 0 {
			expectSessionEOF(t, p.guest)
			expectSessionEOF(t, p.origin)
		} else {
			probe(p)
		}
	}
	var all Revocation
	if s.Restrict(nil, &all) || all.Wait(ctx) != nil || s.Count() != 0 {
		t.Fatal("whole-run revocation blocked")
	}
	if n, k := all.Counts(); n != total/2 || k != 0 {
		t.Fatal("wrong run-wide receipt", n, k)
	}
}

func TestQueuedRevocationReceipt(t *testing.T) {
	var rows []logging.Traffic
	g := &Gateway{Policy: sessionPolicy(t, policy.Rules{}), Trace: func(r logging.Traffic) { rows = append(rows, r) }}
	s := NewSessions(g)
	dst := netip.MustParseAddrPort("10.1.1.1:443")
	guest, server := net.Pipe()
	defer guest.Close()
	process := s.Accept(t.Context(), server, dst)
	var r Revocation
	s.Restrict(nil, &r)
	process()
	if err := r.Wait(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Event != "revoked" || !rows[0].Closed || rows[0].Connection == 0 || rows[0].Original != dst || rows[0].Drain < 0 || rows[0].Lifetime < rows[0].Drain {
		t.Fatal(rows)
	}
	expectSessionEOF(t, guest)
}

func TestRelayAuditOnRevocation(t *testing.T) {
	target := netip.MustParseAddrPort("10.2.3.4:443")
	up, origin := net.Pipe()
	defer origin.Close()
	_ = origin.SetDeadline(time.Now().Add(3 * time.Second))
	events := make(chan logging.Traffic, 3)
	g := &Gateway{
		Policy: sessionPolicy(t, policy.Rules{TCP: []policy.TCPRule{{CIDR: "10.2.3.4", Port: 443}}}),
		dial:   func(context.Context, string, string) (net.Conn, error) { return simulatedPeer{up, target}, nil },
		Trace:  func(row logging.Traffic) { events <- row },
	}
	s := NewSessions(g)
	guest := sessionClient(t, s, target)
	for _, pair := range [][2]net.Conn{{origin, guest}, {guest, origin}} {
		if _, err := pair[0].Write([]byte("ack")); err != nil {
			t.Fatal(err)
		}
		var got [3]byte
		if _, err := io.ReadFull(pair[1], got[:]); err != nil || string(got[:]) != "ack" {
			t.Fatal(err)
		}
	}
	if restrict(t, s, nil) {
		t.Fatal("unexpected survivor")
	}
	if len(events) != 2 {
		t.Fatal("missing relay disposition or acknowledgement")
	}
	decision, receipt := <-events, <-events
	if decision.Event != "relay" || decision.Dial != "verified" || receipt.Connection != decision.Connection ||
		!receipt.Closed || receipt.Event != "revoked" || receipt.Drain < 0 || receipt.Received != 3 || receipt.Sent != 3 || receipt.Response != "upstream" {
		t.Fatal(decision, receipt)
	}
}

func TestAuditMalformedHandshake(t *testing.T) {
	// A non-TLS request at the TLS port must be visible as a failed
	// handshake, never as an attempted connection to an unauthorized site.
	var out bytes.Buffer
	q := logging.NewQueue(&out, 4)
	defer q.Close(t.Context())
	if err := q.SetDomainMode("plain"); err != nil {
		t.Fatal(err)
	}
	g, _ := dnsGateway(t, "93.184.216.34")
	g.Signer = &tlsTestRecorder{}
	g.Trace = q.For("vm", "run", 1)
	guest, server := net.Pipe()
	defer guest.Close()
	deadline := time.Now().Add(3 * time.Second)
	_ = guest.SetDeadline(deadline)
	_ = server.SetDeadline(deadline)
	done := make(chan struct{})
	go func() {
		defer close(done)
		g.Handle(t.Context(), server, netip.MustParseAddrPort("93.184.216.34:443"))
	}()
	if _, err := guest.Write([]byte("PLAIN")); err != nil {
		t.Fatal(err)
	}
	guest.Close()
	<-done
	if err := q.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	var row map[string]any
	if err := json.Unmarshal(out.Bytes(), &row); err != nil {
		t.Fatal(err)
	}
	if row["action"] != "error" || row["reason_code"] != "TLS_HANDSHAKE_FAILED" || row["stage"] != "tls_handshake" || row["domain"] != nil || row["sni"] != nil {
		t.Fatal(row)
	}
}

func TestAuditDNSName(t *testing.T) {
	var out bytes.Buffer
	q := logging.NewQueue(&out, 4)
	defer q.Close(t.Context())
	if err := q.SetDomainMode("plain"); err != nil {
		t.Fatal(err)
	}
	g, lookups := dnsGateway(t, "93.184.216.34")
	g.Trace = q.For("vm", "run", 1)
	dnsResponse(t, g.DNSAnswer(t.Context(), dnsQuery(t, "Other.Example.", dns.TypeA, dns.ClassINET)), dns.RCodeRefused, 0)
	if err := q.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	var row map[string]any
	if err := json.Unmarshal(out.Bytes(), &row); err != nil {
		t.Fatal(err)
	}
	if lookups.Load() != 0 || row["action"] != "deny" || row["domain"] != "other.example" || row["reason_code"] != "DNS_NOT_ALLOWED" || row["rcode"] != 5.0 {
		t.Fatal(row)
	}
}
