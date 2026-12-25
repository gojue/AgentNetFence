// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// The control socket owns exactly one data connection. It cannot reconnect
// after policy changes. Only the ID can change on subsequent exchanges.
type flow struct {
	req        request
	wire       *observedConn
	echoReader *bufio.Reader
	httpConn   *http.ClientConn
}

type observedConn struct {
	net.Conn
	end chan error
}

func (c *observedConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if err != nil {
		select {
		case c.end <- err:
		default:
		}
	}
	return n, err
}

func (s *flow) open() error {
	r := s.req
	if err := r.validate(); err != nil {
		return err
	}
	if !(r.Session == "tcp" && r.Kind == "tcp" && r.Port == 6379 ||
		r.Session == "http" && r.Kind == "http" && r.Port == 80 ||
		(r.Session == "https" || r.Session == "auto" || r.Session == "h2") && r.Kind == "https" && r.Port == 443) {
		return errors.New("invalid lab session")
	}
	addr := r.destination()
	dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
		if s.wire != nil {
			return nil, errors.New("second dial forbidden")
		}
		c, err := (&net.Dialer{}).DialContext(ctx, "tcp4", addr)
		if err != nil {
			return nil, err
		}
		s.wire = &observedConn{Conn: c, end: make(chan error, 1)}
		return s.wire, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	if r.Kind == "tcp" {
		c, err := dial(ctx, "", "")
		if err == nil {
			s.echoReader = bufio.NewReader(c)
		}
		return err
	}
	var protocols http.Protocols
	protocols.SetHTTP1(r.Session != "h2")
	protocols.SetHTTP2(r.Session == "auto" || r.Session == "h2")
	tr := &http.Transport{Protocols: &protocols, DialContext: dial, DisableCompression: true, MaxResponseHeaderBytes: 32768}
	var err error
	if r.Kind == "https" {
		tr.TLSClientConfig, err = labTLS(r.Host)
		if err != nil {
			return err
		}
	}
	s.httpConn, err = tr.NewClientConn(ctx, r.Kind, net.JoinHostPort(r.Host, strconv.Itoa(r.Port)))
	return err
}

func (s *flow) close() {
	if s.httpConn != nil {
		s.httpConn.Close()
	}
	if s.wire != nil {
		s.wire.Close()
	}
}

type exchange struct {
	ID        string
	OK        bool
	Error     string
	Proto     string
	ALPN      string
	Local     string
	PeerClose string
}

func (s *flow) send(out *exchange) error {
	if s.httpConn == nil {
		if err := s.wire.SetDeadline(time.Now().Add(timeout)); err != nil {
			return err
		}
		if _, err := fmt.Fprintln(s.wire, out.ID); err != nil {
			return err
		}
		b, err := s.echoReader.ReadSlice('\n')
		if err != nil {
			return err
		}
		if string(b) != out.ID+"\n" {
			return errors.New("bad echo")
		}
		out.Proto = "TCP"
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.req.Kind+"://"+s.req.Host+"/session", nil)
	if err != nil {
		return err
	}
	req.Header.Set("X-Test-ID", out.ID)
	res, err := s.httpConn.RoundTrip(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	out.Proto = res.Proto
	if res.TLS != nil {
		out.ALPN = res.TLS.NegotiatedProtocol
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, maxBody))
	if err != nil {
		return err
	}
	if res.StatusCode != 200 || res.Header.Get("X-Test-ID") != out.ID || string(b) != "ok\n" {
		return fmt.Errorf("bad response, status %d", res.StatusCode)
	}
	return nil
}

// Wait for a peer FIN/RST before trying to reuse a revoked idle connection.
// HTTP transports have their own socket read loop. Raw echo needs an explicit read.
func (s *flow) peerClose() string {
	const limit = 1500 * time.Millisecond
	if s.httpConn == nil {
		if err := s.wire.SetReadDeadline(time.Now().Add(limit)); err != nil {
			return err.Error()
		}
		_, err := s.echoReader.Peek(1)
		if err == nil {
			return "unexpected data"
		}
		return err.Error()
	}
	select {
	case err := <-s.wire.end:
		return err.Error()
	case <-time.After(limit):
		return "no peer close"
	}
}

func runSession(f *os.File, in *bufio.Reader, r request) {
	enc := json.NewEncoder(f)
	s := flow{req: r}
	defer s.close()
	if err := s.open(); err != nil {
		_ = enc.Encode(exchange{ID: r.ID, Error: err.Error()})
		return
	}
	if err := f.SetDeadline(time.Now().Add(90 * time.Second)); err != nil {
		return
	}
	if r.Path == "/live" {
		s.live(enc)
		return
	}
	// Follow-up probes have no host or port field. They can exercise only
	// the connection established by the initial, validated request.
	for i := 0; i < 512; i++ {
		next := struct {
			ID        string
			WaitClose bool
		}{ID: r.ID}
		if i != 0 {
			line, err := in.ReadSlice('\n')
			if err != nil || json.Unmarshal(line, &next) != nil {
				return
			}
		}
		if !testID(next.ID) {
			return
		}
		out := exchange{ID: next.ID, Local: s.wire.LocalAddr().String()}
		if next.WaitClose {
			out.PeerClose = s.peerClose()
		}
		err := s.send(&out)
		if err == nil {
			out.OK = true
		} else {
			out.Error = err.Error()
		}
		if enc.Encode(out) != nil || err != nil {
			return
		}
	}
}

func testID(id string) bool {
	return len(id) > 0 && len(id) <= 64 && strings.Trim(id, "0123456789abcdef") == ""
}

// QUIC lives in a separate lab-only module and binary. Neither the gateway
// nor a normal TCP probe imports the HTTP/3 stack.
func datagramProbe(w io.Writer, r request) {
	if !testID(r.ID) || (r.Host != "alpha.test" && r.Host != "beta.test") ||
		(r.Kind == "udp" && r.Port != 8443) || (r.Kind != "udp" && r.Port != 443) {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	raw, err := exec.CommandContext(ctx, "/datagrams", "probe", r.Kind, r.Host, r.ID).Output()
	if err != nil || !json.Valid(raw) {
		_ = json.NewEncoder(w).Encode(response{Error: "lab datagram helper failed"})
		return
	}
	_, _ = fmt.Fprintln(w, strings.TrimSpace(string(raw)))
}
