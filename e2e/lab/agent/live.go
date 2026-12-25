// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

// With h2, keep both response bodies open on one ClientConn. The host
// revokes only after both guests have received data on every stream.
type liveStream struct {
	ID, Proto, ALPN, Error string
	Ticks                  int
	Done                   bool
	reader                 *bufio.Reader
}

func (s *flow) live(enc *json.Encoder) {
	if s.httpConn == nil || !testID(s.req.ID) || len(s.req.ID) > 60 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	n := 1
	if s.req.Session == "h2" {
		n = 2
	}
	streams := make([]liveStream, n)
	for i := range streams {
		st := &streams[i]
		st.ID = fmt.Sprintf("%s%d", s.req.ID, i)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.req.Kind+"://"+s.req.Host+"/live", nil)
		if err != nil {
			return
		}
		req.Header.Set("X-Test-ID", st.ID)
		res, err := s.httpConn.RoundTrip(req)
		if err != nil {
			return
		}
		defer res.Body.Close()
		st.Proto = res.Proto
		if res.TLS != nil {
			st.ALPN = res.TLS.NegotiatedProtocol
		}
		st.reader = bufio.NewReader(io.LimitReader(res.Body, maxBody))
		line, err := st.reader.ReadString('\n')
		if err != nil || res.StatusCode != 200 || res.Header.Get("X-Test-ID") != st.ID || line != "start-"+st.ID+"\n" {
			return
		}
		line, err = st.reader.ReadString('\n')
		if err != nil || line != "tick\n" {
			return
		}
		st.Ticks++
	}
	// A 200 response alone cannot prove an in-flight body. Report readiness
	// only after the first tick on every stream, before waiting for EOF.
	if enc.Encode(map[string]any{"ready": streams, "local": s.wire.LocalAddr().String()}) != nil {
		return
	}
	for i := range streams {
		st := &streams[i]
		for {
			line, err := st.reader.ReadString('\n')
			if err != nil {
				st.Error = err.Error()
				break
			}
			if line == "tick\n" {
				st.Ticks++
				continue
			}
			st.Done = line == "done-"+st.ID+"\n"
			break
		}
	}
	closeReason := ""
	if !streams[0].Done {
		closeReason = s.peerClose()
	}
	_ = enc.Encode(map[string]any{"end": streams, "peer_close": closeReason})
}
