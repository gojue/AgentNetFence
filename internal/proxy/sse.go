// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"unicode/utf8"
)

const (
	sseMediaType  = "text/event-stream"
	maxSSEEvent   = 256 << 10
	maxSSEPending = 512 << 10
	maxSSEFrames  = 2048
)

// checkedSSE returns a separate response so even undeclared trailers added
// to the transport's original response at EOF cannot reach ReverseProxy.
func checkedSSE(origin *http.Response, secret string, live func() bool, denied func()) (*http.Response, error) {
	if origin == nil || origin.Body == nil || origin.StatusCode != http.StatusOK ||
		origin.Uncompressed || len(origin.Trailer) != 0 || secret == "" ||
		origin.Request != nil && origin.Request.Method == http.MethodHead {
		return nil, errResponse
	}
	if te := origin.TransferEncoding; len(te) != 0 && (len(te) != 1 || te[0] != "chunked") {
		return nil, errResponse
	}
	if media, ok := apiContentType(origin.Header, secret); !ok || media != sseMediaType {
		return nil, errResponse
	}
	stream := &sseBody{
		origin: origin, reader: bufio.NewReader(origin.Body), live: live, denied: denied,
		guard: newSSEGuard(secret), first: true,
	}
	out := *origin
	out.Body, out.ContentLength, out.TransferEncoding, out.Trailer = stream, -1, nil, nil
	out.Header = http.Header{
		"Content-Type":           {sseMediaType + "; charset=utf-8"},
		"Cache-Control":          {"no-store, no-transform"},
		"X-Content-Type-Options": {"nosniff"},
		"X-Accel-Buffering":      {"no"},
	}
	return &out, nil
}

// One reader per upstream request. No producer goroutine or whole-stream
// buffer: downstream backpressure stops further reads from the origin.
type sseBody struct {
	origin        *http.Response
	reader        *bufio.Reader
	live          func() bool
	denied        func()
	guard         sseGuard
	first, skipLF bool
	pending       []sseFrame
	size          int
	done          error
}

type sseFrame struct {
	wire []byte
	end  [sseTracks]int64
}

func (s *sseBody) Close() error { return s.origin.Body.Close() }

func (s *sseBody) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		if s.done != nil && s.done != io.EOF {
			return 0, s.done
		}
		if !s.live() {
			s.done = errResponse
			return 0, s.done
		}
		// A frame can be released once no possible credential starts in
		// it. On clean EOF an unmatched prefix can no longer be completed.
		if len(s.pending) > 0 && (s.done == io.EOF || s.guard.clear(s.pending[0].end)) {
			f := &s.pending[0]
			n := copy(p, f.wire)
			f.wire = f.wire[n:]
			s.size -= n
			if len(f.wire) == 0 {
				*f = sseFrame{}
				if len(s.pending) == 1 {
					s.pending = s.pending[:0]
				} else {
					s.pending = s.pending[1:]
				}
			}
			return n, nil
		}
		if s.done == io.EOF {
			return 0, io.EOF
		}
		wire, err := s.event()
		if err == io.EOF && len(s.origin.Trailer) == 0 {
			s.done = io.EOF
			continue
		}
		if err != nil || len(s.pending) >= maxSSEFrames || len(wire) > maxSSEPending-s.size || !s.guard.inspect(wire) {
			// HTTP headers may already have been sent. A non-EOF read error
			// aborts this HTTP/1 response or resets this HTTP/2 stream.
			s.done = errResponse
			s.pending = nil
			if s.live() {
				s.denied()
			}
			return 0, s.done
		}
		f := sseFrame{wire: wire}
		for i, c := range s.guard.tracks {
			f.end[i] = c.total
		}
		s.size += len(wire)
		s.pending = append(s.pending, f)
	}
}

// Normalize the SSE line endings to LF. A CR is a complete line end on its
// own: never wait for the next byte before delivering a CR-only event.
func (s *sseBody) event() ([]byte, error) {
	var wire []byte
	start := 0
	for {
		b, err := s.reader.ReadByte()
		if err != nil {
			if err == io.EOF && len(wire) != 0 {
				return nil, errResponse
			}
			return nil, err
		}
		if s.skipLF {
			s.skipLF = false
			if b == '\n' {
				continue
			}
		}
		if len(wire) >= maxSSEEvent {
			return nil, errResponse
		}
		if b != '\r' && b != '\n' {
			wire = append(wire, b)
			continue
		}
		s.skipLF = b == '\r'
		if s.first {
			wire = bytes.TrimPrefix(wire, []byte("\xef\xbb\xbf"))
			s.first = false
		}
		blank := len(wire) == start
		wire = append(wire, '\n')
		if blank {
			return wire, nil
		}
		start = len(wire)
	}
}

// Track data bytes, decoded values, and model text separately. Repeated
// envelope fields (e.g. id, model, role) must not break a match in deltas.
const (
	sseFields = iota
	sseData
	sseStrings
	sseText
	sseArguments
	sseReasoning
	sseTracks
)

type sseCursor struct {
	total   int64
	matched int
}

type sseGuard struct {
	secret   string
	fallback []int
	tracks   [sseTracks]sseCursor
}

// The same linear-time prefix table serves every projection of a stream.
// Each cursor remembers only the longest suffix that is a secret prefix.
func newSSEGuard(secret string) sseGuard {
	g := sseGuard{secret: secret, fallback: make([]int, len(secret))}
	for i := 1; i < len(secret); i++ {
		g.fallback[i] = g.advance(g.fallback[i-1], secret[i])
	}
	return g
}

func (g *sseGuard) advance(n int, b byte) int {
	for n > 0 && g.secret[n] != b {
		n = g.fallback[n-1]
	}
	if g.secret[n] == b {
		n++
	}
	return n
}

func (g *sseGuard) feed(track int, value string) bool {
	c := &g.tracks[track]
	c.total += int64(len(value))
	for i := 0; i < len(value); i++ {
		c.matched = g.advance(c.matched, value[i])
		if c.matched == len(g.secret) {
			return false
		}
	}
	return true
}

func (g *sseGuard) clear(end [sseTracks]int64) bool {
	for i, c := range g.tracks {
		if end[i] > c.total-int64(c.matched) {
			return false
		}
	}
	return true
}

func (g *sseGuard) inspect(wire []byte) bool {
	if !utf8.Valid(wire) || bytes.IndexByte(wire, 0) >= 0 || bytes.Contains(wire, []byte(g.secret)) {
		return false
	}
	var data []byte
	for line := range bytes.SplitSeq(wire, []byte{'\n'}) {
		name, value, _ := bytes.Cut(line, []byte{':'})
		value = bytes.TrimPrefix(value, []byte{' '})
		if !g.feed(sseFields, string(value)) {
			return false
		}
		if !bytes.Equal(name, []byte("data")) {
			continue
		}
		if !g.feed(sseData, string(value)) {
			return false
		}
		if data != nil {
			data = append(data, '\n')
		}
		data = append(data, value...)
	}
	if len(data) == 0 {
		return true // Comments and keep-alives.
	}
	if json.Valid(data) {
		return safeAPIJSON(data, g.secret, g.value)
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[' && !bytes.Equal(trimmed, []byte("[DONE]"))) {
		return false // Do not downgrade malformed model JSON to opaque text.
	}
	return g.feed(sseText, string(data))
}

func (g *sseGuard) value(field, value string) bool {
	if !g.feed(sseStrings, value) {
		return false
	}
	switch field {
	case "", "content", "text", "delta", "output_text", "completion", "answer", "response", "data", "value":
		return g.feed(sseText, value)
	case "reasoning_content", "reasoning", "thinking":
		return g.feed(sseReasoning, value)
	case "arguments", "partial_json":
		return g.feed(sseArguments, value)
	}
	return true
}
