// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/iotest"
)

func sseTestOrigin(wire string) *http.Response {
	r := apiTestResponse(sseMediaType, wire)
	r.Body = io.NopCloser(iotest.OneByteReader(strings.NewReader(wire)))
	return r
}

func sseTestRead(t *testing.T, r *http.Response, secret string, want string, deny bool) {
	t.Helper()
	denials := 0
	reply, err := checkedSSE(r, secret, func() bool { return true }, func() { denials++ })
	if err != nil {
		t.Fatal(err)
	}
	defer reply.Body.Close()
	if reply.ContentLength != -1 || reply.Trailer != nil || len(reply.TransferEncoding) != 0 ||
		reply.Header.Get("Content-Length") != "" || reply.Header.Get("Cache-Control") == "" ||
		reply.Header.Get("X-Private") != "" || !strings.HasPrefix(reply.Header.Get("Content-Type"), sseMediaType) {
		t.Fatal("upstream framing or untrusted headers escaped")
	}
	got, err := io.ReadAll(reply.Body)
	if string(got) != want {
		t.Fatalf("unexpected output, got %d bytes, expected %d", len(got), len(want))
	}
	if deny {
		if !errors.Is(err, errResponse) || denials != 1 {
			t.Fatal("missing stream denial", err, denials)
		}
		if n, err := reply.Body.Read(make([]byte, 32)); n != 0 || err != errResponse || denials != 1 {
			t.Fatal("stream denial was not final")
		}
	} else if err != nil || denials != 0 {
		t.Fatal("safe response denied", err, denials)
	}
}

func TestManagedSSEFraming(t *testing.T) {
	const normalized = ": ping\n\nid: 17\nevent: message\nretry: 1000\ndata: {\"text\":\ndata: \"你好\"}\n\ndata: [DONE]\n\n"
	for _, sep := range []string{"\n", "\r\n", "\r"} {
		r := sseTestOrigin("\ufeff" + strings.ReplaceAll(normalized, "\n", sep))
		r.Header.Set("Content-Type", "Text/Event-Stream; charset=utf-8")
		r.Header.Set("X-Private", "opaque")
		r.Header.Set("Content-Length", "1000")
		sseTestRead(t, r, apiTestSecret, normalized, false)
	}
	// A mismatch must release both events before another upstream read.
	// A read past the available bytes would abort the response here.
	const safe = "data: synth\n\n: ping\n\ndata: !\n\n"
	origin := sseTestOrigin(safe)
	origin.Body = io.NopCloser(io.MultiReader(origin.Body, iotest.ErrReader(io.ErrUnexpectedEOF)))
	sseTestRead(t, origin, apiTestSecret, safe, true)

	// The body can exceed the ordinary response cap by many small events.
	long := strings.Repeat("data: "+strings.Repeat("a", 2048)+"\n\n", 600)
	r := apiTestResponse(sseMediaType, long)
	sseTestRead(t, r, apiTestSecret, long, false)
	// A near match is released unchanged after the mismatch. At clean EOF,
	// an incomplete prefix is safe as well.
	wire := "data: synthetic\n\n: ping\n\ndata: !\n\ndata: synth\n\n"
	sseTestRead(t, sseTestOrigin(wire), apiTestSecret, wire, false)
}

func TestManagedSSEEcho(t *testing.T) {
	const first = "data: ready!\n\n"
	const after = "data: not delivered\n\ndata: [DONE]\n\n"
	for i := 1; i < len(apiTestSecret); i++ {
		a, b := apiTestSecret[:i], apiTestSecret[i:]
		for _, wire := range []string{
			"data: " + a + "\n\n: ping\n\ndata: " + b + "\n\n",
			"data: " + a + "\r\ndata:" + b + "\r\n\r\n",
			"data: {\"id\":\"a\",\"delta\":\"" + a + "\"}\n\ndata: {\"id\":\"b\",\"delta\":\"" + b + "\"}\n\n",
			"data: {\"text\":\"" + a + "\"}\n\nevent: delta\ndata: {\"index\":0,\"text\":\"" + b + "\"}\n\n",
		} {
			sseTestRead(t, sseTestOrigin(first+wire+after), apiTestSecret, first, true)
		}
	}
	for _, wire := range []string{
		"data: " + apiTestSecret + "\n\n",
		": " + apiTestSecret + "\n\n",
		": synthetic-\n\n: credential-123\n\n",
		"id: synthetic-\n\nevent: credential-123\n\n",
		"data: {\"reasoning_content\":\"synthetic-\"}\n\ndata: {\"id\":\"b\",\"reasoning_content\":\"credential-123\"}\n\n",
		"data: {\"delta\":{\"content\":\"synthetic-\"}}\n\ndata: {\"thinking\":\"info\"}\n\ndata: {\"delta\":{\"content\":\"credential-123\"}}\n\n",
		"data: {\"answer\":\"synthetic\\u002dcredential-123\"}\n\n",
		"data: {\"foo\":\"synthetic-\"}\n\ndata: {\"foo\":\"credential-123\"}\n\n",
		"data: {\"arguments\":\"synthetic-\"}\n\ndata: {\"type\":\"tool\",\"arguments\":\"credential-123\"}\n\n",
		"data: {\"session_token\":\"other\"}\n\n",
		"data: {\"delta\":\"synthetic-\"}\n\ndata: {\"delta\":\"credential\\u002d123\"}\n\n",
		"data: {\"delta\":{\"text\":\"synthetic-\"}}\n\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"text\":\"credential-123\"}}\n\n",
	} {
		sseTestRead(t, sseTestOrigin(first+wire+after), apiTestSecret, first, true)
	}
	// A valid prefix overlapping a different occurrence must remain held.
	sseTestRead(t, sseTestOrigin("data: ababab\n\ndata: abababababac\n\n"), "abababababababac", "", true)
}

func TestManagedSSEReject(t *testing.T) {
	for name, change := range map[string]func(*http.Response){
		"type":         func(r *http.Response) { r.Header.Set("Content-Type", "text/plain") },
		"charset":      func(r *http.Response) { r.Header.Set("Content-Type", "text/event-stream; charset=latin1") },
		"wrong status": func(r *http.Response) { r.StatusCode = 302 },
		"cookie":       func(r *http.Response) { r.Header.Set("Set-Cookie", "new") },
		"compressed":   func(r *http.Response) { r.Header.Set("Content-Encoding", "gzip") },
		"decompressed": func(r *http.Response) { r.Uncompressed = true },
		"header echo":  func(r *http.Response) { r.Header.Set("X-Request-Id", apiTestSecret) },
		"trailer":      func(r *http.Response) { r.Trailer = http.Header{"X-Secret": nil} },
		"transfer":     func(r *http.Response) { r.TransferEncoding = []string{"gzip"} },
	} {
		r := sseTestOrigin("")
		change(r)
		if _, err := checkedSSE(r, apiTestSecret, nil, nil); err != errResponse {
			t.Error(name, "not denied")
		}
	}
	for _, wire := range []string{
		"data: \x00\n\n", "data: \xff\n\n", "data: {\"invalid\":\n\n", "data: unfinished\n",
		"data: " + strings.Repeat("a", maxSSEEvent) + "\n\n",
		"data: synth\n\n" + strings.Repeat(": ping\n\n", maxSSEFrames),
		"data: synth\n\n" + strings.Repeat(": "+strings.Repeat("x", 16384)+"\n\n", 33),
	} {
		sseTestRead(t, sseTestOrigin(wire), apiTestSecret, "", true)
	}
	r := sseTestOrigin("")
	r.Body = &apiTestBody{Reader: strings.NewReader("data: synth\n\n"), response: r}
	sseTestRead(t, r, apiTestSecret, "", true)
}

func TestManagedSSERecheck(t *testing.T) {
	// The next body read must not release even pre-buffered output once revoked.
	live := true
	r := sseTestOrigin("data: hello\n\ndata: hello again\n\n")
	out, err := checkedSSE(r, apiTestSecret, func() bool { return live }, func() { t.Fatal("revocation is not an echo") })
	if err != nil {
		t.Fatal(err)
	}
	defer out.Body.Close()
	if n, err := out.Body.Read(make([]byte, 2)); n != 2 || err != nil {
		t.Fatal(n, err)
	}
	live = false
	if n, err := out.Body.Read(make([]byte, 64)); n != 0 || err == nil {
		t.Fatal("revoked stream still delivering data")
	}
}
