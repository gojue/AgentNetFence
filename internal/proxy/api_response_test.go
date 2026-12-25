// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"testing/iotest"
)

const apiTestSecret = "synthetic-credential-123"

func apiTestResponse(kind, body string) *http.Response {
	r := &http.Response{StatusCode: 200, Header: make(http.Header), ContentLength: int64(len(body)), Body: io.NopCloser(strings.NewReader(body))}
	if kind != "" {
		r.Header.Set("Content-Type", kind)
	}
	return r
}

func TestManagedAPIResponse(t *testing.T) {
	for _, tc := range []struct {
		name, kind, body, want string
		status                 int
	}{
		{"json", "application/json; charset=UTF-8", `{"answer":"你好","usage":{"total_tokens":32},"field":"token"}`, "application/json", 200},
		{"created", "application/vnd.api+json", `[{"id":12345678901234567890}]`, "application/json", 201},
		{"text", "text/plain", "accepted", "text/plain; charset=utf-8", 202},
		{"limit", "text/plain", strings.Repeat("a", maxAPIResponseBytes), "text/plain; charset=utf-8", 200},
		{"empty", "", "", "", 204},
		{"head", "application/json", "", "", 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := apiTestResponse(tc.kind, tc.body)
			r.StatusCode = tc.status
			r.Header.Set("X-Request-Id", "origin-specific")
			r.Header.Set("Date", "not forwarded")
			if tc.name == "head" {
				r.Request = &http.Request{Method: http.MethodHead}
				r.ContentLength = 124
			}
			if tc.name == "json" {
				r.ContentLength, r.TransferEncoding = -1, []string{"chunked"}
			}
			if err := cleanAPIResponse(r, apiTestSecret); err != nil {
				t.Fatal(err)
			}
			defer r.Body.Close()
			got, err := io.ReadAll(r.Body)
			if err != nil || string(got) != tc.body || r.StatusCode != tc.status || r.ContentLength != int64(len(got)) ||
				len(r.TransferEncoding) != 0 || r.Header.Get("Content-Type") != tc.want || r.Header.Get("Cache-Control") != "no-store" ||
				r.Header.Get("X-Content-Type-Options") != "nosniff" || r.Header.Get("X-Request-Id") != "" || r.Header.Get("Date") != "" ||
				len(got) != 0 && r.Header.Get("Content-Length") != strconv.Itoa(len(got)) {
				t.Fatal("unexpected response after reconstruction")
			}
		})
	}
}

func TestManagedAPIResponseDenials(t *testing.T) {
	for name, body := range map[string]string{
		"literal":         `{"data":"prefix synthetic-credential-123 suffix"}`,
		"escaped":         `{"data":["synthetic\u002dcredential-123"]}`,
		"escaped key":     `{"synthetic-credential-\u003123": 1}`,
		"shadowed key":    `{"data":"\u0073ynthetic-credential-123","data":"ok"}`,
		"new token":       `{"nested":[{"access\u005ftoken":"new"}]}`,
		"new session":     `{"sessionId":"new"}`,
		"invalid syntax":  `{"foo":`,
		"multiple values": `{} []`,
		"invalid UTF8":    "\"\xff\"",
	} {
		t.Run(name, func(t *testing.T) {
			r := apiTestResponse("application/json", body)
			defer r.Body.Close()
			if cleanAPIResponse(r, apiTestSecret) != errResponse {
				t.Fatal("unacceptable JSON response")
			}
		})
	}
	for name, change := range map[string]func(*http.Response){
		"header echo":      func(r *http.Response) { r.Header.Set("X-Request-Id", apiTestSecret) },
		"new cookie":       func(r *http.Response) { r.Header.Set("Set-Cookie", "new") },
		"new token header": func(r *http.Response) { r.Header.Set("X-Auth-Token", "new") },
		"authorization":    func(r *http.Response) { r.Header.Set("Authorization", "Basic new") },
		"location":         func(r *http.Response) { r.Header.Set("Location", "/other") },
		"redirect":         func(r *http.Response) { r.StatusCode = 302 },
		"partial":          func(r *http.Response) { r.StatusCode = 206 },
		"status error":     func(r *http.Response) { r.StatusCode = 400 },
		"204 with content": func(r *http.Response) { r.StatusCode = 204 },
		"mismatch":         func(r *http.Response) { r.ContentLength++ },
		"gzip":             func(r *http.Response) { r.Header.Set("Content-Encoding", "gzip") },
		"decompressed":     func(r *http.Response) { r.Uncompressed = true },
		"transfer coding":  func(r *http.Response) { r.TransferEncoding = []string{"compress", "chunked"} },
		"trailer":          func(r *http.Response) { r.Trailer = http.Header{"X-Token": nil} },
		"late trailer":     func(r *http.Response) { r.Body = &apiTestBody{Reader: r.Body, response: r} },
		"close failure":    func(r *http.Response) { r.Body = &apiTestBody{Reader: r.Body} },
		"truncated":        func(r *http.Response) { r.Body = io.NopCloser(iotest.ErrReader(io.ErrUnexpectedEOF)) },
		"oversized": func(r *http.Response) {
			r.ContentLength = -1
			r.Body = io.NopCloser(strings.NewReader(strings.Repeat("a", maxAPIResponseBytes+1)))
		},
		"JSON sent as text": func(r *http.Response) {
			*r = *apiTestResponse("text/plain", `{"echo":"synthetic-credential-\u003123"}`)
		},
		"split text echo": func(r *http.Response) {
			r.ContentLength = -1
			r.Body = io.NopCloser(iotest.OneByteReader(strings.NewReader("prefix " + apiTestSecret)))
		},
		"unsupported charset": func(r *http.Response) { r.Header.Set("Content-Type", "text/plain; charset=latin1") },
		"unknown type":        func(r *http.Response) { r.Header.Del("Content-Type") },
		"conflicting types":   func(r *http.Response) { r.Header.Add("Content-Type", "application/json") },
		"stream":              func(r *http.Response) { r.Header.Set("Content-Type", "text/event-stream") },
	} {
		t.Run(name, func(t *testing.T) {
			r := apiTestResponse("text/plain", "content")
			change(r)
			defer r.Body.Close()
			if cleanAPIResponse(r, apiTestSecret) != errResponse {
				t.Fatal("unacceptable upstream response")
			}
		})
	}
	if cleanAPIResponse(apiTestResponse("text/plain", "ok"), "") != errResponse {
		t.Fatal("missing request secret")
	}
}

type apiTestBody struct {
	io.Reader
	response *http.Response
}

func (b *apiTestBody) Read(p []byte) (int, error) {
	n, err := b.Reader.Read(p)
	if b.response != nil && err == io.EOF {
		b.response.Trailer = http.Header{"X-Token": {"new"}}
	}
	return n, err
}

func (b *apiTestBody) Close() error {
	if b.response == nil {
		return errors.New("synthetic close failure")
	}
	return nil
}
