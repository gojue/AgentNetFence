// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"
)

const maxAPIResponseBytes = 1 << 20

// cleanAPIResponse validates a whole api-v1 response before releasing any
// bytes. Use the credential sent on this request, even after token rotation.
// On rejection the transport owner closes the original body.
func cleanAPIResponse(resp *http.Response, secret string) error {
	if secret == "" || resp == nil || resp.Body == nil || resp.Uncompressed ||
		resp.StatusCode < 200 || resp.StatusCode > 205 || len(resp.Trailer) != 0 ||
		resp.ContentLength < -1 || resp.ContentLength > maxAPIResponseBytes {
		return errResponse
	}
	if te := resp.TransferEncoding; len(te) != 0 && (len(te) != 1 || te[0] != "chunked") {
		return errResponse
	}

	empty := resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusResetContent ||
		resp.Request != nil && resp.Request.Method == http.MethodHead
	kind, ok := apiContentType(resp.Header, secret)
	if !ok || kind == sseMediaType || kind == "" && !empty {
		return errResponse
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAPIResponseBytes+1))
	if err != nil || len(body) > maxAPIResponseBytes || len(resp.Trailer) != 0 ||
		!utf8.Valid(body) || bytes.Contains(body, []byte(secret)) {
		return errResponse
	}
	if empty {
		if len(body) != 0 {
			return errResponse
		}
	} else {
		if resp.ContentLength >= 0 && int64(len(body)) != resp.ContentLength {
			return errResponse
		}
		// Some APIs label JSON as text/plain. Inspect decoded strings in
		// those responses as well, without requiring all text to be JSON.
		if json.Valid(body) {
			if !safeAPIJSON(body, secret, nil) {
				return errResponse
			}
		} else if kind == "application/json" {
			return errResponse
		}
	}
	if resp.Body.Close() != nil {
		return errResponse
	}

	// No upstream header values, trailers or transport framing are copied.
	resp.Header = make(http.Header)
	resp.Header.Set("Cache-Control", "no-store")
	resp.Header.Set("X-Content-Type-Options", "nosniff")
	resp.Trailer, resp.TransferEncoding = nil, nil
	resp.ContentLength = int64(len(body))
	resp.Body = http.NoBody
	if !empty {
		resp.Header.Set("Content-Type", kind)
		resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
		resp.Body = io.NopCloser(bytes.NewReader(body))
	}
	return nil
}

func apiContentType(header http.Header, secret string) (string, bool) {
	var kind string
	for name, values := range header {
		if strings.Contains(name, secret) {
			return "", false
		}
		for _, value := range values {
			if strings.Contains(value, secret) {
				return "", false
			}
		}
		key := strings.ToLower(strings.ReplaceAll(name, "_", "-"))
		switch key {
		case "content-encoding", "content-range", "location", "refresh", "trailer", "upgrade",
			"proxy-authenticate", "www-authenticate", "authentication-info", "proxy-authentication-info":
			return "", false
		case "content-type":
			if kind != "" || len(values) != 1 {
				return "", false
			}
			media, params, err := mime.ParseMediaType(values[0])
			if err != nil || len(params) != 0 && (len(params) != 1 || !strings.EqualFold(params["charset"], "utf-8")) {
				return "", false
			}
			switch {
			case media == sseMediaType:
				kind = sseMediaType
			case media == "text/plain":
				kind = "text/plain; charset=utf-8"
			case media == "application/json", strings.HasPrefix(media, "application/") && strings.HasSuffix(media, "+json"):
				kind = "application/json"
			default:
				return "", false
			}
		default:
			if credentialField(key) {
				return "", false
			}
		}
	}
	return kind, true
}

// Inspect every decoded string, including keys and superseded duplicate
// fields. Decoding into a Go map could hide an earlier reflected credential.
// The optional visitor observes decoded values in wire order, including
// repeated object members. SSE uses it to inspect logical model deltas.
func safeAPIJSON(body []byte, secret string, visit func(field, value string) bool) bool {
	var field string
	d := json.NewDecoder(bytes.NewReader(body))
	d.UseNumber()
	for {
		token, err := d.Token()
		if err == io.EOF {
			return true
		}
		if err != nil {
			return false
		}
		if s, ok := token.(string); ok {
			if strings.Contains(s, secret) {
				return false
			}
			// In valid JSON, only an object key is followed by a colon.
			rest := bytes.TrimLeft(body[d.InputOffset():], " \r\n\t")
			if len(rest) > 0 && rest[0] == ':' {
				if credentialField(s) {
					return false
				}
				field = s
				continue
			}
			if visit != nil && !visit(field, s) {
				return false
			}
		}
		field = ""
	}
}

// Recognize common credential and session field names independently of
// spelling. Other services need a narrower contract such as ack-v1.
func credentialField(key string) bool {
	key = strings.ReplaceAll(strings.ToLower(key), "_", "-")
	key = strings.TrimPrefix(key, "x-")
	switch strings.ReplaceAll(key, "-", "") {
	case "authorization", "proxyauthorization", "cookie", "cookie2", "setcookie", "setcookie2", "session", "sessionid",
		"apikey", "accesskey", "privatekey", "secret", "clientsecret", "password", "credential", "credentials",
		"bearer", "jwt", "token", "authtoken", "apitoken", "accesstoken", "refreshtoken", "idtoken", "sessiontoken":
		return true
	}
	return false
}
