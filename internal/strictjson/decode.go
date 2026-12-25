// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

// Package strictjson applies one input contract to local and remote policy data.
package strictjson

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"time"
	"unicode/utf8"
)

// Read accepts at most one snapshot of up to 8 MiB, even for chunked responses.
func Read(r io.Reader) ([]byte, error) {
	const maxBytes = 8 << 20
	data, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxBytes {
		return nil, errors.New("configuration exceeds 8 MiB")
	}
	return data, nil
}

// Decode rejects duplicate, unknown and non-canonical keys before any policy
// is used. In particular, never let a later allowlist replace an earlier one.
func Decode(data []byte, out any) error {
	if !utf8.Valid(data) {
		return errors.New("invalid UTF-8 in policy")
	}
	d := json.NewDecoder(bytes.NewReader(data))
	if err := unique(d, 0); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("unexpected data after configuration")
	}
	d = json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	return d.Decode(out)
}

func unique(d *json.Decoder, depth int) error {
	if depth > 32 {
		return errors.New("excessive configuration nesting")
	}
	token, err := d.Token()
	if err != nil {
		return err
	}
	switch token {
	case json.Delim('{'), json.Delim('['):
		seen := map[string]bool{}
		for d.More() {
			if token == json.Delim('{') {
				key, err := d.Token()
				if err != nil {
					return err
				}
				k, ok := key.(string)
				if !ok || seen[k] || !fieldName.MatchString(k) {
					return errors.New("duplicate or noncanonical field name")
				}
				seen[k] = true
				if k == "expires_at" {
					var end time.Time
					if err := d.Decode(&end); err != nil || end.IsZero() {
						return errors.New("expires_at must be a nonzero RFC3339 timestamp")
					}
					continue
				}
			}
			if err := unique(d, depth+1); err != nil {
				return err
			}
		}
		_, err = d.Token()
	case nil:
		return errors.New("null configuration values are forbidden")
	}
	return err
}

var fieldName = regexp.MustCompile(`^[a-z_][a-z0-9_]*$`)
