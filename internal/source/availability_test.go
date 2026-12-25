// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package source

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"syscall"
	"testing"
	"time"
)

type transportError struct{ err error }

func (tr transportError) RoundTrip(*http.Request) (*http.Response, error) { return nil, tr.err }

func TestAvailabilityClassification(t *testing.T) {
	for _, tc := range []struct {
		name    string
		err     error
		offline bool
	}{
		{"refused", &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}, true},
		{"unreachable", &net.OpError{Op: "dial", Err: syscall.EHOSTUNREACH}, true},
		{"dial timeout", &net.OpError{Op: "dial", Err: context.DeadlineExceeded}, true},
		{"response timeout", context.DeadlineExceeded, false},
		{"canceled", context.Canceled, false},
		{"read", &net.OpError{Op: "read", Err: syscall.ECONNRESET}, false},
		{"certificate", &net.OpError{Op: "dial", Err: x509.UnknownAuthorityError{}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := &http.Client{Transport: transportError{tc.err}}
			_, err := download(t.Context(), client, "https://management.test/")
			if err == nil || errors.Is(err, ErrUnavailable) != tc.offline {
				t.Fatal(err)
			}
			l := &Lifecycle{client: &management{client: client, expires: time.Now().Add(time.Hour)}, receipts: "https://management.test/v2/receipts"}
			if _, err = l.Send(t.Context(), Receipt{}); err == nil || errors.Is(err, ErrUnavailable) != tc.offline {
				t.Fatal("receipt classification", err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			if _, err = l.Send(ctx, Receipt{}); errors.Is(err, ErrUnavailable) {
				t.Fatal("receipt cancellation treated as an outage")
			}
			if _, err = download(ctx, client, "https://management.test/"); errors.Is(err, ErrUnavailable) {
				t.Fatal("cancellation treated as an outage")
			}
		})
	}
}
