// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package takeover

import "testing"

func TestIngressReadbackSizeLimit(t *testing.T) {
	var data toolOutput
	if n, err := data.Write(make([]byte, maxOutput)); err != nil || n != maxOutput {
		t.Fatal(n, err)
	}
	if n, err := data.Write([]byte{'x'}); err == nil || n != 0 || data.buf.Len() != maxOutput {
		t.Fatal("accepted overflow")
	}
}
