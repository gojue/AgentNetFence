// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package ingress

import (
	"errors"
	"net"
)

var errUnsupported = errors.New("slot network namespaces and TPROXY require Linux")

// Listen refuses to substitute a regular TCP socket for a transparent one.
func (s Slot) Listen() (net.Listener, error) { return nil, errUnsupported }

// ListenDNS requires the same namespace isolation as the TCP listener.
func (s Slot) ListenDNS() (*net.UDPConn, error) { return nil, errUnsupported }
