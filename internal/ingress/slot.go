// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

// Package ingress provides socket and firewall configuration for one microVM
// in a dedicated Linux network namespace. The orchestrator owns its lifetime.
package ingress

import (
	"errors"
	"net"
	"net/netip"
	"regexp"
)

// Slot identifies one exclusive network namespace and its expected guest.
// TAP names, IPs and MACs can repeat in other namespaces.
type Slot struct {
	NetNS    string `json:"netns"`
	TAP      string `json:"tap"`
	GuestIP  string `json:"guest_ip"`
	GuestMAC string `json:"guest_mac"`
	Port     uint16 `json:"listen_port"`
	DNS      string `json:"dns,omitempty"` // Optional dedicated TAP gateway IPv4.
}

// Values are interpolated into a privileged nft file or used as a single
// path component. Deliberately exclude escapes, wildcards, quotes and slashes.
var slotName = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.-]*$`)

func validIPv4(s string) bool {
	ip, err := netip.ParseAddr(s)
	if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() {
		return false
	}
	first := ip.As4()[0]
	return first != 0 && first < 224
}

// Validate checks syntax only. The orchestrator must verify kernel ownership.
func (s Slot) Validate() error {
	switch {
	case len(s.NetNS) > 255 || !slotName.MatchString(s.NetNS):
		return errors.New("netns must be a single safe namespace name")
	case len(s.TAP) > 15 || !slotName.MatchString(s.TAP) || s.TAP == "lo":
		return errors.New("invalid TAP interface name")
	case !validIPv4(s.GuestIP):
		return errors.New("guest_ip must be a unicast IPv4 address")
	case s.DNS != "" && (!validIPv4(s.DNS) || s.DNS == s.GuestIP):
		return errors.New("dns must be a separate unicast gateway IPv4 address")
	case s.Port == 0:
		return errors.New("listen_port must be nonzero")
	}
	mac, err := net.ParseMAC(s.GuestMAC)
	if err != nil || len(mac) != 6 || mac[0]&1 != 0 || mac.String() == "00:00:00:00:00:00" {
		return errors.New("guest_mac must be a nonzero unicast Ethernet address")
	}
	return nil
}
