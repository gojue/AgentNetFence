// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package ingress

import (
	"fmt"
	"net"
)

// Rules renders a single nft transaction for a fresh, dedicated namespace.
// Create is exclusive: never append a second policy to a previous run. The
// orchestrator must install the mark route and keep forwarding disabled.
// No rules are run here. The TAP must exist before the file is loaded.
func (s Slot) Rules() (string, error) {
	if err := s.Validate(); err != nil {
		return "", err
	}
	mac, _ := net.ParseMAC(s.GuestMAC)
	var dnsIn, dnsRoute, dnsLocal, dnsOut string
	if s.DNS != "" {
		dnsIn = fmt.Sprintf("        ip daddr %s udp dport 53 counter accept\n", s.DNS)
		dnsRoute = fmt.Sprintf("        ip daddr %[1]s udp dport 53 meta mark set 0 counter accept\n"+
			"        ip daddr %[1]s tcp dport 53 goto intercept_tcp\n", s.DNS)
		dnsLocal = fmt.Sprintf("        iif %q ip saddr %s ip daddr %s udp dport 53 counter accept\n",
			s.TAP, s.GuestIP, s.DNS)
		dnsOut = fmt.Sprintf("        oif %q ip saddr %s ip daddr %s udp sport 53 counter accept\n",
			s.TAP, s.DNS, s.GuestIP)
	}
	return fmt.Sprintf(`# Install only inside the dedicated slot namespace, as one transaction.
# Reserve fwmark 0x4e47/0xffffffff for local delivery via table 1047.
create table netdev sg_tap
table netdev sg_tap {
    chain validate_frame {
        type filter hook ingress device %[1]q priority -500; policy drop;
        ether saddr != %[2]s counter drop
        ether type arp arp htype 1 arp ptype 0x0800 arp hlen 6 arp plen 4 arp operation { request, reply } arp saddr ether %[2]s arp saddr ip %[3]s counter accept
        ether type != ip counter drop
        ip saddr != %[3]s counter drop
        ip hdrlength != 5 counter drop
        ip frag-off & 0xbfff != 0 counter drop
%[5]s        ip protocol tcp counter accept
        counter drop
    }
}

create table inet sg_slot
table inet sg_slot {
    chain intercept_tcp {
        ip protocol tcp tproxy ip to :%[4]d meta mark set 0x4e47 counter accept
        counter drop
    }

    chain prerouting {
        type filter hook prerouting priority mangle; policy drop;
        iif != %[1]q counter drop
        meta nfproto != ipv4 counter drop
        ether saddr != %[2]s counter drop
        ip saddr != %[3]s counter drop
        ip daddr { 0.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16, 224.0.0.0/3, %[3]s } counter drop
%[6]s        fib daddr type { local, broadcast } counter drop
        ip protocol tcp goto intercept_tcp
        counter drop
    }

    chain input {
        type filter hook input priority filter; policy drop;
%[7]s        iif %[1]q ip saddr %[3]s ip protocol tcp meta mark 0x4e47 socket transparent 1 counter accept
        counter drop
    }

    chain forward {
        type filter hook forward priority filter; policy drop;
        counter drop
    }

    chain output {
        type filter hook output priority filter; policy drop;
%[8]s        oif %[1]q ip daddr %[3]s ip protocol tcp counter accept
        counter drop
    }
}
`, s.TAP, mac.String(), s.GuestIP, s.Port, dnsIn, dnsRoute, dnsLocal, dnsOut), nil
}
