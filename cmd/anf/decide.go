// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"io"
	"net/netip"
	"strings"
	"time"

	"github.com/gojue/agentnetfence/internal/node"
	"github.com/gojue/agentnetfence/internal/policy"
)

type decisionOptions struct {
	vm, dst, host, method, apiPath, answers string
}

func (o decisionOptions) decide(cfg node.Config, out io.Writer) error {
	b, p, err := cfg.Find(o.vm)
	if err != nil {
		return err
	}
	addr, err := netip.ParseAddrPort(o.dst)
	if err != nil {
		return err
	}
	action := p.Route(addr)
	result := map[string]any{"vm": b.VM, "run": b.Run, "generation": cfg.Generation,
		"route": action, "decision": "deny", "offline": true}
	switch {
	case !b.Enabled():
		result["route"] = b.Phase()
	case !b.ExpiresAt.IsZero() && !b.ExpiresAt.After(time.Now()):
		result["route"] = "expired"
	case b.DNSAddress() == addr.Addr() && addr.Port() == 53:
		result["route"] = "local_dns"
		result["decision"] = "inspect_query"
	case action == policy.Relay:
		result["decision"] = "allow_tcp"
	case action == policy.HTTP || action == policy.HTTPS:
		allowed, known := b.APIAccess(p, o.host, o.method, o.apiPath)
		switch {
		case o.host == "":
			result["decision"] = "await_domain"
		case !known:
			result["decision"] = "await_api_check"
		case !allowed:
		case o.answers == "":
			result["decision"] = "await_resolution"
		default:
			var ips []netip.Addr
			for _, s := range strings.Split(o.answers, ",") {
				a, e := netip.ParseAddr(s)
				if e != nil {
					return e
				}
				ips = append(ips, a)
			}
			if ip, e := p.Select(o.host, ips); e == nil {
				result["decision"] = "allow_domain"
				if check := b.RequiredCheck(); check != "" {
					result["decision"] = "await_" + check
				}
				result["selected_ip"] = ip
			}
		}
	}
	return json.NewEncoder(out).Encode(result)
}
