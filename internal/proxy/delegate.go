// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"net/http"
	"net/netip"
)

// Only the exact URL, method and pinned peer cross the local trust boundary.
// A redirect is reauthorized there and here. This path never invokes connect.
func (g *Gateway) delegate(w http.ResponseWriter, r *http.Request, host, sni string, target netip.AddrPort) {
	fail := func() {
		g.reply("exit_denied", "gateway", http.StatusForbidden)
		http.Error(w, "Forbidden", http.StatusForbidden)
	}
	if r.ProtoMajor != 1 || host != sni || sni == "" || g.Services != nil || g.Hooks != nil || r.ContentLength != 0 || r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Trailer) > 0 || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
		fail()
		return
	}
	release, _, ok := g.Budget.TryTLS()
	if !ok {
		fail()
		return
	}
	defer release()
	ctx, cancel := context.WithTimeout(r.Context(), connectTimeout)
	defer cancel()
	if g.Trace != nil {
		g.observation.Target, g.observation.Dial = target, "failed"
	}
	data, err := g.Exit.Fetch(ctx, r.Method, host, r.URL.EscapedPath(), target, g.stillAllowed)
	if err != nil || !g.stillAllowed() {
		fail()
		return
	}
	if g.Trace != nil {
		g.observation.Peer, g.observation.Dial = target, "verified"
	}
	g.audit("exit_forward", target)
	g.reply("upstream_headers", "upstream", http.StatusOK)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	if r.Method == "GET" {
		_, _ = w.Write(data)
	}
}
