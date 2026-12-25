// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

// Package authority implements the mutually authenticated v2 lifecycle API.
package authority

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/netutil"
)

// Serve exposes only v2 and disables ticket resumption and keep-alive so
// every request is authenticated against its current certificate lifetime.
func (s *Server) Serve(ctx context.Context, l net.Listener) error {
	srv := &http.Server{TLSConfig: s.tls, Handler: s, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, MaxHeaderBytes: 8 << 10, ErrorLog: log.New(s, "", 0), Protocols: new(http.Protocols)}
	srv.Protocols.SetHTTP1(true)
	srv.SetKeepAlivesEnabled(false)
	stop := context.AfterFunc(ctx, func() { srv.Close() })
	defer stop()
	err := srv.ServeTLS(netutil.LimitListener(l, 64), "", "")
	if errors.Is(err, http.ErrServerClosed) && ctx.Err() != nil {
		return nil
	}
	return err
}

// Write replaces raw transport diagnostics, which may include peer data.
func (s *Server) Write(data []byte) (int, error) {
	s.logger.Warn().Str("reason", "transport_error").Msg("v2 policy transport")
	return len(data), nil
}

type request struct {
	route, role string
	target
	node    node
	scope   scope
	command command
	proof   proof
	receipt receipt
}

func (s *Server) identify(r *http.Request, a *request) bool {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.VerifiedChains[0]) == 0 {
		return false
	}
	leaf := r.TLS.VerifiedChains[0][0]
	local := s.tls.Certificates[0].Leaf
	now := time.Now()
	if leaf.IsCA || bytes.Equal(leaf.RawSubjectPublicKeyInfo, local.RawSubjectPublicKeyInfo) ||
		!slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageClientAuth) || now.Before(local.NotBefore) || !now.Before(local.NotAfter) ||
		now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return false
	}
	fp := digest(leaf.Raw)
	for _, n := range s.cfg.Nodes {
		if n.Fingerprint == fp {
			a.node = n
			a.role = "node"
			return true
		}
	}
	for _, scope := range s.cfg.Schedulers {
		if scope.Fingerprint == fp {
			a.scope = scope
			a.role = "scheduler"
			return true
		}
	}
	return false
}

func (a *request) parse(r *http.Request) string {
	if r.RequestURI != r.URL.Path || !strings.HasPrefix(r.URL.Path, "/v2/") {
		return invalid
	}
	for k := range r.Header {
		switch strings.ToLower(k) {
		case "x-node-id", "x-anf-node", "x-anf-node-id", "x-cluster-id", "x-tenant-id", "x-run-id", "x-sandbox-id", "x-forwarded-client-cert", "x-node":
			return invalid
		}
	}
	if r.Method == "GET" && (r.ContentLength != 0 || len(r.TransferEncoding) != 0) {
		return invalid
	}
	path := r.URL.Path
	if path == "/v2/current" || path == "/v2/receipts" {
		if a.role != "node" {
			return denied
		}
		if path == "/v2/current" && r.Method == "GET" {
			a.route = "current"
			return ""
		}
		if path == "/v2/receipts" && r.Method == "POST" {
			a.route = "receipts"
		} else {
			return invalid
		}
	} else {
		if a.role != "scheduler" {
			return denied
		}
		parts := strings.Split(path, "/")
		if len(parts) < 7 || parts[2] != "tenants" || parts[4] != "sandboxes" || parts[6] != "operations" ||
			!id.MatchString(parts[3]) || !id.MatchString(parts[5]) {
			return invalid
		}
		a.Tenant, a.Sandbox = parts[3], parts[5]
		if !slices.Contains(a.scope.Tenants, a.Tenant) {
			return denied
		}
		if len(parts) > 7 {
			if !id.MatchString(parts[7]) {
				return invalid
			}
			a.Operation = parts[7]
		}
		switch {
		case len(parts) == 7 && r.Method == "POST":
			a.route = "submit"
		case len(parts) == 8 && r.Method == "GET":
			a.route = "query"
			return ""
		case len(parts) == 9 && parts[8] == "proofs" && r.Method == "POST":
			a.route = "proofs"
		default:
			return invalid
		}
	}
	const limit = 16 << 10
	raw, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err != nil || len(raw) > limit {
		return invalid
	}
	switch a.route {
	case "submit":
		if !decode(raw, &a.command) {
			return invalid
		}
		a.Operation = a.command.Operation
	case "receipts":
		if !decode(raw, &a.receipt) {
			return invalid
		}
		a.target = a.receipt.target
	case "proofs":
		if !decode(raw, &a.proof) {
			return invalid
		}
	}
	return ""
}

func httpStatus(route, code string) int {
	switch code {
	case denied:
		return 403
	case invalid:
		return 400
	case absent:
		return 404
	case unavailable:
		return 503
	case "":
		if route == "receipts" {
			return 204
		}
		if route == "submit" {
			return 202
		}
		return 200
	default:
		return 409
	}
}

func (s *Server) audit(a request, out any, status int, code string) {
	event := s.logger.Info()
	if code != "" {
		event = s.logger.Warn()
	}
	node, phase, action, generation, version := a.node.ID, "", a.command.Action, a.receipt.Generation, a.receipt.Version
	policy, reason := a.receipt.Policy, a.receipt.Reason
	if a.role == "scheduler" {
		node, policy, a.Run = a.command.Node, a.command.Policy, a.command.Run
		if a.route == "proofs" {
			node, a.Run, a.Epoch = a.proof.Node, a.proof.Run, a.proof.Epoch
		}
	}
	switch v := out.(type) {
	case operation:
		a.target = v.target
		policy, reason = v.Policy, v.Reason
		node, phase, action, generation, version = v.Node, v.Phase, v.Action, v.Generation, v.Version
	case snapshot:
		generation = v.Generation
		event.Int("bindings", len(v.Bindings))
	}
	if a.receipt.Flows != nil {
		event.Uint64("remaining_flows", *a.receipt.Flows)
	}
	event.Str("cluster_id", s.cfg.Cluster).Str("role", a.role).Str("node_id", node).Str("route", a.route).
		Str("tenant_id", a.Tenant).Str("sandbox_id", a.Sandbox).Str("operation_id", a.Operation).
		Str("run_id", a.Run).Uint64("placement_epoch", a.Epoch).Uint64("generation", generation).
		Uint64("policy_version", version).Str("action", action).Str("phase", phase).Str("event", a.receipt.Event).
		Str("policy_id", policy).Str("reason_code", reason).Str("receipt_id", a.receipt.ID).
		Str("code", code).Int("status", status).Msg("v2 policy request")
}

// ServeHTTP authorizes the role and target before decoding the requested
// action. A caller never selects a snapshot audience via the request.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	a := request{role: "unknown"}
	code := denied
	if s.identify(r, &a) {
		code = a.parse(r)
	}
	var result any
	if code == "" {
		result, code = s.transact(&a)
	}
	var body []byte
	if result != nil {
		encoded, err := json.Marshal(result)
		if err != nil || len(encoded) > 8<<20 {
			code = unavailable
		} else {
			body = encoded
		}
	}
	status := httpStatus(a.route, code)
	s.audit(a, result, status, code)
	if code != "" {
		body, _ = json.Marshal(map[string]any{"code": code, "retryable": status == 503})
	}
	w.WriteHeader(status)
	if len(body) > 0 {
		_, _ = w.Write(body)
	}
}
