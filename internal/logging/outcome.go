// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package logging

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"

	"github.com/gojue/agentnetfence/internal/policy"
	"github.com/rs/zerolog"
)

// SetDomainMode sets the host-controlled disclosure policy for subsequent
// observations. A policy change cannot reveal the names of earlier events.
func (q *Queue) SetDomainMode(mode string) error {
	switch mode {
	case "", "off", "plain", "sha256":
	default:
		return errors.New("audit-domain must be off, plain or sha256")
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	q.domainMode = mode
	return nil
}

// Log only canonical site names. A malformed authority may contain credentials,
// a port, a path or an entire URL. Do not emit even a digest of that input.
func auditName(e *zerolog.Event, key, value, mode string) {
	if value == "" || mode != "plain" && mode != "sha256" {
		return
	}
	name, err := policy.CanonicalDomain(value)
	if err != nil {
		return
	}
	if mode == "sha256" {
		digest := sha256.Sum256([]byte(name))
		e.Str(key+"_sha256", hex.EncodeToString(digest[:]))
		return
	}
	e.Str(key, name)
}

// The legacy event is preserved. A detail distinguishes cases that used to
// share an event (notably tls_denied). Neither errors nor arbitrary strings
// from a transport or callback are ever formatted as the reason.
type outcome struct{ action, code, stage string }

var outcomes = map[string]outcome{
	"denied":                  {"deny", "DEFAULT_DENY", "route"},
	"unassigned":              {"deny", "RUN_IDENTITY_INVALID", "ingress"},
	"kernel_drop":             {"observe", "KERNEL_DROP_COUNTERS", "ingress"},
	"relay":                   {"allow", "TCP_ALLOWED", "route"},
	"relay_failed":            {"error", "CONNECT_FAILED", "dial"},
	"connect_failed":          {"error", "CONNECT_FAILED", "dial"},
	"peer_rejected":           {"deny", "PEER_REJECTED", "peer_check"},
	"connection_timeout":      {"error", "CONNECT_TIMEOUT", "dial"},
	"tls_unavailable":         {"error", "ISSUER_UNAVAILABLE", "tls_sign"},
	"tls_denied":              {"error", "TLS_HANDSHAKE_FAILED", "tls_handshake"},
	"sni_invalid":             {"deny", "SNI_INVALID", "tls_sni"},
	"sni_unlisted":            {"deny", "DOMAIN_NOT_ALLOWED", "tls_sni"},
	"sni_sign_failed":         {"error", "CERT_SIGN_FAILED", "tls_sign"},
	"domain_denied":           {"deny", "DOMAIN_NOT_ALLOWED", "http_host"},
	"host_invalid":            {"deny", "AUTHORITY_INVALID", "http_host"},
	"host_conflict":           {"deny", "SNI_HOST_MISMATCH", "http_host"},
	"http_invalid":            {"deny", "PROTOCOL_UNSUPPORTED", "http_request"},
	"stream_inactive":         {"deny", "STREAM_INACTIVE", "http_request"},
	"domain_forward":          {"allow", "DOMAIN_ALLOWED", "http_forward"},
	"forward_failed":          {"error", "FORWARD_FAILED", "http_forward"},
	"upstream_headers":        {"observe", "UPSTREAM_HEADERS", "http_response"},
	"peer_failed":             {"error", "UPSTREAM_HANDSHAKE_FAILED", "upstream_tls"},
	"cert_verify_failed":      {"error", "CERT_VERIFY_FAILED", "upstream_tls"},
	"alpn_failed":             {"error", "ALPN_FAILED", "upstream_tls"},
	"h2_peer_failed":          {"error", "HTTP2_CONNECTION_FAILED", "http_forward"},
	"destination_denied":      {"deny", "DNS_ADDRESS_DENIED", "resolution"},
	"dns_answer":              {"allow", "DNS_ANSWER", "dns_query"},
	"dns_refused":             {"deny", "DNS_NOT_ALLOWED", "dns_query"},
	"dns_upstream_refused":    {"error", "DNS_UPSTREAM_REFUSED", "resolution"},
	"dns_malformed":           {"deny", "DNS_MALFORMED", "dns_query"},
	"dns_boundary":            {"deny", "DNS_ADDRESS_DENIED", "resolution"},
	"dns_invalid":             {"error", "DNS_INVALID", "resolution"},
	"dns_timeout":             {"error", "DNS_TIMEOUT", "resolution"},
	"dns_failure":             {"error", "DNS_FAILURE", "resolution"},
	"dns_no_records":          {"error", "DNS_NO_RECORDS", "resolution"},
	"dns_canceled":            {"observe", "DNS_CANCELED", "dns_query"},
	"api_denied":              {"deny", "API_NOT_ALLOWED", "http_request"},
	"managed_denied":          {"deny", "SERVICE_CHECK_DENIED", "service"},
	"managed_allowed":         {"allow", "SERVICE_CHECK_ALLOWED", "service"},
	"managed_reply":           {"allow", "SERVICE_REPLY", "service"},
	"managed_response_denied": {"deny", "RESPONSE_REJECTED", "http_response"},
	"credential_denied":       {"deny", "CREDENTIAL_DENIED", "credential"},
	"exit_denied":             {"deny", "EXIT_DENIED", "exit"},
	"exit_forward":            {"allow", "EXIT_ALLOWED", "exit"},
	"revoked":                 {"revoke", "POLICY_REVOKED", "revocation"},
	"closed":                  {"observe", "FLOW_CLOSED", "flow"},
	"canceled":                {"observe", "FLOW_CANCELED", "flow"},
}

func (t Traffic) disposition() outcome {
	// A flow close is its own event. Never repeat the reason for an earlier
	// request as the reason for closing the connection.
	if !t.Closed {
		switch t.Event {
		case "tcp_limit", "tls_limit", "request_limit", "dns_limit", "bandwidth_limit":
			return outcome{"deny", "QUOTA_EXCEEDED", "budget"}
		case "relay_failed", "connect_failed":
			if t.Dial == "peer_rejected" {
				return outcomes["peer_rejected"]
			}
		}
		if o, ok := outcomes[t.Detail]; ok {
			return o
		}
	}
	if o, ok := outcomes[t.Event]; ok {
		return o
	}
	return outcome{"observe", "UNCLASSIFIED", "other"}
}

func (t Traffic) annotate(e *zerolog.Event, mode string) {
	o := t.disposition()
	e.Str("action", o.action).Str("reason_code", o.code).Str("stage", o.stage)
	if t.NodeID != "" {
		e.Str("node_id", t.NodeID)
	}
	if t.TenantID != "" {
		e.Str("tenant_id", t.TenantID)
	}
	if t.PolicyID != "" {
		e.Str("policy_id", t.PolicyID)
	}
	auditName(e, "domain", t.Domain, mode)
	auditName(e, "sni", t.SNI, mode)
}
