// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package logging

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"testing"
)

func TestDomainDisclosure(t *testing.T) {
	var out bytes.Buffer
	q := NewQueue(&out, 10)
	defer q.Close(t.Context())
	log := q.For("a", "r1", 47)
	row := Traffic{Event: "domain_denied", Detail: "host_conflict", NodeID: "node-a", TenantID: "team", PolicyID: "abc", Domain: "Blocked.Example.", SNI: "OK.Example"}
	log(row)
	if q.SetDomainMode("plAin") == nil {
		t.Fatal("accepted invalid mode")
	}
	for _, mode := range []string{"", "sha256", "plain", "off"} {
		if err := q.SetDomainMode(mode); err != nil {
			t.Fatal(err)
		}
		log(row)
	}
	row.Domain, row.SNI = "u:secret@a.test", "a.test?secret"
	for _, mode := range []string{"plain", "sha256"} {
		if err := q.SetDomainMode(mode); err != nil {
			t.Fatal(err)
		}
		log(row)
	}
	if err := q.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	rows := auditRows(t, out.Bytes())
	if len(rows) != 7 || bytes.Contains(out.Bytes(), []byte("secret")) {
		t.Fatal(rows)
	}
	for i, event := range rows {
		if event["policy_id"] != "abc" || event["node_id"] != "node-a" || event["tenant_id"] != "team" ||
			event["event"] != "domain_denied" || event["action"] != "deny" || event["reason_code"] != "SNI_HOST_MISMATCH" || event["stage"] != "http_host" {
			t.Fatal(event)
		}
		for key, value := range map[string]string{"domain": "blocked.example", "sni": "ok.example"} {
			var plain, digest any
			switch i {
			case 2:
				digest = fmt.Sprintf("%x", sha256.Sum256([]byte(value)))
			case 3:
				plain = value
			}
			if event[key] != plain || event[key+"_sha256"] != digest {
				t.Fatalf("wrong disclosure in row %d: %v", i, event)
			}
		}
	}
}

func TestDecisionReasons(t *testing.T) {
	for _, tc := range []struct {
		traffic Traffic
		want    outcome
	}{
		{Traffic{Event: "denied"}, outcome{"deny", "DEFAULT_DENY", "route"}},
		{Traffic{Event: "dns_refused"}, outcome{"deny", "DNS_NOT_ALLOWED", "dns_query"}},
		{Traffic{Event: "dns_refused", Detail: "dns_upstream_refused"}, outcome{"error", "DNS_UPSTREAM_REFUSED", "resolution"}},
		{Traffic{Event: "dns_boundary"}, outcome{"deny", "DNS_ADDRESS_DENIED", "resolution"}},
		{Traffic{Event: "dns_timeout"}, outcome{"error", "DNS_TIMEOUT", "resolution"}},
		{Traffic{Event: "tls_denied"}, outcome{"error", "TLS_HANDSHAKE_FAILED", "tls_handshake"}},
		{Traffic{Event: "tls_denied", Detail: "sni_unlisted"}, outcome{"deny", "DOMAIN_NOT_ALLOWED", "tls_sni"}},
		{Traffic{Event: "relay_failed", Dial: "peer_rejected"}, outcome{"deny", "PEER_REJECTED", "peer_check"}},
		{Traffic{Event: "revoked", Closed: true, Detail: "sni_unlisted"}, outcome{"revoke", "POLICY_REVOKED", "revocation"}},
		{Traffic{Event: "dns_limit"}, outcome{"deny", "QUOTA_EXCEEDED", "budget"}},
		{Traffic{Event: "unknown"}, outcome{"observe", "UNCLASSIFIED", "other"}},
	} {
		if got := tc.traffic.disposition(); got != tc.want {
			t.Errorf("%s: got %v want %v", tc.traffic.Event, got, tc.want)
		}
	}
}
