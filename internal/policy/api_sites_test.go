// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"net/http/httptest"
	"testing"
)

func TestAPISiteAdmission(t *testing.T) {
	api := APISite{Host: "*.example.test", Allow: []APIRule{{Method: "GET", PathPrefix: "/docs"}}}
	input := Rules{Domains: []string{"*.example.test", "status.test"}, API: []APISite{api}}
	copy := input.Clone()
	p := mustCompile(t, input, nil, nil)
	input.API[0].Allow[0].Method = "POST"
	if !p.RequiresAPI("A.Example.Test.") || p.RequiresAPI("status.test") ||
		!p.AllowsRequest("a.example.test", httptest.NewRequest("GET", "/docs/guide", nil)) ||
		p.AllowsRequest("a.example.test", httptest.NewRequest("POST", "/docs/guide", nil)) ||
		p.AllowsRequest("example.test", httptest.NewRequest("GET", "/docs/guide", nil)) ||
		!p.AllowsRequest("status.test", httptest.NewRequest("POST", "/status", nil)) ||
		copy.API[0].Allow[0].Method != "GET" {
		t.Fatal("site permission changed or leaked")
	}
	for _, bad := range []Rules{
		{API: []APISite{}},
		{Domains: []string{"a.example.test"}, API: copy.API},
		{Domains: copy.Domains, API: []APISite{{Host: api.Host}}},
		{Domains: copy.Domains, API: []APISite{api, api}},
		{Domains: []string{"*.example.test", "a.example.test"}, API: copy.API},
		{Domains: copy.Domains, API: copy.API, TCP: []TCPRule{{"8.8.8.8", 443}}},
		{Domains: copy.Domains, API: copy.API, TCP: []TCPRule{{"8.8.8.8", 80}}},
	} {
		if _, err := Compile(bad, nil, nil); err == nil {
			t.Errorf("accepted invalid restriction %+v", bad)
		}
	}
}

func TestAPICeiling(t *testing.T) {
	const name = "a.example.test"
	tenant := Rules{InternalDomains: []string{"*.example.test"}, API: []APISite{{Host: "*.example.test", Allow: []APIRule{{Method: "GET", PathPrefix: "/v1"}}}}}
	template := Rules{InternalDomains: []string{name}, API: []APISite{{Host: name, Allow: []APIRule{{Method: "GET", Path: "/v1/info"}, {Method: "GET", Path: "/v2/info"}}}}}
	c := mustCatalog(t, []Tenant{{"a", tenant, []Template{{"t", template}}}}, "10.0.0.0/8")
	req := Rules{InternalDomains: []string{name}}
	if err := c.Authorize("a", "t", req); err == nil {
		t.Fatal("dropped method and path limit")
	}
	for _, tc := range []struct {
		rule  APIRule
		allow bool
	}{
		{APIRule{Method: "GET", Path: "/v1/info"}, true},
		{APIRule{Method: "GET", Path: "/v2/info"}, false},
		{APIRule{Method: "GET", PathPrefix: "/v1"}, false},
		{APIRule{Method: "POST", Path: "/v1/info"}, false},
	} {
		req.API = []APISite{{Host: name, Allow: []APIRule{tc.rule}}}
		if err := c.Authorize("a", "t", req); (err == nil) != tc.allow {
			t.Errorf("unexpected ceiling decision %+v: %v", tc.rule, err)
		}
	}
}
