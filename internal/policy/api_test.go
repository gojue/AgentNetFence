// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

func TestAPIRulesValidation(t *testing.T) {
	ok := APIRule{Method: "GET", Path: "/"}
	for _, list := range [][]APIRule{
		nil, {}, {ok, ok}, {{Method: "GET"}}, {{Path: "/"}},
		{{Method: "GET", Path: "/public", PathPrefix: "/public"}},
		{{Method: "get", Path: "/"}}, {{Method: "TRACE", Path: "/"}},
		{{Method: "CONNECT", Path: "/"}}, {{Method: "*", Path: "/"}},
	} {
		if err := ValidateAPIRules(list); err == nil {
			t.Errorf("invalid API rules accepted: %v", list)
		}
	}
	for _, path := range []string{"relative", "/.", "/..", "//host", "/a//b", "/a/./b", "/a/../b",
		"/a\\b", "/%41", "/a%2Fb", "/svc?secret=1", "/a#b", "/a;b", "/a b", "/a\nb",
		"/\x00", "/用户", "/v1/*", "/" + strings.Repeat("x", 2048)} {
		for _, rule := range []APIRule{{Method: "POST", Path: path}, {Method: "POST", PathPrefix: path}} {
			if err := ValidateAPIRules([]APIRule{rule}); err == nil || strings.Contains(err.Error(), path) {
				t.Errorf("invalid path accepted or included in diagnostic: %q", path)
			}
		}
	}
	rules := []APIRule{{Method: "GET", Path: "/" + strings.Repeat("x", 2047)}}
	for i := range maxAPIRules {
		rules = append(rules, APIRule{Method: "PATCH", PathPrefix: "/v1/" + strconv.Itoa(i)})
	}
	if err := ValidateAPIRules(rules[:maxAPIRules]); err != nil {
		t.Fatal(err)
	}
	if err := ValidateAPIRules(rules); err == nil {
		t.Error("too many API rules")
	}
}

func TestAPIMethodPath(t *testing.T) {
	rules := []APIRule{
		{Method: "GET", Path: "/v1/item"},
		{Method: "POST", PathPrefix: "/v1/item"},
		{Method: "PUT", PathPrefix: "/uploads/"},
		{Method: "HEAD", Path: "/"},
		{Method: "PATCH", Path: "/org/@app/v2.1:run-task_~"},
		{Method: "OPTIONS", PathPrefix: "/"},
		{Method: "DELETE", Path: "/cache/"},
	}
	if err := ValidateAPIRules(rules); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		method, uri string
		allow       bool
	}{
		{"GET", "/v1/item?next=%2Fother", true}, {"GET", "/v1/item/", false},
		{"GET", "/other?path=/v1/item", false}, {"GET", "/V1/item", false},
		{"HEAD", "/v1/item", false}, {"HEAD", "/", true},
		{"POST", "/v1/item", true}, {"POST", "/v1/item/1/log", true},
		{"POST", "/v1/items", false}, {"POST", "/v1/item-old", false},
		{"PUT", "/uploads", false}, {"PUT", "/uploads/", true}, {"PUT", "/uploads/a", true},
		{"PATCH", "/org/@app/v2.1:run-task_~", true},
		{"OPTIONS", "/", true}, {"OPTIONS", "/users/42", true},
		{"DELETE", "/cache/", true}, {"DELETE", "/cache", false},
	} {
		req := httptest.NewRequest(tc.method, tc.uri, nil)
		if AllowsAPI(rules, req) != tc.allow {
			t.Errorf("%s %s: want %t", tc.method, tc.uri, tc.allow)
		}
	}
}

func TestAPIAmbiguousRequests(t *testing.T) {
	rules := []APIRule{{Method: "GET", PathPrefix: "/"}}
	if AllowsAPI(rules, nil) || AllowsAPI(rules, &http.Request{}) || AllowsAPI(nil, httptest.NewRequest("GET", "/", nil)) {
		t.Fatal("missing request or grants authorized")
	}
	for _, uri := range []string{"*", "https://app.example.test/v1", "//example.test/v1",
		"/a/./b", "/a/../b", "/a//b", "/a;b", "/a\\b", "/v1/%2E%2E/other",
		"/v1/a%2Fb", "/v1/%252e", "/v1/%61", "/v1/%20", "/v1/%00"} {
		if AllowsAPI(rules, httptest.NewRequest("GET", uri, nil)) {
			t.Errorf("ambiguous target authorized: %q", uri)
		}
	}
	req := httptest.NewRequest("GET", "/public", nil)
	req.URL.Path = "/other"
	if AllowsAPI(rules, req) {
		t.Error("different raw and parsed targets authorized")
	}
	for _, name := range []string{"x-http-method-override", "X_HTTP_METHOD", "X-Method-Override",
		"X-Original-URL", "X-Rewrite-Url", "X-Forwarded-Uri", "X-Forwarded-Prefix", "X-Envoy-Original-Path"} {
		req := httptest.NewRequest("GET", "/public", nil)
		req.Header[name] = []string{""}
		if AllowsAPI(rules, req) {
			t.Errorf("override header allowed: %s", name)
		}
	}
}

func TestAPICoverage(t *testing.T) {
	exact := APIRule{Method: "GET", Path: "/v1"}
	tree := APIRule{Method: "GET", PathPrefix: "/v1"}
	child := APIRule{Method: "GET", PathPrefix: "/v1/details"}
	write := APIRule{Method: "POST", Path: "/v1"}
	all := []APIRule{tree, write}
	if !CoversAPI(nil, nil) || !CoversAPI(nil, all) || !CoversAPI(all, all) ||
		!CoversAPI(all, []APIRule{exact, child, write}) || !CoversAPI([]APIRule{exact}, []APIRule{exact}) {
		t.Fatal("covered rules rejected")
	}
	if CoversAPI(all, nil) || CoversAPI([]APIRule{exact}, []APIRule{tree}) ||
		CoversAPI([]APIRule{child}, []APIRule{tree}) || CoversAPI([]APIRule{tree}, []APIRule{exact, write}) ||
		CoversAPI([]APIRule{{Method: "GET", PathPrefix: "/v1/"}}, []APIRule{tree}) ||
		CoversAPI(all, []APIRule{{Method: "GET", Path: "/v11"}}) {
		t.Fatal("wider API request accepted")
	}
}
