// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"cmp"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// APIRule allows one HTTP method on an exact path or a subtree of a site.
// A prefix ends at a segment boundary. GET does not implicitly allow HEAD.
type APIRule struct {
	Method     string `json:"method"`
	Path       string `json:"path,omitempty"`
	PathPrefix string `json:"path_prefix,omitempty"`
}

const maxAPIRules = 256

// ValidateAPIRules bounds the per-request search and rejects ambiguous
// configurations. Diagnostics never include paths supplied by the caller.
func ValidateAPIRules(rules []APIRule) error {
	if len(rules) == 0 || len(rules) > maxAPIRules {
		return errors.New("expected 1 to 256 API rules")
	}
	seen := make(map[APIRule]bool, len(rules))
	for i, rule := range rules {
		switch rule.Method {
		case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut,
			http.MethodPatch, http.MethodDelete, http.MethodOptions:
		default:
			return fmt.Errorf("API rule %d: unsupported method", i)
		}
		if (rule.Path == "") == (rule.PathPrefix == "") || !validAPIPath(cmp.Or(rule.Path, rule.PathPrefix)) {
			return fmt.Errorf("API rule %d: expected one canonical path or path_prefix", i)
		}
		if seen[rule] {
			return fmt.Errorf("API rule %d: duplicate rule", i)
		}
		seen[rule] = true
	}
	return nil
}

// Refuse ambiguous paths instead of normalizing one spelling for approval
// and forwarding a different one to the upstream router.
func validAPIPath(path string) bool {
	if len(path) == 0 || len(path) > 2048 || path[0] != '/' || strings.Contains(path, "//") {
		return false
	}
	for segment := range strings.SplitSeq(path, "/") {
		if segment == "." || segment == ".." {
			return false
		}
		for i := range len(segment) {
			c := segment[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
				c == '-' || c == '.' || c == '_' || c == '~' || c == ':' || c == '@') {
				return false
			}
		}
	}
	return true
}

// RequestTarget is the minimum evidence needed to recheck a live HTTP
// exchange. The zero value cannot satisfy a method/path restriction.
type RequestTarget struct{ method, path string }

// InspectTarget excludes queries, credentials and raw request headers.
// Clone the two validated fields to avoid retaining the full request line.
func InspectTarget(req *http.Request) RequestTarget {
	if req == nil || req.URL == nil || len(req.Method) > 16 {
		return RequestTarget{}
	}
	u := req.URL
	if u.IsAbs() || u.Host != "" || u.User != nil || u.Opaque != "" || u.Fragment != "" ||
		u.RawFragment != "" || u.RawPath != "" || !validAPIPath(u.Path) {
		return RequestTarget{}
	}
	if raw, _, _ := strings.Cut(req.RequestURI, "?"); req.RequestURI != "" && raw != u.Path {
		return RequestTarget{}
	}
	// HTTP field names are case insensitive. Some gateways also translate
	// underscores to hyphens when mapping headers to environment variables.
	for name := range req.Header {
		switch strings.ToLower(strings.ReplaceAll(name, "_", "-")) {
		case "x-http-method-override", "x-http-method", "x-method-override", "x-method",
			"x-original-method", "x-forwarded-method", "x-original-url", "x-original-uri",
			"x-original-path", "x-rewrite-url", "x-rewrite-uri", "x-rewrite-path",
			"x-forwarded-path", "x-forwarded-url", "x-forwarded-uri", "x-forwarded-prefix",
			"x-envoy-original-path":
			return RequestTarget{}
		}
	}
	return RequestTarget{strings.Clone(req.Method), strings.Clone(u.Path)}
}

func (t RequestTarget) allowed(rules []APIRule) bool {
	return t.path != "" && len(rules) <= maxAPIRules && coversAPIEntry(rules, APIRule{Method: t.method, Path: t.path})
}

// AllowsAPI checks an inbound request before rewriting or dialing.
func AllowsAPI(rules []APIRule, req *http.Request) bool {
	return InspectTarget(req).allowed(rules)
}

// CoversAPI reports whether each requested rule fits within an allowance.
// Both lists must be validated. An absent list means no restriction on
// methods or paths, so it cannot satisfy a restricted ceiling.
func CoversAPI(allowed, requested []APIRule) bool {
	if len(allowed) == 0 {
		return true
	}
	if len(requested) == 0 {
		return false
	}
	for _, rule := range requested {
		if !coversAPIEntry(allowed, rule) {
			return false
		}
	}
	return true
}

func coversAPIEntry(allowed []APIRule, requested APIRule) bool {
	path := cmp.Or(requested.Path, requested.PathPrefix)
	for _, rule := range allowed {
		if rule.Method != requested.Method {
			continue
		}
		// An exact allowance can never authorize an entire subtree.
		if rule.Path != "" {
			if rule.Path == requested.Path {
				return true
			}
			continue
		}
		rest, ok := strings.CutPrefix(path, rule.PathPrefix)
		if rule.PathPrefix != "" && ok && (rest == "" || rest[0] == '/' || strings.HasSuffix(rule.PathPrefix, "/")) {
			return true
		}
	}
	return false
}
