// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/gojue/agentnetfence/internal/policy"
	"github.com/gojue/agentnetfence/internal/strictjson"
	"golang.org/x/sys/unix"
)

// Service pins one credential to an approved run, host and optional API.
// The credential file and service contract are controlled only by the host.
type Service struct {
	API       []policy.APIRule `json:"api,omitzero"`
	Injection string           `json:"injection,omitempty"`
	VM        string           `json:"vm"`
	Run       string           `json:"run"`
	Ref       string           `json:"ref"`
	Host      string           `json:"host"`
	Scope     string           `json:"scope"`
	TokenFile string           `json:"token_file"`
	Response  string           `json:"response"`
	Check     string           `json:"check"`
}

var (
	serviceID     = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)
	bearer        = regexp.MustCompile(`^[A-Za-z0-9._~+/-]{16,1000}={0,2}$`)
	errCredential = errors.New("unavailable or invalid managed credential")
	errResponse   = errors.New("response outside managed service contract")
)

// Validate checks the local contract without opening any credentials.
func (s Service) Validate() error {
	host, err := policy.CanonicalDomain(s.Host)
	if err != nil || host != s.Host || !serviceID.MatchString(s.VM) || !serviceID.MatchString(s.Run) ||
		!serviceID.MatchString(s.Ref) || !serviceID.MatchString(s.Scope) ||
		!filepath.IsAbs(s.TokenFile) || filepath.Clean(s.TokenFile) != s.TokenFile ||
		s.Response != "ack-v1" && s.Response != "api-v1" && s.Response != "sse-v1" ||
		s.Injection != "" && s.Injection != "bearer" && s.Injection != "x-api-key" && s.Injection != "api-key" ||
		s.Check != "allow" && s.Check != "deny" && s.Check != "reply_204" {
		return errors.New("invalid managed site, reference, credential file, response contract or check")
	}
	// Returning arbitrary API results needs an explicit method/path scope.
	if s.Response != "ack-v1" || s.API != nil {
		return policy.ValidateAPIRules(s.API)
	}
	return nil
}

// CloneServices detaches an installed set of host approvals from the caller.
func CloneServices(src []Service) []Service {
	out := slices.Clone(src)
	for i := range out {
		out[i].API = slices.Clone(src[i].API)
	}
	return out
}

// CheckInput is the entire read-only view supplied to an optional trusted
// checker. It has no address, request, header, body or credential handles.
type CheckInput struct{ VM, Run, Host, Scope, Method string }

// CheckResult is the only output of a checker. No request rewriting or
// arbitrary response bodies are accepted.
type CheckResult string

const (
	CheckAllow CheckResult = "allow"
	CheckDeny  CheckResult = "deny"
	CheckReply CheckResult = "reply_204"
)

// CheckFunc runs once for an eligible request. The service's Check setting
// bounds the result even when an integration is installed.
type CheckFunc func(context.Context, CheckInput) (CheckResult, error)

// Services is a detached, per-run set of exact managed service approvals.
type Services struct {
	byHost map[string]Service
	check  CheckFunc
}

// NewServices constructs the matched subset of a validated host catalog.
func NewServices(list []Service) (*Services, error) {
	if len(list) == 0 {
		return nil, errors.New("empty managed service selection")
	}
	s := &Services{byHost: make(map[string]Service, len(list))}
	refs := map[string]bool{}
	for _, v := range CloneServices(list) {
		if err := v.Validate(); err != nil {
			return nil, err
		}
		if _, dup := s.byHost[v.Host]; dup || refs[v.Ref] || v.VM != list[0].VM || v.Run != list[0].Run {
			return nil, errors.New("mixed owners or duplicate managed service")
		}
		s.byHost[v.Host], refs[v.Ref] = v, true
	}
	return s, nil
}

// ServicePreview exposes the approved request and response formats only.
type ServicePreview struct {
	Host      string           `json:"host"`
	API       []policy.APIRule `json:"api,omitempty"`
	Injection string           `json:"injection"`
	Response  string           `json:"response"`
}

// Preview never opens the file or exports its name.
func (s *Services) Preview() []ServicePreview {
	if s == nil {
		return nil
	}
	out := make([]ServicePreview, 0, len(s.byHost))
	for _, v := range s.byHost {
		out = append(out, ServicePreview{v.Host, slices.Clone(v.API), cmp.Or(v.Injection, "bearer"), v.Response})
	}
	slices.SortFunc(out, func(a, b ServicePreview) int { return cmp.Compare(a.Host, b.Host) })
	return out
}

// RequiresAPI reports whether the local service also restricts API access.
func (s *Services) RequiresAPI(host string) bool {
	return s != nil && s.byHost[host].API != nil
}

// WithChecker replaces the built-in decision with one trusted integration.
// A missing required checker denies requests instead of enabling a fallback.
func (s *Services) WithChecker(fn CheckFunc) *Services {
	if fn == nil {
		fn = func(context.Context, CheckInput) (CheckResult, error) { return CheckDeny, nil }
	}
	return &Services{byHost: s.byHost, check: fn}
}

// A callback ignoring cancellation must not create an unbounded backlog.
// Slots remain charged across generations until the callback actually ends.
var checkSlots = make(chan struct{}, 32)

// AllowsRequest is the static service ceiling. The checker and credential
// are never consulted when the request is outside that ceiling.
func (s *Services) AllowsRequest(host string, req *http.Request) bool {
	svc, ok := s.byHost[host]
	return ok && (svc.API == nil || policy.AllowsAPI(svc.API, req))
}

func (s *Services) decide(parent context.Context, host, method string) (Service, CheckResult) {
	svc, ok := s.byHost[host]
	if !ok || parent.Err() != nil {
		return Service{}, CheckDeny
	}
	if s.check == nil {
		return svc, CheckResult(svc.Check)
	}
	select {
	case checkSlots <- struct{}{}:
	default:
		return svc, CheckDeny
	}
	ctx, cancel := context.WithTimeout(parent, 250*time.Millisecond)
	defer cancel()
	done := make(chan CheckResult, 1)
	go func() {
		result := CheckDeny
		defer func() {
			if recover() != nil {
				result = CheckDeny
			}
			<-checkSlots
			done <- result
		}()
		answer, err := s.check(ctx, CheckInput{svc.VM, svc.Run, svc.Host, svc.Scope, method})
		if err == nil && answer == CheckResult(svc.Check) {
			result = answer
		}
	}()
	select {
	case action := <-done:
		if ctx.Err() == nil {
			return svc, action
		}
	case <-ctx.Done():
	}
	return svc, CheckDeny
}

type serviceToken struct {
	VM        string    `json:"vm"`
	Run       string    `json:"run"`
	Audience  string    `json:"audience"`
	Scope     string    `json:"scope"`
	NotBefore time.Time `json:"not_before"`
	ExpiresAt time.Time `json:"expires_at"`
	Bearer    string    `json:"bearer"`
}

// Read one small, private, regular file at the final verified TLS hop. A
// replacement by rename is visible to the next request, including on h2.
// Never surface parser diagnostics containing input data or a private path.
func (s Service) inject(ctx context.Context, header http.Header) (string, error) {
	fd, err := unix.Open(s.TokenFile, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return "", errCredential
	}
	f := os.NewFile(uintptr(fd), "credential")
	defer f.Close()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG ||
		st.Mode&07777 != 0400 && st.Mode&07777 != 0600 || st.Nlink != 1 ||
		st.Uid != 0 && int(st.Uid) != os.Geteuid() || st.Size <= 0 || st.Size > 8192 {
		return "", errCredential
	}
	data, err := io.ReadAll(io.LimitReader(f, 8193))
	defer clear(data)
	var tok serviceToken
	if err != nil || int64(len(data)) != st.Size || strictjson.Decode(data, &tok) != nil {
		return "", errCredential
	}
	now := time.Now().UTC()
	if ctx.Err() != nil || tok.VM != s.VM || tok.Run != s.Run || tok.Scope != s.Scope || tok.Audience != s.Host ||
		tok.NotBefore.IsZero() || now.Before(tok.NotBefore) || !now.Before(tok.ExpiresAt) || !bearer.MatchString(tok.Bearer) {
		return "", errCredential
	}
	for key := range header {
		switch strings.ReplaceAll(strings.ToLower(key), "_", "-") {
		case "authorization", "cookie", "cookie2", "x-api-key", "api-key", "x-auth-token":
			delete(header, key)
		}
	}
	// Both contracts require an uncompressed representation.
	header.Set("Accept-Encoding", "identity")
	header.Set("X-Anf-Vm", s.VM)
	header.Set("X-Anf-Run", s.Run)
	header.Set("X-Anf-Time", now.Format(time.RFC3339Nano))
	header.Set("X-Anf-Scope", s.Scope)
	switch s.Injection {
	case "", "bearer":
		header.Set("Authorization", "Bearer "+tok.Bearer)
	case "x-api-key", "api-key":
		header.Set(s.Injection, tok.Bearer)
	default:
		return "", errCredential
	}
	// This value stays with one exchange. Re-reading the file at response
	// time would miss an echo of the previous secret after rotation.
	return tok.Bearer, nil
}

func stripProof(header http.Header) {
	for k := range header {
		name := strings.ReplaceAll(strings.ToLower(k), "_", "-")
		if name == "proxy-authorization" || name == "x-sandbox-identity" || name == "x-agent-mark" || strings.HasPrefix(name, "x-anf-") {
			delete(header, k)
		}
	}
}

// ack-v1 accepts a bodyless success or an exact two-byte acknowledgement.
// Do not try to redact arbitrary upstream data. Rebuild both headers and
// bytes from constants after the complete response passes validation.
func (s Service) clean(resp *http.Response) error {
	if s.Response != "ack-v1" || resp.Uncompressed || len(resp.TransferEncoding) != 0 || len(resp.Trailer) != 0 {
		return errResponse
	}
	for k := range resp.Header {
		switch http.CanonicalHeaderKey(k) {
		case "Content-Length", "Content-Type", "Date":
		default:
			return errResponse
		}
	}
	var want string
	switch resp.StatusCode {
	case http.StatusNoContent:
	case http.StatusOK:
		want = "ok"
	default:
		return errResponse
	}
	if resp.ContentLength != int64(len(want)) {
		return errResponse
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 3))
	if err != nil || len(resp.Trailer) != 0 || !bytes.Equal(raw, []byte(want)) {
		return errResponse
	}
	if err := resp.Body.Close(); err != nil {
		return errResponse
	}
	resp.Header = make(http.Header)
	resp.Body = http.NoBody
	if want != "" {
		resp.Header.Set("Content-Length", "2")
		resp.Header.Set("Content-Type", "text/plain; charset=utf-8")
		resp.Body = io.NopCloser(strings.NewReader(want))
	}
	return nil
}
