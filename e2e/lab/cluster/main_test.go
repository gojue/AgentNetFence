// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gojue/agentnetfence/internal/statefile"
)

func dispatch(h http.Handler, method, path, body string) int {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(method, path, strings.NewReader(body)))
	return w.Code
}

func TestLocalExperimentAPI(t *testing.T) {
	s := &server{ctx: t.Context(), root: t.TempDir()}
	if err := os.Mkdir(filepath.Join(s.root, "evidence"), 0700); err != nil {
		t.Fatal(err)
	}
	h := s.handler()
	const path = "/v1/experiments"
	const valid = `{"id":"case-1","mode":"root","storage":"memory"}`
	for _, input := range []string{
		`{}`, strings.Replace(valid, "case-1", "../bad", 1), strings.Replace(valid, "root", "unknown", 1),
		strings.Replace(valid, "memory", "cloud", 1), strings.Replace(valid, "{", `{"id":"case-2",`, 1),
		strings.Replace(valid, "{", `{"ssh":"arbitrary",`, 1), strings.Repeat(" ", 2050) + valid,
	} {
		if dispatch(h, "POST", path, input) != 400 {
			t.Errorf("accepted invalid configuration: %.64s", input)
		}
	}
	if dispatch(h, "POST", path, valid) != 503 || dispatch(h, "GET", path+"/missing", "") != 404 {
		t.Fatal("missing inventory or unknown ID accepted")
	}
	final := report{request: request{ID: "case-1", Mode: "root", Storage: "memory"}, Outcome: "passed", Phase: "destroyed", Updated: time.Now().UTC()}
	if err := statefile.Init(s.path(final.ID, ".json"), final); err != nil {
		t.Fatal(err)
	}
	if dispatch(h, "GET", path+"/case-1", "") != 200 || dispatch(h, "POST", path, valid) != 200 ||
		dispatch(h, "POST", path, strings.Replace(valid, "memory", "disk", 1)) != 409 ||
		dispatch(h, "POST", path+"/case-1/resume", "") != 404 {
		t.Fatal("completed experiment ID lost or reused")
	}
	s.running = &report{request: request{ID: "case-2", Mode: "root", Storage: "memory"}, Phase: "running"}
	if dispatch(h, "POST", path+"/case-2/pause", "") != 409 || dispatch(h, "POST", path, strings.Replace(valid, "case-1", "new", 1)) != 409 {
		t.Fatal("overlapping job or external action during automatic run")
	}
}

func TestManualActionsAreSerialized(t *testing.T) {
	for phase, action := range map[string]string{"running": "pause", "paused": "resume", "restored": "destroy"} {
		task := &report{request: request{ID: "demo", Manual: true}, Phase: phase}
		s := &server{ctx: t.Context(), running: task, actions: make(chan string, 1)}
		h := s.handler()
		const base = "/v1/experiments/demo/"
		for _, bad := range []string{"pause", "resume", "destroy", "unknown"} {
			if bad != action && dispatch(h, "POST", base+bad, "") != 409 {
				t.Fatal("action out of order")
			}
		}
		if dispatch(h, "POST", base+action, "{}") != 409 {
			t.Fatal("unexpected payload")
		}
		var accepted atomic.Int32
		var wg sync.WaitGroup
		for range 12 {
			wg.Go(func() {
				status := dispatch(h, "POST", base+action, "")
				if status == 202 {
					accepted.Add(1)
				} else if status != 409 {
					t.Errorf("unexpected response %d", status)
				}
			})
		}
		wg.Wait()
		if accepted.Load() != 1 || len(s.actions) != 1 || <-s.actions != action {
			t.Fatal("duplicate or missing lifecycle change")
		}
	}
}
