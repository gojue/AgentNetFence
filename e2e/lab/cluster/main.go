// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

// Command cluster simulates an E2B scheduler on a private local socket.
// It drives one fixed two-host experiment. It has no arbitrary command,
// policy, network address or path parameters in its HTTP interface.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"sync"
	"syscall"
	"time"

	"github.com/gojue/agentnetfence/internal/logging"
	"github.com/gojue/agentnetfence/internal/statefile"
	"github.com/gojue/agentnetfence/internal/strictjson"
)

var experimentID = regexp.MustCompile(`^[a-z][a-z0-9-]{0,39}$`)
var logger = logging.New(os.Stderr)

type request struct {
	ID            string `json:"id"`
	Mode          string `json:"mode"`
	Storage       string `json:"storage"`
	Manual        bool   `json:"manual"`
	DestroyPaused bool   `json:"destroy_paused,omitempty"`
}

func (p request) valid() bool {
	return experimentID.MatchString(p.ID) && (p.Mode == "root" || p.Mode == "intermediate") && (p.Storage == "memory" || p.Storage == "disk")
}

type report struct {
	request
	Phase      string    `json:"phase"`
	Outcome    string    `json:"outcome"`
	Failure    string    `json:"failure,omitempty"`
	Generation uint64    `json:"generation"`
	Updated    time.Time `json:"updated"`
}

type server struct {
	ctx     context.Context
	root    string
	cfg     config
	mu      sync.Mutex
	running *report
	actions chan string
	wg      sync.WaitGroup
}

func result(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *server) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		result(w, 200, fields{"busy": s.running != nil})
	})
	mux.HandleFunc("POST /v1/experiments", s.submit)
	mux.HandleFunc("GET /v1/experiments/{id}", s.status)
	mux.HandleFunc("POST /v1/experiments/{id}/{action}", s.advance)
	return mux
}

func (s *server) path(id, ext string) string { return filepath.Join(s.root, "evidence", id+ext) }

func (s *server) lookup(id string) (report, bool) {
	if s.running != nil && s.running.ID == id {
		return *s.running, true
	}
	var old report
	if !experimentID.MatchString(id) || statefile.Inspect(s.path(id, ".json"), &old) != nil || old.ID != id {
		return report{}, false
	}
	return old, true
}

func (s *server) status(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	previous, ok := s.lookup(r.PathValue("id"))
	if !ok {
		w.WriteHeader(404)
		return
	}
	result(w, 200, previous)
}

func (s *server) submit(w http.ResponseWriter, r *http.Request) {
	var p request
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 2048))
	if err != nil || strictjson.Decode(raw, &p) != nil || !p.valid() || (p.DestroyPaused && p.Manual) || r.URL.RawQuery != "" {
		w.WriteHeader(400)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if old, ok := s.lookup(p.ID); ok {
		if old.request != p {
			w.WriteHeader(409)
			return
		}
		result(w, 200, old)
		return
	}
	if s.running != nil || s.ctx.Err() != nil {
		w.WriteHeader(409)
		return
	}
	file, err := openLab(s.root)
	if err != nil {
		http.Error(w, "lab catalog unavailable", 503)
		return
	}
	events, err := os.OpenFile(s.path(p.ID, ".jsonl"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		file.Close()
		http.Error(w, "unavailable experiment ID", 409)
		return
	}
	s.running = &report{request: p, Phase: "queued", Outcome: "pending", Updated: time.Now().UTC()}
	s.actions = make(chan string, 1)
	job := &scenario{cfg: s.cfg, plan: p, file: file, events: events, actions: s.actions}
	s.wg.Add(1)
	go s.execute(job)
	result(w, 202, *s.running)
}

func (s *server) advance(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	task := s.running
	if task == nil || task.ID != r.PathValue("id") {
		w.WriteHeader(404)
		return
	}
	op := r.PathValue("action")
	expected := map[string]string{"running": "pause", "paused": "resume", "restored": "destroy"}
	if !task.Manual || expected[task.Phase] != op || r.ContentLength != 0 || r.URL.RawQuery != "" {
		w.WriteHeader(409)
		return
	}
	// Mark the action as consumed before a second caller can enqueue it.
	task.Phase = op + "-requested"
	task.Updated = time.Now().UTC()
	s.actions <- op
	result(w, 202, *task)
}

func (s *server) execute(job *scenario) {
	defer s.wg.Done()
	ctx, cancel := context.WithTimeout(s.ctx, 10*time.Minute)
	defer cancel()
	job.ctx = ctx
	job.update = func(phase string) {
		s.mu.Lock()
		defer s.mu.Unlock()
		if phase != "" {
			s.running.Phase = phase
		}
		s.running.Generation = job.generation
		s.running.Updated = time.Now().UTC()
	}
	err := job.run()
	err = errors.Join(err, job.events.Close(), job.file.Close())
	s.mu.Lock()
	defer s.mu.Unlock()
	final := *s.running
	final.Generation = job.generation
	final.Updated = time.Now().UTC()
	final.Outcome = "passed"
	if err != nil {
		final.Outcome = "failed"
		final.Failure = err.Error()
	}
	if err = statefile.Init(s.path(final.ID, ".json"), final); err != nil {
		logger.Error().Err(err).Str("id", final.ID).Msg("failed to persist report")
	}
	logger.Info().Str("id", final.ID).Str("outcome", final.Outcome).Str("phase", final.Phase).Msg("experiment finished")
	s.running = nil
	s.actions = nil
}

func serve(ctx context.Context, path string) error {
	name, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	root := filepath.Dir(name)
	for _, d := range []string{root, filepath.Join(root, "evidence")} {
		meta, err := os.Lstat(d)
		if err != nil || !meta.IsDir() || meta.Mode().Perm() != 0700 || meta.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
			return errors.New("private lab and evidence directories required")
		}
	}
	var cfg config
	if err = statefile.Inspect(name, &cfg); err != nil {
		return err
	}
	if err = cfg.validate(); err != nil {
		return err
	}
	file, err := openLab(root)
	if err != nil {
		return err
	}
	if err = file.Close(); err != nil {
		return err
	}
	socket := filepath.Join(root, "sim.sock")
	l, err := net.Listen("unix", socket)
	if err != nil {
		return err
	}
	defer l.Close()
	if err = os.Chmod(socket, 0600); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	lab := &server{ctx: ctx, root: root, cfg: cfg}
	httpd := http.Server{Handler: lab.handler(), ReadTimeout: 5 * time.Second, WriteTimeout: 8 * time.Second, IdleTimeout: 10 * time.Second, MaxHeaderBytes: 8192}
	stop := context.AfterFunc(ctx, func() { httpd.Close() })
	defer stop()
	logger.Info().Msg("scheduler ready")
	err = httpd.Serve(l)
	cancel()
	// Wait for any submitter holding the lock to register its job.
	lab.mu.Lock()
	lab.mu.Unlock()
	lab.wg.Wait()
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
func main() {
	path := flag.String("config", "scheduler.json", "private lab inventory")
	flag.Parse()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := serve(ctx, *path); err != nil {
		logger.Fatal().Err(err).Msg("scheduler stopped")
	}
}
