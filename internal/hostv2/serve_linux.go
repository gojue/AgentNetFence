// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package hostv2

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/gojue/agentnetfence/internal/logging"
	"github.com/gojue/agentnetfence/internal/node"
	"github.com/gojue/agentnetfence/internal/source"
	"github.com/gojue/agentnetfence/internal/strictjson"
	"golang.org/x/sys/unix"
)

type peer struct{}

// Only local root Workers can register host resources. Peer credentials
// come from the connected Unix socket, never HTTP fields or a forwarded UID.
func authenticate(ctx context.Context, c net.Conn) context.Context {
	local, ok := c.(*net.UnixConn)
	if !ok {
		return ctx
	}
	fd, err := local.SyscallConn()
	if err != nil {
		return ctx
	}
	trusted := false
	if fd.Control(func(raw uintptr) {
		id, err := unix.GetsockoptUcred(int(raw), unix.SOL_SOCKET, unix.SO_PEERCRED)
		trusted = err == nil && id.Uid == 0 && id.Pid > 0
	}) != nil || !trusted {
		return ctx
	}
	return context.WithValue(ctx, peer{}, true)
}

func listen(path string) (net.Listener, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errors.New("worker socket must have canonical absolute path")
	}
	d, err := os.Lstat(filepath.Dir(path))
	if err != nil || !d.IsDir() || d.Mode().Perm() != 0700 || d.Sys().(*syscall.Stat_t).Uid != 0 {
		return nil, errors.New("worker socket requires a private 0700 root directory")
	}
	if meta, err := os.Lstat(path); err == nil {
		if meta.Mode()&os.ModeSocket == 0 || meta.Sys().(*syscall.Stat_t).Uid != 0 {
			return nil, errors.New("unexpected worker socket path")
		}
		conn, err := net.DialTimeout("unix", path, time.Second)
		if err == nil {
			conn.Close()
			return nil, errors.New("worker socket already in use")
		}
		current, statErr := os.Lstat(path)
		if !errors.Is(err, unix.ECONNREFUSED) || statErr != nil || !os.SameFile(meta, current) {
			return nil, errors.New("unsafe stale socket")
		}
		if err = os.Remove(path); err != nil {
			return nil, err
		}
	}
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err = os.Chmod(path, 0600); err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}

func respond(w http.ResponseWriter, code string) {
	w.Header().Set("Cache-Control", "no-store")
	if code == "" {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	status := http.StatusConflict
	switch code {
	case "INVALID_REQUEST":
		status = http.StatusBadRequest
	case "SCOPE_DENIED":
		status = http.StatusForbidden
	case "AUTHORITY_UNAVAILABLE":
		status = http.StatusServiceUnavailable
	case "NOT_FOUND":
		status = http.StatusNotFound
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"code": code, "retryable": status == 503})
}

func (a *agent) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Context().Value(peer{}) != true {
		respond(w, "SCOPE_DENIED")
		return
	}
	parts := strings.Split(r.URL.Path, "/")
	if r.RequestURI != r.URL.Path || len(parts) < 4 || len(parts) > 5 || parts[1] != "v2" || parts[2] != "runs" || !id.MatchString(parts[3]) {
		respond(w, "INVALID_REQUEST")
		return
	}
	run := parts[3]
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 16384))
	if err != nil {
		respond(w, "INVALID_REQUEST")
		return
	}
	var launch attach
	var p source.Placement
	op := "attach"
	switch {
	case len(parts) == 4 && r.Method == "PUT":
		if strictjson.Decode(raw, &launch) != nil || !launch.valid(run) {
			respond(w, "INVALID_REQUEST")
			return
		}
		p = launch.Placement
	case len(parts) == 5 && r.Method == "POST" && (parts[4] == "isolate" || parts[4] == "detach"):
		if strictjson.Decode(raw, &p) != nil || !p.Valid() {
			respond(w, "INVALID_REQUEST")
			return
		}
		op = parts[4]
	default:
		respond(w, "INVALID_REQUEST")
		return
	}
	code := a.command(run, op, p, launch)
	a.log.Info().Str("tenant_id", p.Tenant).Str("sandbox_id", p.Sandbox).Str("run", run).Str("operation_id", p.Operation).Uint64("placement_epoch", p.Epoch).Str("action", op).Str("code", code).Msg("local worker request")
	respond(w, code)
}

func (a *agent) command(run, op string, p source.Placement, x attach) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.root.Err() != nil {
		return "AUTHORITY_UNAVAILABLE"
	}
	var code string
	if op == "attach" {
		code = a.start(x, run)
	} else {
		r := a.j.lookup(run)
		if r == nil {
			return "NOT_FOUND"
		}
		if !r.match(p) {
			return "STALE_EPOCH"
		}
		if op == "isolate" {
			code = a.isolate(r, p.Operation)
		} else {
			code = a.detach(r, p.Operation)
		}
	}
	if code != "" {
		return code
	}
	if a.commit() != nil {
		return "AUTHORITY_UNAVAILABLE"
	}
	a.signal()
	return ""
}

// Serve runs the v2 Worker API. All traffic and receipts share the lifetime
// of one pinned management identity and one exclusive durable journal.
func Serve(ctx context.Context, remote, state, socket, domain string) (result error) {
	if os.Geteuid() != 0 {
		return errors.New("remote serve requires root")
	}
	client, err := source.OpenLifecycle(remote)
	if err != nil {
		return err
	}
	f, j, err := openJournal(state, client.Node())
	if err != nil {
		return err
	}
	defer f.Close()
	queue := logging.NewQueue(os.Stderr, 1024)
	defer func() {
		drain, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		result = errors.Join(result, queue.Close(drain))
	}()
	if err = queue.SetDomainMode(domain); err != nil {
		return err
	}
	root, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	a := &agent{root: root, stop: stop, remote: client, file: f, j: j, initialLost: j.Lost, parent: node.New(), queue: queue, log: queue.Control(), guards: map[string]*guard{}, wake: make(chan struct{}, 1)}
	defer func() {
		stop(nil)
		a.mu.Lock()
		defer a.mu.Unlock()
		for _, g := range a.guards {
			result = errors.Join(result, g.close())
		}
	}()
	expiry := time.AfterFunc(time.Until(client.ExpiresAt()), func() { stop(errors.New("expired management identity")) })
	defer expiry.Stop()
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)
	if err = a.recover(); err != nil {
		return err
	}
	l, err := listen(socket)
	if err != nil {
		return err
	}
	srv := http.Server{Handler: a, ConnContext: authenticate, ReadTimeout: 5 * time.Second, WriteTimeout: 30 * time.Second, MaxHeaderBytes: 8192, ErrorLog: log.New(io.Discard, "", 0)}
	srv.SetKeepAlivesEnabled(false)
	finished := make(chan struct{})
	go func() { defer close(finished); stop(srv.Serve(l)) }()
	a.log.Info().Str("node", client.Node()).Msg("worker ready")
	err = a.loop(hup)
	stop(err)
	_ = srv.Close()
	<-finished
	if ctx.Err() != nil {
		return nil
	}
	return err
}
