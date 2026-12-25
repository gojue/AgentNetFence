// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

// Command streamorigin is a synthetic target for the isolated lab namespace.
// Run it from the lab directory containing origin.crt and origin.key.
package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/gojue/agentnetfence/internal/logging"
)

var logger = logging.New(os.Stderr)

const (
	address = "10.77.0.2"
	timeout = 2 * time.Minute
	maxID   = 256
)

type journal struct {
	mu sync.Mutex
	f  *os.File
}

func openJournal(name string) *journal {
	f, err := os.OpenFile(name, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		logger.Fatal().Err(err).Msg("open origin journal")
	}
	return &journal{f: f}
}

func (j *journal) write(row map[string]any) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if err := json.NewEncoder(j.f).Encode(row); err != nil {
		logger.Fatal().Err(err).Msg("write origin receipt")
	}
	// A successful reply must have durable evidence even if the lab stops.
	if err := j.f.Sync(); err != nil {
		logger.Fatal().Err(err).Msg("sync origin receipt")
	}
}

type listener struct {
	net.Listener
	port     int
	requests *journal
	closures *journal
}

type connection struct {
	net.Conn
	server *listener
	id     string
	peer   string
	close  sync.Once
}

func (l *listener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &connection{Conn: c, server: l, id: rand.Text(), peer: c.RemoteAddr().String()}, nil
}

func (c *connection) Close() error {
	err := c.Conn.Close()
	c.close.Do(func() {
		c.server.closures.write(map[string]any{
			"conn": c.id, "event": "closed", "time": time.Now().UTC(),
			"port": c.server.port, "peer": c.peer,
		})
	})
	return err
}

func (c *connection) record(id, proto, method, path, host string) {
	c.server.requests.write(map[string]any{
		"id": id, "port": c.server.port, "method": method, "path": path, "host": host,
		"proto": proto, "conn": c.id, "peer": c.peer, "time": time.Now().UTC(),
	})
}

func validID(id string) bool {
	if len(id) == 0 || len(id) > maxID || strings.TrimSpace(id) == "" {
		return false
	}
	for i := range len(id) {
		if id[i] < ' ' || id[i] > '~' {
			return false
		}
	}
	return true
}

func echo(c *connection) {
	defer c.Close()
	r := bufio.NewReaderSize(c, maxID+2)
	for {
		if err := c.SetDeadline(time.Now().Add(timeout)); err != nil {
			return
		}
		line, err := r.ReadSlice('\n')
		if err != nil {
			return
		}
		id := strings.TrimSuffix(string(line[:len(line)-1]), "\r")
		if !validID(id) {
			return
		}
		c.record(id, "TCP", "TCP", "", c.LocalAddr().(*net.TCPAddr).IP.String())
		if _, err := io.WriteString(c, id+"\n"); err != nil {
			return
		}
	}
}

type connKey struct{}

func web(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS":
	default:
		w.WriteHeader(http.StatusNotImplemented)
		return
	}
	id := r.Header.Get("X-Test-ID")
	if id != "" {
		if !validID(id) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		c := r.Context().Value(connKey{}).(*connection)
		c.record(id, r.Proto, r.Method, r.RequestURI, r.Host)
		w.Header().Set("X-Test-ID", id)
	}
	if r.Method == http.MethodGet && r.URL.Path == "/live" {
		live(w, r.Context(), id)
		return
	}
	w.Header().Set("Content-Type", "text/plain")
	w.Header().Set("Content-Length", "3")
	w.WriteHeader(http.StatusOK)
	if r.Method != "HEAD" {
		_, _ = io.WriteString(w, "ok\n")
	}
}

// Flush every tick so the guest can acknowledge an active response before
// revocation. Only a normal completion produces the final matching ID.
func live(w http.ResponseWriter, ctx context.Context, id string) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.WriteHeader(http.StatusOK)
	controller := http.NewResponseController(w)
	send := func(line string) bool {
		if ctx.Err() != nil {
			return false
		}
		_, err := io.WriteString(w, line+"\n")
		return err == nil && controller.Flush() == nil
	}
	if !send("start-" + id) {
		return
	}
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for range 50 {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if !send("tick") {
				return
			}
		}
	}
	send("done-" + id)
}

func (l *listener) serve(cert tls.Certificate) error {
	if l.port == 6379 || l.port == 6380 {
		for {
			c, err := l.Accept()
			if err != nil {
				return err
			}
			go echo(c.(*connection))
		}
	}
	s := &http.Server{
		Handler: http.HandlerFunc(web), ReadTimeout: timeout, WriteTimeout: timeout, IdleTimeout: timeout,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			// Leave *tls.Conn visible to net/http for automatic HTTP/2 ALPN.
			if tc, ok := c.(*tls.Conn); ok {
				c = tc.NetConn()
			}
			return context.WithValue(ctx, connKey{}, c.(*connection))
		},
	}
	if l.port == 443 {
		s.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
		return s.ServeTLS(l, "", "")
	}
	return s.Serve(l)
}

func main() {
	cert, err := tls.LoadX509KeyPair("origin.crt", "origin.key")
	if err != nil {
		logger.Fatal().Err(err).Msg("load origin certificate")
	}
	requests := openJournal("origin.jsonl")
	closures := openJournal("connections.jsonl")
	var listeners []*listener
	listen := func(host string, port int) {
		l, err := net.Listen("tcp4", fmt.Sprintf("%s:%d", host, port))
		if err != nil {
			logger.Fatal().Err(err).Int("port", port).Msg("listen on origin port")
		}
		listeners = append(listeners, &listener{l, port, requests, closures})
	}
	for _, port := range []int{6379, 6380, 80, 443} {
		listen(address, port)
	}
	if len(os.Args) == 2 && os.Args[1] == "paired" {
		listen("10.77.0.6", 6379)
	} else if len(os.Args) != 1 {
		logger.Fatal().Msg("usage: streamorigin [paired]")
	}
	for _, l := range listeners {
		go func() {
			err := l.serve(cert)
			logger.Fatal().Err(err).Int("port", l.port).Msg("origin listener stopped")
		}()
	}
	fmt.Println("origin ready")
	select {}
}
