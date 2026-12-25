// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

// Command datagrams is the fixed-destination UDP and HTTP/3 fixture for the isolated lab.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

const (
	ip       = "10.77.0.2"
	quicAddr = ip + ":443"
	echoAddr = ip + ":8443"
	maxID    = 256
	timeout  = 1500 * time.Millisecond
)

type result struct {
	OK     bool   `json:"ok"`
	Error  string `json:"error"`
	Body   string `json:"body"`
	Status int    `json:"status"`
	Proto  string `json:"proto"`
}

type receipt struct {
	ID    string `json:"id"`
	Port  int    `json:"port"`
	Host  string `json:"host"`
	Proto string `json:"proto"`
}

func validHost(host string) bool { return host == "alpha.test" || host == "beta.test" }

func validID(id string) bool {
	if len(id) == 0 || len(id) > maxID || strings.TrimSpace(id) != id {
		return false
	}
	for i := 0; i < len(id); i++ {
		if id[i] < 0x20 || id[i] > 0x7e {
			return false
		}
	}
	return true
}

func echo(conn net.PacketConn) error {
	var buf [maxID + 1]byte // Never echo a truncated prefix.
	for {
		n, addr, err := conn.ReadFrom(buf[:])
		if err != nil {
			return err
		}
		id := string(buf[:n])
		if !validID(id) {
			continue
		}
		if err := json.NewEncoder(os.Stdout).Encode(receipt{id, 8443, ip, "UDP"}); err != nil {
			return err
		}
		if _, err := conn.WriteTo(buf[:n], addr); err != nil {
			return err
		}
	}
}

// A matching request ID, Host and handshake name let the verifier distinguish
// an application receipt from a QUIC-only handshake to the same address.
func handleH3(w http.ResponseWriter, req *http.Request) {
	id := req.Header.Get("X-Test-ID")
	if req.Method != http.MethodGet || req.RequestURI != "/" || req.Proto != "HTTP/3.0" ||
		!validHost(req.Host) || req.TLS == nil || req.TLS.ServerName != req.Host || !validID(id) {
		http.Error(w, "invalid lab request", http.StatusBadRequest)
		return
	}
	if err := json.NewEncoder(os.Stdout).Encode(receipt{id, 443, req.Host, req.Proto}); err != nil {
		http.Error(w, "receipt unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/plain")
	io.WriteString(w, id)
}

func serve() error {
	cert, err := tls.LoadX509KeyPair("origin.crt", "origin.key")
	if err != nil {
		return err
	}
	conf := http3.ConfigureTLSConfig(&tls.Config{
		Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13,
	})
	listener, err := quic.ListenAddr(quicAddr, conf, nil)
	if err != nil {
		return err
	}
	defer listener.Close()
	udp, err := net.ListenPacket("udp4", echoAddr)
	if err != nil {
		return err
	}
	defer udp.Close()
	server := http3.Server{Handler: http.HandlerFunc(handleH3), MaxHeaderBytes: 4096}
	// Both sockets are bound and QUIC is accepting handshakes.
	fmt.Println("datagrams ready")
	errs := make(chan error, 2)
	go func() { errs <- echo(udp) }()
	go func() { errs <- server.ServeListener(listener) }()
	return <-errs
}

func udpProbe(ctx context.Context, id string) (result, error) {
	conn, err := (&net.Dialer{}).DialContext(ctx, "udp4", echoAddr)
	if err != nil {
		return result{}, err
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return result{}, err
	}
	if _, err := io.WriteString(conn, id); err != nil {
		return result{}, err
	}
	var buf [maxID + 1]byte
	n, err := conn.Read(buf[:])
	if err != nil {
		return result{}, err
	}
	if string(buf[:n]) != id {
		return result{}, errors.New("UDP echo id mismatch")
	}
	return result{OK: true, Body: id, Proto: "UDP"}, nil
}

func probe(ctx context.Context, kind, host, id string) (result, error) {
	if !validHost(host) || !validID(id) {
		return result{}, errors.New("invalid lab host or id")
	}
	switch kind {
	case "udp":
		return udpProbe(ctx, id)
	case "quic", "h3":
	default:
		return result{}, errors.New("expected udp, quic or h3")
	}
	path := os.Getenv("ANF_CA")
	if path == "" {
		path = "/etc/ng-lab/ca.pem"
	}
	pem, err := os.ReadFile(path)
	if err != nil {
		return result{}, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return result{}, errors.New("invalid lab CA")
	}
	conf := &tls.Config{
		MinVersion: tls.VersionTLS13, RootCAs: roots, ServerName: host,
		NextProtos: []string{http3.NextProtoH3},
	}
	conn, err := quic.DialAddr(ctx, quicAddr, conf, nil)
	if err != nil {
		return result{}, err
	}
	defer conn.CloseWithError(0, "")
	state := conn.ConnectionState().TLS
	if !state.HandshakeComplete || state.NegotiatedProtocol != http3.NextProtoH3 {
		return result{}, errors.New("missing QUIC handshake or h3 ALPN")
	}
	if kind == "quic" {
		return result{OK: true, Proto: state.NegotiatedProtocol}, nil
	}

	// Pin one request to this verified QUIC connection. No proxy, DNS,
	// redirects, automatic redial or TCP fallback.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+host+"/", nil)
	if err != nil {
		return result{}, err
	}
	req.Header.Set("X-Test-ID", id)
	tr := http3.Transport{DisableCompression: true, MaxResponseHeaderBytes: 4096}
	resp, err := tr.NewClientConn(conn).RoundTrip(req)
	if err != nil {
		return result{}, err
	}
	defer resp.Body.Close()
	out := result{Proto: resp.Proto, Status: resp.StatusCode}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxID+1))
	if err != nil {
		return out, err
	}
	if out.Proto != "HTTP/3.0" || out.Status != http.StatusOK || string(body) != id {
		return out, errors.New("unexpected protocol, status or HTTP/3 echo id")
	}
	out.OK, out.Body = true, id
	return out, nil
}

func run(args []string) result {
	if len(args) != 3 {
		return result{Error: "expected probe <udp|quic|h3> <alpha.test|beta.test> <id>"}
	}
	// Bound the entire one-shot process, including CA loading and connection teardown.
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	done := make(chan result, 1)
	go func() {
		out, err := probe(ctx, args[0], args[1], args[2])
		if err != nil {
			out.Error = err.Error()
		}
		done <- out
	}()
	select {
	case out := <-done:
		return out
	case <-ctx.Done():
		return result{Error: ctx.Err().Error()}
	}
}

func main() {
	if len(os.Args) >= 2 && os.Args[1] == "probe" {
		json.NewEncoder(os.Stdout).Encode(run(os.Args[2:]))
		return
	}
	if len(os.Args) != 2 || os.Args[1] != "serve" {
		fmt.Fprintln(os.Stderr, "usage: datagrams serve | probe <udp|quic|h3> <alpha.test|beta.test> <id>")
		os.Exit(2)
	}
	if err := serve(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
