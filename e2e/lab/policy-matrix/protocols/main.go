// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

// Command protocols probes one fixed endpoint. Only the isolated H3 echo
// fixture receives the caller's ID. Public requests have no test metadata.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

type result struct {
	OK     bool   `json:"ok"`
	Error  string `json:"error"`
	Proto  string `json:"proto"`
	Status int    `json:"status"`
	Issuer string `json:"issuer"`
	Body   string `json:"body"`
	IP     string `json:"ip"`
}

type endpoint struct {
	ip, host, kind string
	internal       bool
}

// Keep the TCP relay and domain proxy on distinct public addresses. A TCP
// grant for the proxy test address would hide the domain decision.
func target(kind, host string) (endpoint, error) {
	e := endpoint{host: host, kind: kind}
	switch kind {
	case "h2":
		e.ip = map[string]string{"example.com": "104.20.23.154", "example.org": "172.66.157.237"}[host]
	case "h3", "quic":
		switch host {
		case "alpha.test", "beta.test":
			e.ip, e.internal = "10.77.0.2", true
		case "example.com":
			e.ip = "172.66.147.243"
		case "example.org":
			e.ip = "104.20.26.136"
		}
	}
	if e.ip == "" {
		return endpoint{}, errors.New("unsupported probe or destination")
	}
	return e, nil
}

func (e endpoint) tlsConfig() (*tls.Config, error) {
	cfg := &tls.Config{ServerName: e.host, MinVersion: tls.VersionTLS12}
	if !e.internal {
		// System trust can include lab CAs from multiple deployments.
		// Match their stable roles even when the project name changes.
		cfg.VerifyConnection = func(s tls.ConnectionState) error {
			if len(s.VerifiedChains) == 0 {
				return errors.New("unverified public connection")
			}
			for _, chain := range s.VerifiedChains {
				if len(chain) == 0 {
					return errors.New("unverified public connection")
				}
				for _, c := range chain {
					cn := strings.ToLower(strings.TrimSpace(c.Subject.CommonName))
					if strings.HasSuffix(cn, " lab only host") || strings.HasSuffix(cn, " lab service root") || strings.HasSuffix(cn, " lab only root") {
						return errors.New("lab certificate on public connection")
					}
				}
			}
			return nil
		}
		return cfg, nil
	}
	path := os.Getenv("ANF_CA")
	if path == "" {
		path = "/etc/ng-lab/ca.pem"
	}
	pem, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	cfg.RootCAs = x509.NewCertPool()
	if !cfg.RootCAs.AppendCertsFromPEM(pem) {
		return nil, errors.New("invalid lab CA bundle")
	}
	return cfg, nil
}

func (e endpoint) request(ctx context.Context, id string) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+e.host+"/", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "") // Suppress the transport's implicit user agent.
	if e.internal {
		req.Header.Set("X-Test-ID", id)
	}
	return req, nil
}

func (e endpoint) check(out *result, resp *http.Response, id, want string) error {
	defer resp.Body.Close()
	out.Proto, out.Status = resp.Proto, resp.StatusCode
	if resp.Proto != want || resp.StatusCode != http.StatusOK {
		return errors.New("unexpected protocol or status")
	}
	const limit = 128 << 10
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return err
	}
	if e.internal {
		if string(body) != id {
			return errors.New("invalid HTTP/3 echo")
		}
		out.Body = id
	} else if len(body) > limit || !bytes.Contains(body, []byte("Example Domain")) {
		return errors.New("unexpected public response")
	}
	return nil
}

func (e endpoint) probe(ctx context.Context, id string, out *result) error {
	cfg, err := e.tlsConfig()
	if err != nil {
		return err
	}
	address := net.JoinHostPort(e.ip, "443")
	req, err := e.request(ctx, id)
	if err != nil {
		return err
	}
	if e.kind == "h2" {
		var protocols http.Protocols
		protocols.SetHTTP2(true)
		dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp4", address)
		}
		tr := http.Transport{Protocols: &protocols, TLSClientConfig: cfg, DialContext: dial,
			DisableCompression: true, MaxResponseHeaderBytes: 32 << 10}
		conn, err := tr.NewClientConn(ctx, "https", net.JoinHostPort(e.host, "443"))
		if err != nil {
			return err
		}
		defer conn.Close()
		resp, err := conn.RoundTrip(req)
		if err != nil {
			return err
		}
		if resp.TLS == nil || resp.TLS.NegotiatedProtocol != "h2" || len(resp.TLS.PeerCertificates) == 0 {
			resp.Body.Close()
			return errors.New("missing h2 ALPN or server certificate")
		}
		out.Issuer = resp.TLS.PeerCertificates[0].Issuer.CommonName
		return e.check(out, resp, id, "HTTP/2.0")
	}
	cfg.MinVersion = tls.VersionTLS13
	cfg.NextProtos = []string{http3.NextProtoH3}
	conn, err := quic.DialAddr(ctx, address, cfg, nil)
	if err != nil {
		return err
	}
	defer conn.CloseWithError(0, "")
	state := conn.ConnectionState().TLS
	if !state.HandshakeComplete || state.NegotiatedProtocol != http3.NextProtoH3 || len(state.PeerCertificates) == 0 {
		return errors.New("missing QUIC handshake, h3 ALPN or server certificate")
	}
	out.Issuer = state.PeerCertificates[0].Issuer.CommonName
	if e.kind == "quic" {
		out.Proto = state.NegotiatedProtocol
		return nil
	}
	tr := http3.Transport{DisableCompression: true, MaxResponseHeaderBytes: 32 << 10}
	resp, err := tr.NewClientConn(conn).RoundTrip(req)
	if err != nil {
		return err
	}
	return e.check(out, resp, id, "HTTP/3.0")
}

func run(args []string) result {
	if len(args) != 3 || len(args[2]) != 32 {
		return result{Error: "expected protocol, host and 32-character hex ID"}
	}
	if _, err := hex.DecodeString(args[2]); err != nil {
		return result{Error: "invalid hex ID"}
	}
	e, err := target(args[0], args[1])
	if err != nil {
		return result{Error: err.Error()}
	}
	timeout := 1500 * time.Millisecond
	if e.kind == "h2" {
		timeout = 12 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	done := make(chan result, 1)
	go func() {
		out := result{IP: e.ip}
		if err := e.probe(ctx, args[2], &out); err != nil {
			out.Error = err.Error()
		} else {
			out.OK = true
		}
		done <- out
	}()
	select {
	case out := <-done:
		return out
	case <-ctx.Done():
		return result{IP: e.ip, Error: ctx.Err().Error()}
	}
}

func main() {
	_ = json.NewEncoder(os.Stdout).Encode(run(os.Args[1:]))
}
