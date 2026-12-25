// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//go:build linux

// Agent runs one fixed-destination lab probe per JSON line over stdin or vsock.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	dns "golang.org/x/net/dns/dnsmessage"
	"golang.org/x/sys/unix"

	"github.com/gojue/agentnetfence/internal/logging"
)

var logger = logging.New(os.Stderr)

const (
	targetIP  = "10.77.0.2"
	pairedIP  = "10.77.0.6"
	dnsServer = "10.250.1.1:53"
	vsockPort = 9000
	timeout   = 3 * time.Second
	maxLine   = 8192
	maxBody   = 8192
)

type request struct {
	Session string `json:"session,omitempty"`
	Kind    string `json:"kind"`
	Host    string `json:"host"`
	Port    int    `json:"port"`
	Method  string `json:"method"`
	Path    string `json:"path"`
	ID      string `json:"id"`
}

type response struct {
	OK           bool   `json:"ok"`
	Status       int    `json:"status"`
	Error        string `json:"error"`
	Body         string `json:"body"`
	IssuerSHA256 string `json:"issuer_sha256,omitempty"`
	LeafDER      []byte `json:"leaf_der,omitempty"`
}

func validateProbeID(id string) error {
	if strings.TrimSpace(id) == "" || len(id) > 256 || strings.ContainsAny(id, "\r\n\x00") {
		return errors.New("expected a nonempty single-line test id")
	}
	return nil
}

func (r request) validate() error {
	if err := validateProbeID(r.ID); err != nil {
		return err
	}
	switch r.Host {
	case "alpha.test", "beta.test", "forbidden.test", targetIP:
	case pairedIP:
		if r.Kind != "tcp" || r.Port != 6379 {
			return errors.New("second lab target is for TCP 6379 only")
		}
	case "sub.alpha.test", "sub.beta.test":
		if r.Kind != "dns" {
			return errors.New("subdomain probes are DNS only")
		}
	default:
		return errors.New("host outside lab")
	}
	switch r.Kind {
	case "dns":
		if r.Host == targetIP || (r.Port != 0 && r.Port != 53) {
			return errors.New("DNS requires a lab domain and port 53")
		}
		return nil
	case "http", "https", "tcp":
	default:
		return errors.New("unknown probe kind")
	}
	switch r.Port {
	case 80, 443, 6379, 6380:
		return nil
	default:
		return errors.New("port outside lab")
	}
}

func (r request) destination() string {
	if r.Host == pairedIP && r.Kind == "tcp" && r.Port == 6379 {
		return net.JoinHostPort(pairedIP, "6379")
	}
	return net.JoinHostPort(targetIP, strconv.Itoa(r.Port))
}

func (r request) echo(ctx context.Context, addr string) (string, error) {
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp4", addr)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return "", err
	}
	if _, err := io.WriteString(conn, r.ID+"\n"); err != nil {
		return "", err
	}
	line, err := bufio.NewReaderSize(conn, 512).ReadSlice('\n')
	if err != nil {
		return "", err
	}
	if string(line) != r.ID+"\n" {
		return "", errors.New("echo id mismatch")
	}
	return r.ID, nil
}

func (r request) dns(ctx context.Context) (string, error) {
	// net.Resolver can consult /etc/hosts even with a custom Dial. Issue a
	// fresh A question directly to the fixed gateway on every probe.
	var nonce [2]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", err
	}
	q := dns.Question{Name: dns.MustNewName(r.Host + "."), Type: dns.TypeA, Class: dns.ClassINET}
	query := dns.Message{
		Header:    dns.Header{ID: binary.BigEndian.Uint16(nonce[:]), RecursionDesired: true},
		Questions: []dns.Question{q},
	}
	wire, err := query.Pack()
	if err != nil {
		return "", err
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "udp4", dnsServer)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return "", err
	}
	if _, err := conn.Write(wire); err != nil {
		return "", err
	}
	var buf [4097]byte
	n, err := conn.Read(buf[:])
	if err != nil {
		return "", err
	}
	var answer dns.Message
	if n == len(buf) || answer.Unpack(buf[:n]) != nil || !answer.Response || answer.Truncated ||
		answer.ID != query.ID || answer.OpCode != 0 || len(answer.Questions) != 1 || answer.Questions[0] != q {
		return "", errors.New("unexpected lab DNS response")
	}
	if answer.RCode != dns.RCodeSuccess {
		return "", fmt.Errorf("DNS %s", answer.RCode)
	}
	if len(answer.Answers) != 1 || answer.Answers[0].Header.Name != q.Name ||
		answer.Answers[0].Header.Class != dns.ClassINET {
		return "", errors.New("expected one lab DNS answer")
	}
	a, ok := answer.Answers[0].Body.(*dns.AResource)
	if !ok || netip.AddrFrom4(a.A).String() != targetIP {
		return "", errors.New("expected a DNS A record for the fixed lab target")
	}
	return targetIP, nil
}

func labTLS(host string) (*tls.Config, error) {
	path := os.Getenv("ANF_CA")
	if path == "" {
		path = "/etc/ng-lab/ca.pem"
	}
	pem, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, errors.New("no lab CA certificate in PEM")
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host, RootCAs: pool}, nil
}

func (r request) web(ctx context.Context, addr string) (response, error) {
	if r.Path == "" {
		r.Path = "/"
	}
	u, err := url.ParseRequestURI(r.Path)
	if err != nil || !strings.HasPrefix(r.Path, "/") || u.IsAbs() || u.Host != "" {
		return response{}, errors.New("expected a request path")
	}
	u.Scheme = r.Kind
	u.Host = net.JoinHostPort(r.Host, strconv.Itoa(r.Port))
	req, err := http.NewRequestWithContext(ctx, r.Method, u.String(), nil)
	if err != nil {
		return response{}, err
	}
	req.Header.Set("X-Test-ID", r.ID)
	// Preserve Host and SNI but never use guest DNS, ambient HTTP proxies or
	// redirects to choose a destination. RoundTrip returns the first response.
	tr := &http.Transport{
		DisableKeepAlives:      true,
		DisableCompression:     true,
		MaxResponseHeaderBytes: 32 << 10,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: timeout}).DialContext(ctx, "tcp4", addr)
		},
	}
	if r.Kind == "https" {
		tr.TLSClientConfig, err = labTLS(r.Host)
		if err != nil {
			return response{}, err
		}
	}
	resp, err := tr.RoundTrip(req)
	if err != nil {
		return response{}, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if len(body) > maxBody {
		return response{Status: resp.StatusCode}, errors.New("lab response too large")
	}
	if err == nil && (resp.StatusCode < 200 || resp.StatusCode >= 300) {
		err = fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	out := response{Status: resp.StatusCode, Body: string(body)}
	if err == nil && r.Kind == "https" && r.Path == "/handoff" {
		out.IssuerSHA256 = intermediateFingerprint(resp.TLS)
		if out.IssuerSHA256 != "" {
			// The lab runner also verifies this public leaf with OpenSSL.
			out.LeafDER = resp.TLS.PeerCertificates[0].Raw
		}
	}
	return out, err
}

func probe(in io.Reader) response {
	line, err := bufio.NewReaderSize(in, maxLine).ReadSlice('\n')
	if err != nil && err != io.EOF {
		return response{Error: err.Error()}
	}
	var r request
	if err := json.Unmarshal(line, &r); err != nil {
		return response{Error: err.Error()}
	}
	if err := r.validate(); err != nil {
		return response{Error: err.Error()}
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	addr := r.destination()
	var out response
	switch r.Kind {
	case "tcp":
		out.Body, err = r.echo(ctx, addr)
	case "dns":
		out.Body, err = r.dns(ctx)
	case "http", "https":
		out, err = r.web(ctx, addr)
	}
	out.OK = err == nil
	if err != nil {
		out.Error = err.Error()
	}
	return out
}

func handle(fd int) {
	// Accept nonblocking so os.File uses Go's poller for the vsock deadline.
	f := os.NewFile(uintptr(fd), "vsock")
	defer f.Close()
	if err := f.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
		logger.Error().Err(err).Msg("set vsock deadline")
		return
	}
	in := bufio.NewReaderSize(f, maxLine)
	line, err := in.ReadSlice('\n')
	if err != nil {
		return
	}
	var r request
	if err := json.Unmarshal(line, &r); err == nil {
		switch r.Kind {
		case "handoff-info", "handoff-trust", "handoff-save", "handoff-read":
			_ = json.NewEncoder(f).Encode(handoffProbe(line, "/etc/ng-lab"))
			return
		}
		if r.Session != "" {
			runSession(f, in, r)
			return
		}
		if r.Kind == "udp" || r.Kind == "quic" || r.Kind == "h3" {
			datagramProbe(f, r)
			return
		}
	}
	if err := json.NewEncoder(f).Encode(probe(bytes.NewReader(line))); err != nil {
		logger.Error().Err(err).Msg("write probe result")
	}
}

func serve() error {
	fd, err := unix.Socket(unix.AF_VSOCK, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if err := unix.Bind(fd, &unix.SockaddrVM{CID: unix.VMADDR_CID_ANY, Port: vsockPort}); err != nil {
		return err
	}
	if err := unix.Listen(fd, 16); err != nil {
		return err
	}
	logger.Info().Int("port", vsockPort).Msg("agent ready on vsock")
	active := make(chan struct{}, 8)
	for {
		client, _, err := unix.Accept4(fd, unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK)
		if err == unix.EINTR || err == unix.ECONNABORTED {
			continue
		}
		if err != nil {
			return err
		}
		active <- struct{}{}
		go func() {
			defer func() { <-active }()
			handle(client)
		}()
	}
}

func main() {
	if len(os.Args) != 2 || (os.Args[1] != "probe" && os.Args[1] != "serve") {
		fmt.Fprintln(os.Stderr, "usage: agent probe|serve")
		os.Exit(2)
	}
	var err error
	if os.Args[1] == "serve" {
		err = serve()
	} else {
		err = json.NewEncoder(os.Stdout).Encode(probe(os.Stdin))
	}
	if err != nil {
		logger.Error().Err(err).Msg("agent stopped")
		os.Exit(1)
	}
}
