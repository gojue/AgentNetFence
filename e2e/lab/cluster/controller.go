// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/gojue/agentnetfence/internal/statefile"
	"github.com/gojue/agentnetfence/internal/strictjson"
)

const tenant = "lab"
const policyID = "sandbox-web"

// Only the isolated lab's operator fixture edits approved rules. The scheduler
// submits a reference via mTLS and never writes placements or the lease ledger.
type fixturePolicy struct {
	Tenant  string `json:"tenant_id"`
	ID      string `json:"policy_id"`
	Version uint64 `json:"policy_version"`
	Rules   struct {
		TCP      []json.RawMessage `json:"tcp"`
		Domains  []string          `json:"domains"`
		Internal []string          `json:"internal_domains"`
	} `json:"rules"`
}
type catalog struct {
	Policies []fixturePolicy `json:"policies"`
}

func labPolicy(f *statefile.File) (catalog, error) {
	var c catalog
	if f.Read(&c) != nil || len(c.Policies) != 1 {
		return c, errors.New("expected dedicated lab catalog")
	}
	p := c.Policies[0]
	if p.Tenant != tenant || p.ID != policyID || p.Version == 0 || p.Version >= 1<<53-1 ||
		len(p.Rules.TCP)+len(p.Rules.Domains) != 0 ||
		(!slices.Equal(p.Rules.Internal, []string{alpha}) && !slices.Equal(p.Rules.Internal, []string{alpha, beta})) {
		return c, errors.New("unexpected operator fixture")
	}
	return c, nil
}

// Hold the dedicated approval file lock for the lifetime of an experiment.
// Only the controller writes the ownership and lease ledger.
func openLab(root string) (*statefile.File, error) {
	f, err := statefile.Open(filepath.Join(root, "policy", "catalog.json"))
	if err != nil {
		return nil, err
	}
	if _, err = labPolicy(f); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func (s *scenario) revise(sites ...string) (uint64, error) {
	c, err := labPolicy(s.file)
	if err != nil {
		return 0, err
	}
	p := &c.Policies[0]
	p.Version++
	p.Rules.Internal = append([]string{}, sites...)
	if err = s.file.Write(c); err != nil {
		return 0, err
	}
	return p.Version, s.log("operator_approval", p)
}

type operation struct {
	Tenant     string    `json:"tenant_id"`
	Sandbox    string    `json:"sandbox_id"`
	ID         string    `json:"operation_id"`
	Action     string    `json:"action"`
	Epoch      uint64    `json:"placement_epoch"`
	Phase      string    `json:"phase"`
	Node       string    `json:"node_id,omitempty"`
	Run        string    `json:"run_id,omitempty"`
	Policy     string    `json:"policy_id,omitempty"`
	Version    uint64    `json:"policy_version,omitempty"`
	Generation uint64    `json:"generation,omitempty"`
	Expires    time.Time `json:"expires_at,omitzero"`
	Blocked    time.Time `json:"blocked_until,omitzero"`
	Snapshot   string    `json:"snapshot_id,omitempty"`
	Reason     string    `json:"reason_code,omitempty"`
}

type control struct {
	*scenario
	root   string
	client *http.Client
	base   string
}

func (s *scenario) controller() (*control, error) {
	root := filepath.Dir(filepath.Dir(s.events.Name()))
	creds := filepath.Join(root, "scheduler")
	cert, err := tls.LoadX509KeyPair(filepath.Join(creds, "scheduler.crt"), filepath.Join(creds, "scheduler.key"))
	if err != nil {
		return nil, err
	}
	ca, err := os.ReadFile(filepath.Join(creds, "service-root.crt"))
	roots := x509.NewCertPool()
	if err != nil || !roots.AppendCertsFromPEM(ca) {
		return nil, errors.New("missing dedicated controller trust root")
	}
	client := &http.Client{
		Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, Certificates: []tls.Certificate{cert}}},
		Timeout:   6 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return &control{s, root, client, fmt.Sprintf("https://127.0.0.1:%d", s.cfg.PolicyPort)}, nil
}

func (c *control) path() string {
	return "/v2/tenants/" + tenant + "/sandboxes/" + c.plan.ID + "/operations"
}

// A lost response must replay the same canonical operation or proof. Do not
// follow redirects or retry authorization, epoch and idempotency conflicts.
func (c *control) call(path string, body fields, want int) (operation, error) {
	var op operation
	method := http.MethodGet
	var raw []byte
	if body != nil {
		method = http.MethodPost
		b, err := json.Marshal(body)
		if err != nil {
			return op, err
		}
		raw = b
	}
	for attempt := 0; attempt < 4; attempt++ {
		req, err := http.NewRequestWithContext(c.ctx, method, c.base+path, bytes.NewReader(raw))
		if err != nil {
			return op, err
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		res, err := c.client.Do(req)
		if err == nil {
			payload, readErr := strictjson.Read(res.Body)
			res.Body.Close()
			if readErr == nil && res.StatusCode != 503 {
				if res.StatusCode >= 400 {
					var problem struct {
						Code      string `json:"code"`
						Retryable bool   `json:"retryable"`
					}
					if strictjson.Decode(payload, &problem) != nil || problem.Code == "" {
						return op, errors.New("invalid controller error response")
					}
					if err = c.log("scheduler_rejection", fields{"http": res.StatusCode, "code": problem.Code}); err != nil {
						return op, err
					}
					if res.StatusCode != want {
						return op, fmt.Errorf("controller %s: HTTP %d %s", method, res.StatusCode, problem.Code)
					}
					return operation{Reason: problem.Code}, nil
				}
				if res.StatusCode != want || strictjson.Decode(payload, &op) != nil || op.Tenant != tenant || op.Sandbox != c.plan.ID || op.ID == "" || op.Phase == "" || op.Epoch == 0 {
					return op, fmt.Errorf("unexpected controller operation or HTTP status %d", res.StatusCode)
				}
				return op, nil
			}
		}
		select {
		case <-c.ctx.Done():
			return op, c.ctx.Err()
		case <-time.After((200 * time.Millisecond) << attempt):
		}
	}
	return op, errors.New("controller unavailable after bounded retries")
}

func (c *control) command(action string, p placement, prior uint64, snapshot string) fields {
	m := fields{"action": action, "operation_id": c.plan.ID + "-" + action, "expected_epoch": prior}
	if p.Run != "" {
		m["node_id"] = p.Node
		m["run_id"] = p.Run
	}
	if action == "create" {
		m["policy_id"] = policyID
	}
	if snapshot != "" {
		m["snapshot_id"] = snapshot
	}
	return m
}

func (c *control) submit(cmd fields) (operation, error) {
	op, err := c.call(c.path(), cmd, 202)
	if err != nil {
		return op, err
	}
	epoch := cmd["expected_epoch"].(uint64)
	if cmd["action"] == "create" || cmd["action"] == "resume" {
		epoch++
	}
	if op.ID != cmd["operation_id"] || op.Action != cmd["action"] || op.Epoch != epoch ||
		(cmd["run_id"] != nil && (op.Run != cmd["run_id"] || op.Node != cmd["node_id"])) {
		return op, errors.New("unexpected operation identity or placement epoch")
	}
	return op, c.log("operation", op)
}

func (c *control) wait(start operation, phase string) (operation, error) {
	timeout, cancel := context.WithTimeout(c.ctx, 14*time.Second)
	defer cancel()
	for {
		op, err := c.call(c.path()+"/"+start.ID, nil, 200)
		if err != nil {
			return op, err
		}
		if op.ID != start.ID || op.Action != start.Action || op.Epoch != start.Epoch || op.Node != start.Node || op.Run != start.Run {
			return op, errors.New("operation changed identity")
		}
		if op.Phase == phase && (phase != "active" || op.Generation >= c.generation) {
			return op, c.log("confirmed", op)
		}
		if op.Phase == "failed" {
			return op, fmt.Errorf("operation %s failed: %s", op.Action, op.Reason)
		}
		select {
		case <-timeout.Done():
			return op, fmt.Errorf("waiting for %s, last phase %s", phase, op.Phase)
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// The private evidence directory stands in for the test platform's storage
// service. Publish only after a checked stop + detach, never on a timeout.
func (c *control) stopped(op operation, snapshot string) error {
	id := op.ID + "-stop"
	record := fields{"evidence_id": id, "kind": "stopped", "node_id": op.Node, "run_id": op.Run, "placement_epoch": op.Epoch}
	if snapshot != "" {
		record["snapshot_id"] = snapshot
	}
	path := c.path() + "/" + op.ID + "/proofs"
	for k, v := range (fields{"tenant_id": tenant, "cluster_id": "utm", "operation_id": op.ID, "sandbox_id": op.Sandbox, "network_isolated": true, "storage_isolated": true}) {
		record[k] = v
	}
	if err := statefile.Init(filepath.Join(c.root, "policy", "proofs", id+".json"), record); err != nil {
		return err
	}
	for _, key := range []string{"tenant_id", "cluster_id", "operation_id", "sandbox_id", "network_isolated", "storage_isolated"} {
		delete(record, key)
	}
	record["proof_id"] = op.ID + "-proof"
	ack, err := c.call(path, record, 200)
	if err != nil {
		return err
	}
	if ack.ID != op.ID || ack.Epoch != op.Epoch {
		return errors.New("wrong proof acknowledgment")
	}
	return c.log("stop_proof", ack)
}
