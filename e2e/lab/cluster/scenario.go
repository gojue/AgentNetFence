// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"time"

	"github.com/gojue/agentnetfence/internal/statefile"
)

const (
	nodeA = "node-a"
	nodeB = "node-b"
	alpha = "alpha.test"
	beta  = "beta.test"
)

type fields = map[string]any

type config struct {
	A          endpoint `json:"a"`
	B          endpoint `json:"b"`
	PolicyPort int      `json:"policy_port"`
}

func (c config) validate() error {
	if c.A.validate() != nil || c.B.validate() != nil || c.A.Boot == c.B.Boot || c.A.SSH == c.B.SSH || c.A.Fingerprint == c.B.Fingerprint || c.PolicyPort < 1 || c.PolicyPort > 65535 {
		return errors.New("require two distinct hosts and two independent identities")
	}
	return nil
}

type placement struct {
	Node, Run string
}

type scenario struct {
	ctx        context.Context
	cfg        config
	file       *statefile.File
	generation uint64
	plan       request
	events     *os.File
	update     func(string)
	actions    <-chan string
}

func (s *scenario) log(action string, data any) error {
	if err := json.NewEncoder(s.events).Encode(fields{"time": time.Now().UTC(), "step": action, "data": data}); err != nil {
		return err
	}
	return s.events.Sync()
}

func (s *scenario) phase(phase string) error {
	if err := s.log("phase", phase); err != nil {
		return err
	}
	s.update(phase)
	return nil
}

func (s *scenario) do(w *worker, op string, params fields) (fields, error) {
	cmd := maps.Clone(params)
	if cmd == nil {
		cmd = fields{}
	}
	cmd["op"] = op
	result, err := w.call(s.ctx, cmd)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", op, err)
	}
	if err = s.log(op, fields{"node": w.node, "request": cmd, "result": result}); err != nil {
		return nil, err
	}
	return result, nil
}

func (s *scenario) probe(w *worker, host, expect string) error {
	_, err := s.do(w, "probe", fields{"host": host, "expect": expect})
	return err
}

func verifyHosts(a, b fields, c config) error {
	for _, r := range []fields{a, b} {
		for _, k := range []string{"fc_sha256", "kernel_sha256", "issuer"} {
			value, _ := r[k].(string)
			if !imageSum.MatchString(value) {
				return errors.New("missing host digests")
			}
		}
	}
	if a["host_boot"] != c.A.Boot || b["host_boot"] != c.B.Boot || a["fingerprint"] != c.A.Fingerprint || b["fingerprint"] != c.B.Fingerprint ||
		a["node"] != nodeA || b["node"] != nodeB || a["issuer"] == b["issuer"] || a["fc_sha256"] != b["fc_sha256"] || a["kernel_sha256"] != b["kernel_sha256"] {
		return errors.New("hosts, certificate pins, guest kernels or VMM binaries do not match lab inventory")
	}
	return c.validate()
}

func imageDigests(row fields) (map[string]string, error) {
	m, ok := row["images"].(map[string]any)
	if !ok {
		return nil, errors.New("missing snapshot")
	}
	out := map[string]string{}
	for k, v := range m {
		out[k], _ = v.(string)
	}
	_, err := archivePair(out)
	return out, err
}

func verifyRestore(source, destination fields, images map[string]string, memory bool) error {
	for _, r := range []fields{source, destination} {
		boot, _ := r["boot"].(string)
		slot, _ := r["slot"].(string)
		if !bootUUID.MatchString(boot) || slot == "" {
			return errors.New("missing guest identity")
		}
	}
	if (images["vm.mem"] != "") != memory {
		return errors.New("wrong snapshot type")
	}
	got, err := imageDigests(destination)
	if err != nil || !maps.Equal(images, got) || source["slot"] == destination["slot"] || destination["marker"] != source["boot"] ||
		(source["boot"] == destination["boot"]) != memory {
		return errors.New("wrong boot identity, marker, slot or snapshot digest on destination")
	}
	return nil
}

// Manual experiments wait at stable lifecycle boundaries only. Never extend
// a grant on the source while the sandbox is paused or ownership is in flight.
func (s *scenario) gate(label, action string, w *worker) error {
	if err := s.phase(label); err != nil {
		return err
	}
	if !s.plan.Manual {
		return nil
	}
	timer := time.NewTimer(2 * time.Minute)
	defer timer.Stop()
	sample := time.NewTicker(8 * time.Second)
	defer sample.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return s.ctx.Err()
		case <-timer.C:
			return errors.New("manual action timed out")
		case op := <-s.actions:
			if op != action {
				return errors.New("invalid lifecycle transition")
			}
			return s.log("command", op)
		case <-sample.C:
			if w != nil {
				if _, err := s.syncRun(w, "active", 0); err != nil {
					return err
				}
			}
		}
	}
}

func (s *scenario) run() (err error) {
	if err = s.phase("creating"); err != nil {
		return err
	}
	a, err := connect(s.ctx, s.cfg.A, nodeA, s.cfg.PolicyPort)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, a.close()) }()
	b, err := connect(s.ctx, s.cfg.B, nodeB, s.cfg.PolicyPort)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, b.close()) }()
	ia, err := s.do(a, "info", nil)
	if err != nil {
		return err
	}
	ib, err := s.do(b, "info", nil)
	if err != nil {
		return err
	}
	if err = verifyHosts(ia, ib, s.cfg); err != nil {
		return err
	}
	return s.runLifecycle(a, b)
}
