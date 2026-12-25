// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/gojue/agentnetfence/internal/cli"
	"github.com/gojue/agentnetfence/internal/node"
	"github.com/gojue/agentnetfence/internal/policy"
	"github.com/gojue/agentnetfence/internal/statefile"
	"github.com/gojue/agentnetfence/internal/strictjson"
)

// The observation format is deliberately narrower than a request or an
// audit dump. Do not include invalid observations or unknown keys in logs.
func readObservations(path string, dst any) error {
	f, err := os.Open(path)
	if err != nil {
		return errors.New("cannot open observation file")
	}
	defer f.Close()
	data, err := strictjson.Read(f)
	if err != nil || strictjson.Decode(data, dst) != nil {
		return errors.New("invalid or oversized observation file")
	}
	return nil
}

type rolloutOptions struct {
	candidate, hints, observations, vms, path string
}

func rolloutCommand(name, short string) *cobra.Command {
	var o rolloutOptions
	cmd := cli.ConfigCommand(name, short, func(cmd *cobra.Command, config string) error {
		return o.run(name, config, cmd.OutOrStdout())
	})
	flags := cmd.Flags()
	flags.StringVar(&o.candidate, "candidate", "", "Proposed full snapshot with a higher generation")
	_ = cmd.MarkFlagRequired("candidate")
	switch name {
	case "diff", "trial":
		flags.StringVar(&o.observations, "observations", "", "Recorded decisions to evaluate offline")
		if name == "diff" {
			flags.StringVar(&o.hints, "hints", "", "Offline DNS and service observations")
		} else {
			_ = cmd.MarkFlagRequired("observations")
		}
	case "batch":
		flags.StringVar(&o.vms, "vms", "", "Comma-separated VM IDs to include in this batch")
		flags.StringVar(&o.path, "out", "", "New snapshot file in a trusted directory")
		_ = cmd.MarkFlagRequired("vms")
		_ = cmd.MarkFlagRequired("out")
	}
	return cmd
}

func (o rolloutOptions) run(name, config string, out io.Writer) error {
	if o.candidate == "" {
		return errors.New("expected --candidate FILE")
	}
	if name == "trial" && o.observations == "" {
		return errors.New("trial requires --observations FILE")
	}
	if name == "batch" && (o.vms == "" || o.path == "") {
		return errors.New("batch requires --vms LIST --out FILE")
	}
	old, err := node.Load(config)
	if err != nil {
		return err
	}
	next, err := node.Load(o.candidate)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(out)
	if name == "batch" {
		result, err := node.PrepareBatch(old, next, strings.Split(o.vms, ","), time.Now().UTC())
		if err != nil {
			return err
		}
		// Never replace an installed snapshot. A separate authorized step
		// publishes the reviewed file and checks the node's acknowledgment.
		if err := statefile.Init(o.path, result.Snapshot); err != nil {
			return err
		}
		return enc.Encode(result)
	}
	var input node.Observations
	var h policy.Hints
	if o.hints != "" {
		if err := readObservations(o.hints, &h); err != nil {
			return err
		}
	}
	if o.observations != "" {
		if err := readObservations(o.observations, &input); err != nil {
			return err
		}
	}
	now := time.Now().UTC()
	var trial *node.TrialReport
	if o.observations != "" {
		result, err := node.Trial(old, next, input, now)
		if err != nil {
			return err
		}
		if name == "trial" {
			return enc.Encode(result)
		}
		trial = &result
	}
	report, err := node.Compare(old, next, h, now)
	if err != nil {
		return err
	}
	report.Trial = trial
	return enc.Encode(report)
}
