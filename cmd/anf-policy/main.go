// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

// Command anf-policy handles scheduler operations and node policy leases over mutual TLS.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/gojue/agentnetfence/internal/authority"
	"github.com/gojue/agentnetfence/internal/cli"
	"github.com/gojue/agentnetfence/internal/logging"
)

func main() {
	logger := logging.New(os.Stderr)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout, logger); err != nil {
		logger.Error().Err(err).Msg("anf-policy")
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, out io.Writer, logger logging.Logger) error {
	root := &cobra.Command{
		Use: "anf-policy", Short: "Verify sandbox assignments and issue policy leases to hosts",
	}
	report := func(cmd *cobra.Command, path string) error {
		action := authority.Check
		if cmd.Name() == "init" {
			action = authority.Init
		}
		generation, err := action(path)
		if err != nil {
			return err
		}
		return json.NewEncoder(cmd.OutOrStdout()).Encode(map[string]any{"generation": generation, "operation": cmd.Name()})
	}
	root.AddCommand(
		cli.ConfigCommand("init", "Initialize a new policy ledger", report),
		cli.ConfigCommand("check", "Validate the policy catalog and ledger without modifying them", report),
		cli.ConfigCommand("serve", "Start the mutual TLS policy server", func(cmd *cobra.Command, path string) error {
			return serve(cmd.Context(), path, logger)
		}),
	)
	err := cli.Execute(ctx, root, args, out)
	if errors.Is(err, cli.ErrUsage) {
		return errors.New("usage: anf-policy init|check|serve -config FILE")
	}
	return err
}

func serve(ctx context.Context, path string, logger logging.Logger) error {
	s, err := authority.Open(path, logger)
	if err != nil {
		return err
	}
	defer s.Close()
	l, err := net.Listen("tcp", s.Address())
	if err != nil {
		return errors.New("policy listener unavailable")
	}
	logger.Info().Msg("policy server ready")
	return s.Serve(ctx, l)
}
