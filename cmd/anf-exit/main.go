// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

// Command anf-exit serves one host-private HTTPS read exit.
package main

import (
	"context"
	"errors"
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/gojue/agentnetfence/internal/cli"
	"github.com/gojue/agentnetfence/internal/egress"
	"github.com/gojue/agentnetfence/internal/logging"
	"github.com/gojue/agentnetfence/internal/strictjson"
)

func run(ctx context.Context, args []string) error {
	err := cli.Execute(ctx, exitCommand(), args, os.Stdout)
	if errors.Is(err, cli.ErrUsage) {
		return errors.New("expected anf-exit serve -config FILE")
	}
	return err
}

func exitCommand() *cobra.Command {
	root := &cobra.Command{Use: "anf-exit", Short: "Serve approved HTTPS reads over a private Unix socket"}
	root.AddCommand(cli.ConfigCommand("serve", "Start the HTTPS egress service", serve))
	return root
}

func serve(cmd *cobra.Command, path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	raw, err := strictjson.Read(f)
	var a egress.Authority
	if err != nil || strictjson.Decode(raw, &a) != nil {
		return errors.New("invalid exit config")
	}
	return egress.Serve(cmd.Context(), a)
}

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := run(ctx, os.Args[1:]); err != nil {
		log := logging.New(os.Stderr)
		log.Error().Err(err).Msg("anf-exit")
		os.Exit(1)
	}
}
