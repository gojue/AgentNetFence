// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

// Command anf-ingress serves explicitly published applications over mutual TLS.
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

	"github.com/gojue/agentnetfence/internal/cli"
	"github.com/gojue/agentnetfence/internal/logging"
	"github.com/gojue/agentnetfence/internal/publication"
)

func main() {
	log := logging.New(os.Stderr)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout, log); err != nil {
		log.Error().Err(err).Msg("anf-ingress")
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, out io.Writer, log logging.Logger) error {
	root := &cobra.Command{
		Use: "anf-ingress", Short: "Publish selected applications over mutual TLS",
	}
	report := func(cmd *cobra.Command, path string) error {
		action := publication.Check
		if cmd.Name() == "init" {
			action = publication.Init
		}
		if err := action(path); err != nil {
			return err
		}
		return json.NewEncoder(cmd.OutOrStdout()).Encode(map[string]any{"operation": cmd.Name(), "valid": true})
	}
	root.AddCommand(
		cli.ConfigCommand("init", "Initialize the publication ledger", report),
		cli.ConfigCommand("check", "Validate the publication configuration without binding a listener", report),
		cli.ConfigCommand("serve", "Start the mutual TLS ingress listener", func(cmd *cobra.Command, path string) error {
			return serve(cmd.Context(), path, log)
		}),
	)
	err := cli.Execute(ctx, root, args, out)
	if errors.Is(err, cli.ErrUsage) {
		return errors.New("usage: anf-ingress init|check|serve -config FILE")
	}
	return err
}

func serve(parent context.Context, path string, log logging.Logger) (err error) {
	reload := make(chan os.Signal, 1)
	signal.Notify(reload, syscall.SIGHUP)
	defer signal.Stop(reload)
	s, err := publication.Open(path)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, s.Close()) }()
	addr, generation := s.Address()
	l, err := net.Listen("tcp4", addr)
	if err != nil {
		return errors.New("inbound listener unavailable")
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, l) }()
	log.Info().Uint64("generation", generation).Msg("inbound publication active")
	for {
		select {
		case err := <-done:
			return err
		case <-reload:
			if err := s.Reload(); err != nil {
				cancel()
				return errors.Join(err, <-done)
			}
			_, generation = s.Address()
			log.Info().Uint64("generation", generation).Msg("inbound publication active")
		}
	}
}
