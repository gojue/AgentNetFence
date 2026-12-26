// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/gojue/agentnetfence/internal/cli"
	"github.com/gojue/agentnetfence/internal/hostv2"
	"github.com/gojue/agentnetfence/internal/node"
	"github.com/gojue/agentnetfence/internal/source"
)

func newRootCommand() *cobra.Command {
	root := &cobra.Command{
		Use:     "anf",
		Short:   "Enforce egress policies and inject credentials for approved HTTPS requests",
		Example: "  anf check --config examples/slots.json\n  anf preview --config examples/credentials.json\n  anf decide --config examples/slots.json --vm vm-a --dst 10.60.1.10:6379",
	}
	root.AddCommand(
		cli.ConfigCommand("check", "Validate a local policy snapshot without installing it", check),
		previewCommand(), rulesCommand(), decideCommand(),
		rolloutCommand("diff", "Compare the effective permissions in two snapshots"),
		rolloutCommand("trial", "Evaluate recorded decisions against a candidate snapshot"),
		rolloutCommand("batch", "Prepare a rollout snapshot for selected VMs"),
		updateCommand(), statusCommand(), fetchCommand(), serveCommand(),
	)
	return root
}

func check(cmd *cobra.Command, path string) error {
	cfg, err := node.Load(path)
	if err != nil {
		return err
	}
	var needsCA bool
	for _, b := range cfg.Bindings {
		needsCA = needsCA || b.HasDomains()
	}
	return json.NewEncoder(cmd.OutOrStdout()).Encode(map[string]any{
		"generation": cfg.Generation, "bindings": len(cfg.Bindings), "policy_valid": true,
		"serve_requires_ca": needsCA, "ca_configured": cfg.CA.Cert != "",
	})
}

func previewCommand() *cobra.Command {
	var vm, hints string
	cmd := cli.ConfigCommand("preview", "Preview permissions, credential injection and risks offline", func(cmd *cobra.Command, path string) error {
		cfg, err := node.Load(path)
		if err != nil {
			return err
		}
		return preview(cfg, vm, hints, cmd.OutOrStdout())
	})
	cmd.Flags().StringVar(&vm, "vm", "", "Limit the preview to one VM ID")
	cmd.Flags().StringVar(&hints, "hints", "", "Offline DNS and service observations")
	return cmd
}

func rulesCommand() *cobra.Command {
	var vm string
	cmd := cli.ConfigCommand("rules", "Print the initial nftables rules for one VM", func(cmd *cobra.Command, path string) error {
		cfg, err := node.Load(path)
		if err != nil {
			return err
		}
		b, _, err := cfg.Find(vm)
		if err != nil {
			return err
		}
		rules, err := b.Slot.Rules()
		if err != nil {
			return err
		}
		_, err = io.WriteString(cmd.OutOrStdout(), rules)
		return err
	})
	cmd.Flags().StringVar(&vm, "vm", "", "VM ID")
	_ = cmd.MarkFlagRequired("vm")
	return cmd
}

func decideCommand() *cobra.Command {
	var o decisionOptions
	cmd := cli.ConfigCommand("decide", "Evaluate an outbound request offline", func(cmd *cobra.Command, path string) error {
		if cmd.Flags().Changed("method") && (o.host == "" || o.method == "" || o.apiPath == "" || strings.ContainsAny(o.apiPath, "?#")) {
			return errors.New("API checks require --domain, --method and --path without a query or fragment")
		}
		cfg, err := node.Load(path)
		if err != nil {
			return err
		}
		return o.decide(cfg, cmd.OutOrStdout())
	})
	cmd.Example = "  anf decide --config examples/slots.json --vm vm-a --dst 10.60.1.10:6379"
	flags := cmd.Flags()
	flags.StringVar(&o.vm, "vm", "", "VM ID")
	flags.StringVar(&o.dst, "dst", "", "Original destination (IPv4:port)")
	flags.StringVar(&o.host, "domain", "", "Assumed verified hostname")
	flags.StringVar(&o.answers, "answers", "", "Comma-separated simulated DNS answers")
	flags.StringVar(&o.method, "method", "", "HTTP method for an API check")
	flags.StringVar(&o.apiPath, "path", "", "HTTP path without query or fragment")
	_ = cmd.MarkFlagRequired("vm")
	_ = cmd.MarkFlagRequired("dst")
	cmd.MarkFlagsRequiredTogether("method", "path")
	return cmd
}

func updateCommand() *cobra.Command {
	var delta string
	cmd := cli.ConfigCommand("update", "Publish one local policy change without reloading", func(cmd *cobra.Command, path string) error {
		return update(path, delta, cmd.OutOrStdout())
	})
	cmd.Flags().StringVar(&delta, "delta", "", "JSON file containing one compare-and-swap operation")
	_ = cmd.MarkFlagRequired("delta")
	return cmd
}

func statusCommand() *cobra.Command {
	var state string
	cmd := &cobra.Command{
		Use: "status", Short: "Read the last persisted host status",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if state == "" {
				return errors.New("status requires --state FILE")
			}
			r, err := hostv2.Status(state)
			if err != nil {
				return err
			}
			return json.NewEncoder(cmd.OutOrStdout()).Encode(r)
		},
	}
	cmd.Flags().StringVar(&state, "state", "", "Local or remote checkpoint file")
	_ = cmd.MarkFlagRequired("state")
	return cmd
}

func fetchCommand() *cobra.Command {
	var remote string
	cmd := &cobra.Command{
		Use: "fetch", Short: "Fetch and validate a remote snapshot without applying it",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if remote == "" {
				return errors.New("fetch requires --remote FILE")
			}
			return fetch(cmd.Context(), remote, cmd.OutOrStdout())
		},
	}
	cmd.Flags().StringVar(&remote, "remote", "", "Management bootstrap file")
	_ = cmd.MarkFlagRequired("remote")
	return cmd
}

func serveCommand() *cobra.Command {
	var config, remote, state, inventory, socket, audit string
	var takeover bool
	cmd := &cobra.Command{
		Use: "serve", Short: "Enforce egress policy and protect API credentials on a Linux host",
		Example: "  anf serve --config FILE\n  anf serve --config FILE --takeover --inventory FILE\n  anf serve --remote FILE --state FILE --takeover",
		RunE: func(cmd *cobra.Command, _ []string) error {
			switch audit {
			case "off", "sha256", "plain":
			default:
				return errors.New("invalid --audit-domain: expected off, sha256 or plain")
			}
			// Never treat an explicitly empty remote path as local mode.
			if cmd.Flags().Changed("remote") {
				if remote == "" || state == "" || !takeover || socket == "" {
					return errors.New("remote serve requires --remote FILE --state FILE --takeover and a nonempty Worker socket")
				}
				ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
				defer stop()
				return hostv2.Serve(ctx, remote, state, socket, audit)
			}
			if config == "" {
				return errors.New("serve requires --config FILE or --remote FILE")
			}
			if cmd.Flags().Changed("worker-socket") {
				return errors.New("--worker-socket requires --remote")
			}
			if cmd.Flags().Changed("inventory") && !takeover {
				return errors.New("--inventory requires local --takeover")
			}
			var inv *source.Inventory
			if takeover {
				if inventory == "" {
					return errors.New("local takeover requires --inventory FILE")
				}
				var err error
				inv, err = source.OpenInventory(inventory)
				if err != nil {
					return err
				}
				// Refuse mismatched assignments before changing network state.
				cfg, err := node.Load(config)
				if err != nil {
					return err
				}
				if err := inv.CheckBindings(cfg); err != nil {
					return err
				}
			}
			if state == "" {
				state = config + ".state"
			}
			return serveLocal(config, inv, state, audit)
		},
	}
	f := cmd.Flags()
	f.StringVar(&config, "config", "", "Trusted local policy snapshot")
	f.StringVar(&remote, "remote", "", "Management bootstrap file (requires --state and --takeover)")
	f.StringVar(&state, "state", "", "Durable checkpoint file (local default: CONFIG.state)")
	f.BoolVar(&takeover, "takeover", false, "Install and verify ingress in fresh, dedicated slots")
	f.StringVar(&inventory, "inventory", "", "Trusted launch records for local takeover")
	f.StringVar(&socket, "worker-socket", "/run/anf/worker.sock", "Private Worker socket for remote mode")
	f.StringVar(&audit, "audit-domain", "off", "Hostname logging mode (off, sha256, plain)")
	cmd.MarkFlagsMutuallyExclusive("config", "remote")
	cmd.MarkFlagsMutuallyExclusive("inventory", "remote")
	return cmd
}
