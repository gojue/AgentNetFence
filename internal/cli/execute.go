// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

// Package cli configures the common command-line behavior of the ANF tools.
package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/spf13/cobra"
)

const helpTitle = "AgentNetFence - Network Firewall and Credential Protection for Agent Sandboxes"

// ErrUsage marks command-line errors that occur before a command runs.
var ErrUsage = errors.New("usage")

// Execute runs a fresh command tree. Only explicit help and successful results
// go to stdout. The caller logs failures once using its structured logger.
func Execute(ctx context.Context, root *cobra.Command, args []string, out io.Writer) error {
	root.SetOut(out)
	root.SetErr(io.Discard)
	root.SilenceUsage, root.SilenceErrors = true, true
	root.CompletionOptions.DisableDefaultCmd = true
	root.SetHelpTemplate(helpTitle + "\n\n" + root.HelpTemplate())
	if len(args) == 0 {
		return fmt.Errorf("%w: %s <command> [flags], see %s --help", ErrUsage, root.Name(), root.Name())
	}

	root.InitDefaultHelpCmd()
	target, _, err := root.Find(args[:1])
	if err != nil {
		return fmt.Errorf("%w: %s: unknown command, see --help", ErrUsage, root.Name())
	}
	// Require the action first. Otherwise Cobra can find a different target
	// past a leading option and bypass the selected command's checks.
	switch {
	case target == root:
		if len(args) != 1 || (args[0] != "-h" && args[0] != "-help" && args[0] != "--help") {
			return fmt.Errorf("%w: %s <command> [flags]", ErrUsage, root.Name())
		}
		args = []string{"--help"}
	case target.Name() == "help":
		if len(args) > 1 {
			sub, _, err := root.Find(args[1:])
			if err != nil || len(args) != 2 || sub == root {
				return fmt.Errorf("%w: %s help [command]", ErrUsage, root.Name())
			}
		}
	default:
		target.Args = func(cmd *cobra.Command, args []string) error {
			if len(args) != 0 {
				return fmt.Errorf("%w: %s takes no positional arguments", ErrUsage, cmd.CommandPath())
			}
			return nil
		}
		args = slices.Clone(args)
		if err := normalize(target, args[1:]); err != nil {
			return err
		}
	}

	// Never echo malformed flag values into the structured log.
	root.SetFlagErrorFunc(func(cmd *cobra.Command, _ error) error {
		return fmt.Errorf("%w: invalid flag or missing value, see %s --help", ErrUsage, cmd.CommandPath())
	})
	root.SetArgs(args)
	err = root.ExecuteContext(ctx)
	if err != nil && target.ValidateRequiredFlags() != nil && !errors.Is(err, ErrUsage) {
		// Required flag diagnostics are generated from the command definition.
		return fmt.Errorf("%w: %w", ErrUsage, err)
	}
	return err
}

// Normalize legacy -name and -name=value spellings. Only rewrite flag names,
// never a value (which can itself start with a dash). Reject ambiguous repeats
// even when the two spellings differ. Cobra handles parsing and validation.
func normalize(cmd *cobra.Command, args []string) error {
	cmd.InitDefaultHelpFlag()
	seen := make(map[string]bool)
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			break
		}
		if !strings.HasPrefix(arg, "-") || arg == "-h" {
			continue
		}
		key, _, inline := strings.Cut(arg, "=")
		key = strings.TrimPrefix(strings.TrimPrefix(key, "-"), "-")
		flag := cmd.Flags().Lookup(key)
		if flag == nil {
			// Only reflect registered option names in diagnostics.
			for _, sibling := range cmd.Parent().Commands() {
				if sibling.Flags().Lookup(key) != nil {
					return fmt.Errorf("%w: --%s is not valid for %s", ErrUsage, key, cmd.CommandPath())
				}
			}
			return fmt.Errorf("%w: unknown flag, see %s --help", ErrUsage, cmd.CommandPath())
		}
		if seen[key] {
			return fmt.Errorf("%w: repeated --%s", ErrUsage, key)
		}
		seen[key] = true
		if !strings.HasPrefix(arg, "--") {
			args[i] = "-" + arg
		}
		if !inline && flag.NoOptDefVal == "" {
			i++
		}
	}
	return nil
}
