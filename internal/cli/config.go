// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package cli

import "github.com/spf13/cobra"

// ConfigCommand builds a service subcommand that requires one configuration
// file. Keep the flag local so help and validation apply to that action only.
func ConfigCommand(name, short string, action func(*cobra.Command, string) error) *cobra.Command {
	var path string
	cmd := &cobra.Command{
		Use: name, Short: short,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if path == "" {
				return ErrUsage
			}
			return action(cmd, path)
		},
	}
	cmd.Flags().StringVar(&path, "config", "", "Path to the JSON configuration file (required)")
	_ = cmd.MarkFlagRequired("config")
	return cmd
}
