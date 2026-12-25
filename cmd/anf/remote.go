// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"io"

	"github.com/gojue/agentnetfence/internal/source"
)

// fetch checks the authenticated snapshot without claiming live process
// ownership, updating the node journal, or acknowledging an installation.
func fetch(ctx context.Context, path string, out io.Writer) error {
	client, err := source.OpenLifecycle(path)
	if err != nil {
		return err
	}
	generation, bindings, err := client.Inspect(ctx)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(map[string]any{
		"generation": generation, "bindings": bindings, "policy_valid": true,
		"processes_verified": false, "applied": false,
	})
}
