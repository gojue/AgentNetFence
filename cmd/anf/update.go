// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"errors"
	"io"
	"os"

	"github.com/gojue/agentnetfence/internal/node"
)

func update(path, change string, out io.Writer) error {
	if change == "" {
		return errors.New("update requires --delta FILE")
	}
	input, err := os.Open(change)
	if err != nil {
		return err
	}
	defer input.Close()
	generation, err := node.PublishDelta(path, input)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(map[string]any{"generation": generation, "published": true, "applied": false})
}
