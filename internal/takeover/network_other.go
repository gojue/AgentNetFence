// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package takeover

import (
	"errors"

	"github.com/gojue/agentnetfence/internal/runtimeid"
)

func pin(runtimeid.Instance) (endpoint, error) {
	return nil, errors.New("automatic takeover requires Linux")
}
