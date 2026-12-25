// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package runtimeid

import (
	"context"
	"errors"
)

func (r *Registry) watch(context.Context, func(vm, run string)) (<-chan error, error) {
	return nil, errors.New("runtime process verification requires Linux pidfds")
}
