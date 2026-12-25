// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package hostv2

import (
	"context"
	"errors"
)

// Serve refuses to expose the local Worker API without Linux peer credentials.
func Serve(context.Context, string, string, string, string) error {
	return errors.New("remote serve requires Linux")
}
