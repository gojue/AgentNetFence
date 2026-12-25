// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package ingress

import (
	"errors"
	"fmt"
	"io"
	"runtime"
)

// Only a private worker enters the namespace. A thread that cannot revert
// must exit still locked so Go destroys it instead of reusing it for a dial.
func inSlot[T io.Closer](s Slot, enter func(string) (func() error, error), open func() (T, error)) (T, error) {
	var zero T
	if err := s.Validate(); err != nil {
		return zero, err
	}
	type result struct {
		socket T
		err    error
	}
	done := make(chan result, 1)
	go func() {
		runtime.LockOSThread()
		restore, err := enter(s.NetNS)
		if err != nil {
			runtime.UnlockOSThread()
			done <- result{err: err}
			return
		}
		socket, openErr := open()
		if err := restore(); err != nil {
			if openErr == nil {
				_ = socket.Close()
			}
			done <- result{err: errors.Join(openErr, fmt.Errorf("restore host netns: %w", err))}
			return // No UnlockOSThread here.
		}
		runtime.UnlockOSThread()
		done <- result{socket: socket, err: openErr}
	}()
	r := <-done
	return r.socket, r.err
}
