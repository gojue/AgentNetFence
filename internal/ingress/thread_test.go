// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package ingress

import (
	"errors"
	"testing"
)

type fakeSocket struct{ closed bool }

func (s *fakeSocket) Close() error { s.closed = true; return nil }

// Substitute both namespace calls and socket creation. Even on Linux these
// tests never enter a namespace or touch network devices.
func TestSlotThreadCleanup(t *testing.T) {
	failure := errors.New("injected failure")
	for _, tc := range []struct {
		name  string
		phase string
		want  string
	}{
		{"success", "", "enter open restore"},
		{"invalid", "invalid", ""},
		{"entry failure", "enter", "enter"},
		{"bind failure", "open", "enter open restore"},
		{"restoration failure", "restore", "enter open restore"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			slot := testSlot()
			if tc.phase == "invalid" {
				slot.TAP = ""
			}
			var events string
			socket := new(fakeSocket)
			enter := func(name string) (func() error, error) {
				if name != slot.NetNS {
					t.Errorf("namespace = %q", name)
				}
				events += "enter"
				if tc.phase == "enter" {
					return nil, failure
				}
				return func() error {
					events += " restore"
					if tc.phase == "restore" {
						return failure
					}
					return nil
				}, nil
			}
			got, err := inSlot(slot, enter, func() (*fakeSocket, error) {
				events += " open"
				if tc.phase == "open" {
					return nil, failure
				}
				return socket, nil
			})
			if events != tc.want {
				t.Errorf("operation order = %q, want %q", events, tc.want)
			}
			if tc.phase == "" {
				if err != nil || got != socket || socket.closed {
					t.Fatalf("lost open socket: %v", err)
				}
				return
			}
			if err == nil || got != nil || (tc.phase != "invalid" && !errors.Is(err, failure)) {
				t.Errorf("error path returned %v, %v", got, err)
			}
			if tc.phase == "restore" && !socket.closed {
				t.Error("socket leaked after namespace restoration failed")
			}
		})
	}
}
