// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package ingress

import (
	"context"
	"errors"
	"math"
	"strconv"
	"strings"
)

// DropCount holds the absolute packet and byte totals reported by nft.
type DropCount struct {
	Packets uint64 `json:"packets"`
	Bytes   uint64 `json:"bytes"`
}

// DropCounters groups the explicit drop statements of one verified slot.
// No guest-controlled payload or address appears in the report.
type DropCounters struct {
	Identity      DropCount `json:"identity,omitzero"`
	NonIPv4       DropCount `json:"non_ipv4,omitzero"`
	Options       DropCount `json:"options,omitzero"`
	Fragments     DropCount `json:"fragments,omitzero"`
	OtherProtocol DropCount `json:"other_protocol,omitzero"`
	Destination   DropCount `json:"destination,omitzero"`
	Prerouting    DropCount `json:"prerouting,omitzero"`
	Intercept     DropCount `json:"intercept,omitzero"`
	Input         DropCount `json:"input,omitzero"`
	Forward       DropCount `json:"forward,omitzero"`
	Output        DropCount `json:"output,omitzero"`
}

// VerifyCounters verifies the same slot as Verify, using one stateful ruleset
// read for both counter collection and exact rule matching. Never publish a
// partially verified sample or accept the current rendering as a new baseline.
func (p *Plan) VerifyCounters(ctx context.Context, run Runner) (DropCounters, error) {
	if p == nil || p.tap.index == 0 || run == nil {
		return DropCounters{}, errors.New("missing installed plan or namespace runner")
	}
	var totals DropCounters
	if err := p.inspect(ctx, run, true, &totals); err != nil {
		return DropCounters{}, err
	}
	return totals, nil
}

var errCounter = errors.New("invalid nft counter readback")

// Normalize only anonymous "counter packets N bytes M" expressions. The
// resulting rules must still equal the whole expected stateless transaction.
// This prevents shifted, added or deleted rules from misattributing drops.
func (d *DropCounters) stripCounts(raw []byte) (string, error) {
	var normalized strings.Builder
	var chain string
	for line := range strings.Lines(string(raw)) {
		f := strings.Fields(line)
		if len(f) == 3 && f[0] == "chain" && f[2] == "{" {
			chain = f[1]
		}
		if len(f) >= 2 && (f[len(f)-1] == "accept" || f[len(f)-1] == "drop") {
			i := len(f) - 6
			if i < 0 || f[i] != "counter" || f[i+1] != "packets" || f[i+3] != "bytes" {
				return "", errCounter
			}
			packets, err := strconv.ParseUint(f[i+2], 10, 64)
			if err != nil {
				return "", errCounter
			}
			octets, err := strconv.ParseUint(f[i+4], 10, 64)
			if err != nil {
				return "", errCounter
			}
			if f[i+5] == "drop" {
				total := d.group(chain, strings.Join(f[:i], " "))
				if total == nil || math.MaxUint64-total.Packets < packets || math.MaxUint64-total.Bytes < octets {
					return "", errCounter
				}
				total.Packets += packets
				total.Bytes += octets
			}
			f = append(f[:i+1], f[i+5])
		}
		normalized.WriteString(strings.Join(f, " "))
		normalized.WriteByte('\n')
	}
	return normalized.String(), nil
}

func (d *DropCounters) group(chain, predicate string) *DropCount {
	switch chain {
	case "validate_frame", "prerouting":
		switch {
		case strings.HasPrefix(predicate, "ether saddr "), strings.HasPrefix(predicate, "ip saddr "), strings.HasPrefix(predicate, "iif "):
			return &d.Identity
		case strings.HasPrefix(predicate, "ether type "), strings.HasPrefix(predicate, "meta nfproto "):
			return &d.NonIPv4
		case strings.HasPrefix(predicate, "ip hdrlength "):
			return &d.Options
		case strings.HasPrefix(predicate, "ip frag-off "):
			return &d.Fragments
		case strings.HasPrefix(predicate, "ip daddr "), strings.HasPrefix(predicate, "fib daddr "):
			return &d.Destination
		case chain == "validate_frame" && predicate == "":
			return &d.OtherProtocol
		case chain == "prerouting" && predicate == "":
			return &d.Prerouting
		}
	case "intercept_tcp":
		return &d.Intercept
	case "input":
		return &d.Input
	case "forward":
		return &d.Forward
	case "output":
		return &d.Output
	}
	return nil
}
