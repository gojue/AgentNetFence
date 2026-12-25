// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package ingress

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// Runner invokes ip or nft in the same pinned, dedicated network namespace.
// It must return stdout separately and fail on a nonzero exit or truncation.
type Runner func(ctx context.Context, stdin string, tool string, args ...string) ([]byte, error)

// Plan records the verified interface identity and expected stateless rules.
// The caller owns the namespace and must prevent concurrent administration.
type Plan struct {
	slot  Slot
	tap   tapState
	rules string
}

// Install requires a fresh, isolated namespace with forwarding disabled and
// the guest paused. Commit default drop before adding policy routing. On any
// failure keep the slot quarantined: never flush tables or undo protections.
func Install(ctx context.Context, s Slot, run Runner) (*Plan, error) {
	rules, err := s.Rules()
	if err != nil {
		return nil, err
	}
	if run == nil {
		return nil, errors.New("missing namespace runner")
	}
	p := &Plan{slot: s, rules: rules}
	if err := p.inspect(ctx, run, false, nil); err != nil {
		return nil, fmt.Errorf("slot preflight: %w", err)
	}
	if _, err := run(ctx, rules, "nft", "--check", "-f", "-"); err != nil {
		return nil, fmt.Errorf("check nft transaction: %w", err)
	}
	if _, err := run(ctx, rules, "nft", "-f", "-"); err != nil {
		return nil, fmt.Errorf("install nft transaction: %w", err)
	}
	if _, err := run(ctx, "", "ip", "-4", "route", "add", "local", "0.0.0.0/0", "dev", "lo", "table", "1047"); err != nil {
		return nil, fmt.Errorf("install local delivery route: %w", err)
	}
	if _, err := run(ctx, "", "ip", "-4", "rule", "add", "pref", "1047", "fwmark", "0x4e47/0xffffffff", "lookup", "1047"); err != nil {
		return nil, fmt.Errorf("install mark rule: %w", err)
	}
	if err := p.Verify(ctx, run); err != nil {
		return nil, fmt.Errorf("slot readback: %w", err)
	}
	return p, nil
}

// Verify rechecks the complete slot without modifying or repairing it. A
// mismatch requires the caller to stop serving the slot and isolate it.
func (p *Plan) Verify(ctx context.Context, run Runner) error {
	if p == nil || p.tap.index == 0 || run == nil {
		return errors.New("missing installed plan or namespace runner")
	}
	return p.inspect(ctx, run, true, nil)
}

func (p *Plan) inspect(ctx context.Context, run Runner, installed bool, counters *DropCounters) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	raw, err := run(ctx, "", "ip", "-j", "-d", "address", "show")
	if err != nil {
		return fmt.Errorf("inspect interfaces: %w", err)
	}
	tap, err := checkLinks(p.slot, raw)
	if err != nil {
		return err
	}
	if !installed {
		p.tap = tap
	} else if p.tap != tap {
		return errors.New("TAP identity or address changed")
	}
	raw, err = run(ctx, "", "ip", "-4", "-j", "route", "show", "table", "all")
	if err != nil {
		return fmt.Errorf("inspect routes: %w", err)
	}
	if err := checkRoutes(p.slot, tap, raw, installed); err != nil {
		return err
	}
	raw, err = run(ctx, "", "ip", "-4", "rule", "show")
	if err != nil {
		return fmt.Errorf("inspect policy routing: %w", err)
	}
	want := "0: from all lookup local "
	if installed {
		want += "1047: from all fwmark 0x4e47 lookup 1047 "
	}
	want += "32766: from all lookup main 32767: from all lookup default"
	if strings.Join(strings.Fields(string(raw)), " ") != want {
		return errors.New("unexpected IPv4 policy routing rules")
	}
	raw, err = run(ctx, "", "ip", "-4", "-j", "route", "get", p.slot.GuestIP)
	if err != nil {
		return fmt.Errorf("lookup guest return route: %w", err)
	}
	var path []route
	if json.Unmarshal(raw, &path) != nil || len(path) != 1 || path[0].Dst != p.slot.GuestIP ||
		path[0].Dev != p.slot.TAP || path[0].PrefSrc != tap.address.Addr().String() ||
		path[0].Gateway != "" || (path[0].Type != "" && path[0].Type != "unicast") {
		return errors.New("guest return route is not directly attached to the TAP")
	}
	if counters == nil {
		raw, err = run(ctx, "", "nft", "-s", "list", "ruleset")
	} else {
		raw, err = run(ctx, "", "nft", "list", "ruleset")
	}
	if err != nil {
		return fmt.Errorf("inspect nft ruleset: %w", err)
	}
	if !installed {
		if len(strings.TrimSpace(string(raw))) != 0 {
			return errors.New("slot already has nft rules")
		}
	} else {
		actual := string(raw)
		if counters != nil {
			actual, err = counters.stripCounts(raw)
			if err != nil {
				return err
			}
		}
		if !matchesRules(p.rules, actual) {
			return errors.New("unexpected nft ruleset")
		}
	}
	return ctx.Err()
}

type tapState struct {
	index   int
	mac     string
	address netip.Prefix
}

// Carrier and queue state change when the VMM attaches. Require administrative
// UP, a real TAP (not a veth or a layer-3 TUN), and a single IPv4 gateway.
func checkLinks(s Slot, raw []byte) (tapState, error) {
	var links []struct {
		IfIndex                 int
		IfName, Address, Master string
		LinkType                string `json:"link_type"`
		Flags                   []string
		LinkInfo                struct {
			Kind string                `json:"info_kind"`
			Data struct{ Type string } `json:"info_data"`
		}
		Addrs []struct {
			Family, Local string
			PrefixLen     int
		} `json:"addr_info"`
	}
	var tap tapState
	if json.Unmarshal(raw, &links) != nil || len(links) != 2 {
		return tap, errors.New("expected only loopback and TAP")
	}
	lo := 0
	for _, link := range links {
		if link.IfIndex <= 0 || link.Master != "" || !slices.Contains(link.Flags, "UP") {
			return tap, errors.New("slot interfaces must be up and unattached")
		}
		if link.IfName == "lo" && link.LinkType == "loopback" {
			lo = link.IfIndex
			continue
		}
		if link.IfName != s.TAP || link.LinkType != "ether" || link.Address == "" ||
			link.LinkInfo.Kind != "tun" || link.LinkInfo.Data.Type != "tap" {
			return tap, errors.New("expected an exclusive TAP")
		}
		tap.index, tap.mac = link.IfIndex, link.Address
		for _, a := range link.Addrs {
			if a.Family != "inet" {
				continue
			}
			if tap.address.IsValid() || !validIPv4(a.Local) || a.Local == s.GuestIP ||
				(s.DNS != "" && a.Local != s.DNS) || a.PrefixLen <= 0 || a.PrefixLen > 31 {
				return tap, errors.New("unexpected TAP gateway address")
			}
			tap.address = netip.PrefixFrom(netip.MustParseAddr(a.Local), a.PrefixLen)
		}
	}
	if lo == 0 || tap.index == lo || !tap.address.Contains(netip.MustParseAddr(s.GuestIP)) {
		return tap, errors.New("missing loopback or directly connected guest subnet")
	}
	if isBroadcast(tap.address, s.GuestIP) || isBroadcast(tap.address, tap.address.Addr().String()) {
		return tap, errors.New("guest and TAP gateway require host addresses")
	}
	return tap, nil
}

// Linux may install broadcast routes for either end of an IPv4 subnet.
func isBroadcast(prefix netip.Prefix, dst string) bool {
	if prefix.Bits() >= 31 {
		return false
	}
	first := prefix.Masked().Addr().As4()
	last := binary.BigEndian.Uint32(first[:]) | (^uint32(0) >> prefix.Bits())
	var end [4]byte
	binary.BigEndian.PutUint32(end[:], last)
	return dst == prefix.Masked().Addr().String() || dst == netip.AddrFrom4(end).String()
}

type route struct {
	Type, Dst, Dev, Gateway, PrefSrc, Scope, Protocol string
	Table                                             json.RawMessage
}

// Query all tables because an unused table may not exist yet. Even an
// unreferenced route in table 1047 would become active on adding the rule.
func checkRoutes(s Slot, tap tapState, raw []byte, installed bool) error {
	var routes []route
	if json.Unmarshal(raw, &routes) != nil {
		return errors.New("invalid IPv4 route listing")
	}
	var subnet, gateway, delivery int
	for _, r := range routes {
		if r.Gateway != "" {
			return errors.New("unexpected IPv4 next hop")
		}
		switch strings.Trim(string(r.Table), `"`) {
		case "local", "255":
			if r.Protocol != "kernel" || (r.Type != "local" && r.Type != "broadcast") {
				return errors.New("unexpected local route")
			}
			if r.Dev == "lo" {
				if r.Type == "local" && (r.Dst == "127.0.0.0/8" || r.Dst == "127.0.0.1") ||
					r.Type == "broadcast" && (r.Dst == "127.0.0.0" || r.Dst == "127.255.255.255") {
					continue
				}
				return errors.New("unexpected loopback route")
			}
			if r.Dev != s.TAP || r.Dst == s.GuestIP {
				return errors.New("unexpected TAP local route")
			}
			if r.Type == "local" {
				if r.Dst != tap.address.Addr().String() || r.Scope != "host" {
					return errors.New("unexpected local TAP address")
				}
				gateway++
			} else if !isBroadcast(tap.address, r.Dst) || r.Scope != "link" {
				return errors.New("unexpected TAP broadcast route")
			}
		case "", "main", "254":
			if (r.Type != "" && r.Type != "unicast") || r.Dev != s.TAP || r.Protocol != "kernel" ||
				r.Dst != tap.address.Masked().String() || r.Scope != "link" || r.PrefSrc != tap.address.Addr().String() {
				return errors.New("unexpected main route")
			}
			subnet++
		case "1047":
			if !installed || r.Type != "local" || r.Dst != "default" || r.Dev != "lo" || r.Scope != "host" {
				return errors.New("conflicting local delivery route")
			}
			delivery++
		default:
			return errors.New("unexpected IPv4 route table")
		}
	}
	if gateway != 1 || subnet != 1 || delivery > 1 || (delivery == 1) != installed {
		return errors.New("missing or duplicate slot routes")
	}
	return nil
}

// nft -s omits packet/byte counts. Compare every rule in order, accounting
// only for known display differences from the transaction generated by Rules.
// Unknown renderings are rejected rather than trusted as an initial baseline.
func matchesRules(expected, observed string) bool {
	format := strings.NewReplacer(
		"ether type arp arp htype", "arp htype",
		"arp ptype 0x0800", "arp ptype ip",
		"ip frag-off & 0xbfff != 0x0 ", "ip frag-off & 0xbfff != 0 ",
		"meta mark set 0x00000000 ", "meta mark set 0 ",
		"0x00004e47 ", "0x4e47 ",
	)
	canonical := func(text string, input bool) []string {
		var lines []string
		for line := range strings.Lines(text) {
			line = strings.Join(strings.Fields(line), " ")
			if line == "" || (input && (strings.HasPrefix(line, "#") || strings.HasPrefix(line, "create table "))) {
				continue
			}
			if strings.HasPrefix(line, "ip daddr { ") {
				body, suffix, ok := strings.Cut(strings.TrimPrefix(line, "ip daddr { "), " }")
				if ok {
					items := strings.Split(body, ", ")
					slices.Sort(items)
					line = "ip daddr { " + strings.Join(items, ", ") + " }" + suffix
				}
			}
			lines = append(lines, format.Replace(line))
		}
		return lines
	}
	return slices.Equal(canonical(expected, true), canonical(observed, false))
}

// Recover reconstructs a read-only verification plan for a previously
// committed slot after the original VMM, namespace and queue were repinned.
// Never use this for a new assignment or repair a mismatched ruleset.
func Recover(ctx context.Context, s Slot, run Runner) (*Plan, error) {
	rules, err := s.Rules()
	if err != nil {
		return nil, err
	}
	if run == nil {
		return nil, errors.New("missing namespace runner")
	}
	raw, err := run(ctx, "", "ip", "-j", "-d", "address", "show")
	if err != nil {
		return nil, err
	}
	tap, err := checkLinks(s, raw)
	if err != nil {
		return nil, err
	}
	p := &Plan{slot: s, rules: rules, tap: tap}
	if err = p.Verify(ctx, run); err != nil {
		return nil, err
	}
	return p, nil
}
