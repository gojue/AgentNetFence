// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestWorkerCloseRequiresCleanupReceipt(t *testing.T) {
	for _, tc := range []struct {
		response string
		exit     string
		ok       bool
	}{
		{`{"ok":true,"closed":true}`, "0", true},
		{`{"ok":true,"closed":true}`, "1", false},
		{`{"ok":true}`, "0", false},
		{`{"ok":false}`, "0", false},
		{"", "0", false},
	} {
		cmd := exec.CommandContext(t.Context(), "python3", "-IB", "-c", `
import json,sys
if json.loads(sys.stdin.readline()) != {"op":"quit"}: raise SystemExit(2)
if sys.argv[1]: print(sys.argv[1])
raise SystemExit(int(sys.argv[2]))
`, tc.response, tc.exit)
		in, err := cmd.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		out, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		w := &worker{node: "node-a", cmd: cmd, in: in, out: bufio.NewReader(out)}
		if err := w.close(); (err == nil) != tc.ok {
			t.Fatalf("cleanup response %q, exit %s: %v", tc.response, tc.exit, err)
		}
	}
}

func TestTransportPins(t *testing.T) {
	e := endpoint{SSH: "lab@node-a", Boot: "a3827e17-ca37-408e-b604-111e676fc63c", Fingerprint: strings.Repeat("1", 64), KnownHosts: "/lab dir/pins"}
	if err := e.validate(); err != nil {
		t.Fatal(err)
	}
	cmd := e.command(t.Context(), 18444, "true")
	for _, required := range []string{"-oBatchMode=yes", "-oStrictHostKeyChecking=yes", "-oControlPath=none",
		"-oForwardAgent=no", "-oExitOnForwardFailure=yes", hostRoot + "/relay/policy.sock:127.0.0.1:18444",
		`-oUserKnownHostsFile="/lab dir/pins"`, e.SSH} {
		if !slices.Contains(cmd.Args, required) {
			t.Fatal("missing transport constraint", required)
		}
	}
	if !strings.Contains(cmd.Args[len(cmd.Args)-1], e.Boot) {
		t.Fatal("boot not checked in session")
	}
	for _, mutate := range []func(*endpoint){
		func(p *endpoint) { p.SSH = "-oProxyCommand=invalid" },
		func(p *endpoint) { p.SSH = "lab@x;echo" },
		func(p *endpoint) { p.Boot += ";echo" },
		func(p *endpoint) { p.KnownHosts = "relative" },
		func(p *endpoint) { p.KnownHosts = "/a\n/b" },
		func(p *endpoint) { p.Fingerprint = "bad" },
	} {
		bad := e
		mutate(&bad)
		if bad.validate() == nil {
			t.Fatal("accepted invalid endpoint")
		}
	}
}

func TestSnapshotPair(t *testing.T) {
	sum := strings.Repeat("a", 64)
	for _, invalid := range []map[string]string{
		nil, {"vm.mem": sum}, {"vm.state": sum, "../vm.mem": sum}, {"vm.state": sum, "vm.mem": "bad"},
		{"vm.state": sum, "vm.mem": sum, "extra": sum}, {"data.img": sum, "vm.state": sum},
	} {
		if _, err := archivePair(invalid); err == nil {
			t.Fatal("accepted unexpected archive")
		}
	}
}

// Exercise both real frame codecs offline, without SSH, KVM or privilege.
func TestSnapshotTransport(t *testing.T) {
	for _, names := range [][]string{{"vm.mem", "vm.state"}, {"data.img", "initrd.cpio"}} {
		src, dst := t.TempDir(), t.TempDir()
		if err := os.Mkdir(filepath.Join(src, "archive"), 0700); err != nil {
			t.Fatal(err)
		}
		sums := map[string]string{}
		for i, name := range names {
			content := bytes.Repeat([]byte(name), 100+i)
			if err := os.WriteFile(filepath.Join(src, "archive", name), content, 0600); err != nil {
				t.Fatal(err)
			}
			sums[name] = fmt.Sprintf("%x", sha256.Sum256(content))
		}
		pair, err := archivePair(sums)
		if err != nil {
			t.Fatal(err)
		}
		args := []string{pair[0], sums[pair[0]], pair[1], sums[pair[1]]}
		run := func(dir, code string, input []byte) ([]byte, error) {
			cmd := exec.CommandContext(t.Context(), "python3", append([]string{"-IB", "-c", code}, args...)...)
			cmd.Dir = dir
			cmd.Stdin = bytes.NewReader(input)
			return cmd.Output()
		}
		stream, err := run(src, sendImages, nil)
		if err != nil || len(stream) < 10 {
			t.Fatal("cannot encode", err)
		}
		if _, err = run(dst, receiveImages, stream); err == nil {
			t.Fatal("accepted transfer without prior worker ownership")
		}
		if err := os.Mkdir(filepath.Join(dst, "archive"), 0700); err != nil {
			t.Fatal(err)
		}
		if _, err = run(dst, receiveImages, stream[:len(stream)-5]); err == nil {
			t.Fatal("truncated input accepted")
		}
		if entries, err := os.ReadDir(filepath.Join(dst, "archive")); err != nil || len(entries) != 0 {
			t.Fatal("failed transfer left partial images", err)
		}
		digest := args[1]
		args[1] = strings.Repeat("0", 64)
		if _, err = run(src, sendImages, nil); err == nil {
			t.Fatal("unverified source")
		}
		if _, err = run(dst, receiveImages, stream); err == nil {
			t.Fatal("unverified destination")
		}
		args[1] = digest
		if _, err = run(dst, receiveImages, stream); err != nil {
			t.Fatal("cannot decode", err)
		}
		if _, err = run(dst, receiveImages, stream); err == nil {
			t.Fatal("existing archive overwritten")
		}
		for _, name := range names {
			v, err := os.ReadFile(filepath.Join(dst, "archive", name))
			if err != nil || fmt.Sprintf("%x", sha256.Sum256(v)) != sums[name] {
				t.Fatal("archive mismatch", err)
			}
		}
	}
}
