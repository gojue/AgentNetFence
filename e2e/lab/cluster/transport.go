// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const hostRoot = "/var/tmp/anf-v2-842d"

type endpoint struct {
	SSH         string `json:"ssh"`
	Boot        string `json:"boot"`
	Fingerprint string `json:"fingerprint"`
	KnownHosts  string `json:"known_hosts,omitempty"`
}

var (
	sshTarget = regexp.MustCompile(`^([A-Za-z0-9_][A-Za-z0-9_.-]*@)?[A-Za-z0-9_][A-Za-z0-9_.-]*$`)
	bootUUID  = regexp.MustCompile(`^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$`)
	imageSum  = regexp.MustCompile(`^[a-f0-9]{64}$`)
)

func (e endpoint) validate() error {
	if !sshTarget.MatchString(e.SSH) || !bootUUID.MatchString(e.Boot) || !imageSum.MatchString(e.Fingerprint) {
		return errors.New("invalid lab endpoint or missing identity pin")
	}
	if p := e.KnownHosts; p != "" && (!filepath.IsAbs(p) || strings.ContainsAny(p, "\n\r\t%$\"\\\x00")) {
		return errors.New("invalid pinned hosts path")
	}
	return nil
}

// Pin the boot on every connection as a clone can inherit the SSH host key.
// Never reuse an existing SSH control socket with a different trust policy.
func (e endpoint) command(ctx context.Context, port int, command string) *exec.Cmd {
	args := []string{"-T", "-oBatchMode=yes", "-oForwardAgent=no", "-oStrictHostKeyChecking=yes",
		"-oConnectTimeout=6", "-oServerAliveInterval=5", "-oServerAliveCountMax=3",
		"-oControlMaster=no", "-oControlPath=none", "-oExitOnForwardFailure=yes"}
	if e.KnownHosts != "" {
		args = append(args, "-oUserKnownHostsFile="+strconv.Quote(e.KnownHosts), "-oGlobalKnownHostsFile=none", "-oUpdateHostKeys=no")
	}
	if port != 0 {
		args = append(args, "-oStreamLocalBindUnlink=yes", "-R", hostRoot+"/relay/policy.sock:127.0.0.1:"+strconv.Itoa(port))
	} else {
		args = append(args, "-oClearAllForwardings=yes")
	}
	args = append(args, "--", e.SSH, `test "$(cat /proc/sys/kernel/random/boot_id)" = `+e.Boot+" && "+command)
	cmd := exec.CommandContext(ctx, "ssh", args...)
	cmd.WaitDelay = 2 * time.Second
	return cmd
}

// sshd can leave a Unix socket after the client has exited. Do not evict a
// live listener or remove a file belonging to another deployment.
const relayCheck = `cd ` + hostRoot + `/relay && python3 -B -c '
import os,socket,stat
d=os.stat(".")
if d.st_uid!=os.getuid() or d.st_mode & 0o077: raise SystemExit(1)
p="policy.sock"
if os.path.lexists(p):
    m=os.lstat(p)
    if not stat.S_ISSOCK(m.st_mode) or m.st_uid!=os.getuid(): raise SystemExit(1)
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(2)
        try: s.connect(p)
        except ConnectionRefusedError:
            if not os.path.samestat(m,os.lstat(p)): raise SystemExit(1)
            os.unlink(p)
        else: raise SystemExit(1)
'`

type worker struct {
	mu   sync.Mutex
	node string
	cmd  *exec.Cmd
	in   io.WriteCloser
	out  *bufio.Reader
}

func connect(ctx context.Context, cfg endpoint, node string, policyPort int) (*worker, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	if (node != "node-a" && node != "node-b") || policyPort < 1 || policyPort > 65535 {
		return nil, errors.New("invalid worker or policy port")
	}
	check, cancel := context.WithTimeout(ctx, 13*time.Second)
	defer cancel()
	if err := cfg.command(check, 0, relayCheck).Run(); err != nil {
		return nil, fmt.Errorf("%s boot or relay preflight: %w", node, err)
	}
	cmd := cfg.command(ctx, policyPort, "sudo -n /bin/bash -ec 'cd "+hostRoot+"/node; exec python3 -Bu lab/cluster/worker_v2.py "+node+"'")
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		in.Close()
		return nil, err
	}
	if err = cmd.Start(); err != nil {
		in.Close()
		out.Close()
		return nil, err
	}
	return &worker{node: node, cmd: cmd, in: in, out: bufio.NewReaderSize(out, 1<<20)}, nil
}

// Keep response lines ordered. If an in-flight command times out, terminate
// the whole session: a late response must never acknowledge another request.
func (w *worker) call(ctx context.Context, request map[string]any) (map[string]any, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.cmd == nil {
		return nil, errors.New("closed worker")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	cmd, ok := request["op"].(string)
	payload, err := json.Marshal(request)
	if !ok || cmd == "" || err != nil || len(payload) >= 65536 {
		return nil, errors.New("invalid worker command")
	}
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	done := make(chan error, 1)
	var result map[string]any
	go func() {
		if _, err := w.in.Write(append(payload, '\n')); err != nil {
			done <- err
			return
		}
		row, err := w.out.ReadSlice('\n')
		if err == nil {
			err = json.Unmarshal(row, &result)
		}
		done <- err
	}()
	select {
	case <-ctx.Done():
		w.abort()
		<-done
		return nil, ctx.Err()
	case err = <-done:
		if err != nil {
			w.abort()
			return nil, fmt.Errorf("%s: invalid or interrupted worker response: %w", w.node, err)
		}
		if result["ok"] != true {
			// The worker exception can contain TLS material or a guest body.
			kind, _ := result["error"].(string)
			name, _, _ := strings.Cut(kind, ":")
			switch name {
			case "PermissionError", "RuntimeError", "ConnectionRefusedError", "TimeoutError", "ValueError", "FileNotFoundError", "FileExistsError", "SSLCertVerificationError":
			default:
				name = "worker failure"
			}
			return nil, fmt.Errorf("%s: %s", w.node, name)
		}
		return result, nil
	}
}

func (w *worker) abort() {
	w.in.Close()
	_ = w.cmd.Process.Kill()
	_ = w.cmd.Wait()
	w.cmd = nil
}

// Require both an acknowledgment after ExitStack cleanup and a clean SSH
// exit. Neither a broken channel nor an old command receipt proves teardown.
func (w *worker) close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.cmd == nil {
		return nil
	}
	cmd := w.cmd
	timer := time.AfterFunc(18*time.Second, func() { _ = cmd.Process.Kill() })
	defer timer.Stop()
	_, sendErr := io.WriteString(w.in, "{\"op\":\"quit\"}\n")
	closeErr := w.in.Close()
	row, readErr := w.out.ReadSlice('\n')
	waitErr := cmd.Wait()
	w.cmd = nil
	var ack struct{ OK, Closed bool }
	if sendErr != nil || closeErr != nil || readErr != nil || waitErr != nil ||
		json.Unmarshal(row, &ack) != nil || !ack.OK || !ack.Closed {
		return fmt.Errorf("%s: worker cleanup unconfirmed", w.node)
	}
	return nil
}

func archivePair(images map[string]string) ([]string, error) {
	if len(images) == 2 {
		for _, pair := range [][]string{{"vm.state", "vm.mem"}, {"data.img", "initrd.cpio"}} {
			if imageSum.MatchString(images[pair[0]]) && imageSum.MatchString(images[pair[1]]) {
				return pair, nil
			}
		}
	}
	return nil, errors.New("invalid snapshot file set or digest")
}

// Both sides receive only fixed names and lower-case hex. The stream is two
// length-delimited files, never a caller-controlled archive or a local copy.
const digestScript = `import hashlib
def check_digest(stream,expected):
    digest=hashlib.sha256()
    for data in iter(lambda:stream.read(1024*1024),b""): digest.update(data)
    return digest.hexdigest()==expected
`

const sendImages = digestScript + `import os,sys,gzip,stat,shutil
with gzip.GzipFile(fileobj=sys.stdout.buffer, mode="wb", compresslevel=1) as target:
    for name,digest in zip(sys.argv[1::2],sys.argv[2::2]):
        fd=os.open("archive/"+name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,"rb") as source:
            info=os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or not 0<info.st_size<=536870912 or not check_digest(source,digest): raise SystemExit(1)
            source.seek(0)
            target.write(info.st_size.to_bytes(8,"big"))
            shutil.copyfileobj(source,target,1024*1024)
`

// The worker exclusively created this directory before the transfer and
// owns its cleanup. Pin it even if the worker exits mid-stream. Only start()
// can consume files, after a second verification of the full manifest.
const receiveImages = digestScript + `import os,sys,gzip,contextlib,pathlib
os.umask(0o077)
fd=os.open("archive",os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
info=os.fstat(fd)
if info.st_uid!=os.geteuid() or info.st_mode & 0o077 or os.listdir(fd): raise SystemExit(1)
os.fchdir(fd)
os.close(fd)
with contextlib.ExitStack() as cleanup:
    with gzip.GzipFile(fileobj=sys.stdin.buffer, mode="rb") as source:
        for name,digest in zip(sys.argv[1::2],sys.argv[2::2]):
            size=source.read(8)
            n=int.from_bytes(size,"big")
            if len(size)!=8 or not 0<n<=536870912: raise SystemExit(1)
            with open(name,"x+b") as target:
                cleanup.callback(pathlib.Path(name).unlink,missing_ok=True)
                while n:
                    block=source.read(min(n,1024*1024))
                    if not block: raise SystemExit(1)
                    target.write(block)
                    n-=len(block)
                target.flush()
                os.fsync(target.fileno())
                target.seek(0)
                if not check_digest(target,digest): raise SystemExit(1)
        if source.read(1): raise SystemExit(1)
    cleanup.pop_all()
`

func transfer(ctx context.Context, from, to endpoint, images map[string]string) error {
	pair, err := archivePair(images)
	if err != nil {
		return err
	}
	if from.validate() != nil || to.validate() != nil || from.Boot == to.Boot || from.SSH == to.SSH || from.Fingerprint == to.Fingerprint {
		return errors.New("expected distinct pinned hosts")
	}
	ctx, cancel := context.WithTimeout(ctx, 150*time.Second)
	defer cancel()
	script := func(code string) string {
		return "sudo -n python3 -IB -c 'import os;os.chdir(\"" + hostRoot + "/node\")\n" + code + "' " + pair[0] + " " + images[pair[0]] + " " + pair[1] + " " + images[pair[1]]
	}
	source := from.command(ctx, 0, script(sendImages))
	dest := to.command(ctx, 0, script(receiveImages))
	reader, writer, err := os.Pipe()
	if err != nil {
		return err
	}
	source.Stdout = writer
	dest.Stdin = reader
	if err = dest.Start(); err != nil {
		reader.Close()
		writer.Close()
		return err
	}
	reader.Close()
	err = source.Run()
	writer.Close()
	if err != nil {
		cancel()
	}
	targetErr := dest.Wait()
	if err != nil {
		return fmt.Errorf("snapshot source stream: %w", err)
	}
	if targetErr != nil {
		return fmt.Errorf("snapshot destination verification: %w", targetErr)
	}
	return nil
}
