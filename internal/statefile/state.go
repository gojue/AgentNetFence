// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

// Package statefile stores crash-safe JSON in a trusted local state directory.
// The separate lock inode remains stable when a new checkpoint is renamed.
package statefile

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"github.com/gojue/agentnetfence/internal/strictjson"
)

// File is a single-writer handle for a pre-provisioned checkpoint.
type File struct {
	path string
	lock *os.File
}

func directory(path string) error {
	info, err := os.Lstat(filepath.Dir(path))
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode().Perm()&0022 != 0 || filepath.Clean(path) != path {
		return errors.New("state requires a trusted, non-writable-by-others directory")
	}
	return nil
}

func checked(path string, flags int) (*os.File, error) {
	file, err := os.OpenFile(path, flags|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Sys().(*syscall.Stat_t).Nlink != 1 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		file.Close()
		return nil, errors.New("expected an owner-only regular state file (0600)")
	}
	return file, nil
}

// Init creates a new checkpoint without replacing previous state. Only a
// trusted provisioning step may initialize a missing checkpoint.
func Init(path string, value any) error {
	if err := directory(path); err != nil {
		return err
	}
	if _, err := os.Lstat(path + ".lock"); !errors.Is(err, os.ErrNotExist) {
		return errors.New("cannot reinitialize a previously locked checkpoint")
	}
	return persist(path, value, true)
}

// Open rejects concurrent writers and missing or unsafe files.
func Open(path string) (*File, error) {
	if err := directory(path); err != nil {
		return nil, err
	}
	f, err := checked(path, os.O_RDONLY)
	if err != nil {
		return nil, err
	}
	f.Close()
	lock, err := checked(path+".lock", os.O_CREATE|os.O_RDWR)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		lock.Close()
		return nil, errors.New("checkpoint already locked or locking unavailable")
	}
	return &File{path, lock}, nil
}

// Close releases the writer lock.
func (f *File) Close() error {
	if f.lock == nil {
		return os.ErrClosed
	}
	err := f.lock.Close()
	f.lock = nil
	return err
}

// Read reads the last atomically published JSON value.
func (f *File) Read(out any) error {
	if f.lock == nil {
		return os.ErrClosed
	}
	return Inspect(f.path, out)
}

// Inspect reads one consistent checkpoint without participating in the writer lock.
func Inspect(path string, out any) error {
	data, err := ReadBytes(path)
	if err != nil {
		return err
	}
	return strictjson.Decode(data, out)
}

// ReadBytes reads a bounded owner-only file using the checkpoint admission
// rules. A caller may verify a pinned digest over these exact bytes before
// strict JSON decoding, without opening a second, possibly replaced file.
func ReadBytes(path string) ([]byte, error) {
	if err := directory(path); err != nil {
		return nil, err
	}
	fd, err := checked(path, os.O_RDONLY)
	if err != nil {
		return nil, err
	}
	defer fd.Close()
	return strictjson.Read(fd)
}

// Write publishes and syncs a complete checkpoint under the writer lock.
func (f *File) Write(value any) error {
	if f.lock == nil {
		return os.ErrClosed
	}
	return persist(f.path, value, false)
}

func persist(path string, value any, initial bool) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	var check json.RawMessage
	if len(data) > 8<<20 || strictjson.Decode(data, &check) != nil {
		return errors.New("invalid or oversized checkpoint")
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	tmp, err := os.CreateTemp(dir.Name(), ".anf-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	n, err := tmp.Write(data)
	if err == nil && n != len(data) {
		err = io.ErrShortWrite
	}
	if err == nil {
		err = tmp.Sync()
	}
	if e := tmp.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	if initial {
		err = os.Link(tmp.Name(), path)
	} else {
		err = os.Rename(tmp.Name(), path)
	}
	if err != nil {
		return err
	}
	return dir.Sync()
}
