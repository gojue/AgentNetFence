// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

// Package logging defines the JSON events consumed by AgentNetFence operators and
// the isolated lab. CLI results and origin receipts use separate channels.
package logging

import (
	"io"
	"time"

	"github.com/rs/zerolog"
)

// Configure the process-wide zerolog field names once, before starting workers.
// The lab correlates the original msg, level and subsecond time fields.
func init() {
	zerolog.MessageFieldName = "msg"
	zerolog.TimeFieldFormat = time.RFC3339Nano
	zerolog.LevelInfoValue = "INFO"
	zerolog.LevelWarnValue = "WARN"
	zerolog.LevelErrorValue = "ERROR"
	zerolog.LevelFatalValue = "FATAL"
}

// Logger keeps the event schema shared by the CLI and per-slot workers.
type Logger struct{ zerolog.Logger }

// New writes one complete JSON event at a time, including a timestamp.
func New(out io.Writer) Logger {
	return Logger{zerolog.New(zerolog.SyncWriter(out)).With().Timestamp().Logger()}
}

// SnapshotActive acknowledges an installed snapshot only after Apply succeeds.
func (l Logger) SnapshotActive(generation uint64, bindings int) {
	l.Info().Uint64("generation", generation).Int("bindings", bindings).Msg("snapshot active")
}

// Decision identifies the worker's installed generation. Avoid recording
// request-controlled headers, URLs, credentials or payloads.
func (l Logger) Decision(vm, run string, installed uint64, event string, port uint16) {
	e := l.Info()
	Traffic{Event: event}.annotate(e, "")
	e.Str("vm", vm).Str("run", run).Uint64("installed", installed).
		Str("event", event).Uint16("port", port).Msg("decision")
}

// RunExpired reports a binding that was drained at its configured deadline.
func (l Logger) RunExpired(vm, run string) {
	l.Warn().Str("vm", vm).Str("run", run).Str("action", "revoke").
		Str("reason_code", "POLICY_EXPIRED").Str("stage", "lease").Msg("run expired")
}
