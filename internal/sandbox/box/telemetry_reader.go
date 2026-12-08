// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package box

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
)

const (
	maxTelemetryLineBytes = 64 << 10
	maxTelemetryFileBytes = 16 << 20
)

// telemetryCursor reads complete OTLP-JSON lines from one held sink inode.
// Its caller owns the private, no-follow file open and the copy-and-truncate
// operation when AtCap is set. A cursor must not be reused for another inode.
type telemetryCursor struct {
	offset     int64
	pending    []byte
	discarding bool
}

type telemetryRead struct {
	Records       int
	Malformed     int
	Overlong      int
	AtCap         bool
	CapIncomplete bool
}

// resetAfterTruncate must be called by the owner immediately after it
// truncates the held sink. Box may refill the file to or beyond the old
// offset before another poll, so size comparison alone cannot spot it.
func (c *telemetryCursor) resetAfterTruncate() {
	c.offset, c.pending, c.discarding = 0, nil, false
}

// readNew reads at most 16 MiB from the current cursor in one poll. A
// complete decision crossing that boundary is delivered in the next poll.
// CapIncomplete means the owner must not truncate: unread bytes or a
// partial line could still contain a valid decision. The event's time is
// left to the OTLP consumer.
func (c *telemetryCursor) readNew(file *os.File, consume func(json.RawMessage) error) (telemetryRead, error) {
	var result telemetryRead
	if file == nil || consume == nil {
		return result, errors.New("box telemetry: a file and consumer are required")
	}
	info, err := file.Stat()
	if err != nil {
		return result, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return result, errors.New("box telemetry: sink must be a private regular file")
	}
	if info.Size() < c.offset {
		c.resetAfterTruncate()
	}
	end := c.offset + min(info.Size()-c.offset, int64(maxTelemetryFileBytes))
	result.AtCap = info.Size() >= maxTelemetryFileBytes
	if c.offset >= end {
		result.CapIncomplete = result.AtCap && (c.offset < info.Size() || len(c.pending) != 0 || c.discarding)
		return result, nil
	}
	reader := io.NewSectionReader(file, c.offset, end-c.offset)
	var chunk [32 << 10]byte
	for {
		n, readErr := reader.Read(chunk[:])
		for _, b := range chunk[:n] {
			c.offset++
			if b == '\n' {
				if !c.discarding {
					if len(c.pending)+1 > maxTelemetryLineBytes {
						result.Overlong++
					} else if validOTLPLine(c.pending) {
						if err := consume(bytes.Clone(c.pending)); err != nil {
							c.offset -= int64(len(c.pending) + 1)
							c.pending = c.pending[:0]
							return result, err
						}
						result.Records++
					} else {
						result.Malformed++
					}
				}
				c.pending, c.discarding = c.pending[:0], false
				continue
			}
			if c.discarding {
				continue
			}
			if len(c.pending) == maxTelemetryLineBytes {
				c.pending, c.discarding = c.pending[:0], true
				result.Overlong++
				continue
			}
			c.pending = append(c.pending, b)
		}
		if readErr == io.EOF {
			result.CapIncomplete = result.AtCap && (c.offset < info.Size() || len(c.pending) != 0 || c.discarding)
			return result, nil
		}
		if readErr != nil {
			return result, readErr
		}
	}
}

func validOTLPLine(line []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(line))
	open, err := dec.Token()
	if err != nil || open != json.Delim('{') {
		return false
	}
	seen := map[string]bool{}
	gotLogs := false
	for dec.More() {
		keyToken, err := dec.Token()
		if err != nil {
			return false
		}
		key, ok := keyToken.(string)
		if !ok || seen[key] {
			return false
		}
		seen[key] = true
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return false
		}
		if key == "resourceLogs" {
			var logs []json.RawMessage
			if len(value) == 0 || value[0] != '[' || json.Unmarshal(value, &logs) != nil {
				return false
			}
			for _, log := range logs {
				if len(log) == 0 || log[0] != '{' {
					return false
				}
			}
			gotLogs = true
		}
	}
	closeToken, err := dec.Token()
	if err != nil || closeToken != json.Delim('}') || !gotLogs {
		return false
	}
	var trailing any
	return errors.Is(dec.Decode(&trailing), io.EOF)
}
