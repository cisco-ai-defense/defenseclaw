// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package shirudo

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strconv"
)

// Operation names the shield's decoder writes (decoders/events.lua).
var opNames = map[string]Op{
	"open_write": OpOpenWrite, "open_read": OpOpenRead, "truncate": OpTruncate, "rename": OpRename,
	"unlink": OpUnlink, "create": OpCreate, "link": OpLink, "symlink": OpSymlink,
}

// Event is one shield record: a process, a rule and an operation, with how
// often it matched since the last export drained the map (Count).
type Event struct {
	Count    uint64
	TGID     uint32
	PID      uint32
	UID      uint32
	Rule     uint16
	Op       Op
	Enforced bool
	FirstNS  uint64 // CLOCK_MONOTONIC of the first match
	LastNS   uint64
	Comm     string
	Target   string // the file name, cut at 63 bytes
}

// Snapshot is one export line of the shield's dc_events map.
type Snapshot struct {
	TimeUnixNano uint64
	// Truncated: Shirudo cut the decoded body, so Events holds fewer than
	// the Entries the map had.
	Truncated bool
	Entries   int
	// Dropped counts the matches that found no room in the map, from its
	// drop record; DropRecord says the snapshot had one (a shield build
	// without it, or a truncated snapshot, may not).
	Dropped    uint64
	DropRecord bool
	Events     []Event
}

// Lost is how many records this snapshot cannot report: the matches that
// found no room, and the entries a truncated body left out (the drop
// record, when it was left out, is one of them).
func (s Snapshot) Lost() int64 {
	lost := addCount(0, s.Dropped)
	if s.Truncated {
		missing := int64(s.Entries - len(s.Events))
		if s.DropRecord {
			missing--
		}
		lost = addCount(lost, uint64(max(missing, 1)))
	}
	return lost
}

// LossKnown reports whether Lost is exact: the snapshot carried its drop
// record, or the map was empty, and the count fits.
func (s Snapshot) LossKnown() bool {
	return (s.DropRecord || s.Entries == 0) && s.Lost() < math.MaxInt64
}

// addCount adds n to total, saturating at math.MaxInt64: a saturated count
// is no longer exact, and its readers say so.
func addCount(total int64, n uint64) int64 {
	if total < 0 || n > uint64(math.MaxInt64-total) {
		return math.MaxInt64
	}
	return total + int64(n)
}

// wireSnapshot is the decoder's JSON value. 64-bit counters arrive as
// decimal strings (Lua numbers cannot hold them exactly).
type wireSnapshot struct {
	Schema       int         `json:"schema"`
	Upatch       string      `json:"upatch"`
	Map          string      `json:"map"`
	TimeUnixNano string      `json:"time_unix_nano"`
	Truncated    bool        `json:"truncated"`
	Entries      int         `json:"entries"`
	Dropped      *string     `json:"dropped"`
	Events       []wireEvent `json:"events"`
}

type wireEvent struct {
	Count    string `json:"count"`
	TGID     uint32 `json:"tgid"`
	PID      uint32 `json:"pid"`
	UID      uint32 `json:"uid"`
	Rule     uint16 `json:"rule"`
	Op       string `json:"op"`
	Enforced bool   `json:"enforced"`
	FirstNS  string `json:"first_ns"`
	LastNS   string `json:"last_ns"`
	Comm     string `json:"comm"`
	Target   string `json:"target"`
}

// ParseExportLine reads one JSON line of the Shirudo map export. ours is
// false, with no error, for a line of another upatch or map (the export
// file holds every decoded map of the host).
func ParseExportLine(line []byte) (snap Snapshot, ours bool, err error) {
	var w wireSnapshot
	if err := json.Unmarshal(line, &w); err != nil {
		return Snapshot{}, false, fmt.Errorf("shirudo: export line: %w", err)
	}
	if w.Upatch != ShieldName || w.Map != EventsMap {
		return Snapshot{}, false, nil
	}
	if w.Schema != 1 {
		return Snapshot{}, true, fmt.Errorf("shirudo: %s/%s export schema %d; this build reads schema 1", w.Upatch, w.Map, w.Schema)
	}
	snap = Snapshot{Truncated: w.Truncated, Entries: w.Entries}
	if snap.TimeUnixNano, err = decimal(w.TimeUnixNano, "time_unix_nano"); err != nil {
		return Snapshot{}, true, err
	}
	if w.Dropped != nil {
		snap.DropRecord = true
		if snap.Dropped, err = decimal(*w.Dropped, "dropped"); err != nil {
			return Snapshot{}, true, err
		}
	}
	for _, e := range w.Events {
		op, ok := opNames[e.Op]
		if !ok {
			return Snapshot{}, true, fmt.Errorf("shirudo: export event operation %q is not one this build knows", e.Op)
		}
		ev := Event{TGID: e.TGID, PID: e.PID, UID: e.UID, Rule: e.Rule, Op: op, Enforced: e.Enforced, Comm: e.Comm, Target: e.Target}
		if ev.Count, err = decimal(e.Count, "count"); err != nil {
			return Snapshot{}, true, err
		}
		if ev.FirstNS, err = decimal(e.FirstNS, "first_ns"); err != nil {
			return Snapshot{}, true, err
		}
		if ev.LastNS, err = decimal(e.LastNS, "last_ns"); err != nil {
			return Snapshot{}, true, err
		}
		snap.Events = append(snap.Events, ev)
	}
	return snap, true, nil
}

func decimal(s, field string) (uint64, error) {
	if s == "" {
		return 0, nil
	}
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("shirudo: export field %s %q is not a decimal integer", field, s)
	}
	return v, nil
}

// exportTail bounds how much of the export file ExportHasShield reads: a
// few export runs of every map on the host.
const exportTail = 8 << 20

// ExportHasShield reports whether the end of the map export file at path
// holds a snapshot of the shield's map. A file of other maps only, or an
// empty one, does not: the shield's records reach no file DefenseClaw reads
// (its map is not exported there), or Shirudo has not exported it yet.
func ExportHasShield(path string, trusted func(string) bool) (bool, error) {
	if err := checkExport(path, trusted); err != nil {
		return false, err
	}
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return false, err
	}
	start := max(info.Size()-exportTail, 0)
	reader := bufio.NewReaderSize(io.NewSectionReader(f, start, info.Size()-start), 64<<10)
	if start > 0 {
		if _, err := readLine(reader); err != nil {
			return false, nil
		}
	}
	for {
		line, err := readLine(reader)
		if errors.Is(err, io.EOF) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		if line = bytes.TrimSpace(line); len(line) == 0 || len(line) > maxLine {
			continue
		}
		if _, ours, perr := ParseExportLine(line); ours && perr == nil {
			return true, nil
		}
	}
}

// maxLine bounds one export line. The shield's map holds at most 4096
// records of about 300 JSON bytes; Shirudo caps a decoded body at 1 MiB by
// default.
const maxLine = 4 << 20

// ErrExportUntrusted is returned when the export file or a folder above it
// could be changed by an account other than root.
var ErrExportUntrusted = errors.New("shirudo: the map export file is not root-owned or is writable by others")

// ExportReader follows the JSON-lines file of the Shirudo map export
// (map_export.json_path in the signed config). Shirudo appends one line per
// map per export run and drains the map, so every record is read once. The
// reader keeps its offset; a file that shrank or was replaced is read from
// the start, and Resets counts it: the records written between the last
// read and the change may be gone.
type ExportReader struct {
	Path string
	// Trusted checks the file before each read (root-owned, not writable
	// by group or others, along the whole path).
	Trusted func(path string) bool
	// SkipExisting starts the first read at the end of the file's last
	// complete line, so the reader returns only lines written after it was
	// made. The helper makes a new reader for every source it serves (each
	// start, each gateway stream) while the file keeps what earlier sources
	// already reported: read again, its drop records would add their loss
	// to the gateway's total once more per source, and its events would
	// replay. A file that does not exist yet, or that later shrinks or is
	// replaced, is still read from its start.
	SkipExisting bool

	offset    int64
	inode     uint64
	opened    bool
	baselined bool
	resets    int
	// The last complete line read is framed by where it starts, its first
	// headSize bytes and the last tailSize bytes before offset: a file
	// truncated and written again past offset between two reads no longer
	// has them there. Shirudo writes a line's keys in no fixed order, but a
	// snapshot has one array (events) and its scalar keys, time_unix_nano
	// among them, sit before or after it, so the head or the tail holds the
	// export time in any key order.
	lineStart int64
	head      [headSize]byte
	headLen   int
	tail      [tailSize]byte
	tailLen   int
}

// headSize and tailSize bound the frame of the last line; each is far
// wider than a snapshot's scalar keys (about 200 bytes).
const (
	headSize = 1024
	tailSize = 1024
)

// sameTail reports whether f still holds the frame of the last line read:
// its head where it started and the bytes read last before the offset.
func (r *ExportReader) sameTail(f *os.File) bool {
	same := func(want []byte, at int64) bool {
		if len(want) == 0 {
			return true
		}
		var got [max(headSize, tailSize)]byte
		n, err := f.ReadAt(got[:len(want)], at)
		return n == len(want) && (err == nil || errors.Is(err, io.EOF)) && bytes.Equal(got[:n], want)
	}
	return same(r.head[:r.headLen], r.lineStart) && same(r.tail[:r.tailLen], r.offset-int64(r.tailLen))
}

// keepHead frames line, read from start, as the last line.
func (r *ExportReader) keepHead(line []byte, start int64) {
	r.lineStart, r.headLen = start, copy(r.head[:], line)
}

// keepTail keeps the last tailSize bytes of what was read, line the newest.
func (r *ExportReader) keepTail(line []byte) {
	if len(line) >= tailSize {
		r.tailLen = copy(r.tail[:], line[len(line)-tailSize:])
		return
	}
	keep := min(r.tailLen, tailSize-len(line))
	copy(r.tail[:], r.tail[r.tailLen-keep:r.tailLen])
	r.tailLen = keep + copy(r.tail[keep:], line)
}

// Resets is how often a file the reader had read shrank or was replaced.
func (r *ExportReader) Resets() int { return r.resets }

// checkExport is the trust check of the export file. Its folders are
// checked first, up to the deepest one that exists: below an untrusted
// folder the file is untrusted whether or not it exists, so the answer
// says nothing about a path someone else controls. Below trusted folders
// an absent file is os.ErrNotExist (the trust check of a missing path fails
// too, and would hide that).
func checkExport(path string, trusted func(string) bool) error {
	if trusted == nil {
		return ErrExportUntrusted
	}
	dir := filepath.Dir(path)
	for {
		_, err := os.Lstat(dir)
		if err == nil {
			break
		}
		parent := filepath.Dir(dir)
		if !errors.Is(err, os.ErrNotExist) || parent == dir {
			return ErrExportUntrusted
		}
		dir = parent
	}
	if !trusted(dir) {
		return ErrExportUntrusted
	}
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return err
	}
	if !trusted(path) {
		return ErrExportUntrusted
	}
	return nil
}

// Read returns the shield's snapshots appended since the last call, and the
// number of lines it could not parse (counted, never fatal: one bad line
// must not hide the next).
func (r *ExportReader) Read() (snaps []Snapshot, bad int, err error) {
	if !filepath.IsAbs(r.Path) {
		return nil, 0, fmt.Errorf("shirudo: map export path %q is not absolute", r.Path)
	}
	if err := checkExport(r.Path, r.Trusted); err != nil {
		// An absent file has nothing to skip: all it will hold is new.
		r.baselined = r.baselined || errors.Is(err, os.ErrNotExist)
		return nil, 0, err
	}
	f, err := os.Open(r.Path)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, 0, err
	}
	if r.SkipExisting && !r.baselined {
		if err := r.skipExisting(f, info); err != nil {
			return nil, 0, err
		}
	}
	r.baselined = true
	if inode := fileID(info); inode != r.inode || info.Size() < r.offset || !r.sameTail(f) {
		if r.opened {
			r.resets++
		}
		r.inode, r.offset, r.tailLen, r.headLen, r.lineStart = inode, 0, 0, 0, 0
	}
	r.opened = true
	if _, err := f.Seek(r.offset, io.SeekStart); err != nil {
		return nil, 0, err
	}
	reader := bufio.NewReaderSize(f, 64<<10)
	for {
		line, err := readLine(reader)
		if errors.Is(err, io.EOF) {
			// A line without its newline is still being written: read it
			// next time.
			return snaps, bad, nil
		}
		if err != nil {
			return snaps, bad, err
		}
		r.keepHead(line, r.offset)
		r.offset += int64(len(line))
		r.keepTail(line)
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		if len(line) > maxLine {
			bad++
			continue
		}
		snap, ours, perr := ParseExportLine(line)
		switch {
		case perr != nil:
			bad++
		case ours:
			snaps = append(snaps, snap)
		}
	}
}

// skipExisting moves the reader past the last complete line of f and frames
// that line, as if it had read the file up to there. A line still being
// written is left for the next read.
func (r *ExportReader) skipExisting(f *os.File, info os.FileInfo) error {
	size := info.Size()
	start := max(size-exportTail, 0)
	window := make([]byte, size-start)
	if n, err := f.ReadAt(window, start); n != len(window) {
		return fmt.Errorf("shirudo: map export: read the end of %s: %w", r.Path, err)
	}
	r.inode, r.offset, r.tailLen, r.headLen, r.lineStart = fileID(info), start, 0, 0, 0
	end := bytes.LastIndexByte(window, '\n') + 1
	switch {
	case end > 0:
	case start == 0:
		return nil // no complete line yet
	default:
		// No newline in a window wider than any export line: skip it all;
		// the rest of that line, when it ends, is a bad line.
		r.offset = size
		return nil
	}
	r.offset = start + int64(end)
	r.tailLen = copy(r.tail[:], window[max(end-tailSize, 0):end])
	// The line starts after the newline before it; one that starts before
	// the window is framed by its tail alone.
	if lineStart := bytes.LastIndexByte(window[:end-1], '\n') + 1; lineStart > 0 || start == 0 {
		r.keepHead(window[lineStart:end], start+int64(lineStart))
	}
	return nil
}

// readLine returns one line with its newline, or io.EOF when no complete
// line is left. A line longer than maxLine is returned whole (the caller
// counts it bad) so the offset moves past it.
func readLine(r *bufio.Reader) ([]byte, error) {
	var line []byte
	for {
		chunk, err := r.ReadSlice('\n')
		line = append(line, chunk...)
		switch {
		case err == nil:
			return line, nil
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		default:
			return nil, err
		}
	}
}
