// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package brokeredhomes

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// ReadBrokeredHomes is the sensor helper's half of a brokered read
// (brokered_homes.go): the allowlisted paths of each of homes, which come from
// the helper's own root-owned configuration with its patterns expanded. It
// reports what it could not read rather than failing, and never follows a
// link.
// DefaultMinUID is the lowest account uid whose home a brokered read
// opens by default (1000).
const DefaultMinUID = 1000

// ReadOptions overrides the account-resolution policy for tests.
type ReadOptions struct {
	MinUID        int
	AccountLookup func(uid int) (name, home string, err error)
}

// ReadBrokeredHomes is the sensor helper's half of a brokered read.
func ReadBrokeredHomes(ctx context.Context, homes []string, allow BrokeredHomeAllowlist) BrokeredHomeReport {
	return ReadBrokeredHomesWithOptions(ctx, homes, allow, ReadOptions{
		MinUID:        DefaultMinUID,
		AccountLookup: DefaultAccountLookup,
	})
}

// ReadBrokeredHomesWithOptions is ReadBrokeredHomes with explicit test seams.
func ReadBrokeredHomesWithOptions(ctx context.Context, homes []string, allow BrokeredHomeAllowlist, opts ReadOptions) BrokeredHomeReport {
	report := BrokeredHomeReport{Version: ReportVersion}
	budget := ReadBudget{Remaining: MaxBrokeredReadBytes, Reply: MaxBrokeredReplyBytes}
	paths := allow.Paths()
	seen := map[string]bool{}
	for _, home := range homes {
		if ctx.Err() != nil {
			report.Truncated = true
			break
		}
		home = filepath.Clean(strings.TrimSpace(home))
		if !filepath.IsAbs(home) || home == "/" || seen[home] {
			continue
		}
		seen[home] = true
		if len(report.Homes) >= MaxBrokeredHomes {
			report.Truncated = true
			break
		}
		if read, ok := ReadBrokeredHome(ctx, home, paths, allow, &budget, opts); ok {
			report.Homes = append(report.Homes, read)
		}
	}
	report.FilesRead = budget.Files
	report.Truncated = report.Truncated || budget.Truncated
	return report
}

// ReadBudget is what a read may still take: remaining bytes of MCP
// configs, and reply bytes of entries answered in full.
type ReadBudget struct {
	Remaining int64
	Reply     int64
	Files     int
	Truncated bool
}

// share is one home's part of the request's budget, at most
// MaxBrokeredHomeReadBytes and MaxBrokeredHomeReplyBytes of what is left.
func (b *ReadBudget) share() ReadBudget {
	return ReadBudget{
		Remaining: min(b.Remaining, MaxBrokeredHomeReadBytes),
		Reply:     min(b.Reply, MaxBrokeredHomeReplyBytes),
	}
}

// charge takes from the request what a home used of its share, which
// started as start.
func (b *ReadBudget) charge(start, used ReadBudget) {
	b.Remaining -= start.Remaining - used.Remaining
	b.Reply -= start.Reply - used.Reply
	b.Files += used.Files
	b.Truncated = b.Truncated || used.Truncated
}

// fit answers entry in full while the reply budget has room for it. Past
// that the entry still says it is there, with its child and server names
// left out and marked cap_exceeded: a partial answer, never a frame too
// large to send. Such a bare entry is bounded by the allowlist, not the
// budget.
func (b *ReadBudget) fit(entry BrokeredHomeEntry) BrokeredHomeEntry {
	if raw, err := json.Marshal(entry); err == nil && int64(len(raw)) <= b.Reply {
		b.Reply -= int64(len(raw))
		return entry
	}
	b.Truncated = true
	if len(entry.Children) > 0 {
		entry.Children, entry.ChildrenTruncated = nil, true
	}
	bare := make([]BrokeredMCPConfig, 0, len(entry.MCP))
	for _, cfg := range entry.MCP {
		if len(cfg.Servers) > 0 {
			cfg = BrokeredMCPConfig{Shape: cfg.Shape, Partial: CoverageReasonCapExceeded}
		}
		bare = append(bare, cfg)
	}
	entry.MCP = bare
	return entry
}

// DefaultAccountLookup names the account of uid and its passwd home. A seam
// for tests.
var DefaultAccountLookup = func(uid int) (name, home string, err error) {
	account, err := user.LookupId(strconv.Itoa(uid))
	if err != nil {
		return "", "", err
	}
	return account.Username, account.HomeDir, nil
}

// readBrokeredHome reads one home: a real folder (not a link) owned by an
// account of uid DefaultMinUID or up whose passwd entry names it as its
// home. ok is false for anything else.
func ReadBrokeredHome(ctx context.Context, home string, paths []string, allow BrokeredHomeAllowlist, budget *ReadBudget, opts ReadOptions) (BrokeredHome, bool) {
	fd, err := unix.Open(home, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return BrokeredHome{}, false
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return BrokeredHome{}, false
	}
	uid := int(st.Uid)
	if uid < opts.MinUID {
		return BrokeredHome{}, false
	}
	lookup := opts.AccountLookup
	if lookup == nil {
		lookup = DefaultAccountLookup
	}
	name, accountHome, err := lookup(uid)
	if err != nil || filepath.Clean(accountHome) != home || name == "" ||
		strings.ContainsAny(name, `/\`) || !UserScanText(name, MaxUserScanField) {
		return BrokeredHome{}, false
	}
	out := BrokeredHome{Home: home, UID: uid, User: name}
	// The home reads and answers within its own share of the request's
	// budget, so it cannot leave the homes after it unread.
	start := budget.share()
	share := start
	defer func() { budget.charge(start, share) }()
	for _, rel := range paths {
		if ctx.Err() != nil {
			share.Truncated = true
			break
		}
		entry, outcome := ReadBrokeredEntry(fd, uid, rel, allow[rel], filepath.Join(home, rel), &share)
		switch outcome {
		case OutcomePresent:
			out.Entries = append(out.Entries, share.fit(entry))
		case OutcomeRefused:
			out.Refused++
		}
	}
	return out, true
}

type Outcome int

const (
	OutcomeAbsent Outcome = iota
	OutcomePresent
	OutcomeRefused
)

// readBrokeredEntry opens rel below the home's descriptor one element at a
// time with O_NOFOLLOW: a link anywhere on the way is refused, never followed,
// and a link swapped in after a check fails the next open. Every element must
// belong to the home's account, and a file must have a single link, so a hard
// link to another account's file is refused.
func ReadBrokeredEntry(homeFD, uid int, rel string, allowance Allowance, source string, budget *ReadBudget) (BrokeredHomeEntry, Outcome) {
	elements := strings.Split(rel, "/")
	dirFD := homeFD
	defer func() {
		if dirFD != homeFD {
			_ = unix.Close(dirFD)
		}
	}()
	for _, element := range elements[:len(elements)-1] {
		next, err := unix.Openat(dirFD, element, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			return BrokeredHomeEntry{}, brokeredOpenOutcome(dirFD, element, err)
		}
		if dirFD != homeFD {
			_ = unix.Close(dirFD)
		}
		dirFD = next
		var st unix.Stat_t
		if err := unix.Fstat(dirFD, &st); err != nil || int(st.Uid) != uid {
			return BrokeredHomeEntry{}, OutcomeRefused
		}
	}
	last := elements[len(elements)-1]
	// Only a regular file or a folder of the account's is opened at all: a
	// FIFO, socket or device in the allowlist's place is refused unopened.
	var pre unix.Stat_t
	if err := unix.Fstatat(dirFD, last, &pre, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTDIR) {
			return BrokeredHomeEntry{}, OutcomeAbsent
		}
		return BrokeredHomeEntry{}, OutcomeRefused
	}
	if kind := pre.Mode & unix.S_IFMT; (kind != unix.S_IFREG && kind != unix.S_IFDIR) || int(pre.Uid) != uid {
		return BrokeredHomeEntry{}, OutcomeRefused
	}
	// O_NONBLOCK: an element swapped for a FIFO after the check must not
	// hang the open; the descriptor is then checked to be what was checked.
	fd, err := unix.Openat(dirFD, last, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return BrokeredHomeEntry{}, brokeredOpenOutcome(dirFD, last, err)
	}
	file := os.NewFile(uintptr(fd), source)
	defer file.Close()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || int(st.Uid) != uid || st.Dev != pre.Dev || st.Ino != pre.Ino {
		return BrokeredHomeEntry{}, OutcomeRefused
	}
	entry := BrokeredHomeEntry{Path: rel, ModTimeUnixNano: st.Mtim.Nano()}
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFDIR:
		entry.Dir = true
		if allowance.Children {
			entry.Children, entry.ChildrenTruncated = readBrokeredChildren(fd, file)
		}
	case unix.S_IFREG:
		if st.Nlink != 1 {
			return BrokeredHomeEntry{}, OutcomeRefused
		}
		if len(allowance.MCPShapes) > 0 {
			entry.MCP = readBrokeredMCP(file, st.Size, allowance.MCPShapes, source, budget)
		}
	default:
		return BrokeredHomeEntry{}, OutcomeRefused
	}
	return entry, OutcomePresent
}

// brokeredOpenOutcome classifies a failed open: a missing element is absent;
// a link (ELOOP, or ENOTDIR for a link opened as a folder) and anything else
// (a socket's ENXIO, EACCES) are refused.
func brokeredOpenOutcome(dirFD int, element string, err error) Outcome {
	switch {
	case errors.Is(err, unix.ENOENT):
		return OutcomeAbsent
	case errors.Is(err, unix.ENOTDIR):
		var st unix.Stat_t
		if unix.Fstatat(dirFD, element, &st, unix.AT_SYMLINK_NOFOLLOW) == nil && st.Mode&unix.S_IFMT == unix.S_IFLNK {
			return OutcomeRefused
		}
		return OutcomeAbsent
	default:
		return OutcomeRefused
	}
}

// maxBrokeredDirEntries bounds the names one folder read takes in.
const maxBrokeredDirEntries = 4096

// readBrokeredChildren lists a folder by name, sorted as os.ReadDir sorts,
// with each entry's type from fstatat on the folder's descriptor (never a
// path, never a link's target).
func readBrokeredChildren(dirFD int, dir *os.File) ([]BrokeredHomeChild, bool) {
	names, err := dir.Readdirnames(maxBrokeredDirEntries)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, false
	}
	truncated := len(names) == maxBrokeredDirEntries
	sort.Strings(names)
	children := make([]BrokeredHomeChild, 0, min(len(names), MaxBrokeredChildren))
	for _, name := range names {
		if SanitizeBasenameValue(name) != name {
			continue
		}
		if len(children) >= MaxBrokeredChildren {
			truncated = true
			break
		}
		var st unix.Stat_t
		regular := unix.Fstatat(dirFD, name, &st, unix.AT_SYMLINK_NOFOLLOW) == nil && st.Mode&unix.S_IFMT == unix.S_IFREG
		children = append(children, BrokeredHomeChild{Name: name, Regular: regular})
	}
	return children, truncated
}

// readBrokeredMCP reads one MCP config within the per-file cap and the
// home's byte budget and keeps only its server names, at most
// MaxEvidencePerSignal per shape (cap_exceeded past them).
func readBrokeredMCP(file *os.File, size int64, shapes []string, source string, budget *ReadBudget) []BrokeredMCPConfig {
	limit := brokeredFileLimit(shapes)
	failed := func(reason string) []BrokeredMCPConfig {
		out := make([]BrokeredMCPConfig, 0, len(shapes))
		for _, shape := range shapes {
			out = append(out, BrokeredMCPConfig{Shape: shape, Partial: reason})
		}
		return out
	}
	if size > limit {
		return failed(CoverageReasonCapExceeded)
	}
	if size > budget.Remaining {
		budget.Truncated = true
		return failed(CoverageReasonCapExceeded)
	}
	data, err := readBrokeredFile(file, size, limit)
	if err != nil {
		return failed(CoverageReasonParseError)
	}
	if int64(len(data)) > limit || int64(len(data)) > budget.Remaining {
		budget.Truncated = budget.Truncated || int64(len(data)) > budget.Remaining
		return failed(CoverageReasonCapExceeded)
	}
	budget.Remaining -= int64(len(data))
	budget.Files++
	out := make([]BrokeredMCPConfig, 0, len(shapes))
	for _, shape := range shapes {
		names, truncated, err := parseBrokeredMCP(shape, source, data)
		if err != nil {
			out = append(out, BrokeredMCPConfig{Shape: shape, Partial: CoverageReasonParseError})
			continue
		}
		cfg := BrokeredMCPConfig{Shape: shape}
		for _, name := range names {
			if name = SanitizeBasenameValue(name); name == "" {
				continue
			}
			if len(cfg.Servers) >= MaxEvidencePerSignal {
				truncated = true
				break
			}
			cfg.Servers = append(cfg.Servers, name)
		}
		if truncated {
			cfg.Partial = CoverageReasonCapExceeded
		}
		out = append(out, cfg)
	}
	return out
}

// brokeredFileLimit is the byte cap of a config read as shapes, the smallest
// of theirs.
func brokeredFileLimit(shapes []string) int64 {
	limit := int64(MaxBrokeredClaudeStateBytes)
	for _, shape := range shapes {
		switch shape {
		case MCPShapeClaudeState:
		case MCPShapeHermesYAML, MCPShapeCodexTOML:
			limit = min(limit, MaxBrokeredYAMLTOMLBytes)
		default:
			limit = min(limit, MaxBrokeredFileBytes)
		}
	}
	return limit
}

// readBrokeredFile reads a config that was size bytes when checked into a
// buffer of that size, so a large one is not copied as it grows; one that
// grew since is read on to limit+1 bytes, which the caller refuses.
func readBrokeredFile(file *os.File, size, limit int64) ([]byte, error) {
	data := make([]byte, size+1)
	n, err := io.ReadFull(file, data)
	data = data[:n]
	switch {
	case errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, io.EOF):
		return data, nil
	case err != nil:
		return nil, err
	}
	more, err := io.ReadAll(io.LimitReader(file, limit+1-int64(n)))
	if err != nil {
		return nil, err
	}
	return append(data, more...), nil
}

// parseBrokeredMCP parses a config the home's account wrote. A parser
// failure is a parse error, never a crash of the root helper.
func parseBrokeredMCP(shape, source string, data []byte) (names []string, truncated bool, err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			names, truncated, err = nil, false, fmt.Errorf("MCP config parser failed: %v", recovered)
		}
	}()
	return ParseMCPConfigBytesForNames(shape, source, data, MaxEvidencePerSignal)
}
