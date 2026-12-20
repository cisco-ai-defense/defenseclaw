// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

// Package latch parses and evaluates the zero-PII public Emergency Stop outage
// latch read by defenseclaw-hook, defenseclaw-acp, and standalone plugins when
// the gateway cannot be reached. It intentionally imports only the Go standard
// library so hook binaries stay lean.
package latch

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	// FormatHeader is the required first-line prefix of a latch file.
	FormatHeader = "emergency-stop-latch-v1"
	// MaxLines caps the number of active directive lines in a latch file.
	// Overflow widens into one "scoped" entry rather than dropping stops.
	MaxLines = 64
	// MaxBytes caps the total byte size of a latch file.
	MaxBytes = 4096
	// OSSFileName is the per-user (Open Source) latch file name, in the
	// install's data directory (emergencystop.OSSLayout).
	OSSFileName = ".emergency-stop"

	ScopeAll        = "all"
	ScopeConnectors = "connectors"
	ScopeScoped     = "scoped"
)

// Entry is one PII-free outage-latch directive line.
type Entry struct {
	// ExpiresAtUnix is the Unix timestamp in seconds when the entry expires,
	// or 0 for a persistent (non-expiring) directive.
	ExpiresAtUnix int64
	// ScopeKind is ScopeAll, ScopeConnectors, or ScopeScoped.
	ScopeKind string
	// Connectors holds canonical lowercase connector names when ScopeKind is
	// ScopeConnectors.
	Connectors []string
}

// Document is a parsed latch file.
type Document struct {
	Epoch   uint64
	Entries []Entry
}

// Options configures how Check reads and trusts a latch file.
type Options struct {
	// RequireTrustedOwner enforces root ownership and non-group/world-writable
	// mode on Unix (used for standalone managed deployments).
	RequireTrustedOwner bool
	// TrustCheck optionally validates path trust (for example,
	// managed.ValidateTrustedFilePath or Windows directory trust checks) before
	// reading. Only called when the latch file exists.
	TrustCheck func(path string) error
}

// Result is the outcome of evaluating a latch file for one connector.
type Result struct {
	// Held is true when the caller must fail closed (either an active entry
	// matches connector, or the latch file exists and is corrupt/untrusted).
	Held bool
	// Corrupt is true when Held was forced fail-closed by a symlink, bad owner,
	// oversized file, unreadable file, or parse error.
	Corrupt bool
	// Epoch is the parsed latch epoch when valid (0 when absent or corrupt).
	Epoch uint64
}

// NormalizeConnector canonicalizes common connector aliases for latch matching.
func NormalizeConnector(raw string) string {
	v := strings.ToLower(strings.TrimSpace(raw))
	switch v {
	case "claude-code", "claude_code", "claude":
		return "claudecode"
	case "github-copilot", "github_copilot", "copilot-cli", "copilot_cli":
		return "copilot"
	case "open-code", "open_code":
		return "opencode"
	case "open-claw", "open_claw":
		return "openclaw"
	case "zepto-claw", "zepto_claw":
		return "zeptoclaw"
	default:
		return v
	}
}

func validConnectorToken(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			continue
		}
		return false
	}
	return true
}

// Render formats a valid multi-line latch file. Overflow beyond MaxLines or
// MaxBytes widens into a single "scoped" line carrying the longest expiry
// (0 if any entry is persistent) so no active stop is ever dropped.
func Render(epoch uint64, entries []Entry) ([]byte, error) {
	if epoch == 0 {
		return nil, errors.New("latch: epoch must be >= 1")
	}
	if len(entries) == 0 {
		return nil, errors.New("latch: entries must not be empty")
	}

	normalized := make([]Entry, 0, len(entries))
	for _, e := range entries {
		if e.ExpiresAtUnix < 0 {
			return nil, fmt.Errorf("latch: negative expiry %d", e.ExpiresAtUnix)
		}
		switch e.ScopeKind {
		case ScopeAll, ScopeScoped:
			normalized = append(normalized, Entry{
				ExpiresAtUnix: e.ExpiresAtUnix,
				ScopeKind:     e.ScopeKind,
			})
		case ScopeConnectors:
			if len(e.Connectors) == 0 {
				return nil, errors.New("latch: connectors scope requires at least one connector")
			}
			seen := make(map[string]struct{}, len(e.Connectors))
			conns := make([]string, 0, len(e.Connectors))
			for _, raw := range e.Connectors {
				c := NormalizeConnector(raw)
				if !validConnectorToken(c) {
					return nil, fmt.Errorf("latch: invalid connector token %q", raw)
				}
				if _, dup := seen[c]; !dup {
					seen[c] = struct{}{}
					conns = append(conns, c)
				}
			}
			sort.Strings(conns)
			normalized = append(normalized, Entry{
				ExpiresAtUnix: e.ExpiresAtUnix,
				ScopeKind:     ScopeConnectors,
				Connectors:    conns,
			})
		default:
			return nil, fmt.Errorf("latch: unsupported scope kind %q", e.ScopeKind)
		}
	}

	if len(normalized) > MaxLines {
		normalized = []Entry{widenOverflow(normalized)}
	}
	out := formatDocument(epoch, normalized)
	if len(out) > MaxBytes {
		normalized = []Entry{widenOverflow(normalized)}
		out = formatDocument(epoch, normalized)
		if len(out) > MaxBytes {
			return nil, fmt.Errorf("latch: widened document exceeds %d bytes", MaxBytes)
		}
	}
	return out, nil
}

func widenOverflow(entries []Entry) Entry {
	var maxExpiry int64
	persistent := false
	for _, e := range entries {
		if e.ExpiresAtUnix == 0 {
			persistent = true
			break
		}
		if e.ExpiresAtUnix > maxExpiry {
			maxExpiry = e.ExpiresAtUnix
		}
	}
	if persistent {
		maxExpiry = 0
	}
	return Entry{
		ExpiresAtUnix: maxExpiry,
		ScopeKind:     ScopeScoped,
	}
}

func formatDocument(epoch uint64, entries []Entry) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "%s %d\n", FormatHeader, epoch)
	for _, e := range entries {
		switch e.ScopeKind {
		case ScopeAll:
			fmt.Fprintf(&b, "%d %s\n", e.ExpiresAtUnix, ScopeAll)
		case ScopeScoped:
			fmt.Fprintf(&b, "%d %s\n", e.ExpiresAtUnix, ScopeScoped)
		case ScopeConnectors:
			fmt.Fprintf(&b, "%d %s:%s\n", e.ExpiresAtUnix, ScopeConnectors, strings.Join(e.Connectors, ","))
		}
	}
	return b.Bytes()
}

// Parse strictly parses a latch file. Any malformed header, invalid scope,
// empty directive list, trailing junk, or size > MaxBytes returns an error.
func Parse(raw []byte) (Document, error) {
	if len(raw) == 0 {
		return Document{}, errors.New("latch: empty file")
	}
	if len(raw) > MaxBytes {
		return Document{}, fmt.Errorf("latch: exceeds %d bytes", MaxBytes)
	}
	if bytes.IndexByte(raw, 0) >= 0 || bytes.IndexByte(raw, '\r') >= 0 {
		return Document{}, errors.New("latch: invalid control character")
	}
	lines := strings.Split(string(raw), "\n")
	// Allow a single trailing newline.
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	if len(lines) < 2 {
		return Document{}, errors.New("latch: missing header or entries")
	}
	if len(lines)-1 > MaxLines {
		return Document{}, fmt.Errorf("latch: exceeds %d entries", MaxLines)
	}

	headerParts := strings.Split(lines[0], " ")
	if len(headerParts) != 2 || headerParts[0] != FormatHeader {
		return Document{}, errors.New("latch: invalid header")
	}
	epoch, err := strconv.ParseUint(headerParts[1], 10, 64)
	if err != nil || epoch == 0 {
		return Document{}, errors.New("latch: invalid epoch")
	}

	entries := make([]Entry, 0, len(lines)-1)
	for i := 1; i < len(lines); i++ {
		line := lines[i]
		parts := strings.Split(line, " ")
		if len(parts) != 2 {
			return Document{}, fmt.Errorf("latch: malformed line %d", i+1)
		}
		exp, err := strconv.ParseInt(parts[0], 10, 64)
		if err != nil || exp < 0 {
			return Document{}, fmt.Errorf("latch: invalid expiry on line %d", i+1)
		}
		scope := parts[1]
		switch {
		case scope == ScopeAll:
			entries = append(entries, Entry{ExpiresAtUnix: exp, ScopeKind: ScopeAll})
		case scope == ScopeScoped:
			entries = append(entries, Entry{ExpiresAtUnix: exp, ScopeKind: ScopeScoped})
		case strings.HasPrefix(scope, ScopeConnectors+":"):
			csv := strings.TrimPrefix(scope, ScopeConnectors+":")
			if csv == "" {
				return Document{}, fmt.Errorf("latch: empty connectors list on line %d", i+1)
			}
			rawConns := strings.Split(csv, ",")
			conns := make([]string, 0, len(rawConns))
			for _, c := range rawConns {
				if !validConnectorToken(c) {
					return Document{}, fmt.Errorf("latch: invalid connector %q on line %d", c, i+1)
				}
				conns = append(conns, NormalizeConnector(c))
			}
			entries = append(entries, Entry{
				ExpiresAtUnix: exp,
				ScopeKind:     ScopeConnectors,
				Connectors:    conns,
			})
		default:
			return Document{}, fmt.Errorf("latch: unknown scope on line %d", i+1)
		}
	}
	return Document{Epoch: epoch, Entries: entries}, nil
}

// Matches reports whether doc holds an active (unexpired) entry matching connector.
func (d Document) Matches(connector string, now time.Time) bool {
	norm := NormalizeConnector(connector)
	nowUnix := now.Unix()
	for _, e := range d.Entries {
		if e.ExpiresAtUnix > 0 && nowUnix >= e.ExpiresAtUnix {
			continue
		}
		switch e.ScopeKind {
		case ScopeAll, ScopeScoped:
			return true
		case ScopeConnectors:
			if norm == "" {
				return true
			}
			for _, c := range e.Connectors {
				if c == norm {
					return true
				}
			}
		}
	}
	return false
}

// ReadFile reads and strictly validates a latch file on disk without following
// symlinks. When the file does not exist, existed is false and err is nil.
func ReadFile(path string, opts Options) (doc Document, existed bool, err error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return Document{}, false, nil
	}
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Document{}, false, nil
		}
		return Document{}, true, err
	}
	if opts.TrustCheck != nil {
		if trustErr := opts.TrustCheck(path); trustErr != nil {
			return Document{}, true, fmt.Errorf("latch: trust check failed: %w", trustErr)
		}
	}
	raw, err := readRegularNoFollow(path, info, opts.RequireTrustedOwner)
	if err != nil {
		return Document{}, true, err
	}
	doc, err = Parse(raw)
	if err != nil {
		return Document{}, true, err
	}
	return doc, true, nil
}

// Check evaluates the latch at path for connector at time now.
// Missing file -> not held. Any symlink, wrong owner, untrusted path,
// oversized file, read error, or parse error -> fail closed (Held=true, Corrupt=true).
func Check(path, connector string, now time.Time, opts Options) Result {
	if strings.TrimSpace(path) == "" {
		return Result{}
	}
	doc, existed, err := ReadFile(path, opts)
	if !existed {
		return Result{}
	}
	if err != nil {
		return Result{Held: true, Corrupt: true}
	}
	return Result{
		Held:  doc.Matches(connector, now),
		Epoch: doc.Epoch,
	}
}

// Held reports whether the latch at path forces fail-closed behavior for connector.
func Held(path, connector string, now time.Time, opts Options) bool {
	return Check(path, connector, now, opts).Held
}

// HeldWithin checks Held immediately and, if not held and wait > 0, re-checks
// briefly until wait elapses (mirroring managedLifecycleActiveWithin).
func HeldWithin(path, connector string, wait time.Duration, opts Options) bool {
	if Held(path, connector, time.Now(), opts) {
		return true
	}
	if wait <= 0 {
		return false
	}
	deadline := time.Now().Add(wait)
	for time.Now().Before(deadline) {
		step := 25 * time.Millisecond
		if rem := time.Until(deadline); rem < step {
			step = rem
		}
		if step > 0 {
			time.Sleep(step)
		}
		if Held(path, connector, time.Now(), opts) {
			return true
		}
	}
	return Held(path, connector, time.Now(), opts)
}
