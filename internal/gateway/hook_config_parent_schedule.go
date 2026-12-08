// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"crypto/sha256"
	"encoding/binary"
	"io"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"github.com/defenseclaw/defenseclaw/internal/shellparse"
	"mvdan.cc/sh/v3/syntax"
)

// An allowed background or scheduled call can make a currently absent hook
// file parent before a later call executes. Keep only placed path candidates,
// never the call text. Unknown targets and capacity overflow conservatively
// disable the missing-parent exception for the affected session.
const (
	hookParentScheduleSessionLimit   = 1024
	hookParentSchedulePathLimit      = 32
	hookParentScheduleCommandLimit   = 32768
	hookParentScheduleOverflowBits   = 1 << 22
	hookParentScheduleOverflowHashes = 4
	hookParentScheduleExactTTL       = 30 * time.Minute
)

type hookParentScheduleSession struct {
	paths   map[string]struct{}
	unknown bool
	at      time.Time
}

type hookParentScheduleMemo struct {
	mu             sync.Mutex
	sessions       map[effectAliasKey]*hookParentScheduleSession
	overflowByHome map[string][]byte
}

var sessionHookParentSchedules hookParentScheduleMemo

var hookParentScheduleAbsolute = regexp.MustCompile(`/[-A-Za-z0-9_+@.]+(?:/[-A-Za-z0-9_+@.]+)*`)

func (m *hookParentScheduleMemo) remember(request trustedActionRequest) {
	key, ok := aliasKey(request)
	if !ok || request.aliasTwin || request.SkipLocalFilesystemResolution {
		return
	}
	command := agentHookConfigRawShellCommand(request.Input)
	if command == "" {
		return
	}
	paths, unknown, scheduled := hookParentScheduledPaths(command, request.Input.CWD, request.Input.ActiveHome)
	if !scheduled {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.sessions == nil {
		m.sessions = make(map[effectAliasKey]*hookParentScheduleSession)
	}
	session := m.sessions[key]
	if session == nil {
		// A returning evicted session may still have an older delayed job.
		// New paths cannot narrow that lost history.
		previouslyEvicted := m.overflowMightContainLocked(key)
		if len(m.sessions) >= hookParentScheduleSessionLimit {
			m.evictOldestLocked()
		}
		session = &hookParentScheduleSession{paths: make(map[string]struct{}), unknown: previouslyEvicted}
		m.sessions[key] = session
	}
	session.at = time.Now()
	if unknown || len(session.paths)+len(paths) > hookParentSchedulePathLimit {
		session.unknown = true
	}
	for _, path := range paths {
		if len(session.paths) >= hookParentSchedulePathLimit {
			break
		}
		session.paths[path] = struct{}{}
	}
}

func (m *hookParentScheduleMemo) mayCreate(request trustedActionRequest, parent string) bool {
	key, ok := aliasKey(request)
	if !ok {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	session := m.sessions[key]
	if session == nil {
		return m.overflowMightContainLocked(key)
	}
	if time.Since(session.at) > hookParentScheduleExactTTL {
		m.rememberOverflowLocked(key)
		delete(m.sessions, key)
		return true
	}
	if session.unknown {
		return true
	}
	parent = filepath.Clean(parent)
	for path := range session.paths {
		if path == parent || strings.HasPrefix(parent, path+string(filepath.Separator)) ||
			strings.HasPrefix(path, parent+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

func (m *hookParentScheduleMemo) evictOldestLocked() {
	var oldest effectAliasKey
	var oldestAt time.Time
	for key, session := range m.sessions {
		if oldestAt.IsZero() || session.at.Before(oldestAt) {
			oldest, oldestAt = key, session.at
		}
	}
	m.rememberOverflowLocked(oldest)
	delete(m.sessions, oldest)
}

// A full exact memo cannot forget a scheduled session: its delayed child may
// create a protected parent later. Keep a monotonic membership index within
// each home that has dropped sessions. A saturated home cannot make an
// unrelated home's ordinary writes look scheduled.
func (m *hookParentScheduleMemo) rememberOverflowLocked(key effectAliasKey) {
	if m.overflowByHome == nil {
		m.overflowByHome = make(map[string][]byte)
	}
	bits := m.overflowByHome[key.home]
	if bits == nil {
		bits = make([]byte, hookParentScheduleOverflowBits/8)
		m.overflowByHome[key.home] = bits
	}
	for _, bit := range hookParentScheduleOverflowPositions(key) {
		bits[bit/8] |= 1 << (bit % 8)
	}
}

func (m *hookParentScheduleMemo) overflowMightContainLocked(key effectAliasKey) bool {
	bits := m.overflowByHome[key.home]
	if bits == nil {
		return false
	}
	for _, bit := range hookParentScheduleOverflowPositions(key) {
		if bits[bit/8]&(1<<(bit%8)) == 0 {
			return false
		}
	}
	return true
}

func hookParentScheduleOverflowPositions(key effectAliasKey) [hookParentScheduleOverflowHashes]uint32 {
	h := sha256.New()
	var length [binary.MaxVarintLen64]byte
	for _, part := range [...]string{key.connector, key.session, key.home} {
		n := binary.PutUvarint(length[:], uint64(len(part)))
		_, _ = h.Write(length[:n])
		_, _ = io.WriteString(h, part)
	}
	sum := h.Sum(nil)
	var positions [hookParentScheduleOverflowHashes]uint32
	for i := range positions {
		positions[i] = binary.LittleEndian.Uint32(sum[i*4:]) & (hookParentScheduleOverflowBits - 1)
	}
	return positions
}

func hookParentScheduledPaths(command, cwd, home string) ([]string, bool, bool) {
	candidates := make(map[string]struct{})
	scheduled, unknown := false, false
	compound, mayMakeParent := false, false
	addCandidate := func(candidate string) {
		if len(candidate) > effectAliasMaxPathBytes || !filepath.IsAbs(candidate) {
			unknown = true
			return
		}
		if _, seen := candidates[candidate]; seen {
			return
		}
		if len(candidates) >= hookParentSchedulePathLimit {
			unknown = true
			return
		}
		candidates[candidate] = struct{}{}
	}
	var scan func(string, int, map[string]string)
	scan = func(script string, depth int, inherited map[string]string) {
		if depth > 4 || len(script) > hookParentScheduleCommandLimit {
			unknown, scheduled = true, true
			return
		}
		file, err := shellparse.ParseBashRawErr(script)
		if err != nil {
			unknown, scheduled = true, true
			return
		}
		functions := make(map[string]string, len(inherited))
		for name, body := range inherited {
			functions[name] = body
		}
		syntax.Walk(file, func(node syntax.Node) bool {
			decl, ok := node.(*syntax.FuncDecl)
			if !ok {
				return true
			}
			if decl.Name != nil {
				var body strings.Builder
				if syntax.NewPrinter().Print(&body, decl.Body) != nil {
					functions[decl.Name.Value] = ""
				} else {
					functions[decl.Name.Value] = body.String()
				}
			}
			return false
		})
		if len(file.Stmts) > 1 {
			compound = true
		}
		statements := 0
		syntax.Walk(file, func(node syntax.Node) bool {
			switch node := node.(type) {
			case *syntax.FuncDecl:
				// A declaration does not execute its body. An invocation below
				// scans that body in this shell's bounded function scope.
				return false
			case *syntax.BinaryCmd:
				compound = true
			case *syntax.Stmt:
				statements++
				if statements > 1 {
					compound = true
				}
				if node.Background || node.Coprocess {
					scheduled, unknown = true, true
				}
			case *syntax.CallExpr:
				if len(node.Args) == 0 {
					return true
				}
				args, wrapped, opaque := hookParentExecutedWords(node.Args, home)
				if opaque {
					unknown, scheduled = true, true
					return true
				}
				program, fixed := hookpaths.StaticWord(args[0], home)
				if !fixed {
					unknown = true
					if len(functions) != 0 {
						scheduled = true
					}
				} else {
					if body, found := functions[program]; found && !wrapped {
						if body == "" {
							unknown, scheduled = true, true
						} else {
							scan(body, depth+1, functions)
						}
					}
					if program == "eval" && len(args) > 1 {
						words := make([]string, 0, len(args)-1)
						static := true
						for _, arg := range args[1:] {
							value, fixed := hookpaths.StaticWord(arg, home)
							if !fixed {
								static = false
								break
							}
							words = append(words, value)
						}
						if static {
							// eval joins its arguments into a script in this shell.
							// Inspect the executed body under the same depth bound.
							scan(strings.Join(words, " "), depth+1, functions)
						} else {
							unknown, scheduled = true, true
						}
					}
					mayMakeParent = mayMakeParent || hookParentDirectoryMaker(program)
					switch filepath.Base(program) {
					case "at", "batch", "crontab", "systemd-run":
						if hookParentScheduleListing(program, args, home) {
							break
						}
						// The argument can name a job file rather than the path its
						// future child will create. Without reading that job, a path
						// candidate from the argv is not a safe scope limit.
						scheduled, unknown = true, true
					}
				}
				for _, word := range args[1:] {
					value, fixed := hookpaths.StaticWord(word, home)
					if !fixed {
						unknown = true
						continue
					}
					for _, candidate := range hookParentScheduleAbsolute.FindAllString(value, -1) {
						addCandidate(candidate)
					}
					if filepath.Base(program) == "mkdir" && !strings.HasPrefix(value, "-") &&
						!filepath.IsAbs(value) && filepath.IsAbs(cwd) {
						addCandidate(cwd + string(filepath.Separator) + value)
					}
				}
				// A shell -c argument is an executed script, not an outer Stmt.
				// Inspect static bodies recursively; an unreadable one may have
				// scheduled a parent before a later hook request.
				switch filepath.Base(program) {
				case "sh", "bash", "dash", "zsh", "ksh":
					for i := 1; i+1 < len(args); i++ {
						option, fixed := hookpaths.StaticWord(args[i], home)
						if !fixed || len(option) < 2 || option[0] != '-' || strings.HasPrefix(option, "--") ||
							!strings.ContainsRune(option[1:], 'c') {
							continue
						}
						script, fixed := hookpaths.StaticWord(args[i+1], home)
						if !fixed {
							unknown, scheduled = true, true
							break
						}
						scan(script, depth+1, nil)
						break
					}
				}
			}
			return true
		})
	}
	scan(command, 0, nil)
	if compound && mayMakeParent {
		scheduled = true
	}
	if !scheduled {
		return nil, false, false
	}
	paths := make(map[string]struct{})
	if !unknown {
		for candidate := range candidates {
			// Follow each component before .., as the writer proof does.
			// Cleaning first could lose an outside link's real parent.
			physical, reached := hookpaths.LinkTextWriteTarget(candidate)
			if !reached {
				unknown = true
				break
			}
			paths[filepath.Clean(physical)] = struct{}{}
		}
	}
	if len(paths) == 0 {
		unknown = true
	}
	result := make([]string, 0, len(paths))
	for path := range paths {
		result = append(result, path)
	}
	return result, unknown, true
}

// A complete command or builtin prefix dispatches the following words in the
// same shell. Keep query/unknown options at the outer call: they do not prove
// that the following word executes. The bound also covers nested prefixes.
func hookParentExecutedWords(words []*syntax.Word, home string) ([]*syntax.Word, bool, bool) {
	args, wrapped := words, false
	for depth := 0; len(args) > 1; depth++ {
		if depth >= 32 {
			return words, false, true
		}
		prefix, fixed := hookpaths.StaticWord(args[0], home)
		if !fixed || (prefix != "command" && prefix != "builtin") {
			break
		}
		rest := args[1:]
		if prefix == "command" {
			for len(rest) > 1 {
				option, fixed := hookpaths.StaticWord(rest[0], home)
				if !fixed {
					return words, false, false
				}
				if option == "-p" || option == "--" {
					rest = rest[1:]
					if option == "--" {
						break
					}
					continue
				}
				if strings.HasPrefix(option, "-") {
					return words, false, false
				}
				break
			}
		} else {
			option, fixed := hookpaths.StaticWord(rest[0], home)
			if !fixed {
				return words, false, false
			}
			if option == "--" && len(rest) > 1 {
				rest = rest[1:]
			} else if strings.HasPrefix(option, "-") {
				return words, false, false
			}
			name, fixed := hookpaths.StaticWord(rest[0], home)
			if !fixed || !actionfacts.ShellBuiltin(name) {
				return words, false, false
			}
		}
		if len(rest) == 0 {
			return words, false, false
		}
		args, wrapped = rest, true
	}
	return args, wrapped, false
}

// Listing a scheduler's queue does not submit a job. Keep the ordinary
// missing-parent decision for these complete, static query forms.
func hookParentScheduleListing(program string, args []*syntax.Word, home string) bool {
	if len(args) != 2 {
		return false
	}
	option, fixed := hookpaths.StaticWord(args[1], home)
	if !fixed {
		return false
	}
	switch filepath.Base(program) {
	case "at", "crontab":
		return option == "-l"
	}
	return false
}

func hookParentDirectoryMaker(program string) bool {
	switch filepath.Base(program) {
	case "mkdir", "gmkdir", "install", "ginstall", "cp", "gcp", "mv", "gmv",
		"rsync", "tar", "gtar", "bsdtar", "unzip":
		return true
	}
	return false
}
