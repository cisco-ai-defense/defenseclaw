// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"mvdan.cc/sh/v3/syntax"
)

// An allowed background or scheduled call can make a currently absent hook
// file parent before a later call executes. Keep only placed path candidates,
// never the call text. Unknown targets and capacity overflow conservatively
// disable the missing-parent exception for the affected session or gateway.
const (
	hookParentScheduleSessionLimit = 1024
	hookParentSchedulePathLimit    = 32
	hookParentScheduleCommandLimit = 32768
)

type hookParentScheduleSession struct {
	paths   map[string]struct{}
	unknown bool
}

type hookParentScheduleMemo struct {
	mu       sync.Mutex
	sessions map[effectAliasKey]*hookParentScheduleSession
	overflow bool
}

var sessionHookParentSchedules hookParentScheduleMemo

var hookParentScheduleAbsolute = regexp.MustCompile(`/[-A-Za-z0-9_+@.]+(?:/[-A-Za-z0-9_+@.]+)*`)
var hookParentScheduleWord = regexp.MustCompile(`(^|[[:space:];|])(at|batch|crontab|systemd-run)([[:space:]]|$)`)
var hookParentDirectoryWord = regexp.MustCompile(`(^|[[:space:];|])(mkdir|gmkdir|install|ginstall|cp|gcp|mv|gmv|rsync|tar|gtar|bsdtar|unzip)([[:space:]]|$)`)
var hookParentShellWord = regexp.MustCompile(`(^|[[:space:];|/])(sh|bash|dash|zsh|ksh)([[:space:]]|$)`)

func (m *hookParentScheduleMemo) remember(request trustedActionRequest) {
	key, ok := aliasKey(request)
	if !ok || request.aliasTwin || request.SkipLocalFilesystemResolution {
		return
	}
	command := agentHookConfigRawShellCommand(request.Input)
	compoundHint := strings.ContainsAny(command, ";|\n") && hookParentDirectoryWord.MatchString(command)
	if command == "" || !strings.ContainsRune(command, '&') && !hookParentScheduleWord.MatchString(command) &&
		!compoundHint && !hookParentShellWord.MatchString(command) {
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
		if len(m.sessions) >= hookParentScheduleSessionLimit {
			m.overflow = true
			return
		}
		session = &hookParentScheduleSession{paths: make(map[string]struct{})}
		m.sessions[key] = session
	}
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
	if m.overflow {
		return true
	}
	session := m.sessions[key]
	if session == nil {
		return false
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

func hookParentScheduledPaths(command, cwd, home string) ([]string, bool, bool) {
	paths := make(map[string]struct{})
	scheduled, unknown := false, false
	compound, mayMakeParent := false, false
	addPath := func(candidate string) {
		if len(candidate) > effectAliasMaxPathBytes || !filepath.IsAbs(candidate) {
			unknown = true
			return
		}
		// Follow each component before .., just as the current writer proof
		// does. Cleaning first could lose an outside link's real parent.
		physical, reached := hookpaths.LinkTextWriteTarget(candidate)
		if !reached {
			unknown = true
			return
		}
		paths[filepath.Clean(physical)] = struct{}{}
	}
	var scan func(string, int)
	scan = func(script string, depth int) {
		if depth > 4 || len(script) > hookParentScheduleCommandLimit {
			unknown, scheduled = true, true
			return
		}
		file, err := syntax.NewParser().Parse(strings.NewReader(script), "")
		if err != nil {
			unknown, scheduled = true, true
			return
		}
		if len(file.Stmts) > 1 {
			compound = true
		}
		syntax.Walk(file, func(node syntax.Node) bool {
			switch node := node.(type) {
			case *syntax.BinaryCmd:
				compound = true
			case *syntax.Stmt:
				if node.Background || node.Coprocess {
					scheduled, unknown = true, true
				}
			case *syntax.CallExpr:
				if len(node.Args) == 0 {
					return true
				}
				program, fixed := hookpaths.StaticWord(node.Args[0], home)
				if !fixed {
					unknown = true
				} else {
					mayMakeParent = mayMakeParent || hookParentDirectoryMaker(program)
					switch filepath.Base(program) {
					case "at", "batch", "crontab", "systemd-run":
						scheduled = true
					}
				}
				for _, word := range node.Args[1:] {
					value, fixed := hookpaths.StaticWord(word, home)
					if !fixed {
						unknown = true
						continue
					}
					for _, candidate := range hookParentScheduleAbsolute.FindAllString(value, -1) {
						addPath(candidate)
					}
					if filepath.Base(program) == "mkdir" && !strings.HasPrefix(value, "-") &&
						!filepath.IsAbs(value) && filepath.IsAbs(cwd) {
						addPath(cwd + string(filepath.Separator) + value)
					}
				}
				// A shell -c argument is an executed script, not an outer Stmt.
				// Inspect static bodies recursively; an unreadable one may have
				// scheduled a parent before a later hook request.
				switch filepath.Base(program) {
				case "sh", "bash", "dash", "zsh", "ksh":
					for i := 1; i+1 < len(node.Args); i++ {
						option, fixed := hookpaths.StaticWord(node.Args[i], home)
						if !fixed || len(option) < 2 || option[0] != '-' || strings.HasPrefix(option, "--") ||
							!strings.ContainsRune(option[1:], 'c') {
							continue
						}
						script, fixed := hookpaths.StaticWord(node.Args[i+1], home)
						if !fixed {
							unknown, scheduled = true, true
							break
						}
						scan(script, depth+1)
						break
					}
				}
			}
			return true
		})
	}
	scan(command, 0)
	if compound && mayMakeParent {
		scheduled = true
	}
	if !scheduled {
		return nil, false, false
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

func hookParentDirectoryMaker(program string) bool {
	switch filepath.Base(program) {
	case "mkdir", "gmkdir", "install", "ginstall", "cp", "gcp", "mv", "gmv",
		"rsync", "tar", "gtar", "bsdtar", "unzip":
		return true
	}
	return false
}
