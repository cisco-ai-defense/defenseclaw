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
	hookParentScheduleSessionLimit = 128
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

func (m *hookParentScheduleMemo) remember(request trustedActionRequest) {
	key, ok := aliasKey(request)
	if !ok || request.aliasTwin || request.SkipLocalFilesystemResolution {
		return
	}
	command := agentHookConfigRawShellCommand(request.Input)
	if command == "" || !strings.ContainsRune(command, '&') && !hookParentScheduleWord.MatchString(command) {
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
	if len(command) > hookParentScheduleCommandLimit {
		return nil, true, true
	}
	file, err := syntax.NewParser().Parse(strings.NewReader(command), "")
	if err != nil {
		return nil, true, true
	}
	paths := make(map[string]struct{})
	scheduled, unknown := false, false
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
	syntax.Walk(file, func(node syntax.Node) bool {
		switch node := node.(type) {
		case *syntax.Stmt:
			if node.Background || node.Coprocess {
				scheduled = true
			}
		case *syntax.CallExpr:
			if len(node.Args) == 0 {
				return true
			}
			program, fixed := hookpaths.StaticWord(node.Args[0], home)
			if !fixed {
				unknown = true
			} else {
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
				if fixed && filepath.Base(program) == "mkdir" && !strings.HasPrefix(value, "-") &&
					!filepath.IsAbs(value) && filepath.IsAbs(cwd) {
					addPath(cwd + string(filepath.Separator) + value)
				}
			}
		}
		return true
	})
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
