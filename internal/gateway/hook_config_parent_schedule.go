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
		file, err := syntax.NewParser().Parse(strings.NewReader(script), "")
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
				program, fixed := hookpaths.StaticWord(node.Args[0], home)
				if !fixed {
					unknown = true
					if len(functions) != 0 {
						scheduled = true
					}
				} else {
					if body, found := functions[program]; found {
						if body == "" {
							unknown, scheduled = true, true
						} else {
							scan(body, depth+1, functions)
						}
					}
					if program == "eval" && len(node.Args) > 1 {
						words := make([]string, 0, len(node.Args)-1)
						static := true
						for _, arg := range node.Args[1:] {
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
						if hookParentScheduleListing(program, node.Args, home) {
							break
						}
						// The argument can name a job file rather than the path its
						// future child will create. Without reading that job, a path
						// candidate from the argv is not a safe scope limit.
						scheduled, unknown = true, true
					}
				}
				for _, word := range node.Args[1:] {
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
