// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookpaths

import (
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/protectedsets"
	"mvdan.cc/sh/v3/syntax"
)

// The hook config files of the agents DefenseClaw hooks into: re-exported from
// internal/protectedsets so the gateway's agent hook config guard and the
// effect lane's agent_hook_config set share one authoritative list without
// coupling internal/effectrules to internal/hookpaths.

const (
	AgentHookConfigClaudeSettings  = protectedsets.AgentHookConfigClaudeSettings
	AgentHookConfigCopilotSettings = protectedsets.AgentHookConfigCopilotSettings
	AgentHookConfigJSONHooks       = protectedsets.AgentHookConfigJSONHooks
	AgentHookConfigCodexTOML       = protectedsets.AgentHookConfigCodexTOML
	AgentHookConfigOpenCodeConfig  = protectedsets.AgentHookConfigOpenCodeConfig
	AgentHookConfigBridge          = protectedsets.AgentHookConfigBridge
	AgentHookConfigHermesYAML      = protectedsets.AgentHookConfigHermesYAML
	AgentHookConfigKiroSettings    = protectedsets.AgentHookConfigKiroSettings
)

type AgentHookConfigProjectFile = protectedsets.AgentHookConfigProjectFile

var AgentHookConfigProjectFiles = protectedsets.AgentHookConfigProjectFiles

type AgentHookConfigHomeFile = protectedsets.AgentHookConfigHomeFile

var AgentHookConfigHomeFiles = protectedsets.AgentHookConfigHomeFiles

// NamedProjectHookConfigFiles are the project hook files (AgentHookConfigProjectFiles)
// a shell statement run in cwd names as a plain argument of a move, install,
// sync or in-place edit (mv, install, rsync, sed), in any folder, cleaned: a
// write the shared registration reader then judges in a folder other than
// the working folder and its parents, the only ones a caller's registration
// set lists, takes the verdict cp and the same write from inside that folder
// get. A word with an = is read after its first one (--target-directory=D
// names no file, --suffix=X none either).
func NamedProjectHookConfigFiles(command, cwd, home string) []string {
	if !filepath.IsAbs(cwd) || !namesProjectHookConfigFile(command) {
		return nil
	}
	file, ok := parseShell(command)
	if !ok {
		return nil
	}
	fold := runtime.GOOS == "darwin" || runtime.GOOS == "windows"
	var out []string
	add := func(name string) {
		if name == "" || strings.IndexByte(name, 0) >= 0 {
			return
		}
		placed := filepath.Clean(OperandPath(name, cwd))
		if !filepath.IsAbs(placed) {
			return
		}
		slashed := filepath.ToSlash(placed)
		for _, project := range AgentHookConfigProjectFiles {
			if len(slashed) <= len(project.Suffix) {
				continue
			}
			tail := slashed[len(slashed)-len(project.Suffix):]
			if (tail == project.Suffix || fold && strings.EqualFold(tail, project.Suffix)) && !slices.Contains(out, placed) {
				out = append(out, placed)
				return
			}
		}
	}
	syntax.Walk(file, func(node syntax.Node) bool {
		call, ok := node.(*syntax.CallExpr)
		if !ok || len(call.Args) < 2 {
			return true
		}
		program, fixed := StaticWord(call.Args[0], home)
		switch programBase(program) {
		case "mv", "gmv", "install", "ginstall", "rsync", "sed", "gsed":
		default:
			return true
		}
		if !fixed {
			return true
		}
		for _, arg := range call.Args[1:] {
			if value, fixed := StaticWord(arg, home); fixed {
				if _, after, assigned := strings.Cut(value, "="); assigned {
					value = after
				}
				add(value)
			}
		}
		return true
	})
	return out
}

// SortOutputOperands are the files the sort calls of a shell statement run
// in cwd write (sortOutputFiles: -o, --output), placed as write operands:
// the hook config guard reads them as it reads the other writers' operands.
func SortOutputOperands(command, cwd, home string) []string {
	if !filepath.IsAbs(cwd) || !strings.Contains(command, "sort") {
		return nil
	}
	file, ok := parseShell(command)
	if !ok {
		return nil
	}
	var out []string
	syntax.Walk(file, func(node syntax.Node) bool {
		call, ok := node.(*syntax.CallExpr)
		if !ok || len(call.Args) < 2 {
			return true
		}
		words := make([]string, 0, len(call.Args))
		for _, arg := range call.Args {
			value, fixed := StaticWord(arg, home)
			if !fixed {
				return true
			}
			words = append(words, value)
		}
		if program := programBase(words[0]); program != "sort" && program != "gsort" {
			return true
		}
		files, _ := sortOutputFiles(words)
		for _, name := range files {
			if name == "" || strings.ContainsRune(name, 0) {
				continue
			}
			if path := OperandPath(name, cwd); rootedOperand(path) && !slices.Contains(out, path) {
				out = append(out, path)
			}
		}
		return true
	})
	return out
}

// namesProjectHookConfigFile is the cheap gate of NamedProjectHookConfigFiles:
// the command holds the last name of a project hook file.
func namesProjectHookConfigFile(command string) bool {
	lower := strings.ToLower(command)
	for _, project := range AgentHookConfigProjectFiles {
		if strings.Contains(lower, path.Base(project.Suffix)) {
			return true
		}
	}
	return false
}
