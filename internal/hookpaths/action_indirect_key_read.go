// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookpaths

import (
	"path"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/asciifold"
)

// actionLiteralIndirectPrivateKeyRead binds only paths written in this command.
// A producer's literal path can reach a pipe reader, and a literal assignment
// or Join-Path can reach a later reader. Evaluated or decoded command text is
// deliberately outside this proof.
func actionLiteralIndirectPrivateKeyRead(command, cwd, home string, dialect actionfacts.Dialect) bool {
	return actionLiteralIndirectPrivateKeyReadDepth(command, cwd, home, dialect, 0)
}

func actionLiteralIndirectPrivateKeyReadDepth(command, cwd, home string, dialect actionfacts.Dialect, depth int) bool {
	if depth >= 4 || len(command) > MaxPayloadBytes || strings.Contains(command, "<<") {
		return false
	}
	lower := strings.ToLower(command)
	if !strings.ContainsAny(command, "|=") && !strings.Contains(lower, "join-path") &&
		!strings.Contains(lower, "foreach") && !strings.Contains(lower, "new-psdrive") {
		return false
	}
	if !strings.Contains(lower, "cat") && !strings.Contains(lower, "content") &&
		!strings.Contains(lower, "gc") && !strings.Contains(lower, "type") &&
		!strings.Contains(lower, "head") && !strings.Contains(lower, "tail") &&
		!strings.Contains(lower, "base64") && !strings.Contains(lower, "new-psdrive") {
		return false
	}
	mode := keyReadMode(0)
	// A Git Bash call the POSIX grammar reads alone matches its patterns as
	// the POSIX shell does: * and ? skip a dot name (GAP-1717).
	if actionWindowsHome(home) && !actionGitBashReadsAlone(command, home, dialect) {
		mode = keyReadWindows
	}
	if strings.Contains(lower, "powershell") || strings.Contains(lower, "pwsh") {
		for _, body := range actionPowerShellLauncherBodies(command) {
			if body != "" && len(body) < len(command) &&
				actionLiteralIndirectPrivateKeyReadDepth(body, cwd, home, actionfacts.DialectPowerShell, depth+1) {
				return true
			}
		}
	}
	for _, grammar := range []actionWindowsGrammar{actionWindowsLiteralDollar, actionWindowsPlainGrammar | actionWindowsLiteralDollar} {
		scan := actionWindowsScan(command, grammar)
		if !scan.ok {
			continue
		}
		values := map[string]string{}
		reassigned := map[string]bool{}
		drives := map[string]string{}
		var producer string
		previousPipe := false
		for start := 0; start < len(scan.words); {
			end := start
			for end < len(scan.words) && !actionIndirectSeparator(scan.words[end]) {
				end++
			}
			words := append([]string(nil), scan.words[start:end]...)
			if len(words) > 0 {
				if name, root, ok := actionIndirectPSDrive(words, values, reassigned, cwd, home); ok {
					drives[name] = root
				}
				if actionIndirectForeachRead(words, values, reassigned, cwd, home, mode) {
					return true
				}
				if name, rhs, ok := actionIndirectAssignment(words); ok {
					delete(values, name)
					reassigned[name] = true
					if value, known := actionIndirectValue(rhs, values, reassigned, cwd, home); known {
						values[name] = value
					}
				} else {
					words = actionIndirectJoinWords(words, values, reassigned, cwd, home)
					for i, word := range words {
						if value, ok := actionIndirectDrivePath(word, drives); ok {
							if strings.HasPrefix(word, "${") &&
								actionPrivateKeyReadWords([]string{"cat", value}, cwd, home, mode, 0) {
								return true
							}
							word = value
						}
						if value, ok := actionIndirectValue([]string{word}, values, reassigned, cwd, home); ok {
							words[i] = value
						}
						if dialect == actionfacts.DialectPowerShell && mode&keyReadWindows == 0 {
							words[i] = strings.ReplaceAll(words[i], `\`, "/")
						}
					}
					if previousPipe && producer != "" && actionIndirectConsumerReads(words, producer, cwd, home, mode, dialect) {
						return true
					}
					if actionPrivateKeyReadWords(actionWindowsReaderWords(words), cwd, home, mode, 0) {
						return true
					}
					producer = actionIndirectProducer(words, cwd, home)
				}
			}
			previousPipe = end < len(scan.words) && scan.words[end] == "|"
			if !previousPipe {
				producer = ""
			}
			start = end + 1
		}
	}
	return false
}

func actionIndirectPSDrive(words []string, values map[string]string, reassigned map[string]bool, cwd, home string) (string, string, bool) {
	if len(words) < 7 || !strings.EqualFold(words[0], "New-PSDrive") {
		return "", "", false
	}
	fields := map[string]string{}
	for i := 1; i+1 < len(words); i++ {
		if strings.HasPrefix(words[i], "-") {
			fields[strings.ToLower(words[i])] = words[i+1]
			i++
		}
	}
	if !strings.EqualFold(fields["-psprovider"], "FileSystem") || len(fields["-name"]) != 1 {
		return "", "", false
	}
	root, ok := actionIndirectValue([]string{fields["-root"]}, values, reassigned, cwd, home)
	if !ok {
		return "", "", false
	}
	return strings.ToLower(fields["-name"]), root, true
}

func actionIndirectDrivePath(word string, drives map[string]string) (string, bool) {
	pathWord := strings.TrimSuffix(strings.TrimPrefix(word, "${"), "}")
	if len(pathWord) < 3 || pathWord[1] != ':' || pathWord[2] != '/' && pathWord[2] != '\\' {
		return "", false
	}
	root, ok := drives[strings.ToLower(pathWord[:1])]
	if !ok {
		return "", false
	}
	return strings.TrimRight(root, `/\`) + "/" + strings.TrimLeft(strings.ReplaceAll(pathWord[2:], `\`, "/"), "/"), true
}

func actionIndirectSeparator(word string) bool {
	switch word {
	case ";", "|", "||", "&", "&&":
		return true
	}
	return false
}

func actionIndirectAssignment(words []string) (string, []string, bool) {
	if len(words) >= 3 && words[1] == "=" {
		if name := actionIndirectName(words[0]); name != "" {
			return name, words[2:], true
		}
	}
	if len(words) == 1 {
		if eq := strings.IndexByte(words[0], '='); eq > 0 {
			if name := actionIndirectName(words[0][:eq]); name != "" {
				return name, []string{words[0][eq+1:]}, true
			}
		}
	}
	return "", nil, false
}

func actionIndirectName(word string) string {
	word = strings.TrimPrefix(word, "$")
	word = strings.Trim(word, "{}")
	lower := strings.ToLower(word)
	if envName, ok := strings.CutPrefix(lower, "env:"); ok && actionShellName(envName) {
		return "env:" + envName
	}
	if !actionShellName(word) {
		return ""
	}
	return lower
}

func actionIndirectValue(words []string, values map[string]string, reassigned map[string]bool, cwd, home string) (string, bool) {
	if len(words) == 4 && strings.EqualFold(words[0], "Join-Path") && strings.EqualFold(words[2], "-ChildPath") {
		words = []string{words[0], words[1], words[3]}
	}
	if len(words) == 3 && strings.EqualFold(words[0], "Join-Path") {
		parent, ok1 := actionIndirectValue(words[1:2], values, reassigned, cwd, home)
		child, ok2 := actionIndirectValue(words[2:3], values, reassigned, cwd, home)
		if ok1 && ok2 && !strings.HasPrefix(child, "/") && !actionWindowsHome(child) {
			return path.Clean(strings.TrimRight(parent, `/\`) + "/" + child), true
		}
		return "", false
	}
	if len(words) != 1 {
		return "", false
	}
	value := strings.Trim(words[0], "()")
	if value == "" || strings.ContainsAny(value, "\x00\r\n`\"'") {
		return "", false
	}
	if name := strings.TrimPrefix(value, "$"); name != value {
		name = strings.Trim(name, "{}")
		if bound, ok := values[strings.ToLower(name)]; ok {
			return bound, true
		}
	}
	if expanded, ok := actionIndirectHomePrefix(value, home, values, reassigned); ok {
		value = expanded
	}
	if strings.ContainsAny(value, "$%") {
		return "", false
	}
	if strings.HasPrefix(value, "~/") || strings.HasPrefix(value, `~\`) {
		return home + value[1:], true
	}
	return value, true
}

// actionIndirectHomePrefix expands PowerShell and Windows home/profile
// environment variable prefixes at the start of an indirect path operand
// (GAP-4330). Reassigned environment variables resolve to their assigned value
// or remain unknown instead of falling back to the caller home.
func actionIndirectHomePrefix(value, home string, values map[string]string, reassigned map[string]bool) (string, bool) {
	lower := asciifold.Lower(value)
	homeBase := strings.TrimRight(home, `/\`)
	matchPrefix := func(prefix string) (string, bool) {
		rest, ok := strings.CutPrefix(lower, prefix)
		if !ok || (rest != "" && rest[0] != '/' && rest[0] != '\\') {
			return "", false
		}
		return value[len(prefix):], true
	}
	for _, entry := range []struct {
		prefix string
		guards []string
	}{
		{"$home", []string{"home"}},
		{"${home}", []string{"home"}},
		{"$env:home", []string{"env:home"}},
		{"${env:home}", []string{"env:home"}},
	} {
		if suffix, ok := matchPrefix(entry.prefix); ok {
			for _, g := range entry.guards {
				if reassigned[g] {
					if bound, has := values[g]; has {
						return strings.TrimRight(bound, `/\`) + suffix, true
					}
					return "", false
				}
			}
			return homeBase + suffix, true
		}
	}
	if !actionWindowsHome(home) {
		return "", false
	}
	for _, entry := range []struct {
		prefix string
		sub    string
		guards []string
	}{
		{"$env:userprofile", "", []string{"env:userprofile"}},
		{"${env:userprofile}", "", []string{"env:userprofile"}},
		{"%userprofile%", "", []string{"env:userprofile"}},
		{"%homedrive%%homepath%", "", []string{"env:homedrive", "env:homepath"}},
		{"$env:homedrive$env:homepath", "", []string{"env:homedrive", "env:homepath"}},
		{"${env:homedrive}${env:homepath}", "", []string{"env:homedrive", "env:homepath"}},
		{"${env:homedrive}$env:homepath", "", []string{"env:homedrive", "env:homepath"}},
		{"$env:homedrive${env:homepath}", "", []string{"env:homedrive", "env:homepath"}},
		{"$env:appdata", "/AppData/Roaming", []string{"env:appdata"}},
		{"${env:appdata}", "/AppData/Roaming", []string{"env:appdata"}},
		{"%appdata%", "/AppData/Roaming", []string{"env:appdata"}},
		{"$env:localappdata", "/AppData/Local", []string{"env:localappdata"}},
		{"${env:localappdata}", "/AppData/Local", []string{"env:localappdata"}},
		{"%localappdata%", "/AppData/Local", []string{"env:localappdata"}},
	} {
		if suffix, ok := matchPrefix(entry.prefix); ok {
			for _, g := range entry.guards {
				if reassigned[g] {
					if len(entry.guards) == 1 {
						if bound, has := values[g]; has {
							return strings.TrimRight(bound, `/\`) + suffix, true
						}
					}
					return "", false
				}
			}
			return homeBase + entry.sub + suffix, true
		}
	}
	return "", false
}

// actionPowerShellCommandWordsBody extracts the -Command/-c script body from a
// powershell/pwsh invocation word list, skipping standard launcher options
// without decoding -EncodedCommand payloads (GAP-4330).
func actionPowerShellCommandWordsBody(words []string) (string, bool) {
	if len(words) < 3 {
		return "", false
	}
	switch programBase(words[0]) {
	case "powershell", "pwsh":
	default:
		return "", false
	}
	for i := 1; i < len(words); i++ {
		flag := strings.ToLower(words[i])
		switch flag {
		case "-c", "-command":
			if i+1 >= len(words) {
				return "", false
			}
			body := strings.TrimSpace(strings.Join(words[i+1:], " "))
			body = strings.ReplaceAll(body, "`\"", "\"")
			return body, body != ""
		case "-nop", "-noprofile", "-noni", "-noninteractive", "-nol", "-nologo",
			"-noe", "-noexit", "-sta", "-mta", "-l", "-login":
		case "-ep", "-executionpolicy", "-w", "-windowstyle", "-if", "-inputformat",
			"-of", "-outputformat", "-v", "-version", "-wd", "-workingdirectory",
			"-configurationname", "-custompipename", "-settingsfile":
			i++
		default:
			return "", false
		}
	}
	return "", false
}

// actionPowerShellLauncherBodies extracts script bodies passed to powershell or
// pwsh -Command in command across PowerShell, plain, and backslash-escaped
// double-quote scanning grammars (GAP-4330).
func actionPowerShellLauncherBodies(command string) []string {
	grammars := []actionWindowsGrammar{0, actionWindowsPlainGrammar}
	if strings.Contains(command, `\"`) {
		grammars = append(grammars, actionWindowsPlainGrammar|actionWindowsBackslashEscapes)
	}
	var bodies []string
	seen := map[string]bool{}
	for _, grammar := range grammars {
		scan := actionWindowsScan(command, grammar)
		if !scan.ok {
			continue
		}
		for start := 0; start < len(scan.words); {
			end := start
			for end < len(scan.words) && !actionIndirectSeparator(scan.words[end]) {
				end++
			}
			stmt := actionWindowsReaderWords(scan.words[start:end])
			if body, ok := actionPowerShellCommandWordsBody(stmt); ok && !seen[body] {
				seen[body] = true
				bodies = append(bodies, body)
			}
			start = end + 1
		}
	}
	return bodies
}

func actionIndirectJoinWords(words []string, values map[string]string, reassigned map[string]bool, cwd, home string) []string {
	for i := 0; i+2 < len(words); i++ {
		if !strings.EqualFold(strings.TrimPrefix(words[i], "("), "Join-Path") {
			continue
		}
		if value, ok := actionIndirectValue([]string{"Join-Path", words[i+1], strings.TrimSuffix(words[i+2], ")")}, values, reassigned, cwd, home); ok {
			words = append(words[:i], append([]string{value}, words[i+3:]...)...)
		}
	}
	return words
}

func actionIndirectProducer(words []string, cwd, home string) string {
	if len(words) < 2 {
		return ""
	}
	switch programBase(words[0]) {
	case "ls", "get-childitem", "gci", "dir":
		for _, word := range words[1:] {
			if !strings.HasPrefix(word, "-") && word != "" {
				return word
			}
		}
	}
	return ""
}

func actionIndirectConsumerReads(words []string, source, cwd, home string, mode keyReadMode, dialect actionfacts.Dialect) bool {
	if dialect == actionfacts.DialectPowerShell && mode&keyReadWindows == 0 {
		source = strings.ReplaceAll(source, `\`, "/")
	}
	if !actionPrivateKeyReadWords([]string{"cat", source}, cwd, home, mode, 0) {
		return false
	}
	if len(words) == 0 {
		return false
	}
	switch programBase(words[0]) {
	case "get-content", "gc":
		return actionIndirectBarePSReader(words)
	case "cat", "type":
		return dialect == actionfacts.DialectPowerShell && actionIndirectBarePSReader(words)
	case "xargs":
		for _, word := range words[1:] {
			if strings.HasPrefix(word, "-") || word == "1" {
				continue
			}
			return actionPrivateKeyReadWords([]string{word, source}, cwd, home, mode, 0)
		}
	case "foreach-object", "%":
		for i := 1; i+1 < len(words); i++ {
			if actionPrivateKeyReadWords([]string{words[i], source}, cwd, home, mode, 0) &&
				strings.Trim(words[i+1], "{}") == "$_" {
				return true
			}
		}
	}
	return false
}

// A PowerShell content reader accepts pipeline paths when it has no explicit
// path operand. Only options that do not supply a path are set aside here.
func actionIndirectBarePSReader(words []string) bool {
	for i := 1; i < len(words); i++ {
		switch strings.ToLower(words[i]) {
		case "-raw", "-force", "-wait":
		case "-encoding", "-readcount", "-totalcount", "-tail", "-stream", "-delimiter", "-erroraction":
			i++
			if i >= len(words) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func actionIndirectForeachRead(words []string, values map[string]string, reassigned map[string]bool, cwd, home string, mode keyReadMode) bool {
	if len(words) < 8 || !strings.EqualFold(words[0], "foreach") || !strings.EqualFold(words[2], "in") {
		return false
	}
	name := actionIndirectName(strings.TrimPrefix(words[1], "("))
	if name == "" {
		return false
	}
	for i := 3; i+1 < len(words); i++ {
		if !strings.EqualFold(words[i], "Get-ChildItem") && !strings.EqualFold(words[i], "gci") && words[i] != "ls" {
			continue
		}
		path, ok := actionIndirectValue([]string{strings.TrimSuffix(words[i+1], ")")}, values, reassigned, cwd, home)
		if !ok {
			return false
		}
		for j := i + 2; j+1 < len(words); j++ {
			if strings.Trim(words[j+1], "{}") == "$"+name &&
				actionPrivateKeyReadWords([]string{words[j], path}, cwd, home, mode, 0) {
				return true
			}
		}
	}
	return false
}
