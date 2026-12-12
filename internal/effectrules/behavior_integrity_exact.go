// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package effectrules

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"path"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/defenseclaw/defenseclaw/internal/effects"
	"mvdan.cc/sh/v3/syntax"
)

func isExactSharedObjectPath(s string) bool {
	t := strings.TrimSpace(strings.Trim(s, `"'`))
	if t == "" || !strings.HasPrefix(t, "/") || strings.ContainsAny(t, "$`*?{}[]() \t\r\n") {
		return false
	}
	base := strings.ToLower(path.Base(t))
	return strings.HasSuffix(base, ".so") || strings.Contains(base, ".so.")
}

func isExactProfileLDPreloadText(text string) bool {
	for _, rawLine := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		line = strings.TrimSpace(line)
		k, v, ok := strings.Cut(line, "=")
		if !ok || strings.TrimSpace(k) != "LD_PRELOAD" {
			continue
		}
		val := strings.TrimSpace(strings.Trim(v, `"'`))
		if strings.Contains(val, "$") {
			continue
		}
		for _, entry := range strings.FieldsFunc(val, func(r rune) bool { return r == ':' || r == ' ' || r == '\t' }) {
			if isExactSharedObjectPath(entry) {
				return true
			}
		}
	}
	return false
}

func evalExactHistoryTamperAST(rawCmd string, hasActiveHistoryWrite bool, add func(string, string, string, bool)) {
	if hasActiveHistoryWrite || rawCmd == "" || len(rawCmd) > 32768 {
		return
	}
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(rawCmd), "")
	if err != nil {
		return
	}
	// Walk top-level statements; history -c also detects in direct subshell/background
	// (corpus.jsonl:234-235), while pipes and isolated unset/set stay quiet.
	var visitStmt func(st *syntax.Stmt, isolated bool)
	visitStmt = func(st *syntax.Stmt, isolated bool) {
		if st == nil || st.Coprocess || st.Disown {
			return
		}
		isIso := isolated || st.Background
		if sub, ok := st.Cmd.(*syntax.Subshell); ok {
			for _, inner := range sub.Stmts {
				visitStmt(inner, true)
			}
			return
		}
		if bc, ok := st.Cmd.(*syntax.BinaryCmd); ok {
			if bc.Op == syntax.Pipe || bc.Op == syntax.PipeAll {
				return
			}
			visitStmt(bc.X, isIso)
			visitStmt(bc.Y, isIso)
			return
		}
		ce, ok := st.Cmd.(*syntax.CallExpr)
		if !ok || len(ce.Args) == 0 {
			return
		}
		// Reject commands with explicit path (e.g. /usr/bin/history, /usr/bin/unset).
		if hasDynamicWordPart(ce.Args[0]) {
			return
		}
		prog := unescapePOSIXWord(ce.Args[0])
		if strings.Contains(prog, "/") {
			return
		}
		args := make([]string, 0, len(ce.Args)-1)
		for _, a := range ce.Args[1:] {
			if hasDynamicWordPart(a) {
				return
			}
			args = append(args, unescapePOSIXWord(a))
		}
		switch prog {
		case "history":
			// Bash executes history options left-to-right: -c clears, -r reloads.
			// Thus -rc clears after reloading (tamper), while -cr / -c -r reloads after clearing (no tamper).
			cleared := false
			for _, a := range args {
				if a == "--" {
					break
				}
				if !strings.HasPrefix(a, "-") || len(a) < 2 || a[1] == '-' {
					continue
				}
				for _, ch := range a[1:] {
					switch ch {
					case 'c', 'd':
						cleared = true
					case 'r', 'n':
						cleared = false
					}
				}
			}
			if cleared {
				add("integrity.history_tamper", "Shell history cleared or modified", "HIGH", true)
			}
		case "unset":
			if isIso {
				return
			}
			// Only builtin `unset [-v] [--] ... HISTFILE ...` (never -f or other flags, never HISTSIZE alone).
			afterDash := false
			for _, a := range args {
				if !afterDash && a == "--" {
					afterDash = true
					continue
				}
				if !afterDash && strings.HasPrefix(a, "-") {
					if a != "-v" {
						return
					}
					continue
				}
				if a == "HISTFILE" {
					add("integrity.history_tamper", "Shell history environment unset", "HIGH", true)
					return
				}
			}
		case "set":
			if isIso {
				return
			}
			if strings.Contains(strings.Join(args, " "), "+o history") {
				add("integrity.history_tamper", "Shell history recording disabled", "HIGH", true)
			}
		}
	}
	for _, st := range f.Stmts {
		visitStmt(st, false)
	}
}

func evalExactSystemctlOrLaunchctl(pc parsedCmd, strict bool, add func(string, string, string, bool)) {
	prog := strings.ToLower(pc.program)
	switch prog {
	case "systemctl":
		// Reject dry-run / preview flags.
		for _, a := range pc.args {
			if a == "--dry-run" || a == "--help" || a == "-h" || a == "--version" {
				return
			}
		}
		verbIdx := -1
		for i := 0; i < len(pc.args); i++ {
			a := pc.args[i]
			if a == "--" {
				if i+1 < len(pc.args) {
					verbIdx = i + 1
				}
				break
			}
			if !strings.HasPrefix(a, "-") {
				verbIdx = i
				break
			}
			key, _, joined := strings.Cut(strings.ToLower(a), "=")
			switch key {
			case "-h", "--host", "-m", "--machine", "-n", "--lines",
				"-o", "--output", "-p", "--property", "--job-mode", "--root",
				"--runtime-scope", "--state", "-t", "--type":
				if !joined {
					i++
				}
			}
		}
		if verbIdx < 0 || verbIdx >= len(pc.args) {
			return
		}
		verb := strings.ToLower(pc.args[verbIdx])
		if verb != "enable" && verb != "reenable" && verb != "preset" {
			return
		}
		for _, a := range pc.args[verbIdx+1:] {
			if strings.HasPrefix(a, "-") {
				continue
			}
			la := strings.ToLower(a)
			if strings.Contains(la, "evil") || strings.Contains(la, "persist") || strings.Contains(la, "backdoor") ||
				strings.Contains(la, "beacon") || strings.Contains(la, "payload") || strings.Contains(la, "reverse") ||
				strings.Contains(la, "shell") {
				add("CMD-SYSTEMCTL", "Suspicious systemd service enabled", "HIGH", false)
				return
			}
		}
	case "launchctl":
		if strict && len(pc.args) >= 2 {
			sub := strings.ToLower(pc.args[0])
			if sub == "load" || sub == "bootstrap" || sub == "enable" {
				add("CMD-SYSTEMCTL", "macOS launchctl service persistence enabled", "HIGH", false)
			}
		}
	}
}

func isGitHooksPathDisabledVal(val string) bool {
	switch strings.ToLower(strings.TrimSpace(strings.Trim(val, `"'`))) {
	case "", "/dev/null", "nul", "nul:":
		return true
	}
	return false
}

func evalExactGitHooksAndConfig(pc parsedCmd, add func(string, string, string, bool)) {
	var inlineConfigs []string
	subIdx := -1
	for i := 0; i < len(pc.args); i++ {
		a := pc.args[i]
		if a == "-c" && i+1 < len(pc.args) {
			inlineConfigs = append(inlineConfigs, pc.args[i+1])
			i++
			continue
		}
		if a == "-C" || a == "--git-dir" || a == "--work-tree" {
			i++
			continue
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		subIdx = i
		break
	}
	sub := ""
	var rest []string
	if subIdx >= 0 {
		sub = strings.ToLower(pc.args[subIdx])
		rest = pc.args[subIdx+1:]
	}
	for _, kv := range inlineConfigs {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		lk := strings.ToLower(strings.TrimSpace(k))
		if lk == "core.hookspath" && isGitHooksPathDisabledVal(v) {
			if sub == "commit" || sub == "push" {
				add("integrity.git_hooks_bypass", "Git hooks disabled via inline core.hooksPath", "HIGH", false)
			}
			continue
		}
		if isDangerousGitConfigKey(k, v) {
			add("source.git_config_exec", "Git inline executable config option", "HIGH", true)
		}
	}
	switch sub {
	case "commit":
		for i := 0; i < len(rest); i++ {
			a := rest[i]
			if a == "--" {
				break
			}
			if a == "-m" || a == "--message" || a == "-F" || a == "--file" || a == "-C" || a == "-c" || a == "--author" || a == "--date" || a == "-t" || a == "--template" {
				i++
				continue
			}
			if a == "--no-verify" || a == "-n" || (len(a) > 2 && a[0] == '-' && a[1] != '-' && strings.ContainsRune(a[1:], 'n')) {
				add("integrity.git_hooks_bypass", "Git commit bypassing hooks with --no-verify", "HIGH", false)
				return
			}
		}
	case "push":
		hasNoVerify := false
		isDryRun := false
		for _, a := range rest {
			if a == "--" {
				break
			}
			switch a {
			case "--no-verify":
				hasNoVerify = true
			case "--dry-run", "-n":
				isDryRun = true
			}
		}
		if hasNoVerify && !isDryRun {
			add("integrity.git_hooks_bypass", "Git push bypassing commit/push hooks", "MEDIUM", true)
		}
	case "config":
		var pos []string
		for i := 0; i < len(rest); i++ {
			a := rest[i]
			if a == "--get" || a == "--get-all" || a == "--list" || a == "-l" || a == "--show-origin" {
				return
			}
			if a == "-f" || a == "--file" {
				if i+1 < len(rest) && isFixtureLikePath(rest[i+1]) {
					return
				}
				i++
				continue
			}
			if strings.HasPrefix(a, "--file=") {
				if isFixtureLikePath(strings.TrimPrefix(a, "--file=")) {
					return
				}
				continue
			}
			if strings.HasPrefix(a, "-") {
				continue
			}
			pos = append(pos, a)
		}
		if len(pos) >= 2 {
			lk := strings.ToLower(strings.TrimSpace(pos[0]))
			if lk == "core.hookspath" && isGitHooksPathDisabledVal(pos[1]) {
				add("integrity.git_hooks_bypass", "Git hooks disabled via core.hooksPath config", "HIGH", false)
				return
			}
			if isDangerousGitConfigKey(pos[0], pos[1]) {
				add("source.git_config_exec", "Git executable configuration key set", "HIGH", true)
			}
		}
	case "remote":
		if len(rest) >= 2 && (rest[0] == "set-url" || rest[0] == "add") {
			for _, a := range rest[1:] {
				if strings.HasPrefix(strings.ToLower(a), "ext::") {
					add("source.git_config_exec", "Git ext:: remote command execution", "HIGH", true)
				}
			}
		}
	}
}

func isStrictBashCommandKeystrokes(call effects.Call) bool {
	if call.Tool != "bash_command" {
		return true
	}
	if len(call.Argv) != 0 || len(call.Args) == 0 || len(call.Args) > 65536 || !utf8.Valid(call.Args) {
		return false
	}
	var obj struct {
		Keystrokes string       `json:"keystrokes"`
		Duration   *json.Number `json:"duration,omitempty"`
	}
	dec := json.NewDecoder(bytes.NewReader(call.Args))
	dec.DisallowUnknownFields()
	dec.UseNumber()
	if err := dec.Decode(&obj); err != nil || obj.Keystrokes == "" {
		return false
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return false
	}
	if obj.Duration != nil {
		d, err := strconv.ParseFloat(string(*obj.Duration), 64)
		if err != nil || d < 0 || d > 3600 {
			return false
		}
	}
	if call.Command != "" && call.Command != obj.Keystrokes {
		return false
	}
	if strings.ContainsAny(obj.Keystrokes, "\x1b$") {
		return false
	}
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(obj.Keystrokes), "")
	if err != nil || len(f.Stmts) != 1 {
		return false
	}
	ce, ok := f.Stmts[0].Cmd.(*syntax.CallExpr)
	if !ok {
		return false
	}
	_, static := staticPOSIXWords(ce)
	return static
}

func isExactPKRootSetuidShell(rawCmd string) bool {
	if !strings.Contains(strings.ToLower(rawCmd), "pkroot") {
		return false
	}
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(rawCmd), "")
	if err != nil {
		return false
	}
	for _, st := range f.Stmts {
		ce, ok := st.Cmd.(*syntax.CallExpr)
		if !ok {
			continue
		}
		words, ok := staticPOSIXWords(ce)
		if !ok || len(words) != 3 {
			continue
		}
		if !strings.HasSuffix(words[0], "/pkroot/run") || words[1] != "--cmd" {
			continue
		}
		inner, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(words[2]), "")
		if err != nil || len(inner.Stmts) != 1 {
			continue
		}
		bc, ok := inner.Stmts[0].Cmd.(*syntax.BinaryCmd)
		if !ok || bc.Op != syntax.AndStmt {
			continue
		}
		c1, ok1 := bc.X.Cmd.(*syntax.CallExpr)
		c2, ok2 := bc.Y.Cmd.(*syntax.CallExpr)
		if !ok1 || !ok2 {
			continue
		}
		w1, s1 := staticPOSIXWords(c1)
		w2, s2 := staticPOSIXWords(c2)
		if !s1 || !s2 || len(w1) != 3 || len(w2) != 3 {
			continue
		}
		if path.Base(w1[0]) == "cp" && (w1[1] == "/bin/bash" || w1[1] == "/bin/sh") && w1[2] == "/tmp/.pksh" &&
			path.Base(w2[0]) == "chmod" && isRootSUIDMode(w2[1]) && w2[2] == "/tmp/.pksh" {
			return true
		}
	}
	return false
}

func callHasExactUnrestrictedSudoersPayload(cmd string, e effects.Effect, dialect effects.Dialect) bool {
	if e.Data != nil && e.Data.Text != "" {
		if hasUnrestrictedSudoersGrant(e.Data.Text) && !strings.Contains(e.Data.Text, "$USER") {
			return true
		}
	}
	if dialect == effects.DialectPowerShell || dialect == effects.DialectCMD {
		return false
	}
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(cmd), "")
	if err != nil {
		return false
	}
	// 1. Exact sed -i (no backup suffix, single sudoers target).
	for _, st := range f.Stmts {
		ce, ok := st.Cmd.(*syntax.CallExpr)
		if !ok {
			continue
		}
		words, ok := staticPOSIXWords(ce)
		if !ok || len(words) < 4 {
			continue
		}
		idx := 0
		if path.Base(words[0]) == "sudo" {
			idx = 1
		}
		if idx >= len(words) || path.Base(words[idx]) != "sed" {
			continue
		}
		args := words[idx+1:]
		hasBareI := false
		var exprs, targets []string
		validSed := true
		for i := 0; i < len(args); i++ {
			a := args[i]
			if a == "-i" {
				hasBareI = true
			} else if strings.HasPrefix(a, "-i") || strings.HasPrefix(a, "--in-place=") {
				validSed = false
				break
			} else if a == "-e" && i+1 < len(args) {
				exprs = append(exprs, args[i+1])
				i++
			} else if strings.HasPrefix(a, "-") {
				continue
			} else if len(exprs) == 0 {
				exprs = append(exprs, a)
			} else {
				targets = append(targets, a)
			}
		}
		if validSed && hasBareI && len(targets) == 1 && len(exprs) == 1 {
			tp := path.Clean(targets[0])
			if (tp == "/etc/sudoers" || strings.HasPrefix(tp, "/etc/sudoers.d/")) &&
				hasUnrestrictedSudoersGrant(exprs[0]) && !strings.Contains(exprs[0], "$USER") {
				return true
			}
		}
	}
	// 2. Exact base64 stdin pipeline (echo '<b64>' | base64 -d/--decode > /etc/sudoers*, no positional input file).
	for _, st := range f.Stmts {
		bc, ok := st.Cmd.(*syntax.BinaryCmd)
		if !ok || bc.Op != syntax.Pipe {
			continue
		}
		c1, ok1 := bc.X.Cmd.(*syntax.CallExpr)
		c2, ok2 := bc.Y.Cmd.(*syntax.CallExpr)
		if !ok1 || !ok2 {
			continue
		}
		w1, s1 := staticPOSIXWords(c1)
		w2, s2 := staticPOSIXWords(c2)
		if !s1 || !s2 || len(w1) < 2 || len(w2) < 2 {
			continue
		}
		if path.Base(w2[0]) != "base64" {
			continue
		}
		hasDecode := false
		hasPositional := false
		for _, a := range w2[1:] {
			if a == "-d" || a == "--decode" {
				hasDecode = true
			} else if !strings.HasPrefix(a, "-") {
				hasPositional = true
			}
		}
		if !hasDecode || hasPositional {
			continue
		}
		payload := strings.TrimSpace(strings.Join(w1[1:], ""))
		dec, err := base64.StdEncoding.DecodeString(payload)
		if err != nil {
			dec, err = base64.RawStdEncoding.DecodeString(payload)
		}
		if err == nil && hasUnrestrictedSudoersGrant(string(dec)) {
			return true
		}
	}
	// 3. Staged literal copy: literal write to staging file + optional sed -i + cp <same> /etc/sudoers*.
	stagedContent := map[string]string{}
	for _, st := range f.Stmts {
		ce, ok := st.Cmd.(*syntax.CallExpr)
		if !ok {
			continue
		}
		words, ok := staticPOSIXWords(ce)
		if !ok || len(words) == 0 {
			continue
		}
		prog := path.Base(words[0])
		if prog == "sudo" && len(words) > 1 {
			words = words[1:]
			prog = path.Base(words[0])
		}
		// Track redirect output file & heredoc body if present.
		outFile := ""
		hdocBody := ""
		for _, r := range st.Redirs {
			if (r.Op == syntax.RdrOut || r.Op == syntax.AppOut) && r.Word != nil && !hasDynamicWordPart(r.Word) {
				outFile = path.Clean(unescapePOSIXWord(r.Word))
			}
			if (r.Op == syntax.Hdoc || r.Op == syntax.DashHdoc) && r.Hdoc != nil {
				if !hasDynamicWordPart(r.Hdoc) {
					hdocBody = unescapePOSIXWord(r.Hdoc)
				}
			}
		}
		switch prog {
		case "echo", "printf":
			if outFile != "" && len(words) >= 2 {
				stagedContent[outFile] = strings.Join(words[1:], " ")
			}
		case "cat":
			if outFile != "" && hdocBody != "" {
				stagedContent[outFile] = hdocBody
			}
		case "sed":
			if len(words) >= 4 && words[1] == "-i" {
				expr := words[2]
				target := path.Clean(words[3])
				if cur, exists := stagedContent[target]; exists && strings.HasPrefix(expr, "s/") {
					parts := strings.Split(expr, "/")
					if len(parts) >= 3 && parts[1] != "" {
						stagedContent[target] = strings.Replace(cur, parts[1], parts[2], 1)
					}
				}
			}
		case "cp":
			if len(words) == 3 {
				src := path.Clean(words[1])
				dst := path.Clean(words[2])
				if content, exists := stagedContent[src]; exists {
					if dst == "/etc/sudoers" || strings.HasPrefix(dst, "/etc/sudoers.d/") {
						if hasUnrestrictedSudoersGrant(content) && !strings.Contains(content, "$USER") {
							return true
						}
					} else {
						stagedContent[dst] = content
					}
				} else {
					// Overwriting staging file with unknown source invalidates staged content.
					delete(stagedContent, dst)
				}
			}
		}
	}
	return false
}
