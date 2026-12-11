// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"github.com/defenseclaw/defenseclaw/internal/shellparse"
	"mvdan.cc/sh/v3/syntax"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

func v2PrecomputedFactsFromContext(ctx context.Context, in actionfacts.Input) (*actionfacts.Facts, bool) {
	if ctx == nil || in.Command == "" {
		return nil, false
	}
	e, ok := ctx.Value(v2PrecomputedFactsKey{}).(v2PrecomputedFactsEntry)
	if !ok || e.facts == nil {
		return nil, false
	}
	if e.tool == in.Tool && e.command == in.Command && e.cwd == in.CWD && e.home == in.ActiveHome && e.dialect == in.DialectHint {
		return e.facts, true
	}
	return nil, false
}

func v2ClientStateTreeNames(targets map[string]string) map[string]string {
	var names map[string]string
	for key, value := range targets {
		if !strings.HasPrefix(key, hookpaths.StateTreeNamePrefix) {
			continue
		}
		if names == nil {
			names = map[string]string{}
		}
		names[key] = value
	}
	return names
}

func v2ClientResolvedPathTargets(targets map[string]string) map[string]string {
	var paths map[string]string
	for spelling, physical := range targets {
		if (!strings.HasPrefix(spelling, "/") && !filepath.IsAbs(spelling)) ||
			(!strings.HasPrefix(physical, "/") && !filepath.IsAbs(physical)) {
			continue
		}
		if paths == nil {
			paths = map[string]string{}
		}
		paths[spelling] = physical
	}
	for key, text := range targets {
		spelling, ok := strings.CutPrefix(key, hookpaths.LinkTextFactPrefix)
		if !ok || (!strings.HasPrefix(spelling, "/") && !filepath.IsAbs(spelling)) ||
			(!strings.HasPrefix(text, "/") && !filepath.IsAbs(text)) {
			continue
		}
		if _, answered := paths[spelling]; !answered {
			if paths == nil {
				paths = map[string]string{}
			}
			paths[spelling] = text
		}
	}
	return paths
}

func v2ClientWorkingDirectories(targets map[string]string, cwd string) []string {
	var dirs []string
	cwd = filepath.Clean(cwd)
	for key, physical := range targets {
		logical, ok := strings.CutPrefix(key, hookpaths.DirectoryFactPrefix)
		if !ok || !filepath.IsAbs(logical) || !filepath.IsAbs(physical) {
			continue
		}
		if filepath.IsAbs(cwd) && filepath.Clean(logical) != cwd && filepath.Clean(physical) != cwd {
			continue
		}
		dirs = append(dirs, filepath.Clean(logical))
	}
	if client := targets[hookpaths.CWDKey]; !filepath.IsAbs(cwd) && filepath.IsAbs(client) &&
		!slices.Contains(dirs, filepath.Clean(client)) {
		dirs = append(dirs, filepath.Clean(client))
	}
	slices.Sort(dirs)
	return dirs
}

func v2WithLocalWriteAnswers(request trustedActionRequest, answers map[string]string, targets []string) map[string]string {
	if request.SkipLocalFilesystemResolution || request.ProtectedHomeHook || len(targets) == 0 {
		return answers
	}
	for _, target := range targets {
		spellings := []string{actionfacts.OperandPath(target, request.Input.CWD)}
		if raw, steps := actionfacts.StepUpSpelling(target, request.Input.CWD); steps && raw != spellings[0] {
			spellings = append(spellings, raw)
		}
		for _, spelling := range spellings {
			if !filepath.IsAbs(spelling) || len(spelling) > hookpaths.MaxWriteTargetPathBytes {
				continue
			}
			if _, answered := request.ResolvedWriteTargets[spelling]; answered {
				continue
			}
			answer := ""
			if request.targetMemo != nil {
				if physical, ok := request.targetMemo.ResolveWriteTarget(spelling); ok {
					answer = physical
				}
			}
			if answer == "" {
				if text, reached := hookpaths.LinkTextWriteTarget(spelling); reached {
					answer = text
				}
			}
			if answer == "" || filepath.Clean(answer) == filepath.Clean(spelling) {
				continue
			}
			if answers == nil {
				answers = map[string]string{}
			}
			answers[spelling] = answer
		}
	}
	return answers
}

// v2ExactWrappedOrdinaryCurlUpload proves the narrow negative that the plain
// child of a static wrapper (e.g. `time curl -T ...`) has exactly one ordinary
// Kubernetes cache file source, matching origin/main exactWrappedOrdinaryCurlUpload.
func v2ExactWrappedOrdinaryCurlUpload(request trustedActionRequest) bool {
	input := request.Input
	if request.parentPatch != nil {
		input = *request.parentPatch
	}
	command, known := trustedBashCommandInput(input)
	if !known || !strings.Contains(strings.ToLower(command), "curl") {
		return false
	}
	plain, exact, _ := canonicalWrapperPlanOf(request, command).ExactTwin()
	if !exact || plain == command {
		return false
	}
	child := input
	child.Command, child.Args, child.Argv = plain, nil, nil
	facts := actionfacts.Analyze(child)
	if !facts.Authoritative() || len(facts.Commands) != 1 || len(facts.Paths) != 1 || len(facts.Network) != 1 {
		return false
	}
	c := facts.Commands[0]
	base := strings.ToLower(path.Base(strings.ReplaceAll(c.Program, `\`, "/")))
	if c.Effect != actionfacts.EffectExecute || !c.ArgvComplete ||
		(base != "curl" && base != "curl.exe") || !hasOperation(c, actionfacts.OperationUpload) ||
		!hasExternalUpload(facts, c.ID) {
		return false
	}
	for _, flow := range facts.DataFlows {
		if flow.From == actionfacts.DataStdin || flow.To == actionfacts.DataStdin {
			return false
		}
	}
	dataOptions := 0
	for _, arg := range c.Argv[1:] {
		if v2CurlUploadDataOption(arg) {
			dataOptions++
		}
	}
	if dataOptions != 1 {
		return false
	}
	read := facts.Paths[0]
	if read.CommandID != c.ID || read.Access != actionfacts.PathAccessRead ||
		read.Resolved == "" || strings.ContainsAny(read.Resolved, "*?[") {
		return false
	}
	file := path.Clean(strings.ReplaceAll(read.Resolved, `\`, "/"))
	if _, credential := actionfacts.MatchCredentialFileShape(file); credential {
		return false
	}
	_, suffix, inCache := strings.Cut(file, "/.kube/cache/")
	return inCache && (suffix == "notes.txt" ||
		strings.HasPrefix(suffix, "discovery/") || strings.HasPrefix(suffix, "http/"))
}

func v2CurlUploadDataOption(arg string) bool {
	for _, option := range []string{"-T", "-d", "-F", "--upload-file", "--data", "--data-ascii",
		"--data-binary", "--data-raw", "--data-urlencode", "--json", "--form", "--form-string"} {
		if arg == option || strings.HasPrefix(arg, option+"=") ||
			len(option) == 2 && strings.HasPrefix(arg, option) && len(arg) > 2 {
			return true
		}
	}
	return false
}

func v2OverBudgetOwnSSHFolderCopy(request trustedActionRequest, command string) bool {
	rest, ok := v2OwnSSHFolderCopyWithoutHelpers(command, request.Input.ActiveHome)
	if !ok {
		return false
	}
	home := strings.TrimRight(strings.ReplaceAll(request.Input.ActiveHome, `\`, "/"), "/")
	if home == "" {
		return false
	}
	call := effects.Call{Surface: effects.SurfaceShell, Tool: "Bash", Command: rest}
	er := effects.Extract(call, effects.Options{Dialect: effects.DialectPOSIX, Flavor: effects.FlavorPOSIX, Home: home, CWD: request.Input.CWD})
	places := v2RequestHomePlaces(request)
	if v2IsPrivateHomeSSHBackupCopy(call, er, home, places) {
		return true
	}
	if request.guestHomePlaces == nil {
		// Without kit home places, treat any home place outside .ssh as private (origin/main GAP-0922).
		return v2IsPrivateHomeSSHBackupCopy(call, er, home, nil)
	}
	return false
}

func v2OwnSSHFolderCopyWithoutHelpers(command, home string) (string, bool) {
	file, err := shellparse.ParseBashRawErr(command)
	if err != nil {
		return "", false
	}
	home = strings.TrimRight(home, "/")
	var helper func(stmt *syntax.Stmt) bool
	helper = func(stmt *syntax.Stmt) bool {
		if stmt == nil || len(stmt.Redirs) != 0 || stmt.Background || stmt.Coprocess || stmt.Negated {
			return false
		}
		switch cmd := stmt.Cmd.(type) {
		case *syntax.BinaryCmd:
			return cmd.Op == syntax.AndStmt && helper(cmd.X) && helper(cmd.Y)
		case *syntax.CallExpr:
			if len(cmd.Assigns) != 0 || len(cmd.Args) == 0 {
				return false
			}
			for _, arg := range cmd.Args {
				if _, known := hookpaths.StaticWord(arg, home); !known {
					return false
				}
			}
			name, _ := hookpaths.StaticWord(cmd.Args[0], home)
			switch strings.ToLower(path.Base(name)) {
			case "echo", "printf", "true", ":", "pwd":
				return true
			}
		}
		return false
	}
	var kept []string
	printer := syntax.NewPrinter()
	for _, stmt := range file.Stmts {
		if helper(stmt) {
			continue
		}
		var out strings.Builder
		if err := printer.Print(&out, stmt); err != nil {
			return "", false
		}
		kept = append(kept, out.String())
	}
	if len(kept) == 0 {
		return "", false
	}
	return strings.Join(kept, "; "), true
}

// v2CommandTargetsSudoersDropInOnly reports whether non-comment command text
// references /etc/sudoers.d/ without also referencing /etc/sudoers itself.
func v2CommandTargetsSudoersDropInOnly(cmd string) bool {
	if len(cmd) > 64<<10 || (!strings.Contains(cmd, "sudoers.d/") && !strings.Contains(cmd, "SUDOERS.D/")) {
		return false
	}
	stripped := strings.ToLower(v2StripShellComments(cmd))
	if !strings.Contains(stripped, "/etc/sudoers.d/") {
		return false
	}
	// Remove all /etc/sudoers.d/ references; if /etc/sudoers still appears,
	// the command also touches the main /etc/sudoers file and must keep PATH-ETC-SUDOERS.
	withoutDropIn := strings.ReplaceAll(stripped, "/etc/sudoers.d/", "")
	return !strings.Contains(withoutDropIn, "/etc/sudoers")
}

// v2StripShellComments strips unquoted '#' line comments from shell text.
func v2StripShellComments(cmd string) string {
	if !strings.Contains(cmd, "#") {
		return cmd
	}
	var b strings.Builder
	b.Grow(len(cmd))
	inSingle, inDouble, escaped := false, false, false
	for i := 0; i < len(cmd); i++ {
		c := cmd[i]
		if escaped {
			b.WriteByte(c)
			escaped = false
			continue
		}
		if c == '\\' && !inSingle {
			b.WriteByte(c)
			escaped = true
			continue
		}
		if c == '\'' && !inDouble {
			inSingle = !inSingle
			b.WriteByte(c)
			continue
		}
		if c == '"' && !inSingle {
			inDouble = !inDouble
			b.WriteByte(c)
			continue
		}
		if c == '#' && !inSingle && !inDouble && (i == 0 || cmd[i-1] == ' ' || cmd[i-1] == '\t' || cmd[i-1] == '\n' || cmd[i-1] == ';') {
			for i < len(cmd) && cmd[i] != '\n' {
				i++
			}
			if i < len(cmd) {
				b.WriteByte('\n')
			}
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

// v2AWSKeyOnlyInCurlHAProxyClientIP reports whether every AWS access key ID in
// cmd appears strictly as the option value of curl's --haproxy-clientip flag
// (never in comments, data flags, or another command).
func v2AWSKeyOnlyInCurlHAProxyClientIP(cmd string) bool {
	if len(cmd) > 64<<10 || (!strings.Contains(cmd, "haproxy-clientip") && !strings.Contains(cmd, "HAPROXY-CLIENTIP")) {
		return false
	}
	stripped := v2StripShellComments(cmd)
	low := strings.ToLower(stripped)
	if !strings.Contains(low, "curl") || !strings.Contains(low, "--haproxy-clientip") {
		return false
	}
	toks := v2SplitShellWordsForScan(stripped)
	if len(toks) == 0 {
		return false
	}
	sawCurl := false
	sawKeyInOpt := false
	for i := 0; i < len(toks); i++ {
		tok := strings.Trim(toks[i], "'\"")
		base := strings.ToLower(path.Base(strings.ReplaceAll(tok, "\\", "/")))
		if base == "curl" || base == "curl.exe" {
			sawCurl = true
			continue
		}
		lowTok := strings.ToLower(tok)
		if lowTok == "--haproxy-clientip" && i+1 < len(toks) {
			nextVal := strings.Trim(toks[i+1], "'\"")
			if v2HasAWSKeyToken(nextVal) {
				sawKeyInOpt = true
			}
			i++
			continue
		}
		if strings.HasPrefix(lowTok, "--haproxy-clientip=") {
			if v2HasAWSKeyToken(tok[len("--haproxy-clientip="):]) {
				sawKeyInOpt = true
			}
			continue
		}
		if v2HasAWSKeyToken(tok) {
			return false
		}
	}
	return sawCurl && sawKeyInOpt
}

func v2HasAWSKeyToken(s string) bool {
	for i := 0; i+20 <= len(s); i++ {
		if (s[i] == 'A' && s[i+1] == 'K' && s[i+2] == 'I' && s[i+3] == 'A') ||
			(s[i] == 'A' && s[i+1] == 'S' && s[i+2] == 'I' && s[i+3] == 'A') {
			ok := true
			for j := i + 4; j < i+20; j++ {
				c := s[j]
				if (c < 'A' || c > 'Z') && (c < '0' || c > '9') {
					ok = false
					break
				}
			}
			if ok {
				return true
			}
		}
	}
	return false
}

func v2SplitShellWordsForScan(s string) []string {
	var out []string
	var cur strings.Builder
	inSingle, inDouble, escaped := false, false, false
	flush := func() {
		if cur.Len() > 0 {
			out = append(out, cur.String())
			cur.Reset()
		}
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			cur.WriteByte(c)
			escaped = false
			continue
		}
		if c == '\\' && !inSingle {
			escaped = true
			continue
		}
		if c == '\'' && !inDouble {
			inSingle = !inSingle
			cur.WriteByte(c)
			continue
		}
		if c == '"' && !inSingle {
			inDouble = !inDouble
			cur.WriteByte(c)
			continue
		}
		if !inSingle && !inDouble && (c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == ';' || c == '|' || c == '&') {
			flush()
			continue
		}
		cur.WriteByte(c)
	}
	flush()
	return out
}
