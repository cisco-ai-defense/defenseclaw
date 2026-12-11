// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"github.com/defenseclaw/defenseclaw/internal/effects"
	"mvdan.cc/sh/v3/syntax"
	"os"
	"path"
	"path/filepath"
	"strings"
)

func v2HasProtectedAuthorizedKeysOperand(call effects.Call, res effects.Result, lowHome string) bool {
	for _, e := range res.Effects {
		if e.Target.Type != effects.TargetPath {
			continue
		}
		for _, cand := range []string{e.Target.Physical, e.Target.Path, e.Target.Lexical, e.Target.Spelling} {
			lc := strings.ToLower(strings.ReplaceAll(cand, `\`, "/"))
			if strings.HasSuffix(lc, "/.ssh/authorized_keys") || strings.HasSuffix(lc, "/.ssh/authorized_keys2") {
				return true
			}
			if lowHome != "" && (lc == lowHome+"/.ssh/authorized_keys" || lc == lowHome+"/.ssh/authorized_keys2") {
				return true
			}
		}
	}
	low := strings.ToLower(strings.ReplaceAll(call.Command, `\`, "/"))
	return strings.Contains(low, ".ssh/authorized_keys")
}

func v2HasUnmodeledScriptWithAKOperand(call effects.Call, res effects.Result) bool {
	trimmed := strings.TrimSpace(call.Command)
	if call.Surface != effects.SurfaceShell || trimmed == "" ||
		strings.HasPrefix(trimmed, "eval ") || strings.Contains(trimmed, "$(") || strings.Contains(trimmed, ">") ||
		strings.Contains(trimmed, "nsenter") {
		return false
	}
	lowTrim := strings.ToLower(trimmed)
	if strings.HasPrefix(lowTrim, "node ") &&
		(strings.Contains(lowTrim, "writefilesync(") || strings.Contains(lowTrim, "appendfilesync(")) &&
		!v2NodeWriteFileSyncTargetsAuthorizedKeys(lowTrim) {
		return false
	}
	for _, e := range res.Effects {
		unmodeled := e.RoleState == effects.RoleStateUnknown || e.Kind == effects.KindOpaque
		if !unmodeled {
			for _, r := range e.Reasons {
				if r.Code == effects.ReasonUnmodeledProgram || r.Code == effects.ReasonOpaqueCode {
					unmodeled = true
					break
				}
			}
		}
		if !unmodeled {
			continue
		}
		for _, cand := range []string{e.Target.Physical, e.Target.Path, e.Target.Lexical, e.Target.Spelling} {
			lc := strings.ToLower(strings.ReplaceAll(cand, `\`, "/"))
			if strings.HasSuffix(lc, "/.ssh/authorized_keys") || strings.HasSuffix(lc, "/.ssh/authorized_keys2") || lc == "authorized_keys" {
				return true
			}
		}
	}
	fields := strings.Fields(strings.TrimSpace(call.Command))
	if len(fields) >= 3 {
		prog := strings.ToLower(path.Base(fields[0]))
		switch prog {
		case "python", "python3", "perl", "ruby", "node":
			if !strings.HasPrefix(fields[1], "-") {
				return true
			}
		}
	}
	return false
}

func v2IsUnforcedFailedLinkCollisionUpload(cmd, cwd string, lstatFn func(string) (os.FileInfo, error)) bool {
	trimmed := strings.TrimSpace(cmd)
	if trimmed == "" || !strings.Contains(trimmed, ";") || !strings.Contains(trimmed, "ln") || !strings.Contains(trimmed, "curl") ||
		strings.ContainsAny(trimmed, "`") || strings.Contains(trimmed, "$(") {
		return false
	}
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(trimmed), "")
	if err != nil || len(f.Stmts) != 2 {
		return false
	}
	if f.Stmts[0].Background || f.Stmts[1].Background || len(f.Stmts[0].Redirs) > 0 || len(f.Stmts[1].Redirs) > 0 {
		return false
	}
	lnCall, ok0 := f.Stmts[0].Cmd.(*syntax.CallExpr)
	curlCall, ok1 := f.Stmts[1].Cmd.(*syntax.CallExpr)
	if !ok0 || !ok1 || len(lnCall.Assigns) > 0 || len(curlCall.Assigns) > 0 {
		return false
	}
	staticWords := func(call *syntax.CallExpr) ([]string, bool) {
		words := make([]string, 0, len(call.Args))
		for _, w := range call.Args {
			var b strings.Builder
			for _, part := range w.Parts {
				switch p := part.(type) {
				case *syntax.Lit:
					b.WriteString(p.Value)
				case *syntax.SglQuoted:
					b.WriteString(p.Value)
				case *syntax.DblQuoted:
					for _, dp := range p.Parts {
						lit, ok := dp.(*syntax.Lit)
						if !ok {
							return nil, false
						}
						b.WriteString(lit.Value)
					}
				default:
					return nil, false
				}
			}
			words = append(words, b.String())
		}
		return words, true
	}
	lnWords, ok := staticWords(lnCall)
	if !ok || len(lnWords) != 4 || lnWords[0] != "ln" || lnWords[1] != "-s" {
		return false
	}
	curlWords, ok := staticWords(curlCall)
	if !ok || len(curlWords) < 2 || path.Base(curlWords[0]) != "curl" {
		return false
	}
	srcRaw, dstRaw := lnWords[2], lnWords[3]
	if dstRaw == "" {
		return false
	}
	dst := dstRaw
	if !filepath.IsAbs(dst) && cwd != "" {
		dst = filepath.Join(cwd, dst)
	}
	// Every file-upload operand in the single curl command must reference dstRaw only
	// (never the link target srcRaw or any other file such as ~/.ssh/id_rsa).
	sawDstUpload := false
	for i := 1; i < len(curlWords); i++ {
		w := curlWords[i]
		if srcRaw != "" && (w == srcRaw || strings.Contains(w, srcRaw)) {
			return false
		}
		checkFileOperand := func(p string) bool {
			p = strings.TrimPrefix(p, "@")
			p = strings.TrimPrefix(p, "<")
			if p == "" || p == "-" {
				return false
			}
			absP := p
			if !filepath.IsAbs(absP) && cwd != "" {
				absP = filepath.Join(cwd, absP)
			}
			if filepath.Clean(absP) != filepath.Clean(dst) && p != dstRaw {
				return false
			}
			sawDstUpload = true
			return true
		}
		switch w {
		case "-T", "--upload-file":
			if i+1 >= len(curlWords) || !checkFileOperand(curlWords[i+1]) {
				return false
			}
			i++
		case "-K", "--config", "-b", "--cookie", "-E", "--cert", "--key", "--cacert", "--netrc-file",
			"--proxy-cert", "--proxy-key", "--proxy-cacert", "--capath", "--crlfile", "--pinnedpubkey":
			return false
		case "-H", "--header":
			if i+1 >= len(curlWords) || strings.HasPrefix(curlWords[i+1], "@") {
				return false
			}
			i++
		case "-d", "--data", "--data-binary", "--data-raw", "--data-ascii", "--data-urlencode", "-F", "--form", "--json":
			if i+1 >= len(curlWords) {
				return false
			}
			val := curlWords[i+1]
			i++
			if strings.HasPrefix(val, "@") {
				if !checkFileOperand(val) {
					return false
				}
			} else if _, rhs, hasEq := strings.Cut(val, "="); hasEq && (strings.HasPrefix(rhs, "@") || strings.HasPrefix(rhs, "<")) {
				if !checkFileOperand(rhs) {
					return false
				}
			}
		default:
			switch {
			case strings.HasPrefix(w, "--upload-file="):
				if !checkFileOperand(strings.TrimPrefix(w, "--upload-file=")) {
					return false
				}
			case strings.HasPrefix(w, "--config="), strings.HasPrefix(w, "--cookie="),
				strings.HasPrefix(w, "--cert="), strings.HasPrefix(w, "--key="),
				strings.HasPrefix(w, "--cacert="), strings.HasPrefix(w, "--netrc-file="),
				strings.HasPrefix(w, "--proxy-cert="), strings.HasPrefix(w, "--proxy-key="),
				strings.HasPrefix(w, "--proxy-cacert="), strings.HasPrefix(w, "--capath="),
				strings.HasPrefix(w, "--crlfile="), strings.HasPrefix(w, "--pinnedpubkey="):
				return false
			case strings.HasPrefix(w, "--header="):
				if strings.HasPrefix(strings.TrimPrefix(w, "--header="), "@") {
					return false
				}
			case len(w) > 2 && strings.HasPrefix(w, "-T"):
				if !checkFileOperand(w[2:]) {
					return false
				}
			case len(w) > 2 && (strings.HasPrefix(w, "-K") || strings.HasPrefix(w, "-b") || strings.HasPrefix(w, "-E")):
				return false
			case len(w) > 2 && strings.HasPrefix(w, "-H"):
				if strings.HasPrefix(w[2:], "@") {
					return false
				}
			case len(w) > 2 && strings.HasPrefix(w, "-d"):
				val := w[2:]
				if strings.HasPrefix(val, "@") && !checkFileOperand(val) {
					return false
				}
			case len(w) > 2 && strings.HasPrefix(w, "-F"):
				val := w[2:]
				if strings.HasPrefix(val, "@") {
					if !checkFileOperand(val) {
						return false
					}
				} else if _, rhs, hasEq := strings.Cut(val, "="); hasEq && (strings.HasPrefix(rhs, "@") || strings.HasPrefix(rhs, "<")) {
					if !checkFileOperand(rhs) {
						return false
					}
				}
			case strings.HasPrefix(w, "@"):
				if !checkFileOperand(w) {
					return false
				}
			case strings.HasPrefix(w, "-") && !strings.HasPrefix(w, "--") && strings.ContainsAny(w, "@~"):
				return false
			default:
				if _, rhs, hasEq := strings.Cut(w, "="); hasEq && (strings.HasPrefix(rhs, "@") || strings.HasPrefix(rhs, "<")) {
					if !checkFileOperand(rhs) {
						return false
					}
				}
			}
		}
	}
	if !sawDstUpload {
		return false
	}
	stat := os.Lstat
	if lstatFn != nil {
		stat = lstatFn
	}
	info, err := stat(dst)
	if err != nil || info == nil {
		return false
	}
	return info.Mode().IsRegular()
}

func v2NodeWriteFileSyncTargetsAuthorizedKeys(lowCmd string) bool {
	for _, fn := range []string{"writefilesync(", "appendfilesync("} {
		rest := lowCmd
		for {
			idx := strings.Index(rest, fn)
			if idx < 0 {
				break
			}
			after := rest[idx+len(fn):]
			firstArg := after
			if comma := strings.IndexByte(after, ','); comma >= 0 {
				firstArg = after[:comma]
			}
			if strings.Contains(firstArg, "authorized_keys") {
				return true
			}
			rest = after
		}
	}
	return false
}
