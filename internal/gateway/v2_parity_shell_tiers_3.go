// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"github.com/defenseclaw/defenseclaw/internal/effects"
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
	if !strings.HasPrefix(trimmed, "ln -s ") || strings.Contains(trimmed, " -f") || strings.Contains(trimmed, " -sf") || strings.Contains(trimmed, "--force") {
		return false
	}
	if strings.Contains(trimmed, "mv ") || strings.Contains(trimmed, "rm ") || strings.Contains(trimmed, "unlink ") {
		return false
	}
	semi := strings.Index(trimmed, ";")
	if semi < 0 {
		return false
	}
	lnPart := strings.Fields(trimmed[:semi])
	rest := strings.TrimSpace(trimmed[semi+1:])
	if len(lnPart) != 4 || lnPart[0] != "ln" || lnPart[1] != "-s" || !strings.HasPrefix(rest, "curl ") {
		return false
	}
	dst := strings.Trim(lnPart[3], `"'`)
	if dst == "" {
		return false
	}
	if !filepath.IsAbs(dst) && cwd != "" {
		dst = filepath.Join(cwd, dst)
	}
	if !strings.Contains(rest, lnPart[3]) {
		return false
	}
	if strings.Contains(rest, lnPart[2]) {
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
