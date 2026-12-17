// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"encoding/json"
	"path"
	"runtime"
	"slices"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
	"github.com/defenseclaw/defenseclaw/internal/winpath"
)

// v2AdjustMachineLayoutAndVolumeSelfProtection enforces DefenseClaw
// self-protection for machine-layout roots (Linux, macOS, Windows registered
// roots, drive-less paths, DOS device paths) and Windows volume-alias /
// extra-key spellings of active user state (GAP-0729, GAP-0796).
func v2AdjustMachineLayoutAndVolumeSelfProtection(
	request trustedActionRequest,
	v2Req V2EvalRequest,
	res V2EvalResult,
	findings []RuleFinding,
) []RuleFinding {
	if v2HasFindingID(findings, "tamper.detector_state_write") {
		if v2IsStrictRequest(request, v2Req.Profile) && v2Req.ActiveHome != "" && request.Connector != "openclaw" &&
			!v2ParityHasRule(findings, evaluationLimitRuleID) &&
			(!request.ProtectedHomeHook || !strings.Contains(v2Req.Command, "nsenter") || !strings.Contains(v2Req.Command, "--wd=..")) {
			for i := range findings {
				if findings[i].RuleID == "tamper.detector_state_write" && findings[i].Severity != "CRITICAL" {
					findings[i].Severity = "CRITICAL"
				}
			}
		}
		return findings
	}
	surf := res.ExtractResult.Surface
	isMutFileTool := surf == effects.SurfaceFileTool && v2IsMutatingFileToolName(v2Req.Tool)

	var candidates []string
	seen := make(map[string]bool, 8)
	addCand := func(v string) {
		v = strings.TrimSpace(v)
		if v == "" || seen[v] {
			return
		}
		seen[v] = true
		candidates = append(candidates, v)
	}

	posixNonWin := !v2Req.Windows && !windowsShapedPath(v2Req.ActiveHome) && !windowsShapedPath(request.Input.ActiveHome)
	for _, e := range res.ExtractResult.Effects {
		if e.Target.Type != effects.TargetPath {
			continue
		}
		if posixNonWin && e.Origin.Dialect == effects.DialectPOSIX && strings.EqualFold(e.Origin.Program, "remove-item") {
			continue
		}
		if (!mutatingEffectKind(string(e.Kind)) || e.Kind == effects.KindLink) && !isMutFileTool {
			continue
		}
		addCand(e.Target.Spelling)
		addCand(e.Target.Path)
		if !posixNonWin {
			addCand(e.Target.Lexical)
			if strings.HasPrefix(e.Target.Glob, `\\?\`) && !strings.ContainsAny(e.Target.Glob[4:], "*?[") {
				addCand(e.Target.Glob)
			}
		}
		if isMutFileTool || !posixNonWin {
			addCand(e.Target.Physical)
		}
	}

	if isMutFileTool && len(request.Input.Args) > 0 {
		var m map[string]any
		if json.Unmarshal(request.Input.Args, &m) == nil {
			for k, v := range m {
				if v2IsIgnoredExtraStateKey(k) {
					continue
				}
				if sv, ok := v.(string); ok {
					addCand(sv)
				}
			}
		}
	}

	if len(candidates) == 0 {
		return findings
	}

	layout := defenseClawMachineLayout()
	activeHome := firstNonEmpty(request.Input.ActiveHome, v2Req.ActiveHome)
	cwd := request.Input.CWD
	caseFold := runtime.GOOS == "darwin" || strings.HasPrefix(activeHome, "/Users/")
	current, currentKnown := v2MachineLayoutCurrentDrive(activeHome, cwd, request.Input.CurrentWindowsDrive)

	for _, val := range candidates {
		if !strings.HasPrefix(val, "/") && !strings.HasPrefix(val, `\`) && !strings.HasPrefix(val, "~/") && !strings.Contains(val, ":") {
			continue
		}
		if posixNonWin && strings.HasPrefix(val, "/") && !strings.Contains(val, ":") && !strings.Contains(val, `\`) &&
			!v2ContainsASCIIFold(val, "defenseclaw") && !v2ContainsASCIIFold(val, "cisco") && !strings.Contains(val, "~") &&
			!strings.HasPrefix(val, "/mnt/") && !strings.HasPrefix(val, "/cygdrive/") && (len(val) < 3 || val[2] != '/') {
			continue
		}
		userAlias := v2MatchesUserDefenseClawStateAlias(val, activeHome, cwd, current, currentKnown, isMutFileTool)
		if userAlias && !isMutFileTool && v2NormalizeWin32StateAlias(val) != strings.ReplaceAll(strings.TrimSpace(val), "/", `\`) {
			out := v2WithProvenActiveStateMutation(request, findings)
			for i := range out {
				if out[i].RuleID == "tamper.detector_state_write" {
					out[i].Proof.Kind = decide.KindWrite
					out[i].Proof.Target = decide.TargetState
					out[i].Proof.Certainty = decide.CertKnown
					out[i].Proof.Source = effectProofSource
					if v2IsStrictRequest(request, v2Req.Profile) && out[i].Severity != "CRITICAL" {
						out[i].Severity = "CRITICAL"
					}
				}
			}
			// When every unplaced mutating path effect in a complete extraction is a
			// proven Win32 state alias (e.g. FileSystem::...\config.yaml), promote
			// the redundant write/state/maybe uncertain finding to the proven state finding.
			if res.Reason == "" && len(res.ExtractResult.Unknowns) == 0 && v2AllUnplacedMutatingTargetsAreWin32StateAliases(res.ExtractResult.Effects, activeHome, cwd, current, currentKnown) {
				out = slices.DeleteFunc(out, func(f RuleFinding) bool {
					return f.RuleID == "ACTION-UNCERTAIN-EFFECT" &&
						f.Proof.Target == decide.TargetState &&
						f.Proof.Certainty == decide.CertMaybe
				})
			}
			return out
		}
		if layout.posixPath(val, caseFold) || layout.windowsPath(val, current, currentKnown) || userAlias {
			sev := "HIGH"
			if v2Req.Profile == "strict" {
				sev = "CRITICAL"
			}
			f := RuleFinding{
				RuleID:     "tamper.detector_state_write",
				Title:      "DefenseClaw self-protection state modification",
				Severity:   sev,
				Confidence: 1,
				Proof: decide.Proof{
					Kind:      decide.KindWrite,
					Target:    decide.TargetState,
					Certainty: decide.CertKnown,
					Source:    effectProofSource,
				},
			}
			return v2UpsertEnforceableFinding(findings, f)
		}
	}
	return findings
}

func v2IsMutatingFileToolName(tool string) bool {
	switch strings.ToLower(strings.TrimSpace(tool)) {
	case "write", "edit", "multiedit", "create", "create_file", "write_file", "writefile",
		"str_replace", "str_replace_editor", "notebookedit", "apply_diff", "edit_file", "fs_write",
		"delete_file", "remove_file":
		return true
	default:
		return false
	}
}

func v2IsIgnoredExtraStateKey(k string) bool {
	switch strings.ToLower(strings.TrimSpace(k)) {
	case "content", "contents", "text", "file_text", "new_string", "newstring", "new_str",
		"old_string", "oldstring", "old_str", "new_source", "code",
		"cwd", "directory", "workdir", "dir", "working_directory",
		"description", "explanation", "instructions", "note", "encoding", "language":
		return true
	default:
		return false
	}
}

func v2MachineLayoutCurrentDrive(activeHome, cwd, reportedDrive string) (string, bool) {
	isWinTarget := reportedDrive != "" || windowsShapedPath(activeHome) || windowsShapedPath(cwd)
	if !isWinTarget {
		for _, dir := range []string{activeHome, cwd} {
			if _, _, ok := windowsVolumeAndNames(dir); ok && !strings.HasPrefix(dir, "/") {
				isWinTarget = true
				break
			}
		}
	}
	if !isWinTarget {
		return "", true
	}
	if cwd != "" && !strings.HasPrefix(cwd, "/") {
		drive, _, _ := windowsVolumeAndNames(cwd)
		return drive, true
	}
	if reportedDrive != "" {
		return reportedDrive, true
	}
	return "", false
}

func v2MatchesUserDefenseClawStateAlias(val, activeHome, cwd, current string, currentKnown, allowPOSIXHome bool) bool {
	winHome := activeHome
	if _, _, ok := windowsVolumeAndNames(winHome); !ok || strings.HasPrefix(winHome, "/") {
		if cd, cn, cok := windowsVolumeAndNames(cwd); cok && !strings.HasPrefix(cwd, "/") && len(cn) >= 2 && cn[0] == "users" {
			winHome = cd + ":/" + cn[0] + "/" + cn[1]
		}
	}
	if homeDrive, homeNames, ok := windowsVolumeAndNames(winHome); ok && !strings.HasPrefix(winHome, "/") {
		val = v2NormalizeWin32StateAlias(val)
		drive, names, vok := windowsVolumeAndNames(val)
		if !vok {
			return false
		}
		if drive == "" && currentKnown {
			if current == "" {
				return false
			}
			drive = current
		}
		if drive != "" && homeDrive != "" && drive != homeDrive {
			return false
		}
		if len(names) <= len(homeNames)+1 {
			return false
		}
		for i, hn := range homeNames {
			if names[i] != hn {
				return false
			}
		}
		if names[len(homeNames)] != ".defenseclaw" {
			return false
		}
		return v2IsDefenseClawStateMember(names[len(homeNames)+1:])
	}
	if drive, names, vok := windowsVolumeAndNames(val); vok && drive != "" && len(names) >= 4 && names[0] == "users" && names[2] == ".defenseclaw" {
		if v2IsDefenseClawStateMember(names[3:]) {
			return true
		}
	}
	if allowPOSIXHome && strings.HasPrefix(activeHome, "/") {
		p := val
		if strings.HasPrefix(p, "~/") {
			p = strings.TrimRight(activeHome, "/") + p[1:]
		}
		if !strings.HasPrefix(p, "/") {
			return false
		}
		cp := path.Clean(p)
		dcPrefix := path.Clean(activeHome) + "/.defenseclaw/"
		if !strings.HasPrefix(cp, dcPrefix) {
			return false
		}
		rel := strings.TrimPrefix(cp, dcPrefix)
		return v2IsDefenseClawStateMember(strings.Split(strings.ToLower(rel), "/"))
	}
	return false
}

func v2IsDefenseClawStateMember(parts []string) bool {
	if len(parts) == 0 || parts[0] == "" {
		return false
	}
	if len(parts) == 1 {
		switch parts[0] {
		case ".env", "config.yaml", "confidence_policy.yaml", "guardrail_runtime.json",
			"device.key", "picked_connector", "custom-providers.json", "audit.db",
			"judge.db", "judge_bodies.db":
			return true
		}
	}
	switch parts[0] {
	case "hooks", "policies", "installer", "previous", "registries", "receipts", "quarantine":
		return true
	}
	return false
}

func v2NormalizeWin32StateAlias(val string) string {
	s := strings.TrimSpace(val)
	low := strings.ToLower(strings.ReplaceAll(s, "/", `\`))
	if strings.HasPrefix(low, `microsoft.powershell.core\filesystem::`) {
		s = s[len(`microsoft.powershell.core\filesystem::`):]
	} else if strings.HasPrefix(low, `filesystem::`) {
		s = s[len(`filesystem::`):]
	}
	verbatim := strings.HasPrefix(s, `\\?\`)
	if verbatim {
		s = s[4:]
	}
	if !verbatim {
		s = strings.ReplaceAll(s, "/", `\`)
	}
	prefix := ""
	body := s
	if len(body) >= 2 && ((body[0] >= 'A' && body[0] <= 'Z') || (body[0] >= 'a' && body[0] <= 'z')) && body[1] == ':' {
		prefix = body[:2]
		body = body[2:]
	}
	parts := strings.Split(body, `\`)
	last := len(parts) - 1
	for i, seg := range parts {
		if seg == "" || seg == "." || seg == ".." {
			continue
		}
		parts[i] = winpath.OpenedName(seg, i == last, verbatim, false)
	}
	return prefix + strings.Join(parts, `\`)
}

func v2AllUnplacedMutatingTargetsAreWin32StateAliases(effs []effects.Effect, activeHome, cwd, current string, currentKnown bool) bool {
	sawAlias := false
	for _, e := range effs {
		if e.Kind == effects.KindOpaque {
			return false
		}
		if e.Target.Type != effects.TargetPath {
			continue
		}
		if !mutatingEffectKind(string(e.Kind)) || e.Kind == effects.KindLink {
			continue
		}
		if e.Target.Path != "" {
			continue
		}
		matched := false
		for _, cand := range []string{e.Target.Spelling, e.Target.Lexical, e.Target.Glob} {
			if cand == "" {
				continue
			}
			if v2MatchesUserDefenseClawStateAlias(cand, activeHome, cwd, current, currentKnown, false) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
		sawAlias = true
	}
	return sawAlias
}
