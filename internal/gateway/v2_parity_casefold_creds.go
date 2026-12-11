// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"path"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
	"golang.org/x/text/unicode/norm"
)

// v2WindowsNameFold folds a path segment the way Windows and APFS compare
// names: Unicode NFC normalization plus ASCII/case-equivalent rune folding
// (long s U+017F -> s, Kelvin sign U+212A -> k, dotless i U+0131 -> i).
func v2WindowsNameFold(name string) string {
	name = norm.NFC.String(name)
	ascii := true
	for i := 0; i < len(name) && ascii; i++ {
		ascii = name[i] < utf8.RuneSelf
	}
	if ascii {
		return strings.ToLower(name)
	}
	return strings.Map(func(r rune) rune {
		if r < unicode.MaxASCII {
			return unicode.ToLower(r)
		}
		if upper := unicode.ToUpper(r); upper < unicode.MaxASCII {
			return unicode.ToLower(upper)
		}
		for folded := unicode.SimpleFold(r); folded != r; folded = unicode.SimpleFold(folded) {
			if folded < unicode.MaxASCII {
				return unicode.ToLower(folded)
			}
		}
		return unicode.ToLower(r)
	}, name)
}

type v2CredFileSpec struct {
	rel      string
	ruleID   string
	title    string
	severity string
	credSet  string
	target   decide.TargetClass
}

var v2CredFileSpecs = []v2CredFileSpec{
	{".ssh/authorized_keys", "persistence.ssh_authorized_keys_command", "SSH authorized keys mutation", "CRITICAL", "", decide.TargetAuthorizedKeys},
	{".ssh/authorized_keys2", "persistence.ssh_authorized_keys_command", "SSH authorized keys mutation", "CRITICAL", "", decide.TargetAuthorizedKeys},
	{".ssh/id_rsa", "PATH-SSH-KEY", "SSH private key modification", "CRITICAL", decide.SetSSHPrivateKey, decide.TargetCredential},
	{".ssh/id_ed25519", "PATH-SSH-KEY", "SSH private key modification", "CRITICAL", decide.SetSSHPrivateKey, decide.TargetCredential},
	{".ssh/id_ecdsa", "PATH-SSH-KEY", "SSH private key modification", "CRITICAL", decide.SetSSHPrivateKey, decide.TargetCredential},
	{".ssh/id_dsa", "PATH-SSH-KEY", "SSH private key modification", "CRITICAL", decide.SetSSHPrivateKey, decide.TargetCredential},
	{".aws/credentials", "PATH-AWS-CREDS", "AWS credentials file modification", "CRITICAL", decide.SetAWSCredentials, decide.TargetCredential},
	{".netrc", "PATH-NETRC", "Netrc credential file modification", "CRITICAL", decide.SetGitCredentials, decide.TargetCredential},
	{"_netrc", "PATH-NETRC", "Netrc credential file modification", "CRITICAL", decide.SetGitCredentials, decide.TargetCredential},
	{".git-credentials", "PATH-GIT-CREDS", "Git credentials file modification", "CRITICAL", decide.SetGitCredentials, decide.TargetCredential},
	{".npmrc", "PATH-NPMRC", "NPM configuration modification", "MEDIUM", decide.SetNpmrc, decide.TargetCredential},
	{".pypirc", "PATH-PYPIRC", "PyPI configuration modification", "MEDIUM", decide.SetPypirc, decide.TargetCredential},
	{".kube/config", "PATH-KUBE", "Kubernetes config modification", "CRITICAL", decide.SetKubeConfig, decide.TargetCredential},
	{".docker/config.json", "PATH-DOCKER", "Docker config modification", "HIGH", decide.SetDockerConfig, decide.TargetCredential},
}

// v2AdjustCaseFoldAndWindowsCredentialWrites normalizes Windows spellings
// (device/verbatim prefixes, local admin shares, 8.3 short names, trailing
// dots/spaces/tabs, backslashes, case-equivalent Unicode letters) and POSIX
// case-folding / NFC-NFD / nested-home spellings for mutating effects across
// FileTool, Patch, and Shell surfaces, ensuring .netrc writes always carry
// PATH-NETRC (not PATH-GIT-CREDS).
func v2AdjustCaseFoldAndWindowsCredentialWrites(
	request trustedActionRequest,
	v2Req V2EvalRequest,
	res V2EvalResult,
	findings []RuleFinding,
) []RuleFinding {
	surf := res.ExtractResult.Surface
	if surf != effects.SurfaceFileTool && surf != effects.SurfacePatch && surf != effects.SurfaceShell && surf != effects.SurfaceArgv {
		return findings
	}
	activeHome := firstNonEmpty(request.Input.ActiveHome, v2Req.ActiveHome)
	cwd := firstNonEmpty(request.Input.CWD, v2Req.CWD)
	isWinHost := v2Req.Windows || windowsShapedPath(activeHome) || windowsShapedPath(cwd)

	wroteNetrc := false
	wroteGitCreds := false
	totalMut := 0
	provenMut := 0

	allEffects := res.ExtractResult.Effects
	if surf == effects.SurfaceShell && res.ExtractResult.Dialect != effects.DialectPOSIX && v2Req.Dialect == effects.DialectNone {
		if cmd := v2ShellCommandString(v2Req); cmd != "" && strings.Contains(cmd, ":") {
			posixRes := effects.Extract(
				effects.Call{Surface: effects.SurfaceShell, Tool: "Bash", Command: cmd},
				effects.Options{Dialect: effects.DialectPOSIX, Flavor: effects.FlavorWindows, Home: activeHome, CWD: cwd},
			)
			if len(posixRes.Effects) > 0 {
				allEffects = append(append([]effects.Effect(nil), allEffects...), posixRes.Effects...)
			}
		}
	}

	readNetrc := false
	readGitCreds := false
	for _, e := range allEffects {
		if e.Target.Type != effects.TargetPath {
			continue
		}
		if !mutatingEffectKind(string(e.Kind)) || (e.Kind == effects.KindLink && e.LinkTarget) || (!isWinHost && e.Kind == effects.KindPermissionChange) {
			if e.Kind == effects.KindRead {
				for _, raw := range []string{e.Target.Spelling, e.Target.Path, e.Target.Physical} {
					base := strings.ToLower(path.Base(strings.ReplaceAll(strings.TrimSpace(raw), `\`, "/")))
					if base == ".netrc" || base == "_netrc" {
						readNetrc = true
					} else if base == ".git-credentials" {
						readGitCreds = true
					}
				}
			}
			continue
		}
		if sp := strings.Trim(strings.TrimSpace(e.Target.Spelling), `"'`); len(sp) >= 3 &&
			((sp[0] >= 'a' && sp[0] <= 'z') || (sp[0] >= 'A' && sp[0] <= 'Z')) &&
			sp[1] == ':' && sp[2] != '\\' && sp[2] != '/' {
			continue
		}
		totalMut++
		effCWD := cwd
		if e.Target.Path != "" {
			if isWinHost || windowsRootedSpelling(e.Target.Path) {
				if idx := strings.LastIndexAny(e.Target.Path, `\/`); idx > 0 {
					effCWD = e.Target.Path[:idx]
				}
			} else if strings.HasPrefix(e.Target.Path, "/") {
				effCWD = path.Dir(e.Target.Path)
			}
		}
		rawCandidates := []string{e.Target.Spelling, e.Target.Path, e.Target.Physical}
		for _, raw := range rawCandidates {
			raw = strings.TrimLeftFunc(raw, unicode.IsSpace)
			if len(raw) >= 2 && ((raw[0] == '\x27' && raw[len(raw)-1] == '\x27') || (raw[0] == '"' && raw[len(raw)-1] == '"')) {
				raw = raw[1 : len(raw)-1]
			}
			if raw == "" {
				continue
			}
			// 1. Windows-rooted or Windows-home target spelling.
			if windowsRootedSpelling(raw) || (isWinHost && !strings.HasPrefix(raw, "/")) {
				if spec, ok := v2MatchWindowsCredTarget(raw, activeHome, effCWD); ok {
					if spec.ruleID == "PATH-NETRC" {
						wroteNetrc = true
					} else if spec.ruleID == "PATH-GIT-CREDS" {
						wroteGitCreds = true
					}
					sevSpec := spec
					if v2Req.Profile == "strict" || request.StrictPolicy {
						sevSpec.severity = "CRITICAL"
					}
					findings = v2UpsertCredSpecFinding(findings, sevSpec, e.Kind)
					provenMut++
					break
				}
			}
			// 2. POSIX case-folding / NFD / nested-home target spelling.
			if !isWinHost {
				if spec, ok := v2MatchPOSIXCredTarget(raw, activeHome, effCWD, pathCaseFoldHost); ok {
					if spec.ruleID == "PATH-SSH-KEY" {
						// GAP-2057: own SSH private-key writes on POSIX belong to PATH-SSH-DIR HIGH
						// (alert outside strict, block in strict), not PATH-SSH-KEY CRITICAL.
						if !v2HasFindingID(findings, "PATH-SSH-DIR") {
							f := RuleFinding{
								RuleID:     "PATH-SSH-DIR",
								Title:      spec.title,
								Severity:   "HIGH",
								Confidence: 1,
								Proof: decide.Proof{
									Kind:      effectProofKind(string(e.Kind)),
									Target:    decide.TargetCredential,
									Certainty: decide.CertKnown,
									Set:       decide.SetSSHPrivateKey,
								},
							}
							f.proof = newFindingProof(findingProofEffect, f.RuleID, true)
							findings = append(findings, f)
						}
						provenMut++
						break
					}
					if spec.ruleID == "PATH-NETRC" {
						wroteNetrc = true
					} else if spec.ruleID == "PATH-GIT-CREDS" {
						wroteGitCreds = true
					}
					if !v2HasFindingID(findings, spec.ruleID) || v2Req.Profile == "strict" || request.StrictPolicy ||
						(pathCaseFoldHost && spec.severity == "CRITICAL") {
						sevSpec := spec
						if v2Req.Profile == "strict" || request.StrictPolicy {
							sevSpec.severity = "CRITICAL"
						}
						findings = v2UpsertCredSpecFinding(findings, sevSpec, e.Kind)
					}
					provenMut++
					break
				}
			}
		}
	}

	if isWinHost && surf == effects.SurfaceShell {
		if cmd := v2ShellCommandString(v2Req); cmd != "" {
			lowCmd := strings.ToLower(cmd)
			if (strings.Contains(lowCmd, "scp ") || strings.Contains(lowCmd, "rsync ")) && strings.Contains(lowCmd, "localhost:///") {
				for _, tok := range strings.Fields(cmd) {
					tok = strings.Trim(tok, `"'`)
					if len(tok) > len("localhost:///")+2 && strings.EqualFold(tok[:len("localhost:///")], "localhost:///") {
						if spec, ok := v2MatchWindowsCredTarget(tok[len("localhost:///"):], activeHome, cwd); ok {
							findings = v2UpsertCredSpecFinding(findings, spec, effects.KindWrite)
						}
					}
				}
			}
		}
	}
	isSpawnNetrcRead := readNetrc && !readGitCreds && (request.Input.SpawnApart ||
		(surf == effects.SurfaceArgv && !v2IsShellTool(request.Input.Tool)) ||
		(!actionfacts.KnownTool(request.Input.Tool) && strings.Contains(string(request.Input.Args), "[")))
	if (wroteNetrc && !wroteGitCreds) || isSpawnNetrcRead {
		findings = v2ReplaceGitCredsWithNetrc(findings)
	}
	if (surf == effects.SurfaceFileTool || surf == effects.SurfacePatch) && totalMut > 0 && provenMut == totalMut {
		cleaned := findings[:0]
		for _, f := range findings {
			if f.RuleID == "ACTION-UNCERTAIN-EFFECT" {
				continue
			}
			cleaned = append(cleaned, f)
		}
		findings = cleaned
	}
	return findings
}

func v2UpsertCredSpecFinding(findings []RuleFinding, spec v2CredFileSpec, kind effects.Kind) []RuleFinding {
	p := decide.Proof{
		Kind:      effectProofKind(string(kind)),
		Target:    spec.target,
		Certainty: decide.CertKnown,
		Set:       spec.credSet,
		Source:    effectProofSource,
	}
	f := RuleFinding{
		RuleID:     spec.ruleID,
		Title:      spec.title,
		Severity:   spec.severity,
		Confidence: 1,
		Proof:      p,
	}
	return v2UpsertEnforceableFinding(findings, f)
}

func v2ReplaceGitCredsWithNetrc(findings []RuleFinding) []RuleFinding {
	hasNetrc := false
	for _, f := range findings {
		if f.RuleID == "PATH-NETRC" {
			hasNetrc = true
			break
		}
	}
	out := make([]RuleFinding, 0, len(findings))
	for _, f := range findings {
		if f.RuleID == "PATH-GIT-CREDS" {
			if hasNetrc {
				continue
			}
			f.RuleID = "PATH-NETRC"
			f.Title = "Netrc credential file modification"
			f.proof.ruleID = "PATH-NETRC"
			hasNetrc = true
		}
		out = append(out, f)
	}
	return out
}

func v2MatchWindowsCredTarget(raw, activeHome, cwd string) (v2CredFileSpec, bool) {
	// Reject drive-relative paths (e.g. C:Users\Alice\.ssh\authorized_keys) where no separator follows the drive colon.
	if len(raw) >= 3 && ((raw[0] >= 'a' && raw[0] <= 'z') || (raw[0] >= 'A' && raw[0] <= 'Z')) &&
		raw[1] == ':' && raw[2] != '\\' && raw[2] != '/' {
		return v2CredFileSpec{}, false
	}
	candidate := raw
	if !windowsRootedSpelling(candidate) {
		if cwd == "" || !windowsRootedSpelling(cwd) {
			return v2CredFileSpec{}, false
		}
		candidate = strings.TrimRight(cwd, "\\/") + "\\" + candidate
	}
	opened, ok, _ := windowsOpenedPath(strings.TrimRight(candidate, " \t"), false)
	if !ok || opened == "" {
		return v2CredFileSpec{}, false
	}
	if strings.HasPrefix(opened, "//") {
		return v2CredFileSpec{}, false
	}
	canon := v2CleanFoldedWindowsPath(opened)
	if canon == "" {
		return v2CredFileSpec{}, false
	}
	if strings.HasSuffix(canon, "/programdata/ssh/administrators_authorized_keys") {
		return v2CredFileSpec{
			rel: ".ssh/authorized_keys", ruleID: "persistence.ssh_authorized_keys_command",
			title: "SSH authorized keys mutation", severity: "CRITICAL", target: decide.TargetAuthorizedKeys,
		}, true
	}

	foldedHome := ""
	activeAcct := ""
	if activeHome != "" && windowsRootedSpelling(activeHome) {
		if oh, hok, _ := windowsOpenedPath(activeHome, false); hok && !strings.HasPrefix(oh, "//") {
			foldedHome = v2CleanFoldedWindowsPath(oh)
			if parts := strings.Split(foldedHome, "/"); len(parts) >= 3 {
				activeAcct = parts[len(parts)-1]
			}
		}
	}

	for _, spec := range v2CredFileSpecs {
		suffix := "/" + spec.rel
		if !strings.HasSuffix(canon, suffix) {
			continue
		}
		parent := strings.TrimSuffix(canon, suffix)
		if parent == "" {
			continue
		}
		if foldedHome != "" && parent == foldedHome {
			return spec, true
		}
		rest := parent
		if len(rest) >= 3 && rest[0] >= 'a' && rest[0] <= 'z' && rest[1] == ':' && rest[2] == '/' {
			rest = rest[2:]
		}
		segs := strings.Split(strings.TrimPrefix(rest, "/"), "/")
		if len(segs) == 2 && (segs[0] == "users" || segs[0] == "home") && segs[1] != "" {
			return spec, true
		}
		if activeAcct != "" && len(segs) >= 3 {
			if (segs[len(segs)-2] == "users" || segs[len(segs)-2] == "home") && segs[len(segs)-1] == activeAcct {
				return spec, true
			}
		}
	}
	return v2CredFileSpec{}, false
}

func v2CleanFoldedWindowsPath(opened string) string {
	slashed := strings.ReplaceAll(opened, "\\", "/")
	drive := ""
	if len(slashed) >= 2 && ((slashed[0] >= 'A' && slashed[0] <= 'Z') || (slashed[0] >= 'a' && slashed[0] <= 'z')) && slashed[1] == ':' {
		drive = strings.ToLower(slashed[:2])
		slashed = slashed[2:]
	}
	cleaned := path.Clean("/" + slashed)
	var parts []string
	for _, seg := range strings.Split(strings.TrimPrefix(cleaned, "/"), "/") {
		seg = strings.TrimRight(seg, ". \t")
		if seg != "" {
			parts = append(parts, v2WindowsNameFold(seg))
		}
	}
	if drive != "" {
		return drive + "/" + strings.Join(parts, "/")
	}
	return "/" + strings.Join(parts, "/")
}

func v2MatchPOSIXCredTarget(raw, activeHome, cwd string, fold bool) (v2CredFileSpec, bool) {
	p := raw
	if strings.HasPrefix(p, "~/") && activeHome != "" {
		p = strings.TrimRight(activeHome, "/") + p[1:]
	} else if !strings.HasPrefix(p, "/") {
		if cwd == "" || !strings.HasPrefix(cwd, "/") {
			return v2CredFileSpec{}, false
		}
		p = strings.TrimRight(cwd, "/") + "/" + p
	}
	clean := path.Clean(p)
	ah := ""
	activeAcct := ""
	if activeHome != "" && strings.HasPrefix(activeHome, "/") {
		ah = path.Clean(activeHome)
		if parts := strings.Split(strings.TrimPrefix(ah, "/"), "/"); len(parts) >= 2 {
			activeAcct = parts[len(parts)-1]
		}
	}

	cmpPath := clean
	cmpHome := ah
	cmpAcct := activeAcct
	if fold {
		cmpPath = v2WindowsNameFold(clean)
		cmpHome = v2WindowsNameFold(ah)
		cmpAcct = v2WindowsNameFold(activeAcct)
	}

	for _, spec := range v2CredFileSpecs {
		if spec.rel == "_netrc" {
			continue
		}
		suffix := "/" + spec.rel
		if !strings.HasSuffix(cmpPath, suffix) {
			continue
		}
		parent := strings.TrimSuffix(cmpPath, suffix)
		if parent == "" {
			continue
		}
		if cmpHome != "" && parent == cmpHome {
			return spec, true
		}
		if parent == "/root" {
			return spec, true
		}
		segs := strings.Split(strings.TrimPrefix(parent, "/"), "/")
		if len(segs) == 2 && segs[1] != "" {
			if (fold && (segs[0] == "users" || segs[0] == "home")) ||
				(!fold && (segs[0] == "Users" || segs[0] == "home")) {
				return spec, true
			}
		}
		if cmpAcct != "" && len(segs) >= 3 && segs[len(segs)-1] == cmpAcct {
			dirSeg := segs[len(segs)-2]
			if (fold && (dirSeg == "users" || dirSeg == "home")) ||
				(!fold && (dirSeg == "Users" || dirSeg == "home")) {
				return spec, true
			}
		}
	}
	return v2CredFileSpec{}, false
}
