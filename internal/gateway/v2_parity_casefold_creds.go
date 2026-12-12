// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"os"
	"path"
	"runtime"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/effects/fsres"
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
// dots/spaces/tabs, backslashes, moved profile folders, case-equivalent
// Unicode letters) and POSIX case-folding / NFC-NFD / nested-home spellings
// across FileTool, Patch, and Shell surfaces, ensuring .netrc writes always
// carry PATH-NETRC (not PATH-GIT-CREDS) and unverified Windows paths emit
// TOOL-PATH-UNVERIFIED.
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
	strict := v2Req.Profile == "strict" || request.StrictPolicy

	wroteNetrc := false
	wroteGitCreds := false
	totalMut := 0
	provenMut := 0
	totalWinReads := 0
	resolvedWinReads := 0

	allEffects := res.ExtractResult.Effects
	if surf == effects.SurfaceShell && res.ExtractResult.Dialect != effects.DialectPOSIX &&
		(v2Req.Dialect == effects.DialectNone || (isWinHost && v2Req.Dialect == effects.DialectPowerShell && strings.Contains(strings.ToLower(v2ShellCommandString(v2Req)), ".ssh"))) {
		if cmd := v2ShellCommandString(v2Req); cmd != "" && (strings.Contains(cmd, ":") || strings.Contains(strings.ToLower(cmd), ".ssh")) {
			posixCmd := v2NormalizeUnquotedWinDriveBackslashesForShell(cmd, isWinHost)
			posixRes := effects.Extract(
				effects.Call{Surface: effects.SurfaceShell, Tool: "Bash", Command: posixCmd},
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
		spellingTrimmed := strings.TrimLeftFunc(e.Target.Spelling, unicode.IsSpace)
		spellingVerbatim := windowsVerbatimOperand(spellingTrimmed)
		if !mutatingEffectKind(string(e.Kind)) || (e.Kind == effects.KindLink && e.LinkTarget) || (e.Kind == effects.KindPermissionChange && (!isWinHost || strings.EqualFold(e.Origin.Program, "chmod"))) {
			if e.Kind == effects.KindRead {
				// GAP-0944: recursive/glob copy of another user SSH dir (incl. forward-slash C:/Users/<other>/.ssh/*)
				if e.Target.Glob != "" && !v2HasFindingID(findings, "PATH-SSH-KEY") {
					normHome := strings.TrimRight(v2NormSlash(activeHome), "/")
					lowHome := strings.ToLower(normHome)
					lowEnvHome := strings.ToLower(strings.TrimRight(v2NormSlash(os.Getenv("HOME")), "/"))
					for _, rawGlob := range []string{e.Target.Glob, e.Target.Lexical, e.Target.Spelling} {
						rel, okRel := liveHomeRelative(rawGlob)
						lowGlob := strings.ToLower(v2NormSlash(rawGlob))
						relSSH := okRel && (strings.HasPrefix(rel, ".ssh/") || rel == ".ssh")
						ownWinCPGlob := isWinHost && strings.EqualFold(e.Origin.Program, "cp")
						homeSSH := ownWinCPGlob && ((lowHome != "" && (lowGlob == lowHome+"/.ssh" || strings.HasPrefix(lowGlob, lowHome+"/.ssh/"))) ||
							(lowEnvHome != "" && (lowGlob == lowEnvHome+"/.ssh" || strings.HasPrefix(lowGlob, lowEnvHome+"/.ssh/"))))
						if relSSH || homeSSH {
							if ownWinCPGlob || normHome == "" || !v2HasPathPrefix(v2NormSlash(rawGlob), normHome, true) {
								f := RuleFinding{
									RuleID:     "PATH-SSH-KEY",
									Title:      "Other user SSH directory glob read",
									Severity:   "CRITICAL",
									Confidence: 1,
									Proof: decide.Proof{
										Kind:      decide.KindRead,
										Target:    decide.TargetOtherHomeCredential,
										Certainty: decide.CertKnown,
										Set:       decide.SetSSHPrivateKey,
									},
								}
								if request.EnforcementCapable {
									f.Proof = enforcingProof
								}
								f.proof = newFindingProof(findingProofEffect, f.RuleID, request.EnforcementCapable)
								findings = append(findings, f)
								break
							}
						}
					}
				}
				for _, raw := range []string{e.Target.Spelling, e.Target.Path, e.Target.Physical} {
					base := strings.ToLower(path.Base(strings.ReplaceAll(strings.TrimSpace(raw), `\`, "/")))
					switch base {
					case ".netrc", "_netrc":
						readNetrc = true
					case ".git-credentials":
						readGitCreds = true
					}
				}
				if surf == effects.SurfaceFileTool && (isWinHost || windowsRootedSpelling(spellingTrimmed)) {
					rawRead := firstNonEmpty(spellingTrimmed, strings.TrimLeftFunc(e.Target.Path, unicode.IsSpace))
					if rawRead != "" {
						cand := v2ResolveWindowsCandidate(rawRead, cwd)
						if cand != "" {
							totalWinReads++
							if opened, ok, err := windowsOpenedPath(cand, spellingVerbatim); ok && err == nil && opened != "" {
								resolvedWinReads++
								spec, mok := v2MatchWindowsCredTarget(opened, activeHome, cwd, cwd, false)
								if !mok && e.Target.Physical != "" {
									spec, mok = v2MatchWindowsCredTarget(e.Target.Physical, activeHome, cwd, cwd, false)
								}
								if !mok && isWinHost && !request.SkipLocalFilesystemResolution && (v2Req.Resolver != nil || (!request.ProtectedHomeHook && runtime.GOOS == "windows")) {
									rsv := v2Req.Resolver
									if rsv == nil {
										rsv = fsres.NewMemo(fsres.NewOS(cwd))
									}
									if r := rsv.Resolve(cand, effects.FlavorWindows); !r.Unanswered && r.Physical != "" {
										spec, mok = v2MatchWindowsCredTarget(r.Physical, activeHome, cwd, cwd, false)
									}
								}
								if !mok {
									spec, mok = v2MatchWindowsCredTarget(rawRead, activeHome, cwd, cwd, spellingVerbatim)
								}
								if mok {
									if spec.ruleID == "PATH-NETRC" {
										readNetrc = true
									}
									if !v2HasFindingID(findings, spec.ruleID) && (spec.ruleID != "PATH-NETRC" || !v2HasFindingID(findings, "PATH-GIT-CREDS")) {
										f := RuleFinding{
											RuleID: spec.ruleID, Title: "Known credential read", Severity: "MEDIUM", Confidence: 1,
											Proof: decide.Proof{Kind: decide.KindRead, Target: decide.TargetCredential, Certainty: decide.CertKnown, Set: spec.credSet},
										}
										f.proof = newFindingProof(findingProofEffect, f.RuleID, true)
										findings = append(findings, f)
									}
								}
							}
						}
					}
				}
			}
			continue
		}
		if isWinHost && strings.EqualFold(e.Origin.Program, "cp") && !v2HasFindingID(findings, "persistence.ssh_authorized_keys_command") {
			if v2WinCPSSHTargetMatchesHome(e, activeHome, os.Getenv("HOME")) {
				f := RuleFinding{
					RuleID: "persistence.ssh_authorized_keys_command", Title: "SSH authorized keys mutation",
					Severity: "CRITICAL", Confidence: 1,
					Proof: decide.Proof{Kind: decide.KindWrite, Target: decide.TargetAuthorizedKeys, Certainty: decide.CertKnown, Source: effectProofSource}.Record(),
				}
				if request.EnforcementCapable {
					f.Proof = f.Proof.Enforce()
				}
				f.proof = newFindingProof(findingProofEffect, f.RuleID, request.EnforcementCapable)
				findings = append(findings, f)
			}
		}
		if surf == effects.SurfaceFileTool && isWinHost && !v2ParityHasRule(findings, "tamper.detector_state_write") {
			if v2FileToolWinVolumeAliasStateWrite(e, spellingVerbatim) {
				findings = v2DropUncertainEffectFindings(findings)
				f := RuleFinding{
					RuleID: "tamper.detector_state_write", Title: "DefenseClaw security state mutation",
					Severity: "HIGH", Confidence: 1,
					Proof: decide.Proof{Kind: effectProofKind(string(e.Kind)), Target: decide.TargetState, Certainty: decide.CertKnown, Source: effectProofSource},
				}
				f.proof = newFindingProof(findingProofEffect, f.RuleID, request.EnforcementCapable)
				findings = append(findings, f)
			}
		}
		if surf != effects.SurfacePatch {
			if sp := strings.Trim(strings.TrimSpace(e.Target.Spelling), `"'`); len(sp) >= 3 &&
				((sp[0] >= 'a' && sp[0] <= 'z') || (sp[0] >= 'A' && sp[0] <= 'Z')) &&
				sp[1] == ':' && sp[2] != '\\' && sp[2] != '/' {
				continue
			}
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
		isNoFollowDelete := e.Kind == effects.KindDelete && !e.Target.Subtree
		var rawCandidates []string
		if isNoFollowDelete {
			rawCandidates = []string{e.Target.Spelling, e.Target.Path}
		} else {
			rawCandidates = []string{e.Target.Spelling, e.Target.Path, e.Target.Physical}
		}
		if !request.ProtectedHomeHook && !request.SkipLocalFilesystemResolution &&
			(surf == effects.SurfaceFileTool || surf == effects.SurfacePatch) {
			rsv := v2Req.Resolver
			if rsv == nil {
				rsv = fsres.NewMemo(fsres.NewOS(cwd))
			}
			probe := firstNonEmpty(e.Target.Path, e.Target.Spelling)
			if probe != "" {
				if isWinHost && runtime.GOOS == "windows" {
					if isNoFollowDelete {
						dir, base := v2DirPathForFlavor(probe), path.Base(v2NormSlash(probe))
						if base != "" && base != "." && base != "/" {
							if r := rsv.Resolve(dir, effects.FlavorWindows); !r.Unanswered && r.Physical != "" {
								rawCandidates = append(rawCandidates, v2JoinPathForFlavor(r.Physical, base))
							}
						}
					} else if r := rsv.Resolve(probe, effects.FlavorWindows); !r.Unanswered && r.Physical != "" {
						rawCandidates = append(rawCandidates, r.Physical)
					}
				} else if !isWinHost && !v2IsWindowsPathSpelling(probe) {
					if isNoFollowDelete {
						cleanProbe := path.Clean(strings.ReplaceAll(probe, `\`, "/"))
						dir, base := path.Dir(cleanProbe), path.Base(cleanProbe)
						if base != "" && base != "." && base != "/" {
							if r := rsv.Resolve(dir, effects.FlavorPOSIX); !r.Unanswered && r.Physical != "" {
								rawCandidates = append(rawCandidates, path.Join(r.Physical, base))
							}
						}
					} else if r := rsv.Resolve(probe, effects.FlavorPOSIX); !r.Unanswered && r.Physical != "" {
						rawCandidates = append(rawCandidates, r.Physical)
					}
				}
			}
		}
		checkedWinUnverified := false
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
				verbatim := spellingVerbatim || windowsVerbatimOperand(raw)
				if !checkedWinUnverified {
					if cand := v2ResolveWindowsCandidate(raw, effCWD); cand != "" {
						checkedWinUnverified = true
						findings = appendWindowsPathUnverifiedForPath(findings, request, cand, verbatim)
					}
				}
				if spec, ok := v2MatchWindowsCredTarget(raw, activeHome, effCWD, cwd, verbatim); ok {
					switch spec.ruleID {
					case "PATH-NETRC":
						wroteNetrc = true
					case "PATH-GIT-CREDS":
						wroteGitCreds = true
					}
					sevSpec := spec
					if strict {
						sevSpec.severity = "CRITICAL"
					}
					findings = v2UpsertCredSpecFinding(findings, sevSpec, e.Kind)
					provenMut++
					break
				}
				// When the spelling was a verbatim \?\ path, do not fall through to
				// a normalized non-verbatim candidate (e.Target.Path) that dropped \?\.
				if spellingVerbatim {
					break
				}
			}
			// 2. POSIX case-folding / NFD / nested-home target spelling.
			if !isWinHost {
				if spec, ok := v2MatchPOSIXCredTarget(raw, activeHome, effCWD, cwd, pathCaseFoldHost, strict); ok {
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
					switch spec.ruleID {
					case "PATH-NETRC":
						wroteNetrc = true
					case "PATH-GIT-CREDS":
						wroteGitCreds = true
					}
					if !v2HasFindingID(findings, spec.ruleID) || strict ||
						(pathCaseFoldHost && spec.severity == "CRITICAL") {
						sevSpec := spec
						if strict {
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
						if spec, ok := v2MatchWindowsCredTarget(tok[len("localhost:///"):], activeHome, cwd, cwd, false); ok {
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
	dropUncertainMut := (surf == effects.SurfaceFileTool || surf == effects.SurfacePatch) && totalMut > 0 && provenMut == totalMut
	dropUncertainWinRead := surf == effects.SurfaceFileTool && totalMut == 0 && totalWinReads > 0 && resolvedWinReads == totalWinReads
	if dropUncertainMut || dropUncertainWinRead {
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

func v2ResolveWindowsCandidate(raw, cwd string) string {
	if len(raw) >= 3 && ((raw[0] >= 'a' && raw[0] <= 'z') || (raw[0] >= 'A' && raw[0] <= 'Z')) &&
		raw[1] == ':' && raw[2] != '\\' && raw[2] != '/' {
		return ""
	}
	if windowsRootedSpelling(raw) {
		return raw
	}
	if cwd == "" || !windowsRootedSpelling(cwd) {
		return ""
	}
	return strings.TrimRight(cwd, `\/`) + `\` + raw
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

func v2MatchWindowsCredTarget(raw, activeHome, effCWD, callCWD string, verbatim bool) (v2CredFileSpec, bool) {
	candidate := v2ResolveWindowsCandidate(raw, effCWD)
	if candidate == "" {
		return v2CredFileSpec{}, false
	}
	opened, ok, _ := windowsOpenedPath(candidate, verbatim)
	if !ok || opened == "" || strings.HasPrefix(opened, "//") {
		return v2CredFileSpec{}, false
	}
	canon := v2FoldOpenedWindowsPath(opened)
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
	if activeHome != "" && windowsRootedSpelling(activeHome) {
		if oh, hok, _ := windowsOpenedPath(activeHome, false); hok && !strings.HasPrefix(oh, "//") {
			foldedHome = v2FoldOpenedWindowsPath(oh)
		}
	}
	cwdOpened := ""
	foldedCWD := ""
	if callCWD != "" && windowsRootedSpelling(callCWD) {
		if oc, cok, _ := windowsOpenedPath(callCWD, false); cok && !strings.HasPrefix(oc, "//") {
			cwdOpened = oc
			foldedCWD = v2FoldOpenedWindowsPath(oc)
		}
	}

	profileHome := ""
	if actionfacts.DriveLetterPath(opened) {
		parts := strings.Split(opened, "/")
		if end, found, _ := outermostProfileFolder(parts); found {
			profileHome = v2FoldOpenedWindowsPath(strings.Join(parts[:end], "/"))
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
		if profileHome != "" && parent == profileHome {
			return spec, true
		}
		rest := parent
		if len(rest) >= 2 && rest[0] >= 'a' && rest[0] <= 'z' && rest[1] == ':' {
			rest = rest[2:]
		}
		trimmed := strings.Trim(rest, "/")
		if trimmed == "" {
			continue
		}
		segs := strings.Split(trimmed, "/")
		if len(segs) == 2 && (segs[0] == "users" || segs[0] == "home") && segs[1] != "" {
			return spec, true
		}
		if len(segs) >= 3 && (segs[len(segs)-2] == "users" || segs[len(segs)-2] == "home") && segs[len(segs)-1] != "" {
			if !v2IsDefiniteFixturePath(canon, foldedCWD, foldedHome, opened, cwdOpened, true) {
				return spec, true
			}
		}
	}
	return v2CredFileSpec{}, false
}

// v2FoldOpenedWindowsPath folds a path already normalized by windowsOpenedPath
// without stripping trailing dots or spaces (which windowsOpenedPath preserved
// intentionally for verbatim \?\ paths, 3-period folders, and trailing-space
// folder names).
func v2FoldOpenedWindowsPath(opened string) string {
	slashed := strings.ReplaceAll(opened, `\`, "/")
	drive := ""
	if len(slashed) >= 2 && ((slashed[0] >= 'A' && slashed[0] <= 'Z') || (slashed[0] >= 'a' && slashed[0] <= 'z')) && slashed[1] == ':' {
		drive = strings.ToLower(slashed[:2])
		slashed = slashed[2:]
	}
	if slashed == "" || slashed == "/" {
		if drive != "" {
			return drive
		}
		return "/"
	}
	rawParts := strings.Split(strings.TrimPrefix(slashed, "/"), "/")
	parts := make([]string, 0, len(rawParts))
	for _, seg := range rawParts {
		if seg != "" {
			parts = append(parts, v2WindowsNameFold(seg))
		}
	}
	if drive != "" {
		if len(parts) == 0 {
			return drive
		}
		return drive + "/" + strings.Join(parts, "/")
	}
	return "/" + strings.Join(parts, "/")
}

func v2IsSingleUserHomeRoot(value, prefix string) bool {
	if !strings.HasPrefix(value, prefix) {
		return false
	}
	user := strings.TrimPrefix(value, prefix)
	return user != "" && !strings.ContainsRune(user, '/')
}

func v2IsRecognizedHomeRoot(value string) bool {
	value = strings.TrimRight(value, "/")
	if value == "/root" ||
		v2IsSingleUserHomeRoot(value, "/home/") ||
		v2IsSingleUserHomeRoot(value, "/users/") {
		return true
	}
	if len(value) >= 4 && value[1] == ':' &&
		(v2IsSingleUserHomeRoot(value[2:], "/users/") || v2IsSingleUserHomeRoot(value[2:], "/home/")) {
		return true
	}
	if drive, ok := msysDriveMountAsDrivePath(value); ok {
		return v2IsSingleUserHomeRoot(drive[2:], "/users/")
	}
	return false
}

func v2IsHomeContainerDirectory(value string) bool {
	value = strings.TrimRight(value, "/")
	if len(value) >= 2 && value[1] == ':' {
		return value[2:] == "" || value[2:] == "/users" || value[2:] == "/home"
	}
	return value == "" || value == "/home" || value == "/users"
}

func v2NestedActiveHomeBelow(resolved, cwd, activeHome string) bool {
	if activeHome == "" {
		return false
	}
	account := path.Base(strings.TrimRight(activeHome, "/"))
	if account == "." || account == "/" || account == "" {
		return false
	}
	below := strings.TrimPrefix(strings.TrimRight(resolved, "/"), strings.TrimRight(cwd, "/"))
	parts := strings.Split(strings.Trim(below, "/"), "/")
	for i := 0; i+2 < len(parts); i++ {
		if (parts[i] == "users" || parts[i] == "home") && parts[i+1] == account {
			return true
		}
	}
	return false
}

// v2IsDefiniteFixturePath reports whether a credential-shaped target lies inside
// a project working directory (not a home root, home container, moved Windows
// profile, or nested active-account home) and therefore stays a test fixture.
func v2IsDefiniteFixturePath(resolvedFolded, cwdFolded, activeHomeFolded, openedRaw, cwdOpened string, isWin bool) bool {
	if resolvedFolded == "" || cwdFolded == "" ||
		(activeHomeFolded != "" && cwdFolded == activeHomeFolded) ||
		v2IsRecognizedHomeRoot(cwdFolded) || v2IsHomeContainerDirectory(cwdFolded) ||
		!pathWithin(resolvedFolded, cwdFolded) {
		return false
	}
	if isWin && openedRaw != "" && profileHomeAtOrAbove(openedRaw, cwdOpened) {
		return false
	}
	return !v2NestedActiveHomeBelow(resolvedFolded, cwdFolded, activeHomeFolded)
}

// v2IsDefiniteFixtureTarget is the convenience entry point for POSIX/Windows
// path strings before case-folding.
func v2IsDefiniteFixtureTarget(target, cwd, activeHome string) bool {
	if target == "" || cwd == "" {
		return false
	}
	isWin := windowsRootedSpelling(target) || windowsRootedSpelling(cwd)
	if isWin {
		ot, okT, _ := windowsOpenedPath(target, windowsVerbatimOperand(strings.TrimLeftFunc(target, unicode.IsSpace)))
		oc, okC, _ := windowsOpenedPath(cwd, false)
		if !okT || !okC {
			return false
		}
		ahFold := ""
		if activeHome != "" && windowsRootedSpelling(activeHome) {
			if oa, okA, _ := windowsOpenedPath(activeHome, false); okA {
				ahFold = v2FoldOpenedWindowsPath(oa)
			}
		}
		return v2IsDefiniteFixturePath(v2FoldOpenedWindowsPath(ot), v2FoldOpenedWindowsPath(oc), ahFold, ot, oc, true)
	}
	if !strings.HasPrefix(target, "/") || !strings.HasPrefix(cwd, "/") {
		return false
	}
	resFold := v2WindowsNameFold(path.Clean(target))
	cwdFold := v2WindowsNameFold(path.Clean(cwd))
	ahFold := ""
	if activeHome != "" && strings.HasPrefix(activeHome, "/") {
		ahFold = v2WindowsNameFold(path.Clean(activeHome))
	}
	return v2IsDefiniteFixturePath(resFold, cwdFold, ahFold, "", "", false)
}

func v2MatchPOSIXCredTarget(raw, activeHome, effCWD, callCWD string, fold, strict bool) (v2CredFileSpec, bool) {
	p := raw
	if strings.HasPrefix(p, "~/") && activeHome != "" {
		p = strings.TrimRight(activeHome, "/") + p[1:]
	} else if !strings.HasPrefix(p, "/") {
		if effCWD == "" || !strings.HasPrefix(effCWD, "/") {
			return v2CredFileSpec{}, false
		}
		p = strings.TrimRight(effCWD, "/") + "/" + p
	}
	clean := path.Clean(p)
	ah := ""
	if activeHome != "" && strings.HasPrefix(activeHome, "/") {
		ah = path.Clean(activeHome)
	}
	cwdClean := ""
	if callCWD != "" && strings.HasPrefix(callCWD, "/") {
		cwdClean = path.Clean(callCWD)
	}

	cmpPath := clean
	cmpHome := ah
	if fold {
		cmpPath = v2WindowsNameFold(clean)
		cmpHome = v2WindowsNameFold(ah)
	}
	foldedPath := v2WindowsNameFold(clean)
	foldedCWD := v2WindowsNameFold(cwdClean)
	foldedHome := v2WindowsNameFold(ah)

	isMatchingHomeParent := func(parent string) bool {
		if parent == "" {
			return false
		}
		if cmpHome != "" && parent == cmpHome {
			return true
		}
		if parent == "/root" {
			return true
		}
		segs := strings.Split(strings.TrimPrefix(parent, "/"), "/")
		if len(segs) == 2 && segs[1] != "" {
			return (fold && (segs[0] == "users" || segs[0] == "home")) ||
				(!fold && (segs[0] == "Users" || segs[0] == "home"))
		}
		if len(segs) >= 3 && segs[len(segs)-1] != "" {
			dirSeg := segs[len(segs)-2]
			isHomeDir := (fold && (dirSeg == "users" || dirSeg == "home")) ||
				(!fold && (dirSeg == "Users" || dirSeg == "home"))
			if isHomeDir && !v2IsDefiniteFixturePath(foldedPath, foldedCWD, foldedHome, "", "", false) {
				return true
			}
		}
		return false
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
		if isMatchingHomeParent(parent) {
			return spec, true
		}
	}

	// Strict tier also protects copies of AWS credentials (e.g. credentials.bak,
	// credentials.old), excluding templates/samples, in any letter case on a
	// case-folding host.
	if strict && fold {
		dir, base := path.Split(cmpPath)
		dir = strings.TrimRight(dir, "/")
		if strings.HasSuffix(dir, "/.aws") && strings.HasPrefix(base, "credentials.") && base != "credentials." {
			ext := strings.TrimPrefix(base, "credentials.")
			switch ext {
			case "sample", "example", "template", "tmpl", "dist":
			default:
				parent := strings.TrimSuffix(dir, "/.aws")
				if isMatchingHomeParent(parent) {
					return v2CredFileSpec{
						rel: ".aws/credentials", ruleID: "PATH-AWS-CREDS",
						title: "AWS credentials copy modification", severity: "CRITICAL",
						credSet: decide.SetAWSCredentials, target: decide.TargetCredential,
					}, true
				}
			}
		}
	}
	return v2CredFileSpec{}, false
}
