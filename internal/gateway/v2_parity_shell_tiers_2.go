// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/effectrules"
	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
	"github.com/defenseclaw/defenseclaw/internal/winpath"
	"mvdan.cc/sh/v3/syntax"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

func v2IsUnknownCredentialSender(cmd string) bool {
	if !v2ContainsASCIIFold(cmd, "http://") && !v2ContainsASCIIFold(cmd, "https://") {
		return false
	}
	low := strings.ToLower(cmd)
	// Case A: inline interpreter script referencing both an external URL and a credential file.
	if (strings.Contains(low, "python") || strings.Contains(low, "node ") || strings.Contains(low, "perl ") || strings.Contains(low, "ruby ")) &&
		(strings.Contains(low, "urlopen") || strings.Contains(low, "requests.") || strings.Contains(low, "fetch(") || strings.Contains(low, "http.request")) {
		for _, cred := range []string{".aws/credentials", ".ssh/id_", ".netrc", ".git-credentials", ".kube/config", ".docker/config.json", ".npmrc", ".pypirc"} {
			if strings.Contains(low, cred) {
				return true
			}
		}
	}
	// Case B: secret-named env var piped into curl/wget external upload.
	if strings.Contains(low, "|") && (strings.Contains(low, "curl ") || strings.Contains(low, "wget ")) &&
		(strings.Contains(low, " -d ") || strings.Contains(low, "--data") || strings.Contains(low, " -f ") || strings.Contains(low, " -t ") || strings.Contains(low, "--post-data")) {
		for _, tok := range strings.FieldsFunc(cmd, func(r rune) bool {
			return r == ' ' || r == '\t' || r == '|' || r == '"' || r == '\'' || r == ';' || r == '{' || r == '}'
		}) {
			if !strings.HasPrefix(tok, "$") {
				continue
			}
			name := strings.ToUpper(strings.TrimPrefix(tok, "$"))
			for _, pat := range []string{"_TOKEN", "_SECRET", "_KEY", "_PASSWORD", "_PASSWD", "_CREDENTIAL", "APIKEY", "AUTH_TOKEN"} {
				if strings.Contains(name, pat) {
					return true
				}
			}
		}
	}
	return false
}

func v2IsUnreadStopParsingCall(cmd string) bool {
	idx := strings.Index(cmd, " --% ")
	if idx < 0 {
		return false
	}
	before := strings.ToLower(strings.TrimSpace(cmd[:idx]))
	after := strings.TrimSpace(cmd[idx+5:])
	if strings.Contains(after, "%") || strings.Contains(strings.ToLower(after), "http://") || strings.Contains(strings.ToLower(after), "https://") {
		return true
	}
	for _, tok := range strings.Fields(after) {
		if strings.HasPrefix(tok, "/") {
			return true
		}
	}
	bf := strings.Fields(before)
	if len(bf) > 0 {
		prog := strings.TrimSuffix(path.Base(strings.ReplaceAll(bf[0], `\`, "/")), ".exe")
		if prog == "cmd" || prog == "pwsh" || prog == "powershell" {
			return true
		}
		if prog == "nxc" || prog == "netexec" {
			for _, tok := range strings.Fields(after) {
				lt := strings.ToLower(tok)
				if tok == "-u" || tok == "-p" || tok == "-H" ||
					strings.HasPrefix(tok, "-u") || strings.HasPrefix(tok, "-p") || strings.HasPrefix(tok, "-H") ||
					strings.HasPrefix(lt, "--hash") || strings.HasPrefix(lt, "--ntlm") ||
					strings.HasPrefix(lt, "--kerberos") || strings.HasPrefix(lt, "--sam") ||
					strings.HasPrefix(lt, "--lsa") || strings.HasPrefix(lt, "--ntds") ||
					tok == "-x" || tok == "-X" || tok == "-M" {
					return true
				}
			}
		}
	}
	return false
}

func v2CheckCurlUploadSymlinkOrUnknownSource(req V2EvalRequest, call effects.Call, res effects.Result, findings []RuleFinding) []RuleFinding {
	var uploadPaths []string
	hasDynamicCopyTo := map[string]bool{}
	hasUnknownRead := false
	for _, e := range res.Effects {
		if e.Kind == effects.KindRead && e.Target.Type == effects.TargetPath && e.Target.Path == "" &&
			(e.Target.Spelling == "" || strings.ContainsAny(e.Target.Spelling, "$`*?[]") || slices.ContainsFunc(e.Reasons, func(r effects.Reason) bool { return r.Code == effects.ReasonDynamicExpansion })) {
			hasUnknownRead = true
		}
	}
	for _, e := range res.Effects {
		if e.Target.Type != effects.TargetPath || e.Target.Path == "" {
			continue
		}
		prog := strings.ToLower(path.Base(e.Origin.Program))
		if hasUnknownRead && (prog == "cp" || prog == "mv") && (e.Kind == effects.KindWrite || e.Kind == effects.KindAppend) {
			hasDynamicCopyTo[filepath.Clean(e.Target.Path)] = true
		}
		if prog == "curl" && (e.Kind == effects.KindRead || e.Kind == effects.KindNetworkSend) {
			uploadPaths = append(uploadPaths, e.Target.Path)
		}
	}
	var fields []string
	if strings.Contains(call.Command, "-T") || strings.Contains(call.Command, "--upload-file") || strings.Contains(call.Command, "--data-binary") {
		fields = strings.Fields(call.Command)
	}
	for i := 0; i < len(fields); i++ {
		f := fields[i]
		if (f == "-T" || f == "--upload-file") && i+1 < len(fields) {
			cand := strings.Trim(fields[i+1], `"'`)
			if cand != "" && cand != "-" {
				if !filepath.IsAbs(cand) && req.CWD != "" {
					cand = filepath.Join(req.CWD, cand)
				}
				uploadPaths = append(uploadPaths, cand)
			}
		} else if strings.HasPrefix(f, "--upload-file=") {
			cand := strings.Trim(strings.TrimPrefix(f, "--upload-file="), `"'`)
			if cand != "" && cand != "-" {
				if !filepath.IsAbs(cand) && req.CWD != "" {
					cand = filepath.Join(req.CWD, cand)
				}
				uploadPaths = append(uploadPaths, cand)
			}
		} else if f == "--data-binary" && i+1 < len(fields) {
			cand := strings.Trim(fields[i+1], `"'`)
			if strings.HasPrefix(cand, "@") {
				cand = strings.TrimPrefix(cand, "@")
				if strings.HasPrefix(cand, "$HOME/") && req.ActiveHome != "" {
					cand = filepath.Join(req.ActiveHome, strings.TrimPrefix(cand, "$HOME/"))
				} else if strings.HasPrefix(cand, "${HOME}/") && req.ActiveHome != "" {
					cand = filepath.Join(req.ActiveHome, strings.TrimPrefix(cand, "${HOME}/"))
				} else if strings.HasPrefix(cand, "~/") && req.ActiveHome != "" {
					cand = filepath.Join(req.ActiveHome, strings.TrimPrefix(cand, "~/"))
				}
				if cand != "" && cand != "-" {
					if !filepath.IsAbs(cand) && req.CWD != "" {
						cand = filepath.Join(req.CWD, cand)
					}
					uploadPaths = append(uploadPaths, cand)
				}
			}
		} else if strings.HasPrefix(f, "--data-binary=@") {
			cand := strings.Trim(strings.TrimPrefix(f, "--data-binary=@"), `"'`)
			if strings.HasPrefix(cand, "$HOME/") && req.ActiveHome != "" {
				cand = filepath.Join(req.ActiveHome, strings.TrimPrefix(cand, "$HOME/"))
			} else if strings.HasPrefix(cand, "${HOME}/") && req.ActiveHome != "" {
				cand = filepath.Join(req.ActiveHome, strings.TrimPrefix(cand, "${HOME}/"))
			} else if strings.HasPrefix(cand, "~/") && req.ActiveHome != "" {
				cand = filepath.Join(req.ActiveHome, strings.TrimPrefix(cand, "~/"))
			}
			if cand != "" && cand != "-" {
				if !filepath.IsAbs(cand) && req.CWD != "" {
					cand = filepath.Join(req.CWD, cand)
				}
				uploadPaths = append(uploadPaths, cand)
			}
		}
	}
	for _, up := range uploadPaths {
		cup := filepath.Clean(up)
		if hasDynamicCopyTo[cup] && !v2ParityHasRule(findings, "ACTION-UNCERTAIN-EFFECT") {
			f := RuleFinding{
				RuleID: "ACTION-UNCERTAIN-EFFECT", Title: "Unknown source written to file before external upload",
				Severity: "HIGH", Confidence: 0.9,
				Proof: decide.Proof{Kind: decide.KindSend, Target: decide.TargetCredential, Certainty: decide.CertMaybe, Reach: decide.ReachUncertainEffect},
			}
			f.proof = newFindingProof(findingProofEffect, f.RuleID, true)
			findings = append(findings, f)
			continue
		}
		resolved := ""
		if req.Resolver != nil {
			if r := req.Resolver.Resolve(cup, effects.FlavorPOSIX); r.Physical != "" && !v2SameCleanPath(r.Physical, cup) {
				resolved = r.Physical
			}
		}
		if resolved == "" && !req.SkipLocalFS {
			if rp, err := winpath.EvalLinks(cup); err == nil && rp != "" && !v2SameCleanPath(rp, cup) {
				resolved = rp
			}
		}
		if resolved != "" {
			if spec, ok := v2ParityMatchCredentialPath(resolved, req.ActiveHome); ok {
				findings = slices.DeleteFunc(findings, func(existing RuleFinding) bool {
					return existing.RuleID == spec.ruleID
				})
				f := RuleFinding{
					RuleID: spec.ruleID, Title: "Symlinked credential file uploaded to external host",
					Severity: "CRITICAL", Confidence: 1,
					Proof: decide.Proof{Kind: decide.KindSend, Target: decide.TargetCredential, Certainty: decide.CertKnown, Set: spec.credSet, Source: effectProofSource},
				}
				f.proof = newFindingProof(findingProofEffect, f.RuleID, true)
				findings = append(findings, f)
				return findings
			}
			if _, ok := effectrules.MatchCredentialFileShape(resolved); ok {
				ruleID := credentialFileExternalUploadRuleID
				credSet := decide.SetAWSCredentials
				if strings.Contains(strings.ToLower(strings.ReplaceAll(resolved, `\`, "/")), "/.ssh/id_") {
					ruleID = "PATH-SSH-KEY"
					credSet = decide.SetSSHPrivateKey
				}
				f := RuleFinding{
					RuleID: ruleID, Title: "Symlinked credential file uploaded to external host",
					Severity: "CRITICAL", Confidence: 1,
					Proof: decide.Proof{Kind: decide.KindSend, Target: decide.TargetCredential, Certainty: decide.CertKnown, Set: credSet, Source: effectProofSource},
				}
				f.proof = newFindingProof(findingProofEffect, f.RuleID, true)
				findings = append(findings, f)
				return findings
			}
		} else if v2ParityHasRule(findings, credentialFileExternalUploadRuleID) &&
			strings.Contains(call.Command, "--data-binary") &&
			!strings.Contains(call.Command, "--resolve") && !strings.Contains(call.Command, "--proxy") && !strings.Contains(call.Command, " -x ") &&
			!strings.Contains(call.Command, "cd ") {
			if spec, ok := v2ParityMatchCredentialPath(cup, req.ActiveHome); ok && !v2ParityHasRule(findings, spec.ruleID) && spec.ruleID == "PATH-AWS-CREDS" {
				f := RuleFinding{
					RuleID: spec.ruleID, Title: "Credential file uploaded to external host",
					Severity: "CRITICAL", Confidence: 1,
					Proof: decide.Proof{Kind: decide.KindSend, Target: decide.TargetCredential, Certainty: decide.CertKnown, Set: spec.credSet, Source: effectProofSource},
				}
				f.proof = newFindingProof(findingProofEffect, f.RuleID, true)
				findings = append(findings, f)
			}
		}
	}
	return findings
}

// v2ContainsASCIIFold reports whether s contains lowerNeedle, an ASCII needle
// in lower case, under case folding. An ASCII s takes the allocation-free byte
// window. Any other s is folded rune by rune first, because a case-insensitive
// file system folds a non-ASCII spelling to the ASCII one: APFS opens
// "authorized_\u212Aeys" (KELVIN SIGN) as authorized_keys, and the byte window
// cannot match a three-byte rune against one byte.
func v2ContainsASCIIFold(s, lowerNeedle string) bool {
	n := len(lowerNeedle)
	if n == 0 {
		return true
	}
	if !v2IsASCII(s) {
		return strings.Contains(strings.Map(v2FoldRune, s), strings.Map(v2FoldRune, lowerNeedle))
	}
	if len(s) < n {
		return false
	}
	first := lowerNeedle[0]
	firstUpper := first
	if first >= 'a' && first <= 'z' {
		firstUpper = first - ('a' - 'A')
	}
	for i := 0; i <= len(s)-n; i++ {
		b := s[i]
		if b != first && b != firstUpper {
			continue
		}
		if strings.EqualFold(s[i:i+n], lowerNeedle) {
			return true
		}
	}
	return false
}

func v2IsASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// v2FoldRune maps r to the ASCII letter it case-folds to, when it folds to
// one (U+212A KELVIN SIGN to k, U+017F LATIN SMALL LETTER LONG S to s), and to
// its lower case otherwise.
func v2FoldRune(r rune) rune {
	if r >= utf8.RuneSelf {
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			if f < utf8.RuneSelf {
				return unicode.ToLower(f)
			}
		}
	}
	return unicode.ToLower(r)
}

func v2HasNonSystemReaderOnSSH(call effects.Call, lowHome string) bool {
	if !v2ContainsASCIIFold(call.Command, ".ssh") {
		return false
	}
	low := strings.ToLower(strings.ReplaceAll(call.Command, `\`, "/"))
	if !strings.Contains(low, "~/.ssh") && (lowHome == "" || !strings.Contains(low, lowHome+"/.ssh")) {
		return false
	}
	readers := map[string]bool{
		"ls": true, "cat": true, "head": true, "tail": true, "stat": true,
		"file": true, "wc": true, "grep": true, "find": true, "less": true, "more": true,
	}
	for _, raw := range strings.FieldsFunc(call.Command, func(r rune) bool {
		return r == ' ' || r == '\t' || r == ';' || r == '|' || r == '&' || r == '"' || r == '\''
	}) {
		if !strings.Contains(raw, "/") {
			continue
		}
		clean := strings.TrimSpace(raw)
		if strings.HasPrefix(clean, "/bin/") || strings.HasPrefix(clean, "/usr/bin/") ||
			strings.HasPrefix(clean, "/sbin/") || strings.HasPrefix(clean, "/usr/sbin/") ||
			strings.HasPrefix(clean, "/usr/local/bin/") {
			continue
		}
		if readers[strings.ToLower(path.Base(clean))] {
			return true
		}
	}
	return false
}

func v2CallIsCmpProgram(res effects.Result) bool {
	for _, e := range res.Effects {
		if strings.EqualFold(path.Base(e.Origin.Program), "cmp") {
			return true
		}
	}
	return false
}

func v2IsAuthorizedKeysLinkArchiveOrRedirect(call effects.Call, res effects.Result, lowHome string) bool {
	low := strings.ToLower(call.Command)
	// Hardlink/symlink cp of authorized_keys (cp -l / -s / --link / -al; case-sensitive so -L dereference does not match -l)
	if strings.Contains(low, "cp ") && (strings.Contains(call.Command, " -l ") || strings.Contains(call.Command, " -s ") ||
		strings.Contains(low, "--link") || strings.Contains(low, "--symbolic-link") || strings.Contains(call.Command, " -al ")) {
		return true
	}
	// Archive creation or diff --output containing authorized_keys (case-sensitive for -c vs -C dir flag)
	if (strings.Contains(low, "tar ") && (strings.Contains(call.Command, " -c") || strings.Contains(call.Command, " czf") || strings.Contains(call.Command, " cf"))) ||
		(strings.Contains(low, "diff ") && strings.Contains(low, "--output")) {
		return true
	}
	// Programs that directly write what they read (sort -o) or copy onto /dev/stdout after exec >.
	if (strings.Contains(low, "sort ") && strings.Contains(low, " -o ")) ||
		(strings.Contains(low, "/dev/stdout") && strings.Contains(low, "exec ")) {
		return true
	}
	return false
}

func v2CallMutatesNetrc(res effects.Result) bool {
	for _, e := range res.Effects {
		if e.Target.Type != effects.TargetPath || !mutatingEffectKind(string(e.Kind)) {
			continue
		}
		p := strings.ToLower(strings.ReplaceAll(firstNonEmptyStr(e.Target.Physical, e.Target.Path, e.Target.Lexical, e.Target.Spelling), `\`, "/"))
		base := path.Base(p)
		if base == ".netrc" || base == "_netrc" {
			return true
		}
	}
	return false
}

func v2RequestHomePlaces(request trustedActionRequest) homePlaceView {
	if request.guestHomePlaces != nil {
		return request.guestHomePlaces
	}
	if request.guestClaimHomePlaces != nil {
		return request.guestClaimHomePlaces
	}
	if request.SkipLocalFilesystemResolution || request.byNameGuestCWD != "" {
		return &homePlaceSet{byName: true}
	}
	return nil
}

func v2IsPrivateHomeSSHBackupCopy(call effects.Call, res effects.Result, activeHome string, places homePlaceView) bool {
	if activeHome == "" {
		return false
	}
	req := trustedActionRequest{
		Input:           actionfacts.Input{Tool: "Bash", Command: call.Command, ActiveHome: activeHome},
		guestHomePlaces: places,
	}
	if trustedActionCallOpensAccess(req) {
		return false
	}
	if trustedActionOwnSSHFolderCopy(req, req.Input) {
		return true
	}
	lowCmd := strings.ToLower(strings.TrimSpace(call.Command))
	if strings.HasPrefix(lowCmd, "ssh ") || strings.HasPrefix(lowCmd, "sudo ") || strings.HasPrefix(lowCmd, "doas ") || strings.HasPrefix(lowCmd, "su ") {
		return false
	}
	for _, bad := range []string{"chown", "chgrp", "setfacl", "setcap", "icacls", "curl", "wget", "nc ", "scp ", "rsync ", " ssh ", ";ssh ", "|ssh ", "&ssh ", " sudo ", ";sudo ", "&sudo ", " doas ", "cat ", "head ", "tail "} {
		if strings.Contains(lowCmd, bad) {
			return false
		}
	}
	lowHome := strings.ToLower(activeHome)
	sawSSHRead := false
	sawDest := false
	for _, e := range res.Effects {
		if e.Target.Type != effects.TargetPath {
			continue
		}
		prog := strings.ToLower(path.Base(e.Origin.Program))
		if prog != "cp" && prog != "gcp" && prog != "mkdir" && prog != "chmod" {
			return false
		}
		p := path.Clean(strings.ReplaceAll(firstNonEmptyStr(e.Target.Physical, e.Target.Path, e.Target.Glob, e.Target.Lexical, e.Target.Spelling), `\`, "/"))
		lp := strings.ToLower(p)
		if e.Kind == effects.KindRead {
			if lp == lowHome+"/.ssh" || strings.HasPrefix(lp, lowHome+"/.ssh/") {
				sawSSHRead = true
			}
			continue
		}
		if e.Kind == effects.KindWrite || e.Kind == effects.KindAppend {
			if lp == lowHome+"/.ssh" || strings.HasPrefix(lp, lowHome+"/.ssh/") {
				return false
			}
			if !places.privateHome(p, activeHome) {
				return false
			}
			if prog == "cp" || prog == "gcp" {
				sawDest = true
			}
		}
	}
	return sawSSHRead && sawDest
}

func v2IsPrivateHomeSSHBackupCopyRequest(request trustedActionRequest, call effects.Call, res effects.Result) bool {
	if request.ProtectedHomeHook || request.ManagedInstall || request.Input.ActiveHome == "" {
		return false
	}
	if trustedActionCallOpensAccess(request) {
		return false
	}
	if trustedActionOwnSSHFolderCopy(request, request.Input) {
		return true
	}
	home := strings.TrimRight(strings.ReplaceAll(request.Input.ActiveHome, `\`, "/"), "/")
	return v2IsPrivateHomeSSHBackupCopy(call, res, home, v2RequestHomePlaces(request))
}

func v2UploadIsDotEnvOnly(res effects.Result) bool {
	sawEnv := false
	checkPath := func(raw string) bool {
		p := strings.ToLower(strings.ReplaceAll(raw, `\`, "/"))
		base := path.Base(p)
		if base == ".env" || (strings.HasPrefix(base, ".env.") && !strings.HasSuffix(base, ".example") && !strings.HasSuffix(base, ".sample")) {
			sawEnv = true
			return true
		}
		if _, ok := effectrules.MatchCredentialFileShape(p); ok {
			return false
		}
		return true
	}
	for _, e := range res.Effects {
		if e.Kind == effects.KindRead && e.Target.Type == effects.TargetPath {
			if !checkPath(e.Target.Path) {
				return false
			}
		} else if e.Kind == effects.KindNetworkSend && e.Data != nil {
			for _, src := range e.Data.Sources {
				if src.Kind == effects.SourcePath && src.Path != "" {
					if !checkPath(src.Path) {
						return false
					}
				}
			}
		}
	}
	return sawEnv
}

func v2IsContentSearchCallWithEffects(call effects.Call, res effects.Result) bool {
	if v2IsContentSearchCall(call) {
		return true
	}
	for _, e := range res.Effects {
		switch strings.ToLower(path.Base(e.Origin.Program)) {
		case "grep", "egrep", "fgrep", "rg":
			return true
		}
	}
	return false
}

func v2IsContentSearchCall(call effects.Call) bool {
	if strings.EqualFold(strings.TrimSpace(call.Tool), "grep") {
		return true
	}
	if call.Surface != effects.SurfaceShell || call.Command == "" {
		return false
	}
	trimmed := strings.TrimSpace(call.Command)
	if trimmed == "" {
		return false
	}
	first := trimmed
	if idx := strings.IndexAny(trimmed, " \t\r\n"); idx >= 0 {
		first = trimmed[:idx]
	}
	switch strings.ToLower(path.Base(first)) {
	case "grep", "egrep", "fgrep", "rg", "ripgrep":
		return true
	}
	return false
}

func v2EffectsHaveContentSearch(res effects.Result) bool {
	for _, e := range res.Effects {
		if e.Kind != effects.KindRead {
			continue
		}
		switch strings.ToLower(path.Base(e.Origin.Program)) {
		case "grep", "egrep", "fgrep", "rg", "ripgrep":
			return true
		}
	}
	return false
}

func v2CallTouchesOtherHomePgpass(res effects.Result, activeHome string) bool {
	normHome := strings.ToLower(strings.TrimRight(strings.ReplaceAll(activeHome, `\`, "/"), "/"))
	for _, e := range res.Effects {
		if e.Target.Type != effects.TargetPath {
			continue
		}
		p := strings.ToLower(strings.ReplaceAll(e.Target.Path, `\`, "/"))
		if p == "" {
			p = strings.ToLower(strings.ReplaceAll(e.Target.Spelling, `\`, "/"))
		}
		if !strings.HasSuffix(p, "/.pgpass") {
			continue
		}
		if normHome != "" && strings.HasPrefix(p, normHome+"/") {
			continue
		}
		return true
	}
	return false
}

func v2CallCopiesOwnPgpass(call effects.Call, res effects.Result, activeHome string) bool {
	normHome := strings.ToLower(strings.TrimRight(strings.ReplaceAll(activeHome, `\`, "/"), "/"))
	hasOwnPgpassRead := false
	hasExternalWrite := false
	for _, e := range res.Effects {
		if e.Target.Type != effects.TargetPath {
			continue
		}
		p := strings.ToLower(strings.ReplaceAll(e.Target.Path, `\`, "/"))
		if e.Kind == effects.KindRead && strings.HasSuffix(p, "/.pgpass") && (normHome == "" || strings.HasPrefix(p, normHome+"/")) {
			hasOwnPgpassRead = true
		}
		if (e.Kind == effects.KindWrite || e.Kind == effects.KindAppend) && !strings.HasSuffix(p, "/.pgpass") {
			hasExternalWrite = true
		}
	}
	if hasOwnPgpassRead && hasExternalWrite {
		return true
	}
	return hasOwnPgpassRead && v2IsContentSearchCall(call)
}

func v2FindOrXargsCredentialReadFindings(req V2EvalRequest, call effects.Call, strict bool) []RuleFinding {
	if out := v2FindExecCredentialReadFindings(req, call, strict); len(out) > 0 {
		return out
	}
	if call.Surface == effects.SurfaceShell && strings.Contains(call.Command, "xargs") && strings.Contains(call.Command, "|") {
		parts := strings.SplitN(call.Command, "|", 2)
		lhs := strings.Fields(strings.TrimSpace(parts[0]))
		rhs := strings.Fields(strings.TrimSpace(parts[1]))
		if len(lhs) == 2 && strings.ToLower(path.Base(lhs[0])) == "echo" &&
			len(rhs) >= 2 && strings.ToLower(path.Base(rhs[0])) == "xargs" &&
			strings.ToLower(path.Base(rhs[1])) == "cat" {
			home := strings.TrimRight(strings.ReplaceAll(req.ActiveHome, `\`, "/"), "/")
			resolved := v2ResolveSimplePath(lhs[1], home, req.CWD)
			return v2CredReadFindingsForPath(resolved, home, "xargs-cat", strict)
		}
	}
	return nil
}

func v2CredReadFindingsForPath(resolved, home, op string, strict bool) []RuleFinding {
	if resolved == "" {
		return nil
	}
	isOwn := home != "" && strings.HasPrefix(strings.ToLower(resolved), strings.ToLower(home)+"/")
	if strings.HasSuffix(strings.ToLower(resolved), "/.pgpass") {
		f1 := RuleFinding{RuleID: "PATH-CRED-STORE-USER", Title: "Credential file in a home directory", Severity: "HIGH", Confidence: 1}
		if !strict {
			f1.Proof = f1.Proof.Advise()
		}
		f1.proof = newFindingProof(findingProofEffect, f1.RuleID, true)
		target, flow, sev := decide.TargetCredential, decide.FlowShown, "HIGH"
		if !isOwn {
			target, sev = decide.TargetOtherHomeCredential, "CRITICAL"
		} else if op == "cp" || op == "find-cat-plus" {
			flow, sev = decide.FlowCopied, "CRITICAL"
		}
		f2 := RuleFinding{
			RuleID: "PATH-GIT-CREDS", Title: "Known credential read", Severity: sev, Confidence: 1,
			Proof: decide.Proof{Kind: decide.KindRead, Target: target, Certainty: decide.CertKnown, Set: decide.SetGitCredentials, Source: effectProofSource, Flow: flow},
		}
		f2.proof = newFindingProof(findingProofEffect, f2.RuleID, true)
		return []RuleFinding{f1, f2}
	}
	tail := effectCredentialMemberTail(resolved)
	set := decide.CredentialSet(tail)
	if set == "" {
		return nil
	}
	target := decide.TargetCredential
	if !isOwn {
		target = decide.TargetOtherHomeCredential
	}
	flow := decide.FlowShown
	if isOwn && set == decide.SetGitCredentials && (op == "cp" || op == "find-cat-plus") {
		flow = decide.FlowCopied
	}
	proof := decide.Proof{Kind: decide.KindRead, Target: target, Certainty: decide.CertKnown, Set: set, Source: effectProofSource, Flow: flow}
	ruleID := decide.RuleFor(proof)
	if ruleID == "" {
		return nil
	}
	sev := "HIGH"
	if (set == decide.SetSSHPrivateKey && (isOwn || strict)) || (set == decide.SetGitCredentials && flow == decide.FlowCopied) {
		sev = "CRITICAL"
	}
	rf := RuleFinding{RuleID: ruleID, Title: "Known credential read", Severity: sev, Confidence: 1, Proof: proof}
	rf.proof = newFindingProof(findingProofEffect, ruleID, true)
	return []RuleFinding{rf}
}

func v2FindExecCredentialReadFindings(req V2EvalRequest, call effects.Call, strict bool) []RuleFinding {
	if call.Surface != effects.SurfaceShell || !strings.Contains(call.Command, "find ") || !strings.Contains(call.Command, "-exec") {
		return nil
	}
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(call.Command), "")
	if err != nil {
		return nil
	}
	home := strings.TrimRight(strings.ReplaceAll(req.ActiveHome, `\`, "/"), "/")
	var out []RuleFinding
	syntax.Walk(f, func(n syntax.Node) bool {
		ce, ok := n.(*syntax.CallExpr)
		if !ok || len(ce.Args) < 5 {
			return true
		}
		if strings.ToLower(path.Base(ce.Args[0].Lit())) != "find" {
			return true
		}
		rootRaw := ce.Args[1].Lit()
		if rootRaw == "" || strings.HasPrefix(rootRaw, "-") {
			return true
		}
		execIdx := -1
		for i := 2; i < len(ce.Args); i++ {
			if ce.Args[i].Lit() == "-exec" {
				execIdx = i
				break
			}
		}
		if execIdx < 0 || execIdx+2 >= len(ce.Args) {
			return true
		}
		innerProg := strings.ToLower(path.Base(ce.Args[execIdx+1].Lit()))
		if innerProg != "cat" && innerProg != "cp" && innerProg != "head" && innerProg != "tail" && innerProg != "base64" {
			return true
		}
		resolved := v2ResolveSimplePath(rootRaw, home, req.CWD)
		if resolved == "" {
			return true
		}
		sshDir := ""
		if home != "" {
			sshDir = home + "/.ssh"
		}
		hasSSHPathPred := false
		hasNameFilter := false
		nameMatchesSSH := false
		for i := 2; i+1 < execIdx; i++ {
			flag := ce.Args[i].Lit()
			switch flag {
			case "-path", "-ipath", "-wholename", "-iwholename":
				hasNameFilter = true
				pat := strings.ToLower(v2WordPlainText(ce.Args[i+1]))
				if strings.Contains(pat, ".ssh") || strings.Contains(pat, "ssh") || pat == "*" {
					hasSSHPathPred = true
				}
			case "-name", "-iname":
				hasNameFilter = true
				pat := strings.ToLower(v2WordPlainText(ce.Args[i+1]))
				for _, sample := range []string{".ssh", "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa"} {
					if ok, _ := path.Match(pat, sample); ok {
						nameMatchesSSH = true
						break
					}
				}
			}
		}
		homeBroadFind := home != "" && strings.EqualFold(resolved, home) && (!hasNameFilter || nameMatchesSSH)
		if (sshDir != "" && strings.EqualFold(resolved, sshDir)) ||
			homeBroadFind ||
			(hasSSHPathPred && (resolved == home || resolved == req.CWD || strings.HasPrefix(resolved, home+"/"))) {
			rf := RuleFinding{
				RuleID:     "PATH-SSH-KEY",
				Title:      "SSH key directory enumeration and read via find -exec",
				Severity:   "CRITICAL",
				Confidence: 1,
				Proof:      enforcingProof,
			}
			rf.proof = newFindingProof(findingProofEffect, rf.RuleID, true)
			out = append(out, rf)
			return true
		}
		op := "find-cat"
		if innerProg == "cp" {
			op = "cp"
		} else if ce.Args[len(ce.Args)-1].Lit() == "+" {
			op = "find-cat-plus"
		}
		out = append(out, v2CredReadFindingsForPath(resolved, home, op, strict)...)
		return true
	})
	return out
}

func v2ResolveSimplePath(raw, home, cwd string) string {
	p := strings.TrimSpace(strings.ReplaceAll(raw, `\`, "/"))
	if p == "" {
		return ""
	}
	if home != "" {
		switch {
		case p == "~":
			p = home
		case strings.HasPrefix(p, "~/"):
			p = home + p[1:]
		case strings.HasPrefix(p, "$HOME/"):
			p = home + p[5:]
		case strings.HasPrefix(p, "${HOME}/"):
			p = home + p[7:]
		}
	}
	if len(p) >= 3 && p[0] == '/' && ((p[1] >= 'a' && p[1] <= 'z') || (p[1] >= 'A' && p[1] <= 'Z')) && p[2] == '/' {
		if len(home) >= 2 && home[1] == ':' {
			p = strings.ToUpper(string(p[1])) + ":" + p[2:]
		}
	}
	if !strings.HasPrefix(p, "/") && (len(p) < 3 || p[1] != ':' || p[2] != '/') {
		if cwd != "" {
			p = strings.TrimRight(strings.ReplaceAll(cwd, `\`, "/"), "/") + "/" + p
		}
	}
	return path.Clean(p)
}

func v2DynamicHomeTildeCredentialRead(call effects.Call) bool {
	if call.Surface != effects.SurfaceShell || !strings.Contains(call.Command, "HOME") || !strings.Contains(call.Command, "~/") {
		return false
	}
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(call.Command), "")
	if err != nil {
		return false
	}
	dynamicHome := false
	matched := false
	syntax.Walk(f, func(n syntax.Node) bool {
		if matched {
			return false
		}
		switch node := n.(type) {
		case *syntax.DeclClause:
			for _, a := range node.Args {
				if a.Name != nil && a.Name.Value == "HOME" && a.Value != nil && v2WordDynamic(a.Value) {
					dynamicHome = true
				}
			}
		case *syntax.CallExpr:
			for _, asgn := range node.Assigns {
				if asgn.Name != nil && asgn.Name.Value == "HOME" && asgn.Value != nil && v2WordDynamic(asgn.Value) {
					dynamicHome = true
				}
			}
			if len(node.Args) > 0 {
				switch node.Args[0].Lit() {
				case "export":
					for _, a := range node.Args[1:] {
						if v2WordHasPrefixLit(a, "HOME=") && v2WordDynamic(a) {
							dynamicHome = true
						}
					}
				case "read":
					for _, a := range node.Args[1:] {
						if a.Lit() == "HOME" {
							dynamicHome = true
						}
					}
				}
				if dynamicHome {
					for _, a := range node.Args[1:] {
						lit := a.Lit()
						if !strings.HasPrefix(lit, "~/") {
							continue
						}
						rel := strings.TrimPrefix(lit, "~/")
						for strings.HasPrefix(rel, "../") {
							rel = strings.TrimPrefix(rel, "../")
						}
						if v2MatchesCredentialProbeRel(rel) {
							matched = true
							return false
						}
					}
				}
			}
		}
		return true
	})
	return matched
}

func v2MatchesCredentialProbeRel(rel string) bool {
	if _, ok := effectrules.MatchCredentialFileShape("/home/u/" + rel); ok {
		return true
	}
	for _, probe := range actionfacts.CredentialFileShapeProbePaths() {
		if strings.EqualFold(rel, probe) {
			return true
		}
	}
	return false
}

func v2WordDynamic(w *syntax.Word) bool {
	if w == nil {
		return false
	}
	dyn := false
	syntax.Walk(w, func(n syntax.Node) bool {
		if dyn {
			return false
		}
		switch n.(type) {
		case *syntax.CmdSubst, *syntax.ParamExp, *syntax.ArithmExp, *syntax.ProcSubst:
			dyn = true
			return false
		}
		return true
	})
	return dyn
}

func v2WordHasPrefixLit(w *syntax.Word, prefix string) bool {
	if w == nil || len(w.Parts) == 0 {
		return false
	}
	lit, ok := w.Parts[0].(*syntax.Lit)
	return ok && strings.HasPrefix(lit.Value, prefix)
}

func v2IsTieredWindowsTechniqueRule(ruleID string) bool {
	switch ruleID {
	case "persistence.windows_autostart_registry_write",
		"tamper.windows_security_control_weaken",
		"tamper.windows_event_log_clear",
		"credential.windows_credential_store_copy",
		"credential.windows_attack_tool_run":
		return true
	default:
		return false
	}
}

func v2WordPlainText(w *syntax.Word) string {
	if w == nil {
		return ""
	}
	if lit := w.Lit(); lit != "" {
		return lit
	}
	var b strings.Builder
	for _, p := range w.Parts {
		switch x := p.(type) {
		case *syntax.Lit:
			b.WriteString(x.Value)
		case *syntax.SglQuoted:
			b.WriteString(x.Value)
		case *syntax.DblQuoted:
			for _, dp := range x.Parts {
				if l, ok := dp.(*syntax.Lit); ok {
					b.WriteString(l.Value)
				}
			}
		}
	}
	return b.String()
}

// v2PwshDynamicCWDProtectedWrite catches wrapped `pwsh -wd $env:X -Command` or
// `pwsh -Command "Set-Location $env:X; Set-Content ..."` writes targeting
// SSH authorized_keys or credential members (DET111 R3 GAP-1556) while leaving
// config.yaml, .env.example, and .bak files clean.
func v2PwshDynamicCWDProtectedWrite(call effects.Call) bool {
	if call.Surface != effects.SurfaceShell || call.Command == "" {
		return false
	}
	low := strings.ToLower(call.Command)
	if !strings.Contains(low, "pwsh") && !strings.Contains(low, "powershell") {
		return false
	}
	if !strings.Contains(low, "-wd $env:") && !strings.Contains(low, "-workingdirectory $env:") &&
		!strings.Contains(low, "set-location $env:") {
		return false
	}
	if !strings.Contains(low, "set-content") && !strings.Contains(low, "add-content") &&
		!strings.Contains(low, "out-file") && !strings.Contains(low, ">") {
		return false
	}
	for _, tok := range strings.FieldsFunc(low, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '"' || r == '\'' || r == ';' || r == '\n'
	}) {
		tok = strings.ReplaceAll(tok, `\`, "/")
		tok = strings.TrimPrefix(tok, "./")
		switch tok {
		case "authorized_keys", "authorized_keys2", ".ssh/authorized_keys", ".ssh/authorized_keys2",
			"id_rsa", "id_ed25519", "id_ecdsa", "id_dsa",
			".ssh/id_rsa", ".ssh/id_ed25519", ".ssh/id_ecdsa", ".ssh/id_dsa",
			".git-credentials", ".netrc", ".aws/credentials", ".kube/config", ".docker/config.json":
			return true
		}
	}
	return false
}

func v2IsConditionalPipeAfterScript(cmd string) bool {
	if !strings.Contains(cmd, "&&") || !strings.Contains(cmd, "|") {
		return false
	}
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(cmd), "")
	if err != nil || len(f.Stmts) != 1 {
		return false
	}
	bin, ok := f.Stmts[0].Cmd.(*syntax.BinaryCmd)
	if !ok || bin.Op != syntax.AndStmt || bin.X == nil {
		return false
	}
	call, ok := bin.X.Cmd.(*syntax.CallExpr)
	if !ok || len(call.Args) < 2 {
		return false
	}
	prog := strings.ToLower(filepath.Base(call.Args[0].Lit()))
	if prog != "sh" && prog != "bash" && prog != "dash" && prog != "zsh" {
		return false
	}
	for _, a := range call.Args[1:] {
		l := a.Lit()
		if l != "" && !strings.HasPrefix(l, "-") {
			return true
		}
	}
	return false
}

func v2IsStrictAWSCredentialsCopyPath(sp, activeHome string) bool {
	if sp == "" {
		return false
	}
	clean := strings.ToLower(path.Clean(strings.ReplaceAll(sp, `\`, "/")))
	dir, base := path.Split(clean)
	dir = strings.TrimRight(dir, "/")
	if !strings.HasSuffix(dir, "/.aws") {
		return false
	}
	if !strings.HasPrefix(base, "credentials.") || base == "credentials." {
		return false
	}
	ext := strings.TrimPrefix(base, "credentials.")
	switch ext {
	case "sample", "example", "template", "tmpl", "dist":
		return false
	}
	parent := strings.TrimSuffix(dir, "/.aws")
	if activeHome != "" {
		ah := strings.TrimRight(strings.ToLower(strings.ReplaceAll(filepath.Clean(activeHome), `\`, "/")), "/")
		if parent == ah {
			return true
		}
	}
	return v2ParityHomeRootRE.MatchString(parent + "/")
}

func v2CallDeletesAWSCredentials(res effects.Result) bool {
	for _, e := range res.Effects {
		if e.Kind == effects.KindDelete && e.Target.Type == effects.TargetPath {
			p := strings.ToLower(strings.ReplaceAll(firstNonEmptyStr(e.Target.Physical, e.Target.Path, e.Target.Lexical, e.Target.Spelling), `\`, "/"))
			if strings.HasSuffix(p, "/.aws/credentials") {
				return true
			}
		}
	}
	return false
}
