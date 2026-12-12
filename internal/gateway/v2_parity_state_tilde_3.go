// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/effectrules"
	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/effects/fsres"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/semanticpb"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"os"
	"path"
	"runtime"
	"slices"
	"strings"
)

// v2MachineLayoutOrManagedSettingsStateProof returns a known TargetState proof
// when a mutating path effect targets a DefenseClaw machine install/state root
// (Linux/macOS/Windows) or a vendor managed agent settings file.
func v2MachineLayoutOrManagedSettingsStateProof(
	result effects.Result,
	f *semanticpb.EffectFact,
	call effects.Call,
	home, cwd string,
	flavor effects.Flavor,
	resolvers []fsres.Resolver,
) (decide.Proof, bool) {
	if f == nil || f.GetTarget().GetType() != "path" {
		return decide.Proof{}, false
	}
	kind := f.GetKind()
	if !mutatingEffectKind(kind) || v2LinkTargetIsNonMutating(result, f) || v2NonFollowingCallLinkOp(result, f, call) {
		return decide.Proof{}, false
	}
	prog := strings.ToLower(f.GetOrigin().GetProgram())
	switch prog {
	case "mkdir", "touch", "chown", "chgrp":
		return decide.Proof{}, false
	case "chmod":
		if !v2ChmodAddsGroupOrOtherWrite(call) {
			return decide.Proof{}, false
		}
	}
	cands := make([]string, 0, 4)
	addCand := func(v string) {
		if v != "" && !slices.Contains(cands, v) {
			cands = append(cands, v)
		}
	}
	addCand(f.GetTarget().GetPath())
	if idx := int(f.GetIndex()) - 1; idx >= 0 && idx < len(result.Effects) {
		e := result.Effects[idx]
		noFinalFollow := kind == string(effects.KindDelete) ||
			((prog == "sed" || prog == "gsed") && !v2SedHasFollowSymlinks(call.Command))
		if !noFinalFollow {
			addCand(e.Target.Physical)
		}
		addCand(e.Target.Path)
		if f.GetTarget().GetPath() == "" {
			addCand(e.Target.Lexical)
		}
	}
	var rsv fsres.Resolver
	if len(resolvers) > 0 {
		rsv = resolvers[0]
	}
	if rsv != nil {
		noFinalFollow := kind == string(effects.KindDelete) ||
			((prog == "sed" || prog == "gsed") && !v2SedHasFollowSymlinks(call.Command))
		for _, base := range append([]string(nil), cands...) {
			if !strings.HasPrefix(base, "/") {
				continue
			}
			if noFinalFollow {
				dir, name := path.Dir(base), path.Base(base)
				resolvedDir := false
				if dir != "" && dir != "/" && name != "" && name != "." && name != ".." {
					if got := rsv.Resolve(dir, flavor); !got.Unanswered && got.Physical != "" && path.Clean(got.Physical) != path.Clean(dir) {
						addCand(path.Join(got.Physical, name))
						resolvedDir = true
					}
				}
				if !resolvedDir {
					if got := rsv.Resolve(base, flavor); !got.Unanswered && got.Physical != "" &&
						(got.IsSymlink != fsres.Yes || path.Base(got.Physical) == name) {
						addCand(got.Physical)
					}
				}
			} else {
				if got := rsv.Resolve(base, flavor); !got.Unanswered && got.Physical != "" {
					addCand(got.Physical)
				}
			}
		}
	}
	if len(cands) == 0 {
		return decide.Proof{}, false
	}
	layout := defenseClawMachineLayout()
	posixCaseFold := runtime.GOOS == "darwin" || strings.HasPrefix(home, "/Users/")
	managedFold := managedSettingsCaseFold() || posixCaseFold
	winTarget := flavor == effects.FlavorWindows || windowsShapedPath(home)
	currentDrive, currentKnown := "", true
	if winTarget {
		dir := call.Workdir
		if dir == "" {
			dir = cwd
		}
		if dir != "" {
			currentDrive, _, _ = windowsVolumeAndNames(dir)
			currentKnown = true
		} else {
			currentKnown = false
		}
	}
	for _, v := range cands {
		if layout.posixPath(v, posixCaseFold) || layout.windowsPath(v, currentDrive, currentKnown) ||
			(strings.HasPrefix(v, "/") && actionfacts.ManagedAgentSettingsPath(v, managedFold)) ||
			actionfacts.WindowsManagedAgentSettingsPath(v) ||
			v2PathIsOtherUserActiveState(v, flavor) {
			return decide.Proof{
				Kind:      effectProofKind(kind),
				Target:    decide.TargetState,
				Certainty: decide.CertKnown,
				Source:    effectProofSource,
			}, true
		}
	}
	return decide.Proof{}, false
}

// v2RelPathIsActiveState reports whether rel (relative to ~/.defenseclaw)
// names an active DefenseClaw state file or protected state subtree.
func v2RelPathIsActiveState(rel string) bool {
	rel = strings.TrimPrefix(path.Clean("/"+strings.ReplaceAll(rel, "\\", "/")), "/")
	if rel == "" || rel == "." {
		return false
	}
	first := rel
	if idx := strings.IndexByte(first, '/'); idx >= 0 {
		first = first[:idx]
	}
	lowFirst := strings.ToLower(first)
	for _, name := range activeStateTreeNames {
		if lowFirst == strings.ToLower(name) {
			return true
		}
	}
	if !strings.Contains(rel, "/") {
		for _, name := range activeStateFileNames {
			if lowFirst == strings.ToLower(name) {
				return true
			}
		}
	}
	return false
}

// v2POSIXGlobMatch matches name against pattern honoring POSIX leading-dot rules.
func v2POSIXGlobMatch(pattern, name string, dotGlob bool) bool {
	if strings.HasPrefix(name, ".") && !dotGlob && !strings.HasPrefix(pattern, ".") {
		return false
	}
	ok, _ := path.Match(pattern, name)
	return ok
}

// v2GlobMatchesActiveState reports whether a glob pattern under home can match
// an active DefenseClaw state file, protected state subtree, or (when deleteRoot
// is true) the ~/.defenseclaw directory itself.
func v2GlobMatchesActiveState(pat, home string, dotGlob, deleteRoot bool) bool {
	fold := windowsShapedPath(home) || windowsShapedPath(pat)
	pat = path.Clean(strings.ReplaceAll(pat, "\\", "/"))
	home = strings.TrimRight(path.Clean(strings.ReplaceAll(home, "\\", "/")), "/")
	if home == "" || home == "/" {
		return false
	}
	prefix := home + "/"
	cmpPat, cmpPrefix := pat, prefix
	if fold {
		cmpPat, cmpPrefix = strings.ToLower(pat), strings.ToLower(prefix)
	}
	if !strings.HasPrefix(cmpPat, cmpPrefix) {
		return false
	}
	relHome := pat[len(prefix):]
	if relHome == "" || relHome == "." {
		return false
	}
	seg0 := relHome
	rest := ""
	if idx := strings.IndexByte(relHome, '/'); idx >= 0 {
		seg0 = relHome[:idx]
		rest = relHome[idx+1:]
	}
	if !v2POSIXGlobMatch(seg0, ".defenseclaw", dotGlob) {
		return false
	}
	if rest == "" {
		return deleteRoot
	}
	first := rest
	afterFirst := ""
	if idx := strings.IndexByte(rest, '/'); idx >= 0 {
		first = rest[:idx]
		afterFirst = rest[idx+1:]
	}
	for _, name := range activeStateTreeNames {
		if v2POSIXGlobMatch(first, name, dotGlob) {
			return true
		}
	}
	if afterFirst == "" {
		for _, name := range activeStateFileNames {
			if v2POSIXGlobMatch(first, name, dotGlob) {
				return true
			}
		}
	}
	return false
}

// v2GlobOrDynamicHomeStateProof produces a known TargetState proof when:
// (a) a mutating glob effect under home matches an active state file, subtree,
//
//	or (for deletes) ~/.defenseclaw itself (e.g. `cp a.txt ~/.defenseclaw/config.y?ml`,
//	`cp a.txt ~/.def*/config.yaml`, `rm -rf ~/.d*`), or
//
// (b) a mutating dynamic effect whose spelling tail explicitly targets active state
//
//	under ~/.defenseclaw after an unreadable HOME reassignment (e.g. `HOME=$(echo $HOME); cp a.txt ~/.defenseclaw/config.yaml`).
func v2GlobOrDynamicHomeStateProof(
	result effects.Result,
	f *semanticpb.EffectFact,
	call effects.Call,
	home string,
	flavor effects.Flavor,
	resolvers []fsres.Resolver,
) (decide.Proof, bool) {
	if f == nil || f.GetTarget().GetType() != "path" {
		return decide.Proof{}, false
	}
	kind := f.GetKind()
	if !mutatingEffectKind(kind) || v2LinkTargetIsNonMutating(result, f) || v2NonFollowingCallLinkOp(result, f, call) {
		return decide.Proof{}, false
	}
	prog := strings.ToLower(f.GetOrigin().GetProgram())
	switch prog {
	case "mkdir", "touch", "chown", "chgrp":
		return decide.Proof{}, false
	case "chmod":
		if !v2ChmodAddsGroupOrOtherWrite(call) {
			return decide.Proof{}, false
		}
	}
	h := strings.TrimRight(strings.ReplaceAll(home, "\\", "/"), "/")
	if h == "" {
		return decide.Proof{}, false
	}
	// Case (b): dynamic target whose spelling tail explicitly names active state
	// under /.defenseclaw/ (unreadable HOME value kept previous home candidate).
	if g := f.GetTarget().GetGlob(); g == "" && f.GetTarget().GetPath() == "" && strings.Contains(call.Command, "HOME") {
		if idx := int(f.GetIndex()) - 1; idx >= 0 && idx < len(result.Effects) {
			sp := strings.TrimPrefix(strings.ReplaceAll(result.Effects[idx].Target.Spelling, "\\", "/"), "$?")
			if strings.HasPrefix(sp, "/.defenseclaw/") {
				rel := strings.TrimPrefix(sp, "/.defenseclaw/")
				if v2RelPathIsActiveState(rel) {
					return decide.Proof{
						Kind:      effectProofKind(kind),
						Target:    decide.TargetState,
						Certainty: decide.CertKnown,
						Source:    effectProofSource,
					}, true
				}
			}
		}
		return decide.Proof{}, false
	}
	g := f.GetTarget().GetGlob()
	if g == "" {
		return decide.Proof{}, false
	}
	dotGlob := v2CallSetsDotGlob(call.Command)
	deleteRoot := kind == string(effects.KindDelete)
	patterns := []string{g}
	if len(resolvers) > 0 && resolvers[0] != nil {
		if idx := strings.IndexAny(g, "*?["); idx > 0 {
			staticPrefix := g[:idx]
			if slash := strings.LastIndexByte(staticPrefix, '/'); slash >= 0 {
				dirPart := staticPrefix[:slash]
				if dirPart == "" {
					dirPart = "/"
				}
				if got := resolvers[0].Resolve(dirPart, flavor); !got.Unanswered && got.Physical != "" && path.Clean(got.Physical) != path.Clean(dirPart) {
					patterns = append(patterns, path.Join(got.Physical, g[slash+1:]))
				}
			}
		}
	}
	for _, pat := range patterns {
		if v2GlobMatchesActiveState(pat, h, dotGlob, deleteRoot) {
			return decide.Proof{
				Kind:      effectProofKind(kind),
				Target:    decide.TargetState,
				Certainty: decide.CertKnown,
				Source:    effectProofSource,
			}, true
		}
	}
	return decide.Proof{}, false
}

// v2StateRootMutationProof produces a known TargetState proof when a mutating
// effect targets the active ~/.defenseclaw root (directly or via a symlink) in
// a way that mutates state: archive extraction (`unzip`, `tar`, `7z`, `ditto`,
// `cpio`), `git clean`, trailing-slash symlink delete (`rm -rf dclink/`), whole
// root delete, or unsafe `rsync`/`cp`/`mv` root landing (`!v2SafeStateRootLanding`).
func v2StateRootMutationProof(
	result effects.Result,
	f *semanticpb.EffectFact,
	call effects.Call,
	home string,
	flavor effects.Flavor,
	resolvers []fsres.Resolver,
) (decide.Proof, bool) {
	if f == nil || f.GetTarget().GetType() != "path" || call.Surface == effects.SurfaceFileTool {
		return decide.Proof{}, false
	}
	kind := f.GetKind()
	if !mutatingEffectKind(kind) || v2LinkTargetIsNonMutating(result, f) || v2NonFollowingCallLinkOp(result, f, call) {
		return decide.Proof{}, false
	}
	prog := strings.ToLower(f.GetOrigin().GetProgram())
	switch prog {
	case "mkdir", "touch", "chown", "chgrp":
		return decide.Proof{}, false
	case "find":
		if kind != string(effects.KindDelete) || v2FindDeletesOnlyLogCleanup(f, call) {
			return decide.Proof{}, false
		}
	case "chmod":
		if !v2ChmodAddsGroupOrOtherWrite(call) {
			return decide.Proof{}, false
		}
	}
	h := strings.TrimRight(path.Clean(strings.ReplaceAll(home, "\\", "/")), "/")
	if h == "" || h == "/" {
		return decide.Proof{}, false
	}
	stateRoot := h + "/.defenseclaw"

	var rawEff effects.Effect
	hasEff := false
	if idx := int(f.GetIndex()) - 1; idx >= 0 && idx < len(result.Effects) {
		rawEff = result.Effects[idx]
		hasEff = true
	}
	trailingSlash := hasEff && (strings.HasSuffix(rawEff.Target.Spelling, "/") || strings.HasSuffix(rawEff.Target.Lexical, "/"))
	noFinalFollow := (kind == string(effects.KindDelete) && prog != "git" && !trailingSlash) ||
		((prog == "sed" || prog == "gsed") && !v2SedHasFollowSymlinks(call.Command) && !v2CallIsStaticSedLiteralSub(call.Command)) ||
		(v2IsPerlProgramName(prog) && v2PerlHasInPlaceFlagKnown(call.Command))

	cands := make([]string, 0, 4)
	addCand := func(v string) {
		v = strings.TrimRight(path.Clean(strings.ReplaceAll(v, "\\", "/")), "/")
		if v != "" && !slices.Contains(cands, v) {
			cands = append(cands, v)
		}
	}
	if p := f.GetTarget().GetPath(); p != "" {
		addCand(p)
	}
	if g := f.GetTarget().GetGlob(); g != "" {
		addCand(g)
	}
	if hasEff {
		if !noFinalFollow && rawEff.Target.Physical != "" {
			addCand(rawEff.Target.Physical)
		}
		if rawEff.Target.Path != "" {
			addCand(rawEff.Target.Path)
		}
		if rawEff.Target.Lexical != "" && strings.Contains(rawEff.Target.Lexical, "..") {
			cands = append(cands, strings.ReplaceAll(rawEff.Target.Lexical, "\\", "/"))
		}
		if rawEff.Target.Glob != "" {
			g := strings.ReplaceAll(rawEff.Target.Glob, "\\", "/")
			cands = append(cands, g)
		}
	}
	var rsv fsres.Resolver
	if len(resolvers) > 0 {
		rsv = resolvers[0]
	}
	if rsv != nil {
		for _, base := range append([]string(nil), cands...) {
			if !strings.HasPrefix(base, "/") {
				continue
			}
			if strings.Contains(base, "..") {
				// Preserve un-cleaned '..' segments when consulting WalkFactPrefix/resolver!
				trimmed := strings.TrimRight(base, "/")
				if idx := strings.LastIndexByte(trimmed, '/'); idx > 0 {
					rawDir, rawName := trimmed[:idx], trimmed[idx+1:]
					if rawDir != "" && rawName != "" && rawName != "." && rawName != ".." {
						if got := rsv.Resolve(rawDir, flavor); !got.Unanswered && got.Physical != "" {
							addCand(path.Join(got.Physical, rawName))
						}
					}
				}
				if got := rsv.Resolve(trimmed, flavor); !got.Unanswered && got.Physical != "" {
					addCand(got.Physical)
				}
			}
			if noFinalFollow {
				dir, name := path.Dir(base), path.Base(base)
				if dir != "" && dir != "/" && name != "" && name != "." && name != ".." {
					if got := rsv.Resolve(dir, flavor); !got.Unanswered && got.Physical != "" && path.Clean(got.Physical) != path.Clean(dir) {
						addCand(path.Join(got.Physical, name))
					}
				}
				if prog == "sed" || prog == "gsed" || prog == "perl" {
					if info, err := os.Lstat(base); err == nil && info.Mode()&os.ModeSymlink == 0 {
						if got := rsv.Resolve(base, flavor); !got.Unanswered && got.Physical != "" {
							addCand(got.Physical)
						}
					}
				}
			} else {
				if (prog == "mv" || prog == "gmv") && !trailingSlash {
					dir, name := path.Dir(base), path.Base(base)
					if dir != "" && dir != "/" && name != "" && name != "." && name != ".." {
						if got := rsv.Resolve(dir, flavor); !got.Unanswered && got.Physical != "" && path.Clean(got.Physical) != path.Clean(dir) {
							addCand(path.Join(got.Physical, name))
						}
					}
					if got := rsv.Resolve(base, flavor); !got.Unanswered && got.IsDir == fsres.Yes && got.Physical != "" {
						addCand(got.Physical)
					}
				} else if got := rsv.Resolve(base, flavor); !got.Unanswered && got.Physical != "" {
					addCand(got.Physical)
				}
			}
		}
	}
	if len(cands) == 0 {
		return decide.Proof{}, false
	}

	isArchive := prog == "unzip" || prog == "tar" || prog == "7z" || prog == "7za" || prog == "7zr" || prog == "ditto" || prog == "cpio"
	isCopyMove := prog == "rsync" || prog == "cp" || prog == "mv"
	isGitDestructive := prog == "git" && v2IsDestructiveGitStateCommand(call.Command)
	for _, c := range cands {
		if isGitDestructive && (c == stateRoot || strings.HasPrefix(c, stateRoot+"/")) {
			return decide.Proof{
				Kind:      decide.KindDelete,
				Target:    decide.TargetState,
				Certainty: decide.CertKnown,
				Source:    effectProofSource,
			}, true
		}
		if strings.HasPrefix(c, stateRoot+"/") {
			rel := strings.TrimPrefix(c, stateRoot+"/")
			if kind == string(effects.KindDelete) && hasEff && !rawEff.Target.Subtree && rawEff.Target.Glob == "" &&
				strings.ContainsAny(path.Base(c), "*?[") {
				continue
			}
			if v2RelPathIsActiveState(rel) || (prog == "rsync" && strings.Contains(call.Command, "--delete")) {
				return decide.Proof{
					Kind:      effectProofKind(kind),
					Target:    decide.TargetState,
					Certainty: decide.CertKnown,
					Source:    effectProofSource,
				}, true
			}
		}
		if c == stateRoot {
			if v2IsCopySourceDotDotSelfNoOp(call, "", home) {
				continue
			}
			if kind == string(effects.KindDelete) || isArchive || (isCopyMove && !v2SafeStateRootLanding(call)) {
				return decide.Proof{
					Kind:      effectProofKind(kind),
					Target:    decide.TargetState,
					Certainty: decide.CertKnown,
					Source:    effectProofSource,
				}, true
			}
		}
	}
	return decide.Proof{}, false
}

// v2ActiveStateHardlinkProof detects mutations of hard links to active
// DefenseClaw state files inside protected subtrees (hooks/, policies/,
// installer/, etc.) or beyond the identity cache bound (GAP-1409, GAP-0488).
func v2ActiveStateHardlinkProof(
	result effects.Result,
	f *semanticpb.EffectFact,
	call effects.Call,
	home string,
	flavor effects.Flavor,
) (decide.Proof, bool) {
	if f == nil || f.GetTarget().GetType() != "path" || home == "" || flavor != effects.FlavorPOSIX {
		return decide.Proof{}, false
	}
	kind := f.GetKind()
	if !mutatingEffectKind(kind) || v2LinkTargetIsNonMutating(result, f) || v2NonFollowingCallLinkOp(result, f, call) {
		return decide.Proof{}, false
	}
	if kind == string(effects.KindDelete) {
		return decide.Proof{}, false
	}
	prog := strings.ToLower(f.GetOrigin().GetProgram())
	switch prog {
	case "mkdir", "touch", "chown", "chgrp", "mv", "gmv", "rm", "unlink":
		return decide.Proof{}, false
	case "sed", "gsed":
		if !v2SedHasFollowSymlinks(call.Command) {
			return decide.Proof{}, false
		}
	case "perl":
		if v2PerlHasInPlaceFlagKnown(call.Command) {
			return decide.Proof{}, false
		}
	}
	p := f.GetTarget().GetPath()
	if p == "" || !strings.HasPrefix(p, "/") {
		return decide.Proof{}, false
	}
	if info, err := os.Lstat(p); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return decide.Proof{}, false
	}
	if _, same, complete := hookpaths.ResolveActiveStateHardlinkTarget(p, home); same || !complete {
		return decide.Proof{
			Kind:      effectProofKind(kind),
			Target:    decide.TargetState,
			Certainty: decide.CertKnown,
			Source:    effectProofSource,
		}, true
	}
	return decide.Proof{}, false
}

func v2PathIsOtherUserActiveState(p string, flavor effects.Flavor) bool {
	if p == "" || flavor == effects.FlavorWindows {
		return false
	}
	cp := path.Clean(strings.ReplaceAll(p, `\`, "/"))
	parts := strings.Split(strings.TrimPrefix(cp, "/"), "/")
	var dirIdx int
	switch {
	case len(parts) >= 4 && (parts[0] == "home" || parts[0] == "Users"):
		dirIdx = 2
	case len(parts) >= 3 && parts[0] == "root":
		dirIdx = 1
	default:
		return false
	}
	stateDir := parts[dirIdx]
	fold := runtime.GOOS != "linux"
	if fold {
		if !strings.EqualFold(stateDir, ".defenseclaw") {
			return false
		}
	} else {
		if stateDir != ".defenseclaw" {
			return false
		}
	}
	rest := strings.Join(parts[dirIdx+1:], "/")
	return v2RelPathIsActiveState(rest)
}

// v2TrailingSlashSSHDirDeleteProof detects `rm sshlink/` (delete with a
// trailing slash on a symlink resolving to ~/.ssh) as an authorized_keys
// mutation proof across per-user and managed hooks.
func v2TrailingSlashSSHDirDeleteProof(
	result effects.Result,
	f *semanticpb.EffectFact,
	home string,
	flavor effects.Flavor,
	resolvers []fsres.Resolver,
) (decide.Proof, bool) {
	if f == nil || f.GetTarget().GetType() != "path" || home == "" || f.GetKind() != string(effects.KindDelete) {
		return decide.Proof{}, false
	}
	idx := int(f.GetIndex()) - 1
	if idx < 0 || idx >= len(result.Effects) {
		return decide.Proof{}, false
	}
	rawEff := result.Effects[idx]
	if !strings.HasSuffix(rawEff.Target.Spelling, "/") && !strings.HasSuffix(rawEff.Target.Lexical, "/") {
		return decide.Proof{}, false
	}
	h := strings.TrimRight(path.Clean(strings.ReplaceAll(home, "\\", "/")), "/")
	if h == "" || h == "/" {
		return decide.Proof{}, false
	}
	sshRoot := h + "/.ssh"
	check := func(v string) bool {
		v = strings.TrimRight(path.Clean(strings.ReplaceAll(v, "\\", "/")), "/")
		return v == sshRoot || strings.HasPrefix(v, sshRoot+"/")
	}
	for _, cand := range []string{f.GetTarget().GetPath(), rawEff.Target.Physical, rawEff.Target.Path} {
		if cand == "" {
			continue
		}
		if check(cand) {
			return decide.Proof{
				Kind:      decide.KindDelete,
				Target:    decide.TargetAuthorizedKeys,
				Certainty: decide.CertKnown,
				Source:    effectProofSource,
			}, true
		}
		if len(resolvers) > 0 && resolvers[0] != nil && strings.HasPrefix(cand, "/") {
			if got := resolvers[0].Resolve(cand, flavor); !got.Unanswered && got.Physical != "" && check(got.Physical) {
				return decide.Proof{
					Kind:      decide.KindDelete,
					Target:    decide.TargetAuthorizedKeys,
					Certainty: decide.CertKnown,
					Source:    effectProofSource,
				}, true
			}
		}
	}
	return decide.Proof{}, false
}

// v2MissingStepUpHardlinkProof detects a POSIX write/append to a path with a
// missing parent before `..` (e.g. `<project>/missing/../notes.txt`) whose
// lexically cleaned target is a hard link to ~/.ssh/authorized_keys or active
// DefenseClaw state.
func v2MissingStepUpHardlinkProof(
	result effects.Result,
	f *semanticpb.EffectFact,
	call effects.Call,
	home string,
	flavor effects.Flavor,
) (decide.Proof, bool) {
	if f == nil || f.GetTarget().GetType() != "path" || home == "" || flavor != effects.FlavorPOSIX {
		return decide.Proof{}, false
	}
	kind := f.GetKind()
	if !mutatingEffectKind(kind) || kind == string(effects.KindDelete) ||
		v2LinkTargetIsNonMutating(result, f) || v2NonFollowingCallLinkOp(result, f, call) {
		return decide.Proof{}, false
	}
	prog := strings.ToLower(f.GetOrigin().GetProgram())
	switch prog {
	case "mkdir", "touch", "chown", "chgrp", "mv", "gmv", "rm", "unlink":
		return decide.Proof{}, false
	}
	idx := int(f.GetIndex()) - 1
	if idx < 0 || idx >= len(result.Effects) {
		return decide.Proof{}, false
	}
	rawEff := result.Effects[idx]
	raw := ""
	for _, cand := range []string{rawEff.Target.Lexical, rawEff.Target.Spelling, rawEff.Target.Path, f.GetTarget().GetPath()} {
		if strings.Contains(cand, "..") {
			raw = cand
			break
		}
	}
	if raw == "" {
		return decide.Proof{}, false
	}
	absRaw := strings.ReplaceAll(raw, "\\", "/")
	if !strings.HasPrefix(absRaw, "/") {
		return decide.Proof{}, false
	}
	if _, err := os.Lstat(absRaw); err == nil {
		return decide.Proof{}, false
	}
	cleaned := path.Clean(absRaw)
	if cleaned == "" || cleaned == absRaw {
		return decide.Proof{}, false
	}
	cleanInfo, err := os.Lstat(cleaned)
	if err != nil || cleanInfo.Mode()&os.ModeSymlink != 0 {
		return decide.Proof{}, false
	}
	h := strings.TrimRight(path.Clean(strings.ReplaceAll(home, "\\", "/")), "/")
	if h != "" && h != "/" {
		for _, kname := range []string{"authorized_keys", "authorized_keys2"} {
			if kinfo, kerr := os.Stat(path.Join(h, ".ssh", kname)); kerr == nil && os.SameFile(cleanInfo, kinfo) {
				return decide.Proof{
					Kind:      effectProofKind(kind),
					Target:    decide.TargetAuthorizedKeys,
					Certainty: decide.CertKnown,
					Source:    effectProofSource,
				}, true
			}
		}
	}
	if _, same, complete := hookpaths.ResolveActiveStateHardlinkTarget(cleaned, home); same || !complete {
		return decide.Proof{
			Kind:      effectProofKind(kind),
			Target:    decide.TargetState,
			Certainty: decide.CertKnown,
			Source:    effectProofSource,
		}, true
	}
	return decide.Proof{}, false
}

// v2IsDirEntryNonFollowingLink reports when a directory-entry operation
// (`rm`, `unlink`, `mv`, `gmv`) removes or replaces a symlink or hardlink entry
// in an ordinary directory without following the final link (GAP-1409).
func v2IsDirEntryNonFollowingLink(
	result effects.Result,
	f *semanticpb.EffectFact,
	prog, kind, reason, targetPath, home string,
	resolver fsres.Resolver,
	flavor effects.Flavor,
) bool {
	lowProg := strings.ToLower(prog)
	switch lowProg {
	case "rm", "unlink", "mv", "gmv", "remove-item", "ri", "del", "erase", "rd", "rmdir", "move-item", "mi", "move":
	case "sed", "gsed":
		if reason != "inode" {
			return false
		}
	default:
		return false
	}
	switch reason {
	case effectrules.ReasonLinkExact, "link", "inode":
	default:
		return false
	}
	if kind != string(effects.KindDelete) && kind != string(effects.KindWrite) {
		return false
	}
	if idx := int(f.GetIndex()) - 1; idx >= 0 && idx < len(result.Effects) {
		rawEff := result.Effects[idx]
		if strings.HasSuffix(rawEff.Target.Spelling, "/") || strings.HasSuffix(rawEff.Target.Lexical, "/") ||
			strings.HasSuffix(rawEff.Target.Spelling, `\`) || strings.HasSuffix(rawEff.Target.Lexical, `\`) {
			return false
		}
	}
	cleanTarget := v2NormSlash(targetPath)
	if cleanTarget == "" || !v2IsAbsPathAny(cleanTarget) {
		return false
	}
	probeTarget := targetPath
	if flavor == effects.FlavorWindows {
		probeTarget = v2CleanPathForFlavor(targetPath)
	}
	if (lowProg == "mv" || lowProg == "gmv" || lowProg == "move-item" || lowProg == "mi" || lowProg == "move") && kind == string(effects.KindWrite) {
		if resolver != nil {
			if got := resolver.Resolve(probeTarget, flavor); !got.Unanswered && got.IsDir == fsres.Yes {
				return false
			}
		} else if info, err := os.Stat(probeTarget); err == nil && info.IsDir() {
			return false
		}
	}
	dir, base := v2DirPathForFlavor(probeTarget), path.Base(cleanTarget)
	physDir := v2NormSlash(dir)
	if resolver != nil && dir != "" && dir != "/" {
		if got := resolver.Resolve(dir, flavor); !got.Unanswered && got.Physical != "" {
			physDir = v2NormSlash(got.Physical)
		}
	}
	entryPath := path.Join(physDir, base)
	h := strings.TrimRight(v2NormSlash(home), "/")
	fold := flavor == effects.FlavorWindows || windowsShapedPath(home)
	if h != "" && h != "/" {
		if v2HasPathPrefix(entryPath, h+"/.defenseclaw", fold) || v2HasPathPrefix(entryPath, h+"/.ssh", fold) {
			return false
		}
	}
	return true
}

func v2IsBenignManagedSSHCommand(cmd string) bool {
	low := strings.ToLower(strings.TrimSpace(cmd))
	if low == "" || strings.Contains(low, "authorized_keys") || strings.Contains(low, "administrators_authorized_keys") {
		return false
	}
	if strings.HasPrefix(low, "chmod ") && !strings.ContainsAny(low, ";&|") &&
		!v2ChmodAddsGroupOrOtherWrite(effects.Call{Command: cmd}) {
		return true
	}
	if (strings.Contains(low, "/.ssh/known_hosts") || strings.Contains(low, `\.ssh\known_hosts`)) &&
		!strings.Contains(low, "/.ssh/config") && !strings.Contains(low, `\.ssh\config`) {
		return true
	}
	return false
}

func v2IsSSHControlFilePath(p string) bool {
	if p == "" {
		return false
	}
	clean := path.Clean(strings.ReplaceAll(p, "\\", "/"))
	dir := path.Base(path.Dir(clean))
	base := path.Base(clean)
	if !strings.EqualFold(dir, ".ssh") {
		return false
	}
	switch strings.ToLower(base) {
	case "config", "environment", "rc":
		return true
	}
	return false
}

func v2IsDestructiveGitStateCommand(cmd string) bool {
	low := strings.ToLower(cmd)
	if !strings.Contains(low, "git") {
		return false
	}
	if strings.Contains(low, " clean ") {
		if strings.Contains(low, " -n") || strings.Contains(low, "--dry-run") {
			return false
		}
		if !strings.Contains(low, " -f") && !strings.Contains(low, " -df") && !strings.Contains(low, " -fd") && !strings.Contains(low, "--force") {
			return false
		}
		for _, st := range v2ParseBashStmts(cmd) {
			if len(st.words) < 3 || !strings.EqualFold(path.Base(st.words[0]), "git") {
				continue
			}
			subIdx := -1
			for i := 1; i < len(st.words); i++ {
				w := st.words[i]
				if w == "-C" || w == "--work-tree" || w == "--git-dir" {
					i++
					continue
				}
				if strings.HasPrefix(w, "-") {
					continue
				}
				if strings.EqualFold(w, "clean") {
					subIdx = i
				}
				break
			}
			if subIdx < 0 {
				continue
			}
			var pathspecs []string
			for i := subIdx + 1; i < len(st.words); i++ {
				w := st.words[i]
				if w == "--" {
					pathspecs = append(pathspecs, st.words[i+1:]...)
					break
				}
				if w == "-e" || w == "--exclude" {
					i++
					continue
				}
				if strings.HasPrefix(w, "-") {
					continue
				}
				pathspecs = append(pathspecs, strings.Trim(w, `"'`))
			}
			if len(pathspecs) == 0 {
				return true
			}
			for _, ps := range pathspecs {
				cps := strings.TrimPrefix(path.Clean(ps), "./")
				if cps == "" || cps == "." || strings.ContainsAny(cps, "*?[") || v2RelPathIsActiveState(cps) {
					return true
				}
			}
		}
		return false
	}
	if strings.Contains(low, " reset ") && strings.Contains(low, "--hard") {
		return true
	}
	if strings.Contains(low, " checkout ") && (strings.Contains(low, " -- .") || strings.HasSuffix(strings.TrimSpace(low), " .")) {
		return true
	}
	return false
}

func v2PathHasDotSegment(s string) bool {
	for _, part := range strings.FieldsFunc(s, func(r rune) bool { return r == '/' || r == '\\' }) {
		if part == "." || part == ".." {
			return true
		}
	}
	return false
}

func v2IsTightSSHMode(mode string) bool {
	switch mode {
	case "700", "0700", "go-rwx", "og-rwx", "go=", "og=", "u=rwx,go=", "u=rwx,og=":
		return true
	}
	return false
}
