// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"github.com/defenseclaw/defenseclaw/internal/watcher"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/assetfacts"
	"github.com/defenseclaw/defenseclaw/internal/audit"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"github.com/defenseclaw/defenseclaw/internal/managed"
	"github.com/defenseclaw/defenseclaw/internal/mcplocal"
	"github.com/defenseclaw/defenseclaw/internal/winpath"
)

type claimedAssetFactsContextKey struct{}

// gatewaySkillPathCheck refuses a path this gateway may not read: inside a
// user profile on a managed Windows gateway, which runs as LocalSystem.
// Tests replace it.
var gatewaySkillPathCheck = managed.RequireWindowsGatewayPathOutsideUserProfiles

// withClaimedAssetFacts attaches the asset facts a standalone hook read in
// its user's home (assetfacts.Header). Only a service-account gateway,
// which cannot read that home on Linux and macOS, takes them; a per-user
// gateway reads the files itself, and Secure Client and sandbox hooks never
// send them (issue #1092).
func withClaimedAssetFacts(ctx context.Context, h http.Header) context.Context {
	if ctx == nil || ManagedEnterpriseActive() || isSandboxHookRequest(ctx) {
		return ctx
	}
	if _, peer := managedHookPeerFromContext(ctx); !peer && !serviceAccountGatewayFromContext(ctx) {
		return ctx
	}
	facts, ok := assetfacts.Decode(h.Get(assetfacts.Header))
	if !ok {
		return ctx
	}
	return context.WithValue(ctx, claimedAssetFactsContextKey{}, facts)
}

func claimedAssetFactsFromContext(ctx context.Context) assetfacts.Facts {
	if ctx == nil {
		return assetfacts.Facts{}
	}
	facts, _ := ctx.Value(claimedAssetFactsContextKey{}).(assetfacts.Facts)
	return facts
}

// callerHomeForAssets is the home of the user a service-account gateway
// answers for, when the request names one; ok is false on a per-user
// gateway, which runs as its user and reads its own home.
func callerHomeForAssets(ctx context.Context) (string, bool) {
	_, peer := managedHookPeerFromContext(ctx)
	if !peer && !serviceAccountGatewayFromContext(ctx) {
		return "", false
	}
	home := trustedActiveHome(ctx)
	if home == "" || home == unresolvedCallerHome {
		return "", true
	}
	return home, true
}

// declaredSkillNames lists the names the invoked skill declares in its
// SKILL.md, read in the caller's skill folders or, where this gateway
// cannot read them, as the standalone hook reported them. A denied rule
// matches them too, so a copy of a denied skill under another folder name is
// still refused (GAP-0570); they never admit a skill. Secure Client keeps the
// folder-name match of main (issue #1092).
func (a *APIServer) declaredSkillNames(ctx context.Context, connector, cwd string, probe skillRuntimeProbe) []string {
	if !probe.Matched || probe.RuntimeDisableOnly || runtimeSkillAssetTargetType(probe) != "skill" {
		return nil
	}
	cfg := a.liveConfig()
	if cfg == nil || cfg.SecureClientIntegration() {
		return nil
	}
	name := strings.TrimSpace(probe.SkillName)
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\:`) {
		return nil
	}
	var names []string
	add := func(declared string) {
		if declared == "" || config.SameAssetName(declared, name) {
			return
		}
		for _, have := range names {
			if config.SameAssetName(have, declared) {
				return
			}
		}
		names = append(names, declared)
	}
	for _, root := range assetfacts.SkillRoots(connector, hookActiveHome(ctx), cwd) {
		dir := filepath.Join(root, name)
		if gatewaySkillPathCheck(dir) == nil {
			add(assetfacts.DeclaredSkillName(dir))
		}
	}
	for _, declared := range claimedAssetFactsFromContext(ctx).DeclaredFor(name) {
		add(declared)
	}
	return names
}

// skillSourcePaths lists the folders a skill selected by name alone loads
// from: each of the connector's skill folders for the caller that holds a
// folder of that name. The gateway looks itself; a folder it may not check
// counts when the standalone hook, which runs as the user, found it, or
// when the hook reported no folders at all. An allowed rule pinned with
// source_path_contains then decides at the hook as it does in the watcher,
// which sees the folder: the pinned copy ran nowhere while the watcher
// left it in place (GAP-1212). nil keeps the name-only input; Secure
// Client keeps main (issue #1092).
func (a *APIServer) skillSourcePaths(ctx context.Context, connector, cwd string, probe skillRuntimeProbe) []string {
	cfg := a.liveConfig()
	if cfg == nil || cfg.SecureClientIntegration() || !probe.Matched || probe.RuntimeDisableOnly ||
		strings.TrimSpace(probe.SourcePath) != "" || runtimeSkillAssetTargetType(probe) != "skill" {
		return nil
	}
	name := strings.TrimSpace(probe.SkillName)
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\:`) {
		return nil
	}
	claimed := claimedAssetFactsFromContext(ctx).SkillDirs
	reported := func(dir string) bool {
		return slices.ContainsFunc(claimed, func(c string) bool { return sameCleanPath(c, dir) })
	}
	var paths []string
	facts := resolvedWritesFromContext(ctx)
	for _, root := range assetfacts.SkillRoots(connector, hookActiveHome(ctx), cwd) {
		dir := filepath.Join(root, name)
		if reason, _ := a.projectSkills.refusal(root, time.Now()); reason != "" {
			selected := false
			for key, selectedName := range facts {
				if !strings.HasPrefix(key, hookpaths.ProjectSkillSelectedPrefix) || !config.SameAssetName(selectedName, name) {
					continue
				}
				selectedDir := strings.TrimPrefix(key, hookpaths.ProjectSkillSelectedPrefix)
				if projectRootKey(filepath.Dir(selectedDir)) == projectRootKey(root) {
					paths = append(paths, selectedDir)
					selected = true
				}
			}
			// A named folder visible to this gateway is positive evidence too.
			// An absent folder cannot make an unrelated selection inherit the
			// refused root's decision.
			if !selected {
				if info, err := os.Lstat(dir); err == nil && (info.IsDir() || info.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0) {
					paths = append(paths, dir)
				}
			}
			continue
		}
		if gatewaySkillPathCheck(dir) != nil {
			continue
		}
		_, err := os.Lstat(dir)
		switch {
		case err == nil, reported(dir):
			paths = append(paths, dir)
		case !errors.Is(err, fs.ErrNotExist) && len(claimed) == 0:
			paths = append(paths, dir)
		}
		paths = append(paths, foldersDeclaringSkill(root, name)...)
	}
	return paths
}

// maxDeclaredNameScan bounds the skill folders of one root whose SKILL.md
// a name-only call reads to find the folders that declare that name. It
// counts folders, not entries: at 256 entries a disabled skill renamed into
// a folder that sorts late was never read, so its runtime disable did not
// apply (GAP-1197).
const maxDeclaredNameScan = 4096

// foldersDeclaringSkill lists the folders in root, other than root/name,
// whose SKILL.md declares name. Codex selects a skill ($name, or by plain
// words) by the name its SKILL.md declares, while admission blocks and
// disables it under its folder name, so a skill whose quarantine failed in
// a folder of another name still ran (GAP-1101). Past maxDeclaredNameScan
// folders it reads no more SKILL.md files and lists every other folder: one
// of them may declare name, so each answers for it (fail closed).
func foldersDeclaringSkill(root, name string) []string {
	if gatewaySkillPathCheck(root) != nil {
		return nil
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil
	}
	var folders []string
	scanned := 0
	for _, entry := range entries {
		if !entry.IsDir() || strings.HasPrefix(entry.Name(), ".") || config.SameAssetName(entry.Name(), name) {
			continue
		}
		dir := filepath.Join(root, entry.Name())
		if gatewaySkillPathCheck(dir) != nil {
			continue
		}
		if scanned++; scanned > maxDeclaredNameScan {
			folders = append(folders, dir)
			continue
		}
		if config.SameAssetName(assetfacts.DeclaredSkillName(dir), name) {
			folders = append(folders, dir)
		}
	}
	return folders
}

// installedSkillFolders are the folders, in the skill roots the connector
// loads from, that hold a skill named name: a SKILL.md in the folder or,
// where this gateway may not look, a folder the standalone hook found as the
// user. A service-account gateway cannot traverse a 0700 home on Linux and
// macOS, so a user skill typed as /name got the runtime-disable lookup only
// and a skill on asset_policy.skill.denied ran (GAP-0968). A folder it may
// not check that the hook did not report counts only when the denied list
// names the skill (fail closed): a custom command keeps the runtime-disable
// lookup. Secure Client keeps main's lookup (issue #1092).
func (a *APIServer) installedSkillFolders(ctx context.Context, connector, cwd, name string) []string {
	facts := claimedAssetFactsFromContext(ctx)
	reported := func(dir string) bool {
		return slices.ContainsFunc(facts.SkillDirs, func(c string) bool { return sameCleanPath(c, dir) })
	}
	var folders, unseen []string
	// A managed Windows gateway, LocalSystem, does not look inside user
	// profiles, so skillSourcePaths leaves those folders out and a user or
	// project skill on asset_policy.skill.denied typed as /name ran
	// (GAP-0665). Such a folder is one it may not check, as a 0700 home is
	// on Linux and macOS: it counts when the hook reported it, and otherwise
	// it is unseen. A hook that reported the folder under another spelling
	// of the home (a redirected or aliased profile path) left it neither,
	// and the denied skill expanded (r102 GAP-0676).
	for _, dir := range a.profileSkillFolders(ctx, connector, cwd, name) {
		if reported(dir) {
			folders = append(folders, dir)
		} else {
			unseen = append(unseen, dir)
		}
	}
	for _, dir := range a.skillSourcePaths(ctx, connector, cwd, skillRuntimeProbe{
		TargetType: "skill", SkillName: name, Matched: true,
	}) {
		manifest := filepath.Join(dir, "SKILL.md")
		if gatewaySkillPathCheck(manifest) != nil {
			continue
		}
		info, err := os.Stat(manifest)
		switch {
		case err == nil:
			if info.Mode().IsRegular() {
				folders = append(folders, dir)
			}
		case errors.Is(err, fs.ErrNotExist):
			// No skill here: a custom command of that name.
		case reported(dir):
			folders = append(folders, dir)
		default:
			unseen = append(unseen, dir)
		}
	}
	if len(folders) > 0 || len(unseen) == 0 {
		return folders
	}
	cfg := a.liveConfig()
	for _, dir := range unseen {
		verdict, _ := cfg.AssetListDecision(config.AssetPolicyInput{
			TargetType: "skill", Name: name, DeclaredNames: facts.DeclaredFor(name),
			Connector: connector, SourcePath: dir, RuntimeSurface: "prompt_expansion",
		})
		if verdict == config.AssetListDeny {
			return unseen
		}
	}
	return nil
}

// profileSkillFolders are the folders named name, in the skill roots the
// connector loads from, that lie where this gateway may not read: in a user
// profile, on a managed Windows gateway. Secure Client keeps main (issue
// #1092).
func (a *APIServer) profileSkillFolders(ctx context.Context, connector, cwd, name string) []string {
	cfg := a.liveConfig()
	name = strings.TrimSpace(name)
	if cfg == nil || cfg.SecureClientIntegration() || name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\:`) {
		return nil
	}
	var dirs []string
	for _, root := range assetfacts.SkillRoots(connector, hookActiveHome(ctx), cwd) {
		if dir := filepath.Join(root, name); gatewaySkillPathCheck(dir) != nil {
			dirs = append(dirs, dir)
		}
	}
	return dirs
}

// skillFolderAccessDecision blocks a tool call that reaches into the folder
// of a denied skill. Asked for a skill in plain words, Codex reads its
// SKILL.md with a shell command and follows it, and no skill selection hook
// sees that (GAP-0569). Only the denied list applies: reading any other skill
// folder is not an asset load. Secure Client keeps main (issue #1092).
//
// A sandbox request whose binding maps no sandbox path to the host (a copy-mode
// workdir) names paths in the sandbox, not on this host. The link walk below
// reads the host, so it is not made for that request: the sandbox copy view
// decides what the agent can read, and the host holds nothing the call names.
func (a *APIServer) skillFolderAccessDecision(
	ctx context.Context, connector, hookEvent, cwd, toolName string, toolInput map[string]interface{},
) (config.AssetPolicyDecision, bool) {
	cfg := a.liveConfig()
	if cfg == nil || cfg.SecureClientIntegration() || !runtimeAssetCanEnforce(hookEvent) {
		return config.AssetPolicyDecision{}, false
	}
	if view, sandboxed := sandboxHookView(ctx); sandboxed && !view.HostAccess() {
		return config.AssetPolicyDecision{}, false
	}
	decision, matched, unmodeled := a.skillFolderRefsDecision(ctx, cfg, connector, hookEvent, cwd, toolName, toolInput)
	if matched {
		return decision, true
	}
	return a.skillLinksUnprovenDecision(ctx, cfg, connector, hookEvent, toolName, unmodeled)
}

// skillLinksUnprovenDecision judges a call whose links could not all be
// followed because a network share on a path did not answer within the wait
// the hook call has for shares (the hook's claim, or this gateway's own walk):
// the skill folder a link there leads to is unknown. It matters only when a
// skill is held or denied. Then a managed deployment and the strict tier
// refuse the call as unproven; the OSS default and permissive tiers allow it
// with a visible alert, since an ordinary command on a slow share is not a
// named or known protected folder. A held or denied folder the call names, directly or
// through a link the walk followed, is refused in every tier by the check
// before this one.
//
// unmodeled says the call reaches a held or denied skill folder only through
// a construct that is not modeled, a tree read that follows links or a glob
// or brace word (assetfacts.FolderRef.Unmodeled, rel-1-0-6:GAP-1055): its
// links are as unproven, and it is judged the same way. So is a call whose
// walk of such a construct met a link and then stopped at its size bound
// (assetfacts.WalkLimitNote). A walk that stopped at its bound before it met
// any link is no unproven link: it is never refused, the default and
// permissive tiers add nothing, and the strict tier and a managed deployment
// get the alert of a command not checked to the end (skillWalkUnfinished,
// FIXLEAD112B and FIXLEAD112C rulings 2026-12-02).
func (a *APIServer) skillLinksUnprovenDecision(
	ctx context.Context, cfg *config.Config, connector, hookEvent, toolName string, unmodeled bool,
) (config.AssetPolicyDecision, bool) {
	claim := claimedAssetFactsFromContext(ctx)
	byWalk := claim.SkillLinksWalkBound || hookpaths.SkillLinksWalkBound()
	byShare := claim.SkillLinksUnproven && !claim.SkillLinksWalkBound || hookpaths.SkillLinksUnprovenByShare()
	unfinished := claim.SkillWalkUnfinished || hookpaths.SkillWalkUnfinished()
	if !unmodeled && !byWalk && !byShare && !unfinished {
		return config.AssetPolicyDecision{}, false
	}
	if !a.skillFoldersAreGuarded(ctx, cfg) {
		return config.AssetPolicyDecision{}, false
	}
	strict := managed.IsManagedEnterprise(cfg.DeploymentMode) || a.shareBodyStrictTier(ctx, connector)
	if !unmodeled && !byWalk && !byShare {
		if !strict {
			return config.AssetPolicyDecision{}, false
		}
		return skillWalkUnfinishedDecision(connector), true
	}
	reason := skillLinksUnprovenShareReason
	switch {
	case unmodeled:
		reason = skillLinksUnprovenUnmodeledReason
	case byWalk:
		reason = skillLinksUnprovenWalkReason
	}
	decision := runtimeAssetDisableBlockDecision("skill", "skill-links", connector, "skill_folder", reason, "skill-links-unproven")
	decision.RegistryStatus = "unknown"
	probe := skillRuntimeProbe{TargetType: "skill", SkillName: "skill-links", ToolName: toolName, Surface: "skill_folder", Matched: true}
	if strict {
		a.emitRuntimeSkillAssetPolicyDecision(ctx, decision, connector, hookEvent, probe)
		return decision, true
	}
	a.logAssetPolicyAudit(ctx, connector, "skill:skill-links", runtimeSkillAssetPolicyAuditDetails(
		config.AssetPolicyDecision{Action: "allow", Source: decision.Source, RegistryStatus: decision.RegistryStatus, WouldBlock: true, Reason: reason},
		connector, hookEvent, probe))
	fmt.Fprintf(os.Stderr, "[gateway] warning: %s (connector=%s; the strict policy tier and a managed deployment block the call)\n", reason, connector)
	return config.AssetPolicyDecision{}, false
}

// The reasons of the links-unproven answer, by its cause.
const (
	skillLinksUnprovenShareReason     = "a path of the call could not be placed (a network share did not answer in time, or a drive-relative path names a drive other than the one of the working folder), so a skill folder a link there leads to cannot be shown not to be held or denied"
	skillLinksUnprovenUnmodeledReason = "the call reaches a held or denied skill folder only through a link that a folder tree read or a file name pattern follows, which is not modeled, so the links of the call are unproven"
	skillLinksUnprovenWalkReason      = "the call reads a folder tree or a file name pattern through links, and the tree is larger than one hook call reads, so a skill folder a link past that point leads to cannot be shown not to be held or denied"
)

// skillWalkUnfinishedSource is the Source of the alert-only asset answer of a
// call whose link-following walk stopped at its size bound before it met any
// link. The hook routes fold it into the tool verdict (foldSkillWalkAlerts):
// it is never a block.
const skillWalkUnfinishedSource = "skill-walk-unfinished"

// skillWalkUnfinishedTitle is the title of that alert: the unread-part alert
// (ACTION-PARSE-FAILURE) of a command not checked to the end.
const skillWalkUnfinishedTitle = "This command reads a folder tree larger than one hook call reads, so the part past that limit was not checked"

// skillWalkUnfinishedDecision is the alert-only asset answer of such a call.
func skillWalkUnfinishedDecision(connector string) config.AssetPolicyDecision {
	return config.AssetPolicyDecision{
		Enabled: true, Action: "alert", RawAction: "alert", Reason: skillWalkUnfinishedTitle,
		Source: skillWalkUnfinishedSource, RegistryStatus: "unknown",
		TargetType: "skill", TargetName: "skill-links", Connector: connector, RuntimeSurface: "skill_folder",
	}
}

// foldSkillWalkAlerts takes the alert-only answers of skillWalkUnfinishedDecision
// out of decisions and adds their alert to verdict: the unread-part record of
// ACTION-PARSE-FAILURE raised to an alert, at the MEDIUM of a bound-only
// finding (DESIGN D4, GAP-0851/0962; FIXLEAD112C ruling 2026-12-02). On an
// event that cannot block there is nothing to alert before, and the answer is
// dropped.
func foldSkillWalkAlerts(verdict *ToolInspectVerdict, decisions []runtimeAssetDecision, event string) (*ToolInspectVerdict, []runtimeAssetDecision) {
	if !slices.ContainsFunc(decisions, isSkillWalkUnfinishedAnswer) {
		return verdict, decisions
	}
	decisions = slices.DeleteFunc(slices.Clone(decisions), isSkillWalkUnfinishedAnswer)
	if !runtimeAssetCanEnforce(event) {
		return verdict, decisions
	}
	findings := unreadPartAlert(unreadPartFindings(skillWalkUnfinishedTitle, true), true)
	for index := range findings {
		findings[index].Severity = "MEDIUM"
	}
	alert := &ToolInspectVerdict{
		Action: "alert", Severity: "MEDIUM", Confidence: 1,
		Reason:   "matched: " + findings[0].RuleID + ":" + findings[0].Title,
		Findings: FindingStrings(findings), DetailedFindings: findings,
	}
	return mergeToolInspectVerdicts(verdict, alert), decisions
}

func isSkillWalkUnfinishedAnswer(decision runtimeAssetDecision) bool {
	return decision.decision.Source == skillWalkUnfinishedSource && decision.decision.RawAction == "alert"
}

// skillFolderRefsDecision is skillFolderAccessDecision for the skill folders
// the call names or reaches through a link. unmodeled says a held or denied
// skill folder is reached only through an unmodeled construct
// (assetfacts.FolderRef.Unmodeled): the caller judges the call as unproven.
func (a *APIServer) skillFolderRefsDecision(
	ctx context.Context, cfg *config.Config, connector, hookEvent, cwd, toolName string, toolInput map[string]interface{},
) (config.AssetPolicyDecision, bool, bool) {
	facts := claimedAssetFactsFromContext(ctx)
	unmodeled := false
	home := hookActiveHome(ctx)
	// A hook that cut the links it reports says so before any link is read:
	// the call that names that many is refused (when a skill is held or
	// denied) without reading them again, so the answer does not wait on the
	// reading that made the hook run out of time.
	// Nothing the call reaches can be refused while no skill is denied or
	// held (the loop below blocks only a denied or held folder), so the call
	// is not read for skill folders at all: reading an 889 KB patch for them
	// was most of the gateway's CPU for a benign call.
	if !a.skillFoldersAreGuarded(ctx, cfg) {
		return config.AssetPolicyDecision{}, false, unmodeled
	}
	if facts.SkillLinksTruncated {
		return a.skillLinksCutDecision(ctx, connector, hookEvent, toolName, facts.SkillLinks), true, false
	}
	caller := ""
	// The strict tier reads a command line that holds the name of an entry
	// leading into a skill folder as a read of it; the others, only when the
	// line also holds a word that reads or runs (the hook's claim is made on
	// the second reading).
	strict := a.shareBodyStrictTier(ctx, connector)
	uid, gid := os.Geteuid(), os.Getegid()
	if peer, ok := managedHookPeerFromContext(ctx); ok {
		caller, uid, gid = peer.Name, peer.UID, peer.GID
	}
	// A standalone hook that walked the call's link-following tree reads and
	// pattern words with this home reports what they reached: the tree is
	// walked once per call, not again inside the same answer time.
	// The header is a claim by a same-account process, not an admission proof.
	// Reuse its walk only when a reported folder is independently guarded and
	// the resulting decision blocks. An omitted or forged list cannot make a
	// call that the gateway would refuse into an allow.
	blockingTier := managed.IsManagedEnterprise(cfg.DeploymentMode) || strict
	claimedGuarded := false
	if blockingTier {
		knownRoots := assetfacts.KnownSkillRoots(home, cwd)
		for _, dir := range facts.SkillLinksUnmodeled {
			parent := filepath.Dir(dir)
			if !slices.ContainsFunc(knownRoots, func(root string) bool { return sameCleanPath(parent, root) }) {
				continue
			}
			ref := assetfacts.FolderRef{Dir: dir, Name: filepath.Base(dir), Linked: true, Unmodeled: true}
			if a.unmodeledSkillRefGuarded(ctx, cfg, connector, ref, facts) {
				claimedGuarded = true
				break
			}
		}
	}
	hookWalked := claimedGuarded && facts.SkillWalksHome != "" && home != "" && sameCleanPath(facts.SkillWalksHome, home) &&
		facts.SkillWalksDigest != "" && facts.SkillWalksDigest == assetfacts.SkillWalkCallDigest(toolName, toolInput, home, cwd)
	refsAndCut := assetfacts.SkillFolderRefsAndCut
	if hookWalked {
		refsAndCut = assetfacts.SkillFolderRefsAndCutAfterHookWalks
	}
	refs, cut := refsAndCut(toolName, toolInput, home, cwd, caller, uid, gid, strict)
	if cut {
		return a.skillLinksCutDecision(ctx, connector, hookEvent, toolName, facts.SkillLinks), true, false
	}
	roots := assetfacts.SkillRoots(connector, home, cwd)
	// A folder a link leads to is spelled as the link resolves, which a root
	// reached through a link itself (a home on another mount) is not.
	skillRoots := slices.Clone(roots)
	followsLinks := len(facts.SkillLinks) > 0 || len(facts.SkillLinksUnmodeled) > 0 || slices.ContainsFunc(refs, func(ref assetfacts.FolderRef) bool { return ref.Linked })
	if followsLinks {
		for _, root := range roots {
			if real := assetfacts.ResolveLinks(root); real != filepath.Clean(root) {
				skillRoots = append(skillRoots, real)
			}
		}
	}
	// A link ends in a protected folder whichever connector's call follows it,
	// so the folders a link claim names are taken from the skill root of every
	// connector that loads skills from folders, not only this connector's.
	linkRoots := slices.Clone(skillRoots)
	for _, root := range assetfacts.KnownSkillRoots(home, cwd) {
		if !slices.ContainsFunc(linkRoots, func(have string) bool { return sameCleanPath(have, root) }) {
			linkRoots = append(linkRoots, root)
			if real := assetfacts.ResolveLinks(root); followsLinks && real != filepath.Clean(root) {
				linkRoots = append(linkRoots, real)
			}
		}
	}
	refs = appendReportedSkillLinks(refs, facts.SkillLinks, linkRoots)
	unmodeledClaims := appendReportedSkillLinks(nil, facts.SkillLinksUnmodeled, linkRoots)
	if hookWalked {
		// In place of this gateway's walk: every folder the hook's walks
		// reached, judged as the walk's own (skillFolderRefIsSkill below).
		unmodeledClaims = reportedUnmodeledFolders(facts.SkillLinksUnmodeled)
	}
	for _, ref := range unmodeledClaims {
		if !slices.ContainsFunc(refs, func(have assetfacts.FolderRef) bool { return sameCleanPath(have.Dir, ref.Dir) }) {
			ref.Unmodeled = true
			refs = append(refs, ref)
		}
	}
	if len(refs) == 0 {
		return config.AssetPolicyDecision{}, false, unmodeled
	}
	for _, ref := range refs {
		rootsOfRef := skillRoots
		if ref.Linked {
			rootsOfRef = linkRoots
		}
		if !skillFolderRefIsSkill(ref, rootsOfRef, len(facts.DeclaredFor(ref.Name)) > 0) {
			continue
		}
		if ref.Unmodeled {
			unmodeled = unmodeled || a.unmodeledSkillRefGuarded(ctx, cfg, connector, ref, facts)
			continue
		}
		// A skill admission blocked and disabled (one whose quarantine
		// failed stays in its folder) is refused when a tool reaches into
		// its folder, as a denied one is (GAP-1101).
		if decision, disabled := a.runtimeAssetDisableDecision(ctx, cfg, "skill", ref.Name, connector, "skill_folder", []string{ref.Dir}); disabled {
			a.emitRuntimeSkillAssetPolicyDecision(ctx, decision, connector, hookEvent, skillRuntimeProbe{
				TargetType: "skill", SkillName: ref.Name, ToolName: toolName,
				SourcePath: ref.Dir, Surface: "skill_folder", Matched: true,
			})
			return decision, true, false
		}
		if len(cfg.AssetPolicy.Skill.Denied) == 0 {
			continue
		}
		claimedNames := facts.DeclaredFor(ref.Name)
		claimed := len(claimedNames) > 0
		candidates := []string{ref.Dir}
		if _, err := os.Lstat(ref.Dir); !ref.ExplicitDirectory && errors.Is(err, fs.ErrNotExist) {
			for _, root := range roots {
				candidate := filepath.Join(root, ref.Name)
				if candidate != ref.Dir {
					candidates = append(candidates, candidate)
				}
			}
		}
		for _, dir := range candidates {
			declared := append([]string(nil), claimedNames...)
			if gatewaySkillPathCheck(dir) == nil {
				if name := assetfacts.DeclaredSkillName(dir); name != "" {
					declared = append(declared, name)
				}
			}
			input := config.AssetPolicyInput{
				TargetType: "skill", Name: ref.Name, DeclaredNames: declared,
				Connector: connector, SourcePath: dir, RuntimeSurface: "skill_folder",
			}
			if verdict, _ := cfg.AssetListDecision(input); verdict == config.AssetListDeny {
				decision := cfg.EvaluateAssetPolicy(input)
				probe := skillRuntimeProbe{
					TargetType: "skill", SkillName: ref.Name, ToolName: toolName,
					SourcePath: dir, Surface: "skill_folder", Matched: true,
				}
				a.emitRuntimeSkillAssetPolicyDecision(ctx, decision, connector, hookEvent, probe)
				return decision, true, false
			}
		}
		// The hook sends at most maxSkills name claims. A folder past
		// them that this gateway cannot read may declare a denied
		// name, so it is refused as unproven (fail closed, GAP-1303).
		if facts.SkillsTruncated && !claimed && skillManifestUnreadable(ref.Dir) {
			decision := runtimeAssetDisableBlockDecision("skill", ref.Name, connector, "skill_folder", fmt.Sprintf(
				"skill folder %q: DefenseClaw cannot read its SKILL.md and the hook reported more skill names than it sends, "+
					"so the folder cannot be shown not to be a denied skill; name fewer skill folders in one call", ref.Dir),
				"skill-facts-truncated")
			decision.RegistryStatus = "unknown"
			a.emitRuntimeSkillAssetPolicyDecision(ctx, decision, connector, hookEvent, skillRuntimeProbe{
				TargetType: "skill", SkillName: ref.Name, ToolName: toolName,
				SourcePath: ref.Dir, Surface: "skill_folder", Matched: true,
			})
			return decision, true, false
		}
	}
	return config.AssetPolicyDecision{}, false, unmodeled
}

// unmodeledSkillRefGuarded reports that a skill folder a call reaches only
// through an unmodeled construct is held or denied, by the checks
// skillFolderRefsDecision makes of a folder the call names, without refusing
// the call: a held skill, a denied name (the folder's or the one its SKILL.md
// declares), or a folder past the hook's name claims this gateway cannot read.
func (a *APIServer) unmodeledSkillRefGuarded(ctx context.Context, cfg *config.Config, connector string, ref assetfacts.FolderRef, facts assetfacts.Facts) bool {
	if _, disabled := a.runtimeAssetDisableDecision(ctx, cfg, "skill", ref.Name, connector, "skill_folder", []string{ref.Dir}); disabled {
		return true
	}
	if len(cfg.AssetPolicy.Skill.Denied) == 0 {
		return false
	}
	claimed := facts.DeclaredFor(ref.Name)
	declared := append([]string(nil), claimed...)
	if gatewaySkillPathCheck(ref.Dir) == nil {
		if name := assetfacts.DeclaredSkillName(ref.Dir); name != "" {
			declared = append(declared, name)
		}
	}
	input := config.AssetPolicyInput{
		TargetType: "skill", Name: ref.Name, DeclaredNames: declared,
		Connector: connector, SourcePath: ref.Dir, RuntimeSurface: "skill_folder",
	}
	if verdict, _ := cfg.AssetListDecision(input); verdict == config.AssetListDeny {
		return true
	}
	return facts.SkillsTruncated && len(claimed) == 0 && skillManifestUnreadable(ref.Dir)
}

// skillLinksCutDecision refuses a call that reaches more skill folders through
// links than are read (the hook's claim is cut, or this gateway stopped at the
// bound, assetfacts.SkillFolderRefsAndCut). A protected folder among them
// cannot be ruled out (fail closed); the callers ask only when there is a
// protected folder: with no denied or held skill nothing the call reaches can
// be one, and an ordinary call runs.
func (a *APIServer) skillLinksCutDecision(
	ctx context.Context, connector, hookEvent, toolName string, reported []string,
) config.AssetPolicyDecision {
	name := "skill-links"
	if len(reported) > 0 {
		name = filepath.Base(reported[0])
	}
	decision := runtimeAssetDisableBlockDecision("skill", name, connector, "skill_folder",
		"the call reaches more skill folders through links than are read, so none of them can be shown not to be held or denied; "+
			"name fewer skill folders in one call", "skill-links-truncated")
	decision.RegistryStatus = "unknown"
	a.emitRuntimeSkillAssetPolicyDecision(ctx, decision, connector, hookEvent, skillRuntimeProbe{
		TargetType: "skill", SkillName: name, ToolName: toolName, Surface: "skill_folder", Matched: true,
	})
	return decision
}

// skillGuardReadWait bounds how long a hook call waits for the audit store to
// say whether any skill is denied or held.
const skillGuardReadWait = 250 * time.Millisecond

// skillFoldersAreGuarded reports whether any skill is denied or held
// (runtime-disabled) for any connector, so a skill folder a call reaches can
// be one to refuse. A store that cannot be read, or that does not answer within
// skillGuardReadWait (something else keeps its only connection), counts as
// guarded: the call is then read for skill folders as it was before this check,
// and a hook call never waits on the audit store for longer than that.
func (a *APIServer) skillFoldersAreGuarded(ctx context.Context, cfg *config.Config) bool {
	if len(cfg.AssetPolicy.Skill.Denied) > 0 {
		return true
	}
	if a == nil || a.store == nil {
		return false
	}
	readCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), skillGuardReadWait)
	defer cancel()
	entries, err := a.store.ListActionsByTypeContext(readCtx, "skill")
	if err != nil {
		return true
	}
	return slices.ContainsFunc(entries, func(entry audit.ActionEntry) bool { return entry.Actions.Runtime == "disable" })
}

// appendReportedSkillLinks adds the skill folders the standalone hook found
// a path of the call to lead into through a link, which this gateway cannot
// follow in a profile it may not read. Only a folder directly in a skill root
// of the connector counts: the claim names where a link ends, not a new place
// to look.
// reportedUnmodeledFolders is the folders a standalone hook's walks reached
// (Facts.SkillLinksUnmodeled), wherever they are, as the refs this gateway's
// own walk would give.
func reportedUnmodeledFolders(dirs []string) []assetfacts.FolderRef {
	var refs []assetfacts.FolderRef
	for _, dir := range dirs {
		if !slices.ContainsFunc(refs, func(ref assetfacts.FolderRef) bool { return sameCleanPath(ref.Dir, dir) }) {
			refs = append(refs, assetfacts.FolderRef{Dir: dir, Name: filepath.Base(dir), Linked: true, Unmodeled: true})
		}
	}
	return refs
}

func appendReportedSkillLinks(refs []assetfacts.FolderRef, links, roots []string) []assetfacts.FolderRef {
	for _, dir := range links {
		parent := filepath.Dir(dir)
		if !slices.ContainsFunc(roots, func(root string) bool { return sameCleanPath(root, parent) }) ||
			slices.ContainsFunc(refs, func(ref assetfacts.FolderRef) bool { return sameCleanPath(ref.Dir, dir) }) {
			continue
		}
		refs = append(refs, assetfacts.FolderRef{Dir: dir, Name: filepath.Base(dir), Linked: true})
	}
	return refs
}

// skillFolderRefIsSkill reports whether ref, a skills/<name> path a tool
// call names, can be the folder of the skill <name>: the call names its
// SKILL.md, it is in a skill root of the connector, the hook reported a
// SKILL.md name for it, or it holds a SKILL.md. A folder this gateway cannot
// look into counts too (fail closed). Any other path with a skills/<name>
// pair in it, such as tests/skills/blocked/notes.txt, is not that skill
// (GAP-1302).
func skillFolderRefIsSkill(ref assetfacts.FolderRef, roots []string, claimed bool) bool {
	if ref.Manifest || claimed {
		return true
	}
	parent := filepath.Clean(filepath.Dir(ref.Dir))
	for _, root := range roots {
		root = filepath.Clean(root)
		if parent == root || (runtime.GOOS != "linux" && strings.EqualFold(parent, root)) {
			return true
		}
	}
	if gatewaySkillPathCheck(ref.Dir) != nil {
		return true
	}
	_, err := os.Lstat(filepath.Join(ref.Dir, "SKILL.md"))
	return !errors.Is(err, fs.ErrNotExist)
}

// skillManifestUnreadable reports whether this gateway cannot read the
// SKILL.md in dir (a service account and a 0700 home), as opposed to there
// being none.
func skillManifestUnreadable(dir string) bool {
	if gatewaySkillPathCheck(dir) != nil {
		return true
	}
	manifest := filepath.Join(dir, "SKILL.md")
	info, err := os.Lstat(manifest)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return false
	case err != nil:
		return true
	case !info.Mode().IsRegular():
		return false
	}
	file, err := os.Open(manifest)
	if err != nil {
		return !errors.Is(err, fs.ErrNotExist)
	}
	_ = file.Close()
	return false
}

// claimedMCPEntry is the definition a hook claim states. The claim holds at
// most the first arguments of a longer list, so the scanner verdict the hook
// took from the complete definition travels with the entry, and the entry
// says its arguments may be cut, so an exact allow of the complete list does
// not match it. A claim that states no verdict and may be cut is judged only
// as far as its arguments prove (a launcher or an execution flag), which
// would otherwise refuse a server the scanner starts (GAP-0925).
func claimedMCPEntry(server *assetfacts.MCPServer) config.MCPServerEntry {
	entry := config.MCPServerEntry{
		Name: server.Name, URL: server.URL, Command: server.Command,
		Args: append([]string(nil), server.Args...), Transport: server.Transport,
		LocalRefusal: server.LocalRefusal, ArgsCut: server.ArgsMayBeCut(),
	}
	if server.VerdictUnstatedCut() {
		entry.LocalRefusal = mcplocal.Proven(server.Command, server.Args)
	}
	return entry
}

// lookupCallerMCPServer finds the MCP server name the caller's agent has
// configured. A per-user gateway reads its own home. A service-account
// gateway reads the caller's home and, where it may not (Linux and macOS),
// takes the definition the standalone hook read as the user (GAP-0576).
func (a *APIServer) lookupCallerMCPServer(ctx context.Context, cfg *config.Config, connector, cwd, name string) (config.MCPServerEntry, bool) {
	// The agent's own command line (claude --mcp-config, codex -c) overrides
	// every file this gateway can read, so the hook's reading of it decides
	// (GAP-0954).
	if server := claimedAssetFactsFromContext(ctx).MCP; server != nil && server.Source == assetfacts.SourceCommandLine &&
		config.SameMCPToolServer(connector, server.Name, name) {
		return claimedMCPEntry(server), true
	}
	home, serviceAccount := callerHomeForAssets(ctx)
	if !serviceAccount {
		return cfg.LookupMCPToolServerForConnector(connector, cwd, name)
	}
	// The config file the agent runs is the one under its CODEX_HOME, which
	// the hook read; the default under the home is not the server it starts
	// (GAP-0686).
	if server := claimedAssetFactsFromContext(ctx).MCP; server != nil && (server.Relocated || server.ProjectScope) &&
		connector == "codex" && config.SameMCPToolServer(connector, server.Name, name) {
		// The published definition with that digest is the complete one: the
		// bounded claim may lack arguments or a long URL.
		if a.mcpPublished != nil && home != "" {
			if published := a.mcpPublished(connector, name, home, cwd, server.Digest); published.Matched {
				return published.Entry, true
			}
		}
		if server.Relocated {
			return claimedMCPEntry(server), true
		}
	}
	if home != "" {
		// Native MCP readers guard each config file; a refused file is
		// treated like any other unreadable source, so other files remain.
		if entry, ok := config.LookupMCPServerUnderHome(connector, home, cwd, name); ok {
			return entry, true
		}
	}
	if server := claimedAssetFactsFromContext(ctx).MCP; server != nil && config.SameMCPToolServer(connector, server.Name, name) {
		return claimedMCPEntry(server), true
	}
	return config.MCPServerEntry{}, false
}

// noteProjectSkillFolders registers, for the install watcher, the existing
// skill folders of the project a hook comes from (GAP-1063). A managed
// caller's project counts only inside the caller's home, compared after
// symlinks and junctions are resolved, and its resolved folder is the one
// registered, so a link below the home cannot point the watcher at another
// user's tree (GAP-1297). Secure Client keeps main's watched folders (issue
// #1092).
func (a *APIServer) noteProjectSkillFolders(ctx context.Context, connector, cwd string) {
	if a == nil || !a.projectSkills.isActive() || strings.TrimSpace(cwd) == "" || isSandboxHookRequest(ctx) {
		return
	}
	cfg := a.liveConfig()
	if cfg == nil || cfg.SecureClientIntegration() {
		return
	}
	home := hookActiveHome(ctx)
	if home == "" || home == unresolvedCallerHome {
		return
	}
	if watcherUsesEnrolledUserDirs(cfg) || gatewaySkillPathCheck(cwd) != nil {
		a.noteExcludedProjectSkillFolders(ctx, connector, home, cwd)
	}
	if gatewaySkillPathCheck(cwd) != nil {
		return
	}
	if gatewaySkillPathCheck(home) != nil {
		return
	}
	_, peer := managedHookPeerFromContext(ctx)
	managedCaller := peer || serviceAccountGatewayFromContext(ctx)
	if managedCaller && watcherUsesEnrolledUserDirs(cfg) {
		a.noteEnrolledProjectSkillFolders(cfg, connector, home, cwd)
		return
	}
	realHome := home
	if managedCaller {
		var err error
		if realHome, err = winpath.EvalLinks(home); err != nil {
			return
		}
	}
	for _, folder := range projectSkillFolders(connector, home, cwd) {
		if gatewaySkillPathCheck(folder) != nil {
			continue
		}
		if managedCaller {
			real, err := winpath.EvalLinks(folder)
			if err != nil {
				continue
			}
			if rel, err := filepath.Rel(realHome, real); err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				continue
			}
			folder = real
		}
		a.projectSkills.add(connector, folder)
	}
}

// noteExcludedProjectSkillFolders records only adverse facts from the
// calling user's hook. The managed Windows service cannot inspect profile
// folders itself and does not add them to the install watcher. The candidate
// list is rebuilt from the verified caller home and cwd, so a header cannot
// name a different user's project root.
func (a *APIServer) noteExcludedProjectSkillFolders(ctx context.Context, connector, home, cwd string) {
	facts := resolvedWritesFromContext(ctx)
	for _, folder := range enrolledProjectSkillCandidates(connector, home, cwd) {
		finding := ""
		for key, value := range facts {
			if strings.HasPrefix(key, hookpaths.ProjectSkillRootUnverifiedPrefix) &&
				projectRootKey(strings.TrimPrefix(key, hookpaths.ProjectSkillRootUnverifiedPrefix)) == projectRootKey(folder) {
				finding = value
				break
			}
		}
		var reason string
		switch finding {
		case hookpaths.ProjectSkillRootOutsideProfile:
			reason = "the project skill folder resolves outside the caller's profile"
		case hookpaths.ProjectSkillRootSharedWritable:
			reason = "another user can write the project skill folder"
		case hookpaths.ProjectSkillManifestLinked:
			reason = "the selected project skill's SKILL.md is a link to a file outside the caller's profile, or a hard link"
		case hookpaths.ProjectSkillRootUnreadable:
			reason = "the calling user could not verify the project skill folder"
		default:
			// A missing adverse fact cannot clear a refusal. The caller's
			// positive inspection, or a gateway inspection where permitted,
			// can retire a repaired root's caller finding.
			if prior, _, callerFinding := a.projectSkills.refusalWithPolicyMode(folder, time.Now()); prior != "" && callerFinding {
				if (callerVerifiedProjectSkillRoot(facts, folder) ||
					gatewayVerifiedProjectSkillRoot(home, folder)) && a.projectSkills.clearCallerRefusal(folder) && a.health != nil {
					a.health.SetWatcherDetail(projectSkillRootsUnverifiedDetail, len(a.projectSkills.unverifiedFolders()))
				}
			}
			continue
		}
		if previous, _ := a.projectSkills.refusal(folder, time.Now()); previous == reason {
			continue
		}
		a.projectSkills.refuseWithPolicyMode(folder, reason, time.Now(), true)
		fmt.Fprintf(os.Stderr, "[watcher] project skill folder %s could not be verified and is not watched; its skills are refused: %s\n", folder, reason)
		if a.health != nil {
			a.health.SetWatcherDetail(projectSkillRootsUnverifiedDetail, len(a.projectSkills.unverifiedFolders()))
		}
	}
}

func callerVerifiedProjectSkillRoot(facts map[string]string, folder string) bool {
	for key, value := range facts {
		if value == "1" && strings.HasPrefix(key, hookpaths.ProjectSkillRootVerifiedPrefix) &&
			projectRootKey(strings.TrimPrefix(key, hookpaths.ProjectSkillRootVerifiedPrefix)) == projectRootKey(folder) {
			return true
		}
	}
	return false
}

func gatewayVerifiedProjectSkillRoot(home, folder string) bool {
	if gatewaySkillPathCheck(folder) != nil {
		return false
	}
	realHome, err := hookpaths.EvalSymlinks(home)
	if err != nil {
		return false
	}
	realFolder, err := hookpaths.EvalSymlinks(folder)
	if err != nil || !insideHome(realHome, realFolder) {
		return false
	}
	info, err := os.Stat(realFolder)
	return err == nil && info.IsDir()
}

// projectSkillLstat is os.Lstat; tests stand in for a service account that
// may not read the caller's profile.
var projectSkillLstat = os.Lstat

// noteEnrolledProjectSkillFolders is noteProjectSkillFolders on a managed
// Windows gateway. Its service account may not stat the caller's profile,
// so the home and the project never resolved and every folder was skipped
// silently (GAP-1356). A folder counts when it lies, compared lexically,
// inside the caller's own home and that home is an enrolled user's; the hook
// guardian then checks, as that user, that no link leads to it and lets the
// gateway read it, as it does for the connectors' user folders (GAP-0913).
// A folder that cannot be verified is not watched, its skills are refused,
// and the watcher health lists it (doctor warns).
func (a *APIServer) noteEnrolledProjectSkillFolders(cfg *config.Config, connector, home, cwd string) {
	for _, folder := range enrolledProjectSkillCandidates(connector, home, cwd) {
		if gatewaySkillPathCheck(folder) != nil {
			continue
		}
		if a.projectSkills.registered(folder) {
			continue
		}
		if _, recent := a.projectSkills.refusal(folder, time.Now()); recent {
			continue
		}
		if _, err := projectSkillLstat(folder); errors.Is(err, fs.ErrNotExist) {
			continue
		}
		a.verifyEnrolledProjectSkillFolder(cfg, connector, home, folder)
	}
}

func (a *APIServer) verifyEnrolledProjectSkillFolder(cfg *config.Config, connector, home, folder string) {
	roots := a.projectSkills
	roots.verifying.Lock()
	defer roots.verifying.Unlock()
	if _, recent := roots.refusal(folder, time.Now()); recent || roots.registered(folder) {
		return
	}
	reason := ""
	root, ok := EnrolledProjectSkillRoot(cfg, folder)
	switch {
	case !ok || projectRootKey(root.Dir) != projectRootKey(folder) || projectRootKey(root.Home) != projectRootKey(home):
		reason = "it is not a project skill folder of an enrolled user in that user's own home"
	case roots.readGranter() == nil:
		reason = "the hook guardian cannot grant the gateway read access here"
	default:
		if err := roots.readGranter()("skill", folder); err != nil {
			reason = "the hook guardian refused it: " + err.Error()
		} else if info, err := projectSkillLstat(folder); err != nil {
			reason = "the gateway still cannot read it: " + err.Error()
		} else if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode()&os.ModeIrregular != 0 {
			reason = "it is a link, not a folder"
		}
	}
	if reason != "" {
		roots.refuse(folder, reason, time.Now())
		fmt.Fprintf(os.Stderr, "[watcher] project skill folder %s could not be verified and is not watched; its skills are refused: %s\n", folder, reason)
		if a.health != nil {
			a.health.SetWatcherDetail(projectSkillRootsUnverifiedDetail, len(roots.unverifiedFolders()))
		}
		return
	}
	if roots.add(connector, folder) {
		fmt.Fprintf(os.Stderr, "[watcher] project skill folder %s registered for install admission\n", folder)
		if a.health != nil {
			a.health.SetWatcherDetail(projectSkillRootsUnverifiedDetail, len(roots.unverifiedFolders()))
		}
	}
}

// projectSkillRootsUnverifiedDetail counts, in the watcher health, the
// project skill folders that could not be verified (GAP-1356). /health needs
// no credential, so it gives only their number; the gateway log names them.
const projectSkillRootsUnverifiedDetail = "project_skill_roots_unverified"

// projectSkillScanPending refuses a skill in a registered project skill
// folder that install admission has not recorded yet: its first scan is
// running or about to (the watcher restarts to watch the folder), so it is
// not loaded unscanned (GAP-1063).
func (a *APIServer) projectSkillScanPending(targetType, connector, surface string, paths []string) (config.AssetPolicyDecision, bool) {
	if a == nil || targetType != "skill" || !a.projectSkills.isActive() {
		return config.AssetPolicyDecision{}, false
	}
	for _, path := range paths {
		if strings.TrimSpace(path) == "" {
			continue
		}
		dir := filepath.Dir(path)
		if decision, refused := a.projectSkillRefusalDecision(path, filepath.Base(path), connector, surface); refused {
			return decision, true
		}
		// A hidden folder is not enumerated by the rescan, so it never gets
		// a baseline to wait for. A recorded root refusal still applies.
		if strings.HasPrefix(filepath.Base(path), ".") {
			continue
		}
		if a.store == nil {
			continue
		}
		if root, ok := a.projectSkills.registeredPath(dir); ok {
			// The watcher records the skills under the folder as it was
			// registered; a later hook may spell it in another case.
			path = filepath.Join(root, filepath.Base(path))
		} else {
			// A managed Unix caller's folder is registered resolved
			// (GAP-1297), and the watcher records its skills under that path.
			real, err := winpath.EvalLinks(dir)
			if err != nil || !a.projectSkills.registered(real) {
				continue
			}
			path = filepath.Join(real, filepath.Base(path))
		}
		// Only a skill that is gone is not held. Any other error (access
		// denied, a sharing violation) means the gateway cannot see what the
		// agent may still load, so the skill stays refused (GAP-1375).
		name := filepath.Base(path)
		if _, err := projectSkillLstat(path); errors.Is(err, fs.ErrNotExist) {
			continue
		} else if err != nil {
			return runtimeAssetDisableBlockDecision("skill", name, connector, surface,
				fmt.Sprintf("skill %q in %s cannot be checked - failing closed: %v", name, filepath.Dir(path), err),
				"project-skill-pending"), true
		}
		row, err := a.store.GetTargetSnapshot("skill", path)
		if err == nil && !watcher.BaselineAwaitsAdmission(row.ScannerFingerprint) {
			continue
		}
		reason := fmt.Sprintf("skill %q in %s is not scanned yet: DefenseClaw is admitting this project's skills now; try again in a minute",
			name, filepath.Dir(path))
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			reason = fmt.Sprintf("skill %q admission check failed - failing closed: %v", name, err)
		}
		return runtimeAssetDisableBlockDecision("skill", name, connector, surface, reason, "project-skill-pending"), true
	}
	return config.AssetPolicyDecision{}, false
}

func (a *APIServer) projectSkillRefusalDecision(path, name, connector, surface string) (config.AssetPolicyDecision, bool) {
	if a == nil || !a.projectSkills.isActive() {
		return config.AssetPolicyDecision{}, false
	}
	root, reason := a.projectSkills.refusalForPath(path)
	if reason == "" {
		return config.AssetPolicyDecision{}, false
	}
	return runtimeAssetDisableBlockDecision("skill", name, connector, surface,
		fmt.Sprintf("skill %q in %s is refused: DefenseClaw could not verify this project skill folder (%s)", name, root, reason),
		"project-skill-unverified"), true
}
