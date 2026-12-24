// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package inventory

import (
	"archive/zip"
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"
	"time"
)

func TestBuildSkillScanPackageReproducesDiscoveredVersion(t *testing.T) {
	home := t.TempDir()
	root := filepath.Join(home, ".agents", "skills", "checklist")
	files := map[string]string{
		"SKILL.md":               "A local test skill\n",
		"references/example.txt": "Example reference\n",
		"scripts/task.txt":       "An inert example\n",
	}
	writeSkillFiles(t, root, files)
	writeSkillFiles(t, root, map[string]string{".git/config": "Excluded metadata\n"})
	svc := NewContinuousDiscoveryServiceWithOptions(AIDiscoveryOptions{
		Enabled: true, Mode: "enhanced", HomeDir: home, DataDir: filepath.Join(home, "data"),
		TrackSkillScanSources: true,
	}, []AISignature{{
		ID: "codex", Category: SignalSupportedConnector, SupportedConnector: "codex",
		SkillPaths: []string{"~/.agents/skills"},
	}})
	cleanupPreparedDiscoveryService(t, svc)
	var evidence AIEvidence
	for _, signal := range svc.detectSkills() {
		for _, item := range signal.Evidence {
			if item.Type == "skill_entry" && item.PathHash == hashPath(root) {
				evidence = item
			}
		}
	}
	facts := evidence.Skill
	if facts == nil || facts.ContentStatus != SkillContentOK {
		t.Fatalf("could not discover skill version: %+v", facts)
	}
	first, err := svc.BuildSkillScanPackage(evidence.PathHash, facts.ContentHash)
	if err != nil {
		t.Fatal(err)
	}
	archive, err := zip.NewReader(bytes.NewReader(first), int64(len(first)))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, file := range archive.File {
		names = append(names, file.Name)
		reader, err := file.Open()
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(reader)
		reader.Close()
		if err != nil || string(body) != files[file.Name] {
			t.Fatalf("content mismatch for %q: %v", file.Name, err)
		}
	}
	if want := []string{"SKILL.md", "references/example.txt", "scripts/task.txt"}; !reflect.DeepEqual(names, want) {
		t.Fatalf("archive entries = %v, want %v", names, want)
	}

	file := filepath.Join(root, "scripts", "task.txt")
	stamp := time.Now().Add(-24 * time.Hour)
	if err := os.Chtimes(file, stamp, stamp); err != nil {
		t.Fatal(err)
	}
	second, err := svc.BuildSkillScanPackage(evidence.PathHash, facts.ContentHash)
	if err != nil || !bytes.Equal(first, second) {
		t.Fatalf("file timestamps changed the archive: %v", err)
	}
	writeSkillFiles(t, root, map[string]string{"scripts/task.txt": "Edited after discovery\n"})
	if data, err := svc.BuildSkillScanPackage(evidence.PathHash, facts.ContentHash); data != nil || !errors.Is(err, ErrSkillScanPackageUnavailable) {
		t.Fatalf("changed version returned bytes or wrong error: %v", err)
	}
}

func TestBuildSkillScanPackageFollowsDiscoveredPluginVersion(t *testing.T) {
	for _, agent := range []string{"claudecode", "codex", "cursor"} {
		t.Run(agent, func(t *testing.T) {
			t.Run("direct", func(t *testing.T) {
				testBuildSkillScanPackageFollowsPluginVersion(t, agent, false, "skills")
			})
			t.Run("linked", func(t *testing.T) {
				testBuildSkillScanPackageFollowsPluginVersion(t, agent, true, "skills")
			})
			if agent == "codex" {
				t.Run("system container", func(t *testing.T) {
					testBuildSkillScanPackageFollowsPluginVersion(t, agent, false, "skills/.system")
				})
			}
		})
	}
}

func testBuildSkillScanPackageFollowsPluginVersion(t *testing.T, agent string, linkAgentHome bool, skillDir string) {
	t.Helper()
	home := t.TempDir()
	agentHome := filepath.Join(home, ".claude")
	switch agent {
	case "codex":
		agentHome = filepath.Join(home, ".codex")
	case "cursor":
		agentHome = filepath.Join(home, ".cursor")
	}
	cacheRoot := filepath.Join(agentHome, "plugins", "cache")
	if linkAgentHome {
		link := agentHome
		if agent == "codex" || (agent == "claudecode" && runtime.GOOS == "windows") {
			// Keep the registry path plain where discovery requires it.
			link = cacheRoot
			if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		target := filepath.Join(home, "dotfiles", agent)
		if err := os.MkdirAll(target, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, link); err != nil {
			t.Skipf("creating a plugin ancestor symlink: %v", err)
		}
	}
	if agent == "codex" {
		writeSkillFiles(t, agentHome, map[string]string{
			"config.toml": "[plugins.\"checklist@official\"]\nenabled = true\n",
		})
	}
	cache := filepath.Join(cacheRoot, "official", "checklist")
	svc := NewContinuousDiscoveryServiceWithOptions(AIDiscoveryOptions{
		Enabled: true, Mode: "enhanced", HomeDir: home, DataDir: filepath.Join(home, "data"),
		TrackSkillScanSources: true,
	}, []AISignature{{
		ID: agent, Category: SignalSupportedConnector, SupportedConnector: agent,
	}})
	cleanupPreparedDiscoveryService(t, svc)

	install := func(version, reference string, stamp time.Time) {
		t.Helper()
		install := filepath.Join(cache, version)
		writeSkillFiles(t, filepath.Join(install, skillDir, "review"), map[string]string{
			"SKILL.md":      "Local review instructions\n",
			"reference.txt": reference,
		})
		switch agent {
		case "claudecode":
			writeClaudeRegistry(t, home, map[string]string{"checklist@official": install})
			return
		case "cursor":
			writeSkillFiles(t, install, map[string]string{cursorPluginCacheMarker: ""})
		}
		if err := os.Chtimes(install, stamp, stamp); err != nil {
			t.Fatal(err)
		}
	}
	discover := func() AIEvidence {
		t.Helper()
		for _, signal := range svc.detectSkills() {
			for _, item := range signal.Evidence {
				if item.Basename == "review" && item.Skill != nil && item.Skill.Scope == SkillScopePlugin {
					return item
				}
			}
		}
		t.Fatal("plugin skill version missing from discovery")
		return AIEvidence{}
	}
	assertReference := func(item AIEvidence, want string) {
		t.Helper()
		data, err := svc.BuildSkillScanPackage(item.PathHash, item.Skill.ContentHash)
		if err != nil {
			t.Fatal(err)
		}
		archive, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			t.Fatal(err)
		}
		file, err := archive.Open("reference.txt")
		if err != nil {
			t.Fatal(err)
		}
		defer file.Close()
		got, err := io.ReadAll(file)
		if err != nil || string(got) != want {
			t.Fatalf("packaged reference = %q, want %q: %v", got, want, err)
		}
	}
	stamp := time.Now().Add(-time.Hour)
	install("1.0.0", "Original reference\n", stamp)
	first := discover()
	assertReference(first, "Original reference\n")
	testSkillScanPackageDuringProfileRefresh(t, svc, first.PathHash, first.Skill.ContentHash)
	if agent == "cursor" {
		incomplete := filepath.Join(cache, "incomplete")
		writeSkillFiles(t, incomplete, map[string]string{"skills/review/SKILL.md": "Downloading\n"})
		if err := os.Chtimes(incomplete, stamp.Add(2*time.Minute), stamp.Add(2*time.Minute)); err != nil {
			t.Fatal(err)
		}
		assertReference(first, "Original reference\n")
	}
	install("1.1.0", "Updated reference\n", stamp.Add(time.Minute))
	if data, err := svc.BuildSkillScanPackage(first.PathHash, first.Skill.ContentHash); data != nil || !errors.Is(err, ErrSkillScanPackageUnavailable) {
		t.Fatalf("superseded plugin returned a package before the next discovery: %v", err)
	}
	second := discover()
	if first.PathHash != second.PathHash || first.Skill.ContentHash == second.Skill.ContentHash {
		t.Fatal("plugin upgrade must preserve the skill identity and change the content hash")
	}
	assertReference(second, "Updated reference\n")
	if data, err := svc.BuildSkillScanPackage(first.PathHash, first.Skill.ContentHash); data != nil || !errors.Is(err, ErrSkillScanPackageUnavailable) {
		t.Fatalf("old plugin version returned a package or the wrong error: %v", err)
	}
}

func TestBuildSkillScanPackageRefusesUnsafeOrAmbiguousContent(t *testing.T) {
	for _, kind := range []string{"symlink", "hardlink", "nested skill", "git pointer"} {
		t.Run(kind, func(t *testing.T) {
			home := t.TempDir()
			root := filepath.Join(home, "test-skill")
			writeSkillFiles(t, root, map[string]string{"SKILL.md": "A local test skill\n"})
			switch kind {
			case "symlink", "hardlink":
				target := filepath.Join(home, "fixture.txt")
				writeSkillFiles(t, home, map[string]string{"fixture.txt": "Inert sibling fixture\n"})
				createLink := os.Link
				if kind == "symlink" {
					createLink = os.Symlink
				}
				if err := createLink(target, filepath.Join(root, "reference.txt")); err != nil {
					t.Skipf("%s unavailable on this host: %v", kind, err)
				}
			case "nested skill":
				writeSkillFiles(t, root, map[string]string{"references/skill.md": "Second skill\n"})
			case "git pointer":
				writeSkillFiles(t, root, map[string]string{".git": "gitdir: /private/git/metadata\n"})
			}
			svc := &ContinuousDiscoveryService{opts: AIDiscoveryOptions{HomeDir: home, TrackSkillScanSources: true}}
			facts := svc.skillFacts(root, false)
			if facts == nil || facts.ContentStatus != SkillContentOK {
				t.Fatalf("could not discover test fixture: %+v", facts)
			}
			want := ErrSkillScanPackageUnsupported
			if kind == "hardlink" {
				want = ErrSkillScanPackageUnavailable
			}
			if data, err := svc.BuildSkillScanPackage(hashPath(root), facts.ContentHash); data != nil || !errors.Is(err, want) {
				t.Fatalf("%s returned bytes or wrong error: %v", kind, err)
			}
		})
	}
}

func TestBuildSkillScanPackageRetriesAfterHardLinkRemoved(t *testing.T) {
	home := t.TempDir()
	root := filepath.Join(home, "test-skill")
	writeSkillFiles(t, root, map[string]string{
		"SKILL.md": "A local test skill\n", "reference.txt": "Local reference\n",
	})
	link := filepath.Join(home, "external-link.txt")
	if err := os.Link(filepath.Join(root, "reference.txt"), link); err != nil {
		t.Skipf("hard links unavailable on this host: %v", err)
	}
	svc := &ContinuousDiscoveryService{opts: AIDiscoveryOptions{HomeDir: home, TrackSkillScanSources: true}}
	facts := svc.skillFacts(root, false)
	if facts == nil || facts.ContentStatus != SkillContentOK {
		t.Fatalf("could not discover hard-linked fixture: %+v", facts)
	}
	if data, err := svc.BuildSkillScanPackage(hashPath(root), facts.ContentHash); data != nil || !errors.Is(err, ErrSkillScanPackageUnavailable) {
		t.Fatalf("unsafe metadata returned bytes or a permanent rejection: %v", err)
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if hash := mustHashSkill(t, root); hash != facts.ContentHash {
		t.Fatal("removing an external hard link changed the discovered content hash")
	}
	if data, err := svc.BuildSkillScanPackage(hashPath(root), facts.ContentHash); err != nil || len(data) == 0 {
		t.Fatalf("same version did not recover after metadata repair: %v", err)
	}
}

func TestBuildSkillScanPackageRetriesAfterManifestRestored(t *testing.T) {
	home := t.TempDir()
	root := filepath.Join(home, "test-skill")
	writeSkillFiles(t, root, map[string]string{
		"SKILL.md": "A local test skill\n", "reference.txt": "Local reference\n",
	})
	svc := &ContinuousDiscoveryService{opts: AIDiscoveryOptions{HomeDir: home, TrackSkillScanSources: true}}
	facts := svc.skillFacts(root, false)
	if facts == nil || facts.ContentStatus != SkillContentOK {
		t.Fatalf("could not discover fixture: %+v", facts)
	}
	manifest, saved := filepath.Join(root, "SKILL.md"), filepath.Join(home, "saved-manifest.md")
	if err := os.Rename(manifest, saved); err != nil {
		t.Fatal(err)
	}
	if data, err := svc.BuildSkillScanPackage(hashPath(root), facts.ContentHash); data != nil || !errors.Is(err, ErrSkillScanPackageUnavailable) {
		t.Fatalf("missing manifest returned bytes or a permanent rejection: %v", err)
	}
	if err := os.Rename(saved, manifest); err != nil {
		t.Fatal(err)
	}
	if hash := mustHashSkill(t, root); hash != facts.ContentHash {
		t.Fatal("restoring the manifest did not restore the discovered content hash")
	}
	if data, err := svc.BuildSkillScanPackage(hashPath(root), facts.ContentHash); err != nil || len(data) == 0 {
		t.Fatalf("same version did not recover after restoring its manifest: %v", err)
	}
}

func TestBuildSkillScanPackageConcurrentProfileRefresh(t *testing.T) {
	home := t.TempDir()
	root := filepath.Join(home, "test-skill")
	writeSkillFiles(t, root, map[string]string{"SKILL.md": "A local test skill\n"})
	svc := &ContinuousDiscoveryService{opts: AIDiscoveryOptions{HomeDir: home, TrackSkillScanSources: true}}
	facts := svc.skillFacts(root, false)
	if facts == nil || facts.ContentStatus != SkillContentOK {
		t.Fatalf("could not discover fixture: %+v", facts)
	}
	testSkillScanPackageDuringProfileRefresh(t, svc, hashPath(root), facts.ContentHash)
	if svc.profileOwnersScan() {
		t.Fatal("profile refresh changed the per-user fixture into a profile-owner scan")
	}
}

// Full discovery replaces the profile context under scanMu while the gateway
// packages skills asynchronously. Exercise the actual packaging reads so -race
// also covers trust lookups in plugin registration and cache checks.
// Keep the original profile mode: adding synthetic owners to a per-user service
// would make subsequent Windows discovery reject its supported linked paths.
func testSkillScanPackageDuringProfileRefresh(t *testing.T, svc *ContinuousDiscoveryService, pathHash, contentHash string) {
	t.Helper()
	svc.scanMu.Lock()
	home := svc.opts.HomeDir
	homes := append([]string(nil), svc.opts.HomeDirs...)
	owners := append([]discoveryHomeOwner(nil), svc.opts.homeOwners...)
	svc.scanMu.Unlock()
	started, stop, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		close(started)
		for {
			select {
			case <-stop:
				return
			default:
			}
			svc.scanMu.Lock()
			svc.opts.HomeDir = home
			svc.opts.HomeDirs = append([]string(nil), homes...)
			svc.opts.homeOwners = append([]discoveryHomeOwner(nil), owners...)
			svc.scanMu.Unlock()
			runtime.Gosched()
		}
	}()
	defer func() { close(stop); <-done }()
	<-started
	for range 20 {
		if data, err := svc.BuildSkillScanPackage(pathHash, contentHash); err != nil || len(data) == 0 {
			t.Fatalf("profile refresh interrupted packaging: %v", err)
		}
	}
}

func TestBuildSkillScanPackageRespectsHashOptOut(t *testing.T) {
	home := t.TempDir()
	root := filepath.Join(home, "test-skill")
	writeSkillFiles(t, root, map[string]string{"SKILL.md": "A local test skill\n"})
	svc := &ContinuousDiscoveryService{opts: AIDiscoveryOptions{HomeDir: home, DisableSkillContentHashes: true}}
	data, err := svc.BuildSkillScanPackage(hashPath(root), mustHashSkill(t, root))
	if data != nil || !errors.Is(err, ErrSkillScanPackageUnavailable) {
		t.Fatalf("disabled skill hashing returned bytes or wrong error: %v", err)
	}
}

func TestBuildSkillScanPackageUsesMatchingDiscoveredSkill(t *testing.T) {
	home := t.TempDir()
	first := filepath.Join(home, "first")
	second := filepath.Join(home, "second")
	writeSkillFiles(t, first, map[string]string{"skill.md": "Shared manifest\n", "a.txt": "first"})
	writeSkillFiles(t, second, map[string]string{"skill.md": "Shared manifest\n", "a.txt": "second"})

	svc := &ContinuousDiscoveryService{opts: AIDiscoveryOptions{HomeDir: home, TrackSkillScanSources: true}}
	facts := svc.skillFacts(first, false)
	other := svc.skillFacts(second, false)
	if facts == nil || other == nil || facts.ManifestHash != other.ManifestHash || facts.ContentHash == other.ContentHash {
		t.Fatal("test needs two skills with equal manifests and different content")
	}
	if data, err := svc.BuildSkillScanPackage(hashPath(second), facts.ContentHash); data != nil || !errors.Is(err, ErrSkillScanPackageUnavailable) {
		t.Fatalf("mismatched source returned bytes or wrong error: %v", err)
	}
	data, err := svc.BuildSkillScanPackage(hashPath(first), facts.ContentHash)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil || len(reader.File) != 2 || reader.File[0].Name != "SKILL.md" ||
		reader.Comment != "defenseclaw-manifest-name:skill.md" {
		t.Fatalf("lowercase manifest was not normalized in ZIP: %v", err)
	}

	svc.beginSkillFactsScan()
	if data, err := svc.BuildSkillScanPackage(hashPath(first), facts.ContentHash); data != nil || !errors.Is(err, ErrSkillScanPackageUnavailable) {
		t.Fatalf("stale discovery returned bytes or wrong error: %v", err)
	}
}
