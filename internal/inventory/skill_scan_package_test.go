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
			if data, err := svc.BuildSkillScanPackage(hashPath(root), facts.ContentHash); data != nil || !errors.Is(err, ErrSkillScanPackageUnsupported) {
				t.Fatalf("%s returned bytes or wrong error: %v", kind, err)
			}
		})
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
	if err != nil || len(reader.File) != 2 || reader.File[0].Name != "SKILL.md" {
		t.Fatalf("lowercase manifest was not normalized in ZIP: %v", err)
	}

	svc.beginSkillFactsScan()
	if data, err := svc.BuildSkillScanPackage(hashPath(first), facts.ContentHash); data != nil || !errors.Is(err, ErrSkillScanPackageUnavailable) {
		t.Fatalf("stale discovery returned bytes or wrong error: %v", err)
	}
}
