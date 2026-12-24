// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/inventory"
	"github.com/defenseclaw/defenseclaw/internal/observability/destinations/managedaid"
	"github.com/defenseclaw/defenseclaw/internal/safefile"
)

func TestManagedSkillScanUsesInventoryComponentAndExactVersion(t *testing.T) {
	version := "sha256:" + strings.Repeat("a", 64)
	signal := inventory.AISignal{
		SignatureID: "codex-skills", Category: inventory.SignalSkill,
		Evidence: []inventory.AIEvidence{
			{Type: "directory", PathHash: "parent"},
			{Type: "skill_entry", Basename: "demo-skill", PathHash: "selected",
				Skill: &inventory.AISkillFacts{ContentHash: version, ContentStatus: inventory.SkillContentOK, ManifestHash: version}},
		},
	}
	report := inventory.AIDiscoveryReport{Signals: []inventory.AISignal{signal}}
	rows := discoveredEntriesFromReport(report, inventory.SignalSkill, "skill")
	if len(rows) != 1 {
		t.Fatalf("inventory emitted %d components", len(rows))
	}
	got := managedSkillScanSources(rows)[rows[0].id]
	if got.ContentHash != version || got.PathHash != "selected" {
		t.Fatal("scan did not use the published skill version")
	}
	duplicate := signal.Evidence[1]
	duplicate.PathHash = "different-folder"
	report.Signals[0].Evidence = append(report.Signals[0].Evidence, duplicate, signal.Evidence[1])
	rows = discoveredEntriesFromReport(report, inventory.SignalSkill, "skill")
	if got := managedSkillScanSources(rows)[rows[0].id]; got.PathHash != "" {
		t.Fatal("scan selected an ambiguous source folder")
	}
}

func TestManagedSkillScanAutomaticallySubmitsNewAndChangedVersions(t *testing.T) {
	first := "endpoint-skill-entry-" + strings.Repeat("a", 64)
	second := "endpoint-skill-entry-" + strings.Repeat("b", 64)
	oldVersion := "sha256:" + strings.Repeat("c", 64)
	newVersion := "sha256:" + strings.Repeat("d", 64)
	sources := map[string]managedSkillScanSource{
		first:  {oldVersion, "first"},
		second: {oldVersion, "second"},
	}
	state := managedSkillScanState{Scope: "test", Skills: map[string]managedSkillScanCheckpoint{}}
	var uploads, starts, statusReads []string
	client := &testDiscoveredSkillScanClient{
		register: func(name string, archive []byte, ref *managedaid.SkillScanDiscovery) (string, error) {
			if name != ref.ComponentKey+".zip" || string(archive) != sources[ref.ComponentKey].PathHash+ref.ContentHash {
				t.Fatal("upload did not bind the exact discovered bytes and version")
			}
			id := ref.ComponentKey + ref.ContentHash
			uploads = append(uploads, id)
			return id, nil
		},
		start: func(id string) (managedaid.SkillScanRun, error) {
			key := id[:len(first)]
			if state.Skills[key].UploadID != id {
				t.Fatal("scan started without saving the upload ID")
			}
			starts = append(starts, id)
			return managedaid.SkillScanRun{ResourceID: id, ScanID: id, Status: "IN_PROGRESS"}, nil
		},
		status: func(resource, scan string) (managedaid.SkillScanRun, error) {
			if resource != scan {
				t.Fatal("status read was not pinned to the original run")
			}
			statusReads = append(statusReads, scan)
			return managedaid.SkillScanRun{ResourceID: resource, ScanID: scan, Status: "COMPLETED"}, nil
		},
	}
	run := func() {
		t.Helper()
		err := runManagedSkillScanCycle(t.Context(), client, sources, state, func() bool { return true },
			func(next managedSkillScanState) error { state = next; return nil },
			func(path, hash string) ([]byte, error) { return []byte(path + hash), nil })
		if err != nil {
			t.Fatal(err)
		}
	}
	run()
	sources[first] = managedSkillScanSource{newVersion, "first"}
	run()
	run()
	run()
	want := []string{first + oldVersion, second + oldVersion, first + newVersion}
	if !reflect.DeepEqual(uploads, want) || !reflect.DeepEqual(starts, want) {
		t.Fatalf("uploads %v, starts %v, want each unchanged version only once %v", uploads, starts, want)
	}
	if len(statusReads) != 2 || statusReads[0] != second+oldVersion || statusReads[1] != first+newVersion {
		t.Fatalf("status reads did not follow only current versions: %v", statusReads)
	}
	delete(sources, first)
	run()
	if _, ok := state.Skills[first]; ok {
		t.Fatal("a complete discovery pass did not retire the removed skill")
	}
}

func TestManagedSkillScanRetriesStartAndRecoversExpiredUpload(t *testing.T) {
	key := "endpoint-skill-entry-" + strings.Repeat("a", 64)
	hash := "sha256:" + strings.Repeat("b", 64)
	state := managedSkillScanState{Scope: "test", Skills: map[string]managedSkillScanCheckpoint{}}
	var uploads, starts int
	client := &testDiscoveredSkillScanClient{
		register: func(string, []byte, *managedaid.SkillScanDiscovery) (string, error) {
			uploads++
			if uploads == 1 {
				return "old-upload", nil
			}
			return "new-upload", nil
		},
		start: func(upload string) (managedaid.SkillScanRun, error) {
			starts++
			if state.Skills[key].UploadID != upload {
				t.Fatal("start happened before persisting the upload")
			}
			switch starts {
			case 1:
				return managedaid.SkillScanRun{}, managedaid.ErrSkillScanUnavailable
			case 2:
				if upload != "old-upload" || uploads != 1 {
					t.Fatal("transient retry did not reuse the original upload")
				}
				return managedaid.SkillScanRun{}, managedaid.ErrSkillScanUploadExpired
			default:
				return managedaid.SkillScanRun{Status: "COMPLETED"}, nil
			}
		},
	}
	run := func() error {
		return runManagedSkillScanCycle(t.Context(), client, map[string]managedSkillScanSource{key: {hash, "skill"}}, state,
			func() bool { return true },
			func(next managedSkillScanState) error { state = next; return nil },
			func(string, string) ([]byte, error) { return []byte("zip"), nil })
	}
	if err := run(); !errors.Is(err, managedaid.ErrSkillScanUnavailable) {
		t.Fatalf("initial start error = %v", err)
	}
	if err := run(); err != nil || uploads != 2 || starts != 3 || state.Skills[key].UploadID != "new-upload" {
		t.Fatalf("failed to replace the expired upload on the same pass: uploads %d, starts %d, error %v", uploads, starts, err)
	}
}

func TestManagedSkillScanRetriesUnavailablePackage(t *testing.T) {
	key := "endpoint-skill-entry-" + strings.Repeat("a", 64)
	hash := "sha256:" + strings.Repeat("b", 64)
	state := managedSkillScanState{Scope: "test", Skills: map[string]managedSkillScanCheckpoint{}}
	var uploads, starts, packages int
	client := &testDiscoveredSkillScanClient{
		register: func(string, []byte, *managedaid.SkillScanDiscovery) (string, error) {
			uploads++
			return "upload", nil
		},
		start: func(string) (managedaid.SkillScanRun, error) {
			starts++
			return managedaid.SkillScanRun{Status: "COMPLETED"}, nil
		},
	}
	run := func() error {
		return runManagedSkillScanCycle(t.Context(), client, map[string]managedSkillScanSource{key: {hash, "skill"}}, state,
			func() bool { return true },
			func(next managedSkillScanState) error { state = next; return nil },
			func(string, string) ([]byte, error) {
				packages++
				if packages == 1 {
					return nil, inventory.ErrSkillScanPackageUnavailable
				}
				return []byte("zip"), nil
			})
	}
	if err := run(); !errors.Is(err, inventory.ErrSkillScanPackageUnavailable) {
		t.Fatalf("unavailable package error = %v", err)
	}
	if state.Skills[key].Rejected || uploads != 0 || starts != 0 {
		t.Fatal("unavailable package was permanently rejected or submitted")
	}
	if err := run(); err != nil || uploads != 1 || starts != 1 || !state.Skills[key].terminal() {
		t.Fatalf("same version did not resume after repair: uploads %d, starts %d, error %v", uploads, starts, err)
	}
}

func TestManagedSkillScanCheckpointRejectsCorruptionAndScopesResume(t *testing.T) {
	path := filepath.Join(t.TempDir(), "scans.json")
	if _, err := loadManagedSkillScanState(path, "first"); err != nil {
		t.Fatal(err)
	}
	if err := safefile.WritePrivate(path, []byte(`{"scope":"first","skills":{"skill":{"upload_id":"old"}}}`)); err != nil {
		t.Fatal(err)
	}
	if state, err := loadManagedSkillScanState(path, "first"); err != nil || state.Skills["skill"].UploadID != "old" {
		t.Fatalf("same destination did not recover upload: %+v, %v", state, err)
	}
	if state, err := loadManagedSkillScanState(path, "second"); err != nil || len(state.Skills) != 0 {
		t.Fatalf("different destination recovered old upload: %+v, %v", state, err)
	}
	if err := safefile.WritePrivate(path, []byte("incomplete")); err != nil {
		t.Fatal(err)
	}
	if _, err := loadManagedSkillScanState(path, "first"); err == nil {
		t.Fatal("corrupt checkpoint allowed a duplicate registration")
	}
}

func TestManagedSkillScanRequiresManagedAuthorization(t *testing.T) {
	for _, cfg := range []*config.Config{
		{},
		{AIDiscovery: config.AIDiscoveryConfig{SkillScan: &config.DiscoveredSkillScanConfig{ScanNewAndChanged: true, UploadOrigin: "https://bucket.example"}}},
	} {
		s := &Sidecar{cfg: cfg}
		var emitted int
		// A non-Secure Client mode has no discovery dependency or asynchronous
		// scan work, while the existing inventory emitter still runs.
		s.withManagedSkillScan(nil, func(context.Context) { emitted++ })(t.Context())
		if emitted != 1 {
			t.Fatal("scan opt-in affected ordinary inventory publishing")
		}
	}
}

type testDiscoveredSkillScanClient struct {
	register func(string, []byte, *managedaid.SkillScanDiscovery) (string, error)
	start    func(string) (managedaid.SkillScanRun, error)
	status   func(string, string) (managedaid.SkillScanRun, error)
}

func (c *testDiscoveredSkillScanClient) RegisterAndUpload(_ context.Context, name string, body []byte, discovery *managedaid.SkillScanDiscovery) (string, error) {
	return c.register(name, body, discovery)
}

func (c *testDiscoveredSkillScanClient) Start(_ context.Context, upload string) (managedaid.SkillScanRun, error) {
	return c.start(upload)
}

func (c *testDiscoveredSkillScanClient) Status(_ context.Context, resource, scan string) (managedaid.SkillScanRun, error) {
	return c.status(resource, scan)
}
