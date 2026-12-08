// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

package sandboxcli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/managed"
	"github.com/defenseclaw/defenseclaw/internal/safefile"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/box/install"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
	"github.com/defenseclaw/defenseclaw/internal/sandboxbackend"
	"github.com/defenseclaw/defenseclaw/internal/testenv"
)

func TestBoxDiscardRetryReportsStalePartialCopies(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("private Box recovery directory is a Linux launch prerequisite")
	}
	dataDir := t.TempDir()
	if err := os.Chmod(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	sandboxDir := filepath.Join(dataDir, "sandbox")
	if err := os.Mkdir(sandboxDir, 0o700); err != nil {
		t.Fatal(err)
	}
	partial := filepath.Join(sandboxDir, ".box-setup-recovery.discarded.fixture.json.copy.partial")
	if err := os.WriteFile(partial, []byte("earlier private journal copy"), 0o600); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(dataDir, "config.yaml")
	if err := os.WriteFile(configPath, []byte("config_version: 9\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	cfg := config.DefaultConfig()
	cfg.DataDir = dataDir
	a := &App{Cfg: cfg, Backend: sandboxbackend.Box, GOOS: "linux", GOARCH: "amd64",
		ConfigPath: configPath, IO: IO{Out: &out, Err: &out}}
	if err := a.setupBox(t.Context(), SetupOptions{DiscardRecovery: true}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), partial) || !strings.Contains(out.String(), "Review them") {
		t.Fatalf("successful retry did not report the old partial copy: %s", out.String())
	}
	if got, err := os.ReadFile(partial); err != nil || string(got) != "earlier private journal copy" {
		t.Fatalf("reporting removed a possibly unique old config copy: %v", err)
	}
}

func TestBoxSetupRefusesByNameBeforeOpenShellWork(t *testing.T) {
	for _, tc := range []struct {
		name, goos, goarch          string
		wsl, openshellOnly, managed bool
		why, fix                    string
	}{
		{"windows", "windows", "amd64", false, false, false, "Strands Box is unsupported on Windows and WSL2 in this build", "Use `--backend openshell`."},
		{"WSL2", "linux", "amd64", true, false, false, "Strands Box is unsupported on Windows and WSL2 in this build", "Use `--backend openshell`."},
		{"Intel Mac", "darwin", "amd64", false, false, false, "Strands Box requires macOS 15 or later on Apple silicon in this build", "Use `--backend openshell`."},
		{"macOS failed facts", "darwin", "arm64", false, false, false, "Strands Box (preview) on macOS is not available in this build yet", "Use `--backend openshell`; this build does not support Strands Box on macOS arm64."},
		{"managed computer", "linux", "amd64", false, false, true, "your organization has not enabled Strands Box on this computer", "Use `--backend openshell`; ask your administrator for access."},
		{"unproven Linux architecture", "linux", "386", false, false, false, "Strands Box (preview) requires Linux on amd64 or arm64 in this build", "Use `--backend openshell`; this build does not support Strands Box on this host class."},
		{"runtime floor", "linux", "amd64", false, true, false, "the sandbox administrator does not allow the box runtime", "Use a runtime your administrator allows."},
		{"Linux runtime unavailable", "linux", "arm64", false, false, false, "the Box runtime is not set up on this computer", "Run `defenseclaw sandbox setup --backend box --install`, or use `--backend openshell`."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.DefaultConfig()
			cfg.DataDir = t.TempDir()
			if tc.openshellOnly {
				cfg.Sandbox.Admin.Runtimes = []string{config.SandboxRuntimeOpenShell}
			}
			if tc.managed {
				cfg.DeploymentMode = managed.DeploymentModeManagedEnterprise
				cfg.Enterprise.Profile = managed.ProfileStandalone
			}
			a := &App{Cfg: cfg, Backend: sandboxbackend.Box, GOOS: tc.goos, GOARCH: tc.goarch,
				WSL:        func() bool { return tc.wsl },
				HostClient: func(string) (API, error) { t.Fatal("Box setup entered the OpenShell gateway"); return nil, nil },
			}
			options := SetupOptions{InstallOpenShell: true, Yes: true}
			if tc.name == "Linux runtime unavailable" {
				options = SetupOptions{}
			}
			err := a.Setup(context.Background(), options)
			var refusal *sandboxapi.BackendRefusal
			if !errors.As(err, &refusal) || refusal.Code != sandboxapi.ReasonBackendNotSetUp ||
				refusal.Backend != sandboxbackend.Box || refusal.What != "this command" ||
				refusal.Why != tc.why || refusal.Fix != tc.fix ||
				!strings.HasPrefix(refusal.Error(), "sandbox: this command is not available with Strands Box (preview): ") {
				t.Fatalf("Box setup refusal = %v, want Why=%q Fix=%q", err, tc.why, tc.fix)
			}
		})
	}
}

func TestBoxSetupMigratesThenWritesKeys(t *testing.T) {
	root := testenv.PrivateTempDir(t)
	dataDir := testenv.PrivateSubdir(t, root, "data")
	sandboxDir := testenv.PrivateSubdir(t, dataDir, "sandbox")
	configPath := filepath.Join(root, "config.yaml")
	const v9 = "config_version: 9\nopenshell:\n  enabled: false\n"
	if err := os.WriteFile(configPath, []byte(v9), 0o600); err != nil {
		t.Fatal(err)
	}
	stage := testenv.PrivateSubdir(t, sandboxDir, ".box-stage-test")
	if err := os.WriteFile(filepath.Join(stage, "box"), []byte("a verified staged binary"), 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultConfig()
	cfg.DataDir = dataDir
	var out bytes.Buffer
	a := &App{Cfg: cfg, Backend: sandboxbackend.Box, GOOS: "linux", GOARCH: "amd64", ConfigPath: configPath,
		IO:       IO{Out: &out, Err: &out},
		boxStage: func(context.Context, string, string, string) (string, error) { return stage, nil },
		boxPinnedFiles: func(string, string) (map[string]string, error) {
			return map[string]string{"box": fmt.Sprintf("%x", sha256.Sum256([]byte("a verified staged binary")))}, nil
		},
		HostClient: func(string) (API, error) { t.Fatal("Box setup entered the OpenShell gateway"); return nil, nil },
	}
	if err := a.Setup(context.Background(), SetupOptions{InstallOpenShell: true, Yes: true}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(configPath)
	if err != nil || !bytes.Contains(raw, []byte("config_version: 10")) ||
		bytes.Contains(raw, []byte("backend: box")) ||
		!bytes.Contains(raw, []byte("enabled: true")) ||
		!bytes.Contains(raw, []byte(filepath.Join(sandboxDir, "box-bin", "box"))) {
		t.Fatalf("Box setup config: %q, %v", raw, err)
	}
	// Box setup leaves OpenShell the default backend (GAP-4198).
	if name, err := sandboxbackend.Resolve("", a.Cfg.Sandbox.Backend); err != nil || name != sandboxbackend.OpenShell {
		t.Fatalf("default backend after Box setup = %q (%q), %v; want OpenShell", name, a.Cfg.Sandbox.Backend, err)
	}
	backup, err := os.ReadFile(configPath + config.ConfigV9BackupSuffix)
	if err != nil || string(backup) != v9 {
		t.Fatalf("v9 backup: %q, %v", backup, err)
	}
	if _, err := os.Stat(filepath.Join(sandboxDir, "box-bin", "box")); err != nil {
		t.Fatalf("Box binary was not published: %v", err)
	}
	if !strings.Contains(out.String(), sandboxapi.BoxRunsUnsupported) || !strings.Contains(out.String(), "--backend openshell") {
		t.Fatalf("Box setup did not name the Preview run limit: %q", out.String())
	}
}

func TestBoxSetupReinstallsDamagedManagedBinary(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("pinned Box installation is available on Linux only")
	}
	for _, damage := range []string{"changed", "missing", "missing-directory", "linked-binary", "linked-directory", "permissive-binary", "directory-binary", "late-linked-directory"} {
		t.Run(damage, func(t *testing.T) {
			root := t.TempDir()
			dataDir := filepath.Join(root, "data")
			sandboxDir := filepath.Join(dataDir, "sandbox")
			if err := os.MkdirAll(sandboxDir, 0o700); err != nil {
				t.Fatal(err)
			}
			configPath := filepath.Join(root, "config.yaml")
			if err := os.WriteFile(configPath, []byte("config_version: 9\nopenshell:\n  enabled: false\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			staged := []string{"first pinned release", "repaired pinned release"}
			for i, body := range staged {
				stage := filepath.Join(sandboxDir, fmt.Sprintf(".box-stage-%d", i))
				if err := os.Mkdir(stage, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(stage, "box"), []byte(body), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			cfg := config.DefaultConfig()
			cfg.DataDir = dataDir
			stages := 0
			a := &App{Cfg: cfg, Backend: sandboxbackend.Box, GOOS: "linux", GOARCH: "amd64", ConfigPath: configPath,
				boxStage: func(context.Context, string, string, string) (string, error) {
					if stages >= len(staged) {
						t.Fatal("setup staged more than one release per install")
					}
					if stages == 1 && damage == "late-linked-directory" {
						dir := filepath.Join(sandboxDir, "box-bin")
						if err := os.Rename(dir, dir+".kept"); err != nil {
							t.Fatal(err)
						}
						if err := os.Symlink(dir+".kept", dir); err != nil {
							t.Fatal(err)
						}
					}
					stage := filepath.Join(sandboxDir, fmt.Sprintf(".box-stage-%d", stages))
					stages++
					return stage, nil
				},
				boxPinnedFiles: func(string, string) (map[string]string, error) {
					return map[string]string{"box": fmt.Sprintf("%x", sha256.Sum256([]byte(staged[stages-1])))}, nil
				},
				HostClient: func(string) (API, error) { t.Fatal("Box setup entered the OpenShell gateway"); return nil, nil },
			}
			if err := a.Setup(context.Background(), SetupOptions{InstallOpenShell: true, Yes: true}); err != nil {
				t.Fatal(err)
			}
			options := SetupOptions{InstallOpenShell: true}
			binary := filepath.Join(sandboxDir, "box-bin", "box")
			if a.Cfg.Sandbox.Box.Binary != binary {
				t.Fatalf("installed path = %q", a.Cfg.Sandbox.Box.Binary)
			}
			configBefore, err := os.ReadFile(configPath)
			if err != nil {
				t.Fatal(err)
			}
			if damage == "missing-directory" {
				if err := os.RemoveAll(filepath.Join(sandboxDir, "box-bin")); err != nil {
					t.Fatal(err)
				}
			} else if damage == "missing" {
				if err := os.Remove(binary); err != nil {
					t.Fatal(err)
				}
			} else if damage == "linked-binary" {
				if err := os.Rename(binary, binary+".kept"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(binary+".kept", binary); err != nil {
					t.Fatal(err)
				}
			} else if damage == "linked-directory" {
				dir := filepath.Dir(binary)
				if err := os.Rename(dir, dir+".kept"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(dir+".kept", dir); err != nil {
					t.Fatal(err)
				}
			} else if damage == "permissive-binary" {
				if err := os.Chmod(binary, 0o744); err != nil {
					t.Fatal(err)
				}
			} else if damage == "directory-binary" {
				if err := os.Remove(binary); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(binary, 0o700); err != nil {
					t.Fatal(err)
				}
			} else if damage == "late-linked-directory" {
				// Stage swaps the directory after the pre-download check.
			} else if err := os.WriteFile(binary, []byte("damaged installed binary"), 0o700); err != nil {
				t.Fatal(err)
			}
			if strings.HasPrefix(damage, "linked-") || damage == "permissive-binary" || damage == "directory-binary" {
				var refusal *sandboxapi.BackendRefusal
				if err := a.Setup(context.Background(), options); !errors.As(err, &refusal) ||
					refusal.Why != "the configured Box binary is not a private managed install target" || stages != 1 {
					t.Fatalf("unsafe install was downloaded or accepted: err=%v stages=%d", err, stages)
				}
				if got, err := os.ReadFile(configPath); err != nil || !bytes.Equal(got, configBefore) {
					t.Fatalf("unsafe target changed config: %v", err)
				}
				return
			}
			if damage == "late-linked-directory" {
				if err := a.Setup(context.Background(), options); err == nil ||
					!strings.Contains(err.Error(), "existing Box binary set is not a directory") || stages != 2 {
					t.Fatalf("late linked install was published: err=%v stages=%d", err, stages)
				}
				if info, err := os.Lstat(filepath.Join(sandboxDir, "box-bin")); err != nil || info.Mode()&os.ModeSymlink == 0 {
					t.Fatalf("late linked install replaced its link: %v", err)
				}
				got, err := os.ReadFile(filepath.Join(sandboxDir, "box-bin.kept", "box"))
				if err != nil || string(got) != staged[0] {
					t.Fatalf("late linked install changed its target: read=%v bytes=%q", err, got)
				}
				if got, err := os.ReadFile(configPath); err != nil || !bytes.Equal(got, configBefore) {
					t.Fatalf("late linked install changed config: %v", err)
				}
				return
			}
			if err := a.Setup(context.Background(), options); err != nil {
				t.Fatalf("consented repair refused the damaged managed binary: %v", err)
			}
			got, err := os.ReadFile(binary)
			if err != nil || string(got) != staged[1] || stages != 2 {
				t.Fatalf("repair did not replace the installed release: read=%v bytes=%q stages=%d", err, got, stages)
			}
		})
	}
}

func TestBoxSetupRefusalLeavesV9ByteIdentical(t *testing.T) {
	for _, kind := range []string{"managed", "managed-discard", "windows", "wsl", "mac-intel", "mac-failed-facts", "admin-runtime", "tampered-custom", "unreadable-custom", "pin", "no-consent"} {
		t.Run(kind, func(t *testing.T) {
			root := t.TempDir()
			dataDir := filepath.Join(root, "data")
			if err := os.Mkdir(dataDir, 0o700); err != nil {
				t.Fatal(err)
			}
			configPath := filepath.Join(root, "config.yaml")
			const v9 = "config_version: 9\nopenshell:\n  enabled: true\n"
			if err := os.WriteFile(configPath, []byte(v9), 0o600); err != nil {
				t.Fatal(err)
			}
			before, err := os.Stat(configPath)
			if err != nil {
				t.Fatal(err)
			}
			cfg := config.DefaultConfig()
			cfg.DataDir = dataDir
			stageCalls := 0
			a := &App{Cfg: cfg, Backend: sandboxbackend.Box, GOOS: "linux", GOARCH: "amd64", ConfigPath: configPath,
				boxStage: func(context.Context, string, string, string) (string, error) {
					stageCalls++
					if kind != "pin" {
						t.Fatal("a refused Box setup attempted a download")
					}
					return "", &install.PinFailure{Artifact: "Linux tarball", Archive: true}
				},
				HostClient: func(string) (API, error) { t.Fatal("Box setup entered the OpenShell gateway"); return nil, nil },
			}
			switch kind {
			case "managed", "managed-discard":
				cfg.DeploymentMode = managed.DeploymentModeManagedEnterprise
				cfg.Enterprise.Profile = managed.ProfileStandalone
			case "windows":
				a.GOOS = "windows"
			case "wsl":
				a.WSL = func() bool { return true }
			case "mac-intel":
				a.GOOS = "darwin"
			case "mac-failed-facts":
				a.GOOS, a.GOARCH = "darwin", "arm64"
			case "admin-runtime":
				cfg.Sandbox.Admin.Runtimes = []string{config.SandboxRuntimeOpenShell}
			case "tampered-custom":
				path := filepath.Join(root, "changed-box")
				if err := os.WriteFile(path, []byte("changed"), 0o700); err != nil {
					t.Fatal(err)
				}
				cfg.Sandbox.Box.Binary = path
			case "unreadable-custom":
				cfg.Sandbox.Box.Binary = filepath.Join(root, "missing-box")
			}
			options := SetupOptions{InstallOpenShell: true, Yes: true}
			switch kind {
			case "no-consent":
				options = SetupOptions{}
			case "managed-discard":
				options = SetupOptions{DiscardRecovery: true}
			}
			err = a.Setup(context.Background(), options)
			if err == nil {
				t.Fatal("Box setup refusal returned no error")
			}
			wantStageCalls := 0
			if kind == "pin" {
				wantStageCalls = 1
				var refusal *sandboxapi.BackendRefusal
				if !errors.As(err, &refusal) || refusal.What != "this download" ||
					!strings.Contains(refusal.Why, "SHA-256 pin check failed") {
					t.Fatalf("pin failure was not a download refusal: %v", err)
				}
			}
			if stageCalls != wantStageCalls {
				t.Fatalf("stage calls = %d, want %d", stageCalls, wantStageCalls)
			}
			after, err := os.Stat(configPath)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := os.ReadFile(configPath)
			if err != nil || string(raw) != v9 || !after.ModTime().Equal(before.ModTime()) {
				t.Fatalf("v9 source changed before consent/pins: %q, %v, mtime %v -> %v", raw, err, before.ModTime(), after.ModTime())
			}
			if _, err := os.Lstat(filepath.Join(dataDir, "sandbox", "box-bin")); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("refused setup published Box binary: %v", err)
			}
			for _, path := range []string{
				configPath + config.ConfigV9BackupSuffix,
				filepath.Join(dataDir, "sandbox", ".box-setup-recovery.json"),
			} {
				if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("refused setup published %s: %v", filepath.Base(path), err)
				}
			}
		})
	}
}

func TestBoxSetupRefusesUnmigratableConfigBeforeDownload(t *testing.T) {
	for _, tc := range []struct{ name, source string }{
		{"version eight", "config_version: 8\nopenshell:\n  enabled: false\n"},
		{"Secure Client", "config_version: 9\ndeployment_mode: managed_enterprise\nenterprise:\n  profile: secure_client\nopenshell:\n  enabled: false\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			configPath := filepath.Join(root, "config.yaml")
			if err := os.WriteFile(configPath, []byte(tc.source), 0o600); err != nil {
				t.Fatal(err)
			}
			before, err := os.Stat(configPath)
			if err != nil {
				t.Fatal(err)
			}
			cfg := config.DefaultConfig()
			cfg.DataDir = filepath.Join(root, "data")
			a := &App{Cfg: cfg, Backend: sandboxbackend.Box, GOOS: "linux", GOARCH: "amd64", ConfigPath: configPath,
				boxStage: func(context.Context, string, string, string) (string, error) {
					t.Fatal("unmigratable config caused a Box download")
					return "", nil
				},
			}
			err = a.Setup(context.Background(), SetupOptions{InstallOpenShell: true, Yes: true})
			var refusal *sandboxapi.BackendRefusal
			if !errors.As(err, &refusal) || refusal.Why != "the current config cannot be prepared for Strands Box (preview)" {
				t.Fatalf("Box setup refusal = %v", err)
			}
			after, err := os.Stat(configPath)
			if err != nil {
				t.Fatal(err)
			}
			got, err := os.ReadFile(configPath)
			if err != nil || string(got) != tc.source || !after.ModTime().Equal(before.ModTime()) {
				t.Fatalf("refused config changed: read=%v bytes_equal=%v mtime_equal=%v", err,
					string(got) == tc.source, after.ModTime().Equal(before.ModTime()))
			}
		})
	}
}

type syntheticBoxManifestEntry struct {
	Name   string `json:"name"`
	Mode   uint32 `json:"mode"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

func syntheticBoxManifest(t *testing.T, binaryPath string) []syntheticBoxManifestEntry {
	t.Helper()
	body, err := os.ReadFile(binaryPath)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(binaryPath)
	if err != nil {
		t.Fatal(err)
	}
	fileHash := sha256.Sum256(body)
	return []syntheticBoxManifestEntry{{filepath.Base(binaryPath), uint32(info.Mode().Perm()), int64(len(body)), fmt.Sprintf("%x", fileHash)}}
}

func syntheticBoxManifestDigest(t *testing.T, manifest []syntheticBoxManifestEntry) string {
	t.Helper()
	entry, err := json.Marshal(manifest[0])
	if err != nil {
		t.Fatal(err)
	}
	setHash := sha256.Sum256(append(entry, '\n'))
	return fmt.Sprintf("%x", setHash)
}

func syntheticBoxSetDigest(t *testing.T, binaryPath string) string {
	t.Helper()
	return syntheticBoxManifestDigest(t, syntheticBoxManifest(t, binaryPath))
}

func TestBoxSetupRecoversInterruptedWriteBeforePlatformRefusal(t *testing.T) {
	root := testenv.PrivateTempDir(t)
	dataDir := testenv.PrivateSubdir(t, root, "data")
	sandboxDir := testenv.PrivateSubdir(t, dataDir, "sandbox")
	configPath := filepath.Join(root, "config.yaml")
	prior := []byte("config_version: 9\nopenshell:\n  enabled: false\n")
	candidate := []byte("config_version: 10\nsandbox:\n  backend: box\n  enabled: true\n")
	if err := os.WriteFile(configPath, candidate, 0o600); err != nil {
		t.Fatal(err)
	}
	backupPath := configPath + config.ConfigV9BackupSuffix
	recordPath := config.MigrationV10RecordPath(configPath)
	record := []byte("synthetic migration record\n")
	for _, item := range []struct {
		path string
		data []byte
	}{{backupPath, prior}, {recordPath, record}} {
		if err := os.WriteFile(item.path, item.data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	binaryDir := filepath.Join(sandboxDir, "box-bin")
	if err := os.Mkdir(binaryDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(binaryDir, "box"), []byte("half-installed"), 0o700); err != nil {
		t.Fatal(err)
	}
	stageDir := filepath.Join(sandboxDir, ".box-stage-interrupted")
	priorHash := sha256.Sum256(prior)
	candidateHash := sha256.Sum256(candidate)
	recordHash := sha256.Sum256(record)
	absent := map[string]any{"exists": false, "mode": os.FileMode(0), "bytes": []byte(nil)}
	journal := map[string]any{
		"version":             4,
		"config_path":         configPath,
		"config_sha256":       fmt.Sprintf("%x", priorHash),
		"config":              map[string]any{"exists": true, "mode": os.FileMode(0o600), "bytes": prior},
		"backup":              absent,
		"record":              absent,
		"generation":          absent,
		"candidate":           map[string]any{"exists": true, "mode": os.FileMode(0o600), "sha256": fmt.Sprintf("%x", candidateHash)},
		"backup_after":        map[string]any{"exists": true, "mode": os.FileMode(0o600), "sha256": fmt.Sprintf("%x", priorHash)},
		"record_after":        map[string]any{"exists": true, "mode": os.FileMode(0o600), "sha256": fmt.Sprintf("%x", recordHash)},
		"generation_after":    map[string]any{"counter": 1, "previous_sha256": "", "reset": true},
		"stage_binary_sha256": syntheticBoxSetDigest(t, filepath.Join(binaryDir, "box")),
		"stage_manifest":      syntheticBoxManifest(t, filepath.Join(binaryDir, "box")),
		"prior_binary_sha256": "",
		"had_binary":          false,
		"stage_dir":           stageDir,
		"discard_dir":         filepath.Join(sandboxDir, ".box-setup-discard-00000000000000000000000000000001"),
		"extra":               []string(nil),
	}
	raw, err := json.Marshal(journal)
	if err != nil {
		t.Fatal(err)
	}
	journalPath := filepath.Join(sandboxDir, ".box-setup-recovery.json")
	if err := os.WriteFile(journalPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := safefile.ProtectFile(journalPath); err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultConfig()
	cfg.DataDir = dataDir
	a := &App{Cfg: cfg, Backend: sandboxbackend.Box, GOOS: "windows", GOARCH: "amd64", ConfigPath: configPath,
		boxStage: func(context.Context, string, string, string) (string, error) {
			t.Fatal("refused Box setup attempted a download")
			return "", nil
		},
	}
	err = a.setupBox(context.Background(), SetupOptions{})
	var refusal *sandboxapi.BackendRefusal
	if !errors.As(err, &refusal) || refusal.Why != "Strands Box is unsupported on Windows and WSL2 in this build" {
		t.Fatalf("platform refusal after recovery = %v", err)
	}
	got, err := os.ReadFile(configPath)
	if err != nil || !bytes.Equal(got, prior) || a.Cfg.ConfigVersion != 9 {
		t.Fatalf("interrupted config not restored before refusal: %q, version %d, %v", got, a.Cfg.ConfigVersion, err)
	}
	if _, err := os.Lstat(journalPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("recovery journal remains after setup: %v", err)
	}
	if _, err := os.Lstat(binaryDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("half-installed binary remains after setup: %v", err)
	}
	if _, err := os.Lstat(stageDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("interrupted stage remains after setup: %v", err)
	}
}

func TestBoxSetupRefusesLaterConfigBeforePlatformRefusal(t *testing.T) {
	root := testenv.PrivateTempDir(t)
	dataDir := testenv.PrivateSubdir(t, root, "data")
	sandboxDir := testenv.PrivateSubdir(t, dataDir, "sandbox")
	configPath := filepath.Join(root, "config.yaml")
	prior := []byte("config_version: 9\nopenshell:\n  enabled: false\n")
	candidate := []byte("config_version: 10\nsandbox:\n  backend: box\n  enabled: true\n")
	later := []byte("config_version: 9\nopenshell:\n  enabled: true\n")
	if err := os.WriteFile(configPath, later, 0o600); err != nil {
		t.Fatal(err)
	}
	priorHash := sha256.Sum256(prior)
	candidateHash := sha256.Sum256(candidate)
	absent := map[string]any{"exists": false, "mode": os.FileMode(0), "bytes": []byte(nil)}
	manifest := []syntheticBoxManifestEntry{{Name: "box", Mode: 0o700, Size: 1, SHA256: strings.Repeat("0", 64)}}
	journal := map[string]any{
		"version": 4, "config_path": configPath, "config_sha256": fmt.Sprintf("%x", priorHash),
		"config": map[string]any{"exists": true, "mode": os.FileMode(0o600), "bytes": prior},
		"backup": absent, "record": absent, "generation": absent,
		"candidate":           map[string]any{"exists": true, "mode": os.FileMode(0o600), "sha256": fmt.Sprintf("%x", candidateHash)},
		"backup_after":        map[string]any{"exists": false, "mode": os.FileMode(0), "sha256": ""},
		"record_after":        map[string]any{"exists": false, "mode": os.FileMode(0), "sha256": ""},
		"generation_after":    map[string]any{"counter": 1, "previous_sha256": "", "reset": true},
		"stage_binary_sha256": syntheticBoxManifestDigest(t, manifest), "stage_manifest": manifest, "prior_binary_sha256": "",
		"had_binary": false, "stage_dir": filepath.Join(sandboxDir, ".box-stage-interrupted"),
		"discard_dir": filepath.Join(sandboxDir, ".box-setup-discard-00000000000000000000000000000002"),
		"extra":       []string(nil),
	}
	raw, err := json.Marshal(journal)
	if err != nil {
		t.Fatal(err)
	}
	journalPath := filepath.Join(sandboxDir, ".box-setup-recovery.json")
	if err := os.WriteFile(journalPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := safefile.ProtectFile(journalPath); err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultConfig()
	cfg.DataDir = dataDir
	a := &App{Cfg: cfg, Backend: sandboxbackend.Box, GOOS: "windows", GOARCH: "amd64", ConfigPath: configPath,
		boxStage: func(context.Context, string, string, string) (string, error) {
			t.Fatal("refused Box setup attempted a download")
			return "", nil
		},
	}
	err = a.setupBox(context.Background(), SetupOptions{})
	var refusal *sandboxapi.BackendRefusal
	if !errors.As(err, &refusal) || refusal.Why != "an interrupted Box setup could not be recovered safely" ||
		!strings.Contains(refusal.Fix, "--discard-recovery") || strings.Contains(err.Error(), "box setup:") {
		t.Fatalf("later config was not refused: %v", err)
	}
	got, readErr := os.ReadFile(configPath)
	if readErr != nil || !bytes.Equal(got, later) {
		t.Fatalf("later config changed on refusal: %q, %v", got, readErr)
	}
	if _, err := os.Lstat(journalPath); err != nil {
		t.Fatalf("recovery journal removed on refusal: %v", err)
	}
}

func TestBoxSetupRefusesUnpinnedCustomBinaryBeforeDownload(t *testing.T) {
	binary := filepath.Join(t.TempDir(), "box")
	if err := os.WriteFile(binary, []byte("changed Box binary"), 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultConfig()
	cfg.Sandbox.Box.Binary = binary
	a := &App{Cfg: cfg, Backend: sandboxbackend.Box, GOOS: "linux", GOARCH: "amd64",
		HostClient: func(string) (API, error) { t.Fatal("Box setup entered the OpenShell gateway"); return nil, nil },
	}
	for _, options := range []SetupOptions{{}, {InstallOpenShell: true, Yes: true}} {
		err := a.Setup(context.Background(), options)
		var refusal *sandboxapi.BackendRefusal
		if !errors.As(err, &refusal) || refusal.Code != sandboxapi.ReasonBackendNotSetUp ||
			refusal.What != "this command" || refusal.Backend != sandboxbackend.Box ||
			refusal.Why != "the configured Box binary is not a private managed install target" ||
			refusal.Fix != "Choose a pinned Box binary or remove sandbox.box.binary before reinstalling." {
			t.Fatalf("custom Box binary refusal with options %+v = %v", options, err)
		}
	}
}

func TestBoxSetupRefusesUnreadableCustomBinaryBeforeDownload(t *testing.T) {
	for _, tc := range []struct {
		name string
		path string
	}{
		{"missing", filepath.Join(t.TempDir(), "missing-box")},
		{"directory", t.TempDir()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.DefaultConfig()
			cfg.Sandbox.Box.Binary = tc.path
			a := &App{Cfg: cfg, Backend: sandboxbackend.Box, GOOS: "linux", GOARCH: "amd64",
				HostClient: func(string) (API, error) { t.Fatal("Box setup entered the OpenShell gateway"); return nil, nil },
			}
			err := a.Setup(context.Background(), SetupOptions{InstallOpenShell: true, Yes: true})
			var refusal *sandboxapi.BackendRefusal
			if !errors.As(err, &refusal) || refusal.Code != sandboxapi.ReasonBackendNotSetUp ||
				refusal.What != "this command" || refusal.Backend != sandboxbackend.Box ||
				refusal.Why != "the configured Box binary is not a private managed install target" ||
				refusal.Fix != "Choose a pinned Box binary or remove sandbox.box.binary before reinstalling." {
				t.Fatalf("unreadable custom Box binary refusal = %v", err)
			}
		})
	}
}
