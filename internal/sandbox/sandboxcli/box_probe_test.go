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
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/box/install"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
	"github.com/defenseclaw/defenseclaw/internal/sandboxbackend"
)

type boxProbeRunner struct {
	version string
	cmds    []openshell.Command
}

func (r *boxProbeRunner) Output(_ context.Context, c openshell.Command) ([]byte, error) {
	r.cmds = append(r.cmds, c)
	return []byte(r.version), nil
}

func (r *boxProbeRunner) Run(_ context.Context, c openshell.Command) error {
	r.cmds = append(r.cmds, c)
	return errors.New("the read-only backend probe ran a command")
}

func boxProbeApp(cfg *config.Config, goos, goarch string, runner *boxProbeRunner, installed bool) (*App, *bytes.Buffer) {
	out := &bytes.Buffer{}
	return &App{
		Cfg: cfg, GOOS: goos, GOARCH: goarch, IO: IO{Out: out, Err: out},
		WSL: func() bool { return false }, ProbeRunner: runner,
		LookPath: func(name string) (string, error) {
			if !installed {
				return "", exec.ErrNotFound
			}
			return "/usr/local/bin/" + name, nil
		},
		HostClient: func(string) (API, error) {
			panic("Box backend probe asked for the daemon")
		},
	}, out
}

func privateBoxProbeData(t *testing.T, cfg *config.Config) {
	t.Helper()
	if err := os.Chmod(cfg.DataDir, 0o700); err != nil {
		t.Fatal(err)
	}
}

func TestSandboxBackendsReportsBoxPinWithoutRunningTheBinary(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.DataDir = t.TempDir()
	runner := &boxProbeRunner{version: "openshell 0.1.9\n"}
	a, _ := boxProbeApp(cfg, "linux", "amd64", runner, true)
	boxRow := func() sandboxapi.BackendRow {
		t.Helper()
		for _, row := range a.BackendsReport(context.Background()).Backends {
			if row.Name == sandboxbackend.Box {
				return row
			}
		}
		t.Fatal("Box row missing")
		return sandboxapi.BackendRow{}
	}
	if row := boxRow(); row.Installed || row.PinVerified != nil || row.Supported != install.Version {
		t.Fatalf("absent Box = %+v", row)
	}
	path := filepath.Join(cfg.DataDir, "sandbox", "box-bin", "box")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("untrusted fixture"), 0o700); err != nil {
		t.Fatal(err)
	}
	if row := boxRow(); !row.Installed || row.PinVerified == nil || *row.PinVerified ||
		row.Version != "" || row.VersionSupported {
		t.Fatalf("unverified Box = %+v", row)
	}
	if len(runner.cmds) != 2 {
		t.Fatalf("Box probe executed a command: %+v", runner.cmds)
	}
}

func TestSandboxBackendsReportsPinnedBoxAsReady(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.DataDir = t.TempDir()
	privateBoxProbeData(t, cfg)
	path := filepath.Join(cfg.DataDir, "sandbox", "box-bin", "box")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("regular Box test binary"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"strands-box-contain-trampoline", "strands-box-sock-alias"} {
		if err := os.WriteFile(filepath.Join(filepath.Dir(path), name), []byte("regular Box test binary"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	a, _ := boxProbeApp(cfg, "linux", "amd64", &boxProbeRunner{version: "openshell 0.1.9\n"}, true)
	called := 0
	a.boxPinVerifier = func(gotPath, goos, goarch, name string) error {
		called++
		if gotPath != filepath.Join(filepath.Dir(path), name) || goos != "linux" || goarch != "amd64" {
			t.Fatalf("Box pin verifier called for %q %q %q %q", gotPath, goos, goarch, name)
		}
		return nil
	}
	for _, row := range a.BackendsReport(t.Context()).Backends {
		if row.Name != sandboxbackend.Box {
			continue
		}
		if called != 3 || !row.Installed || row.PinVerified == nil || !*row.PinVerified ||
			row.Version != install.Version || !row.VersionSupported {
			t.Fatalf("pinned Box backend row = %+v, verifier calls=%d", row, called)
		}
		return
	}
	t.Fatal("Box backend row missing")
}

// A claimed Linux gate can opt in to test the positive row against the real
// pinned release without placing a large executable in the source tree.
func TestSandboxBackendsPinnedReleaseLive(t *testing.T) {
	if os.Getenv("BOX_LIVE_PIN") != "1" {
		t.Skip("requires an explicit live pin check")
	}
	cfg := config.DefaultConfig()
	cfg.DataDir = t.TempDir()
	privateBoxProbeData(t, cfg)
	staged, err := install.Stage(t.Context(), cfg.DataDir, "linux", "amd64", nil)
	if err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(cfg.DataDir, "sandbox", "box-bin")
	if err := os.Rename(staged, dest); err != nil {
		t.Fatal(err)
	}
	a, _ := boxProbeApp(cfg, "linux", "amd64", &boxProbeRunner{version: "openshell 0.1.9\n"}, true)
	for _, row := range a.BackendsReport(t.Context()).Backends {
		if row.Name == sandboxbackend.Box {
			if !row.Installed || row.PinVerified == nil || !*row.PinVerified ||
				row.Version != install.Version || !row.VersionSupported {
				t.Fatalf("real pinned Box backend row = %+v", row)
			}
			return
		}
	}
	t.Fatal("Box backend row missing")
}

func TestSandboxBackendsTextExplainsBoxPinState(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.DataDir = t.TempDir()
	a, out := boxProbeApp(cfg, "linux", "amd64", &boxProbeRunner{version: "openshell 0.1.9\n"}, true)
	if err := a.Backends(context.Background(), BackendsOptions{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Strands Box (preview): pin not checked (Box is not installed)") {
		t.Fatal("absent Box has no pin status in the text report")
	}
	out.Reset()
	path := filepath.Join(cfg.DataDir, "sandbox", "box-bin", "box")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("invalid fixture"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := a.Backends(context.Background(), BackendsOptions{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Strands Box (preview): the installed Box set cannot be verified for launch") {
		t.Fatal("unverified Box has no install-integrity note in the text report")
	}
	good := true
	if got := boxIntegrityNote(sandboxapi.BackendRow{Installed: true, Version: install.Version, PinVerified: &good}); got != "installed Box "+install.Version+" files match their SHA-256 pins and launch prerequisites" {
		t.Fatalf("valid pin text = %q", got)
	}
}

func TestSandboxBackendsNamesLaunchPrerequisiteDriftNotPinMismatch(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.DataDir = t.TempDir()
	privateBoxProbeData(t, cfg)
	binDir := filepath.Join(cfg.DataDir, "sandbox", "box-bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"box", "strands-box-contain-trampoline", "strands-box-sock-alias"} {
		if err := os.WriteFile(filepath.Join(binDir, name), []byte("fixture"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	a, out := boxProbeApp(cfg, "linux", "amd64", &boxProbeRunner{}, true)
	a.boxPinVerifier = func(string, string, string, string) error { return nil }
	ready := false
	for _, row := range a.BackendsReport(t.Context()).Backends {
		if row.Name == sandboxbackend.Box {
			ready = row.PinVerified != nil && *row.PinVerified
		}
	}
	if !ready {
		t.Fatal("fixture was not launch-ready before drift")
	}
	if err := os.Chmod(cfg.DataDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := a.Backends(context.Background(), BackendsOptions{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "the installed Box set cannot be verified for launch") ||
		strings.Contains(out.String(), "does not match the SHA-256 pin") {
		t.Fatalf("backend status mislabeled permission drift as hash tampering: %s", out.String())
	}
}

func TestSandboxBackendsNamesUnsupportedBoxPlatforms(t *testing.T) {
	for _, tc := range []struct {
		name, goos, goarch, reason string
		wsl                        bool
	}{
		{"macOS Intel", "darwin", "amd64", "Apple silicon", false},
		{"macOS arm64 facts gate", "darwin", "arm64", "not available in this build yet", false},
		{"Windows", "windows", "amd64", "Windows and WSL2", false},
		{"WSL2", "linux", "amd64", "Windows and WSL2", true},
		{"other Linux architecture", "linux", "riscv64", "Linux on amd64 or arm64", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.DefaultConfig()
			cfg.DataDir = t.TempDir()
			a, _ := boxProbeApp(cfg, tc.goos, tc.goarch, &boxProbeRunner{}, false)
			a.WSL = func() bool { return tc.wsl }
			row := sandboxapi.BackendRow{Platform: sandboxapi.BackendPlatformSupported}
			a.probeBox(context.Background(), &row)
			if row.Platform != sandboxapi.BackendPlatformRefused || !strings.Contains(row.PlatformReason, tc.reason) || row.Installed {
				t.Fatalf("Box platform = %+v", row)
			}
		})
	}
}
