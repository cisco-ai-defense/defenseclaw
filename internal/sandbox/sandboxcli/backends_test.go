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

//go:build !windows

package sandboxcli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/managed"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
	"github.com/defenseclaw/defenseclaw/internal/sandboxbackend"
)

// probeRunner records every command a probe runs and answers --version.
type probeRunner struct {
	version string
	err     error
	cmds    []openshell.Command
}

func (r *probeRunner) Output(_ context.Context, c openshell.Command) ([]byte, error) {
	r.cmds = append(r.cmds, c)
	return []byte(r.version), r.err
}

func (r *probeRunner) Run(_ context.Context, c openshell.Command) error {
	r.cmds = append(r.cmds, c)
	return errors.New("a backends probe ran an attached command")
}

// backendsApp is an App with nothing but the probes: no daemon client, so
// any daemon use fails the test.
func backendsApp(cfg *config.Config, goos, goarch string, runner *probeRunner, installed bool) (*App, *bytes.Buffer) {
	out := &bytes.Buffer{}
	return &App{
		Cfg: cfg, GOOS: goos, GOARCH: goarch, IO: IO{Out: out, Err: out},
		WSL:         func() bool { return false },
		ProbeRunner: runner,
		LookPath: func(name string) (string, error) {
			if !installed {
				return "", exec.ErrNotFound
			}
			return "/usr/local/bin/" + name, nil
		},
		HostClient: func(string) (API, error) {
			panic("sandbox backends asked for the daemon")
		},
	}, out
}

func TestSandboxBackendsRunsOnlyTheVersionProbe(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Sandbox.Enabled = true
	r := &probeRunner{version: "openshell 0.1.9\n"}
	a, _ := backendsApp(cfg, "linux", "amd64", r, true)
	rep := a.BackendsReport(context.Background())
	if len(r.cmds) != 1 {
		t.Fatalf("probe commands = %+v; want exactly openshell --version", r.cmds)
	}
	c := r.cmds[0]
	if c.Name != "/usr/local/bin/openshell" || !slices.Equal(c.Args, []string{"--version"}) ||
		!slices.Equal(c.Env, []string{openshell.EnvTelemetryEnabled + "=false"}) || c.Timeout <= 0 {
		t.Fatalf("probe command = %+v", c)
	}
	if len(rep.Backends) != len(sandboxbackend.Names()) || rep.Managed {
		t.Fatalf("report = %+v", rep)
	}
	row := rep.Backends[0]
	if row.Name != "openshell" || row.DisplayName != "OpenShell" || !row.Installed || row.Version != "0.1.9" ||
		!row.VersionSupported || row.Platform != sandboxapi.BackendPlatformSupported || row.Driver != "docker" ||
		!row.Configured || row.Enabled == nil || !*row.Enabled || row.Supported != ">="+openshell.SupportedMin+" <"+openshell.SupportedBelow {
		t.Fatalf("row = %+v", row)
	}
	for _, c := range sandboxbackend.Capabilities {
		if _, ok := row.Capabilities[string(c)]; !ok {
			t.Errorf("capability %s missing", c)
		}
	}
}

func TestSandboxBackendsConfiguredBoxIsUnavailableUntilRuntimeRegistered(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Sandbox.Enabled = true
	cfg.Sandbox.Backend = sandboxbackend.Box
	a, _ := backendsApp(cfg, "linux", "amd64", &probeRunner{version: "openshell 0.1.9\n"}, true)
	rep := a.BackendsReport(context.Background())
	if a.backendName() != sandboxbackend.Box {
		t.Fatalf("effective configured backend = %q", a.backendName())
	}
	for _, row := range rep.Backends {
		if row.Name == sandboxbackend.Box {
			if !row.Configured || row.Enabled == nil || *row.Enabled {
				t.Fatalf("configured Box without runtime = %+v", row)
			}
		} else if row.Configured {
			t.Fatalf("unconfigured backend %q marked configured", row.Name)
		}
	}
}

func TestSandboxBackendsRows(t *testing.T) {
	off := config.DefaultConfig()
	managedCfg := config.DefaultConfig()
	managedCfg.DeploymentMode = string(config.DeploymentModeManagedEnterprise)
	managedCfg.Enterprise.Profile = managed.ProfileStandalone
	managedCfg.Sandbox.Enabled = true
	for _, tc := range []struct {
		name         string
		cfg          *config.Config
		goos, goarch string
		wsl          bool
		installed    bool
		version      string
		wantCmds     int
		check        func(t *testing.T, rep *sandboxapi.BackendsReport)
	}{
		{"windows is refused by name, nothing probed", nil, "windows", "amd64", false, true, "openshell 0.1.9", 0,
			func(t *testing.T, rep *sandboxapi.BackendsReport) {
				row := rep.Backends[0]
				if row.Platform != sandboxapi.BackendPlatformRefused || !strings.Contains(row.PlatformReason, "Windows") || row.Installed || row.Driver != "" {
					t.Fatalf("row = %+v", row)
				}
			}},
		{"an Intel Mac is refused", nil, "darwin", "amd64", false, true, "openshell 0.1.9", 0,
			func(t *testing.T, rep *sandboxapi.BackendsReport) {
				if row := rep.Backends[0]; row.Platform != sandboxapi.BackendPlatformRefused || !strings.Contains(row.PlatformReason, "Apple silicon") {
					t.Fatalf("row = %+v", row)
				}
			}},
		{"WSL2 is refused", nil, "linux", "amd64", true, true, "openshell 0.1.9", 0,
			func(t *testing.T, rep *sandboxapi.BackendsReport) {
				if row := rep.Backends[0]; row.Platform != sandboxapi.BackendPlatformRefused || !strings.Contains(row.PlatformReason, "WSL2") {
					t.Fatalf("row = %+v", row)
				}
			}},
		{"an Apple-silicon Mac runs the MicroVM driver", nil, "darwin", "arm64", false, true, "openshell 0.1.9", 1,
			func(t *testing.T, rep *sandboxapi.BackendsReport) {
				if row := rep.Backends[0]; row.Driver != "vm" || row.Platform != sandboxapi.BackendPlatformSupported {
					t.Fatalf("row = %+v", row)
				}
			}},
		{"not installed: no version probe", nil, "linux", "amd64", false, false, "", 0,
			func(t *testing.T, rep *sandboxapi.BackendsReport) {
				if row := rep.Backends[0]; row.Installed || row.Version != "" || row.VersionSupported {
					t.Fatalf("row = %+v", row)
				}
			}},
		{"an unsupported release", nil, "linux", "amd64", false, true, "openshell 0.1.1", 1,
			func(t *testing.T, rep *sandboxapi.BackendsReport) {
				if row := rep.Backends[0]; row.Version != "0.1.1" || row.VersionSupported {
					t.Fatalf("row = %+v", row)
				}
			}},
		{"no configuration: configured, not enabled", nil, "linux", "amd64", false, true, "openshell 0.1.9", 1,
			func(t *testing.T, rep *sandboxapi.BackendsReport) {
				if row := rep.Backends[0]; !row.Configured || row.Enabled == nil || *row.Enabled {
					t.Fatalf("row = %+v", row)
				}
			}},
		{"sandbox.enabled false", off, "linux", "amd64", false, true, "openshell 0.1.9", 1,
			func(t *testing.T, rep *sandboxapi.BackendsReport) {
				if row := rep.Backends[0]; row.Enabled == nil || *row.Enabled {
					t.Fatalf("row = %+v", row)
				}
			}},
		{"a managed computer: the organization decides", managedCfg, "linux", "amd64", false, true, "openshell 0.1.9", 1,
			func(t *testing.T, rep *sandboxapi.BackendsReport) {
				if row := rep.Backends[0]; !rep.Managed || row.Enabled != nil {
					t.Fatalf("report = %+v, row %+v", rep, row)
				}
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &probeRunner{version: tc.version}
			a, _ := backendsApp(tc.cfg, tc.goos, tc.goarch, r, tc.installed)
			a.WSL = func() bool { return tc.wsl }
			rep := a.BackendsReport(context.Background())
			if len(r.cmds) != tc.wantCmds {
				t.Fatalf("probe commands = %+v; want %d", r.cmds, tc.wantCmds)
			}
			tc.check(t, rep)
		})
	}
}

func TestSandboxBackendsOutput(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Sandbox.Enabled = true
	a, out := backendsApp(cfg, "linux", "amd64", &probeRunner{version: "openshell 0.1.9"}, true)
	if err := a.Backends(context.Background(), BackendsOptions{Output: OutputJSON}); err != nil {
		t.Fatal(err)
	}
	var rep sandboxapi.BackendsReport
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil || len(rep.Backends) != 2 || rep.Backends[0].Name != "openshell" || rep.Backends[1].Name != "box" {
		t.Fatalf("json = %s, %v", out, err)
	}
	a, out = backendsApp(cfg, "windows", "amd64", &probeRunner{}, false)
	if err := a.Backends(context.Background(), BackendsOptions{}); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 5 || !strings.HasPrefix(lines[0], "BACKEND") || !strings.HasPrefix(lines[1], "OpenShell") ||
		!strings.Contains(lines[1], "refused") || !strings.HasPrefix(lines[2], "Strands Box") ||
		!strings.Contains(lines[2], "refused") || !strings.HasPrefix(lines[3], "OpenShell: OpenShell sandboxes run on Linux and macOS only") ||
		!strings.HasPrefix(lines[4], "Strands Box (preview): Strands Box (preview) is unavailable on Windows and WSL2") {
		t.Fatalf("text =\n%s", out)
	}
}

func TestUseBackend(t *testing.T) {
	for _, tc := range []struct {
		flag, configured, want, kept string
		code                         int
	}{
		{"", "", "openshell", "", 0},
		{"", "openshell", "openshell", "", 0},
		{"openshell", "", "openshell", "openshell", 0},
		{" openshell ", "", "openshell", "openshell", 0},
		{"box", "", "box", "box", 0},
		{"nonesuch", "", "", "", 2},
	} {
		cfg := config.DefaultConfig()
		cfg.Sandbox.Backend = tc.configured
		a := &App{Cfg: cfg}
		got, err := a.UseBackend(tc.flag)
		var exit *ExitError
		switch {
		case tc.code != 0:
			if !errors.As(err, &exit) || exit.Code != tc.code || !strings.Contains(err.Error(), "this build has: openshell, box") {
				t.Errorf("UseBackend(%q) = %q, %v; want exit %d", tc.flag, got, err, tc.code)
			}
		case err != nil || got != tc.want || a.Backend != tc.kept:
			t.Errorf("UseBackend(%q) = %q, %v (kept %q); want %q, kept %q", tc.flag, got, err, a.Backend, tc.want, tc.kept)
		}
	}
	if got, err := (&App{}).UseBackend(""); err != nil || got != "openshell" {
		t.Errorf("no configuration: %q, %v", got, err)
	}
}

// A run given --backend sends it on every request the daemon checks; one
// without sends nothing an older daemon would refuse.
func TestRunSendsTheBackendOnlyWhenGiven(t *testing.T) {
	for _, flag := range []string{"", "openshell"} {
		t.Run("flag="+flag, func(t *testing.T) {
			ta := newTestApp(t, "y\n")
			ta.env["ANTHROPIC_API_KEY"] = "sk-test-not-a-secret"
			if _, err := ta.UseBackend(flag); err != nil {
				t.Fatal(err)
			}
			ta.ok(t, ta.Run(bg, RunOptions{Harness: "claude"}))
			if req := createRequest(t, ta.daemon); req.Backend != flag {
				t.Fatalf("create backend = %q; want %q", req.Backend, flag)
			}
			explains := 0
			for _, c := range ta.daemon.callsTo("GET", sandboxapi.PathPolicyExplain) {
				explains++
				if got := strings.Contains(c.Query, "backend=openshell"); got != (flag != "") {
					t.Errorf("explain query %q (flag %q)", c.Query, flag)
				}
			}
			if explains == 0 {
				t.Fatal("the run asked no explain")
			}
			if flag == "" {
				for _, c := range ta.daemon.calls {
					if bytes.Contains(c.Body, []byte(`"backend"`)) || strings.Contains(c.Query, "backend=") {
						t.Errorf("%s %s sent a backend: %s %s", c.Method, c.Path, c.Query, c.Body)
					}
				}
			}
		})
	}
}

func TestRunNamesTheDaemonsBackendRefusal(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  *sandboxapi.Error
		want string
	}{
		{"refused", sandboxapi.CheckBackend("openshell", []string{"elsewhere"}, false, "").APIError(),
			"(reason: sandbox.backend_not_set_up)"},
		{"older daemon", &sandboxapi.Error{Code: sandboxapi.CodeInvalid, Message: `invalid JSON body: json: unknown field "backend"`},
			"the DefenseClaw daemon predates --backend; restart it so it runs this release (`defenseclaw-gateway restart`), or leave --backend out"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ta := newTestApp(t, "y\n")
			ta.env["ANTHROPIC_API_KEY"] = "sk-test-not-a-secret"
			ta.daemon.errors["POST "+sandboxapi.PathSandboxes] = tc.err
			if _, err := ta.UseBackend("openshell"); err != nil {
				t.Fatal(err)
			}
			err := ta.Run(bg, RunOptions{Harness: "claude"})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("run = %v; want %q", err, tc.want)
			}
		})
	}
}
