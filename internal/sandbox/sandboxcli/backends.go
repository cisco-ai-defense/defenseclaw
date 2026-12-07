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
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config/boxsetup"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/box/install"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
	"github.com/defenseclaw/defenseclaw/internal/sandboxbackend"
)

// UseBackend resolves a command's --backend (flag, "" when not given)
// against sandbox.backend and the backend table. A name this build does
// not have is a usage error (exit 2) naming the backends it has. A given
// flag is kept in a.Backend, which the requests that start or explain a
// sandbox carry, so the daemon checks it against its own configuration:
// on a managed computer the command's configuration is synthetic and the
// daemon decides.
func (a *App) UseBackend(flag string) (string, error) {
	configured := ""
	if a.Cfg != nil {
		configured = a.Cfg.Sandbox.Backend
	}
	name, err := sandboxbackend.Resolve(flag, configured)
	if err != nil {
		return "", &ExitError{Code: 2, Err: err}
	}
	if strings.TrimSpace(flag) != "" {
		a.Backend = name
	}
	return name, nil
}

// backendName is the backend a command works with: its --backend, else
// sandbox.backend, else OpenShell.
func (a *App) backendName() string {
	if a.Backend != "" {
		return a.Backend
	}
	configured := ""
	if a.Cfg != nil {
		configured = a.Cfg.Sandbox.Backend
	}
	name, _ := sandboxbackend.Resolve("", configured)
	return name
}

// BackendsOptions are `sandbox backends`'s.
type BackendsOptions struct {
	Output OutputFormat
}

// backendProbes fills a row with what this computer has of one backend.
// Each probe runs only the exact commands it names: no daemon, no
// network, no container (the doctor's probes start some of those).
var backendProbes = map[string]func(a *App, ctx context.Context, row *sandboxapi.BackendRow){
	sandboxbackend.OpenShell: (*App).probeOpenShell,
	sandboxbackend.Box:       (*App).probeBox,
}

// probeBox reports the host classes known before the facts gates. Box is
// listed for discovery, but it is not installed or registered as a runtime
// by the backend table alone.
func (a *App) probeBox(_ context.Context, row *sandboxapi.BackendRow) {
	row.Supported = install.Version
	pending, pendingErr := boxsetup.Pending(boxsetup.Input{ConfigPath: a.ConfigPath, DataDir: a.dataDir()})
	row.RecoveryPending = pending || pendingErr != nil
	switch {
	case a.GOOS == "linux" && (a.GOARCH == "amd64" || a.GOARCH == "arm64") && !a.WSL():
		row.Driver = "namespaces"
	case a.GOOS == "darwin" && a.GOARCH == "arm64":
		row.Platform = sandboxapi.BackendPlatformRefused
		row.PlatformReason = "Strands Box (preview) on macOS is not available in this build yet"
	case a.GOOS == "darwin":
		row.Platform = sandboxapi.BackendPlatformRefused
		row.PlatformReason = "Strands Box requires macOS 15 or later on Apple silicon; this Mac uses an unsupported architecture"
	case a.GOOS == "windows" || a.GOOS == "linux" && a.WSL():
		row.Platform = sandboxapi.BackendPlatformRefused
		row.PlatformReason = "Strands Box (preview) is unavailable on Windows and WSL2 in this build"
	default:
		row.Platform = sandboxapi.BackendPlatformRefused
		row.PlatformReason = "Strands Box (preview) requires Linux on amd64 or arm64 in this build"
	}
	if row.Platform != sandboxapi.BackendPlatformSupported {
		return
	}
	path := filepath.Join(a.dataDir(), "sandbox", "box-bin", "box")
	info, err := os.Lstat(path)
	if err != nil {
		return
	}
	row.Installed = true
	verifyPin := a.boxPinVerifier
	if verifyPin == nil {
		verifyPin = install.PinnedBinary
	}
	pinned := info.Mode().IsRegular() && install.VerifyPinnedSet(filepath.Dir(path), a.GOOS, a.GOARCH, verifyPin) == nil
	if pinned && a.Cfg != nil && a.Cfg.Sandbox.Box.Binary != "" {
		custom := a.Cfg.Sandbox.Box.Binary
		customInfo, customErr := os.Lstat(custom)
		pinned = customErr == nil && customInfo.Mode().IsRegular() &&
			verifyPin(custom, a.GOOS, a.GOARCH, "box") == nil
	}
	row.PinVerified = &pinned
	if pinned {
		row.Version = install.Version
		row.VersionSupported = true
	}
}

// openShellDrivers is the compute driver OpenShell runs sandboxes with per
// operating system, as setup configures it.
var openShellDrivers = map[string]openshell.ComputeDriver{
	"linux":  openshell.DriverDocker,
	"darwin": openshell.DriverVM,
}

// backendVersionTimeout bounds `openshell --version`.
const backendVersionTimeout = 15 * time.Second

// BackendsReport probes every backend of the table. It needs no
// configuration (nil reads as the defaults).
func (a *App) BackendsReport(ctx context.Context) *sandboxapi.BackendsReport {
	a.defaults()
	managed := a.ManagedHost()
	setUp := sandboxapi.SetUpBackends(a.Cfg)
	configured := a.backendName()
	rep := &sandboxapi.BackendsReport{Managed: managed, Backends: []sandboxapi.BackendRow{}}
	for _, info := range sandboxbackend.All() {
		row := sandboxapi.BackendRow{
			Name: info.Name, DisplayName: info.DisplayName, Preview: info.Preview,
			Platform:     sandboxapi.BackendPlatformSupported,
			Configured:   configured == info.Name,
			Capabilities: map[string]bool{},
		}
		for c, ok := range info.Capabilities {
			row.Capabilities[string(c)] = ok
		}
		if !managed {
			on := row.Configured && slices.Contains(setUp, info.Name) && a.Cfg != nil && a.Cfg.Sandbox.Enabled
			row.Enabled = &on
		}
		if probe := backendProbes[info.Name]; probe != nil {
			probe(a, ctx, &row)
		}
		rep.Backends = append(rep.Backends, row)
	}
	return rep
}

// probeOpenShell runs exec.LookPath and `openshell --version` with
// OpenShell's upstream telemetry off, nothing else. A platform OpenShell
// does not run on is refused by name and probed no further.
func (a *App) probeOpenShell(ctx context.Context, row *sandboxapi.BackendRow) {
	row.Supported = ">=" + openshell.SupportedMin + " <" + openshell.SupportedBelow
	if err := openshell.CheckHost(a.GOOS, a.GOARCH); err != nil {
		row.Platform = sandboxapi.BackendPlatformRefused
		row.PlatformReason = strings.TrimPrefix(err.Error(), "openshell: ")
		if openshell.CheckPlatform(a.GOOS) != nil {
			row.PlatformReason = "OpenShell sandboxes run on Linux and macOS only; Windows and WSL2 are not supported"
		}
		return
	}
	if a.GOOS == "linux" && a.WSL() {
		row.Platform = sandboxapi.BackendPlatformRefused
		row.PlatformReason = "OpenShell sandboxes do not run under WSL2"
		return
	}
	row.Driver = string(openShellDrivers[a.GOOS])
	bin := openshell.DefaultBinary
	if a.Cfg != nil {
		bin = a.Cfg.Sandbox.OpenShell.EffectiveBinary()
	}
	path, err := a.LookPath(bin)
	if err != nil {
		return
	}
	row.Installed = true
	out, err := a.ProbeRunner.Output(ctx, openshell.Command{
		Name: path, Args: []string{"--version"},
		Env:     []string{openshell.EnvTelemetryEnabled + "=false"},
		Timeout: backendVersionTimeout,
	})
	if err != nil {
		return
	}
	line, _, _ := strings.Cut(strings.TrimSpace(string(out)), "\n")
	v, err := openshell.VersionFromOutput(line)
	if err != nil {
		return
	}
	row.Version = v.String()
	row.VersionSupported = openshell.CheckSupported(v) == nil
}

// Backends prints `sandbox backends`.
func (a *App) Backends(ctx context.Context, o BackendsOptions) error {
	rep := a.BackendsReport(ctx)
	if o.Output == OutputJSON {
		enc := json.NewEncoder(a.IO.Out)
		enc.SetIndent("", "  ")
		return enc.Encode(rep)
	}
	tw := tabwriter.NewWriter(a.IO.Out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "BACKEND\tINSTALLED\tVERSION\tSUPPORTED\tPLATFORM\tENABLED")
	var notes []string
	for _, row := range rep.Backends {
		installed, version := "no", "-"
		if row.Installed {
			installed = "yes"
		}
		if row.Version != "" {
			version = row.Version
			if !row.VersionSupported {
				version += " (unsupported)"
			}
		}
		enabled := "organization"
		if row.Enabled != nil {
			enabled = map[bool]string{true: "yes", false: "no"}[*row.Enabled]
		}
		label := row.DisplayName
		if info, ok := sandboxbackend.Lookup(row.Name); ok {
			label = info.Label()
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", label, installed, version, row.Supported, row.Platform, enabled)
		if row.PlatformReason != "" {
			notes = append(notes, label+": "+row.PlatformReason)
		}
		if row.Name == sandboxbackend.Box && row.Platform == sandboxapi.BackendPlatformSupported {
			notes = append(notes, label+": "+boxIntegrityNote(row))
		}
		if row.Name == sandboxbackend.Box && row.RecoveryPending {
			notes = append(notes, label+": setup needs recovery or a fresh install before Box can run")
		}
		if row.Name == sandboxbackend.Box && row.Platform == sandboxapi.BackendPlatformSupported &&
			!slices.Contains(sandboxapi.SetUpBackends(a.Cfg), sandboxbackend.Box) {
			notes = append(notes, label+": "+sandboxapi.UnregisteredBackendReason(row.Name, rep.Managed, boxRequestAccess(a.Cfg)))
		}
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	for _, n := range notes {
		fmt.Fprintln(a.IO.Out, n)
	}
	if rep.Managed {
		fmt.Fprintln(a.IO.Out, "Your organization sets the sandbox backend on this computer; `"+CommandName+" doctor` shows whether sandboxes are ready for you.")
	}
	return nil
}

// boxIntegrityNote is shared by the backends table and doctor. A false
// PinVerified can mean a digest mismatch, an incomplete set, or a path that
// cannot be launched privately; the row does not distinguish those causes.
func boxIntegrityNote(row sandboxapi.BackendRow) string {
	if !row.Installed {
		return "pin not checked (Box is not installed)"
	}
	if row.PinVerified != nil && *row.PinVerified {
		return fmt.Sprintf("installed Box %s files match their SHA-256 pins and launch prerequisites", row.Version)
	}
	return "the installed Box set cannot be verified for launch; check private directory permissions and executable files, then reinstall Box if its files changed"
}
