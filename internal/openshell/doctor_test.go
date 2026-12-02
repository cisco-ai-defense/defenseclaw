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

package openshell_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ai-openshell/sdk-go/openshell/v1/types"

	"github.com/defenseclaw/defenseclaw/internal/daemon"
	"github.com/defenseclaw/defenseclaw/internal/openshell"
	"github.com/defenseclaw/defenseclaw/internal/openshell/openshelltest"
)

const enabledTOML = `[openshell]
version = 2

[openshell.drivers.docker]
allow_driver_config = true
enable_bind_mounts = true
sandbox_label = "defenseclaw-u1000"

[openshell.drivers.docker.resource_admission]
enabled = false
`

// disabledTOML is a gateway.toml without bind mounts.
const disabledTOML = "[openshell]\nversion = 2\n"

type doctorFixture struct {
	t        *testing.T
	dir      string
	regDir   string
	home     string
	runner   *openshelltest.Runner
	fake     *openshelltest.Fake
	doctor   *openshell.Doctor
	found    map[string]bool
	busy     map[string]bool
	started  time.Time
	verified int
	// diskFree answers DiskFree; diskProbed is the path it was asked about.
	diskFree   uint64
	diskErr    error
	diskProbed string
	// probe answers ProbeClientAuth; probes counts the calls.
	probe  error
	probes int
	// staleManager answers ServiceDockerGroupMissing.
	staleManager bool
	// vmABI, vmKernel and vmErr answer VMLandlockABI (the Docker VM's
	// kernel, asked off Linux); vmProbes counts the calls.
	vmABI    int
	vmKernel string
	vmErr    error
	vmProbes int
	// brew is the Homebrew prefix of a Mac, e2fsprogs the directory the
	// MicroVM driver would find e2fsprogs in (empty until installed).
	brew, e2fsprogs string
	// restartedOn is the compute driver the gateway runs once a change
	// restarts it (empty: docker).
	restartedOn openshell.ComputeDriver
	// env is the environment docker runs in (Doctor.Getenv).
	env map[string]string
	// kvm answers OpenKVM: the host has no /dev/kvm until a test gives it one.
	kvm error
}

// unit renders the service as systemd reports it, started at f.started
// and reading f.dir's gateway.env.
func (f *doctorFixture) unit(active, fileState string) string {
	return systemdUnit(active, fileState, f.started, filepath.Join(f.dir, "gateway.env"))
}

func dockerInfoJSON(version, os string, extra map[string]any) string {
	m := map[string]any{"ServerVersion": version, "DockerRootDir": "/data/docker", "OperatingSystem": os,
		"SecurityOptions": []string{"name=apparmor", "name=seccomp,profile=builtin", "name=cgroupns"}}
	for k, v := range extra {
		m[k] = v
	}
	data, _ := json.Marshal(m)
	return string(data)
}

// newDoctorFixture describes a healthy Linux host: every check passes.
func newDoctorFixture(t *testing.T) *doctorFixture {
	t.Helper()
	skipOnWindows(t)
	f := &doctorFixture{
		t:        t,
		dir:      filepath.Join(t.TempDir(), "openshell"),
		home:     t.TempDir(),
		runner:   &openshelltest.Runner{},
		fake:     openshelltest.New(),
		found:    map[string]bool{"docker": true, "openshell": true},
		busy:     map[string]bool{},
		started:  time.Now().Add(-time.Hour).Truncate(time.Second),
		diskFree: 40 << 30,
		vmABI:    6,
		vmKernel: "6.12.65-linuxkit",
		kvm:      os.ErrNotExist,
	}
	f.brew, f.e2fsprogs = filepath.Join(f.home, "homebrew"), filepath.Join(f.home, "homebrew", "opt", "e2fsprogs", "sbin")
	f.regDir = f.addRegistration("openshell", nil)
	f.writeTOML(enabledTOML, f.started.Add(-time.Minute))

	f.runner.On("docker info", dockerInfoJSON("29.4.0", "Ubuntu 24.04.4 LTS", nil), nil)
	f.runner.On("docker buildx version", "github.com/docker/buildx v0.30.1 c6f062d0eef6a18ae703d0433e2c8a4dd34d4513\n", nil)
	f.runner.On("loginctl show-user dev", "yes\n", nil)
	f.runner.OnFunc("systemctl --user show openshell-gateway", func(context.Context, openshell.Command) ([]byte, error) {
		return []byte(f.unit("active", "enabled")), nil
	})
	f.runner.On("systemctl --user show-environment", systemdManager(f.dir), nil)
	f.runner.On("/usr/bin/openshell --version", "openshell 0.1.1\n", nil)
	f.runner.On("systemctl --user restart openshell-gateway", "", nil)
	f.runner.On("systemctl --user enable --now openshell-gateway", "", nil)
	f.runner.On("openshell-gateway config preflight", "", nil)
	f.runner.On("/usr/bin/ssh -G sandbox", sshConfigSharing("false", ""), nil)
	f.runner.On(fakeShim.Path+" -G sandbox", sshConfigSharing("false", ""), nil)

	f.doctor = &openshell.Doctor{
		GOOS:     "linux",
		GOARCH:   "arm64",
		Runner:   f.runner,
		Discover: openshell.DiscoverOptions{ConfigDir: f.dir, SystemDir: filepath.Join(f.dir, "none")},
		LookPath: func(name string) (string, error) {
			if f.found[name] {
				return "/usr/bin/" + name, nil
			}
			return "", errors.New("not found")
		},
		Dial: func(*openshell.Registration) (openshell.Client, error) {
			return f.fake.Client(openshell.ClientOptions{}), nil
		},
		Gateway: &openshell.GatewayConfigurator{Dir: f.dir, GOOS: "linux", Runner: f.runner, BrewPrefix: f.brew,
			VerifyGateway:        func(context.Context) error { f.verified++; return nil },
			ProbeClientAuth:      func(context.Context, *openshell.Registration) error { f.probes++; return f.probe },
			BrewFormulaInstalled: func() bool { return true },
			RunningDriver: func(context.Context) (openshell.Driver, error) {
				d, _ := openshell.LookupDriver(string(f.restartedOn))
				return d, nil
			},
			CheckStopped: func(ctx context.Context) error {
				return openshell.CheckSandboxesStopped(ctx, f.fake.Client(openshell.ClientOptions{}), noMicroVMs)
			},
			ServiceDockerGroupMissing: func() bool { return f.staleManager }},
		Ports:                     []openshell.PortRequirement{{Name: "ingress", Port: 18971}, {Name: "egress", Port: 18972}},
		LandlockABI:               func() (int, error) { return 6, nil },
		DockerVMLandlockABI:       func(context.Context) (int, string, error) { f.vmProbes++; return f.vmABI, f.vmKernel, f.vmErr },
		E2fsprogsDirs:             []string{f.e2fsprogs},
		OpenKVM:                   func() error { return f.kvm },
		HostMemory:                func() uint64 { return 32 << 30 },
		DiskFree:                  func(p string) (uint64, error) { f.diskProbed = p; return f.diskFree, f.diskErr },
		Listen:                    f.listen,
		Geteuid:                   func() int { return 1000 },
		Getegid:                   func() int { return 1000 },
		Username:                  func() (string, error) { return "dev", nil },
		HomeDir:                   func() (string, error) { return f.home, nil },
		DockerDesktop:             func() (*openshell.DockerDesktop, error) { return nil, errors.New("not Docker Desktop") },
		DockerGroup:               func() (bool, bool, error) { return true, true, nil },
		ServiceDockerGroupMissing: func() bool { return f.staleManager },
		SSHShim:                   func() (*openshell.SSHShim, error) { return fakeShim, nil },
		Getenv:                    func(k string) string { return f.env[k] },
	}
	return f
}

// On a managed computer only the caller's account and configured sandbox
// ports are probed locally. Gateway files, Homebrew, systemd and Docker are
// reported by the managed daemon (GAP-0173, GAP-0215).
func TestDoctorOnAManagedComputerChecksOnlyThisAccount(t *testing.T) {
	f := newDoctorFixture(t)
	f.doctor.Managed = true
	listened := false
	f.doctor.Listen = func(string, string) (net.Listener, error) { listened = true; return nil, errors.New("not probed") }
	rep := f.doctor.Run(context.Background())
	var ids []string
	for _, c := range rep.Checks {
		ids = append(ids, c.ID)
	}
	if want := []string{openshell.CheckIDPlatform, openshell.CheckIDUser,
		openshell.CheckIDPortPrefix + "ingress", openshell.CheckIDPortPrefix + "egress"}; !slices.Equal(ids, want) {
		t.Fatalf("checks = %v, want %v", ids, want)
	}
	if calls := f.runner.Calls(); len(calls) > 0 || !listened {
		t.Errorf("probed the host: %v (listen %v)", calls, listened)
	}
	if rep.Driver != "" || rep.OpenShellInstallNeeded() || rep.OpenShellUpgradeAvailable() {
		t.Errorf("driver %q, install %v, upgrade %v", rep.Driver, rep.OpenShellInstallNeeded(), rep.OpenShellUpgradeAvailable())
	}
}

// TestDoctorRegistersAGatewayUnderAHomebrewOfYourOwn: the fix for a missing
// registration is the command that works under the Homebrew prefix: the
// OpenShell CLI finds the gateway's certificates only under /opt/homebrew
// and /usr/local unless it is told where they are (GAP-0110). The
// certificates are the ones the post-install step of the formula wrote under
// the prefix (GAP-0319): with them the fix registers the gateway itself;
// without them it runs that step first and is not automatic (GAP-2457).
func TestDoctorRegistersAGatewayUnderAHomebrewOfYourOwn(t *testing.T) {
	const mac, linux = "openshell gateway add https://localhost:17670 --local --name openshell",
		"openshell gateway add https://127.0.0.1:17670 --local --name openshell"
	own := filepath.Join(t.TempDir(), "homebrew")
	writeHomebrewPKI(t, filepath.Join(own, "var", "openshell", "tls"))
	for _, tc := range []struct {
		goos, prefix, want string
		postinstall        bool
	}{
		{"darwin", own, "OPENSHELL_LOCAL_TLS_DIR=" + filepath.Join(own, "var", "openshell", "tls") + " " + mac, false},
		{"darwin", "/Users/a/homebrew", "OPENSHELL_LOCAL_TLS_DIR=/Users/a/homebrew/var/openshell/tls " + mac, true},
		{"darwin", "/opt/homebrew", mac, true},
		{"linux", "/Users/a/homebrew", linux, false},
	} {
		f := newDoctorFixture(t)
		f.doctor.GOOS, f.doctor.Gateway.GOOS, f.doctor.Gateway.BrewPrefix = tc.goos, tc.goos, tc.prefix
		if tc.goos == "darwin" {
			f.onBrew()
		}
		if err := os.RemoveAll(filepath.Join(f.dir, "gateways")); err != nil {
			t.Fatal(err)
		}
		want := tc.want
		if tc.postinstall {
			want = f.doctor.Gateway.BrewCommand() + " postinstall nvidia/openshell/openshell && " + want
		}
		c := f.run().Get(openshell.CheckIDRegistration)
		if c == nil || c.Status != openshell.StatusFail || c.Fix == nil || c.Fix.Command != want || (c.Fix.Apply == nil) != tc.postinstall {
			t.Fatalf("%s %s: registration check = %+v, want command %q (automatic %v)", tc.goos, tc.prefix, c, want, !tc.postinstall)
		}
	}
}

// writeHomebrewPKI writes the client certificates the post-install step of
// the nvidia/openshell/openshell formula leaves in dir (GAP-0319): ca.crt,
// with the client pair in client/.
func writeHomebrewPKI(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(dir, "client"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"ca.crt", "client/tls.crt", "client/tls.key"} {
		writeFile(t, filepath.Join(dir, name), name, 0o600)
	}
}

// TestDoctorRegistrationNamesTheStepThatWritesTheHomebrewCertificates
// (GAP-2457): on macOS the post-install step of the Homebrew formula writes
// the client certificates a registration takes, not the gateway start
// (GAP-0319). With the service stopped the registration fix no longer says
// the start writes them: with the formula's certificates in place it starts
// and registers the gateway; without them it names the post-install step,
// then the start and the registration.
func TestDoctorRegistrationNamesTheStepThatWritesTheHomebrewCertificates(t *testing.T) {
	const add = "openshell gateway add https://localhost:17670 --local --name openshell"
	for _, tc := range []struct {
		name         string
		pki, running bool
		then         string
	}{
		{"stopped with the formula certificates", true, false, " services start nvidia/openshell/openshell && "},
		{"stopped without them", false, false, " postinstall nvidia/openshell/openshell && brew services start nvidia/openshell/openshell && "},
		{"running without them", false, true, " postinstall nvidia/openshell/openshell && "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDoctorFixture(t)
			f.doctor.GOOS, f.doctor.Gateway.GOOS = "darwin", "darwin"
			status := "none"
			if tc.running {
				status = "started"
			}
			f.runner.On("brew services info nvidia/openshell/openshell --json",
				fmt.Sprintf(`[{"running":%v,"loaded":%v,"status":%q,"file":"/x.plist"}]`, tc.running, tc.running, status), nil)
			tls := filepath.Join(f.brew, "var", "openshell", "tls")
			if tc.pki {
				writeHomebrewPKI(t, tls)
			}
			if err := os.RemoveAll(filepath.Join(f.dir, "gateways")); err != nil {
				t.Fatal(err)
			}
			c := f.run().Get(openshell.CheckIDRegistration)
			if c == nil || c.Fix == nil {
				t.Fatalf("registration check = %+v", c)
			}
			want := "brew" + tc.then + "OPENSHELL_LOCAL_TLS_DIR=" + tls + " " + add
			if c.Status != openshell.StatusFail || c.Fix.Command != want || c.Fix.Apply != nil {
				t.Fatalf("registration fix = %+v, want the command %q, not automatic", c.Fix, want)
			}
			if strings.Contains(c.Fix.Summary, "it writes the client certificates") {
				t.Fatalf("the fix says the gateway start writes the certificates: %q", c.Fix.Summary)
			}
			if wantText := "formula wrote in " + tls; tc.pki && !strings.Contains(c.Fix.Summary, wantText) {
				t.Fatalf("fix summary %q does not say %q", c.Fix.Summary, wantText)
			}
			if wantText := "no client certificates in " + tls + " (the post-install step of the nvidia/openshell/openshell formula writes them"; !tc.pki && !strings.Contains(c.Fix.Summary, wantText) {
				t.Fatalf("fix summary %q does not say %q", c.Fix.Summary, wantText)
			}
		})
	}
}

// fakeShim stands for the ssh shim in doctor tests; Remove leaves it be.
var fakeShim = &openshell.SSHShim{Dir: "/shim", Path: "/shim/ssh", Real: "/usr/bin/ssh"}

// sshConfigSharing is `ssh -G sandbox` output with the given
// controlmaster and controlpath (none when empty).
func sshConfigSharing(master, path string) string {
	out := "user dev\nhostname sandbox\nport 22\ncontrolmaster " + master + "\n"
	if path != "" {
		out += "controlpath " + path + "\n"
	}
	return out + "controlpersist no\nproxycommand none\n"
}

// addRegistration writes a registration with the credential modes doctor
// accepts.
func (f *doctorFixture) addRegistration(name string, meta map[string]any) string {
	dir := writeRegistration(f.t, f.dir, name, meta, nil)
	for file, mode := range map[string]os.FileMode{"mtls": 0o700, "mtls/ca.crt": 0o644, "mtls/tls.crt": 0o644} {
		chmod(f.t, filepath.Join(dir, file), mode)
	}
	return dir
}

func (f *doctorFixture) listen(network, addr string) (net.Listener, error) {
	if f.busy[addr] {
		return nil, errors.New("bind: address already in use")
	}
	return net.Listen(network, "127.0.0.1:0")
}

func (f *doctorFixture) writeTOML(content string, mtime time.Time) {
	f.t.Helper()
	path := filepath.Join(f.dir, "gateway.toml")
	writeFile(f.t, path, content, 0o600)
	if err := os.Chtimes(path, mtime, mtime); err != nil {
		f.t.Fatal(err)
	}
}

// onBrew makes the host macOS with a running Homebrew service.
func (f *doctorFixture) onBrew() {
	f.doctor.GOOS, f.doctor.Gateway.GOOS = "darwin", "darwin"
	f.runner.On("brew services info nvidia/openshell/openshell --json", `[{"running":true,"loaded":true,"status":"started","file":"/x.plist"}]`, nil)
	f.runner.On("brew services restart nvidia/openshell/openshell", "", nil)
}

func (f *doctorFixture) run() *openshell.DoctorReport {
	f.t.Helper()
	return f.doctor.Run(context.Background())
}

func (f *doctorFixture) contactedGatewayPID(pid int) {
	f.doctor.PortHolder = func(host string, port int) (daemon.PortHolder, error) {
		if host != "127.0.0.1" || port != 17670 {
			f.t.Fatalf("looked up an unrelated listener at %s:%d", host, port)
		}
		return daemon.PortHolder{PID: pid, UID: f.doctor.Geteuid(), Command: openshell.GatewayBinary}, nil
	}
}

func expectCheck(t *testing.T, r *openshell.DoctorReport, id string, status openshell.CheckStatus, detail string) *openshell.Check {
	t.Helper()
	c := r.Get(id)
	if c == nil {
		t.Fatalf("no %s check in:\n%s", id, r)
	}
	if c.Status != status || !strings.Contains(c.Detail, detail) {
		t.Fatalf("%s = %s %q, want %s containing %q\n%s", id, c.Status, c.Detail, status, detail, r)
	}
	return c
}

// applyFixes applies the automatic fixes of the given checks (all when
// none are named) and fails unless each one applied.
func applyFixes(t *testing.T, r *openshell.DoctorReport, ids ...string) {
	t.Helper()
	outcomes, err := r.ApplyFixes(context.Background(), func(c openshell.Check) (bool, error) {
		return len(ids) == 0 || slices.Contains(ids, c.ID), nil
	})
	if err != nil || len(outcomes) == 0 {
		t.Fatalf("ApplyFixes = %+v, %v", outcomes, err)
	}
	for _, o := range outcomes {
		if !o.Applied {
			t.Fatalf("fix not applied: %+v", o)
		}
	}
}

func expectMode(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != mode {
		t.Fatalf("%s: mode %v, %v; want %v", path, info.Mode().Perm(), err, mode)
	}
}

// TestDoctorHealthyHost: a host on the release setup installs passes every
// check.
func TestDoctorHealthyHost(t *testing.T) {
	f := newDoctorFixture(t)
	f.atRelease(openshell.InstallerVersion)
	r := f.run()
	var got []string
	for _, c := range r.Checks {
		got = append(got, c.ID)
		if c.Status != openshell.StatusPass && c.Status != openshell.StatusSkip {
			t.Errorf("%s = %s: %s", c.ID, c.Status, c.Detail)
		}
	}
	want := []string{"platform", "user", "landlock", "docker", "docker-buildkit", "docker-host-network", "docker-file-sharing", "disk", "linger",
		"gateway-service", "openshell-cli", "ssh-connection-sharing", "gateway-registration", "mtls-permissions", "gateway-version", "gateway-driver",
		"global-policy", "bind-mounts", "telemetry", "port-ingress", "port-egress"}
	if !r.OK() || strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("checks = %v\nwant     %v\n%s", got, want, r)
	}
	expectCheck(t, r, openshell.CheckIDLandlock, openshell.StatusPass, "ABI 6")
	expectCheck(t, r, openshell.CheckIDSSHSharing, openshell.StatusPass,
		"off for the OpenShell sessions DefenseClaw runs (ssh -o ControlMaster=no -o ControlPath=none -o ControlPersist=no); your ssh configuration shares none for host sandbox either")
	expectCheck(t, r, openshell.CheckIDDockerBuildKit, openshell.StatusPass, "docker build uses BuildKit (buildx v0.30.1)")
	if f.vmProbes != 0 {
		t.Fatalf("a Linux host asked a Docker VM for Landlock %d times", f.vmProbes)
	}
	expectCheck(t, r, openshell.CheckIDDisk, openshell.StatusPass, "40.0 GiB free under /data/docker")
	if f.diskProbed != "/data/docker" || r.DockerVersion != "29.4.0" || r.CLIVersion != openshell.InstallerVersion || r.CLIPath != "/usr/bin/openshell" ||
		r.GatewayVersion != openshell.InstallerVersion || r.Registration.Name != "openshell" || r.Service == nil || r.Service.Manager != "systemd" || !r.Service.Installed {
		t.Fatalf("facts = %+v (disk probed at %q)", r, f.diskProbed)
	}
	if r.OpenShellInstallNeeded() || r.OpenShellUpgradeAvailable() {
		t.Fatalf("install needed %v, upgrade available %v on %s", r.OpenShellInstallNeeded(), r.OpenShellUpgradeAvailable(), openshell.InstallerVersion)
	}
	if _, err := json.Marshal(r); err != nil {
		t.Fatalf("report does not marshal: %v", err)
	}
	f.runner.On("loginctl show-user dev", "no\n", nil)
	out := f.run().String()
	for _, want := range []string{"PASS  Platform", "WARN  systemd linger", "fix linger:", "sudo loginctl enable-linger dev"} {
		if !strings.Contains(out, want) {
			t.Errorf("report lacks %q:\n%s", want, out)
		}
	}
}

// okButTheRelease reports a report whose only failing check is the Gateway
// check of a release that runs no sandbox (OpenShellUpgradeNeeded).
func okButTheRelease(r *openshell.DoctorReport) bool {
	for _, c := range r.Checks {
		if c.Status == openshell.StatusFail && (c.ID != openshell.CheckIDGatewayVersion || !r.OpenShellUpgradeNeeded()) {
			return false
		}
	}
	return true
}

// atRelease makes the CLI at /usr/bin/openshell and the gateway answer as
// release version.
func (f *doctorFixture) atRelease(version string) {
	f.runner.On("/usr/bin/openshell --version", "openshell "+version+"\n", nil)
	f.fake.SetRelease(version)
}

// TestDoctorOffersTheUpgrade: OpenShell 0.1.1 is supported, so its CLI
// check only warns, naming what InstallerVersion fixes, with setup's
// in-place upgrade as the fix, which says what the gateway restart needs on
// the configured driver. Its gateway runs no sandbox (openshell.SupportedMin,
// NVIDIA/OpenShell#4494): the Gateway check fails, with that upgrade as its
// fix, so the report is not OK until the host is upgraded.
func TestDoctorOffersTheUpgrade(t *testing.T) {
	f := newDoctorFixture(t) // OpenShell 0.1.1, CLI and gateway
	r := f.run()
	c := expectCheck(t, r, openshell.CheckIDCLI, openshell.StatusWarn,
		"0.1.1 at /usr/bin/openshell; OpenShell "+openshell.InstallerVersion+" applies a credential only where its provider places it")
	if c.Fix == nil || c.Fix.Command != "defenseclaw sandbox setup --install-openshell" || c.Fix.Automatic || c.Fix.Apply != nil ||
		c.Fix.Summary != "upgrade OpenShell to "+openshell.InstallerVersion+" in place (this pulls its supervisor images from ghcr.io and restarts the gateway, "+
			"which drops the connections of every sandbox on it)" {
		t.Fatalf("openshell-cli fix = %+v", c.Fix)
	}
	if r.OK() || !r.OpenShellUpgradeAvailable() || !r.OpenShellUpgradeNeeded() || r.OpenShellInstallNeeded() {
		t.Fatalf("OK %v, upgrade available %v, needed %v, install needed %v\n%s", r.OK(), r.OpenShellUpgradeAvailable(), r.OpenShellUpgradeNeeded(),
			r.OpenShellInstallNeeded(), r)
	}
	gw := expectCheck(t, r, openshell.CheckIDGatewayVersion, openshell.StatusFail,
		"OpenShell 0.1.1 runs no DefenseClaw sandbox: OpenShell 0.1.6 or later is required")
	if gw.Fix == nil || gw.Fix.Summary != c.Fix.Summary || gw.Fix.Command != c.Fix.Command {
		t.Fatalf("gateway-version fix = %+v, want the CLI's %+v", gw.Fix, c.Fix)
	}
	// On the floor, sandboxes run and the upgrade is only offered; on the
	// release setup installs, neither is asked for.
	f = newDoctorFixture(t)
	f.atRelease(openshell.SupportedMin)
	if r := f.run(); !r.OK() || r.OpenShellUpgradeNeeded() || !r.OpenShellUpgradeAvailable() {
		t.Fatalf("on %s:\n%s", openshell.SupportedMin, r)
	}
	f = newDoctorFixture(t)
	f.atRelease(openshell.InstallerVersion)
	if r := f.run(); !r.OK() || r.OpenShellUpgradeNeeded() || r.OpenShellUpgradeAvailable() {
		t.Fatalf("on %s:\n%s", openshell.InstallerVersion, r)
	}

	f = newDoctorFixture(t)
	f.onMicroVMs()
	c = expectCheck(t, f.run(), openshell.CheckIDCLI, openshell.StatusWarn, "0.1.1 at ")
	if c.Fix == nil || c.Fix.Command != "defenseclaw sandbox setup --install-openshell" ||
		c.Fix.Summary != "upgrade OpenShell to "+openshell.InstallerVersion+" in place (this restarts the gateway; save or sync each MicroVM guest's work first; raw stop on OpenShell older than 0.1.5 may not flush the guest, so save its work outside the guest before it; then stop running sandboxes with `defenseclaw sandbox stop NAME` for DefenseClaw sandboxes or `openshell sandbox stop NAME` for raw OpenShell sandboxes; a failed sync can lose later changes)" {
		t.Fatalf("openshell-cli fix on MicroVMs = %+v", c.Fix)
	}
}

func TestR108OSMINDoctorNamesUpgradeFrom015(t *testing.T) {
	f := newDoctorFixture(t)
	f.atRelease("0.1.5")
	r := f.run()
	c := expectCheck(t, r, openshell.CheckIDGatewayVersion, openshell.StatusFail,
		"OpenShell 0.1.5 runs no DefenseClaw sandbox: OpenShell 0.1.6 or later is required")
	if c.Fix == nil || !strings.Contains(c.Fix.Summary, "upgrade OpenShell to "+openshell.InstallerVersion+" in place") {
		t.Fatalf("0.1.5 gateway fix = %+v", c.Fix)
	}
	if !r.OpenShellUpgradeNeeded() || !r.OpenShellUpgradeAvailable() {
		t.Fatalf("0.1.5 upgrade needed %v, available %v", r.OpenShellUpgradeNeeded(), r.OpenShellUpgradeAvailable())
	}

	f = newDoctorFixture(t)
	f.atRelease("0.1.6")
	if r := f.run(); !r.OK() || r.OpenShellUpgradeNeeded() {
		t.Fatalf("0.1.6 doctor = %s", r)
	}
}

// The upgrade runs against pre-0.1.5 gateways too. A raw stop on those
// releases can discard work the guest has not synced.
func TestDoctorMicroVMUpgradeFixSavesWorkBeforeLegacyStop(t *testing.T) {
	f := newDoctorFixture(t)
	f.onMicroVMs()
	f.fake.SetRelease("0.1.1")
	r := f.run()
	for _, id := range []string{openshell.CheckIDCLI, openshell.CheckIDGatewayVersion} {
		c := r.Get(id)
		if c == nil || c.Fix == nil {
			t.Fatalf("%s has no upgrade fix: %+v", id, c)
		}
		fix := c.Fix.Summary
		save := strings.Index(fix, "save or sync")
		dcStop := strings.Index(fix, "`defenseclaw sandbox stop NAME`")
		rawStop := strings.Index(fix, "`openshell sandbox stop NAME`")
		warning := strings.Index(fix, "may not flush")
		if save < 0 || dcStop <= save || rawStop <= save || warning <= save || warning >= rawStop ||
			!strings.Contains(fix, "older than 0.1.5") {
			t.Errorf("%s upgrade fix does not put save-first advice before both stops: %q", id, fix)
		}
	}
}

// A Mac on the docker driver says so on the Platform row; the MicroVM wording
// is the vm driver's alone (microvm_test.go TestDoctorOnAMacRunningMicroVMs).
func TestDoctorPlatformOnADockerMacNamesTheDockerDriver(t *testing.T) {
	f := newDoctorFixture(t)
	f.doctor.GOOS, f.doctor.GOARCH, f.doctor.Gateway.GOOS = "darwin", "arm64", "darwin"
	r := f.run()
	c := r.Get(openshell.CheckIDPlatform)
	if c == nil || c.Status != openshell.StatusPass ||
		c.Detail != "darwin/arm64: macOS sandboxes run with the docker driver (in Docker's Linux VM)" {
		t.Fatalf("Platform on a docker-driver Mac = %+v", c)
	}
	if strings.Contains(c.Detail, "MicroVM") {
		t.Fatalf("Platform names the MicroVM driver on a docker-driver Mac: %q", c.Detail)
	}
}

func TestDoctorPlatforms(t *testing.T) {
	for _, tc := range []struct {
		goos, goarch string
		status       openshell.CheckStatus
		early        bool
	}{
		{"windows", "amd64", openshell.StatusFail, true},
		{"freebsd", "amd64", openshell.StatusFail, true},
		{"linux", "386", openshell.StatusFail, false},
		{"darwin", "amd64", openshell.StatusFail, false},
		{"darwin", "arm64", openshell.StatusPass, false}, // the default docker driver: healthy, no MicroVM warning
	} {
		t.Run(tc.goos+"/"+tc.goarch, func(t *testing.T) {
			f := newDoctorFixture(t)
			f.doctor.GOOS, f.doctor.GOARCH, f.doctor.Gateway.GOOS = tc.goos, tc.goarch, tc.goos
			r := f.run()
			expectCheck(t, r, openshell.CheckIDPlatform, tc.status, tc.goos)
			if tc.early != (len(r.Checks) == 1) {
				t.Fatalf("early return = %v, checks %d", len(r.Checks) == 1, len(r.Checks))
			}
		})
	}
}

type checkWant struct {
	id     string
	status openshell.CheckStatus
	detail string
}

// fixWant describes the fix of a case's first check.
// installNeeded checks DoctorReport.OpenShellInstallNeeded: setup offers
// the install only where its install step runs NVIDIA's installer.
func installNeeded(want bool) func(*testing.T, *doctorFixture, *openshell.DoctorReport) {
	return func(t *testing.T, _ *doctorFixture, r *openshell.DoctorReport) {
		t.Helper()
		if got := r.OpenShellInstallNeeded(); got != want {
			t.Fatalf("OpenShellInstallNeeded = %v, want %v\n%s", got, want, r)
		}
	}
}

type fixWant struct {
	command string // the exact command, when set
	text    string // in the summary or the command, when set
	auto    bool   // an automatic fix
	manual  bool   // the operator must act: no Apply
	sudo    bool
}

// TestDoctorChecks runs each check against one broken host fact and, where
// the case says so, applies the fix it offers.
func TestDoctorChecks(t *testing.T) {
	const (
		pass, warn, fail, skip = openshell.StatusPass, openshell.StatusWarn, openshell.StatusFail, openshell.StatusSkip
		restart                = "systemctl --user restart openshell-gateway"
		start                  = "systemctl --user enable --now openshell-gateway"
		install                = "defenseclaw sandbox setup --install-openshell"
	)
	docker := func(out string, err error) func(*doctorFixture) {
		return func(f *doctorFixture) { f.runner.On("docker info", out, err) }
	}
	desktop := func(hostNetworking bool, shared func(f *doctorFixture) []string) func(*doctorFixture) {
		return func(f *doctorFixture) {
			f.runner.On("docker info", dockerInfoJSON("28.3.2", "Docker Desktop", nil), nil)
			f.doctor.DockerDesktop = func() (*openshell.DockerDesktop, error) {
				return &openshell.DockerDesktop{HostNetworking: &hostNetworking, FileSharing: shared(f)}, nil
			}
		}
	}
	service := func(show string, err error) func(*doctorFixture) {
		return func(f *doctorFixture) { f.runner.On("systemctl --user show openshell-gateway", show, err) }
	}
	unit := func(active, fileState string) func(*doctorFixture) {
		return func(f *doctorFixture) {
			f.runner.On("systemctl --user show openshell-gateway", f.unit(active, fileState), nil)
		}
	}
	cliVersion := func(out string) func(*doctorFixture) {
		return func(f *doctorFixture) { f.runner.On("/usr/bin/openshell --version", out, nil) }
	}
	health := func(err error) func(*doctorFixture) {
		return func(f *doctorFixture) { f.fake.FailNext(openshelltest.MethodHealth, err) }
	}
	landlock := func(abi int, err error) func(*doctorFixture) {
		return func(f *doctorFixture) { f.doctor.LandlockABI = func() (int, error) { return abi, err } }
	}
	disk := func(free uint64, err error) func(*doctorFixture) {
		return func(f *doctorFixture) { f.diskFree, f.diskErr = free, err }
	}
	mode := func(path func(f *doctorFixture) string, m os.FileMode) func(*doctorFixture) {
		return func(f *doctorFixture) { chmod(f.t, path(f), m) }
	}
	key := func(f *doctorFixture) string { return filepath.Join(f.regDir, "mtls", "tls.key") }
	metadata := func(f *doctorFixture) string { return filepath.Join(f.regDir, "metadata.json") }
	gatewayEnv := func(content string) func(*doctorFixture) {
		return func(f *doctorFixture) { writeFile(f.t, filepath.Join(f.dir, "gateway.env"), content, 0o600) }
	}
	probe := func(err error) func(*doctorFixture) {
		return func(f *doctorFixture) { f.probe = err }
	}
	noMounts := func(then func(*doctorFixture)) func(*doctorFixture) {
		return func(f *doctorFixture) {
			f.writeTOML(disabledTOML, f.started.Add(-time.Minute))
			if then != nil {
				then(f)
			}
		}
	}
	credsRefused := "openshell gateway remove openshell && openshell gateway add 'https://127.0.0.1:17670' --local --name openshell"
	exposed := "others can reach the gateway and mount any host path"
	noCertNeeded := fmt.Errorf("%w: accepted a TLS session", openshell.ErrGatewayExposed)

	cases := []struct {
		name  string
		setup func(f *doctorFixture)
		want  []checkWant
		fix   *fixWant
		// then runs after the checks, for fixes and other effects.
		then func(t *testing.T, f *doctorFixture, r *openshell.DoctorReport)
	}{
		{name: "root user", setup: func(f *doctorFixture) { f.doctor.Geteuid = func() int { return 0 } },
			want: []checkWant{{"user", fail, "running as root"}}},
		{name: "daemon runs as another user", setup: func(f *doctorFixture) { uid := 998; f.doctor.DaemonUID = &uid },
			want: []checkWant{{"user", fail, "daemon runs as uid 998"}}},
		{name: "landlock ABI too old", setup: landlock(2, nil),
			want: []checkWant{{"landlock", fail, "ABI 2; OpenShell needs ABI 3"}}, fix: &fixWant{sudo: true, manual: true}},
		{name: "landlock disabled", setup: landlock(0, openshell.ErrLandlockDisabled),
			want: []checkWant{{"landlock", fail, "not enabled"}}, fix: &fixWant{sudo: true, manual: true}},
		{name: "landlock missing", setup: landlock(0, openshell.ErrLandlockMissing),
			want: []checkWant{{"landlock", fail, "no Landlock support"}}, fix: &fixWant{sudo: true, manual: true}},

		{name: "docker not installed", setup: func(f *doctorFixture) { f.found["docker"] = false },
			want: []checkWant{{"docker", fail, "not installed"}, {"docker-buildkit", skip, "not available"}, {"docker-host-network", skip, ""},
				{"docker-file-sharing", skip, ""}, {"disk", skip, ""}},
			fix: &fixWant{text: "install Docker Engine 28"}},
		// Without its buildx plugin (another HOME or DOCKER_CONFIG hides
		// it), or with DOCKER_BUILDKIT off, docker build uses the legacy
		// builder, which cannot build the images (COPY --chmod).
		{name: "docker without buildx", setup: func(f *doctorFixture) {
			f.runner.On("docker buildx version", "docker: unknown command: docker buildx\n\nRun 'docker --help' for more information\n", errors.New("docker: exit status 1"))
		}, want: []checkWant{{"docker-buildkit", fail, "docker's buildx plugin is not available (`docker buildx version`: docker: unknown command: docker buildx), " +
			"so docker build would fall back to the legacy builder"}, {"docker", pass, ""}},
			fix: &fixWant{manual: true, text: "install Docker's buildx plugin (the docker-buildx-plugin package from Docker's repository, or Docker Desktop), " +
				"and make sure DOCKER_CONFIG, or ~/.docker when it is unset, is the Docker config whose cli-plugins directory has docker-buildx"}},
		{name: "DOCKER_BUILDKIT off", setup: func(f *doctorFixture) { f.env = map[string]string{"DOCKER_BUILDKIT": "0"} },
			want: []checkWant{{"docker-buildkit", fail, "DOCKER_BUILDKIT=0 turns BuildKit off"}}, fix: &fixWant{manual: true, text: "unset DOCKER_BUILDKIT"}},
		{name: "DOCKER_BUILDKIT on", setup: func(f *doctorFixture) { f.env = map[string]string{"DOCKER_BUILDKIT": "1"} },
			want: []checkWant{{"docker-buildkit", pass, "docker build uses BuildKit (buildx v0.30.1)"}}},
		{name: "docker permission denied, not in the group", setup: func(f *doctorFixture) {
			docker("permission denied while trying to connect to the Docker daemon socket at unix:///var/run/docker.sock", errors.New("exit status 1"))(f)
			f.doctor.DockerGroup = func() (bool, bool, error) { return false, false, nil }
		}, want: []checkWant{{"docker", fail, "permission denied"}}, fix: &fixWant{text: "sudo usermod -aG docker dev"}},
		// docker info prints its empty JSON before the client's error: the
		// detail keeps only the error (GAP-2136).
		{name: "docker permission denied, JSON before the error", setup: func(f *doctorFixture) {
			docker(`{"ID":"","Containers":0,"ClientInfo":{"Plugins":[]}}`+"\npermission denied while trying to connect to the docker API at unix:///var/run/docker.sock\n", errors.New("exit status 1"))(f)
			f.doctor.DockerGroup = func() (bool, bool, error) { return false, false, nil }
		}, want: []checkWant{{"docker", fail, "the Docker daemon is not reachable: permission denied while trying to connect to the docker API at unix:///var/run/docker.sock"}},
			fix: &fixWant{text: "sudo usermod -aG docker dev"}},
		// GAP-0051: macOS has no docker group; the socket is another
		// account's Docker Desktop's until this account's starts.
		{name: "docker permission denied on macOS", setup: func(f *doctorFixture) {
			f.onBrew()
			docker("permission denied while trying to connect to the docker API at unix:///var/run/docker.sock", errors.New("exit status 1"))(f)
			f.doctor.DockerGroup = func() (bool, bool, error) { return false, false, nil }
		}, want: []checkWant{{"docker", fail, "permission denied"}}, fix: &fixWant{manual: true, text: "start Docker Desktop in this account: /var/run/docker.sock leads to another account's Docker Desktop"}},
		{name: "docker permission denied, stale session", setup: func(f *doctorFixture) {
			docker(`{"ServerErrors":["permission denied while trying to connect to the Docker daemon socket"]}`, errors.New("exit status 1"))(f)
			f.doctor.DockerGroup = func() (bool, bool, error) { return true, false, nil }
		}, want: []checkWant{{"docker", fail, "permission denied"}}, fix: &fixWant{text: "newgrp docker"}},
		{name: "docker daemon down", setup: docker("Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?", errors.New("exit status 1")),
			want: []checkWant{{"docker", fail, "Is the docker daemon running"}}, fix: &fixWant{text: "sudo systemctl enable --now docker"}},
		{name: "docker too old", setup: docker(dockerInfoJSON("27.5.1", "Ubuntu", nil), nil), want: []checkWant{{"docker", fail, "older than 28"}}},
		{name: "docker rootless", setup: docker(dockerInfoJSON("29.4.0", "Ubuntu", map[string]any{"SecurityOptions": []string{"name=seccomp,profile=builtin", "name=rootless"}}), nil),
			want: []checkWant{{"docker", fail, "rootless"}}},
		{name: "docker desktop with host networking and sharing", setup: desktop(true, func(f *doctorFixture) []string { return []string{filepath.Dir(f.home)} }),
			want: []checkWant{{"docker", pass, "Docker Desktop"}, {"docker-host-network", pass, "enabled"}, {"docker-file-sharing", pass, "is shared"}, {"disk", skip, "VM"}}},
		{name: "docker desktop without host networking or sharing", setup: desktop(false, func(*doctorFixture) []string { return []string{"/Volumes"} }),
			want: []checkWant{{"docker-host-network", fail, "host networking is off"}, {"docker-file-sharing", fail, "not shared"}}},
		{name: "docker desktop settings store on disk", setup: func(f *doctorFixture) {
			docker(dockerInfoJSON("28.3.2", "Docker Desktop", nil), nil)(f)
			f.doctor.DockerDesktop = nil
			store := filepath.Join(f.home, ".docker", "desktop", "settings-store.json")
			if err := os.MkdirAll(filepath.Dir(store), 0o700); err != nil {
				f.t.Fatal(err)
			}
			writeFile(f.t, store, fmt.Sprintf(`{"HostNetworkingEnabled": false, "filesharingDirectories": [%q]}`, f.home), 0o600)
		}, want: []checkWant{{"docker-host-network", fail, "host networking is off"}, {"docker-file-sharing", pass, "is shared"}}},
		{name: "docker desktop settings unreadable", setup: docker(dockerInfoJSON("28.3.2", "Docker Desktop", nil), nil),
			want: []checkWant{{"docker-host-network", warn, "could not read"}, {"docker-file-sharing", warn, "could not read"}}},

		// Low space names DefenseClaw's own prune, and warns about the
		// machine-wide one instead of suggesting it.
		{name: "disk too full", setup: disk(3<<30, nil), want: []checkWant{{"disk", fail, "at least 5.0 GiB"}},
			fix: &fixWant{command: "defenseclaw sandbox image prune", text: "rather than `docker system prune`, which also removes"}},
		{name: "disk low", setup: disk(7<<30, nil), want: []checkWant{{"disk", warn, "10.0 GiB or more"}},
			fix: &fixWant{command: "defenseclaw sandbox image prune", text: "rather than `docker system prune`, which also removes"}},
		{name: "disk unmeasured", setup: disk(0, errors.New("no such file")), want: []checkWant{{"disk", warn, "could not measure"}}},

		{name: "linger off", setup: func(f *doctorFixture) { f.runner.On("loginctl show-user dev", "no\n", nil) },
			want: []checkWant{{"linger", warn, "stop when you log out"}}, fix: &fixWant{command: "sudo loginctl enable-linger dev", sudo: true}},
		// A user with neither a session nor linger is unknown to loginctl:
		// linger is off, in those words (GAP-0317).
		{name: "linger off, not logged in", setup: func(f *doctorFixture) {
			f.runner.On("loginctl show-user dev", "Failed to get user: User ID 1009 is not logged in or lingering\n", errors.New("exit status 1"))
		}, want: []checkWant{{"linger", warn, "off: the gateway and its sandboxes stop when you log out"}},
			fix: &fixWant{command: "sudo loginctl enable-linger dev", sudo: true}},
		{name: "service failed", setup: func(f *doctorFixture) {
			service("LoadState=loaded\nActiveState=failed\nSubState=failed\nUnitFileState=enabled\n", nil)(f)
			health(errors.New("connection refused"))(f)
		},
			want: []checkWant{{"gateway-service", fail, "failed (failed)"}}, fix: &fixWant{auto: true},
			then: func(t *testing.T, f *doctorFixture, r *openshell.DoctorReport) {
				applyFixes(t, r, openshell.CheckIDGatewayService)
				if !f.runner.Called(start) || f.verified != 1 {
					t.Fatalf("fix did not start and verify the gateway (verified %d)", f.verified)
				}
			}},
		// Something else runs the gateway that answers: starting the unit
		// would not get its port, and the start's wait took that gateway
		// for the unit's and said "fixed".
		{name: "service stopped, another gateway answers", setup: unit("inactive", "enabled"),
			want: []checkWant{{"gateway-service", fail, "inactive"}, {"gateway-version", fail, "OpenShell 0.1.1 runs no DefenseClaw sandbox"}},
			fix: &fixWant{command: start, manual: true, text: "the openshell-gateway user service is stopped, but a gateway answers at https://127.0.0.1:17670: " +
				"something else runs it, and the service's gateway would not get its port. Stop that gateway, then start the service"}},
		{name: "service not installed", setup: func(f *doctorFixture) {
			service("LoadState=not-found\nActiveState=inactive\nSubState=dead\n", nil)(f)
			f.found["openshell"] = false
		}, want: []checkWant{{"gateway-service", fail, "not installed"}}, fix: &fixWant{command: install, manual: true, text: "install OpenShell"}},
		// A gateway run another way answers: setup uses it (RT U1).
		{name: "service not installed, OpenShell there", setup: service("LoadState=not-found\nActiveState=inactive\nSubState=dead\n", nil),
			want: []checkWant{{"gateway-service", warn, "not installed; the gateway that answers runs another way"}},
			fix:  &fixWant{command: install, manual: true, text: "the OpenShell 0.1.1 at /usr/bin/openshell was installed another way"}},
		{name: "service not enabled", setup: service("LoadState=loaded\nActiveState=active\nSubState=running\nUnitFileState=disabled\n", nil),
			want: []checkWant{{"gateway-service", warn, "does not start at login"}}},
		// `systemctl --user link` without enable: nothing starts it at login.
		{name: "service only linked", setup: unit("active", "linked"),
			want: []checkWant{{"gateway-service", warn, "does not start at login"}}, fix: &fixWant{command: start, auto: true}},
		{name: "no user bus", setup: service("Failed to connect to bus: No medium found", errors.New("exit status 1")),
			want: []checkWant{{"gateway-service", fail, "cannot read the gateway service: this session reaches no systemd user manager"}}},
		{name: "macOS skips Linux-only checks", setup: func(f *doctorFixture) { f.onBrew() },
			want: []checkWant{{"landlock", pass, "ABI 6 in the Linux VM Docker runs in"}, {"linger", skip, ""},
				{"gateway-service", pass, "nvidia/openshell/openshell"},
				// The Homebrew service's wrapper sources gateway.env too (M8);
				// with no gateway.env (none yet, or a teardown removed it) the
				// check names no file as holding the setting (GAP-0148).
				{"telemetry", pass, "OpenShell usage telemetry is on, OpenShell's default (there is no /"}}},
		// A mismatch on a Mac names that file; the fix writes it and
		// restarts the Homebrew service.
		{name: "macOS telemetry differs from config", setup: func(f *doctorFixture) {
			f.onBrew()
			off := false
			f.doctor.WantTelemetry = &off
		}, want: []checkWant{{"telemetry", warn, "gateway.env, which the Homebrew service would read) but openshell.upstream_telemetry is false"}},
			then: func(t *testing.T, f *doctorFixture, r *openshell.DoctorReport) {
				applyFixes(t, r, openshell.CheckIDTelemetry)
				st, err := f.doctor.Gateway.Read()
				if err != nil || st.TelemetryEnabled() || !f.runner.Called("brew services restart nvidia/openshell/openshell") {
					t.Fatalf("after the fix: telemetry on %v (%v), calls %v", st != nil && st.TelemetryEnabled(), err, f.runner.Calls())
				}
				if data, err := os.ReadFile(st.EnvPath); err != nil || !strings.Contains(string(data), "OPENSHELL_TELEMETRY_ENABLED=false") {
					t.Fatalf("%s = %q, %v", st.EnvPath, data, err)
				}
				// Now the file holds the setting, and the check names it.
				if c := f.run().Get(openshell.CheckIDTelemetry); !strings.Contains(c.Detail, "is off in "+st.EnvPath+", which the Homebrew service reads") {
					t.Fatalf("telemetry after the fix = %q", c.Detail)
				}
			}},
		// No formula and no gateway answering (one that answers is
		// TestDoctorOnReleaseBinaries').
		{name: "macOS without OpenShell", setup: func(f *doctorFixture) {
			f.onBrew()
			f.doctor.Gateway.BrewFormulaInstalled = func() bool { return false }
			f.fake.FailNext(openshelltest.MethodHealth, errors.New("connection refused"))
		}, want: []checkWant{{"gateway-service", fail, "nvidia/openshell/openshell is not installed"}}, fix: &fixWant{command: install}},

		{name: "cli missing", setup: func(f *doctorFixture) { f.found["openshell"] = false }, want: []checkWant{{"openshell-cli", fail, "not on PATH"}},
			then: installNeeded(true)},
		{name: "cli 0.0.x", setup: cliVersion("openshell 0.0.16\n"), want: []checkWant{{"openshell-cli", fail, "predates 0.0.37"}}, then: installNeeded(true)},
		{name: "cli 0.0.x that upgrades in place", setup: cliVersion("openshell 0.0.40\n"),
			want: []checkWant{{"openshell-cli", fail, "upgrade it in place"}}, fix: &fixWant{command: install}, then: installNeeded(true)},
		{name: "cli without a release", setup: cliVersion("openshell dev\n"), want: []checkWant{{"openshell-cli", fail, "--version"}}, then: installNeeded(true)},
		// The install step refuses a newer CLI: it does not downgrade.
		{name: "cli newer than supported", setup: cliVersion("openshell 0.2.0\n"), want: []checkWant{{"openshell-cli", fail, "not supported"}},
			fix:  &fixWant{command: install, manual: true, text: "DefenseClaw's install step does not downgrade OpenShell: remove OpenShell 0.2.0, then install OpenShell " + openshell.InstallerVersion},
			then: installNeeded(false)},
		{name: "cli and gateway differ", setup: func(f *doctorFixture) { f.atRelease(openshell.SupportedMin); f.fake.SetHealth(true, "0.1.7") },
			want: []checkWant{{"gateway-version", warn, "gateway 0.1.7 but CLI " + openshell.SupportedMin}}},
		// A CLI that runs sandboxes, and an older gateway that still
		// answers (the upgrade replaced the binaries, the gateway kept
		// running): the skew does not hide that the gateway runs no
		// sandbox, and the fix restarts it on the CLI's release.
		{name: "cli runs sandboxes, older gateway answers", setup: func(f *doctorFixture) { f.atRelease(openshell.InstallerVersion); f.fake.SetHealth(true, "0.1.3") },
			want: []checkWant{{"gateway-version", fail, "OpenShell 0.1.3 runs no DefenseClaw sandbox"}},
			then: func(t *testing.T, _ *doctorFixture, r *openshell.DoctorReport) {
				c := r.Get(openshell.CheckIDGatewayVersion)
				if !strings.HasSuffix(c.Detail, "; the CLI installed here is OpenShell "+openshell.InstallerVersion) || c.Fix == nil || !c.Fix.RestartsGateway ||
					!strings.Contains(c.Fix.Summary, "restart the openshell-gateway user service so it runs the gateway installed with the CLI") ||
					r.OK() || r.OpenShellUpgradeNeeded() || r.OpenShellUpgradeAvailable() {
					t.Fatalf("gateway-version = %+v (fix %+v), upgrade needed %v", c, c.Fix, r.OpenShellUpgradeNeeded())
				}
			}},
		// Neither runs sandboxes, and they differ: the upgrade replaces
		// both, and setup offers it before it stops on this check.
		{name: "cli and older gateway differ, neither runs sandboxes", setup: func(f *doctorFixture) { f.fake.SetHealth(true, "0.1.2") },
			want: []checkWant{{"gateway-version", fail, "OpenShell 0.1.2 runs no DefenseClaw sandbox"}},
			then: func(t *testing.T, _ *doctorFixture, r *openshell.DoctorReport) {
				c := r.Get(openshell.CheckIDGatewayVersion)
				if !strings.HasSuffix(c.Detail, "; the CLI installed here is OpenShell 0.1.1") || c.Fix == nil || c.Fix.RestartsGateway ||
					c.Fix.Command != "defenseclaw sandbox setup --install-openshell" || !r.OpenShellUpgradeNeeded() || !r.OpenShellUpgradeAvailable() {
					t.Fatalf("gateway-version = %+v (fix %+v), upgrade needed %v", c, c.Fix, r.OpenShellUpgradeNeeded())
				}
			}},
		// A prerelease of SupportedMin, CLI and gateway: the upgrade.
		{name: "a prerelease of the release sandboxes need", setup: func(f *doctorFixture) { f.atRelease("0.1.6-pre.1") },
			want: []checkWant{{"openshell-cli", warn, "0.1.6-pre.1 at /usr/bin/openshell"}, {"gateway-version", fail, "OpenShell 0.1.6-pre.1 runs no DefenseClaw sandbox"}},
			then: func(t *testing.T, _ *doctorFixture, r *openshell.DoctorReport) {
				if !r.OpenShellUpgradeNeeded() || !r.OpenShellUpgradeAvailable() {
					t.Fatalf("upgrade needed %v, available %v", r.OpenShellUpgradeNeeded(), r.OpenShellUpgradeAvailable())
				}
			}},
		{name: "gateway outside the window", setup: func(f *doctorFixture) { f.fake.SetHealth(true, "0.2.0") },
			want: []checkWant{{"gateway-version", fail, "not supported"}}},
		{name: "gateway unhealthy", setup: func(f *doctorFixture) { f.fake.SetHealth(false, "0.1.1") },
			want: []checkWant{{"gateway-version", fail, "unhealthy"}, {"gateway-driver", skip, ""}, {"global-policy", skip, ""}}},
		{name: "gateway unreachable", setup: health(errors.New("connection refused")),
			want: []checkWant{{"gateway-version", fail, "the gateway is not running: nothing listens on"}}},
		// A running gateway that does not answer is restarted, since
		// starting it again does nothing; a stopped one is started.
		{name: "gateway running but hung", setup: health(&types.StatusError{Code: types.ErrorDeadlineExceeded, Message: "context deadline exceeded"}),
			want: []checkWant{{"gateway-version", fail, "not answering"}}, fix: &fixWant{command: restart, auto: true},
			then: func(t *testing.T, f *doctorFixture, r *openshell.DoctorReport) {
				applyFixes(t, r, openshell.CheckIDGatewayVersion)
				if !f.runner.Called(restart) || f.runner.Called("systemctl --user enable") || f.verified != 1 {
					t.Fatalf("fix did not restart and verify the gateway (verified %d): %v", f.verified, f.runner.Calls())
				}
			}},
		// The supported CLI's install would install nothing.
		{name: "gateway stopped", setup: func(f *doctorFixture) { unit("inactive", "enabled")(f); f.fake.SetHealth(false, "0.1.1") },
			want: []checkWant{{"gateway-version", fail, "unhealthy"}, {"gateway-service", fail, "inactive"}}, fix: &fixWant{command: start, auto: true},
			then: installNeeded(false)},
		// No gateway service to start: the fix is the install, which the
		// doctor does not run (it offered `systemctl --user enable --now`,
		// or on a Mac `brew services start` of a formula that is not
		// installed, which fails).
		{name: "gateway down without its service", setup: func(f *doctorFixture) {
			service("LoadState=not-found\nActiveState=inactive\nSubState=dead\n", nil)(f)
			f.found["openshell"] = false
			health(errors.New("connection refused"))(f)
		}, want: []checkWant{{"gateway-version", fail, "the gateway is not running: nothing listens on"}},
			fix: &fixWant{command: install, manual: true, text: "install OpenShell, whose openshell-gateway service runs the gateway"}},
		// With an OpenShell there, the install finds it and installs
		// nothing (TestDoctorOnLinuxWithoutTheUserUnit).
		{name: "gateway down without its service, OpenShell there", setup: func(f *doctorFixture) {
			service("LoadState=not-found\nActiveState=inactive\nSubState=dead\n", nil)(f)
			health(errors.New("connection refused"))(f)
		}, want: []checkWant{{"gateway-version", fail, "the gateway is not running: nothing listens on"}},
			fix: &fixWant{command: install, manual: true, text: "start that OpenShell's gateway yourself, the way you started it before. " +
				"DefenseClaw starts and restarts the gateway only through the openshell-gateway user service, which NVIDIA's installer sets up, " +
				"and the OpenShell 0.1.1 at /usr/bin/openshell was installed another way"}},
		{name: "macOS gateway down without OpenShell", setup: func(f *doctorFixture) {
			f.onBrew()
			f.doctor.Gateway.BrewFormulaInstalled = func() bool { return false }
			f.found["openshell"] = false
			f.runner.OnFunc("brew services", func(_ context.Context, c openshell.Command) ([]byte, error) {
				f.t.Errorf("ran %v without the formula", c.Args)
				return []byte("Error: Formula `openshell` is not installed."), errors.New("brew: exit status 1")
			})
			health(errors.New("connection refused"))(f)
		}, want: []checkWant{{"gateway-version", fail, "the gateway is not running: nothing listens on"}},
			fix: &fixWant{command: install, manual: true, text: "install OpenShell, whose nvidia/openshell/openshell service runs the gateway"},
			then: func(t *testing.T, _ *doctorFixture, r *openshell.DoctorReport) {
				outcomes, err := r.ApplyFixes(context.Background(), func(c openshell.Check) (bool, error) { return true, nil })
				for _, o := range outcomes {
					if o.ID == openshell.CheckIDGatewayVersion || o.Error != "" {
						t.Fatalf("ApplyFixes = %+v, %v", outcomes, err)
					}
				}
			}},
		// A gateway that refuses DefenseClaw's credentials is registered
		// again instead.
		{name: "credentials refused", setup: health(&types.StatusError{Code: types.ErrorUnauthenticated, Message: "client certificate not trusted"}),
			want: []checkWant{{"gateway-version", fail, "refused DefenseClaw's TLS credentials"}}, fix: &fixWant{command: credsRefused, manual: true}},
		{name: "certificate from an unknown authority", setup: health(&types.StatusError{Code: types.ErrorUnavailable,
			Message: `connection error: desc = "transport: authentication handshake failed: tls: failed to verify certificate: x509: certificate signed by unknown authority"`}),
			want: []checkWant{{"gateway-version", fail, "refused DefenseClaw's TLS credentials"}}, fix: &fixWant{command: credsRefused, manual: true}},
		{name: "wrong compute driver", setup: func(f *doctorFixture) {
			f.fake = openshelltest.New(openshelltest.WithGatewayInfo(types.GatewayInfo{Version: "0.1.1",
				ComputeDrivers: []types.ComputeDriverInfo{{Name: "podman", DriverName: "podman"}}}))
		}, want: []checkWant{{"gateway-driver", fail, `this gateway runs "podman"`}},
			// GAP-1264: doctor --fix switches it to docker.
			fix: &fixWant{text: `switch the gateway to the docker compute driver`, auto: true}},
		{name: "global policy", setup: func(f *doctorFixture) { f.fake.SetGlobalPolicy(&openshell.SandboxPolicy{Version: 1}) },
			want: []checkWant{{"global-policy", warn, "approvals are disabled"}}},

		{name: "no registration", setup: func(f *doctorFixture) {
			if err := os.RemoveAll(filepath.Join(f.dir, "gateways")); err != nil {
				f.t.Fatal(err)
			}
		}, want: []checkWant{{"gateway-registration", fail, "no gateway registration"}, {"mtls-permissions", skip, ""}, {"gateway-version", skip, ""}}},
		{name: "remote gateway", setup: func(f *doctorFixture) {
			writeRegistration(f.t, f.dir, "openshell", map[string]any{"gateway_endpoint": "https://gw.example.com:443", "auth_mode": "mtls", "is_remote": true}, nil)
		}, want: []checkWant{{"gateway-registration", fail, "remote gateways are not supported"}}},
		{name: "readable key is fixed", setup: func(f *doctorFixture) { f.atRelease(openshell.InstallerVersion); mode(key, 0o644)(f) },
			want: []checkWant{{"mtls-permissions", fail, "private key is accessible to other users"}, {"gateway-version", skip, ""}},
			fix:  &fixWant{text: "chmod 600 ", auto: true},
			then: func(t *testing.T, f *doctorFixture, r *openshell.DoctorReport) {
				applyFixes(t, r)
				expectMode(t, key(f), 0o600)
				if again := f.run(); !again.OK() {
					t.Fatalf("still failing after the fix:\n%s", again)
				}
			}},
		{name: "bind mounts already on a plaintext gateway", setup: func(f *doctorFixture) {
			writeRegistration(f.t, f.dir, "openshell", map[string]any{"gateway_endpoint": "http://127.0.0.1:17670", "auth_mode": "none"}, nil)
		}, want: []checkWant{{"bind-mounts", fail, "any local user can mount host paths"}}},
		{name: "stock registration files inside private directories", setup: func(f *doctorFixture) {
			writeFile(f.t, filepath.Join(f.dir, "active_gateway"), "openshell\n", 0o664)
		}, want: []checkWant{{"gateway-registration", pass, "openshell at"}}},
		{name: "group-writable registration is fixed", setup: func(f *doctorFixture) {
			chmod(f.t, metadata(f), 0o664)
			for _, d := range []string{f.dir, filepath.Join(f.dir, "gateways"), f.regDir} {
				chmod(f.t, d, 0o750)
			}
		}, want: []checkWant{{"gateway-registration", warn, "metadata.json is group-writable"}, {"mtls-permissions", pass, "owner-only"}},
			fix: &fixWant{text: "chmod go-w ", auto: true},
			then: func(t *testing.T, f *doctorFixture, r *openshell.DoctorReport) {
				applyFixes(t, r, openshell.CheckIDRegistration)
				expectMode(t, metadata(f), 0o644)
				// The first run closed the fake gateway client; only the
				// registration matters here.
				if again := f.run(); again.Get(openshell.CheckIDRegistration).Status != pass {
					t.Fatalf("still warning after the fix:\n%s", again)
				}
			}},
		{name: "world-writable registration is fixed", setup: func(f *doctorFixture) {
			f.atRelease(openshell.InstallerVersion)
			mode(func(f *doctorFixture) string { return f.regDir }, 0o777)(f)
		},
			want: []checkWant{{"gateway-registration", fail, "is writable by every user"}, {"mtls-permissions", skip, ""}, {"gateway-version", skip, ""}, {"bind-mounts", pass, ""}},
			fix:  &fixWant{auto: true},
			then: func(t *testing.T, f *doctorFixture, r *openshell.DoctorReport) {
				applyFixes(t, r)
				expectMode(t, f.regDir, 0o755)
				if again := f.run(); !again.OK() {
					t.Fatalf("still failing after the fix:\n%s", again)
				}
			}},
		{name: "group-writable certificates are fixed", setup: mode(func(f *doctorFixture) string { return filepath.Join(f.regDir, "mtls", "ca.crt") }, 0o664),
			want: []checkWant{{"mtls-permissions", warn, "group-writable"}},
			then: func(t *testing.T, f *doctorFixture, r *openshell.DoctorReport) {
				applyFixes(t, r, openshell.CheckIDMTLS)
				expectMode(t, filepath.Join(f.regDir, "mtls", "ca.crt"), 0o644)
			}},

		{name: "bind mounts disabled are fixable", setup: noMounts(nil),
			want: []checkWant{{"bind-mounts", fail, "no Claude Code or Codex sandbox can start"}}, fix: &fixWant{auto: true},
			then: func(t *testing.T, f *doctorFixture, r *openshell.DoctorReport) {
				applyFixes(t, r, openshell.CheckIDBindMounts)
				if st, _ := f.doctor.Gateway.Read(); !st.BindMounts.Enabled() || !f.runner.Called(restart) {
					t.Fatalf("fix did not enable mounts and restart: %+v", st.BindMounts)
				}
			}},
		{name: "copy-only mode", setup: noMounts(func(f *doctorFixture) { f.doctor.BindMountsOptional = true }),
			want: []checkWant{{"bind-mounts", warn, "disabled"}}},
		{name: "restart pending", setup: func(f *doctorFixture) { f.writeTOML(enabledTOML, f.started.Add(time.Minute)) },
			want: []checkWant{{"bind-mounts", warn, "has not been restarted"}}, fix: &fixWant{command: restart, auto: true}},
		{name: "telemetry differs from config", setup: func(f *doctorFixture) { off := false; f.doctor.WantTelemetry = &off },
			want: []checkWant{{"telemetry", warn, "gateway.env) but openshell.upstream_telemetry is false"}},
			then: func(t *testing.T, f *doctorFixture, r *openshell.DoctorReport) {
				applyFixes(t, r, openshell.CheckIDTelemetry)
				if st, _ := f.doctor.Gateway.Read(); st.TelemetryEnabled() {
					t.Fatal("telemetry still on after the fix")
				}
			}},
		// Doctor, and its bind-mount fix, follow a config directory a
		// dotfile manager links elsewhere, with active_gateway choosing
		// between two registrations.
		{name: "symlinked config directory", setup: noMounts(func(f *doctorFixture) {
			f.addRegistration("dev", nil)
			writeFile(f.t, filepath.Join(f.dir, "active_gateway"), "dev\n", 0o644)
			link := filepath.Join(f.t.TempDir(), "openshell")
			if err := os.Symlink(f.dir, link); err != nil {
				f.t.Fatal(err)
			}
			f.doctor.Discover.ConfigDir, f.doctor.Gateway.Dir = link, link
		}), want: []checkWant{{"bind-mounts", fail, "no Claude Code or Codex sandbox can start"}},
			then: func(t *testing.T, f *doctorFixture, r *openshell.DoctorReport) {
				if r.Registration == nil || r.Registration.Name != "dev" {
					t.Fatalf("registration = %+v", r.Registration)
				}
				applyFixes(t, r, openshell.CheckIDBindMounts)
				if st, err := f.doctor.Gateway.Read(); err != nil || !st.BindMounts.Enabled() {
					t.Fatalf("state = %+v, %v", st, err)
				}
			}},

		// Bind mounts are judged by the gateway the service runs, not only
		// by the CLI's registration files.
		{name: "enabled: TLS disabled in gateway.env", setup: gatewayEnv("OPENSHELL_DISABLE_TLS=true\n"),
			want: []checkWant{{"bind-mounts", fail, exposed}}, fix: &fixWant{manual: true}},
		{name: "enabled: mTLS auth off", setup: gatewayEnv("OPENSHELL_ENABLE_MTLS_AUTH=false\nOPENSHELL_BIND_ADDRESS=0.0.0.0\n"),
			want: []checkWant{{"bind-mounts", fail, exposed}}, fix: &fixWant{manual: true}},
		{name: "enabled: probe gets in without a certificate", setup: probe(noCertNeeded),
			want: []checkWant{{"bind-mounts", fail, exposed}}, fix: &fixWant{manual: true}},
		{name: "disabled: TLS disabled in gateway.env", setup: noMounts(gatewayEnv("OPENSHELL_DISABLE_TLS=true\n")),
			want: []checkWant{{"bind-mounts", fail, "disabled"}}, fix: &fixWant{manual: true, text: "reachable by you alone"}},
		{name: "disabled: mTLS auth off", setup: noMounts(gatewayEnv("OPENSHELL_ENABLE_MTLS_AUTH=false\n")),
			want: []checkWant{{"bind-mounts", fail, "disabled"}}, fix: &fixWant{manual: true, text: "reachable by you alone"}},
		{name: "disabled: probe gets in without a certificate", setup: noMounts(probe(noCertNeeded)),
			want: []checkWant{{"bind-mounts", fail, "disabled"}}, fix: &fixWant{manual: true, text: "reachable by you alone"}},
		{name: "registration reaches another gateway", setup: func(f *doctorFixture) {
			f.addRegistration("dev", map[string]any{"gateway_endpoint": "https://127.0.0.1:18080", "auth_mode": "mtls"})
			writeFile(f.t, filepath.Join(f.dir, "active_gateway"), "dev\n", 0o600)
		}, want: []checkWant{{"bind-mounts", fail, "reaches https://127.0.0.1:18080, but the openshell-gateway service listens on port 17670"}}},
		{name: "service reads another configuration", setup: func(f *doctorFixture) { f.runner.On("systemctl --user show-environment", "HOME=/home/dev\n", nil) },
			want: []checkWant{{"bind-mounts", fail, "home/dev/.config/openshell/gateway.toml, not"}, {"telemetry", warn, "does not match"}}},
		{name: "probe inconclusive", setup: probe(errors.New("could not confirm that the gateway requires a client certificate: i/o timeout")),
			want: []checkWant{{"bind-mounts", warn, "could not confirm"}}},
		{name: "gateway not answering is not probed", setup: health(errors.New("connection refused")),
			want: []checkWant{{"bind-mounts", pass, "enabled"}},
			then: func(t *testing.T, f *doctorFixture, _ *openshell.DoctorReport) {
				if f.probes != 0 {
					t.Fatalf("probed a gateway that is not answering %d times", f.probes)
				}
			}},

		{name: "ports", setup: func(f *doctorFixture) {
			f.busy["127.0.0.1:18971"], f.busy["127.0.0.1:18972"] = true, true
			f.doctor.Ports = []openshell.PortRequirement{{Name: "ingress", Port: 18971}, {Name: "egress", Port: 18972, ServedByDaemon: true},
				{Name: "extra", Port: 17670}, {Name: "bad", Port: 0}}
		}, want: []checkWant{{"port-ingress", fail, "in use by another process"}, {"port-egress", pass, "served by the DefenseClaw daemon"},
			{"port-extra", fail, "OpenShell gateway's port"}, {"port-bad", fail, "invalid port"}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newDoctorFixture(t)
			tc.setup(f)
			r := f.run()
			var first *openshell.Check
			for i, w := range tc.want {
				if c := expectCheck(t, r, w.id, w.status, w.detail); i == 0 {
					first = c
				}
			}
			if w := tc.fix; w != nil {
				c := first.Fix
				if c == nil || (w.command != "" && c.Command != w.command) || !strings.Contains(c.Summary+" "+c.Command, w.text) ||
					(w.auto && (!c.Automatic || c.Apply == nil)) || (w.manual && (c.Automatic || c.Apply != nil)) || (w.sudo && !c.Sudo) {
					t.Fatalf("%s fix = %+v, want %+v", first.ID, c, *w)
				}
			}
			if tc.then != nil {
				tc.then(t, f, r)
			}
		})
	}
}

// TestDoctorOnLinuxWithoutTheUserUnit: on Linux with OpenShell 0.1.1 from
// the release binaries in ~/.local/bin, a registered gateway that was
// stopped and no openshell-gateway user unit, the doctor's Gateway fix was
// "install OpenShell, whose openshell-gateway service runs the gateway:
// defenseclaw sandbox setup --install-openshell". That command found the
// supported CLI and installed nothing ("✓ OpenShell 0.1.1 is already
// installed"), then stopped on the same fix. The Gateway and Gateway
// service checks name that OpenShell and the way on: start its gateway
// yourself (setup uses a gateway run by hand), or remove it, then the
// install. `--fix` runs nothing. A gateway started by hand only warns, as
// on a Mac (RT U1: the Mac's doctor said ready while setup refused it). An
// OpenShell the install would upgrade, and a host with the unit, keep
// their fixes.
func TestDoctorOnLinuxWithoutTheUserUnit(t *testing.T) {
	const (
		notFound = "LoadState=not-found\nActiveState=inactive\nSubState=dead\n"
		install  = "defenseclaw sandbox setup --install-openshell"
	)
	release := func(t *testing.T, version string) (*doctorFixture, string) {
		f := newDoctorFixture(t)
		cli := filepath.Join(f.home, ".local", "bin", "openshell")
		f.doctor.LookPath = func(name string) (string, error) {
			switch {
			case name == "openshell":
				return cli, nil
			case f.found[name]:
				return "/usr/bin/" + name, nil
			}
			return "", errors.New("not found")
		}
		f.runner.On(cli+" --version", "openshell "+version+"\n", nil)
		f.runner.On("systemctl --user show openshell-gateway", notFound, nil)
		f.runner.OnFunc("systemctl --user enable", func(_ context.Context, c openshell.Command) ([]byte, error) {
			t.Errorf("ran systemctl %v without the unit", c.Args)
			return []byte("Failed to enable unit: Unit file openshell-gateway.service does not exist."), errors.New("exit status 1")
		})
		f.runner.OnFunc("systemctl --user restart", func(_ context.Context, c openshell.Command) ([]byte, error) {
			t.Errorf("ran systemctl %v without the unit", c.Args)
			return []byte("Failed to restart openshell-gateway.service: Unit openshell-gateway.service not found."), errors.New("exit status 5")
		})
		return f, cli
	}
	outside := func(first, cli string) string {
		return first + ". DefenseClaw starts and restarts the gateway only through the openshell-gateway user service, which NVIDIA's installer sets up, " +
			"and the OpenShell 0.1.1 at " + cli + " was installed another way. For a gateway DefenseClaw starts and restarts, stop that one and remove that OpenShell " +
			"(DefenseClaw's install step would find it and install nothing), then install OpenShell with NVIDIA's installer"
	}
	const (
		start   = "start that OpenShell's gateway yourself, the way you started it before"
		restart = "after a gateway change, restart this gateway yourself, the way you started it"
	)
	wantFix := func(t *testing.T, c *openshell.Check, summary string) {
		t.Helper()
		if c.Fix == nil || c.Fix.Summary != summary || c.Fix.Command != install || c.Fix.Automatic || c.Fix.Apply != nil {
			t.Fatalf("%s fix = %+v\nwant summary %q", c.ID, c.Fix, summary)
		}
	}

	t.Run("gateway down", func(t *testing.T) {
		f, cli := release(t, "0.1.1")
		f.fake.FailNext(openshelltest.MethodHealth, errors.New("connection refused"))
		r := f.run()
		// Its upgrade is the user's: the install step does not replace it.
		c := expectCheck(t, r, openshell.CheckIDCLI, openshell.StatusWarn, "0.1.1 at "+cli)
		if c.Fix == nil || c.Fix.Command != "" || !strings.HasPrefix(c.Fix.Summary, "upgrade OpenShell to "+openshell.InstallerVersion+" the way you installed it") ||
			r.OpenShellUpgradeAvailable() {
			t.Fatalf("openshell-cli fix = %+v, upgrade available %v", c.Fix, r.OpenShellUpgradeAvailable())
		}
		wantFix(t, expectCheck(t, r, openshell.CheckIDGatewayService, openshell.StatusFail, "openshell-gateway is not installed"), outside(start, cli))
		wantFix(t, expectCheck(t, r, openshell.CheckIDGatewayVersion, openshell.StatusFail, "the gateway is not running"), outside(start, cli))
		outcomes, err := r.ApplyFixes(context.Background(), func(openshell.Check) (bool, error) { return true, nil })
		for _, o := range outcomes {
			if o.ID == openshell.CheckIDGatewayService || o.ID == openshell.CheckIDGatewayVersion || o.Error != "" {
				t.Fatalf("ApplyFixes = %+v, %v", outcomes, err)
			}
		}
	})
	// A gateway started by hand answers: sandboxes run on it and setup uses
	// it, so the Gateway service check warns, as on a Mac. The gateway
	// changes are the user's to restart the gateway on: bind mounts are
	// probed against the gateway that answers and named for setup to write.
	t.Run("gateway run by hand", func(t *testing.T) {
		f, cli := release(t, "0.1.1")
		f.writeTOML(disabledTOML, f.started.Add(-time.Minute))
		r := f.run()
		expectCheck(t, r, openshell.CheckIDGatewayVersion, openshell.StatusFail, "OpenShell 0.1.1 runs no DefenseClaw sandbox")
		wantFix(t, expectCheck(t, r, openshell.CheckIDGatewayService, openshell.StatusWarn,
			"openshell-gateway is not installed; the gateway that answers runs another way, so DefenseClaw cannot start or restart it"), outside(restart, cli))
		c := expectCheck(t, r, openshell.CheckIDBindMounts, openshell.StatusFail, "disabled in ")
		if c.Fix == nil || c.Fix.Automatic || c.Fix.RestartsGateway || !strings.HasPrefix(c.Fix.Summary, "let sandboxes mount the project folder: `defenseclaw sandbox setup` enables bind mounts in ") ||
			!strings.HasSuffix(c.Fix.Summary, ", then restart the gateway the way you started it; DefenseClaw restarts it only through the openshell-gateway service, which is not installed") {
			t.Fatalf("bind-mounts fix = %+v", c.Fix)
		}
		if f.probes == 0 {
			t.Fatal("bind mounts were not probed against the gateway that answers")
		}
	})
	// Setup writes a change for a gateway run by hand, without a restart
	// or a pending-restart mark (GatewayConfigurator.Write): the doctor
	// said "✓ Project bind mounts: enabled for the docker driver" and
	// "OpenShell usage telemetry is off" before any restart, as systemd
	// reports no start without the unit (fu2 review 1). The start of the
	// openshell-gateway that pgrep finds says whether the gateway loaded
	// the files; without one, the doctor cannot tell.
	t.Run("change written for a gateway run by hand", func(t *testing.T) {
		const pgrep = "pgrep -u 1000 -f ^([^ ]*/)?openshell-gateway( |$)"
		for _, tc := range []struct {
			name string
			// written is how long ago setup wrote the files; the gateway
			// started an hour ago.
			written time.Duration
			noPID   bool
			status  openshell.CheckStatus
			mounts  string
			tele    string
		}{
			{name: "written after the start", written: time.Minute, status: openshell.StatusWarn,
				mounts: "gateway.toml, but the gateway has not been restarted since it changed",
				tele:   "/gateway.env, but the gateway has not been restarted since it changed"},
			{name: "restarted since", written: 2 * time.Hour, status: openshell.StatusPass,
				mounts: "enabled for the docker driver", tele: "OpenShell usage telemetry is off"},
			{name: "no gateway process found", written: 2 * time.Hour, noPID: true, status: openshell.StatusWarn,
				mounts: "gateway.toml, but DefenseClaw cannot tell whether the gateway was restarted on it: it found no start time for that gateway, which runs another way",
				tele:   "/gateway.env, but DefenseClaw cannot tell whether the gateway was restarted on it"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				f, _ := release(t, "0.1.1")
				off := false
				f.doctor.WantTelemetry = &off
				at := time.Now().Add(-tc.written)
				f.writeTOML(enabledTOML, at)
				env := filepath.Join(f.dir, "gateway.env")
				writeFile(t, env, "OPENSHELL_TELEMETRY_ENABLED=false\n", 0o600)
				if err := os.Chtimes(env, at, at); err != nil {
					t.Fatal(err)
				}
				if tc.noPID {
					f.runner.On(pgrep, "", errors.New("exit status 1"))
				} else {
					f.runner.On(pgrep, "4242\n4250\n", nil)
					f.runner.On("ps -o etime= -p 4242", "    01:00:00\n", nil)
				}
				r := f.run()
				c := expectCheck(t, r, openshell.CheckIDBindMounts, tc.status, tc.mounts)
				tele := expectCheck(t, r, openshell.CheckIDTelemetry, tc.status, tc.tele)
				if tc.status != openshell.StatusPass && !strings.HasPrefix(tele.Detail, "OpenShell usage telemetry is off in ") {
					t.Fatalf("telemetry detail %q", tele.Detail)
				}
				if !f.runner.Called(pgrep) {
					t.Fatalf("pgrep not asked: %v", f.runner.Calls())
				}
				if tc.status == openshell.StatusPass {
					if c.Fix != nil || tele.Fix != nil {
						t.Fatalf("fixes %+v, %+v", c.Fix, tele.Fix)
					}
					return
				}
				for _, fix := range []*openshell.Fix{c.Fix, tele.Fix} {
					if fix == nil || fix.Automatic || fix.RestartsGateway || !strings.HasPrefix(fix.Summary, "restart the gateway the way you started it, ") {
						t.Fatalf("fix = %+v", fix)
					}
				}
				if f.runner.Called("systemctl --user restart") {
					t.Fatal("restarted through the unit that is not there")
				}
			})
		}
	})
	// A private gateway run by hand on another port than the default
	// (OPENSHELL_SERVER_PORT=8080) failed "…but the openshell-gateway
	// service listens on port 17670": without the unit its environment is
	// unknown, and the probe of the gateway the registration reaches
	// decides (fu2 review 3).
	t.Run("gateway run by hand on another port", func(t *testing.T) {
		f, _ := release(t, "0.1.1")
		f.addRegistration("openshell", map[string]any{"name": "openshell", "gateway_endpoint": "https://127.0.0.1:8080", "auth_mode": "mtls"})
		f.runner.On("pgrep -u 1000 -f", "4242\n", nil)
		f.runner.On("ps -o etime= -p 4242", "01:00:00\n", nil)
		r := f.run()
		expectCheck(t, r, openshell.CheckIDRegistration, openshell.StatusPass, "https://127.0.0.1:8080")
		expectCheck(t, r, openshell.CheckIDBindMounts, openshell.StatusPass, "enabled for the docker driver")
		if f.probes == 0 {
			t.Fatal("the gateway was not probed")
		}
	})
	// NVIDIA's installer runs for a CLI it upgrades, and sets the unit up.
	t.Run("OpenShell the install upgrades", func(t *testing.T) {
		f, _ := release(t, "0.0.40")
		f.fake.FailNext(openshelltest.MethodHealth, errors.New("connection refused"))
		r := f.run()
		wantFix(t, expectCheck(t, r, openshell.CheckIDGatewayService, openshell.StatusFail, "openshell-gateway is not installed"), "install OpenShell")
		wantFix(t, expectCheck(t, r, openshell.CheckIDGatewayVersion, openshell.StatusFail, "the gateway is not running"),
			"install OpenShell, whose openshell-gateway service runs the gateway")
	})
	// With the unit, a stopped gateway is started through it, as before.
	t.Run("unit loaded", func(t *testing.T) {
		f, _ := release(t, "0.1.1")
		f.runner.On("systemctl --user show openshell-gateway", f.unit("inactive", "enabled"), nil)
		f.runner.On("systemctl --user enable --now openshell-gateway", "", nil)
		f.fake.SetHealth(false, "0.1.1")
		r := f.run()
		c := expectCheck(t, r, openshell.CheckIDGatewayVersion, openshell.StatusFail, "unhealthy")
		if c.Fix == nil || c.Fix.Summary != "start the gateway" || c.Fix.Command != "systemctl --user enable --now openshell-gateway" || c.Fix.Apply == nil {
			t.Fatalf("gateway fix = %+v", c.Fix)
		}
		if c := r.Get(openshell.CheckIDGatewayService); c.Fix == nil || c.Fix.Summary != "start the gateway and enable it at login" {
			t.Fatalf("gateway service fix = %+v", c.Fix)
		}
	})
	// The gateway answers with another release than the supported CLI:
	// that is TestDoctorOnAGatewayOfAnotherRelease, and without the unit
	// the way on is this OpenShell's too.
	t.Run("gateway of another release", func(t *testing.T) {
		f, cli := release(t, "0.1.1")
		f.fake.SetHealth(true, "0.0.40")
		r := f.run()
		wantFix(t, expectCheck(t, r, openshell.CheckIDGatewayVersion, openshell.StatusFail, "older than 0.1.6"), outside("the gateway that answers runs OpenShell 0.0.40, not the OpenShell 0.1.1 installed here, so installing OpenShell would change nothing: "+
			"stop that gateway, then start the OpenShell 0.1.1 one yourself", cli))
	})
}

// keepOpen keeps the shared fake gateway open when the doctor closes its
// client.
type keepOpen struct{ openshell.Client }

func (keepOpen) Close() error { return nil }

// TestDoctorOnAGatewayOfAnotherRelease: with the supported OpenShell 0.1.1
// CLI and a gateway answering with 0.0.40 (or 0.1.2), the Gateway fix was
// "install OpenShell 0.1.1" (or "reinstall OpenShell so the CLI and
// gateway match") with `defenseclaw sandbox setup --install-openshell`,
// which finds the supported CLI and installs nothing: every run of setup
// and the doctor ended on the same fix. The gateway that answers is not
// the one that CLI's install runs: the fix says which release answers and
// restarts the gateway service, automatically only where the service
// runs the gateway, and checks the restarted one runs the CLI's release.
// When it does not, the service runs another OpenShell's gateway: the fix
// says so, once, and the doctor does not restart it again for the same
// releases (it did on every `--fix`, stopping every sandbox, and a restart
// back on 0.0.40 failed the wait, pointing at the install again). A CLI
// the install upgrades keeps the install.
func TestDoctorOnAGatewayOfAnotherRelease(t *testing.T) {
	const (
		install = "defenseclaw sandbox setup --install-openshell"
		restart = "systemctl --user restart openshell-gateway"
		unit    = "the gateway that answers runs OpenShell 0.0.40, not the OpenShell 0.1.1 installed here, so installing OpenShell would change nothing: " +
			"restart the openshell-gateway user service so it runs the gateway installed with the CLI"
	)
	// restartTo has the restart bring up a gateway of version, and counts
	// the restarts. The fake gateway stays open for the fix, after the
	// doctor closed its client. The restart waits for the gateway as
	// WaitForGateway does: it fails at once on an unsupported release.
	restartTo := func(f *doctorFixture, command, version string) *int {
		restarts := 0
		f.doctor.Dial = func(*openshell.Registration) (openshell.Client, error) {
			return keepOpen{f.fake.Client(openshell.ClientOptions{})}, nil
		}
		f.runner.OnFunc(command, func(context.Context, openshell.Command) ([]byte, error) {
			restarts++
			f.fake.SetHealth(true, version)
			return nil, nil
		})
		f.doctor.Gateway.VerifyGateway = func(ctx context.Context) error {
			f.verified++
			h, err := f.fake.Client(openshell.ClientOptions{}).Health(ctx)
			switch {
			case err != nil:
				return err
			case !h.Healthy:
				return errors.New("gateway reports unhealthy")
			}
			return h.CheckVersion()
		}
		return &restarts
	}
	fixIs := func(t *testing.T, c *openshell.Check, summary, command string, auto bool) {
		t.Helper()
		if c.Fix == nil || c.Fix.Summary != summary || c.Fix.Command != command || c.Fix.Automatic != auto || (c.Fix.Apply != nil) != auto ||
			c.Fix.RestartsGateway != auto {
			t.Fatalf("%s fix = %+v\nwant summary %q, command %q, automatic %v", c.ID, c.Fix, summary, command, auto)
		}
	}
	// gatewayFix applies the Gateway fix alone, as `doctor --fix --yes`
	// would, and returns its outcome (nil: none was offered).
	gatewayFix := func(t *testing.T, r *openshell.DoctorReport) *openshell.FixOutcome {
		t.Helper()
		outcomes, err := r.ApplyFixes(context.Background(), func(c openshell.Check) (bool, error) { return c.ID == openshell.CheckIDGatewayVersion, nil })
		if err != nil || len(outcomes) > 1 {
			t.Fatalf("ApplyFixes = %+v, %v", outcomes, err)
		}
		if len(outcomes) == 0 {
			return nil
		}
		return &outcomes[0]
	}

	t.Run("older gateway, unit running", func(t *testing.T) {
		f := newDoctorFixture(t)
		f.fake.SetHealth(true, "0.0.40")
		restarts := restartTo(f, restart, "0.1.1")
		r := f.run()
		c := expectCheck(t, r, openshell.CheckIDGatewayVersion, openshell.StatusFail, "OpenShell 0.0.40 is older than 0.1.6")
		fixIs(t, c, unit, restart, true)
		applyFixes(t, r, openshell.CheckIDGatewayVersion)
		if *restarts != 1 {
			t.Fatalf("the fix restarted the unit %d times: %v", *restarts, f.runner.Calls())
		}
		expectCheck(t, f.run(), openshell.CheckIDGatewayVersion, openshell.StatusFail, "OpenShell 0.1.1 runs no DefenseClaw sandbox")
	})
	// The unit's own gateway is of another release than the CLI: the
	// restart brings it back, and the fix says what to do, once.
	for _, tc := range []struct {
		name, gateway string
		status        openshell.CheckStatus
		detail        string
	}{
		// Restart's wait fails at once on it.
		{"the unit runs an older OpenShell", "0.0.40", openshell.StatusFail, "OpenShell 0.0.40 is older than 0.1.6"},
		// Supported: the restart succeeds, and stopped every sandbox on
		// each --fix --yes.
		{"the unit runs a newer OpenShell", "0.1.7", openshell.StatusWarn, "gateway 0.1.7 but CLI " + openshell.SupportedMin},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The CLI runs sandboxes (openshell.SupportedMin): the gateway's
			// release is the one to bring back to it.
			unit := strings.Replace(unit, "the OpenShell 0.1.1 installed", "the OpenShell "+openshell.SupportedMin+" installed", 1)
			other := "the openshell-gateway user service runs another OpenShell's gateway: restarted, it still answers with OpenShell " + tc.gateway +
				", not the OpenShell " + openshell.SupportedMin + " of the CLI at /usr/bin/openshell. Stop that gateway (`systemctl --user stop openshell-gateway`) " +
				"and remove that other OpenShell, then install OpenShell " + openshell.InstallerVersion
			f := newDoctorFixture(t)
			f.atRelease(openshell.SupportedMin)
			f.fake.SetHealth(true, tc.gateway)
			restarts := restartTo(f, restart, tc.gateway)
			r := f.run()
			c := expectCheck(t, r, openshell.CheckIDGatewayVersion, tc.status, tc.detail)
			fixIs(t, c, strings.Replace(unit, "0.0.40", tc.gateway, 1), restart, true)
			if o := gatewayFix(t, r); o == nil || o.Applied || o.Error != other+" with `"+install+"`" {
				t.Fatalf("Gateway fix = %+v", o)
			}
			// The next doctor names the way on and restarts nothing.
			for range 2 {
				r = f.run()
				c = expectCheck(t, r, openshell.CheckIDGatewayVersion, tc.status, tc.detail)
				fixIs(t, c, other, install, false)
				if o := gatewayFix(t, r); o != nil {
					t.Fatalf("the doctor offered the restart again: %+v", o)
				}
			}
			if *restarts != 1 {
				t.Fatalf("the unit was restarted %d times", *restarts)
			}
			// Another release is another mismatch, whose restart the doctor
			// offers again: one that runs no sandbox fails the check, with
			// the same restart (the skew does not hide it).
			f.fake.SetHealth(true, "0.1.3")
			c = expectCheck(t, f.run(), openshell.CheckIDGatewayVersion, openshell.StatusFail,
				"OpenShell 0.1.3 runs no DefenseClaw sandbox: OpenShell 0.1.6 or later is required")
			fixIs(t, c, strings.Replace(unit, "0.0.40", "0.1.3", 1), restart, true)
			// Once the gateway stopped (the fix's first step), the record
			// ends: the same mismatch back gets its one restart again,
			// instead of a way on the user already took.
			f.fake.SetHealth(true, tc.gateway)
			fixIs(t, expectCheck(t, f.run(), openshell.CheckIDGatewayVersion, tc.status, tc.detail), other, install, false)
			f.fake.SetHealth(false, tc.gateway)
			f.run()
			f.fake.SetHealth(true, tc.gateway)
			fixIs(t, expectCheck(t, f.run(), openshell.CheckIDGatewayVersion, tc.status, tc.detail), strings.Replace(unit, "0.0.40", tc.gateway, 1), restart, true)
		})
	}
	t.Run("Homebrew's service runs another OpenShell", func(t *testing.T) {
		f := newDoctorFixture(t)
		f.onBrew()
		f.fake.SetHealth(true, "0.0.40")
		restartTo(f, "brew services restart nvidia/openshell/openshell", "0.0.40")
		if o := gatewayFix(t, f.run()); o == nil || !strings.HasPrefix(o.Error,
			"Homebrew's nvidia/openshell/openshell service runs another OpenShell's gateway: restarted, it still answers with OpenShell 0.0.40") {
			t.Fatalf("Gateway fix = %+v", o)
		}
		c := expectCheck(t, f.run(), openshell.CheckIDGatewayVersion, openshell.StatusFail, "older than 0.1.6")
		if c.Fix == nil || c.Fix.Apply != nil || !strings.HasPrefix(c.Fix.Summary, "Homebrew's nvidia/openshell/openshell service runs another OpenShell's gateway") {
			t.Fatalf("gateway fix = %+v", c.Fix)
		}
	})
	t.Run("newer gateway, unit running", func(t *testing.T) {
		f := newDoctorFixture(t)
		f.atRelease(openshell.SupportedMin)
		f.fake.SetHealth(true, "0.1.7")
		r := f.run()
		c := expectCheck(t, r, openshell.CheckIDGatewayVersion, openshell.StatusWarn, "gateway 0.1.7 but CLI "+openshell.SupportedMin)
		fixIs(t, c, strings.Replace(strings.Replace(unit, "0.0.40", "0.1.7", 1), "the OpenShell 0.1.1 installed", "the OpenShell "+openshell.SupportedMin+" installed", 1), restart, true)
	})
	// The finding of the 1.0.4 review: a supported CLI, the 0.1.3 gateway still
	// running. The doctor fails, restarts the unit on the CLI's release,
	// and the check passes after.
	t.Run("older gateway that runs no sandbox, CLI that does", func(t *testing.T) {
		f := newDoctorFixture(t)
		f.atRelease(openshell.SupportedMin)
		f.fake.SetHealth(true, "0.1.3")
		restarts := restartTo(f, restart, openshell.SupportedMin)
		r := f.run()
		c := expectCheck(t, r, openshell.CheckIDGatewayVersion, openshell.StatusFail, "OpenShell 0.1.3 runs no DefenseClaw sandbox")
		fixIs(t, c, strings.Replace(strings.Replace(unit, "0.0.40", "0.1.3", 1), "the OpenShell 0.1.1 installed", "the OpenShell "+openshell.SupportedMin+" installed", 1), restart, true)
		if r.OK() {
			t.Fatal("the report is OK on a gateway that runs no sandbox")
		}
		applyFixes(t, r, openshell.CheckIDGatewayVersion)
		if *restarts != 1 {
			t.Fatalf("the fix restarted the unit %d times", *restarts)
		}
		expectCheck(t, f.run(), openshell.CheckIDGatewayVersion, openshell.StatusPass, openshell.SupportedMin+" healthy")
	})
	t.Run("unrecognized release", func(t *testing.T) {
		f := newDoctorFixture(t)
		f.fake.SetHealth(true, "dev")
		r := f.run()
		c := expectCheck(t, r, openshell.CheckIDGatewayVersion, openshell.StatusFail, "unrecognized version")
		fixIs(t, c, strings.Replace(unit, "OpenShell 0.0.40", `an unrecognized OpenShell release ("dev")`, 1), restart, true)
	})
	// With the unit stopped, something else runs the gateway that answers,
	// and a start of the unit would not get its port: the fix is the
	// operator's.
	t.Run("unit stopped", func(t *testing.T) {
		f := newDoctorFixture(t)
		f.runner.On("systemctl --user show openshell-gateway", f.unit("inactive", "enabled"), nil)
		f.fake.SetHealth(true, "0.0.40")
		r := f.run()
		c := expectCheck(t, r, openshell.CheckIDGatewayVersion, openshell.StatusFail, "older than 0.1.6")
		fixIs(t, c, "the gateway that answers runs OpenShell 0.0.40, not the OpenShell 0.1.1 installed here, so installing OpenShell would change nothing, "+
			"and the openshell-gateway user service is stopped, so something else runs that gateway: stop it, then start the service",
			"systemctl --user enable --now openshell-gateway", false)
	})
	t.Run("macOS", func(t *testing.T) {
		f := newDoctorFixture(t)
		f.onBrew()
		f.fake.SetHealth(true, "0.0.40")
		r := f.run()
		c := expectCheck(t, r, openshell.CheckIDGatewayVersion, openshell.StatusFail, "older than 0.1.6")
		fixIs(t, c, strings.Replace(unit, "the openshell-gateway user service", "Homebrew's nvidia/openshell/openshell service", 1),
			"brew services restart nvidia/openshell/openshell", true)
	})
	// NVIDIA's installer runs for a CLI it upgrades, and installs the
	// gateway with it.
	t.Run("CLI the install upgrades", func(t *testing.T) {
		f := newDoctorFixture(t)
		f.runner.On("/usr/bin/openshell --version", "openshell 0.0.40\n", nil)
		f.fake.SetHealth(true, "0.0.40")
		r := f.run()
		c := expectCheck(t, r, openshell.CheckIDGatewayVersion, openshell.StatusFail, "older than 0.1.6")
		if c.Fix == nil || c.Fix.Summary != "install OpenShell "+openshell.InstallerVersion || c.Fix.Command != install || c.Fix.Apply != nil {
			t.Fatalf("gateway fix = %+v", c.Fix)
		}
	})
}

// TestDoctorChecksLandlockInTheDockerVM: on macOS sandboxes run on the
// kernel of Docker Desktop's Linux VM, which doctor said enforced Landlock
// without asking it; Docker Desktop 29.1.5's runs only capability and bpf,
// so no sandbox could start (manual test M12). Doctor asks that kernel,
// fails with the way on when it has no Landlock, and says the check did
// not run, with how to run it, when no image to ask in is local.
func TestDoctorChecksLandlockInTheDockerVM(t *testing.T) {
	const (
		pass, warn, fail, skip = openshell.StatusPass, openshell.StatusWarn, openshell.StatusFail, openshell.StatusSkip
		vm                     = "Docker Desktop's Linux VM (kernel 6.12.65-linuxkit)"
		today                  = "macOS sandboxes cannot run on Docker Desktop's kernel: run them in OpenShell MicroVMs"
	)
	for _, tc := range []struct {
		name   string
		abi    int
		err    error
		status openshell.CheckStatus
		detail string
		fix    string
	}{
		{name: "no Landlock", err: openshell.ErrLandlockMissing, status: fail, detail: vm + " has no Landlock, and OpenShell sandboxes need it", fix: today},
		{name: "Landlock off", err: openshell.ErrLandlockDisabled, status: fail, detail: vm + " has Landlock turned off, and OpenShell sandboxes need it", fix: today},
		{name: "ABI too old", abi: 2, status: fail, detail: vm + " has Landlock ABI 2; OpenShell needs ABI 3 or newer", fix: today},
		{name: "Landlock", abi: 6, status: pass, detail: "ABI 6 in Docker Desktop's Linux VM"},
		{name: "no image to check in", err: openshell.ErrNoProbeImage, status: warn,
			detail: "not checked: sandboxes run on the kernel of Docker Desktop's Linux VM, which DefenseClaw checks in the OpenShell base image, and that image is not on this machine yet",
			fix:    "download the OpenShell base image"},
		{name: "probe failed", err: errors.New("the probe container failed"), status: warn, detail: "could not check " + vm + ": the probe container failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDoctorFixture(t)
			f.onBrew()
			f.runner.On("docker info", dockerInfoJSON("29.1.5", "Docker Desktop", nil), nil)
			f.vmABI, f.vmErr = tc.abi, tc.err
			r := f.run()
			c := expectCheck(t, r, openshell.CheckIDLandlock, tc.status, tc.detail)
			if c.Detail != tc.detail {
				t.Fatalf("detail = %q, want %q", c.Detail, tc.detail)
			}
			// The check keeps its place, before Docker's, though it runs after.
			if r.Checks[2].ID != openshell.CheckIDLandlock || r.Checks[3].ID != openshell.CheckIDDocker {
				t.Fatalf("checks out of order:\n%s", r)
			}
			switch {
			case tc.fix == "" && c.Fix != nil:
				t.Fatalf("fix = %+v, want none", c.Fix)
			case tc.fix != "" && (c.Fix == nil || !strings.Contains(c.Fix.Summary, tc.fix)):
				t.Fatalf("fix = %+v, want one saying %q", c.Fix, tc.fix)
			case tc.status == fail && (c.Fix.Command != openshell.TroubleshootingURL || c.Fix.Apply != nil):
				t.Fatalf("fix = %+v, want the guide and nothing to apply", c.Fix)
			}
		})
	}

	t.Run("pulls the base image only when asked", func(t *testing.T) {
		f := newDoctorFixture(t)
		f.onBrew()
		f.vmErr = openshell.ErrNoProbeImage
		pull := "docker pull " + openshell.DefaultBaseImage
		f.runner.On(pull, "", nil)
		r := f.run()
		c := expectCheck(t, r, openshell.CheckIDLandlock, warn, "not checked")
		if f.runner.Called("docker pull") {
			t.Fatal("doctor pulled an image by itself")
		}
		if c.Fix.Command != pull || !c.Fix.Automatic {
			t.Fatalf("fix = %+v", c.Fix)
		}
		applyFixes(t, r, openshell.CheckIDLandlock)
		if !f.runner.Called(pull) {
			t.Fatalf("the fix did not pull the base image: %v", f.runner.Calls())
		}
	})

	t.Run("not asked without Docker", func(t *testing.T) {
		f := newDoctorFixture(t)
		f.onBrew()
		f.found["docker"] = false
		expectCheck(t, f.run(), openshell.CheckIDLandlock, skip, "the Docker daemon is not available")
		if f.vmProbes != 0 {
			t.Fatalf("asked the Docker VM %d times without Docker", f.vmProbes)
		}
	})
}

// TestDoctorAsksTheDockerVMKernel runs the real probe against scripted
// docker commands: it runs in the first local image, never pulls one, and
// reads the kernel's answer.
func TestDoctorAsksTheDockerVMKernel(t *testing.T) {
	const overlay = "defenseclaw/sandbox:claudecode-1a2b"
	run := "docker run --rm --pull never --network none --user 65534:65534 --cap-drop ALL --security-opt no-new-privileges --read-only " +
		"--entrypoint /usr/bin/python3 " + overlay + " -I -S -c"
	for _, tc := range []struct {
		name, out string
		err       error
		status    openshell.CheckStatus
		detail    string
	}{
		{name: "ENOSYS", out: "kernel 6.12.65-linuxkit\nerrno 38 ENOSYS\n", status: openshell.StatusFail, detail: "(kernel 6.12.65-linuxkit) has no Landlock"},
		{name: "EOPNOTSUPP", out: "kernel 6.12.65-linuxkit\nerrno 95 EOPNOTSUPP\n", status: openshell.StatusFail, detail: "has Landlock turned off"},
		{name: "ABI", out: "kernel 6.12.65-linuxkit\nlandlock 6\n", status: openshell.StatusPass, detail: "ABI 6 in"},
		// A seccomp profile refusing the call says nothing about the kernel.
		{name: "EPERM", out: "kernel 6.12.65-linuxkit\nerrno 1 EPERM\n", status: openshell.StatusWarn, detail: "failed with errno 1 EPERM"},
		{name: "no python", out: "exec: \"/usr/bin/python3\": no such file", err: errors.New("exit status 127"), status: openshell.StatusWarn,
			detail: "the probe container failed: exit status 127: exec: \"/usr/bin/python3\": no such file"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDoctorFixture(t)
			f.onBrew()
			f.doctor.DockerVMLandlockABI = nil
			f.doctor.ProbeImages = []string{"", overlay}
			f.runner.On("docker image inspect --format {{.Id}} "+overlay, "sha256:1a2b\n", nil)
			f.runner.On(run, tc.out, tc.err)
			expectCheck(t, f.run(), openshell.CheckIDLandlock, tc.status, tc.detail)
			if !f.runner.Called("docker image inspect --format {{.Id}} "+openshell.DefaultBaseImage) || !f.runner.Called(run) {
				t.Fatalf("calls = %v", f.runner.Calls())
			}
		})
	}
	t.Run("no local image", func(t *testing.T) {
		f := newDoctorFixture(t)
		f.onBrew()
		f.doctor.DockerVMLandlockABI = nil
		f.doctor.ProbeImages = []string{overlay}
		expectCheck(t, f.run(), openshell.CheckIDLandlock, openshell.StatusWarn, "not checked")
		if f.runner.Called("docker run") || f.runner.Called("docker pull") {
			t.Fatalf("ran or pulled an image: %v", f.runner.Calls())
		}
	})
}

// TestDoctorPlaintextGateway covers a registration that lets any local
// user in: doctor never dials it, and never offers to enable bind mounts
// on it.
func TestDoctorPlaintextGateway(t *testing.T) {
	f := newDoctorFixture(t)
	writeRegistration(t, f.dir, "openshell", map[string]any{"gateway_endpoint": "http://127.0.0.1:17670", "auth_mode": "plaintext"}, nil)
	f.writeTOML(disabledTOML, f.started.Add(-time.Minute))
	dialed := false
	f.doctor.Dial = func(*openshell.Registration) (openshell.Client, error) {
		dialed = true
		return f.fake.Client(openshell.ClientOptions{}), nil
	}
	r := f.run()
	if c := expectCheck(t, r, openshell.CheckIDRegistration, openshell.StatusFail, "accepts unauthenticated calls"); c.Fix == nil || c.Fix.Automatic || !strings.Contains(c.Fix.Summary, "mTLS") {
		t.Fatalf("registration fix = %+v", c.Fix)
	}
	expectCheck(t, r, openshell.CheckIDMTLS, openshell.StatusSkip, "")
	expectCheck(t, r, openshell.CheckIDGatewayVersion, openshell.StatusSkip, "")
	if mounts := expectCheck(t, r, openshell.CheckIDBindMounts, openshell.StatusFail, "disabled"); mounts.Fix == nil || mounts.Fix.Automatic || mounts.Fix.Apply != nil {
		t.Fatalf("bind mounts offered an automatic fix on a plaintext gateway: %+v", mounts.Fix)
	}
	if dialed {
		t.Fatal("doctor dialed a plaintext gateway")
	}
}

func TestDoctorPendingRestart(t *testing.T) {
	t.Run("written earlier in the second the gateway started", func(t *testing.T) {
		// systemd reports the start to the microsecond, so a file written
		// 600ms before the start is not mistaken for a later change.
		f := newDoctorFixture(t)
		second := f.started
		f.started = second.Add(900 * time.Millisecond)
		f.writeTOML(enabledTOML, second.Add(300*time.Millisecond))
		expectCheck(t, f.run(), openshell.CheckIDBindMounts, openshell.StatusPass, "enabled")
		f.writeTOML(enabledTOML, second.Add(950*time.Millisecond))
		expectCheck(t, f.run(), openshell.CheckIDBindMounts, openshell.StatusWarn, "has not been restarted")
	})
	t.Run("pending restart mark", func(t *testing.T) {
		mark := func(f *doctorFixture, at time.Time) {
			path := filepath.Join(f.dir, ".defenseclaw-restart-pending")
			writeFile(t, path, at.UTC().Format(time.RFC3339Nano)+"\n", 0o600)
			if err := os.Chtimes(path, at, at); err != nil {
				t.Fatal(err)
			}
		}
		// Homebrew reports no start time; the mark DefenseClaw left
		// before a restart of its own that never happened still shows, as
		// a reminder: the gateway may have been restarted by hand since
		// (manual test M11).
		f := newDoctorFixture(t)
		f.onBrew()
		mark(f, f.started.Add(-time.Minute))
		r := f.run()
		c := expectCheck(t, r, openshell.CheckIDBindMounts, openshell.StatusWarn,
			"/openshell/gateway.toml; restart the gateway if you have not since gateway.toml changed")
		if strings.Contains(c.Detail, "has not been restarted") || c.Fix.Command != "brew services restart nvidia/openshell/openshell" {
			t.Fatalf("check = %+v, fix %+v", c, c.Fix)
		}
		applyFixes(t, r, openshell.CheckIDBindMounts)
		expectCheck(t, f.run(), openshell.CheckIDBindMounts, openshell.StatusPass, "enabled")

		// On systemd a mark from before the last start is stale.
		f = newDoctorFixture(t)
		mark(f, f.started.Add(-time.Second))
		expectCheck(t, f.run(), openshell.CheckIDBindMounts, openshell.StatusPass, "enabled")
		mark(f, f.started.Add(time.Second))
		expectCheck(t, f.run(), openshell.CheckIDBindMounts, openshell.StatusWarn, "has not been restarted")

		// Without the user unit and no gateway answering there is nothing
		// to restart: the gateway the install starts loads the setting.
		f.runner.On("systemctl --user show openshell-gateway", "LoadState=not-found\nActiveState=inactive\nSubState=dead\n", nil)
		f.fake.FailNext(openshelltest.MethodHealth, errors.New("connection refused"))
		if c := expectCheck(t, f.run(), openshell.CheckIDBindMounts, openshell.StatusPass,
			"/openshell/gateway.toml; it takes effect once the gateway is installed and started"); c.Fix != nil {
			t.Fatalf("bind mounts fix = %+v", c.Fix)
		}
	})
}

func TestDoctorApplyFixesConsent(t *testing.T) {
	f := newDoctorFixture(t)
	f.writeTOML(disabledTOML, f.started.Add(-time.Minute))
	// Running but not enabled at login: a stopped unit whose gateway
	// answers is another's, which the doctor does not start the unit over.
	f.runner.On("systemctl --user show openshell-gateway", f.unit("active", "linked"), nil)
	f.runner.On("systemctl --user enable --now openshell-gateway", "Job failed", errors.New("exit status 1"))
	r := f.run()
	var asked []string
	outcomes, err := r.ApplyFixes(context.Background(), func(c openshell.Check) (bool, error) {
		asked = append(asked, c.ID)
		return c.ID == openshell.CheckIDGatewayService, nil
	})
	if err != nil || strings.Join(asked, ",") != "gateway-service,bind-mounts,docker-namespace" {
		t.Fatalf("asked about %v, %v", asked, err)
	}
	// The outcome carries the title the consent question names the check
	// by, for the line that reports it.
	if len(outcomes) != 1 || outcomes[0].Applied || !strings.Contains(outcomes[0].Error, "Job failed") || outcomes[0].Title != "Gateway service" {
		t.Fatalf("outcomes = %+v", outcomes)
	}
	if st, _ := f.doctor.Gateway.Read(); st.BindMounts.Enabled() {
		t.Fatal("a declined fix was applied")
	}
	stop := errors.New("stop")
	if _, err := r.ApplyFixes(context.Background(), func(openshell.Check) (bool, error) { return false, stop }); !errors.Is(err, stop) {
		t.Fatalf("consent error = %v", err)
	}
}

// The ssh check proves, with `ssh -G sandbox` through the shim, that the
// OpenShell sessions DefenseClaw runs share no ssh connections, and warns
// when the user's own ssh configuration would share them for `openshell`
// commands run outside DefenseClaw.
func TestDoctorSSHConnectionSharing(t *testing.T) {
	const pass, warn, fail = openshell.StatusPass, openshell.StatusWarn, openshell.StatusFail
	shimErr := errors.New(`ssh shim: DefenseClaw found no directory for an ssh with connection sharing off that the OpenShell CLI would run (/tmp/x is writable by other users (mode 0777): ` +
		`another user could replace the ssh DefenseClaw gives the OpenShell CLI there); set TMPDIR to a directory only you can write, on a filesystem not mounted noexec`)
	for _, tc := range []struct {
		name   string
		setup  func(f *doctorFixture)
		status openshell.CheckStatus
		detail string
		fix    string
	}{
		{name: "the user's config shares connections for every host", setup: func(f *doctorFixture) {
			f.runner.On("/usr/bin/ssh -G sandbox", sshConfigSharing("auto", "/home/dev/.ssh/cm-eed2ca1b"), nil)
		}, status: warn, detail: `your ssh configuration shares connections for host "sandbox", the name OpenShell gives every sandbox (ControlMaster auto, ControlPath /home/dev/.ssh/cm-eed2ca1b). ` +
			"DefenseClaw turns that off for the OpenShell sessions it runs. An `openshell sandbox connect`, `upload`, `download` or `forward` that you run yourself " +
			"can still reach another sandbox than the one you name, through the connection an earlier one left open",
			fix: "above any `Host *`: `Host sandbox` with `ControlMaster no` and `ControlPath none`"},
		{name: "a control path alone rides a master someone else opened", setup: func(f *doctorFixture) {
			f.runner.On("/usr/bin/ssh -G sandbox", sshConfigSharing("false", "/home/dev/.ssh/cm-eed2ca1b"), nil)
		}, status: warn, detail: "(ControlMaster false, ControlPath /home/dev/.ssh/cm-eed2ca1b)"},
		{name: "the user's config cannot be read", setup: func(f *doctorFixture) {
			f.runner.On("/usr/bin/ssh -G sandbox", "", errors.New("exit status 255"))
		}, status: pass, detail: "off for the OpenShell sessions DefenseClaw runs (ssh -o ControlMaster=no -o ControlPath=none -o ControlPersist=no); could not read your own ssh configuration: ssh -G sandbox: exit status 255"},
		{name: "no shim can be made safely", setup: func(f *doctorFixture) {
			f.doctor.SSHShim = func() (*openshell.SSHShim, error) { return nil, shimErr }
		}, status: fail, detail: "DefenseClaw cannot give the OpenShell CLI an ssh with connection sharing off, so it refuses to start sandbox sessions: " + shimErr.Error(),
			fix: "set TMPDIR to a directory only you can write"},
		{name: "the shim is under the data directory", setup: func(f *doctorFixture) {
			shim := &openshell.SSHShim{Dir: "/home/dev/.defenseclaw/openshell-ssh/defenseclaw-ssh-1", Path: "/home/dev/.defenseclaw/openshell-ssh/defenseclaw-ssh-1/ssh", Real: fakeShim.Real,
				Fallback: "/tmp is on a filesystem mounted noexec"}
			f.doctor.SSHShim = func() (*openshell.SSHShim, error) { return shim, nil }
			f.runner.On(shim.Path+" -G sandbox", sshConfigSharing("false", ""), nil)
		}, status: pass, detail: "(ssh -o ControlMaster=no -o ControlPath=none -o ControlPersist=no); " +
			"its ssh is under /home/dev/.defenseclaw/openshell-ssh, not the temporary directory: /tmp is on a filesystem mounted noexec; your ssh configuration"},
		{name: "no ssh on PATH", setup: func(f *doctorFixture) {
			f.doctor.SSHShim = func() (*openshell.SSHShim, error) { return nil, nil }
		}, status: warn, detail: "no ssh on PATH: the OpenShell CLI needs one for sandbox connect, file transfers and port forwards", fix: "install the OpenSSH client"},
		{name: "the shim's ssh still shares", setup: func(f *doctorFixture) {
			f.runner.On(fakeShim.Path+" -G sandbox", sshConfigSharing("auto", "/home/dev/.ssh/cm-eed2ca1b"), nil)
		}, status: fail, detail: "/usr/bin/ssh, the first ssh on PATH, does not keep connection sharing off when run with -o ControlMaster=no -o ControlPath=none -o ControlPersist=no first " +
			"(`ssh -G sandbox` through DefenseClaw's shim reports ControlMaster auto, ControlPath /home/dev/.ssh/cm-eed2ca1b), so one sandbox's session could reach another sandbox",
			fix: "make /usr/bin/ssh pass its arguments on to OpenSSH's ssh without ControlMaster, ControlPath or ControlPersist options, -S or -M of its own"},
		{name: "the shim's ssh opens a master", setup: func(f *doctorFixture) {
			f.runner.On(fakeShim.Path+" -G sandbox", sshConfigSharing("true", ""), nil)
		}, status: fail, detail: "reports ControlMaster true, ControlPath none)"},
		{name: "the shim's ssh cannot be asked", setup: func(f *doctorFixture) {
			f.runner.On(fakeShim.Path+" -G sandbox", "/home/dev/.ssh/config line 3: Bad configuration option: controlmastr\n", errors.New("exit status 255"))
		}, status: warn, detail: "could not confirm that the ssh DefenseClaw runs the OpenShell CLI with shares no connections: ssh -G sandbox: exit status 255: /home/dev/.ssh/config line 3: Bad configuration option: controlmastr"},
		{name: "the shim's ssh prints no setting", setup: func(f *doctorFixture) {
			f.runner.On(fakeShim.Path+" -G sandbox", "Pseudo-terminal will not be allocated because stdin is not a terminal.\n", nil)
		}, status: warn, detail: "/shim/ssh -G sandbox printed no controlmaster setting"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDoctorFixture(t)
			f.atRelease(openshell.InstallerVersion)
			tc.setup(f)
			r := f.run()
			c := expectCheck(t, r, openshell.CheckIDSSHSharing, tc.status, tc.detail)
			if tc.fix != "" && (c.Fix == nil || c.Fix.Automatic || c.Fix.Apply != nil || !strings.Contains(c.Fix.Summary, tc.fix)) {
				t.Fatalf("fix = %+v, want a manual one containing %q", c.Fix, tc.fix)
			}
			if r.OK() != (tc.status != fail) {
				t.Fatalf("OK = %v with the ssh check %s", r.OK(), tc.status)
			}
		})
	}
}

// An ssh wrapper first on PATH that turns connection sharing back on fails
// the check, naming the wrapper and the ssh to put first, since DefenseClaw
// refuses sandbox sessions through it; it used to only warn.
func TestDoctorFailsWhenAnSSHWrapperShares(t *testing.T) {
	skipOnWindows(t)
	root := t.TempDir()
	realDir, wrapperDir := filepath.Join(root, "usr-bin"), filepath.Join(root, "home-bin")
	realSSH := recordingSSH(t, realDir)
	wrapper := sharingWrapper(t, wrapperDir, realSSH, "-o ControlMaster=auto -o "+shq("ControlPath="+filepath.Join(root, "cm-%C")))
	openshell.SetSSHShimBase(t, realTempDir(t))
	f := newDoctorFixture(t)
	f.doctor.SSHShim = func() (*openshell.SSHShim, error) {
		return openshell.NewSSHShim(wrapperDir + string(os.PathListSeparator) + realDir)
	}
	r := f.run()
	c := expectCheck(t, r, openshell.CheckIDSSHSharing, openshell.StatusFail,
		"DefenseClaw refuses to start sandbox sessions: "+wrapper+", the first ssh on PATH, does not keep connection sharing off when run with "+
			"-o ControlMaster=no -o ControlPath=none -o ControlPersist=no first (`ssh -G sandbox` through DefenseClaw's shim reports ControlMaster auto, ControlPath "+
			filepath.Join(root, "cm-%C")+")")
	if want := "make " + wrapper + " pass its arguments on to OpenSSH's ssh without ControlMaster, ControlPath or ControlPersist options, -S or -M of its own, " +
		"or put " + realDir + " before " + wrapperDir + " on PATH, so the OpenShell CLI runs " + realSSH; c.Fix == nil || c.Fix.Summary != want {
		t.Fatalf("fix = %+v, want %q", c.Fix, want)
	}
	if r.OK() {
		t.Fatal("the report is OK with an ssh that shares connections")
	}
}

// A shim a PATH search would pass over (here one the system will not run,
// as on a filesystem mounted noexec) fails the check, since DefenseClaw
// refuses sandbox sessions without one; it used to pass NewSSHShim and
// only warn when `ssh -G` through it was refused.
func TestDoctorFailsWhenTheSSHShimCannotRun(t *testing.T) {
	skipOnWindows(t)
	bin := filepath.Join(t.TempDir(), "bin")
	recordingSSH(t, bin)
	openshell.SetSSHShimBase(t, realTempDir(t))
	openshell.SetSSHShimMode(t, 0o600)
	f := newDoctorFixture(t)
	f.doctor.SSHShim = func() (*openshell.SSHShim, error) { return openshell.NewSSHShim(bin) }
	r := f.run()
	c := expectCheck(t, r, openshell.CheckIDSSHSharing, openshell.StatusFail,
		"DefenseClaw cannot give the OpenShell CLI an ssh with connection sharing off, so it refuses to start sandbox sessions: ssh shim: ")
	if !strings.Contains(c.Detail, ", which it cannot execute, and finds "+filepath.Join(bin, "ssh")) ||
		c.Fix == nil || !strings.Contains(c.Fix.Summary, "on a filesystem not mounted noexec") {
		t.Fatalf("check = %+v, fix %+v", c, c.Fix)
	}
	if r.OK() {
		t.Fatal("the report is OK without an ssh shim that runs")
	}
}

// TestDoctorServiceUnderStaleUserManager covers a gateway service whose
// systemd user manager started before the user joined the docker group
// (GAP-2169): the Gateway service check fails and names the restart.
func TestDoctorServiceUnderStaleUserManager(t *testing.T) {
	f := newDoctorFixture(t)
	f.staleManager = true
	c := expectCheck(t, f.run(), openshell.CheckIDGatewayService, openshell.StatusFail, "started before you joined the docker group")
	if c.Fix == nil || !c.Fix.Sudo || !strings.HasPrefix(c.Fix.Command, "sudo systemctl restart user@") {
		t.Fatalf("fix = %+v", c.Fix)
	}
}

func TestProcStatusGroups(t *testing.T) {
	groups, ok := openshell.ProcStatusGroups([]byte("Name:\tsystemd\nGroups:\t10 1077 \nNgid:\t0\n"))
	if !ok || !slices.Equal(groups, []int{10, 1077}) {
		t.Fatalf("groups = %v, %v", groups, ok)
	}
	if _, ok := openshell.ProcStatusGroups([]byte("Name:\tx\n")); ok {
		t.Fatal("no Groups line parsed as ok")
	}
}
