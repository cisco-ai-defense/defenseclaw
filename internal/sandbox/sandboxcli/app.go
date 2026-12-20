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

// Package sandboxcli implements the `defenseclaw sandbox …` commands: the
// one-time setup, doctor, `run` (preflight, launch banner, terminal attach,
// end-of-session review), the lifecycle and approval commands that drive
// the daemon's sandbox REST API, copy-mode pull, policy and pack
// inspection, overlay image builds, the shell wrappers and teardown.
//
// The daemon is the single writer of sandboxes, providers, bindings,
// approvals and egress rules; the commands here own the terminal, the
// copy-mode workspace, the installer and the user's shell rc files. Every
// external effect goes through a field of App, so the commands are tested
// against a fake REST server, a fake terminal and temporary directories.
package sandboxcli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/harness"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/packs"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/workspace"
)

// CommandName is how messages refer to the CLI.
const CommandName = "defenseclaw sandbox"

// API is the daemon's sandbox REST surface. *sandboxapi.Client implements
// it.
type API interface {
	Status(ctx context.Context) (*sandboxapi.Status, error)
	List(ctx context.Context) ([]sandboxapi.Sandbox, error)
	Get(ctx context.Context, name string) (*sandboxapi.Sandbox, error)
	// GetConfirmed is Get with the running sandbox's policy confirmed with
	// the organization's gateway first, on a managed computer (status).
	GetConfirmed(ctx context.Context, name string) (*sandboxapi.Sandbox, error)
	Create(ctx context.Context, req sandboxapi.CreateRequest) (*sandboxapi.Sandbox, error)
	Delete(ctx context.Context, name string, req sandboxapi.DeleteRequest) (*sandboxapi.DeleteResponse, error)
	Stop(ctx context.Context, name string) (*sandboxapi.Sandbox, error)
	// StopWith is Stop with a request: the stop the user accepted the loss
	// of what a MicroVM has not synced for.
	StopWith(ctx context.Context, name string, req sandboxapi.StopRequest) (*sandboxapi.Sandbox, error)
	Start(ctx context.Context, name string, req sandboxapi.StartRequest) (*sandboxapi.Sandbox, error)
	Undo(ctx context.Context, name string, req sandboxapi.UndoRequest) (*sandboxapi.UndoResponse, error)
	Review(ctx context.Context, name string, req sandboxapi.ReviewRequest) (*sandboxapi.ReviewResponse, error)
	Accept(ctx context.Context, name string, req sandboxapi.AcceptRequest) (*sandboxapi.Sandbox, error)
	RunLog(ctx context.Context, name string, lines int) (*sandboxapi.RunLog, error)
	Destinations(ctx context.Context, name string) (*sandboxapi.Destinations, error)
	ReportWorkspace(ctx context.Context, name string, r sandboxapi.WorkspaceReport) error
	ReportDisk(ctx context.Context, name string, r sandboxapi.DiskReport) error
	Discover(ctx context.Context, name string) (*sandboxapi.DiscoveryResult, error)
	Processes(ctx context.Context, name string) (*sandboxapi.ProcessList, error)
	Approvals(ctx context.Context, sandbox string) ([]sandboxapi.Approval, error)
	Decide(ctx context.Context, id string, d sandboxapi.ApprovalDecision) (*sandboxapi.ApprovalResult, error)
	Unblock(ctx context.Context, req sandboxapi.UnblockRequest) (*sandboxapi.UnblockResponse, error)
	PolicyDecision(ctx context.Context, req sandboxapi.PolicyDecisionRequest) (*sandboxapi.PolicyDecisionResponse, error)
	Explain(ctx context.Context, req sandboxapi.ExplainRequest) (*sandboxapi.Explain, error)
	PolicyTest(ctx context.Context, req sandboxapi.PolicyTestRequest) (*sandboxapi.PolicyTestResult, error)
	Activity(ctx context.Context, q sandboxapi.ActivityQuery, fn func(sandboxapi.ActivityEvent) error) error
}

var _ API = (*sandboxapi.Client)(nil)

// IO is the process's terminal.
type IO struct {
	In       io.Reader
	Out, Err io.Writer
	// TTY reports that In and Out are a terminal (prompts and attach).
	TTY bool
	// InTTY reports that In is a terminal: someone can answer a prompt
	// although Out is piped (`sandbox setup | tee setup.log`).
	InTTY bool
	// OutTTY and ErrTTY report that Out and Err are terminals: what a
	// sandbox prints there (a run log, a headless harness's output) cannot
	// drive them (sandboxOutput).
	OutTTY, ErrTTY bool
	// Color enables ANSI styling of Out.
	Color bool
	// Width is the width of the terminal Out is, in columns; 0 when Out is
	// not a terminal or its width is unknown: nothing then wraps.
	Width int
}

// Terminal runs an interactive openshell invocation as a foreground child
// that owns the terminal, and returns its exit status.
type Terminal interface {
	Run(ctx context.Context, inv openshell.Invocation) (int, error)
}

// Streamer runs a non-interactive openshell invocation with its output on
// stdout and stderr, and returns its exit status.
type Streamer interface {
	Stream(ctx context.Context, inv openshell.Invocation, stdout, stderr io.Writer) (int, error)
}

// App runs the sandbox commands. Zero-valued fields take the real system;
// see defaults.
type App struct {
	Cfg *config.Config
	// BoxDownloadTransport is an injected HTTP transport for the pinned Box
	// release download; nil uses the Go client's normal HTTPS transport.
	BoxDownloadTransport http.RoundTripper
	boxStage             func(context.Context, string, string, string) (string, error)
	boxPinnedFiles       func(string, string) (map[string]string, error)
	boxPinVerifier       func(string, string, string, string) error
	// ConfigPath is the config.yaml policy and setup changes write.
	ConfigPath string
	// API is the daemon's sandbox API (default: the caller's own sandbox
	// daemon on a standalone managed computer, else built from Cfg).
	API API
	// HostClient is the client of the caller's sandbox daemon on a
	// standalone managed computer (default sandboxapi.ClientForHost); it
	// returns sandboxapi.ErrNotManagedHost on any other computer.
	HostClient func(goos string) (API, error)
	IO         IO
	// ReadSecret reads a secret without echoing it (vault add and
	// replace); nil reads the terminal with echo off.
	ReadSecret func(prompt string) (string, error)

	Terminal Terminal
	Streamer Streamer
	// ExecProcess replaces the process (nested runs inside a sandbox).
	ExecProcess func(path string, argv, env []string) error
	LookPath    func(string) (string, error)
	Getenv      func(string) string
	// BedrockKey mints a short-term API key on this host. Tests may replace it.
	BedrockKey func(context.Context, string) (string, error)
	// AccountCheck reports an *openshell.AccountLookupError when the ssh the
	// OpenShell CLI runs cannot find the calling account (default
	// openshell.CheckAccountLookup over PATH). Only a managed computer's run
	// asks, before it copies the project.
	AccountCheck func() error
	Environ      func() []string
	Getwd        func() (string, error)
	Home         func() (string, error)
	// Executable is the DefenseClaw binary the shell wrappers call.
	Executable func() (string, error)
	Now        func() time.Time
	GOOS       string
	// GOARCH is the machine's architecture: a Mac runs sandboxes on Apple
	// silicon only.
	GOARCH string
	// WSL reports a Linux kernel running under Windows (WSL2).
	WSL func() bool
	// Backend is the command's --backend after UseBackend ("" when not
	// given); the create, ready and explain requests of a run, policy show
	// and explain and doctor carry it, and the daemon checks it.
	Backend string
	// ProbeRunner runs the probes of `sandbox backends` (default
	// openshell.ExecRunner).
	ProbeRunner openshell.Runner
	// Geteuid is the effective uid (sandboxes refuse root).
	Geteuid func() int
	// DiskFree is the free space of the file system holding a path
	// (openshell.DiskFree): the MicroVM driver prepares a disk of about an
	// image's size from each image a sandbox first boots.
	DiskFree func(path string) (uint64, error)
	// DockerEngine is the operating system of the Docker engine the docker
	// CLI talks to (openshell.DockerEngineOS): on a Mac whose gateway runs
	// the docker driver, Docker Desktop's refuses a run up front
	// (dockerDesktopRefusal).
	DockerEngine func(ctx context.Context) (string, error)
	// ImageInspect reports whether the current Docker engine has a ref.
	ImageInspect func(context.Context, string) error
	// DockerVMLandlock is the Landlock ABI of Docker Desktop's Linux VM
	// kernel, probed in a local image (openshell.DockerVMLandlockABI), which
	// decides dockerDesktopRefusal. It is also the doctor's probe
	// (defaultDoctor): one probe for both (rel-1-0-10:GAP-1746).
	DockerVMLandlock func(ctx context.Context) (abi int, kernel string, err error)
	// doctorLandlock is the probe the last report's Landlock row asked
	// (defaultDoctor: DockerVMLandlock, asked at most once per report),
	// which the doctor's last line reads again (doctorRunRefusal).
	doctorLandlock func(ctx context.Context) (abi int, kernel string, err error)
	// Sleep waits between polls (tests make it instant).
	Sleep func(context.Context, time.Duration) error
	// LifecycleDir is the OpenShell configuration directory whose gateway
	// lifecycle lock an attach, a stop and a delete hold shared, and a
	// gateway restart or rollback exclusively ("" is
	// openshell.UserConfigDir; openshell.LockGatewayShared).
	LifecycleDir string

	// Host integrations, replaceable in tests. HostDoctor runs the host
	// checks of d (default d.Run).
	HostDoctor func(ctx context.Context, d *openshell.Doctor) *openshell.DoctorReport
	// HostGit is the host git's version, or why DefenseClaw cannot drive
	// it (default workspace.HostGit).
	HostGit   func(ctx context.Context) (string, error)
	Images    ImageService
	Workspace CopyWorkspace
	Gateway   GatewayService
	Installer func(consent func(*openshell.InstallPlan) (bool, error)) Installer
	OpenShell func(ctx context.Context) (openshell.Client, *openshell.Registration, error)
	// OpenShellCLI is the openshell CLI a managed computer's sandbox daemon
	// installed for the account in setup mode ("" for none), read again
	// after the daemon readied OpenShell for a first run.
	OpenShellCLI func() string
	// ManagedE2fsprogsDir reads the administrator's e2fsprogs_dir through
	// the managed gateway settings call. ok is false if it did not answer.
	ManagedE2fsprogsDir func(context.Context) (dir string, ok bool)
	// ManagedTrustedCAs reads the administrator's trusted CAs
	// (sandbox.openshell.trusted_ca_bundle) through the managed gateway settings
	// call: their PEM, or why the gateway could not use the file. ok is
	// false if it did not answer.
	ManagedTrustedCAs func(context.Context) (pem, problem string, ok bool)
	// TLSTrust is what the Sandbox TLS trust doctor row reads (defaults:
	// the network, the distribution's public roots, the system's trust).
	TLSTrust TLSTrust
	// ManagedAccountPolicy asks the managed gateway itself, not the
	// account's sandbox daemon, for the caller's policy view of a new run of
	// the agent harness (nil, or an error, when this is no managed computer
	// or the gateway does not answer). A run reads it before it reaches the
	// daemon, whose socket would start it: an account the organization does
	// not allow sandboxes is refused with nothing started (GAP-0534).
	ManagedAccountPolicy func(ctx context.Context, harness string) (*sandboxapi.ManagedExplain, error)
	// ManagedOrganizationOff asks the managed gateway whether the
	// organization turned sandboxes off (sandbox.enabled false), without
	// the account's sandbox daemon (nil, or false, when this is no managed
	// computer or the gateway does not answer). A run reads it before it
	// refuses an account its profile denies, so the organization's switch
	// is the reason given first, as it is in status and doctor.
	ManagedOrganizationOff func(ctx context.Context) bool
	// ManagedAccountHome is the home path the managed gateway exec shim
	// resolves for this account, including directory accounts.
	ManagedAccountHome func() (string, error)
	// GitConfig is the value of a git configuration key as the host's git
	// reads it in dir (the repository's, the user's and the system's), ""
	// when unset.
	GitConfig func(ctx context.Context, dir, key string) string

	once   sync.Once
	reader *bufio.Reader
	// pending is an answer a prompt Ctrl-C ended was still reading (the
	// next prompt takes it).
	pending chan lineRead
	// interrupts delivers the user's Ctrl-C while a prompt waits (default:
	// SIGINT); tests replace it.
	interrupts func() (<-chan os.Signal, func())
	// pager shows text longer than the terminal one screen at a time and
	// reports whether it did (default: $PAGER or less on a terminal).
	pager func(text string) bool
	// intr is the interrupt state of the running command (interrupt.go).
	intr *interruption
	// asked is the last question ask showed, to the question mark: what a
	// Ctrl-C there interrupted.
	asked string
	// tlsTrustOnce runs the Sandbox TLS trust probe once per command;
	// tlsTrustRow is its row.
	tlsTrustOnce sync.Once
	tlsTrustRow  openshell.Check
	// managedSeen is the managed part of the daemon's last status on a
	// managed computer: the caller's profile and request-access contact a
	// refusal names (ManagedError).
	managedSeen *sandboxapi.ManagedStatus
	// vaultSealTried: this command tried to seal the vault on its way to a
	// sandbox (a run that resumes its sandbox connects to it).
	vaultSealTried bool
}

// ErrUnsupported is returned on platforms and setups sandboxes do not run
// on.
var ErrUnsupported = errors.New("OpenShell sandboxes are not supported here")

// ExitError carries a process exit status (a harness's own, or a failed
// check) without printing anything more.
type ExitError struct {
	Code int
	Err  error
}

func (e *ExitError) Error() string {
	if e.Err != nil {
		return e.Err.Error()
	}
	return fmt.Sprintf("exit status %d", e.Code)
}

func (e *ExitError) Unwrap() error { return e.Err }

// ExitCode is the status to exit with.
func (e *ExitError) ExitCode() int { return e.Code }

// ExitHooksUnreachable is the exit status of a session that ended without
// one of its hooks reaching DefenseClaw (sysexits EX_UNAVAILABLE): the
// hooks failed closed, so whatever the harness reported, it could do
// nothing. A harness's own non-zero status takes precedence.
const ExitHooksUnreachable = 69

// Silent marks an error whose message was already printed.
type Silent struct{ Err error }

func (s *Silent) Error() string { return s.Err.Error() }
func (s *Silent) Unwrap() error { return s.Err }

func (a *App) defaults() {
	a.once.Do(func() {
		if a.IO.In == nil {
			a.IO.In = os.Stdin
		}
		if a.IO.Out == nil {
			a.IO.Out = os.Stdout
		}
		if a.IO.Err == nil {
			a.IO.Err = os.Stderr
		}
		if a.Terminal == nil {
			a.Terminal = ForegroundTerminal{}
		}
		if a.Streamer == nil {
			a.Streamer = CommandStreamer{}
		}
		if a.ExecProcess == nil {
			a.ExecProcess = execProcess
		}
		if a.LookPath == nil {
			a.LookPath = exec.LookPath
		}
		if a.ProbeRunner == nil {
			a.ProbeRunner = openshell.ExecRunner{}
		}
		if a.Getenv == nil {
			a.Getenv = os.Getenv
		}
		if a.Environ == nil {
			a.Environ = os.Environ
		}
		if a.AccountCheck == nil {
			a.AccountCheck = func() error { return openshell.CheckAccountLookup(a.Getenv("PATH")) }
		}
		if a.Getwd == nil {
			a.Getwd = os.Getwd
		}
		if a.Home == nil {
			a.Home = os.UserHomeDir
		}
		if a.Executable == nil {
			a.Executable = executable
		}
		if a.Now == nil {
			a.Now = time.Now
		}
		if a.GOOS == "" {
			a.GOOS = runtime.GOOS
		}
		if a.GOARCH == "" {
			a.GOARCH = runtime.GOARCH
		}
		if a.Sleep == nil {
			a.Sleep = sleepCtx
		}
		if a.HostClient == nil {
			a.HostClient = func(goos string) (API, error) {
				c, err := sandboxapi.ClientForHost(goos)
				if err != nil {
					return nil, err
				}
				return c, nil
			}
		}
		if a.WSL == nil {
			a.WSL = IsWSL
		}
		if a.Geteuid == nil {
			a.Geteuid = os.Geteuid
		}
		if a.DiskFree == nil {
			a.DiskFree = openshell.DiskFree
		}
		if a.DockerEngine == nil {
			a.DockerEngine = func(ctx context.Context) (string, error) {
				return openshell.DockerEngineOS(ctx, openshell.ExecRunner{})
			}
		}
		if a.DockerVMLandlock == nil {
			a.DockerVMLandlock = func(ctx context.Context) (int, string, error) {
				return openshell.DockerVMLandlockABI(ctx, openshell.ExecRunner{}, append([]string{openshell.DefaultBaseImage}, a.harnessImageTags()...))
			}
		}
		if a.ConfigPath == "" && a.Cfg != nil {
			a.ConfigPath = strings.TrimSpace(a.Cfg.ConfigFilePath)
		}
		if a.ConfigPath == "" {
			a.ConfigPath = config.ConfigPath()
		}
		if a.Images == nil {
			a.Images = &builderImages{app: a}
		}
		if a.Workspace == nil {
			a.Workspace = defaultCopyWorkspace{}
		}
		if a.Gateway == nil {
			a.Gateway = &gatewayService{app: a}
		}
		if a.Installer == nil {
			a.Installer = a.defaultInstaller
		}
		if a.OpenShell == nil {
			a.OpenShell = a.dialOpenShell
		}
		if a.HostDoctor == nil {
			a.HostDoctor = func(ctx context.Context, d *openshell.Doctor) *openshell.DoctorReport { return d.Run(ctx) }
		}
		if a.GitConfig == nil {
			a.GitConfig = a.hostGitConfig
		}
		if a.HostGit == nil {
			a.HostGit = workspace.HostGit
		}
		a.reader = bufio.NewReader(a.IO.In)
		// The ssh shim every openshell invocation runs with falls back to
		// this data directory when the temporary directory cannot hold one
		// that runs.
		openshell.SetSSHShimDataDir(a.dataDir())
	})
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// IsWSL reports whether this Linux kernel is WSL's (its release names
// Microsoft).
func IsWSL() bool {
	data, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		return false
	}
	s := strings.ToLower(string(data))
	return strings.Contains(s, "microsoft") || strings.Contains(s, "wsl")
}

func executable() (string, error) {
	p, err := os.Executable()
	if err != nil {
		return "", err
	}
	if real, err := filepath.EvalSymlinks(p); err == nil {
		p = real
	}
	return p, nil
}

// ManagedHost reports a standalone managed computer, where the organization
// sets up the sandbox service and the user's commands hold no configuration
// of their own: nothing here writes the user's config.yaml or runs the
// per-user setup (internal/cli marks the configuration of such a computer).
func (a *App) ManagedHost() bool { return a.Cfg != nil && a.Cfg.StandaloneEnterprise() }

// api returns the daemon client. On a standalone managed computer that is
// the caller's own sandbox daemon, whatever config.yaml says: a managed
// computer never falls back to a per-user gateway, and a runtime descriptor
// that cannot be trusted refuses.
func (a *App) api() (API, error) {
	a.defaults()
	if a.API != nil {
		return a.API, nil
	}
	if c, err := a.HostClient(a.GOOS); err == nil {
		a.API = c
		return c, nil
	} else if !errors.Is(err, sandboxapi.ErrNotManagedHost) {
		return nil, err
	}
	if a.Cfg == nil {
		return nil, errors.New("no DefenseClaw configuration is loaded; run `defenseclaw setup` first")
	}
	c, err := sandboxapi.ClientForConfig(a.Cfg)
	if errors.Is(err, sandboxapi.ErrNoGatewayToken) {
		// GAP-1918: --json stays machine-readable before the gateway exists.
		return nil, &DisabledError{Message: err.Error(), Enabled: a.Cfg.Sandbox.Enabled}
	}
	if err != nil {
		return nil, err
	}
	a.API = c
	return c, nil
}

// CheckSupported refuses platforms and deployments sandboxes do not run on,
// with the reason.
func (a *App) CheckSupported() error {
	a.defaults()
	if err := openshell.CheckPlatform(a.GOOS); err != nil || (a.GOOS == "linux" && a.WSL()) {
		return fmt.Errorf("%w: OpenShell sandboxes run on Linux and macOS only; Windows and WSL2 are not supported", ErrUnsupported)
	}
	if err := openshell.CheckHost(a.GOOS, a.GOARCH); err != nil {
		// A Mac that is not Apple silicon.
		return fmt.Errorf("%w: %s", ErrUnsupported, strings.TrimPrefix(err.Error(), "openshell: "))
	}
	if a.Geteuid() == 0 {
		return fmt.Errorf("%w: run sandboxes as your own user, not root: the OpenShell gateway is a per-user service", ErrUnsupported)
	}
	return nil
}

// cli is the openshell argv builder for the daemon's gateway.
func (a *App) cli(gateway string) openshell.CLI {
	bin := openshell.DefaultBinary
	ws := ""
	if a.Cfg != nil {
		bin = a.Cfg.Sandbox.OpenShell.EffectiveBinary()
		ws = a.Cfg.Sandbox.OpenShell.Gateway.Workspace
		if gateway == "" {
			gateway = a.Cfg.Sandbox.OpenShell.Gateway.Name
		}
	}
	return openshell.CLI{Binary: bin, Gateway: gateway, Workspace: ws}
}

// gatewayName is the OpenShell registration the daemon drives.
func (a *App) gatewayName(ctx context.Context) (string, error) {
	if a.Cfg != nil && a.Cfg.Sandbox.OpenShell.Gateway.Name != "" {
		return a.Cfg.Sandbox.OpenShell.Gateway.Name, nil
	}
	api, err := a.api()
	if err == nil {
		if st, err := api.Status(ctx); err == nil && st.Gateway != nil && st.Gateway.Name != "" {
			return st.Gateway.Name, nil
		}
	}
	reg, err := openshell.Discover(openshell.DiscoverOptions{})
	if err != nil {
		return "", fmt.Errorf("find the OpenShell gateway: %w", err)
	}
	return reg.Name, nil
}

func (a *App) dataDir() string {
	if a.Cfg != nil && a.Cfg.DataDir != "" {
		return a.Cfg.DataDir
	}
	return config.DefaultDataPath()
}

// imageDataDir is the data directory whose store holds the harness images
// the sandboxes start from. On a managed computer the images are the sandbox
// daemon's: it builds them in its own state directory, and the user's
// DefenseClaw data directory never holds one, so `image list` and the doctor
// said no image existed after a run had built one (GAP-0548).
func (a *App) imageDataDir() string {
	if a.ManagedHost() || onManagedHost() {
		a.defaults()
		if home, err := a.Home(); err == nil {
			if dir := sandboxapi.ManagedStateDir(a.GOOS, home); dir != "" {
				return dir
			}
		}
	}
	return a.dataDir()
}

func (a *App) dialOpenShell(ctx context.Context) (openshell.Client, *openshell.Registration, error) {
	opts := openshell.DiscoverOptions{}
	cliOpts := openshell.ClientOptions{}
	if a.Cfg != nil {
		opts.Gateway = a.Cfg.Sandbox.OpenShell.Gateway.Name
		cliOpts.Workspace = a.Cfg.Sandbox.OpenShell.Gateway.Workspace
	}
	reg, err := openshell.Discover(opts)
	if err != nil {
		return nil, reg, err
	}
	c, err := openshell.Dial(reg, cliOpts)
	if err != nil {
		return nil, reg, err
	}
	if _, err := c.Health(ctx); err != nil {
		_ = c.Close()
		return nil, reg, err
	}
	return c, reg, nil
}

// project is the real launch folder.
func (a *App) project() (string, error) {
	wd, err := a.Getwd()
	if err != nil {
		return "", err
	}
	real, err := filepath.EvalSymlinks(wd)
	if err != nil {
		return "", err
	}
	return real, nil
}

// DisabledError is the daemon's refusal while sandboxes are off, or the
// refusal before the gateway is set up (Enabled then reports the configured
// sandbox.enabled). With --output json the command prints {"enabled": ...,
// "available": false, "reason": ...} like `sandbox status --json` (GAP-1817,
// GAP-1918).
type DisabledError struct {
	Message string
	Enabled bool
}

func (e *DisabledError) Error() string { return e.Message }

// hostHasSandboxRuntime reports whether this computer has Docker or KVM, one
// of which every sandbox driver needs. A variable for tests.
var hostHasSandboxRuntime = func() bool {
	if _, err := exec.LookPath("docker"); err == nil {
		return true
	}
	_, err := os.Stat("/dev/kvm")
	return err == nil
}

// sandboxRuntimeMissing is what the sandboxes-off refusal adds on a Linux
// computer with neither Docker nor KVM: `sandbox setup` alone cannot turn
// sandboxes on there, and only the doctor named it (r103 GAP-0332).
func sandboxRuntimeMissing() string {
	if runtime.GOOS != "linux" || onManagedHost() || hostHasSandboxRuntime() {
		return ""
	}
	return "; this computer also lacks Docker, which sandboxes need: install Docker Engine 28 or newer " +
		"(https://docs.docker.com/engine/install/) first, and see `defenseclaw sandbox doctor` for every prerequisite"
}

// callerLimitReason is the error word of the gateway's per-account caller
// limit (hook_caller_limits.go): the "error" of its 429 body, which the
// sandbox client decodes as the message, or the reason once the managed
// daemon relays it.
const callerLimitReason = "rate_limited"

// callerLimitText says, in a command's error and in doctor's Organization
// policy row, that the account's request limit answered a burst of sandbox
// commands (GAP-1693, GAP-2203).
const callerLimitText = "DefenseClaw is limiting how many requests this account makes in a short time, and a burst of " +
	"sandbox commands reached that limit; nothing was changed, run the command again in a few seconds"

// apiError explains a daemon error for people. Admin refusals start with
// "blocked by your organization's DefenseClaw policy".
func apiError(err error) error {
	if err == nil {
		return nil
	}
	var e *sandboxapi.Error
	if !errors.As(err, &e) {
		return err
	}
	if e.Status == http.StatusTooManyRequests && (e.Message == callerLimitReason || e.Detail == callerLimitReason) {
		// The gateway's caller limit answered a burst of sandbox commands
		// with its hook-request words, which named no hook the user ran
		// (GAP-1693). Only its answer: the daemon's own 429 (too many
		// activity streams open) keeps its words, which name the cause
		// (GAP-1808).
		return errors.New(callerLimitText)
	}
	switch e.Code {
	case sandboxapi.CodeInvalid:
		if strings.Contains(e.Message+" "+e.Detail, `unknown field "backend"`) {
			// A daemon of a release before --backend decodes strictly and
			// refuses the field it does not know.
			return errors.New(backendPredatesText())
		}
	case sandboxapi.CodeUnavailable:
		if daemonUnreachable(e) {
			// Keep the transport cause: a verified peer failure and a refused
			// dial need different repairs, even if the gateway reports ready.
			detail := strings.TrimSpace(e.Detail)
			if onManagedHost() {
				// A managed computer disables per-user gateways: the way on
				// is the organization's service, never a gateway command
				// (GAP-0451).
				if detail != "" {
					return fmt.Errorf("your sandbox service does not answer (%s); %s", detail, managedServiceFix())
				}
				return errors.New("your sandbox service does not answer; " + managedServiceFix())
			}
			if detail != "" {
				return fmt.Errorf("the DefenseClaw daemon did not answer or could not be verified (%s); run `defenseclaw sandbox doctor`, and if it is stopped, start it with `defenseclaw-gateway start`", detail)
			}
			return errors.New("the DefenseClaw daemon is not running (start it with `defenseclaw-gateway start`)")
		}
	case sandboxapi.CodeDisabled:
		return &DisabledError{Message: e.Message + sandboxRuntimeMissing()}
	case sandboxapi.CodeAdminViolation:
		if sandboxapi.IsEmergencyStop(e) {
			// The Emergency Stop sentence is complete: it names the stop,
			// its reason and that a release lifts it.
			return &refusalError{text: e.Message, err: e}
		}
		if sandboxapi.IsPolicyRefusal(e.Message) {
			// A managed refusal is complete (sandboxapi.AccessRefusedWhy):
			// framing it again named the sandbox.admin key (GAP-0508).
			return &refusalError{text: e.Message, err: e}
		}
		return &refusalError{text: violationMessage(e.Violation, e.Message, e.Detail, true), err: e}
	case sandboxapi.CodePolicyViolation:
		if e.Violation != nil {
			return &refusalError{text: violationMessage(e.Violation, e.Message, e.Detail, e.Violation.Admin), err: e}
		}
	}
	return e
}

// backendPredatesText is what a command given --backend says when the
// daemon is of an older release, which has no such field.
func backendPredatesText() string {
	if onManagedHost() {
		return "your sandbox service predates --backend; leave --backend out (your organization sets the backend on this computer)"
	}
	return "the DefenseClaw daemon predates --backend; restart it so it runs this release (`defenseclaw-gateway restart`), or leave --backend out"
}

// refusalError is a daemon refusal as apiError words it. It keeps the
// daemon's error, which a managed computer words its own way
// (App.ManagedError).
type refusalError struct {
	text string
	err  *sandboxapi.Error
}

func (e *refusalError) Error() string { return e.text }
func (e *refusalError) Unwrap() error { return e.err }

// daemonUnreachable reports the client's error for a daemon that does not
// answer at all (sandboxapi.Client).
func daemonUnreachable(err error) bool {
	var e *sandboxapi.Error
	return errors.As(err, &e) && e.Code == sandboxapi.CodeUnavailable && strings.Contains(e.Message, "daemon is not reachable")
}

// adminLimitMessage opens an organization's clamp: the run goes ahead with
// the organization's value instead of the one asked for.
const adminLimitMessage = "limited by your organization's DefenseClaw policy"

// violationMessage renders a refused setting with why and what to do.
// Admin refusals read "blocked by your organization's DefenseClaw policy:
// <key> — <why> (<sandbox.admin constraint>); <next step>", and clamps
// the run goes ahead with "limited by your organization's DefenseClaw
// policy: <key> — <why> (<constraint>); running with <value> instead of
// <asked>".
func violationMessage(v *sandboxapi.Violation, message, detail string, admin bool) string {
	if v != nil && (admin || v.Admin) {
		clamp := !v.Fatal && v.Enforced != ""
		msg := sandboxapi.AdminMessage + ": " + v.Key
		if clamp {
			msg = adminLimitMessage + ": " + v.Key
		}
		if v.Message != "" && !strings.Contains(v.Message, sandboxapi.AdminMessage) {
			msg += " (" + v.Message + ")"
		}
		why := firstNonEmpty(v.Detail, detail)
		if v.Key == "harness" || v.Key == "harness.allowed" {
			why = harnessCommands(why)
		}
		if why != "" && !strings.Contains(msg, why) {
			msg += " — " + why
		}
		if c := v.Constraint; strings.HasPrefix(c, "openshell.admin.") {
			msg += " (" + c + ")"
		}
		switch e := v.Enforced; {
		case e == "" || strings.Contains(why, "the run uses"):
		case clamp && v.Attempted != "" && v.Attempted != e && !strings.HasPrefix(v.Attempted, "("):
			msg += "; running with " + v.Key + " " + e + " instead of " + v.Attempted
		case e != "true" && e != "false":
			msg += "; the run uses " + v.Key + " " + e
		}
		if next := adminNextStep(v, why); next != "" {
			msg += "; " + next
		}
		return msg
	}
	if v != nil && v.Message != "" {
		if d := firstNonEmpty(v.Detail, detail); d != "" && !strings.Contains(v.Message, d) {
			return v.Message + " — " + d
		}
		return v.Message
	}
	if admin && !strings.HasPrefix(message, sandboxapi.AdminMessage) {
		message = sandboxapi.AdminMessage + ": " + message
	}
	if detail != "" {
		return message + ": " + detail
	}
	return message
}

// tuiOffered reports that `defenseclaw tui` can be suggested: it is not on a
// managed computer, where it exits saying only the sandbox commands are
// available (GAP-0590).
func (a *App) tuiOffered() bool {
	return ((!(a.ManagedHost()) && !(onManagedHost())) && a.managedSeen == nil)
}

// violationText is violationMessage for a user on a managed computer: the
// sandbox.admin key that refused or limited the setting is the
// organization's file, which the user does not have, so the text names the
// caller's own profile and the rule instead ("(profile contractors, rule
// allow_host_ports)"). It is violationMessage elsewhere (GAP-0628).
func (a *App) violationText(v *sandboxapi.Violation, message, detail string, admin bool) string {
	msg := violationMessage(v, message, detail, admin)
	if v == nil || a.managedSeen == nil || a.managedSeen.Profile == "" {
		return msg
	}
	rule := strings.TrimPrefix(v.Constraint, "openshell.admin.")
	if rule == v.Constraint || rule == "" {
		return msg
	}
	return strings.Replace(msg, " ("+v.Constraint+")", " (profile "+a.managedSeen.Profile+", rule "+rule+")", 1)
}

// harnessCommands names the harnesses in a policy's text by the command
// users type (`sandbox run claude`), not their connector names
// (claudecode).
func harnessCommands(text string) string {
	if text == "" {
		return text
	}
	for _, name := range harness.Names() {
		spec, _ := harness.Get(name)
		if spec.Command == name {
			continue
		}
		re := regexp.MustCompile(`\b` + regexp.QuoteMeta(name) + `\b`)
		text = re.ReplaceAllString(text, spec.Command)
	}
	return text
}

// wireViolation is a policy refusal the CLI found itself, in the daemon's
// wire form (so it reads like the daemon's).
func wireViolation(v packs.Violation) sandboxapi.Violation {
	return sandboxapi.Violation{
		Key: v.Key, Source: string(v.Source), Attempted: v.Attempted, Enforced: v.Enforced,
		Constraint: v.Constraint, Fatal: v.Fatal, Admin: v.Admin(), Message: v.Message, Detail: v.Detail,
	}
}

// adminNextStep is the way on after an organization's refusal, when why
// does not say it already.
func adminNextStep(v *sandboxapi.Violation, why string) string {
	if v.Enforced != "" {
		// A clamp: the run goes ahead with the organization's value.
		return ""
	}
	switch strings.TrimPrefix(v.Constraint, "openshell.admin.") {
	case "allow_mount", "require_copy_for":
		return "run it with --copy (a sandbox that mounts the folder live must be deleted and run again with --copy)"
	case "allow_host_ports":
		return "run it without --host-port"
	case "max_resources":
		return "ask for less with --cpu or --memory"
	case "allowed_harnesses", "egress_block", "egress_allow_only":
		if !strings.Contains(why, "administrator") {
			return "ask your administrator if you need it"
		}
	}
	return ""
}

// harnessImageTags are the harness images DefenseClaw built, all on the
// OpenShell base image: Docker Desktop's Linux VM is probed for Landlock in
// the first one on this machine after the base image, by sandbox run and
// by the doctor alike.
func (a *App) harnessImageTags() []string {
	if a.Images == nil {
		return nil
	}
	recs, err := a.Images.List()
	if err != nil {
		return nil
	}
	tags := make([]string, 0, len(recs))
	for _, r := range recs {
		tags = append(tags, r.Tag)
	}
	return tags
}
