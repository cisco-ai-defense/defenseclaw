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

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"golang.org/x/term"

	"github.com/defenseclaw/defenseclaw/internal/cliusage"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/hookcli"
	"github.com/defenseclaw/defenseclaw/internal/managed"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxcli"
	"github.com/defenseclaw/defenseclaw/internal/sandboxbackend"
)

// newSandboxApp builds the command implementation for one invocation;
// tests replace it to inject fakes.
var newSandboxApp = func(cmd *cobra.Command) *sandboxcli.App {
	return &sandboxcli.App{
		Cfg:          cfg,
		OpenShellCLI: setupModeOpenShellCLI,
		ManagedE2fsprogsDir: func(ctx context.Context) (string, bool) {
			settings, ok := sandboxOpenShellDaemonSettings(ctx)
			return settings.Enterprise.E2fsprogsDir, ok
		},
		ManagedTrustedCAs: func(ctx context.Context) (string, string, bool) {
			settings, ok := sandboxOpenShellDaemonSettings(ctx)
			return settings.Operational.TrustedCAs, settings.Operational.TrustedCAError, ok
		},
		ManagedOrganizationOff: func(ctx context.Context) bool {
			settings, ok := sandboxOpenShellDaemonSettings(ctx)
			return ok && !settings.Enabled
		},
		ManagedAccountHome: sandboxAccountHome,
		ManagedAccountPolicy: func(ctx context.Context, harness string) (*sandboxapi.ManagedExplain, error) {
			return launcherAccountPolicy(ctx, harness)
		},
		IO: sandboxcli.IO{
			In: cmd.InOrStdin(), Out: cmd.OutOrStdout(), Err: cmd.ErrOrStderr(),
			TTY:    term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stdout.Fd())),
			InTTY:  term.IsTerminal(int(os.Stdin.Fd())),
			OutTTY: term.IsTerminal(int(os.Stdout.Fd())),
			ErrTTY: term.IsTerminal(int(os.Stderr.Fd())),
			Color:  ColorEnabled(),
			Width:  terminalWidth(os.Stdout),
		},
	}
}

// terminalWidth is the width of f in columns when it is a terminal, else 0
// (the sandbox output then does not wrap).
func terminalWidth(f *os.File) int {
	if !term.IsTerminal(int(f.Fd())) {
		return 0
	}
	if w, _, err := term.GetSize(int(f.Fd())); err == nil {
		return w
	}
	return 0
}

// sandboxConfigOptional marks commands that run without a DefenseClaw
// configuration (teardown during an uninstall of a half-installed host).
const sandboxConfigOptional = "defenseclaw.sandbox.config-optional"

// sandboxConfigDefault marks read-only commands that use the default
// configuration when there is no config.yaml yet (an administrator reads a
// pack's digest before writing the file that pins it).
const sandboxConfigDefault = "defenseclaw.sandbox.config-default"

// sandboxAnyPlatform marks a command that runs on every operating system
// (`sandbox backends`, which says by name why a platform is refused).
const sandboxAnyPlatform = "defenseclaw.sandbox.any-platform"

var sandboxCmd = &cobra.Command{
	Use:   "sandbox",
	Short: "Run coding agents in NVIDIA OpenShell sandboxes (Linux and macOS only)",
	Long: `Sandboxes run on Linux and on macOS with Apple silicon; Windows and WSL2 are not
supported. Run Claude Code, Codex and other hooks-only harnesses inside an NVIDIA OpenShell
sandbox: the agent sees only your project folder (on Linux live, with secret files
masked, git internals read-only and a snapshot for undo; on macOS, where sandboxes
are OpenShell MicroVMs, a copy you pull the changes back from), reaches the web
through DefenseClaw's egress proxy, and every tool call still goes through DefenseClaw.

Start with "defenseclaw sandbox setup", then run "defenseclaw sandbox run claude"
in a project folder.`,
	PersistentPreRunE: sandboxPreRun,
	// The sandbox commands never open the audit store.
	PersistentPostRun: func(*cobra.Command, []string) {},
	SilenceUsage:      true,
}

// sandboxHelp uses the same trusted install record as the managed launcher.
// Help skips pre-run, so cfg has not been loaded when these texts are needed.
func sandboxHelp(cmd *cobra.Command, args []string) {
	if _, managed := managedHostUnixRecord(nil); managed {
		applyManagedSandboxHelp()
	}
	// Keep the root's help checks, which are installed after this command tree.
	rootCmd.HelpFunc()(cmd, args)
}

const managedSandboxDoctorLong = `Checks that your account can run sandboxes under the policy your organization set
for you: the platform, sandbox service, OpenShell CLI and compute driver, harness
images, shell wrappers and organization policy. Exits 1 when a check fails,
with --output json too and with --json (both print ok=false). Your
organization sets up and repairs sandboxes; if a check fails, ask your administrator.`

func applyManagedSandboxHelp() {
	sandboxCmd.Long = launcherSandboxLong
	for _, cmd := range sandboxCmd.Commands() {
		var hide []string
		switch cmd.Name() {
		case "setup":
			cmd.Hidden = true
			cmd.Short = "Sandbox setup is managed by your organization"
			cmd.Long = managedSetupAnswer
			cmd.Flags().VisitAll(func(flag *pflag.Flag) {
				if flag.Name != "help" {
					flag.Hidden = true
				}
			})
		case "doctor":
			cmd.Long = managedSandboxDoctorLong
		case "backends":
			cmd.Long = managedSandboxBackendsLong
		case "run":
			cmd.Long = launcherRunLong
			hide = []string{"context", "no-snapshot"}
			cmd.Flags().Lookup("copy").Usage = "work on a copy of the folder (every run on this computer does)"
		case "start":
			cmd.Long = "Starts a stopped sandbox for a new session on its copy of your project folder.\n" +
				"Your project folder stays unchanged until you review and bring the changes back."
			hide = []string{"no-snapshot", "new-snapshot", "accept-policy-change"}
		case "delete":
			cmd.Short = "Delete your sandboxes with their providers and credentials"
			hide = []string{"keep-snapshot"}
		case "review":
			cmd.Long = `Previews what "sandbox pull" would bring back from the sandbox's copy of your
project folder, flagging files that can run code on this machine. Applies nothing;
with --output json it prints the pull's result.`
		case "undo":
			cmd.Short = "Revert the last pull from a sandbox's copy of your project folder"
			cmd.Long = "Reverts this copy-mode sandbox's last `pull --apply`, after a preview. Edits you\n" +
				"made since stay."
		}
		for _, name := range hide {
			if flag := cmd.Flags().Lookup(name); flag != nil {
				flag.Hidden = true
			}
		}
		managedBackendHelp(cmd)
		if cmd.Name() == "run" || cmd.Name() == "connect" {
			cmd.Flags().Lookup("yes").Usage = "take the defaults at the end of the session (leave the changes in the sandbox for later pull --apply, --branch or --patch-out FILE)"
		}
	}
}

const managedSandboxBackendsLong = `Lists the sandbox backends this DefenseClaw has: whether each is installed, its
version and the releases DefenseClaw supports and whether this platform runs it.
Your organization sets the backend on this computer and whether sandboxes are on;
"defenseclaw sandbox doctor" shows whether they are ready for you.`

// managedBackendHelp words --backend and --all of cmd and its subcommands
// for a managed computer, where the organization's setting decides.
func managedBackendHelp(cmd *cobra.Command) {
	if f := cmd.Flags().Lookup("backend"); f != nil {
		f.Usage = "sandbox backend; your organization sets it on this computer, and your sandbox service refuses another"
	}
	if f := cmd.Flags().Lookup("all"); f != nil {
		f.Usage = "every backend your organization set up on this computer"
	}
	for _, sub := range cmd.Commands() {
		managedBackendHelp(sub)
	}
}

func sandboxPreRun(cmd *cobra.Command, _ []string) error {
	if err := sandboxHostRefusal(runtime.GOOS, runtime.GOARCH, cmd.Annotations[sandboxConfigOptional] == "true"); err != nil &&
		cmd.Annotations[sandboxAnyPlatform] != "true" {
		return cliusage.WithExitCode(managedWindowsSandboxRefusal(err), 3)
	}
	// A nested `sandbox run` inside a sandbox runs the harness natively and
	// needs no configuration (there is none inside the sandbox).
	if cmd.Name() == "run" && os.Getenv(openshell.EnvSandboxID) != "" {
		return nil
	}
	// On a standalone managed computer the caller's own sandbox daemon holds
	// the settings the managed gateway gave it, and sandboxcli talks only to
	// that daemon: no per-user config.yaml is read. A runtime descriptor that
	// cannot be trusted, or root, refuses (never the per-user gateway).
	switch _, err := sandboxHostClient(runtime.GOOS); {
	case err == nil:
		cfg = managedSandboxCommandConfig()
		return nil
	case !errors.Is(err, sandboxapi.ErrNotManagedHost):
		if cmd.Parent() != nil && cmd.Parent().Name() == "pack" && os.Geteuid() == 0 {
			// Root has no sandbox daemon here; name its offline digest
			// command, which `required_pack_digest` needs (GAP-0224).
			platform := map[string]string{"darwin": "macos"}[runtime.GOOS]
			if platform == "" {
				platform = runtime.GOOS
			}
			err = fmt.Errorf("%w; an administrator reads a pack's digest with `%s enterprise %s sandbox pack-digest <pack>`",
				err, managedHostGatewayCommand(), platform)
		}
		return cliusage.WithExitCode(err, 3)
	}
	if err := loadGatewayCommandConfigOnly(); err != nil {
		if cmd.Annotations[sandboxConfigOptional] == "true" {
			cfg = nil
			return nil
		}
		if cmd.Annotations[sandboxConfigDefault] == "true" {
			if _, statErr := os.Stat(config.ConfigPath()); errors.Is(statErr, os.ErrNotExist) {
				cfg = config.DefaultConfig()
				return nil
			}
		}
		return err
	}
	return nil
}

// sandboxHostClient is the client of the caller's sandbox daemon on a
// standalone managed computer; a seam for tests.
var sandboxHostClient = sandboxapi.ClientForHost

// managedSandboxCommandConfig is the configuration the sandbox commands run
// with on a standalone managed computer: the defaults, marked managed, with
// sandboxes on. The daemon decides everything else and refuses what the
// organization turned off.
func managedSandboxCommandConfig() *config.Config {
	c := config.DefaultConfig()
	c.DeploymentMode = string(config.DeploymentModeManagedEnterprise)
	c.Enterprise.Profile = managed.ProfileStandalone
	c.Sandbox.Enabled = true
	if cli := setupModeOpenShellCLI(); cli != "" {
		c.Sandbox.OpenShell.Binary = cli
	}
	return c
}

// setupModeOpenShellCLI is the openshell CLI the account's sandbox daemon
// installed into ~/.local in setup mode (its install record is there), which
// the account's PATH may not hold; "" otherwise, keeping the PATH lookup.
func setupModeOpenShellCLI() string {
	home, err := sandboxAccountHome()
	if err != nil {
		return ""
	}
	if _, err := os.Lstat(filepath.Join(home, filepath.FromSlash(openshell.TarballStateDir), openshell.TarballManifestName)); err != nil {
		return ""
	}
	cli := filepath.Join(home, ".local", "bin", openshell.DefaultBinary)
	if info, err := os.Lstat(cli); err != nil || !info.Mode().IsRegular() {
		return ""
	}
	return cli
}

// sandboxHostRefusal refuses, before any sandbox command runs, a machine
// sandboxes do not run on: an operating system other than Linux and macOS,
// and a Mac that is not Apple silicon, where OpenShell's MicroVM driver
// does not run. cleanup marks teardown, which only removes what an earlier
// setup left, and still runs on such a Mac.
func sandboxHostRefusal(goos, goarch string, cleanup bool) error {
	if err := openshell.CheckPlatform(goos); err != nil {
		return errors.New("OpenShell sandboxes run on Linux and macOS only; Windows and WSL2 are not supported")
	}
	if err := openshell.CheckHost(goos, goarch); err != nil && !cleanup {
		return fmt.Errorf("OpenShell sandboxes do not run on this machine: %s; `defenseclaw sandbox teardown` still removes what an earlier setup left",
			strings.TrimPrefix(err.Error(), "openshell: "))
	}
	return nil
}

// managedWindowsSandboxRefusal adds to the platform refusal on a managed
// Windows computer the one sandbox view there is, the administrator's list
// of the account's registrations: it named no next step (GAP-0523).
func managedWindowsSandboxRefusal(err error) error {
	if _, managed := hookcli.ManagedHostWindowsStandalone(); !managed {
		return err
	}
	return fmt.Errorf("%w. %s", err, windowsManagedStandardUserViewAnswer("The sandbox registrations",
		"enterprise", "windows", "sandbox", "list", "--user", managedHostCurrentAccountName()))
}

// sandboxRunE adapts a command to cobra: it prints the error once, styled,
// and turns harness exit statuses into the process's.
func sandboxRunE(fn func(ctx context.Context, app *sandboxcli.App, cmd *cobra.Command, args []string) error) func(*cobra.Command, []string) error {
	return func(cmd *cobra.Command, args []string) error {
		app := newSandboxApp(cmd)
		var err error
		if f := cmd.Flags().Lookup("backend"); f != nil {
			_, err = app.UseBackend(f.Value.String())
		}
		if err == nil {
			err = fn(cmd.Context(), app, cmd, args)
		}
		if err == nil {
			return nil
		}
		// A refusal on a managed computer reads in the organization's words
		// with the caller's contact, never with a bare reason code.
		err = app.ManagedError(cmd.Context(), err)
		cmd.SilenceErrors = true
		var exit *sandboxcli.ExitError
		var silent *sandboxcli.Silent
		switch {
		case errors.As(err, &exit):
			if exit.Err != nil && !errors.As(exit.Err, &silent) {
				fmt.Fprintln(cmd.ErrOrStderr(), Style("✗", "fg=red", "bold")+" "+exit.Err.Error())
			}
			return cliusage.WithExitCode(err, exit.Code)
		case errors.As(err, &silent):
			return cliusage.WithExitCode(err, 1)
		case errors.Is(err, context.Canceled):
			return cliusage.WithExitCode(err, 130)
		case sandboxcli.IsInterrupted(err):
			// Ctrl-C at a question a command did not explain itself.
			fmt.Fprintln(cmd.ErrOrStderr(), Style("✗", "fg=red", "bold")+" interrupted at a question: what it asked about was not done; run the command again to finish")
			return cliusage.WithExitCode(err, 130)
		}
		var disabled *sandboxcli.DisabledError
		if errors.As(err, &disabled) && sandboxJSONOutput(cmd) {
			// GAP-1817: keep --json machine-readable while sandboxes are off.
			enc := json.NewEncoder(cmd.OutOrStdout())
			enc.SetIndent("", "  ")
			_ = enc.Encode(map[string]any{"enabled": disabled.Enabled, "available": false, "reason": disabled.Message})
		}
		fmt.Fprintln(cmd.ErrOrStderr(), Style("✗", "fg=red", "bold")+" "+err.Error())
		if errors.Is(err, sandboxcli.ErrUnsupported) {
			return cliusage.WithExitCode(err, 3)
		}
		return cliusage.WithExitCode(err, 1)
	}
}

// sandboxJSONOutput reports whether the command was run with --output json
// (or --json).
func sandboxJSONOutput(cmd *cobra.Command) bool {
	f := cmd.Flags().Lookup("output")
	return f != nil && strings.EqualFold(f.Value.String(), "json")
}

func outputFlag(cmd *cobra.Command) *string {
	out := cmd.Flags().StringP("output", "o", "text", "output format: text or json")
	// --json, as on the other status commands (GAP-1247).
	cmd.Flags().AddFlag(&pflag.Flag{
		Name:        "json",
		Usage:       "same as --output json",
		Value:       &jsonOutputValue{out: out},
		DefValue:    "false",
		NoOptDefVal: "true",
	})
	return out
}

// onceString is a string flag given at most once: a second value is
// refused, with more saying what to do instead, where a plain string flag
// kept only the last one without a word (`policy test --host a --host b`
// tested b alone, GAP-0168).
type onceString struct {
	p    *string
	set  bool
	more string
}

func (v *onceString) String() string {
	if v.p == nil {
		return ""
	}
	return *v.p
}

func (v *onceString) Set(s string) error {
	if v.set {
		return errors.New("it takes one value; " + v.more)
	}
	*v.p, v.set = s, true
	return nil
}

func (v *onceString) Type() string { return "string" }

// Replace, Append and GetSlice make it a pflag.SliceValue, which a caller
// that reuses the command tree resets with Replace.
func (v *onceString) Replace(vals []string) error {
	*v.p, v.set = "", false
	if len(vals) > 0 {
		return v.Set(vals[0])
	}
	return nil
}

func (v *onceString) Append(s string) error { return v.Set(s) }

func (v *onceString) GetSlice() []string {
	if !v.set {
		return nil
	}
	return []string{*v.p}
}

// jsonOutputValue is the --json switch: setting it selects --output json.
type jsonOutputValue struct {
	out *string
	set bool
}

func (v *jsonOutputValue) String() string { return strconv.FormatBool(v.set) }

func (v *jsonOutputValue) Set(s string) error {
	b, err := strconv.ParseBool(s)
	if err != nil {
		return err
	}
	v.set = b
	if b {
		*v.out = "json"
	}
	return nil
}

func (v *jsonOutputValue) Type() string { return "bool" }

func parseOutput(s string) (sandboxcli.OutputFormat, error) { return sandboxcli.ParseOutput(s) }

// managedSetupAnswer is what `sandbox setup` says on a managed computer. It
// ran the per-user setup there (Docker group advice, an OpenShell install,
// shell and gateway changes); the organization sets sandboxes up, so there
// is nothing for the user to do (GAP-0249).
const managedSetupAnswer = "your organization sets up sandboxes on this computer, so `sandbox setup` has nothing to do here. " +
	"`defenseclaw sandbox doctor` shows whether sandboxes are ready for you; if not, ask your administrator"

func newSandboxSetupCmd() *cobra.Command {
	var o sandboxcli.SetupOptions
	cmd := &cobra.Command{
		Use:   "setup",
		Short: "One-time setup: OpenShell, bind mounts, telemetry, harnesses, wrappers, images",
		Long: `Checks this machine, installs OpenShell with NVIDIA's installer when you agree and
configures your local OpenShell gateway (backed up and restored by "sandbox teardown"):
on Linux it enables project-folder bind mounts and turns OpenShell's upstream telemetry
off unless you keep it; on a Mac it switches the gateway to OpenShell's MicroVM driver.
Then it records the harnesses, offers shell wrappers and builds the harness images.`,
		Args: cobra.NoArgs,
		RunE: sandboxRunE(func(ctx context.Context, app *sandboxcli.App, _ *cobra.Command, _ []string) error {
			if app.ManagedHost() {
				return &sandboxcli.ExitError{Code: 3, Err: errors.New(managedSetupAnswer)}
			}
			return app.Setup(ctx, o)
		}),
	}
	f := cmd.Flags()
	f.BoolVar(&o.InstallOpenShell, "install", false, "install the backend, or upgrade an older supported release in place (OpenShell: NVIDIA's pinned, sha256-verified installer, which uses sudo on Linux)")
	f.BoolVar(&o.DiscardRecovery, "discard-recovery", false, "Box only: privately archive a stuck setup journal and print its path; review the current config, then run setup --install. The archive may hold the only earlier version 9 config; the config.yaml.v9.bak backup may be older.")
	// The flag of releases before --backend, kept for scripts and the setup
	// wizards: --install with the OpenShell backend.
	f.BoolVar(&o.InstallOpenShell, "install-openshell", false, "same as --install with the OpenShell backend")
	backendFlag(cmd)
	f.BoolVar(&o.NoMounts, "no-mounts", false, "leave bind mounts off (Linux); no Claude Code or Codex sandbox can then start, a --copy run included, and other harnesses run on a copy")
	// A Secure Client computer keeps the usage of main (issue #1092, GAP-0270).
	_ = f.SetAnnotation("no-mounts", secureClientUsageAnnotation, []string{"leave bind mounts off (Linux); every run then works on a copy"})
	f.BoolVar(&o.Wrappers, "wrappers", false, "make the harness commands run sandboxed without asking")
	f.BoolVar(&o.NoWrappers, "no-wrappers", false, "do not offer the shell wrappers")
	f.BoolVar(&o.NonInteractive, "non-interactive", false, "never prompt: take the defaults and skip steps that need consent")
	f.BoolVarP(&o.Yes, "yes", "y", false, "answer every question with its default")
	f.StringSliceVar(&o.Harnesses, "harness", nil, "harness to set up, added to sandbox.harnesses (repeatable; default: sandbox.harnesses, else claude and codex)")
	f.BoolVar(&o.UpstreamTelemetry, "upstream-telemetry", false, "keep OpenShell's anonymous usage telemetry on")
	f.BoolVar(&o.SkipImages, "skip-images", false, "do not build the harness images now (the first run builds them)")
	f.BoolVar(&o.RestartGateway, "restart-gateway", false, "restart the OpenShell gateway to apply its configuration even while sandboxes run on it")
	return cmd
}

func newSandboxDoctorCmd() *cobra.Command {
	var o sandboxcli.DoctorOptions
	cmd := &cobra.Command{
		Use:   "doctor",
		Short: "Check that this machine can run sandboxes",
		Long: `Checks the platform, Landlock, Docker, the OpenShell service, CLI, registration,
version and compute driver (on a Mac, the MicroVM driver: e2fsprogs, its signature,
the sandbox identity and resources), bind mounts, telemetry, ports, the DefenseClaw
daemon, harness images, shell wrappers and the organization policy. Exits 1 when a
check fails, with --output json too and with --json (both print ok=false).`,
		Args: cobra.NoArgs,
		RunE: sandboxRunE(func(ctx context.Context, app *sandboxcli.App, cmd *cobra.Command, _ []string) error {
			out, err := parseOutput(cmd.Flag("output").Value.String())
			if err != nil {
				return err
			}
			o.Output = out
			err = app.RunDoctor(ctx, o)
			if out != sandboxcli.OutputJSON {
				app.StoppedNotices(ctx)
			}
			return err
		}),
	}
	outputFlag(cmd) // also registers --json
	backendFlag(cmd)
	allBackendsFlag(cmd)
	cmd.Flags().BoolVar(&o.Fix, "fix", false, "apply the fixes doctor can make as your user (asks first)")
	cmd.Flags().BoolVarP(&o.Yes, "yes", "y", false, "apply fixes without asking")
	return cmd
}

func newSandboxRunCmd() *cobra.Command {
	var o sandboxcli.RunOptions
	cmd := &cobra.Command{
		Use:   "run <harness> [flags] [-- harness-args...]",
		Short: "Run a harness in a sandbox on this folder",
		Long: `Runs the harness in a new sandbox on the current folder: on Linux (the Docker driver)
live-mounted by default with a pre-session snapshot, or a copy with --copy; on macOS
(the MicroVM driver) every run works on a copy. The harness is claude, codex,
copilot, opencode, kiro, hermes or antigravity (its command, agy,
works too; amp, cursor-agent and devin are not verified yet, so they do not run).
Skip-permissions mode is on by default;
--safe keeps the harness's own prompts. The harness gets your terminal; when it exits
you get a summary, a review of changed files that can run code on your machine, and
the choice to keep or undo the changes (from a copy: to bring them back, or leave them
in the sandbox for later pull --apply, --branch or --patch-out FILE). Arguments after -- go to the harness.

A headless run in the foreground (--prompt, or the harness's own print flag after --)
deletes its sandbox when it ends and nothing is left in it to bring back or undo, as
--rm does; --keep (or sandbox.openshell.keep_headless) keeps it. Interactive sessions and
--detach runs keep their sandbox.`,
		Example: `  defenseclaw sandbox run claude
  defenseclaw sandbox run codex --copy --name fix-tests
  defenseclaw sandbox run claude --detach --prompt "fix the failing tests"
  defenseclaw sandbox run claude --credential STRIPE_API_KEY=api.stripe.com -- --model sonnet`,
		Args: func(cmd *cobra.Command, args []string) error {
			dash := cmd.ArgsLenAtDash()
			before := args
			if dash >= 0 {
				before = args[:dash]
			}
			switch {
			case len(before) == 0:
				return errors.New("name the harness to run, for example: defenseclaw sandbox run claude")
			case len(before) > 1:
				return fmt.Errorf("unexpected argument %q; pass harness arguments after --", before[1])
			}
			return nil
		},
		RunE: sandboxRunE(func(ctx context.Context, app *sandboxcli.App, cmd *cobra.Command, args []string) error {
			o.Harness = args[0]
			if dash := cmd.ArgsLenAtDash(); dash >= 0 {
				o.Args = append([]string(nil), args[dash:]...)
			}
			return app.Run(ctx, o)
		}),
	}
	f := cmd.Flags()
	f.StringVar(&o.Name, "name", "", "sandbox name, at most 19 lowercase letters, digits and '-' (default <folder>-<random>)")
	f.BoolVar(&o.Copy, "copy", false, "work on a copy of the folder with secrets held back; bring changes back with pull --apply (or --branch or --patch-out FILE)")
	f.BoolVar(&o.Safe, "safe", false, "keep the harness's own permission prompts (skip-permissions off)")
	f.StringVar(&o.Pack, "pack", "", "sandbox policy pack (open, balanced, strict, or a custom pack)")
	f.StringVar(&o.Profile, "profile", "", "network profile: open, balanced or strict")
	f.StringArrayVar(&o.Context, "context", nil, "extra folder mounted read-only (repeatable; mount mode only)")
	f.StringArrayVar(&o.Unmask, "unmask", nil, "share a masked secret file or glob with the sandbox (repeatable)")
	f.IntSliceVar(&o.HostPorts, "host-port", nil, "open this localhost port on your machine to the sandbox (repeatable)")
	f.StringArrayVar(&o.Credentials, "credential", nil, "NAME=host[:port]: give the sandbox a placeholder for $NAME that works only against that host (repeatable)")
	f.StringArrayVar(&o.Vault, "vault", nil, "NAME: give the sandbox a placeholder for $NAME from your vault; it works only against the host the vault binds it to (repeatable; see sandbox vault)")
	f.BoolVar(&o.GitHubWrite, "github-write", false, "bind your GitHub token (GH_TOKEN or GITHUB_TOKEN) to api.github.com so gh can call the GitHub API (for example to open pull requests) with everything the token may do; git push over HTTPS is not covered")
	f.BoolVar(&o.NoMCP, "no-mcp", false, "leave the harness's MCP servers behind")
	f.BoolVar(&o.ProcessTree, "process-tree", false, "sample the sandbox's processes every 5 seconds (sandbox ps), even where the pack leaves it off")
	f.BoolVarP(&o.Detach, "detach", "d", false, "run in the background (needs --prompt); follow with sandbox logs -f")
	f.BoolVar(&o.Rm, "rm", false, "delete the sandbox when the session ends")
	f.BoolVar(&o.Keep, "keep", false, "keep the sandbox of a headless run (--prompt), which is otherwise deleted at its end when nothing is left in it to bring back or undo")
	f.StringVarP(&o.Prompt, "prompt", "p", "", "run the harness headless with this prompt")
	f.StringArrayVar(&o.Env, "env", nil, "KEY=VALUE non-secret variable for the sandbox (repeatable)")
	f.StringVar(&o.LLM, "llm", "", "model credential to share: auto, none, anthropic, claude-oauth, openai, bedrock or gemini (default: sandbox.llm, which is auto unless set)")
	f.StringVar(&o.BedrockRegion, "bedrock-region", "", "Amazon Bedrock region for --llm bedrock (default $AWS_REGION, then $AWS_DEFAULT_REGION, then us-east-1)")
	f.BoolVar(&o.NoSnapshot, "no-snapshot", false, "skip the pre-session snapshot (and so undo)")
	f.BoolVar(&o.NoBuild, "no-build", false, "fail instead of building a missing harness image")
	f.BoolVar(&o.New, "new", false, "start a new sandbox even when one already holds this folder")
	f.BoolVar(&o.Refresh, "refresh", false, "when resuming a copy-mode sandbox, copy the folder again")
	f.StringVar(&o.CPU, "cpu", "", "CPU limit, for example 2 or 500m")
	f.StringVar(&o.Memory, "memory", "", "memory limit, for example 4Gi")
	f.BoolVarP(&o.Yes, "yes", "y", false, sessionYesUsage)
	backendFlag(cmd)
	return cmd
}

// sessionYesUsage is the --yes of run and connect: a mount's changes are
// kept, a copy's stay in the sandbox (nothing comes back unreviewed).
const sessionYesUsage = "take the defaults at the end of the session (mount: keep the changes; copy: leave them in the sandbox for later pull --apply, --branch or --patch-out FILE)"

func nameArg(what string) cobra.PositionalArgs {
	return func(_ *cobra.Command, args []string) error {
		if len(args) != 1 {
			return fmt.Errorf("name the %s (see `defenseclaw sandbox list`)", what)
		}
		return nil
	}
}

func newSandboxListCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List sandboxes",
		Args:  cobra.NoArgs,
		RunE: sandboxRunE(func(ctx context.Context, app *sandboxcli.App, cmd *cobra.Command, _ []string) error {
			out, err := parseOutput(cmd.Flag("output").Value.String())
			if err != nil {
				return err
			}
			return app.List(ctx, out)
		}),
	}
	outputFlag(cmd)
	return cmd
}

func newSandboxStatusCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "status [name]",
		Short: "Show the sandbox subsystem, or one sandbox in detail",
		Args:  cobra.MaximumNArgs(1),
		RunE: sandboxRunE(func(ctx context.Context, app *sandboxcli.App, cmd *cobra.Command, args []string) error {
			out, err := parseOutput(cmd.Flag("output").Value.String())
			if err != nil {
				return err
			}
			name := ""
			if len(args) == 1 {
				name = args[0]
			}
			return app.Status(ctx, name, out)
		}),
	}
	outputFlag(cmd)
	return cmd
}

func newSandboxConnectCmd() *cobra.Command {
	var o sandboxcli.ConnectOptions
	cmd := &cobra.Command{
		Use:   "connect <name> [-- harness-args...]",
		Short: "Resume a sandbox: start it if stopped and attach the harness",
		Long: `Resumes a sandbox: starts it when it is stopped and attaches the harness to your
terminal, or with --prompt (or the harness's own print flag after --) runs one prompt
headless, which needs no terminal. A sandbox this command started is stopped again when
the session ends; one that was already running, whose detached run is still going, or
that another session is attached to keeps running. --shell opens a login shell instead,
reviewed at its end like a harness session.`,
		Example: `  defenseclaw sandbox connect myapp-7f3a
  defenseclaw sandbox connect myapp-7f3a --prompt "now add the tests"
  defenseclaw sandbox connect myapp-7f3a --shell`,
		Args: func(cmd *cobra.Command, args []string) error {
			if n := cmd.ArgsLenAtDash(); n == 1 || (n < 0 && len(args) == 1) {
				return nil
			}
			return errors.New("name the sandbox (see `defenseclaw sandbox list`); harness arguments go after --")
		},
		RunE: sandboxRunE(func(ctx context.Context, app *sandboxcli.App, cmd *cobra.Command, args []string) error {
			o.Name = args[0]
			if dash := cmd.ArgsLenAtDash(); dash >= 0 {
				o.Args = args[dash:]
			}
			return app.Connect(ctx, o)
		}),
	}
	cmd.Flags().BoolVar(&o.Shell, "shell", false, "open a shell in the sandbox instead of the harness")
	cmd.Flags().BoolVar(&o.Refresh, "refresh", false, "copy-mode: copy the folder into the sandbox again first")
	cmd.Flags().BoolVar(&o.Rm, "rm", false, "delete the sandbox when the session ends")
	cmd.Flags().BoolVarP(&o.Yes, "yes", "y", false, sessionYesUsage)
	cmd.Flags().StringVarP(&o.Prompt, "prompt", "p", "", "run the harness headless with this prompt")
	return cmd
}

func newSandboxExecCmd() *cobra.Command {
	var o sandboxcli.ExecOptions
	cmd := &cobra.Command{
		Use:   "exec <name> -- <command> [args...]",
		Short: "Run a command in a sandbox",
		Args: func(cmd *cobra.Command, args []string) error {
			if cmd.ArgsLenAtDash() != 1 || len(args) < 2 {
				return errors.New("usage: defenseclaw sandbox exec <name> -- <command> [args...]")
			}
			return nil
		},
		RunE: sandboxRunE(func(ctx context.Context, app *sandboxcli.App, cmd *cobra.Command, args []string) error {
			o.Name, o.Command = args[0], args[1:]
			return app.Exec(ctx, o)
		}),
	}
	cmd.Flags().StringVar(&o.Workdir, "workdir", "", "working directory in the sandbox (default: the project)")
	cmd.Flags().BoolVar(&o.TTY, "tty", false, "allocate a terminal even when this one is not")
	cmd.Flags().BoolVar(&o.NoTTY, "no-tty", false, "never allocate a terminal")
	return cmd
}

func newSandboxStopCmd() *cobra.Command {
	var o sandboxcli.StopOptions
	cmd := &cobra.Command{
		Use:   "stop <name>",
		Short: "Stop a sandbox (it is kept for start or connect)",
		Long: `Stops a sandbox and keeps it for start or connect. When its detached run is still
going, the stop ends it: stop asks first on a terminal (--yes does not). Every stop,
this one or one from the TUI, the macOS app or undo, marks the run interrupted and
keeps its log, so "sandbox logs" still shows it. A MicroVM's disk is synced before
its stop; when that sync fails the MicroVM keeps running, and stop says what a stop
would lose and asks on a terminal (--yes does not answer that): --discard-unsynced
stops it anyway.`,
		Args: nameArg("sandbox"),
		RunE: sandboxRunE(func(ctx context.Context, app *sandboxcli.App, _ *cobra.Command, args []string) error {
			o.Name = args[0]
			return app.Stop(ctx, o)
		}),
	}
	cmd.Flags().BoolVarP(&o.Yes, "yes", "y", false, "stop without asking when a detached run or a session in another terminal is still going")
	cmd.Flags().BoolVar(&o.DiscardUnsynced, "discard-unsynced", false, "stop a MicroVM whose disk could not be synced first, losing what it wrote since its last sync")
	return cmd
}

func newSandboxStartCmd() *cobra.Command {
	var o sandboxcli.StartOptions
	cmd := &cobra.Command{
		Use:   "start <name>",
		Short: "Start a stopped sandbox for a new session",
		Long: `Starts a stopped sandbox for a new session. A mounted project gets a fresh undo
snapshot, unless the folder still holds changes an earlier session made that were
neither undone nor kept at its end (a detached run, or one without a terminal to ask
on): then the earlier undo point stays, so "sandbox undo" still reverts them.
--new-snapshot accepts those changes and takes a fresh snapshot.
For a stopped Box whose repository policy changed since creation,
--accept-policy-change DIGEST validates and uses exactly the reviewed policy.`,
		Args: nameArg("sandbox"),
		RunE: sandboxRunE(func(ctx context.Context, app *sandboxcli.App, _ *cobra.Command, args []string) error {
			return app.Start(ctx, args[0], o)
		}),
	}
	cmd.Flags().BoolVar(&o.NoSnapshot, "no-snapshot", false, "keep the previous session's snapshot instead of taking a new one")
	cmd.Flags().BoolVar(&o.NewSnapshot, "new-snapshot", false,
		"take a new snapshot even if the folder still has an earlier session's changes (undo no longer reverts them)")
	cmd.Flags().StringVar(&o.AcceptPolicyDigest, "accept-policy-change", "",
		"for a stopped Box, use this reviewed repository policy digest (or none if removed)")
	cmd.Flags().BoolVar(&o.EndVM, "end-vm", false,
		"start a MicroVM whose workload completed or failed though its VM still runs: OpenShell ends that VM with no flush first, so what it has not written to its disk is lost")
	return cmd
}

func newSandboxDeleteCmd() *cobra.Command {
	var o sandboxcli.DeleteOptions
	cmd := &cobra.Command{
		Use:   "delete <name>...",
		Short: "Delete sandboxes with their providers, credentials and snapshots",
		Args:  cobra.MinimumNArgs(1),
		RunE: sandboxRunE(func(ctx context.Context, app *sandboxcli.App, _ *cobra.Command, args []string) error {
			o.Names = args
			return app.Delete(ctx, o)
		}),
	}
	cmd.Flags().BoolVarP(&o.Yes, "yes", "y", false, "do not ask")
	cmd.Flags().BoolVar(&o.KeepSnapshot, "keep-snapshot", false, "keep the pre-session snapshot")
	return cmd
}

func newSandboxLogsCmd() *cobra.Command {
	var o sandboxcli.LogsOptions
	cmd := &cobra.Command{
		Use:   "logs <name>",
		Short: "Show the output of a sandbox's detached run",
		Args:  nameArg("sandbox"),
		RunE: sandboxRunE(func(ctx context.Context, app *sandboxcli.App, _ *cobra.Command, args []string) error {
			o.Name = args[0]
			return app.Logs(ctx, o)
		}),
	}
	cmd.Flags().BoolVarP(&o.Follow, "follow", "f", false, "keep following the output")
	cmd.Flags().IntVarP(&o.Lines, "lines", "n", 200, "lines to show")
	return cmd
}

func newSandboxDestinationsCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "destinations <name>",
		Short: "List the hosts a sandbox reached or tried to reach, its model APIs and any shadow AI",
		Args:  nameArg("sandbox"),
		RunE: sandboxRunE(func(ctx context.Context, app *sandboxcli.App, cmd *cobra.Command, args []string) error {
			out, err := parseOutput(cmd.Flag("output").Value.String())
			if err != nil {
				return err
			}
			return app.Destinations(ctx, args[0], out)
		}),
	}
	outputFlag(cmd)
	return cmd
}

func newSandboxActivityCmd() *cobra.Command {
	var o sandboxcli.ActivityOptions
	cmd := &cobra.Command{
		Use:   "activity",
		Short: "Show the live activity feed: destinations, blocks, asks, tool blocks, findings",
		Args:  cobra.NoArgs,
		RunE: sandboxRunE(func(ctx context.Context, app *sandboxcli.App, cmd *cobra.Command, _ []string) error {
			out, err := parseOutput(cmd.Flag("output").Value.String())
			if err != nil {
				return err
			}
			o.Output = out
			return app.Activity(ctx, o)
		}),
	}
	outputFlag(cmd)
	cmd.Flags().StringVar(&o.Sandbox, "sandbox", "", "only this sandbox")
	cmd.Flags().BoolVarP(&o.Follow, "follow", "f", false, "keep following the feed")
	cmd.Flags().Uint64Var(&o.Since, "since", 0, "start after this event sequence number")
	return cmd
}

func newSandboxUndoCmd() *cobra.Command {
	var o sandboxcli.UndoOptions
	cmd := &cobra.Command{
		Use:   "undo <name>",
		Short: "Restore the project folder to its pre-session snapshot",
		Long: "Restore a mounted project folder to its pre-session snapshot, after a preview. Files git ignores\n" +
			"(dependency directories, build output) have no copy in the snapshot: undo deletes what the session\n" +
			"wrote to Python bytecode caches and names the rest, with what to do about them, unless\n" +
			"sandbox.workdir.undo_ignored has the snapshot keep a copy of node_modules, .venv and the like,\n" +
			"which undo then restores.\n\n" +
			"For a copy-mode sandbox (every sandbox on macOS), undo reverts its last `pull --apply` instead; edits you\n" +
			"made since stay.",
		Args: nameArg("sandbox"),
		RunE: sandboxRunE(func(ctx context.Context, app *sandboxcli.App, cmd *cobra.Command, args []string) error {
			out, err := parseOutput(cmd.Flag("output").Value.String())
			if err != nil {
				return err
			}
			o.Name, o.Output = args[0], out
			return app.Undo(ctx, o)
		}),
	}
	outputFlag(cmd)
	cmd.Flags().BoolVarP(&o.Yes, "yes", "y", false, "do not ask after the preview")
	cmd.Flags().BoolVar(&o.Preview, "preview", false, "only show what undo would change")
	cmd.Flags().BoolVar(&o.Restart, "restart", false, "start the sandbox again afterwards")
	cmd.Flags().BoolVar(&o.KeepRefs, "keep-refs", false, "leave branches and tags as the session left them")
	return cmd
}

func newSandboxReviewCmd() *cobra.Command {
	var o sandboxcli.ReviewOptions
	cmd := &cobra.Command{
		Use:   "review <name>",
		Short: "Review the session's changes, flagging files that can run code on this machine",
		Long: `Reviews what changed in a mounted project since its pre-session snapshot, flagging
files that can run code on this machine. For a copy-mode sandbox (every sandbox on
macOS) it previews what "sandbox pull" would bring back and applies nothing; with
--output json it prints the pull's result.`,
		Args: nameArg("sandbox"),
		RunE: sandboxRunE(func(ctx context.Context, app *sandboxcli.App, cmd *cobra.Command, args []string) error {
			out, err := parseOutput(cmd.Flag("output").Value.String())
			if err != nil {
				return err
			}
			o.Name, o.Output = args[0], out
			return app.Review(ctx, o)
		}),
	}
	outputFlag(cmd)
	cmd.Flags().BoolVar(&o.Diff, "diff", false, "print the unified diff too")
	return cmd
}

func newSandboxApprovalsCmd() *cobra.Command {
	var o sandboxcli.ApprovalsOptions
	cmd := &cobra.Command{
		Use:   "approvals",
		Short: "List the asks waiting for you (doors into your machine or network)",
		Args:  cobra.NoArgs,
		RunE: sandboxRunE(func(ctx context.Context, app *sandboxcli.App, cmd *cobra.Command, _ []string) error {
			out, err := parseOutput(cmd.Flag("output").Value.String())
			if err != nil {
				return err
			}
			o.Output = out
			return app.Approvals(ctx, o)
		}),
	}
	outputFlag(cmd)
	cmd.Flags().StringVar(&o.Sandbox, "sandbox", "", "only this sandbox")
	cmd.Flags().BoolVar(&o.Watch, "watch", false, "keep watching for new asks")
	return cmd
}

func newSandboxDecideCmd(approve bool) *cobra.Command {
	var o sandboxcli.DecideOptions
	use, short := "reject <name> <id>", "Reject an ask"
	if approve {
		use, short = "approve <name> <id>", "Approve an ask"
	}
	cmd := &cobra.Command{
		Use:   use,
		Short: short,
		Args:  cobra.ExactArgs(2),
		RunE: sandboxRunE(func(ctx context.Context, app *sandboxcli.App, _ *cobra.Command, args []string) error {
			o.Sandbox, o.ID, o.Approve = args[0], args[1], approve
			return app.Decide(ctx, o)
		}),
	}
	cmd.Flags().BoolVar(&o.Always, "always", false, "keep the decision for future sandboxes")
	cmd.Flags().StringVar(&o.Reason, "reason", "", "note recorded with the decision")
	return cmd
}

func newSandboxUnblockCmd() *cobra.Command {
	var o sandboxcli.UnblockOptions
	cmd := &cobra.Command{
		Use:   "unblock <host>",
		Short: "Lift an egress block for one sandbox or for every sandbox",
		Long: `Lifts a block of the blocklist feed or of the profile's default (IP addresses under
open, hosts off the allowlist under balanced) for one sandbox (--sandbox NAME) or for
every sandbox (--always). With --always, --sandbox NAME names the sandbox whose policy
checks the unblock; on a managed computer, which keeps it for you through one of your
sandboxes, your only sandbox is used without it. It cannot lift a block-list entry: remove your own with
` + "`defenseclaw sandbox policy block --remove HOST`" + `; a pack's, the repository
policy's (.defenseclaw/sandbox.yaml) and your organization's stay. Nor does it open
a private network (add the exact host to sandbox.egress.allow), this machine (run
the sandbox with --host-port PORT) or a cloud metadata or link-local address.`,
		Args: cobra.ExactArgs(1),
		RunE: sandboxRunE(func(ctx context.Context, app *sandboxcli.App, _ *cobra.Command, args []string) error {
			o.Host = args[0]
			return app.Unblock(ctx, o)
		}),
	}
	cmd.Flags().StringVar(&o.Sandbox, "sandbox", "", "unblock for this sandbox only (with --always: the sandbox whose policy checks it)")
	cmd.Flags().BoolVar(&o.Always, "always", false, "unblock for every sandbox from now on")
	return cmd
}

func newSandboxPullCmd() *cobra.Command {
	var o sandboxcli.PullOptions
	cmd := &cobra.Command{
		Use:   "pull <name>",
		Short: "Bring a copy-mode sandbox's work back (3-way apply, a branch, or a patch)",
		Long: `Brings a copy-mode sandbox's work back after a review: --apply merges it into your
working tree (3-way), --branch puts it on branch dc/<name>, --patch-out writes a patch.
When --apply cannot merge (a conflict, or git older than 2.38), your working tree is
left as it was, the changes go to branch dc/<name> and a patch instead, and pull exits
with status 4.`,
		Args: nameArg("sandbox"),
		RunE: sandboxRunE(func(ctx context.Context, app *sandboxcli.App, cmd *cobra.Command, args []string) error {
			out, err := parseOutput(cmd.Flag("output").Value.String())
			if err != nil {
				return err
			}
			o.Name, o.Output = args[0], out
			return app.Pull(ctx, o)
		}),
	}
	outputFlag(cmd)
	f := cmd.Flags()
	f.BoolVar(&o.Apply, "apply", false, "merge the changes into your working tree (3-way)")
	f.BoolVar(&o.Branch, "branch", false, "put the changes on branch dc/<name>")
	f.StringVar(&o.BranchAs, "branch-name", "", "put the changes on this branch")
	f.StringVar(&o.PatchOut, "patch-out", "", "write the changes to this patch file")
	f.BoolVar(&o.Force, "force", false, "override blocking review gates, an existing branch or patch file")
	f.BoolVar(&o.AcceptSensitive, "accept-sensitive", false, "bring back changes that can run code on this machine")
	return cmd
}

func policyFlags(cmd *cobra.Command, o *sandboxcli.PolicyOptions) {
	f := cmd.Flags()
	f.StringVar(&o.Sandbox, "sandbox", "", "the policy of this sandbox")
	f.StringVar(&o.Harness, "harness", "", "resolve for this harness")
	f.StringVar(&o.Pack, "pack", "", "resolve with this pack")
	f.StringVar(&o.Profile, "profile", "", "resolve with this profile")
	f.BoolVar(&o.Copy, "copy", false, "resolve for a copy-mode run")
	f.BoolVar(&o.Safe, "safe", false, "resolve for a --safe run")
	f.StringArrayVar(&o.Unmask, "unmask", nil, "resolve with these --unmask globs")
}

func newSandboxPolicyCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "policy",
		Short: "Show, explain and adjust the sandbox policy",
	}
	for _, explain := range []bool{false, true} {
		var o sandboxcli.PolicyOptions
		sub := &cobra.Command{
			Use:   "show",
			Short: "Show the effective sandbox policy",
			Args:  cobra.NoArgs,
		}
		if explain {
			sub.Use, sub.Short = "explain", "Show every resolved setting and where it comes from (pack, config, flag, organization)"
		}
		explain := explain
		sub.RunE = sandboxRunE(func(ctx context.Context, app *sandboxcli.App, cmd *cobra.Command, _ []string) error {
			out, err := parseOutput(cmd.Flag("output").Value.String())
			if err != nil {
				return err
			}
			o.Output = out
			if explain {
				return app.PolicyExplain(ctx, o)
			}
			return app.PolicyShow(ctx, o)
		})
		outputFlag(sub)
		policyFlags(sub, &o)
		backendFlag(sub)
		if explain {
			sub.Flags().BoolVar(&o.Sources, "sources", false, "on a managed computer, say where each value of your policy comes from")
		} else {
			sub.Flags().BoolVar(&o.Rendered, "rendered", false, "print the backend-native policy the sandbox runs with now, as the backend holds it (needs --sandbox)")
		}
		cmd.AddCommand(sub)
	}
	var to sandboxcli.PolicyTestOptions
	test := &cobra.Command{
		Use:   "test",
		Short: "Show what the egress policy decides for a destination, the rule and where it comes from",
		Long: `Show what the egress policy decides for a destination: allowed or blocked, the rule
of the egress proxy's order that decides, and the setting that holds it. It asks the
same decider the egress proxy uses. --sandbox tests that sandbox's policy (its
unblocks included); otherwise --pack, --profile and --harness resolve the policy a
run in this folder would get, without the daemon. --fixture checks a YAML or JSON
list of {host, port, binary, expect: allow|block, rule} and exits 1 on any mismatch.`,
		Args:        cobra.NoArgs,
		Annotations: map[string]string{sandboxConfigDefault: "true"},
		RunE: sandboxRunE(func(ctx context.Context, app *sandboxcli.App, cmd *cobra.Command, _ []string) error {
			out, err := parseOutput(cmd.Flag("output").Value.String())
			if err != nil {
				return err
			}
			to.Output = out
			return app.PolicyTest(ctx, to)
		}),
	}
	outputFlag(test)
	tf := test.Flags()
	tf.StringVar(&to.Sandbox, "sandbox", "", "test this sandbox's policy (its unblocks included)")
	tf.StringVar(&to.Pack, "pack", "", "resolve with this pack")
	tf.StringVar(&to.Profile, "profile", "", "resolve with this profile")
	tf.StringVar(&to.Harness, "harness", "", "resolve for this harness")
	tf.Var(&onceString{p: &to.Host, more: "list several destinations with --fixture FILE"}, "host",
		"the destination host (or host:port), given once (list several with --fixture)")
	tf.IntVar(&to.Port, "port", 0, "the destination port (0: any port the policy carries)")
	tf.StringVar(&to.Binary, "binary", "", "the program that connects (shown in the report)")
	tf.StringVar(&to.Fixture, "fixture", "", "check every destination of this YAML or JSON list; exit 1 on a mismatch")
	backendFlag(test)
	cmd.AddCommand(test)
	var so sandboxcli.SuggestOptions
	suggest := &cobra.Command{
		Use:   "suggest",
		Short: "Suggest a pack (balanced plus what sandboxes reached) from their recorded destinations",
		Long: `Record, then lock: read the destinations your sandboxes reached (kept across daemon
restarts and stops) and suggest a pack that extends balanced with every host they
reached that balanced's curated allowlist does not cover. Hosts only ever refused,
shadow AI, hosts on the blocklist feed and the sandbox's own model provider and
--credential endpoints are listed apart, not suggested. --pack-out writes the pack
to a new file, --diff shows what it changes against the effective policy. Nothing
is applied.`,
		Args: cobra.NoArgs,
		RunE: sandboxRunE(func(ctx context.Context, app *sandboxcli.App, cmd *cobra.Command, _ []string) error {
			out, err := parseOutput(cmd.Flag("output").Value.String())
			if err != nil {
				return err
			}
			so.Output = out
			return app.PolicySuggest(ctx, so)
		}),
	}
	outputFlag(suggest)
	suggest.Flags().StringVar(&so.Sandbox, "sandbox", "", "only this sandbox's destinations")
	suggest.Flags().StringVar(&so.PackOut, "pack-out", "", "write the suggested pack (extends balanced) to this new file")
	suggest.Flags().BoolVar(&so.Diff, "diff", false, "show what the suggested pack changes against the effective policy")
	cmd.AddCommand(suggest)
	for _, list := range []string{"allow", "block"} {
		list := list
		short := "Allow a destination under your sandbox policy"
		if list == "block" {
			short = "Block a destination under your sandbox policy"
		}
		var remove bool
		var decisionSandbox string
		edit := &cobra.Command{
			Use:   list + " <host>...",
			Short: short,
			Args:  cobra.MinimumNArgs(1),
			RunE: sandboxRunE(func(ctx context.Context, app *sandboxcli.App, _ *cobra.Command, args []string) error {
				if app.ManagedHost() {
					if remove {
						return errors.New("removing a saved managed decision is not available; contact your administrator")
					}
					return app.ManagedPolicyDecision(ctx, list, args, decisionSandbox)
				}
				if decisionSandbox != "" {
					return errors.New("--sandbox is for managed computers")
				}
				if remove {
					return app.PolicyRemove(ctx, list, args)
				}
				return app.PolicyEdit(ctx, list, args)
			}),
		}
		edit.Flags().BoolVar(&remove, "remove", false, "remove the hosts from sandbox.egress."+list+" instead")
		edit.Flags().StringVar(&decisionSandbox, "sandbox", "", "on a managed computer, use this sandbox's policy to check the decision")
		cmd.AddCommand(edit)
	}
	return cmd
}

func newSandboxPackCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "pack",
		Short: "Inspect sandbox policy packs",
	}
	list := &cobra.Command{
		Use:         "list",
		Short:       "List the built-in and custom packs with their sha256 digests",
		Args:        cobra.NoArgs,
		Annotations: map[string]string{sandboxConfigDefault: "true"},
		RunE: sandboxRunE(func(_ context.Context, app *sandboxcli.App, cmd *cobra.Command, _ []string) error {
			out, err := parseOutput(cmd.Flag("output").Value.String())
			if err != nil {
				return err
			}
			return app.PackList(sandboxcli.PackOptions{Output: out})
		}),
	}
	outputFlag(list)
	show := &cobra.Command{
		Use:         "show <pack>",
		Short:       "Print a pack and its sha256 digest (for openshell.admin.required_pack_digest)",
		Args:        cobra.ExactArgs(1),
		Annotations: map[string]string{sandboxConfigDefault: "true"},
		RunE: sandboxRunE(func(_ context.Context, app *sandboxcli.App, cmd *cobra.Command, args []string) error {
			out, err := parseOutput(cmd.Flag("output").Value.String())
			if err != nil {
				return err
			}
			return app.PackShow(args[0], sandboxcli.PackOptions{Output: out})
		}),
	}
	outputFlag(show)
	validate := &cobra.Command{
		Use:         "validate <path>",
		Short:       "Validate a pack file strictly",
		Args:        cobra.ExactArgs(1),
		Annotations: map[string]string{sandboxConfigDefault: "true"},
		RunE: sandboxRunE(func(_ context.Context, app *sandboxcli.App, _ *cobra.Command, args []string) error {
			return app.PackValidate(args[0])
		}),
	}
	backendFlag(validate)
	cmd.AddCommand(list, show, validate)
	return cmd
}

func newSandboxImageCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "image",
		Short: "Build, list, prune and remove the harness images",
	}
	var bo sandboxcli.ImageBuildOptions
	build := &cobra.Command{
		Use:   "build [harness...]",
		Short: "Build and hook-verify harness images (default: the configured harnesses)",
		RunE: sandboxRunE(func(ctx context.Context, app *sandboxcli.App, _ *cobra.Command, args []string) error {
			bo.Harnesses = args
			return app.ImageBuild(ctx, bo)
		}),
	}
	build.Flags().BoolVar(&bo.Force, "force", false, "rebuild even when a verified image is current")
	build.Flags().BoolVar(&bo.Verbose, "verbose", false, "stream the docker build output")
	list := &cobra.Command{
		Use:   "list",
		Short: "List the harness images",
		Args:  cobra.NoArgs,
		RunE: sandboxRunE(func(ctx context.Context, app *sandboxcli.App, cmd *cobra.Command, _ []string) error {
			out, err := parseOutput(cmd.Flag("output").Value.String())
			if err != nil {
				return err
			}
			return app.ImageList(ctx, out)
		}),
	}
	outputFlag(list)
	var dryRun bool
	prune := &cobra.Command{
		Use:   "prune",
		Short: "Remove superseded harness images",
		Args:  cobra.NoArgs,
		RunE: sandboxRunE(func(ctx context.Context, app *sandboxcli.App, _ *cobra.Command, _ []string) error {
			return app.ImagePrune(ctx, dryRun)
		}),
	}
	prune.Flags().BoolVar(&dryRun, "dry-run", false, "only show what would be removed")
	var ro sandboxcli.ImageRemoveOptions
	rm := &cobra.Command{
		Use:   "rm <harness>...",
		Short: "Remove the harnesses' images (on a MicroVM gateway also their disks)",
		Long: `Removes the images DefenseClaw built for the named harnesses under this data
directory: the harness images and, on the MicroVM driver, the run images and
aliases made from them, and forgets their records. On a MicroVM gateway (a Mac,
or Linux on the vm driver) it also removes the MicroVM disks OpenShell prepared
from them (about 5 GB each), once Docker no longer has their images; that needs
the DefenseClaw daemon's list of sandboxes.
It refuses, removing nothing, while a sandbox is recorded with one of the
images: delete that sandbox first. The next run of the harness builds its image
again.`,
		Args: cobra.MinimumNArgs(1),
		RunE: sandboxRunE(func(ctx context.Context, app *sandboxcli.App, _ *cobra.Command, args []string) error {
			ro.Harnesses = args
			return app.ImageRemove(ctx, ro)
		}),
	}
	rm.Flags().BoolVarP(&ro.Yes, "yes", "y", false, "do not ask")
	rm.Flags().BoolVar(&ro.DryRun, "dry-run", false, "only show what would be removed")
	cmd.AddCommand(build, list, prune, rm)
	return cmd
}

func newSandboxStageImagesCmd() *cobra.Command {
	var dir string
	cmd := &cobra.Command{
		Use:   "stage-images",
		Short: "Import offline sandbox images and a pinned harness binary",
		Args:  cobra.NoArgs,
		RunE: sandboxRunE(func(ctx context.Context, app *sandboxcli.App, _ *cobra.Command, _ []string) error {
			return app.StageImages(ctx, dir)
		}),
	}
	cmd.Flags().StringVar(&dir, "from", "", "absolute directory with base.tar, supervisor.tar, sandbox.tar and optional claude-ARCH")
	_ = cmd.MarkFlagRequired("from")
	return cmd
}

func newSandboxWrapperCmd(enable bool) *cobra.Command {
	var o sandboxcli.WrapperOptions
	use, short := "disable <harness>", "Stop the harness command from running sandboxed (removes the shell wrapper)"
	if enable {
		use, short = "enable <harness>", "Make the harness command run sandboxed (a marked block in your shell rc)"
	}
	cmd := &cobra.Command{
		Use:   use,
		Short: short,
		Args:  cobra.ExactArgs(1),
		RunE: sandboxRunE(func(_ context.Context, app *sandboxcli.App, _ *cobra.Command, args []string) error {
			o.Harness = args[0]
			if enable {
				return app.Enable(o)
			}
			return app.Disable(o)
		}),
	}
	cmd.Flags().StringVar(&o.Shell, "shell", "", "bash, zsh or fish (default: $SHELL)")
	cmd.Flags().StringVar(&o.RC, "rc", "", "rc file to edit (default: the shell's)")
	return cmd
}

// backendFlag registers --backend, which sandboxRunE resolves
// (sandboxcli.App.UseBackend) before the command runs.
func backendFlag(cmd *cobra.Command) {
	cmd.Flags().String("backend", "", "sandbox backend: "+strings.Join(sandboxbackend.Names(), " or ")+
		" (default: sandbox.backend, else "+sandboxbackend.Default+")")
}

// allBackendsFlag registers --all on doctor and teardown: every backend set
// up on this computer, which with one backend set up is the one the
// command works on without it.
func allBackendsFlag(cmd *cobra.Command) {
	cmd.Flags().Bool("all", false, "every backend set up on this computer")
	cmd.MarkFlagsMutuallyExclusive("backend", "all")
}

const sandboxBackendsLong = `Lists the sandbox backends this DefenseClaw has: whether each is installed, its
version and the releases DefenseClaw supports, whether this platform runs it (and
why not), whether sandboxes are on with it, and what it can do. It runs only the
backend's own version command: no daemon, network or container.`

func newSandboxBackendsCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:         "backends",
		Short:       "List the sandbox backends: installed, supported here, enabled",
		Long:        sandboxBackendsLong,
		Args:        cobra.NoArgs,
		Annotations: map[string]string{sandboxConfigOptional: "true", sandboxAnyPlatform: "true"},
		RunE: sandboxRunE(func(ctx context.Context, app *sandboxcli.App, cmd *cobra.Command, _ []string) error {
			out, err := parseOutput(cmd.Flag("output").Value.String())
			if err != nil {
				return err
			}
			return app.Backends(ctx, sandboxcli.BackendsOptions{Output: out})
		}),
	}
	outputFlag(cmd)
	return cmd
}

func newSandboxTeardownCmd() *cobra.Command {
	var o sandboxcli.TeardownOptions
	cmd := &cobra.Command{
		Use:   "teardown",
		Short: "Remove every DefenseClaw sandbox, provider, profile, image, gateway change and wrapper",
		Long: `Deletes DefenseClaw's sandboxes, OpenShell providers and provider profiles and its
harness images, restores the OpenShell gateway configuration that setup changed (when
nobody changed it since), removes the shell wrappers and turns sandbox.enabled off.
OpenShell itself stays installed. "defenseclaw uninstall" runs it.`,
		Args:        cobra.NoArgs,
		Annotations: map[string]string{sandboxConfigOptional: "true"},
		RunE: sandboxRunE(func(ctx context.Context, app *sandboxcli.App, _ *cobra.Command, _ []string) error {
			return app.Teardown(ctx, o)
		}),
	}
	cmd.Flags().BoolVarP(&o.Yes, "yes", "y", false, "do not ask")
	cmd.Flags().BoolVar(&o.DryRun, "dry-run", false, "only show what would be removed")
	cmd.Flags().BoolVar(&o.KeepImages, "keep-images", false, "keep the harness images")
	backendFlag(cmd)
	allBackendsFlag(cmd)
	return cmd
}

func init() {
	sandboxCmd.AddCommand(
		newSandboxSetupCmd(), newSandboxDoctorCmd(), newSandboxBackendsCmd(), newSandboxRunCmd(), newSandboxListCmd(), newSandboxStatusCmd(),
		newSandboxConnectCmd(), newSandboxExecCmd(), newSandboxStopCmd(), newSandboxStartCmd(), newSandboxDeleteCmd(),
		newSandboxLogsCmd(), newSandboxActivityCmd(), newSandboxDestinationsCmd(), newSandboxUndoCmd(), newSandboxReviewCmd(),
		newSandboxApprovalsCmd(), newSandboxDecideCmd(true), newSandboxDecideCmd(false), newSandboxUnblockCmd(),
		newSandboxPullCmd(), newSandboxPolicyCmd(), newSandboxPackCmd(), newSandboxImageCmd(), newSandboxStageImagesCmd(), newSandboxVaultCmd(),
		newSandboxWrapperCmd(true), newSandboxWrapperCmd(false), newSandboxTeardownCmd(),
	)
	rootCmd.AddCommand(sandboxCmd)
	sandboxCmd.SetHelpFunc(sandboxHelp)
}
