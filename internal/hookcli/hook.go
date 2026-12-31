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

package hookcli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/defenseclaw/defenseclaw/internal/cliusage"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/connectorsurface"
	"github.com/defenseclaw/defenseclaw/internal/envvars"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector/hookexec"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"github.com/defenseclaw/defenseclaw/internal/pathidentity"
	"github.com/defenseclaw/defenseclaw/internal/safefile"
	"github.com/defenseclaw/defenseclaw/internal/useridentity"
	"github.com/defenseclaw/defenseclaw/internal/winpath"
)

// NewHookCmd builds the hidden `hook` subcommand the agent runtime invokes per
// event. On Windows most agents invoke the native launcher directly. Cursor's
// PowerShell transport instead uses a generated adapter and this command's
// validated --input-file path because its object pipeline cannot preserve JSON
// on native stdin. Both paths forward the event to the local gateway and shape
// the agent-native stdout + exit code. It is hidden because it is a
// machine-facing entrypoint, not something a human runs directly.
func NewHookCmd() *cobra.Command {
	var (
		connector         string
		event             string
		hookContractID    string
		hookSurface       string
		codexReviewTeamID string
		codexReviewData   string
		apiAddr           string
		failMode          string
		inputFile         string
		enterpriseManaged bool
		foreignHookCheck  bool
		executionProbe    bool
	)

	cmd := &cobra.Command{
		Use:    "hook",
		Short:  "Run an agent guardrail hook (invoked by the agent runtime)",
		Hidden: true,
		Args: func(cmd *cobra.Command, args []string) error {
			return hookFailure(HookFailureContext{Connector: connector}, cobra.NoArgs(cmd, args))
		},
		// The hook is a short-lived per-event subprocess. Skip the daemon's
		// PersistentPreRunE/PostRun (config load and audit store open):
		// they are slow, can fail when the gateway is mid-setup, and would
		// hold the audit DB on every keystroke an agent makes.
		PersistentPreRunE: func(*cobra.Command, []string) error { return nil },
		PersistentPostRun: func(*cobra.Command, []string) {},
		RunE: func(cmd *cobra.Command, _ []string) error {
			defer RecoverHookPanic()
			if err := validateHookSurface(connector, hookSurface); err != nil {
				return hookFailure(HookFailureContext{Connector: connector}, err)
			}
			if executionProbe {
				if connector != "hermes" || event != "" || hookContractID != "" || hookSurface != "" ||
					apiAddr != "" || failMode != "" || inputFile != "" || enterpriseManaged || foreignHookCheck || codexReviewTeamID != "" || codexReviewData != "" {
					return fmt.Errorf("hermes execution probe requires the exact registered command")
				}
				// cmd/defenseclaw-hook reaches this only after the protected
				// runtime is active. A disabled stable launcher returns no proof.
				_, err := io.WriteString(cmd.OutOrStdout(), "defenseclaw-execution-probe-ok\n")
				return err
			}
			if foreignHookCheck {
				// The standalone Amp and OpenCode plugins ask for the
				// foreign-hook guard's decision only; nothing is sent to
				// the gateway.
				os.Exit(RunForeignHookCheck(connector, os.Stdin, os.Stdout))
				return nil
			}
			if !enterpriseManaged && implicitEnterpriseManagedHook() {
				enterpriseManaged = true
			}
			nativeReview := codexReviewTeamID != "" || codexReviewData != ""
			if nativeReview {
				if runtime.GOOS != "darwin" || connector != "codex" || event != "PreToolUse" || enterpriseManaged {
					return hookFailure(HookFailureContext{Connector: connector}, fmt.Errorf("native review requires a per-user macOS Codex PreToolUse hook"))
				}
				if codexReviewTeamID == "" || !filepath.IsAbs(codexReviewData) || filepath.Clean(codexReviewData) != codexReviewData || !numericLoopbackEndpoint(apiAddr) {
					return hookFailure(HookFailureContext{Connector: connector}, fmt.Errorf("native review requires a pinned signing team, data directory and loopback gateway address"))
				}
			}
			if enterpriseManaged && runtime.GOOS == "windows" {
				// Keep managed diagnostics off the agent-visible streams when
				// the hook runs through this binary instead of
				// defenseclaw-hook.exe (which installed them already): the
				// agent shows hook stderr, and Claude Code makes it the block
				// message. Unix hooks keep their stderr diagnostics; they
				// have no platform record to send them to.
				hookexec.InstallManagedHookDiagnosticSinks()
			}
			// Read once per call, and used for the start, the watchdog and the
			// options alike (also on the Cursor --input-file path): it looks
			// at the machine's install and service, and two reads could
			// disagree during a Secure Client install (GAP-0648 review 3 L1).
			secureClient := enterpriseManaged && SecureClientHost()
			startedAt := hookInvocationStart(secureClient)
			// At the answer deadline of a tool call the hook writes its
			// fail-closed answer and ends, even while its own work is held
			// up (GAP-0155).
			exit := func(code int) { HookProcessExit(code) }
			// The watchdog is armed before the runtime resolution below,
			// which can itself take seconds on a stalled host.
			var stdin io.Reader
			var watchdog *hookexec.AnswerWatchdog
			if inputFile == "" {
				stdin, watchdog = armHookAnswerWatchdog(connector, event, failMode, hookSurface, enterpriseManaged, secureClient, startedAt, exit, codexReviewData)
			}
			if enterpriseManaged && prepareEnterpriseManagedHookRuntime(connector) {
				endHookBeforeRun(watchdog)
				return nil
			}
			if copilotCLIRunsVSCodeLocalHook(connector, hookSurface, enterpriseManaged) {
				endHookBeforeRun(watchdog)
				return nil
			}
			var opts hookexec.Options
			if nativeReview {
				opts = hookexec.Options{
					Connector: connector, Event: event, APIAddr: apiAddr,
					Home: codexReviewData, HookDir: filepath.Join(codexReviewData, "hooks"),
					FailMode: "closed", StrictAvailability: true,
					CodexNativeReviewTeamID: codexReviewTeamID, CodexNativeReviewBound: true,
					CodexNativeReviewStillEnabled: func() bool {
						cfg, dir, err := LoadHookRuntimeConfig(hookRuntimeConfigPath(codexReviewData))
						return err == nil && cfg != nil && pathidentity.Same(dir, codexReviewData) &&
							cfg.Connectors.Codex.NativeReviewTeamID == codexReviewTeamID
					},
				}
			} else {
				opts = buildHookOptionsForCall(connector, event, apiAddr, failMode, enterpriseManaged, secureClient)
			}
			opts.StartedAt = startedAt
			opts.Exit = exit
			opts.AnswerWatchdog = watchdog
			if stdin != nil {
				opts.Stdin = stdin
			}
			opts.HookContractID = hookContractID
			opts.HookSurface = strings.TrimSpace(hookSurface)
			// Only the standalone binary explains an unenrolled account.
			opts.ExplainUnenrolledAccount = enterpriseManaged && implicitEnterpriseManagedHook()
			if secureClient {
				opts.MCPDestination = agentInspectMCPDestination
			}
			if enterpriseManaged {
				opts.AssetFacts = hookAssetFacts
			}
			var input *os.File
			if inputFile != "" {
				if runtime.GOOS != "windows" || connector != "cursor" {
					return hookFailure(HookFailureContext{Connector: connector}, fmt.Errorf("--input-file is only supported for the Cursor Windows hook adapter"))
				}
				var err error
				input, err = OpenCursorHookInputFile(opts.HookDir, inputFile)
				if err != nil {
					return hookFailure(HookFailureContext{Connector: connector, managed: enterpriseManaged}, err)
				}
				opts.Stdin = input
			}
			applyHostEnterpriseForeignHookGuard(&opts)
			applyCoworkContext(&opts)
			// hookexec returns the connector-native process status after writing
			// any structured decision. os.Exit is required because cobra
			// collapses RunE outcomes to 0/1.
			code := hookexec.Run(cmd.Context(), opts)
			if input != nil {
				// Preserve hookexec's exact allow/block exit code after it has
				// emitted the vendor response. Process exit also releases the
				// read handle if an unusual filesystem reports a close error.
				_ = input.Close()
			}
			HookProcessExit(code)
			return nil
		},
	}

	cmd.Flags().StringVar(&connector, "connector", "", "connector name (e.g. claudecode, codex, amp, cursor)")
	cmd.Flags().StringVar(&event, "event", "", "agent hook event name (selects the request deadline; inferred when omitted)")
	cmd.Flags().StringVar(&hookContractID, "hook-contract", "", "installer-bound connector hook contract")
	cmd.Flags().StringVar(&hookSurface, "hook-surface", "", "hook dialect the invoking hook configuration speaks (per connector; kiro: v3, copilot: vscode-local)")
	cmd.Flags().StringVar(&codexReviewTeamID, "codex-native-review-team-id", "", "pin the macOS Action Review app signing team for Codex Computer Use")
	cmd.Flags().StringVar(&codexReviewData, "codex-native-review-data-dir", "", "pin the installed hook data directory for Codex Computer Use")
	cmd.Flags().StringVar(&apiAddr, "api-addr", "", "gateway host:port (defaults to the hook sidecar / local gateway)")
	cmd.Flags().StringVar(&failMode, "fail-mode", "", "managed response-failure policy (per-user hooks always close)")
	cmd.Flags().StringVar(&inputFile, "input-file", "", "Cursor Windows adapter payload file")
	cmd.Flags().BoolVar(&enterpriseManaged, "enterprise-managed", false, "resolve the current SID's administrator-managed hook runtime")
	cmd.Flags().BoolVar(&foreignHookCheck, "foreign-hook-check", false, "print the standalone foreign-hook guard decision as JSON (in-agent plugins)")
	cmd.Flags().BoolVar(&executionProbe, "defenseclaw-execution-probe", false, "prove the registered Hermes command reaches the active hook runtime")
	_ = cmd.Flags().MarkHidden("input-file")
	_ = cmd.Flags().MarkHidden("foreign-hook-check")
	_ = cmd.Flags().MarkHidden("defenseclaw-execution-probe")
	_ = cmd.Flags().MarkHidden("hook-contract")
	_ = cmd.Flags().MarkHidden("hook-surface")
	_ = cmd.Flags().MarkHidden("codex-native-review-team-id")
	_ = cmd.Flags().MarkHidden("codex-native-review-data-dir")
	_ = cmd.Flags().MarkHidden("enterprise-managed")
	_ = cmd.MarkFlagRequired("connector")
	// A flag the hook does not know (or a malformed value) fails before
	// RunE. Report it with the connector's failure status, not cobra's 1.
	cmd.SetFlagErrorFunc(func(_ *cobra.Command, err error) error {
		return hookFailure(HookFailureContext{Connector: connector}, err)
	})
	cmd.AddCommand(newHookSessionFactsCmd())
	// Only the macOS Secure Client shell hooks invoke the resolver command.
	// Native hooks resolve MCP destinations in-process.
	if runtime.GOOS == "darwin" && SecureClientHost() {
		cmd.AddCommand(newHookMCPDestinationCmd())
	}
	cmd.AddCommand(&cobra.Command{
		Use: "resolve-writes", Hidden: true, Args: cobra.NoArgs,
		Annotations: map[string]string{SecureClientAbsentAnnotation: "true"},
		RunE: func(cmd *cobra.Command, _ []string) error {
			payload, err := io.ReadAll(io.LimitReader(cmd.InOrStdin(), 1<<20+1))
			if err != nil || len(payload) > 1<<20 {
				return fmt.Errorf("invalid hook write evidence")
			}
			_, err = io.WriteString(cmd.OutOrStdout(), hookpaths.Resolve(payload))
			return err
		},
	})

	return cmd
}

// newHookSessionFactsCmd is `hook session-facts`: it prints the calling
// session's X-DefenseClaw-Session-Facts value, the Kerberos default
// principal included. The Linux and macOS shell hooks run it because a
// shell cannot read a credential cache; it caches the value in
// ~/.defenseclaw/session-facts.json, which the hooks read without running
// it for the next five minutes (30 seconds when a KCM read failed in
// transit or the macOS klist timed out).
func newHookSessionFactsCmd() *cobra.Command {
	return &cobra.Command{
		Use:         "session-facts",
		Short:       "Print this session's claimed session facts (invoked by the shell hooks)",
		Hidden:      true,
		Annotations: map[string]string{SecureClientAbsentAnnotation: "true"},
		Args:        cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			_, err := io.WriteString(cmd.OutOrStdout(), useridentity.CurrentSessionFactsHeader())
			return err
		},
	}
}

// armHookAnswerWatchdog reads the call's payload and arms the answer
// watchdog of a tool call before the hook resolves its runtime: the
// descriptor, account and sidecar reads before Run count against the call's
// budget too (GAP-0155). It returns the hook's stdin, the payload read
// followed by the rest, so Run reads exactly what the agent wrote.
func armHookAnswerWatchdog(connectorName, event, failMode, surface string, managed, secureClient bool, startedAt time.Time, exit func(int), boundDataDir string) (io.Reader, *hookexec.AnswerWatchdog) {
	payload, _ := io.ReadAll(io.LimitReader(os.Stdin, hookexec.DefaultMaxBody+1))
	// A Windows PowerShell wrapper can put a UTF-8 byte order mark ahead of
	// the JSON (GAP-2449): every reader after this one sees the payload
	// without it.
	payload = hookexec.TrimUTF8BOM(payload)
	stdin := io.MultiReader(bytes.NewReader(payload), os.Stdin)
	opts := hookexec.Options{
		Connector:         connectorName,
		Event:             event,
		FailMode:          failMode,
		HookSurface:       strings.TrimSpace(surface),
		ManagedEnterprise: managed,
		SecureClient:      managed && secureClient,
		StartedAt:         startedAt,
		Exit:              exit,
	}
	if !managed {
		// The data directory whose install lock closes the call's early
		// answer (GAP-0862); Run's own home replaces it when Run adopts the
		// watchdog. DEFENSECLAW_HOME counts, as for Run.
		opts.Home = boundDataDir
		if opts.Home == "" {
			opts.Home = config.DefaultDataPath()
		}
		// The registered command may still carry --fail-mode open from an
		// earlier release. A per-user timeout must never allow the event.
		opts.FailMode = "closed"
	}
	if managed {
		// The watchdog starts this account lookup in the background before
		// it can fire, and Run's rows reuse it: a deadline that passed
		// before Run, or a lookup slower than the watchdog's log wait, left
		// the call it answered with no hook-failures row.
		profileDir := hookUserProfileDir
		opts.FailureLogHome = func() string { return failureLogHomeIn(profileDir) }
	}
	return stdin, hookexec.ArmAnswerWatchdog(opts, payload)
}

// endHookBeforeRun ends a hook call that needs no answer (a retired launcher,
// a hook another surface runs): it exits 0 unless the answer watchdog
// already answered.
func endHookBeforeRun(watchdog *hookexec.AnswerWatchdog) {
	if watchdog != nil {
		HookProcessExit(watchdog.Finish(0))
	}
}

// hookInvocationStart is when this hook call began, which its time budgets
// count from. A process the agent launched for the call (its first argument
// is `hook`) began when the system created it: the launch and the runtime
// resolution before Run can take seconds on a busy host (GAP-0155). A
// Secure Client hook keeps the 1.0.8 start until the Secure Client round
// (hookexec.SecureClientProcessStartTime). Any other caller (a test running
// the command in process) began now.
func hookInvocationStart(secureClient bool) time.Time {
	if len(os.Args) > 1 && os.Args[1] == "hook" {
		if secureClient {
			return hookexec.SecureClientProcessStartTime()
		}
		return hookexec.ProcessStartTime()
	}
	return time.Now()
}

// HookProcessExit ends the hook process with hookexec's connector-native
// status. It is a variable so tests can run the command without exiting.
var HookProcessExit = os.Exit

// HookRawArgs returns the hook process's own arguments. A flag error stops
// parsing before --connector may have been read, so the failure status looks
// the connector up here. It is a variable for tests, which run the command
// through SetArgs rather than os.Args.
var HookRawArgs = func() []string { return os.Args[1:] }

// validateHookSurface accepts an empty --hook-surface and any value the
// connector lists (hookexec.HookSurfaceAllowed). There is one hidden flag
// for every connector; each connector names the hook dialects its installed
// configuration speaks, and anything else is a usage error.
func validateHookSurface(connectorName, surface string) error {
	if strings.TrimSpace(surface) == "" || hookexec.HookSurfaceAllowed(connectorName, surface) {
		return nil
	}
	return fmt.Errorf("--hook-surface %q is not valid for connector %q", surface, connectorName)
}

// HookFailureContext is what a hook invocation that failed before hookexec
// ran says about itself: the flags parsed before the failure. A flag error
// stops parsing, so resolve completes them from the raw arguments.
type HookFailureContext struct {
	Connector string
	// managed is the administrator-managed hook (--enterprise-managed); a
	// per-user hook's fail mode is closed whatever its flags say.
	managed bool
}

func (c HookFailureContext) resolve() HookFailureContext {
	if strings.TrimSpace(c.Connector) == "" {
		c.Connector = hookRawFlagValue("connector")
	}
	if !c.managed {
		c.managed = hookRawBoolFlag("enterprise-managed")
	}
	return c
}

// HookFailureIO is the hook process's stdin, stdout and stderr for a failure
// answered before Run; a variable for tests.
var HookFailureIO = func() (io.Reader, io.Writer, io.Writer) { return os.Stdin, os.Stdout, os.Stderr }

// answerHookFailureClosed answers a hook invocation that fails before
// hookexec runs (an unknown flag, a malformed or unlisted flag value, a
// positional argument, an unusable Cursor input file) whose policy is
// closed (hookPreRunFailsClosed: a managed hook, any hook while its
// account's installer holds the data directory, else a mode that is not
// open). Cobra reports these as 1, which Claude Code, Codex, Kiro, Hermes,
// Copilot and Antigravity all run the call on: hookexec answers with the
// connector's own block for the event the raw arguments name (GAP-0862,
// GAP-0982). A Secure Client hook never fails closed, so it keeps Cobra's 1,
// which every connector runs the call on; a standalone hook on a Secure
// Client host (preRunStandaloneManagedHook) keeps Kiro's blocking 2. An open
// hook and an unknown connector keep 1.
func answerHookFailureClosed(failure HookFailureContext, err error) (int, bool) {
	name := strings.ToLower(strings.TrimSpace(failure.Connector))
	if !HookPreRunFailsClosed(failure) || !slices.Contains(hookexec.SupportedConnectors(), name) {
		return 0, false
	}
	managed := failure.managed || implicitEnterpriseManagedHook()
	if managed && SecureClientHost() {
		if name == "kiro" && preRunStandaloneManagedHook() {
			return 2, true
		}
		return 0, false
	}
	home, trusted := trustedNativeHookHome()
	if !trusted {
		home = config.DefaultDataPath()
	}
	stdin, stdout, stderr := HookFailureIO()
	opts := hookexec.Options{
		Connector:         name,
		Event:             hookRawFlagValue("event"),
		HookContractID:    hookRawFlagValue("hook-contract"),
		HookSurface:       strings.TrimSpace(hookRawFlagValue("hook-surface")),
		Home:              home,
		ManagedEnterprise: managed,
		Stdin:             stdin,
		Stdout:            stdout,
		Stderr:            stderr,
	}
	reason := "hook invocation error: " + err.Error()
	if managed {
		opts.ExplainUnenrolledAccount = implicitEnterpriseManagedHook()
		opts.ManagedRuntimeFailure = reason
	} else {
		opts.InvocationFailure = reason
	}
	return hookexec.Run(context.Background(), opts), true
}

// HookPreRunFailsClosed applies the fail-closed boundary before hookexec has
// loaded trusted runtime state. A flag or old sidecar cannot open this path.
func HookPreRunFailsClosed(_ HookFailureContext) bool {
	return true
}

// hookFailure answers a pre-run hook failure closed where its policy is
// closed (answerHookFailureClosed) and labels it with that answer's status.
func hookFailure(failure HookFailureContext, err error) error {
	if err == nil {
		return nil
	}
	if code, answered := answerHookFailureClosed(failure.resolve(), err); answered {
		return cliusage.WithExitCode(err, code)
	}
	return err
}

// hookRawFlagValue returns --name's value in the raw arguments ("--name v"
// or "--name=v"), stopping at "--".
func hookRawFlagValue(name string) string {
	args := HookRawArgs()
	for index := 0; index < len(args); index++ {
		arg := args[index]
		switch {
		case arg == "--":
			return ""
		case arg == "--"+name && index+1 < len(args):
			return args[index+1]
		case strings.HasPrefix(arg, "--"+name+"="):
			return strings.TrimPrefix(arg, "--"+name+"=")
		}
	}
	return ""
}

// hookRawBoolFlag reads a boolean flag from the raw arguments, for a failure
// answered before Cobra parsed them.
func hookRawBoolFlag(name string) bool {
	for _, arg := range HookRawArgs() {
		if arg == "--" {
			return false
		}
		if arg == "--"+name {
			return true
		}
		if value, ok := strings.CutPrefix(arg, "--"+name+"="); ok {
			set, err := strconv.ParseBool(value)
			return err == nil && set
		}
	}
	return false
}

const CursorHookInputMaxBytes int64 = 1 << 20

func OpenCursorHookInputFile(hookDir, path string) (*os.File, error) {
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("Cursor hook input path must be absolute") //nolint:staticcheck // Preserve the product name in this hook diagnostic.
	}
	cleanDir, err := filepath.Abs(hookDir)
	if err != nil {
		return nil, fmt.Errorf("resolve Cursor hook directory: %w", err)
	}
	cleanPath, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolve Cursor hook input: %w", err)
	}
	if !pathidentity.Same(filepath.Dir(cleanPath), cleanDir) {
		return nil, fmt.Errorf("Cursor hook input must be inside the DefenseClaw hooks directory") //nolint:staticcheck // Preserve the product name in this hook diagnostic.
	}
	base := filepath.Base(cleanPath)
	if !strings.HasPrefix(base, ".cursor-input-") || !strings.HasSuffix(base, ".json") {
		return nil, fmt.Errorf("Cursor hook input filename is not DefenseClaw-managed") //nolint:staticcheck // Preserve the product name in this hook diagnostic.
	}
	info, err := os.Lstat(cleanPath)
	if err != nil {
		return nil, fmt.Errorf("inspect Cursor hook input: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("Cursor hook input must be a regular file") //nolint:staticcheck // Preserve the product name in this hook diagnostic.
	}
	if info.Size() > CursorHookInputMaxBytes {
		return nil, fmt.Errorf("Cursor hook input exceeds %d bytes", CursorHookInputMaxBytes) //nolint:staticcheck // Preserve the product name in this hook diagnostic.
	}
	input, err := os.Open(cleanPath)
	if err != nil {
		return nil, fmt.Errorf("open Cursor hook input: %w", err)
	}
	openedInfo, err := input.Stat()
	if err != nil {
		_ = input.Close()
		return nil, fmt.Errorf("inspect opened Cursor hook input: %w", err)
	}
	if !openedInfo.Mode().IsRegular() || openedInfo.Size() > CursorHookInputMaxBytes {
		_ = input.Close()
		return nil, fmt.Errorf("opened Cursor hook input is not a valid payload file")
	}
	return input, nil
}

// BuildHookOptions resolves hook configuration. Source builds and Unix hooks
// retain their environment-compatible behavior. A packaged Windows hook binds
// security-critical values to installer-owned state and accepts inherited
// environment only when it tightens policy. It is factored out of RunE (which
// calls os.Exit) so it can be unit-tested.
func BuildHookOptions(connector, event, apiAddr, failMode string) hookexec.Options {
	return BuildHookOptionsForRuntime(connector, event, apiAddr, failMode, false)
}

// hookUserProfileDir resolves the invoking user's profile
// (managedHookUserProfileDir); a variable so tests can stall it.
var hookUserProfileDir = managedHookUserProfileDir

// managedHookFailureLogHome is the invoking user's diagnostic directory for
// managed hook failure rows (hookUserProfileDir). It is never on the answer
// path: a tool call looks it up in the background once its watchdog is armed
// (armHookAnswerWatchdog), any other call only when it writes a row. The
// account lookup (NSS, Open Directory, a token Known Folder) can be slow.
func managedHookFailureLogHome() string {
	return failureLogHomeIn(hookUserProfileDir)
}

// failureLogHomeIn is the diagnostic directory in the profile that
// profileDir resolves; empty when it resolves none.
func failureLogHomeIn(profileDir func() (string, error)) string {
	home, err := profileDir()
	if err != nil || home == "" {
		return ""
	}
	return filepath.Join(home, config.DefaultDataDirName)
}

func BuildHookOptionsForRuntime(connector, event, apiAddr, failMode string, enterpriseManaged bool) hookexec.Options {
	return buildHookOptionsForCall(connector, event, apiAddr, failMode, enterpriseManaged, enterpriseManaged && SecureClientHost())
}

// buildHookOptionsForCall is buildHookOptionsForRuntime for a hook call that
// has read the Secure Client state of its machine already (secureClient,
// managed calls only): the options use that reading.
func buildHookOptionsForCall(connector, event, apiAddr, _ string, enterpriseManaged, secureClient bool) hookexec.Options {
	secureClient = enterpriseManaged && secureClient
	if enterpriseManaged && enterpriseManagedHookRuntimeForceClosed() {
		// The administrator-owned runtime failed trust validation. Do not read its
		// sidecar/token or contact any endpoint derived from those files; hand an
		// unavailable strict runtime directly to hookexec's fail-closed boundary.
		opts := hookexec.Options{
			Connector:             connector,
			Event:                 event,
			FailMode:              "closed",
			StrictAvailability:    true,
			ManagedEnterprise:     true,
			SecureClient:          secureClient,
			ManagedRuntimeFailure: enterpriseManagedHookRuntimeFailureReason(),
		}
		opts.ManagedEnrolledPending = enterpriseManagedHookRuntimeEnrolledPending(opts.ManagedRuntimeFailure)
		opts.FailureLogHome = managedHookFailureLogHome
		// Marks a failed Unix standalone runtime as the standalone profile's
		// (no transport is selected); a no-op elsewhere.
		applyStandaloneManagedHookTransport(&opts, connector)
		applySecureClientHookFailOpen(&opts)
		return opts
	}
	home, trustedNativeState := trustedNativeHookHome()
	if !trustedNativeState {
		home = config.DefaultDataPath()
	}
	hookDir := filepath.Join(home, "hooks")

	// Setup writes hooks/.hookcfg on Windows so the agent's hook command can
	// stay free of per-install flags (keeping its trust-hash / match string
	// stable). It supplies the gateway address the flags omit.
	sidecar := map[string]string{}
	if !enterpriseManaged {
		// Managed Windows resolution already consumed the same sidecar through
		// its bounded, identity-stable verifier and then replaces every
		// security-critical value with protected machine state. Avoid a second
		// unbounded target-owned read while preserving unmanaged behavior.
		sidecar = ReadHookSidecar(filepath.Join(hookDir, ".hookcfg"))
	}

	managedGatewayService := ""
	var authenticatedManagedToken *string
	managedRuntimeFailure := ""
	if enterpriseManaged {
		protectedAddr, protectedService, protectedToken, ok :=
			enterpriseManagedHookRuntimeConnection(connector)
		if ok {
			apiAddr = protectedAddr
			managedGatewayService = protectedService
			authenticatedManagedToken = protectedToken
		} else {
			// Resolver failure is carried separately and blocks before network
			// contact. Keep a loopback placeholder so no user-supplied flag,
			// environment value, or target-writable sidecar becomes selected.
			apiAddr = "127.0.0.1:1"
			managedRuntimeFailure = enterpriseManagedHookRuntimeFailureReason()
			if strings.TrimSpace(managedRuntimeFailure) == "" {
				// Keep direct/internal callers safe even when they bypass the normal
				// NativeHookRuntimeNoop preflight. Managed execution may never fall
				// back to the mutable legacy sidecars merely because no authenticated
				// generation has been cached yet.
				managedRuntimeFailure = "enterprise_managed_runtime_state_invalid"
			}
		}
	} else {
		if apiAddr == "" && trustedNativeState {
			apiAddr = sidecar["DEFENSECLAW_GATEWAY_ADDR"]
		}
		if apiAddr == "" && !trustedNativeState {
			apiAddr = os.Getenv("DEFENSECLAW_GATEWAY_ADDR")
		}
		if apiAddr == "" {
			apiAddr = sidecar["DEFENSECLAW_GATEWAY_ADDR"]
		}
		if apiAddr == "" {
			apiAddr = fmt.Sprintf("127.0.0.1:%d", config.DefaultGatewayAPIPort)
		}
	}

	// The gateway is always a local, loopback-bound sidecar: setup bakes
	// 127.0.0.1:<port> into every hook (connector_cmd.go) and the daemon binds
	// loopback. This native path, unlike the .sh hooks, resolves its address
	// partly from the process environment (DEFENSECLAW_GATEWAY_ADDR) and the
	// .hookcfg sidecar, so a compromised agent process could otherwise redirect
	// it to a remote host and exfiltrate hook payloads plus the bearer token.
	// Refuse any non-loopback target and fall back to the safe default, matching
	// the .sh hooks which bake the loopback address and ignore the environment.
	if !HookIsLoopbackAddr(apiAddr) {
		fmt.Fprintf(os.Stderr,
			"defenseclaw: ignoring non-loopback gateway address %q; using local gateway\n", apiAddr)
		apiAddr = fmt.Sprintf("127.0.0.1:%d", config.DefaultGatewayAPIPort)
	}

	// Per-user native hooks decide a classified outage from their runtime
	// config at call time. Only the installed runtime's protected hook home
	// can open one; an agent-chosen home remains closed.
	var outageFailModeNow func() string
	if !enterpriseManaged && trustedNativeState {
		outageFailModeNow = func() string { return HookOutageFailModeNow(connector, hookDir) }
	}
	token := os.Getenv("DEFENSECLAW_GATEWAY_TOKEN")
	if trustedNativeState {
		// Connector-scoped token sidecars are ACL-protected installer state.
		// Never let an inherited generic token shadow or replace them.
		token = ""
	}

	opts := hookexec.Options{
		Connector:                 connector,
		Event:                     event,
		APIAddr:                   apiAddr,
		FailMode:                  "closed",
		OutageFailModeNow:         outageFailModeNow,
		Home:                      home,
		HookDir:                   hookDir,
		Token:                     token,
		AuthenticatedManagedToken: authenticatedManagedToken,
		StrictAvailability:        hookEnvTrue(os.Getenv("DEFENSECLAW_STRICT_AVAILABILITY")),
		ManagedEnterprise:         enterpriseManaged,
		SecureClient:              secureClient,
		ManagedGatewayServiceName: managedGatewayService,
		TraceParent: hookFirstNonEmpty(
			envvars.Getenv("DEFENSECLAW_TRACEPARENT"),
			os.Getenv("TRACEPARENT"),
			os.Getenv("OTEL_TRACEPARENT"),
		),
		TraceState: hookFirstNonEmpty(
			envvars.Getenv("DEFENSECLAW_TRACESTATE"),
			os.Getenv("TRACESTATE"),
			os.Getenv("OTEL_TRACESTATE"),
		),
	}
	if enterpriseManaged {
		opts.FailureLogHome = managedHookFailureLogHome
	}
	if trustedNativeState {
		opts.GatewayRecovery = TrustedNativeGatewayRecovery()
		if opts.GatewayRecovery == nil && !enterpriseManaged {
			// A PowerShell (install.ps1) per-user install publishes no
			// protected hook runtime, so its hook had no cold start and a
			// gateway that ended with the sign-in session stayed down
			// (GAP-0377). Managed and Secure Client hooks never get here.
			opts.GatewayRecovery = perUserGatewayRecovery()
		}
	}
	if enterpriseManaged {
		opts.ManagedEnterprise = true
		if managedRuntimeFailure == "" {
			managedRuntimeFailure = enterpriseManagedHookRuntimeFailureReason()
		}
		opts.ManagedRuntimeFailure = managedRuntimeFailure
		opts.ManagedEnrolledPending = enterpriseManagedHookRuntimeEnrolledPending(managedRuntimeFailure)
		// A standalone managed hook takes its fail mode from
		// administrator-owned runtime state, never from the command line: the
		// authenticated Windows runtime generation, or the root-owned Unix
		// runtime descriptor. Each records the mode the administrator's config
		// resolved (owner decision 2026-10-20: explicit open or closed wins,
		// unset is closed). A runtime failure, and anything but open, keeps
		// the fail-closed, strict-availability contract; the agent's
		// environment never opens it. A Secure Client hook never fails closed
		// (applySecureClientHookFailOpen, below).
		opts.FailMode = enterpriseManagedHookRuntimeFailMode()
		if managedRuntimeFailure != "" || opts.FailMode != "open" {
			opts.FailMode = "closed"
			opts.StrictAvailability = true
		}
	}

	// A managed hook keeps the fixed cap: the variable comes from the agent's
	// or project's environment, and a tiny cap would make every payload
	// oversized, before its event could be read.
	if v := os.Getenv("DEFENSECLAW_HOOK_MAX_BODY"); v != "" && !opts.ManagedEnterprise {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
			if !trustedNativeState || n <= 1<<20 {
				// Packaged hooks allow projects to lower the cap, never raise it.
				opts.MaxBody = n
				opts.MaxBodyLowered = n < hookexec.DefaultMaxBody
			}
		}
	}
	if enterpriseManaged {
		// Unix standalone profile: bind the transport to the root-owned
		// runtime descriptor (no-op elsewhere).
		applyStandaloneManagedHookTransport(&opts, connector)
		applySecureClientHookFailOpen(&opts)
	}

	return opts
}

// ReadHookSidecar reads only the gateway address from a per-user hook
// sidecar. Legacy fail-mode fields are ignored: they cannot grant an outage
// exception. Malformed JSON is never retried as KEY=value lines.
func ReadHookSidecar(path string) map[string]string {
	out := map[string]string{}
	var data []byte
	// A missing sidecar supplies no address: one confirming look.
	err := safefile.RetryOptionalRead(func() error {
		data = nil
		// A link, another file type or a file past the writers' bound
		// (connectorsurface.HookSidecarMaxBytes) supplies no address.
		info, err := pathidentity.LstatPinned(path)
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() || info.Size() > connectorsurface.HookSidecarMaxBytes {
			data = nil
			return nil
		}
		file, err := winpath.OpenReadShared(path)
		if err != nil {
			return safefile.NameVanished(err)
		}
		defer file.Close()
		opened, err := file.Stat()
		if err != nil {
			return err
		}
		if !os.SameFile(info, opened) {
			return safefile.ErrReadIdentityChanged
		}
		data, err = io.ReadAll(io.LimitReader(file, connectorsurface.HookSidecarMaxBytes+1))
		if err != nil {
			return err
		}
		current, err := os.Lstat(path)
		if err != nil {
			return safefile.NameVanished(err)
		}
		if !current.Mode().IsRegular() {
			data = nil
			return nil
		}
		if !os.SameFile(opened, current) {
			return safefile.ErrReadIdentityChanged
		}
		return nil
	})
	if err != nil || len(data) > connectorsurface.HookSidecarMaxBytes {
		return out
	}
	var current struct {
		Version     int    `json:"version"`
		GatewayAddr string `json:"gateway_addr"`
	}
	if json.Unmarshal(data, &current) == nil && current.Version >= 2 {
		out["DEFENSECLAW_GATEWAY_ADDR"] = current.GatewayAddr
		return out
	}
	if trimmed := bytes.TrimSpace(data); json.Valid(trimmed) ||
		(len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[')) {
		// An older or malformed JSON sidecar supplies no address. It is not
		// interpreted as flat lines even if it embeds an address assignment.
		return out
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		val = strings.TrimSpace(val)
		if unq, err := strconv.Unquote(val); err == nil {
			val = unq
		} else {
			val = strings.Trim(val, `"'`)
		}
		if key == "DEFENSECLAW_GATEWAY_ADDR" {
			out[key] = val
		}
	}
	return out
}

// HookIsLoopbackAddr reports whether addr ("host:port" or a bare host) targets
// the local loopback interface. The hook only ever talks to the local gateway,
// so any other host is treated as untrusted (see buildHookOptions).
func HookIsLoopbackAddr(addr string) bool {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return false
	}
	host := addr
	if h, _, err := net.SplitHostPort(addr); err == nil {
		host = h
	}
	host = strings.TrimSpace(host)
	if host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

func numericLoopbackEndpoint(addr string) bool {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	value, err := strconv.ParseUint(port, 10, 16)
	return ip != nil && ip.IsLoopback() && err == nil && value != 0
}

// applySecureClientHookFailOpen opens a Secure Client hook: one on a Secure
// Client host (opts.SecureClient) that is neither the Windows standalone
// binary nor a Unix standalone hook (opts.ManagedStandalone, which
// applyStandaloneManagedHookTransport sets, so it runs after that). It never
// fails closed: every runtime failure (an account not enrolled yet, drifted,
// missing or invalid runtime state), the configured mode and
// DEFENSECLAW_STRICT_AVAILABILITY leave it open, and hookexec allows every
// failed check and records it (secureClientFailsOpen there).
func applySecureClientHookFailOpen(opts *hookexec.Options) {
	if opts.SecureClient && !opts.ManagedStandalone && !implicitEnterpriseManagedHook() {
		opts.FailMode, opts.StrictAvailability = "open", false
	}
}

// hookEnvTrue mirrors defenseclaw_should_fail_closed_on_unreachable's truthy
// set: 1, true, yes (case-insensitive).
func hookEnvTrue(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes":
		return true
	default:
		return false
	}
}

func hookFirstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
