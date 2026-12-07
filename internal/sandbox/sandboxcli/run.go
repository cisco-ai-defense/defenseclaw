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
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/config/boxsetup"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/egress"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/harness"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell/image"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell/manager"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/packs"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/workspace"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/wrapper"
	"github.com/defenseclaw/defenseclaw/internal/sandboxbackend"
	"github.com/defenseclaw/defenseclaw/internal/sandboxrelay"
)

// RunOptions are the `sandbox run` flags.
type RunOptions struct {
	Harness string
	Name    string
	Copy    bool
	Safe    bool
	Pack    string
	Profile string
	Context []string
	Unmask  []string
	// HostPorts open exactly these host loopback ports to the sandbox.
	HostPorts []int
	// Credentials are --credential NAME=host[:port].
	Credentials []string
	// Vault are --vault NAME: secrets from the account's vault, each bound
	// to the host the vault keeps for it.
	Vault       []string
	GitHubWrite bool
	NoMCP       bool
	ProcessTree bool
	Detach      bool
	// Rm deletes the sandbox when the session ends.
	Rm bool
	// Keep keeps the sandbox of a headless run, which is otherwise deleted
	// at its end when nothing is left in it to bring back or undo
	// (headlessRm).
	Keep bool
	// Prompt runs the harness headless with one prompt.
	Prompt string
	// Env adds non-secret KEY=VALUE variables to the sandbox.
	Env []string
	// LLM selects the model credential (auto, none, or a provider).
	LLM           string
	BedrockRegion string
	NoSnapshot    bool
	// NoBuild refuses to build a missing overlay image.
	NoBuild bool
	// New skips the offer to resume this folder's existing sandbox;
	// Refresh re-copies a resumed copy-mode sandbox's project.
	New     bool
	Refresh bool
	CPU     string
	Memory  string
	// Yes answers the end-of-session prompts with their defaults.
	Yes bool
	// Args are passed to the harness after `--`.
	Args []string
}

// Probe exec timing. OpenShell 0.1.1 sometimes loses the first exec after
// a start (FINDINGS-core 13), so a trivial command goes first.
const (
	probeTimeout  = 30 * time.Second
	probeAttempts = 3
)

// Run is `sandbox run <harness>`.
func (a *App) Run(ctx context.Context, o RunOptions) (err error) {
	a.defaults()
	spec, err := ResolveHarness(o.Harness)
	if err != nil {
		return err
	}
	// A shell inside a sandbox (the wrapper, or a nested call) runs the
	// harness natively: it is already sandboxed.
	if a.Getenv(openshell.EnvSandboxID) != "" {
		return a.runNative(spec, o.Args)
	}
	if infoArgs(o) {
		return a.runInfo(spec, o.Args)
	}
	if hostArgs(spec, o) {
		return a.runHost(spec, o.Args)
	}
	if a.backendName() == sandboxbackend.Box && !boxRunsRegistered(a.Cfg) {
		// No run can follow a setup repair, so recovery stays with setup
		// and doctor, and the run names the Preview limit.
		return sandboxapi.BoxRunRefusal(a.ManagedHost(), boxRequestAccess(a.Cfg))
	}
	// The registered-Box run path below returns with the Box run path in the
	// next release; its tests reach it through registerBoxRunsForTest.
	if a.backendName() == sandboxbackend.Box {
		recovered, recoveryErr := a.recoverBoxSetup(ctx, "this run")
		if recoveryErr != nil {
			return recoveryErr
		}
		if recovered {
			return boxRecoveryRefusal("this run",
				"an interrupted Box setup was restored, so Box needs setup again",
				"Run `defenseclaw sandbox setup --backend box --install` again.")
		}
		pending, pendingErr := boxsetup.Pending(boxsetup.Input{ConfigPath: a.ConfigPath, DataDir: a.dataDir()})
		if pendingErr != nil {
			return boxRecoveryRefusal("this run", fmt.Sprintf("Box setup state cannot be read safely: %v", pendingErr),
				"Repair the Box setup directory and run `defenseclaw sandbox setup --backend box --install` before running Box.")
		}
		if pending {
			return boxRecoveryRefusal("this run", "Box setup needs a fresh installation after recovery was discarded",
				"Run `defenseclaw sandbox setup --backend box --install` before running Box.")
		}
	}
	if err := a.CheckSupported(); err != nil {
		return err
	}
	// An interrupt from here on ends the run through its cleanup
	// (interrupt.go).
	ctx, done := a.interruptible(ctx)
	defer func() {
		err = a.interruptedExit(err)
		done()
	}()
	if o.Detach && o.Rm {
		return errors.New("--rm cannot be combined with --detach: nothing is left to delete the sandbox when the run ends")
	}
	if o.Keep && o.Rm {
		return errors.New("--keep keeps the sandbox and --rm deletes it; pass one of them")
	}
	o.Name = strings.TrimSpace(o.Name)
	if err := checkNewName(o.Name); err != nil {
		return err
	}
	headless := o.Prompt != "" || printMode(spec, o.Args)
	if o.Detach && !headless {
		return fmt.Errorf("a detached run needs a prompt: pass --prompt TEXT%s", printHint(spec))
	}
	env, err := ParseEnv(o.Env)
	if err != nil {
		return err
	}
	project, err := a.project()
	if err != nil {
		return err
	}
	if err := a.refuseForbiddenAccount(ctx, spec.Name); err != nil {
		return err
	}
	api, err := a.api()
	if err != nil {
		return err
	}
	// A managed computer whose OpenShell is not ready yet installs or starts
	// it for this run: the run's own policy decides first, so a pack, agent
	// or group the organization forbids installs nothing (GAP-0812).
	st, err := a.preflight(ctx, api, sandboxapi.ReadyRequest{Harness: spec.Name, Pack: o.Pack, Backend: a.Backend}, func(ctx context.Context, st *sandboxapi.Status) (bool, error) {
		ex, err := a.runPolicyRefusal(ctx, api, st, spec, project, o, true)
		if err != nil || ex == nil || ex.Managed == nil {
			return true, err
		}
		if ex.Managed.Provisional {
			// The ready waits for the directory before it installs or
			// starts anything, as the create does (GAP-0820): say why the
			// run pauses (GAP-1552).
			a.note(fmt.Sprintf("your organization's directory did not answer, so DefenseClaw waits up to %s for your sandbox policy before it starts OpenShell…",
				sandboxrelay.ResolveIdentityWait.Round(time.Second)))
			return true, nil
		}
		// An account or agent the organization does not allow in a sandbox:
		// the ready refuses it in the organization's words and installs or
		// starts nothing, so the run announces no install (GAP-0534).
		return managedExplainAllowsAgent(ex.Managed, spec.Name), nil
	})
	if err != nil {
		return err
	}
	// The gateway's compute driver decides what a new sandbox can have: on
	// one that mounts no host folders (OpenShell's MicroVM driver, which a
	// Mac runs sandboxes with) every run works on a copy.
	drv := gatewayDriver(st)
	gateway := ""
	if st.Gateway != nil {
		gateway = st.Gateway.Name
	}
	cli := a.cli(gateway)
	if _, err := a.LookPath(cli.Binary); err != nil {
		return fmt.Errorf("the OpenShell CLI (%s) is not on PATH; run `%s setup`", cli.Binary, CommandName)
	}

	// Policy preflight: an organization's constraints refuse the run
	// before anything is created.
	ex, err := a.runPolicyRefusal(ctx, api, st, spec, project, o, false)
	if err != nil {
		return err
	}
	if ex.Managed != nil && a.managedSeen == nil {
		// The run's refusals and warnings name this profile and contact.
		a.managedSeen = managedStatusOfExplain(ex.Managed)
	}
	if err := a.managedFlagRefusal(ex, st, o); err != nil {
		return err
	}
	if ex.Managed != nil || st.Managed != nil || a.ManagedHost() {
		if err := a.checkAccount(ctx); err != nil {
			return err
		}
	}
	repo, err := parseRepoPolicy(ex.RepoPolicy)
	if err != nil {
		return err
	}
	if note := a.parentRepoPolicyNote(project, ex.RepoPolicy); note != "" {
		a.warn(note)
	}
	// The flags replace the configured limits a clamp of which the
	// preflight reported. A driver without per-sandbox limits takes neither
	// (driverFlagNotes says so).
	if drv.SandboxLimits {
		for _, c := range resourceClamps(o, ex) {
			ex.Violations = slices.DeleteFunc(ex.Violations, func(v sandboxapi.Violation) bool { return v.Key == c.Key })
			ex.Violations = append(ex.Violations, c)
		}
	}
	// The organization's refusals come first; then what this gateway
	// cannot do, and what the run needs from this terminal.
	if err := a.dockerDesktopRefusal(ctx, drv, spec, a.DockerVMLandlock); err != nil {
		return err
	}
	if len(o.Context) > 0 && !drv.HostMounts {
		return fmt.Errorf("--context mounts a folder into the sandbox read-only, and %s; run without --context (the agent works on a copy of this folder only)",
			mountRefusal(drv))
	}
	if !o.Detach && !headless && !a.IO.TTY {
		return fmt.Errorf("`sandbox run` attaches %s to your terminal, and there is none; pass --prompt TEXT (with --detach to run in the background)", spec.DisplayName)
	}
	if err := a.checkHostPorts(spec, project, o, st, ex); err != nil {
		return err
	}
	// What the policy changed about the request is said before anything
	// is copied or created, and a loosening flag it overrode is confirmed.
	shown, err := a.preflightViolations(ex.Violations)
	if err != nil {
		return err
	}
	// The daemon decides the mode, the driver's clamp included; a driver
	// without host mounts is known here already, which spares a create it
	// would refuse.
	copyMode := o.Copy || settingValue(ex.Settings, "workdir.mode") == config.OpenShellWorkdirCopy || !drv.HostMounts
	if err := a.boxCopyModeRefusal(copyMode, ex.Settings); err != nil {
		return err
	}
	if note := copyPolicyNote(ex, o, drv); note != "" {
		a.note(note)
	}
	// The vault is sealed before a sandbox can capture a secret into it.
	if err := a.sealVault(); err != nil {
		return err
	}

	// Resume this folder's sandbox instead of starting another. The
	// sandbox keeps the settings it was created with, so flags that only a
	// new sandbox takes (and it does not have already), and grants
	// (credentials, host ports) it holds that this run did not ask for, turn
	// the default answer to no, as does a repository policy that changed
	// since it was created (it keeps the copy its run read). A sandbox the
	// policy would not start is not offered.
	if !o.New && o.Name == "" && a.IO.TTY && !o.Detach {
		if sb := a.resumable(ctx, api, project, spec.Name); sb != nil {
			kept := keptPolicy(ctx, api, sb)
			if why := startRefusal(kept, sb); why != "" {
				a.note(fmt.Sprintf("Sandbox %s (%s, %s) holds this folder but cannot start under the current policy (%s); `%s delete %s` removes it.",
					sb.Name, sb.Phase, sb.WorkdirMode, why, CommandName, sb.Name))
			} else if resumed, err := a.offerResume(ctx, o, sb, copyMode, repoPolicyChanged(ex, kept)); resumed || err != nil {
				return err
			}
		}
	}
	// A name in use is refused before anything is staged: a copy-mode
	// stage would replace that sandbox's copy record.
	if o.Name != "" {
		if err := a.checkNameFree(ctx, api, o.Name, headless); err != nil {
			return err
		}
	}

	// A folder takes one live mount, and the daemon refuses a second (a
	// kept, stopped sandbox holds it too): on a terminal the user picks
	// what to do instead of reading the refusal.
	if !copyMode && a.IO.TTY && !o.Detach {
		if holder := a.liveMountHolder(ctx, api, project); holder != nil {
			proceed, useCopy, err := a.resolveLiveMount(ctx, api, spec, project, holder)
			if err != nil || !proceed {
				return err
			}
			if err := a.boxCopyModeRefusal(useCopy, ex.Settings); err != nil {
				return err
			}
			copyMode = useCopy
		}
	}

	a.driverFlagNotes(o, drv, shown)
	a.warnSecretEnv(env)
	env = a.withGitIdentity(ctx, project, env)
	req, llm, err := a.createRequest(spec, project, o, copyMode, env)
	if err != nil {
		return err
	}
	// The daemon reads the repository policy again and refuses the create
	// when it changed since this preflight, whose copy a staged copy used.
	req.RepoPolicyDigest = repoPolicyDigest(ex.RepoPolicy)
	if llm.Credential != nil {
		if err := harness.LaunchEnvProblem(llm.Credential.Profile, env); err != nil {
			return err
		}
	}
	// A launch the harness cannot take fails before a sandbox exists.
	pre := harness.LaunchOptions{Mode: harness.Interactive, Yolo: !o.Safe, Args: o.Args}
	if o.Prompt != "" {
		pre.Mode, pre.Prompt = harness.Headless, o.Prompt
	}
	if llm.Credential != nil {
		pre.CredentialProfile, pre.BedrockRegion = llm.Credential.Profile, llm.Credential.BedrockRegion
	}
	if _, err := spec.LaunchArgv(pre); err != nil {
		return err
	}
	// On MicroVMs a harness's run files are baked into a run image, whose
	// first start prepares a disk: which run image this run boots depends
	// on its --env and credentials, which the preflight took from the
	// newest sandbox of the harness. The daemon is asked again with this
	// run's (an older daemon, or none, leaves the preflight's answer).
	if _, runFiles := spec.Provider.(connector.SandboxRunConfigProvider); runFiles && drv.ImageCache != "" {
		if again, err := api.Explain(ctx, sandboxapi.ExplainRequest{
			Harness: spec.Name, Pack: o.Pack, Profile: o.Profile, Project: project, Copy: req.Copy, Safe: o.Safe, Unmask: o.Unmask,
			Run: explainRun(spec, req), Backend: a.Backend,
		}); err == nil {
			ex.VMFirstBoot = again.VMFirstBoot
		}
	}
	// A first start on MicroVMs prepares a disk of about the image's size:
	// on a volume without the room it is refused before anything is
	// copied or created.
	if ex.VMFirstBoot {
		warning, err := a.vmDiskShortage(ctx, drv, spec, "", "this sandbox's first start")
		if err != nil {
			return err
		}
		if warning != "" {
			a.warn(warning)
		}
	}
	var copyRec *workspace.CopyRecord
	if copyMode {
		// Stage first: a project that cannot be copied (too large, a
		// secret that cannot be held back) fails before a sandbox exists.
		if req.Name == "" {
			if req.Name, err = a.freeName(ctx, api, project); err != nil {
				return err
			}
		}
		if copyRec, err = a.stageCopy(ctx, spec, project, req.Name, o, drv, repo, ex.Workspace); err != nil {
			return err
		}
	}

	a.println()
	a.note("Starting " + withArticle(spec.DisplayName) + " sandbox…" + a.buildNote(spec, o, drv, ex.VMFirstBoot))
	sb, err := api.Create(ctx, req)
	if err != nil && !copyMode && sandboxapi.IsCode(err, sandboxapi.CodeNeedsCopy) {
		if refusal := a.boxCopyModeRefusal(true, ex.Settings); refusal != nil {
			return refusal
		}
		// A linked worktree, a git directory outside the folder and the
		// like cannot be protected in place: the run falls back to copy
		// mode, saying why.
		refusal := sandboxapi.AsError(err)
		copyMode, req.Copy = true, true
		if req.Name == "" {
			if req.Name, err = a.freeName(ctx, api, project); err != nil {
				return err
			}
		}
		a.warn(a.needsCopyText(project, refusal, req.Name))
		if copyRec, err = a.stageCopy(ctx, spec, project, req.Name, o, drv, repo, ex.Workspace); err != nil {
			return err
		}
		sb, err = api.Create(ctx, req)
	}
	if err != nil {
		taken := req.Name != "" && nameConflict(err)
		if copyRec != nil && !taken {
			// Unless a sandbox has the name, the stage was this run's own.
			a.discardStagedCopy(ctx, api, req.Name)
		}
		if taken {
			return nameTakenError(req.Name, headless)
		}
		problem := a.landlockHint(apiError(err), func() openshell.Driver { return drv })
		if ex.VMFirstBoot && !policyRefusal(err) && firstStartFailure(err) && !strings.Contains(err.Error(), openshell.MicroVMGuestRootLimit) {
			return fmt.Errorf("%w; a MicroVM first start prepares a 5-8 GB disk and may need a retry; "+
				"run defenseclaw sandbox doctor to inspect leftover staging disks", problem)
		}
		return problem
	}
	rec := newRunLaunch(sb, spec, o, llm)
	rec.VaultVersions = a.vaultVersions(o.Vault)
	a.saveRunLaunch(sb, rec)
	if len(o.Vault) > 0 {
		if err := a.vault().MarkUsed(o.Vault, sb.Name); err != nil {
			a.note("could not record the vault secrets' use: " + err.Error())
		}
	}
	a.warnUnkeptOptionValue(spec, o.Args)
	autoRm := a.headlessRm(o, headless)
	s := &session{app: a, api: api, cli: cli, spec: spec, sb: sb, rm: o.Rm || autoRm, autoRm: autoRm, yes: o.Yes, started: true, headless: headless,
		passArgs: len(o.Args) > 0}
	// fail removes the sandbox of a launch that failed before the harness
	// ran: the upload, the probe, or starting the harness. An error from
	// attach means the harness never started (its exit status, a signal's
	// included, comes back as a code); one from detach, that the
	// background start failed. The sandbox exists from the create on, so
	// another terminal may have connected to it meanwhile: it is deleted
	// only under its exclusive gate with no session attached, and kept
	// otherwise (deleteIfAlone).
	fail := func(err error) error {
		a.removeFailedSandbox(context.WithoutCancel(ctx), api, sb.Name)
		return err
	}
	// Copy mode: create, upload, baseline, then the probe in the workdir the
	// upload made, then the harness.
	if copyMode {
		if err := s.uploadCopy(ctx, copyRec); err != nil {
			return fail(err)
		}
	}
	a.banner(sb, bannerInfo{llm: llm, o: o, shown: shown, policy: ex.Settings, repo: ex.RepoPolicy,
		managed: firstManaged(managedStatusOfExplain(ex.Managed), st.Managed)})
	if err := s.probe(ctx, sb.Workdir); err != nil {
		return fail(err)
	}
	opts := harness.LaunchOptions{Mode: harness.Interactive, Yolo: sb.Launch.Yolo, CredentialProfile: sb.Launch.CredentialProfile,
		BedrockRegion: sb.Launch.BedrockRegion, Args: a.filterBypass(spec, sb, o.Args)}
	if o.Prompt != "" {
		opts.Mode, opts.Prompt = harness.Headless, o.Prompt
	}
	if o.Detach {
		if err := s.detach(ctx, opts); err != nil {
			return fail(err)
		}
		return nil
	}
	code, err := s.attach(ctx, opts, headless)
	if err != nil {
		return fail(err)
	}
	if err := s.end(ctx); err != nil {
		return err
	}
	return s.exit(code)
}

// boxCopyModeRefusal runs before the CLI stages a project copy. The Box
// runtime cannot receive a copy-mode request until Stage/Pull/Apply is wired.
func (a *App) boxCopyModeRefusal(copyMode bool, settings []sandboxapi.Setting) error {
	if a.backendName() != sandboxbackend.Box || !copyMode {
		return nil
	}
	origin := "the request"
	if setting, ok := settingOf(settings, "workdir.mode"); ok && setting.Value == config.OpenShellWorkdirCopy && setting.Origin != "" {
		origin = setting.Origin
	}
	return sandboxapi.Errorf(sandboxapi.CodeRuleUnenforceable,
		"Box Preview cannot apply workdir.mode=copy from %s without a copy transport", origin)
}

// The managed gateway's refusals of a caller it knows no enrollment of for
// a connector (managed_hook_peer.go): on a managed computer the
// organization sets each agent's connector up per account.
var unenrolledReasons = map[string]bool{
	"enterprise_managed_uid_unregistered":  true,
	"enterprise_managed_connector_unknown": true,
}

// harnessUnenrolled reports the managed gateway's refusal of a request for
// a connector the caller's account is not set up for.
func harnessUnenrolled(err error) bool {
	var e *sandboxapi.Error
	return errors.As(err, &e) && unenrolledReasons[strings.TrimSpace(e.Detail)]
}

// runPolicyRefusal asks the policy explain of the run and returns it, or
// the refusal of a run the policy forbids: an organization's constraints,
// or a repository policy that would loosen several settings, each refusal
// on its own line. On a managed computer the managed gateway judges the
// run when the create resolves it (managedRefusal). beforeReady is the ask
// before a managed computer's OpenShell is readied for the run
// (readyManaged): only a refusal stops the run there, and an explain that
// fails for another reason is asked again after the ready, as before.
func (a *App) runPolicyRefusal(ctx context.Context, api API, st *sandboxapi.Status, spec *harness.Spec, project string, o RunOptions,
	beforeReady bool) (*sandboxapi.Explain, error) {
	ex, err := api.Explain(ctx, sandboxapi.ExplainRequest{
		Harness: spec.Name, Pack: o.Pack, Profile: o.Profile, Project: project, Copy: o.Copy, Safe: o.Safe, Unmask: o.Unmask,
		Backend: a.Backend,
	})
	if err != nil {
		if st.Managed != nil && harnessUnenrolled(err) {
			return nil, a.unenrolledHarnessRefusal(ctx, api, spec, project, st.Managed)
		}
		if beforeReady && !policyRefusal(err) {
			return nil, nil
		}
		return nil, apiError(err)
	}
	var fatal []string
	for _, v := range ex.Violations {
		if v.Fatal {
			fatal = append(fatal, violationMessage(&v, v.Message, v.Detail, v.Admin))
		}
	}
	if len(fatal) > 0 {
		if ex.Managed != nil {
			return nil, a.managedRefusal(ctx, api, spec, project, o, fatal)
		}
		return nil, errors.New(strings.Join(fatal, "\n"))
	}
	return ex, nil
}

// unenrolledHarnessRefusal is the refusal of a run of spec on a managed
// computer whose managed gateway refused the preflight because the account
// is not set up for spec's connector. The caller's own policy, which a
// preflight without a harness reads (the agent `policy explain` shows),
// says whether the profile allows spec at all: the refusal names that
// limit, or the setup only IT can do, never the gateway's reason code
// (GAP-0459).
func (a *App) unenrolledHarnessRefusal(ctx context.Context, api API, spec *harness.Spec, project string, m *sandboxapi.ManagedStatus) error {
	profile, access := m.Profile, m.RequestAccess
	if ex, err := api.Explain(ctx, sandboxapi.ExplainRequest{Project: project}); err == nil && ex.Managed != nil {
		me := ex.Managed
		profile, access = firstNonEmpty(me.Profile, profile), firstNonEmpty(me.RequestAccess, access)
		if len(me.AllowedHarnesses) > 0 && !slices.ContainsFunc(me.AllowedHarnesses, func(h string) bool {
			return config.NormalizeConnectorName(h) == spec.Name
		}) {
			return errors.New(sandboxapi.HarnessNotAllowed(spec.Name, profile, access))
		}
	}
	return errors.New(sandboxapi.HarnessNotEnabled(spec.Name, profile, access))
}

// firstStartFailure reports a create failure a MicroVM's first start, which
// prepares a disk, may be behind: OpenShell's or DefenseClaw's own error,
// not a refusal of the policy, the account or the request, which a retry
// does not change and the disk hint has nothing to do with (GAP-0493,
// GAP-0483).
func firstStartFailure(err error) bool {
	var e *sandboxapi.Error
	if !errors.As(err, &e) {
		return true
	}
	switch e.Code {
	case sandboxapi.CodeUpstream, sandboxapi.CodeInternal, sandboxapi.CodePolicyRejected:
		return true
	}
	return false
}

// headlessRm reports whether a run's sandbox goes at the end of its session
// though it has no --rm: a headless run in the foreground (--prompt, or the
// harness's print mode, as the shell wrapper's `claude -p` passes it) that
// created its sandbox, without --keep or sandbox.openshell.keep_headless. It goes
// by the rules of --rm: a copy whose work was not brought back is kept, and
// a mounted folder's undo point stays when its changes could not be
// reviewed or nobody kept them. A detached run keeps its sandbox, and a run
// that resumes this folder's sandbox (offerResume) is a connect, which
// keeps it too.
func (a *App) headlessRm(o RunOptions, headless bool) bool {
	if !headless || o.Detach || o.Rm || o.Keep {
		return false
	}
	return a.Cfg == nil || !a.Cfg.Sandbox.OpenShell.KeepHeadless
}

func printMode(spec *harness.Spec, args []string) bool {
	has := func(flags ...string) bool {
		for _, a := range args {
			for _, f := range flags {
				if a == f || strings.HasPrefix(a, f+"=") {
					return true
				}
			}
		}
		return false
	}
	switch spec.Name {
	case "claudecode", "cursor", "devin":
		return has("-p", "--print")
	case "codex":
		return len(args) > 0 && args[0] == "exec"
	case "opencode":
		return len(args) > 0 && args[0] == "run"
	case "copilot":
		return has("-p", "--prompt")
	case "amp":
		return has("-x", "--execute")
	case "kiro":
		return has("--no-interactive")
	case "hermes":
		return has("-q", "--query")
	case "antigravity":
		return has("-p", "--print", "--prompt", "-print", "-prompt")
	}
	return false
}

func printHint(spec *harness.Spec) string {
	switch spec.Name {
	case "claudecode", "cursor", "devin":
		return ` or -- -p "TEXT"`
	case "codex":
		return ` or -- exec "TEXT"`
	case "opencode":
		return ` or -- run "TEXT"`
	case "copilot":
		return ` or -- -p "TEXT"`
	case "amp":
		return ` or -- -x "TEXT"`
	case "kiro":
		return ` or -- --no-interactive "TEXT"`
	case "hermes":
		return ` or -- chat -q "TEXT"`
	case "antigravity":
		return ` or -- -p "TEXT"`
	}
	return ""
}

// filterBypass drops, from a safe sandbox's pass-through arguments, the
// harness flags that turn its own permission prompts off
// (harness.Spec.BypassArgs), and says so, with the organization's reason
// when it is the organization's.
func (a *App) filterBypass(spec *harness.Spec, sb *sandboxapi.Sandbox, args []string) []string {
	if sb.Launch.Yolo {
		return args
	}
	kept, dropped := spec.BypassArgs(args)
	if len(dropped) > 0 {
		why := ""
		if reason := a.promptsKept(sb); reason != "harness prompts kept" {
			why = " (" + reason + ")"
		}
		a.warn(strings.Join(dropped, " ") + " is ignored: this sandbox keeps " + spec.DisplayName + "'s permission prompts" + why)
	}
	return kept
}

// infoArgs reports an invocation that only prints the harness's version or
// help (`claude --version` through the shell wrapper): no agent session, so
// no sandbox.
func infoArgs(o RunOptions) bool {
	if len(o.Args) != 1 || o.Prompt != "" || o.Detach {
		return false
	}
	switch o.Args[0] {
	case "--version", "-v", "-V", "--help", "-h":
		return true
	}
	return false
}

// runInfo answers a version or help invocation: with the harness installed
// on this machine it answers (it runs no agent); without it, the sandbox
// image's version, or how to run it.
func (a *App) runInfo(spec *harness.Spec, args []string) error {
	if a.Getenv(wrapper.EnvBypass) == "" {
		if path, err := a.LookPath(spec.Command); err == nil {
			// A command named like the harness that calls the sandbox
			// again answers from the image below instead.
			env := append(a.Environ(), wrapper.EnvBypass+"=1")
			return a.ExecProcess(path, append([]string{spec.Command}, args...), env)
		}
	}
	if args[0] == "--help" || args[0] == "-h" {
		a.println(spec.Command + " is not installed on this machine; DefenseClaw runs " + spec.DisplayName + " in a sandbox.")
		a.println("  " + CommandName + " run " + HarnessArg(spec) + " [-- " + spec.DisplayName + " arguments]   (see `" + CommandName + " run --help`)")
		return nil
	}
	var latest image.Record
	if recs, err := a.Images.List(); err == nil {
		for _, r := range recs {
			if r.Connector == spec.Name && r.HookFireVerified && r.BuiltAt.After(latest.BuiltAt) {
				latest = r
			}
		}
	}
	if latest.HarnessVersion == "" {
		return fmt.Errorf("%s is not installed on this machine, and no %s sandbox image is built yet (`%s image build %s`)",
			spec.Command, spec.DisplayName, CommandName, HarnessArg(spec))
	}
	a.println(latest.HarnessVersion + " (" + spec.DisplayName + ", in the DefenseClaw sandbox image)")
	return nil
}

// hostSubcommands are the harness subcommands (with the second words they
// take, when they have some) that manage the harness installed on this
// machine: its settings, MCP server list, plugins, login and updates. They
// start no agent, and in a sandbox they would change only the sandbox's
// copy (after creating one, image build included). Anything not listed,
// `claude mcp serve` (Claude Code as an MCP server) among it, runs in the
// sandbox.
var hostSubcommands = map[string]map[string][]string{
	"claudecode": {
		"config": nil, "plugin": nil, "setup-token": nil, "doctor": nil, "update": nil, "install": nil, "migrate-installer": nil,
		"mcp": {"add", "add-json", "add-from-claude-desktop", "get", "list", "remove", "reset-project-choices"},
	},
	"codex": {
		"login": nil, "logout": nil, "completion": nil,
		"mcp": {"add", "get", "list", "remove", "login", "logout"},
	},
}

// hostArgs reports an invocation of one of spec's hostSubcommands (the
// wrapper's `claude mcp add ...`).
func hostArgs(spec *harness.Spec, o RunOptions) bool {
	if len(o.Args) == 0 || o.Prompt != "" || o.Detach {
		return false
	}
	second, ok := hostSubcommands[spec.Name][o.Args[0]]
	if !ok {
		return false
	}
	if second == nil || len(o.Args) == 1 {
		// `claude mcp` alone prints its help.
		return true
	}
	return o.Args[1] == "--help" || o.Args[1] == "-h" || slices.Contains(second, o.Args[1])
}

// runHost runs a hostSubcommands invocation with the harness installed on
// this machine, the way the user would without the wrapper.
func (a *App) runHost(spec *harness.Spec, args []string) error {
	what := "`" + spec.Command + " " + args[0] + "`"
	if a.Getenv(wrapper.EnvBypass) == "" {
		if path, err := a.LookPath(spec.Command); err == nil {
			fmt.Fprintln(a.IO.Err, terminalText(a.dim(what+" manages "+spec.DisplayName+" on this machine, so it runs outside the sandbox")))
			// A command named like the harness that calls the sandbox again
			// runs the harness directly.
			env := append(a.Environ(), wrapper.EnvBypass+"=1")
			return a.ExecProcess(path, append([]string{spec.Command}, args...), env)
		}
	}
	return fmt.Errorf("%s manages %s on this machine, where it is not installed; a sandbox has its own copy: "+
		"`%s connect NAME --shell` opens a shell in one", what, spec.DisplayName, CommandName)
}

// runNative execs the harness directly inside a sandbox.
func (a *App) runNative(spec *harness.Spec, args []string) error {
	path, err := a.LookPath(spec.Command)
	if err != nil {
		return fmt.Errorf("already inside sandbox %s, but %s is not on PATH", a.Getenv(openshell.EnvSandboxName), spec.Command)
	}
	return a.ExecProcess(path, append([]string{spec.Command}, args...), a.Environ())
}

// preflight checks that the daemon runs with sandboxes available, after it
// readied a managed computer's OpenShell for the run (readyManaged).
func (a *App) preflight(ctx context.Context, api API, run sandboxapi.ReadyRequest, beforeReady readyCheck) (*sandboxapi.Status, error) {
	return a.checkSandboxes(ctx, api, true, run, beforeReady)
}

// checkSandboxes is preflight; without ready, a managed computer's OpenShell
// that a run readies passes as it is (`sandbox wrap` installs nothing).
// run names the agent a ready is for, and the run's pack; beforeReady (when
// set) refuses the run before the ready installs or starts anything
// (readyManaged).
func (a *App) checkSandboxes(ctx context.Context, api API, ready bool, run sandboxapi.ReadyRequest,
	beforeReady readyCheck) (*sandboxapi.Status, error) {
	st, err := api.Status(ctx)
	if err != nil {
		return nil, apiError(err)
	}
	a.noteManaged(st)
	if !st.Enabled {
		return nil, &DisabledError{Message: st.OffMessage() + sandboxRuntimeMissing()}
	}
	// GET status describes the configured default. An explicit run may use
	// another registered runtime, and an unregistered default may leave
	// OpenShell's status visible as a fallback. Judge the run's own backend
	// before readiness or availability can block the wrong runtime.
	if st.Backend != "" {
		selected := run.Backend
		if selected == "" {
			selected = st.Backend
		}
		if selected != st.Backend || !slices.Contains(st.Backends, selected) {
			selector, ok := api.(interface {
				StatusForBackend(context.Context, string) (*sandboxapi.Status, error)
			})
			if !ok {
				return nil, sandboxapi.Errorf(sandboxapi.CodeUnavailable, "selected sandbox backend status is unavailable")
			}
			st, err = selector.StatusForBackend(ctx, selected)
			if err != nil {
				return nil, apiError(err)
			}
			if st == nil || st.Backend != selected {
				return nil, sandboxapi.Errorf(sandboxapi.CodeUnavailable,
					"selected sandbox backend status is incomplete; restart or upgrade the sandbox daemon and try again")
			}
			a.noteManaged(st)
		}
	}
	if !st.Available && st.Managed != nil {
		switch st.ManagedOff() {
		case sandboxapi.ManagedOffOrganization, sandboxapi.ManagedOffProfile, sandboxapi.ManagedOffUnavailable:
			return nil, &DisabledError{Message: st.OffMessage(), Enabled: st.Enabled}
		}
	}
	if st.DockerGroupMissing {
		_, detail, fix := dockerGroupMissingRow(st.Managed != nil)
		return nil, fmt.Errorf("sandboxes are unavailable: %s; %s", detail, fix.Summary)
	}
	if !ready && readiesAtRun(api, st) {
		return st, nil
	}
	if st, err = a.readyManaged(ctx, api, st, run, beforeReady); err != nil {
		return nil, err
	}
	st = a.accountStatus(ctx, st, run.Harness)
	if !st.Available && st.Managed != nil {
		// Why sandboxes are off for the account is sandboxapi.Status.ManagedOff,
		// the order `sandbox status` and `sandbox doctor` read: a reason that
		// holds before another account's gateway (the install's, here: no
		// release that runs a sandbox) is the one named, never the retry
		// hint that cannot help (GAP-2024).
		switch st.ManagedOff() {
		case sandboxapi.ManagedOffOrganization, sandboxapi.ManagedOffProfile, sandboxapi.ManagedOffUnavailable:
			return nil, &DisabledError{Message: st.OffMessage(), Enabled: st.Enabled}
		}
	}
	if !st.Available && st.Managed != nil && st.ManagedOff() == sandboxapi.ManagedOffElsewhere {
		// Another account runs sandboxes on this computer now: the daemon's
		// one-account-at-a-time text and who to contact (GAP-0461).
		if ready {
			a.recordBusyRefusal(ctx, api, run.Harness)
		}
		return nil, errors.New(sandboxapi.DisplayText(firstNonEmpty(st.Reason, sandboxapi.AccountBusyMessage+".")) + " " +
			"F" + strings.TrimPrefix(busyContact(st.Managed.RequestAccess), "f") + ".")
	}
	if !st.Available && st.Managed != nil && st.PortConflict != nil {
		return nil, errors.New(st.PortConflict.Message())
	}
	if !st.Available {
		reason := firstNonEmpty(st.Reason, "the daemon is not connected to an OpenShell gateway")
		return nil, fmt.Errorf("sandboxes are unavailable: %s (see `%s doctor`)", reason, CommandName)
	}
	return st, nil
}

// recordBusyRefusal lets a managed computer's daemon record this run's
// account-busy refusal in the managed audit and telemetry (GAP-0598): the
// daemon answers busy at once, starting and installing nothing, and reports
// it to the managed gateway. Its answer is not used; the run is refused with
// the status's own text either way.
func (a *App) recordBusyRefusal(ctx context.Context, api API, harnessName string) {
	ready, ok := api.(readier)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	_, _ = ready.Ready(ctx, sandboxapi.ReadyRequest{Harness: harnessName})
}

// policyRefusal reports a create the sandbox policy refused or could not
// load: no MicroVM disk was prepared, so the disk hint does not apply
// (GAP-0440).
func policyRefusal(err error) bool {
	e := sandboxapi.AsError(err)
	switch e.Code {
	case sandboxapi.CodePackInvalid, sandboxapi.CodeAdminViolation, sandboxapi.CodePolicyViolation:
		return true
	}
	return strings.HasPrefix(e.Detail, sandboxrelay.ReasonPolicyUnloadable)
}

// refuseForbiddenAccount refuses the run of an account whose organization
// does not allow it sandboxes, by the managed gateway's own settled view
// (ManagedAccountPolicy), before the run reaches the account's sandbox
// daemon: its socket starts the daemon, which then held the sandbox ports
// and wrote its state for an account that can run no sandbox (GAP-0534).
// The words are the daemon's ready refusal. A view that is provisional (the
// directory has not answered yet), that allows the account, or that the
// gateway did not give leaves the decision to the daemon, as before; an
// agent or pack refusal is the daemon's too.
func (a *App) refuseForbiddenAccount(ctx context.Context, harness string) error {
	if a.ManagedAccountPolicy == nil {
		return nil
	}
	view, err := a.ManagedAccountPolicy(ctx, harness)
	if err != nil || view == nil || view.Provisional || view.Allowed {
		return nil
	}
	if a.ManagedOrganizationOff != nil && a.ManagedOrganizationOff(ctx) {
		// The organization's switch outranks the account's profile
		// (sandboxapi.Status.ManagedOff): the words of `sandbox status`.
		return &DisabledError{Message: sandboxapi.OrganizationOffMessage(view.RequestAccess) + sandboxRuntimeMissing()}
	}
	a.managedSeen = managedStatusOfExplain(view)
	return apiError(&sandboxapi.Error{Code: sandboxapi.CodeAdminViolation, Status: http.StatusForbidden,
		Message: sandboxapi.AccountNotAllowedMessage, Detail: sandboxrelay.ReasonNotAllowed})
}

// readyCheck judges a run before its ready installs or starts anything
// (readyManaged): an error refuses the run; announce false is a run the
// ready itself refuses, which installs nothing and so gets no install
// notice (GAP-0534).
type readyCheck func(ctx context.Context, st *sandboxapi.Status) (announce bool, err error)

// managedExplainAllowsAgent reports whether the caller's managed policy view
// allows the agent conn in a sandbox: sandboxes allowed for the account, and
// the agent on the profile's list when it has one (the daemon's ready and
// the create judge both).
func managedExplainAllowsAgent(me *sandboxapi.ManagedExplain, conn string) bool {
	if !me.Allowed {
		return false
	}
	return len(me.AllowedHarnesses) == 0 || slices.ContainsFunc(me.AllowedHarnesses, func(h string) bool {
		return config.NormalizeConnectorName(h) == conn
	})
}

// readier is a daemon client that readies a managed computer's OpenShell
// (sandboxapi.Client.Ready).
type readier interface {
	Ready(ctx context.Context, req sandboxapi.ReadyRequest) (*sandboxapi.Status, error)
}

// readyManaged asks a managed computer's sandbox daemon to ready the
// account's OpenShell when the organization runs sandboxes here but it is
// not ready yet: setup mode installs the pinned release at the first run,
// and both modes start the account's gateway on demand. A run whose
// preflight stopped at that status never reached the create that readied it
// (GAP-0437, GAP-0441). Any other status is st. beforeReady (when set)
// refuses the run first: what the run's policy forbids installs nothing
// (GAP-0812).
func (a *App) readyManaged(ctx context.Context, api API, st *sandboxapi.Status, run sandboxapi.ReadyRequest,
	beforeReady readyCheck) (*sandboxapi.Status, error) {
	if !readiesAtRun(api, st) {
		return st, nil
	}
	announce := true
	if beforeReady != nil {
		var err error
		if announce, err = beforeReady(ctx, st); err != nil {
			return nil, err
		}
	}
	switch {
	case !announce:
	case a.managedInstallPending(st.Managed):
		a.note(strings.TrimSpace("Installing OpenShell "+st.Managed.OpenShellVersion) + " for your account and starting it (first run only)…")
	default:
		a.note("Starting your OpenShell gateway…")
	}
	ready, err := api.(readier).Ready(ctx, run)
	if err != nil {
		return nil, apiError(err)
	}
	// The openshell CLI the daemon installed was not there when this
	// command read where it is.
	if a.Cfg != nil && a.OpenShellCLI != nil {
		if cli := a.OpenShellCLI(); cli != "" {
			a.Cfg.Sandbox.OpenShell.Binary = cli
		}
	}
	return ready, nil
}

// readiesAtRun reports a managed computer's status whose organization runs
// sandboxes here while the account's OpenShell is not ready yet, which the
// daemon readies for a run.
func readiesAtRun(api API, st *sandboxapi.Status) bool {
	_, ok := api.(readier)
	return ok && !st.Available && st.Managed != nil && st.Managed.Unavailable == "" && st.GatewayElsewhere == ""
}

// checkNewName refuses, before anything else happens, a --name OpenShell
// does not create.
func checkNewName(name string) error {
	switch {
	case name == "":
		return nil
	case openshell.ValidSandboxName(name) && len(name) > openshell.MaxSandboxNameLen:
		return fmt.Errorf("--name %q is %d characters; OpenShell takes at most %d", name, len(name), openshell.MaxSandboxNameLen)
	case !openshell.ValidNewSandboxName(name):
		return fmt.Errorf("--name %q: use at most %d lowercase letters, digits and '-', starting and ending with a letter or digit",
			name, openshell.MaxSandboxNameLen)
	}
	return nil
}

// checkNameFree refuses a name an existing sandbox has, with the ways on.
func (a *App) checkNameFree(ctx context.Context, api API, name string, headless bool) error {
	sb, err := api.Get(ctx, name)
	switch {
	case err == nil && sb.Phase == "deleted":
		// A deleted sandbox whose snapshot was kept: nothing to resume.
		return fmt.Errorf("the name %s holds the kept undo point of a deleted sandbox: `%s undo %s` restores the folder to it, "+
			"`%s delete %s` drops it; or choose another --name", name, CommandName, name, CommandName, name)
	case err == nil:
		return nameTakenError(name, headless)
	case sandboxapi.IsCode(err, sandboxapi.CodeNotFound):
		return nil
	}
	return apiError(err)
}

// dockerDesktopRefusal refuses a run, before its image is built or its
// sandbox is made, on a Mac whose gateway runs the docker driver on a
// Docker Desktop whose Linux VM kernel has no usable Landlock: its
// sandboxes run on that kernel, and OpenShell's supervisor fails every one
// of them. Docker Desktop is asked only in that case (one `docker info`),
// and then its VM is probed for Landlock as the doctor does, in a local
// image: 6.12.65-linuxkit has no Landlock, 7.0.14-linuxkit (Docker Desktop
// 29.8) has ABI 8, and a refusal by name alone kept every Mac on a newer
// Docker Desktop from running a docker-driver sandbox (rel-1-0-10:GAP-0007).
// A VM that cannot be checked is refused too, with the doctor fix that
// downloads the image to check in (GAP-1705: the image build, which a
// managed account's doctor does not do). A Docker VM that is not Docker Desktop
// (Colima, OrbStack), and a Docker that does not answer, are left to try,
// as on Linux.
//
// It is the one verdict on that VM: the doctor's last line asks it too
// (spec nil), with the answer its Landlock row read (probe: the doctor's
// App.doctorLandlock, run's App.DockerVMLandlock), so the doctor never
// calls ready a Mac where every run is refused (rel-1-0-10:GAP-1746). Only
// a run says it built and created nothing (rel-1-0-10:GAP-1758).
func (a *App) dockerDesktopRefusal(ctx context.Context, d openshell.Driver, spec *harness.Spec, probe func(context.Context) (int, string, error)) error {
	if a.GOOS != "darwin" || d.Name != openshell.DriverDocker {
		return nil
	}
	if engine, err := a.DockerEngine(ctx); err != nil || !openshell.IsDockerDesktop(engine) {
		return nil
	}
	abi, _, err := probe(ctx)
	if err == nil && abi >= openshell.MinLandlockABI {
		return nil
	}
	why := "Docker Desktop's Linux VM has no Landlock, which OpenShell sandboxes need"
	step := "update Docker Desktop, or run sandboxes in OpenShell MicroVMs, which have their own kernel: `" + CommandName + " setup` switches the gateway to them (or `" +
		CommandName + " doctor --fix`; details: " + setupTroubleshootingURL + ")"
	switch {
	case errors.Is(err, openshell.ErrLandlockDisabled):
		why = "Docker Desktop's Linux VM has Landlock turned off, and OpenShell sandboxes need it"
	case errors.Is(err, openshell.ErrNoProbeImage):
		// The harness image is built on the base image: its build downloads
		// it, on a managed account too, whose doctor leaves the host to the
		// administrator and downloads nothing (GAP-1705).
		why = "DefenseClaw could not check Docker Desktop's Linux VM for the Landlock OpenShell sandboxes need: the OpenShell base image it checks in " +
			"is not on this machine yet"
		step = "`" + CommandName + " image build` downloads it (about 4 GB) with the harness images; then check again"
		if spec != nil {
			step = "`" + CommandName + " image build " + HarnessArg(spec) + "` downloads it (about 4 GB) with the " + spec.DisplayName + " image; then run this again"
		}
	case err != nil && !errors.Is(err, openshell.ErrLandlockMissing):
		why = "DefenseClaw could not check Docker Desktop's Linux VM for the Landlock OpenShell sandboxes need (" + err.Error() + ")"
	case err == nil && abi > 0:
		why = fmt.Sprintf("Docker Desktop's Linux VM has Landlock ABI %d, and OpenShell sandboxes need ABI %d or newer", abi, openshell.MinLandlockABI)
	}
	msg := "no sandbox can start on this gateway: it runs sandboxes on the docker driver, and " + why
	if spec != nil {
		msg += "; nothing was built or created"
	}
	return withNextStep(errors.New(msg), step)
}

// withNextStep puts DefenseClaw's way on after err on a line of its own
// ("  → …"), where it is not lost at the end of what OpenShell said.
func withNextStep(err error, step string) error {
	return fmt.Errorf("%w\n  → %s", err, step)
}

// landlockHint completes, on macOS, a sandbox that ended in the error
// phase for a reason naming Landlock (OpenShell's supervisor probes it
// before the harness runs) on a gateway that runs the docker driver: there
// sandboxes run on the kernel of Docker Desktop's Linux VM, which has none
// today, and OpenShell's MicroVM driver, which boots each sandbox with a
// kernel of its own, is the way on. The hint follows OpenShell's own
// output (its Landlock probe error, box drawing and all) on a line of its
// own. driver is the gateway's compute driver, asked for only when the
// failure is one of those.
func (a *App) landlockHint(err error, driver func() openshell.Driver) error {
	if err == nil || a.GOOS != "darwin" {
		return err
	}
	if msg := strings.ToLower(err.Error()); !strings.Contains(msg, "error state") || !strings.Contains(msg, "landlock") {
		return err
	}
	if driver().Name != openshell.DriverDocker {
		return err
	}
	return withNextStep(err, "this gateway runs sandboxes on the docker driver, and Docker Desktop's Linux VM has no Landlock, which OpenShell sandboxes need: "+
		"switch the gateway to MicroVMs with `"+CommandName+" setup` (or `"+CommandName+" doctor --fix`; see "+setupTroubleshootingURL+")")
}

// gatewayDriver is the compute driver of the daemon's gateway, from its
// status: docker from a daemon too old to say (it drove no other), and the
// zero Driver, which mounts nothing, for one DefenseClaw does not know.
func gatewayDriver(st *sandboxapi.Status) openshell.Driver {
	name := ""
	if st != nil && st.Gateway != nil {
		name = st.Gateway.Driver
	}
	d, _ := openshell.LookupDriver(name)
	return d
}

// statusDriver is the compute driver of the daemon's gateway, read now:
// docker when the daemon does not answer (what it drove before it could
// say).
func statusDriver(ctx context.Context, api API) openshell.Driver {
	st, err := api.Status(ctx)
	if err != nil {
		st = nil
	}
	return gatewayDriver(st)
}

// mountRefusal says why the driver mounts no host folders.
func mountRefusal(d openshell.Driver) string {
	return firstNonEmpty(d.MountRefusal, "this gateway's compute driver mounts no host folders")
}

// sandboxDisk names the gateway setting that sizes a sandbox's own disk,
// where the driver gives it one: a MicroVM writes to an overlay disk of
// [openshell.drivers.vm] overlay_disk_mib (4096 by default); a docker
// sandbox writes to the Docker host's storage (""). Like landlockHint's
// Docker Desktop wording, it names a setting of one driver, which the
// driver table does not hold.
func sandboxDisk(d openshell.Driver) string {
	if d.Name == openshell.DriverVM {
		return "overlay_disk_mib under [openshell.drivers.vm] in the OpenShell gateway's gateway.toml"
	}
	return ""
}

// limitsIgnoredText is the warning of a --cpu or --memory the gateway's
// compute driver does not enforce per sandbox (the daemon warns the same
// at create; the banner does not repeat it).
const limitsIgnoredText = "cpu/memory limits have no effect on the OpenShell vm driver: every MicroVM gets [openshell.drivers.vm] vcpus and mem_mib"

// driverFlagNotes says, before anything is copied or created, which of a
// new sandbox's flags the gateway's compute driver does not honour: without
// host mounts the run works on a copy, which takes no snapshot, and
// without per-sandbox limits every sandbox gets the gateway's own. What it
// warns about is recorded in shown.
func (a *App) driverFlagNotes(o RunOptions, d openshell.Driver, shown map[string]bool) {
	if o.NoSnapshot && !d.HostMounts {
		a.note("--no-snapshot does not apply: " + mountRefusal(d) + ", so the run works on a copy, which takes no snapshot")
	}
	if !d.SandboxLimits && (strings.TrimSpace(o.CPU) != "" || strings.TrimSpace(o.Memory) != "") {
		a.warn(limitsIgnoredText)
		shown[warningKey(limitsIgnoredText)] = true
	}
}

// driverClamp reports the daemon's clamp of a mount to copy mode because
// the gateway's compute driver mounts no host folders: the copy note says
// it (copyPolicyNote), not an organization's refusal.
func driverClamp(v sandboxapi.Violation) bool {
	return v.Key == "workdir.mode" && v.Constraint == packs.ConstraintComputeDriver
}

// driverCopyNote is the copy note of a run on a driver without host mounts.
func driverCopyNote(d openshell.Driver) string {
	return "copy mode: " + mountRefusal(d) + "; " + copyBackText
}

// copyBackText ends a copy note with how the copy's work reaches the
// folder: the session's end offers to bring it back (endCopy), and a run
// that does not ask (a headless run, --yes, a skip) leaves it for pull.
const copyBackText = "the agent works on a copy, and your folder changes only when you bring its work back: " +
	"at the end of the session, or later with `" + CommandName + " pull NAME --apply`"

func nameTakenError(name string, headless bool) error {
	resume := "`" + CommandName + " connect " + name + "`"
	if headless {
		resume = "`" + CommandName + " connect " + name + " --prompt TEXT`"
	}
	return fmt.Errorf("a sandbox named %s already exists: resume it with %s, delete it with `%s delete %s`, or choose another --name",
		name, resume, CommandName, name)
}

// nameConflict reports the daemon's refusal of a name one of its sandboxes
// has.
func nameConflict(err error) bool {
	var e *sandboxapi.Error
	return errors.As(err, &e) && e.Code == sandboxapi.CodeConflict && strings.HasPrefix(e.Message, "a sandbox named ")
}

// freeName generates a sandbox name no sandbox has (a copy-mode run stages
// under it before the daemon could refuse it).
func (a *App) freeName(ctx context.Context, api API, project string) (string, error) {
	for i := 0; i < 8; i++ {
		name, err := manager.GenerateName(project)
		if err != nil {
			return "", err
		}
		_, err = api.Get(ctx, name)
		switch {
		case sandboxapi.IsCode(err, sandboxapi.CodeNotFound):
			return name, nil
		case err != nil:
			return "", apiError(err)
		}
	}
	return "", errors.New("could not pick a free sandbox name; pass --name")
}

// buildNote says, when the harness image for the gateway's compute driver
// d is missing, that the run builds it first, and when the gateway's
// MicroVM driver has not prepared the image the sandbox boots (firstBoot,
// the daemon's Explain.VMFirstBoot), that its first start prepares it.
func (a *App) buildNote(spec *harness.Spec, o RunOptions, d openshell.Driver, firstBoot bool) string {
	var parts []string
	if !o.NoBuild {
		if ok, err := a.Images.Current(spec, image.MicroVMTarget(d)); err == nil && !ok {
			// Sizes and times differ by harness and by what the build cache
			// already holds.
			parts = append(parts, "building its image first, which can take a few minutes")
		}
	}
	if firstBoot {
		parts = append(parts, "the first start prepares its MicroVM disk: about a minute")
	}
	if len(parts) == 0 {
		return ""
	}
	return " (" + strings.Join(parts, "; then ") + ")"
}

// checkHostPorts refuses a --host-port DefenseClaw does not open, the way
// the daemon refuses a --credential for one: DefenseClaw's own listeners
// and the gateways, and ports the organization or the pack keeps closed.
// The daemon would only drop them, after the banner promised them.
func (a *App) checkHostPorts(spec *harness.Spec, project string, o RunOptions, st *sandboxapi.Status, ex *sandboxapi.Explain) error {
	if len(o.HostPorts) == 0 || a.Cfg == nil {
		return nil
	}
	eff, _, err := packs.Resolve(a.Cfg, packs.Flags{Pack: o.Pack, Harness: spec.Name, Project: project, Profile: o.Profile,
		Copy: o.Copy, Safe: o.Safe, Unmask: o.Unmask, OpenShellGatewayPort: gatewayPort(st)})
	if err != nil {
		// The daemon resolved this run already; it reports what is wrong.
		return nil
	}
	for _, port := range o.HostPorts {
		err := eff.Allow(packs.Action{Kind: packs.ActionHostPort, Port: port})
		if err == nil {
			continue
		}
		var v *packs.Violation
		if !errors.As(err, &v) {
			return fmt.Errorf("--host-port %d: %w", port, err)
		}
		w := wireViolation(*v)
		if required := requiredPack(ex); required != "" && !w.Admin {
			// The pack is the organization's, not the user's choice.
			w.Message = strings.Replace(w.Message, "the "+required+" sandbox pack", "the "+required+" sandbox pack your organization requires "+
				"(openshell.admin.required_pack)", 1)
		}
		return fmt.Errorf("--host-port %d: %s", port, violationMessage(&w, w.Message, w.Detail, w.Admin))
	}
	return nil
}

// requiredPack is the pack the organization requires (the run's pack comes
// from openshell.admin.required_pack), or "".
func requiredPack(ex *sandboxapi.Explain) string {
	if ex == nil {
		return ""
	}
	for _, s := range ex.Settings {
		if s.Key == "pack" && s.Source == string(packs.SourceAdmin) {
			return firstNonEmpty(s.Value, ex.Pack)
		}
	}
	return ""
}

// gatewayPort is the OpenShell gateway's port from the daemon's status (0
// when unknown).
func gatewayPort(st *sandboxapi.Status) int {
	if st == nil || st.Gateway == nil {
		return 0
	}
	u, err := url.Parse(st.Gateway.Endpoint)
	if err != nil {
		return 0
	}
	port, _ := strconv.Atoi(u.Port())
	return port
}

// preflightViolations prints what the policy changed about the run before
// anything is copied or created, and returns them so the banner does not
// repeat them. A flag the organization overrode is confirmed on a
// terminal: the run would not do what was asked.
func (a *App) preflightViolations(list []sandboxapi.Violation) (map[string]bool, error) {
	shown := map[string]bool{}
	overridden := false
	for _, v := range list {
		if v.Fatal {
			continue
		}
		if driverClamp(v) {
			// The gateway's, not the organization's: the copy note says it.
			shown[violationKey(v)] = true
			continue
		}
		a.warn(a.violationText(&v, v.Message, v.Detail, v.Admin))
		shown[violationKey(v)] = true
		overridden = overridden || (v.Admin && v.Source == string(packs.SourceFlag))
	}
	if overridden && a.IO.TTY {
		yes, err := a.ask("Your organization's policy overrides a flag you passed. Run with its setting?", true, false)
		if err != nil {
			return nil, err
		}
		if !yes {
			a.note("cancelled; no sandbox was created")
			return nil, &Silent{Err: errors.New("the run was cancelled")}
		}
	}
	return shown, nil
}

// resourceClamps are the organization's limits on --cpu and --memory as
// clamps of the flags. The policy preflight does not take them, but its
// settings carry the organization's limit, and a flag above it is
// overridden like any other: said before the run and confirmed. The
// daemon's own clamp at create reads the same, so the banner does not
// repeat it.
func resourceClamps(o RunOptions, ex *sandboxapi.Explain) []sandboxapi.Violation {
	var out []sandboxapi.Violation
	for _, q := range []struct {
		key, flag string
		parse     func(string) (int64, error)
	}{
		{"resources.cpu", o.CPU, config.ParseOpenShellCPU},
		{"resources.memory", o.Memory, config.ParseOpenShellMemory},
	} {
		asked := strings.TrimSpace(q.flag)
		if asked == "" {
			continue
		}
		var limit *sandboxapi.Setting
		for i := range ex.Settings {
			if s := &ex.Settings[i]; s.Key == q.key && s.Source == string(packs.SourceAdmin) {
				limit = s
			}
		}
		if limit == nil {
			continue
		}
		ceiling, err := q.parse(limit.Value)
		if err != nil {
			continue
		}
		if want, err := q.parse(asked); err != nil || want <= ceiling {
			continue
		}
		out = append(out, sandboxapi.Violation{
			Key: q.key, Source: string(packs.SourceFlag), Attempted: asked, Enforced: limit.Value, Admin: true,
			Constraint: firstNonEmpty(limit.Origin, "openshell.admin.max_resources"),
			Message:    sandboxapi.AdminMessage + ": " + q.key,
			Detail:     "your organization caps sandbox " + strings.TrimPrefix(q.key, "resources.") + " at " + limit.Value,
		})
	}
	return out
}

// copyPolicyNote says why a run the user did not ask to copy works on a
// copy: the gateway's compute driver mounts no host folders, the
// organization requires it for this folder, or its required pack works on
// copies. An organization's clamp of a flag was said already (preflight).
func copyPolicyNote(ex *sandboxapi.Explain, o RunOptions, d openshell.Driver) string {
	if o.Copy {
		return ""
	}
	for _, v := range ex.Violations {
		if v.Key == "workdir.mode" && !driverClamp(v) {
			return ""
		}
	}
	for _, s := range ex.Settings {
		if s.Key != "workdir.mode" || s.Value != config.OpenShellWorkdirCopy {
			continue
		}
		if s.Origin == packs.ConstraintComputeDriver {
			// The gateway's clamp: its source is the gateway, not the
			// organization.
			return driverCopyNote(d)
		}
		if s.Source == string(packs.SourceRepo) {
			return "copy mode: the project's repository policy (" + packs.RepoPolicyPath + ") asks for a copy; " + copyBackText
		}
		if s.Source != string(packs.SourceAdmin) {
			continue
		}
		why := "your organization's policy runs it on a copy"
		switch s.Origin {
		case "openshell.admin.require_copy_for":
			why = "your organization requires copy mode for this folder"
		case "openshell.admin.required_pack":
			why = "the " + firstNonEmpty(ex.Pack, "required") + " pack your organization requires works on copies"
		case "openshell.admin.allow_mount":
			why = "your organization does not allow live mounts"
		}
		return "copy mode: " + why + " (" + s.Origin + "); " + copyBackText
	}
	if !d.HostMounts && settingValue(ex.Settings, "workdir.mode") != config.OpenShellWorkdirCopy {
		// A daemon whose policy does not clamp for the driver itself.
		return driverCopyNote(d)
	}
	return ""
}

func violationKey(v sandboxapi.Violation) string {
	return v.Key + "\x00" + v.Constraint + "\x00" + v.Attempted
}

// warningKey is the key of a warning the run printed before the create, so
// the banner does not repeat the daemon's own copy of it.
func warningKey(text string) string {
	return "warning\x00" + text
}

// liveMountHolder returns the sandbox that mounts project (or a folder
// inside or around it) live, stopped or not: the daemon refuses a second
// live mount of it (two would each undo the other's work). Nil when none
// does or the daemon cannot list them (the create then says so itself).
func (a *App) liveMountHolder(ctx context.Context, api API, project string) *sandboxapi.Sandbox {
	list, err := api.List(ctx)
	if err != nil {
		return nil
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
	for i := range list {
		sb := list[i]
		if sb.WorkdirMode != config.OpenShellWorkdirMount || sb.Project == "" || sb.Phase == "deleted" {
			continue
		}
		if workspace.Overlaps(project, sb.Project) {
			return &sb
		}
	}
	return nil
}

// resolveLiveMount asks what to do about the sandbox holding the folder's
// live mount: work on a copy (the default), delete that sandbox first
// (`sandbox delete` confirms and names what goes), or start nothing. It
// names the holder's folder, phase and the commands that resume or delete
// it.
func (a *App) resolveLiveMount(ctx context.Context, api API, spec *harness.Spec, project string, holder *sandboxapi.Sandbox) (proceed, useCopy bool, err error) {
	where := "this folder"
	if holder.Project != project {
		where = a.tildePath(holder.Project)
	}
	a.note(fmt.Sprintf("Sandbox %s (%s, %s) already mounts %s live; a folder takes one live mount, since each would undo the other's work.",
		holder.Name, firstNonEmpty(holder.HarnessName, holder.Harness), holder.Phase, where))
	a.note("resume it: " + CommandName + " connect " + holder.Name + "   delete it: " + CommandName + " delete " + holder.Name)
	key, err := a.choose("Run this one on a copy, delete "+holder.Name+" first, or quit?", []choice{
		{Key: "c", Label: "copy"}, {Key: "d", Label: "delete " + holder.Name}, {Key: "q", Label: "quit"},
	}, "c")
	if err != nil && !errors.Is(err, errInterrupted) {
		return false, false, err
	}
	switch {
	case err == nil && key == "c":
		a.note("working on a copy (--copy): `" + CommandName + " pull NAME --apply` brings the changes back")
		return true, true, nil
	case err == nil && key == "d":
		if err := a.Delete(ctx, DeleteOptions{Names: []string{holder.Name}}); err != nil {
			return false, false, err
		}
		if a.liveMountHolder(ctx, api, project) != nil {
			a.note("nothing started: " + holder.Name + " still mounts " + where)
			return false, false, nil
		}
		return true, false, nil
	default:
		a.note("nothing started; `" + CommandName + " run " + HarnessArg(spec) + " --copy` works on a copy, `" + CommandName + " connect " + holder.Name +
			"` resumes " + holder.Name + ", `" + CommandName + " delete " + holder.Name + "` frees the folder")
		return false, false, nil
	}
}

// offerResume asks whether to resume sb, this folder's sandbox of the
// harness, and resumes it when the answer is yes. Flags sb does not
// already have are named and turn the default to no; when the folder's
// live mount is sb's, a new sandbox needs a copy (or sb deleted), and the
// hint says so. repoChanged names the project's repository policy, which
// changed since sb was created, among what a resume ignores.
func (a *App) offerResume(ctx context.Context, o RunOptions, sb *sandboxapi.Sandbox, copyMode, repoChanged bool) (bool, error) {
	run := a.runLaunchOf(sb)
	held := fmt.Sprintf("Sandbox %s (%s, %s) already holds this folder", sb.Name, sb.Phase, sb.WorkdirMode)
	if n, err := a.attachedSessions(sb.Name); err != nil {
		a.warn("cannot count the sessions attached to " + sb.Name + ": " + err.Error())
	} else if n > 0 {
		// Both sessions share it: neither's end stops it under the other.
		held += fmt.Sprintf(", and %s attached to it", plural(int64(n), "session is", "sessions are"))
	}
	question := held + ". "
	grants := resumeGrants(o, sb)
	if len(grants) > 0 {
		question += "It keeps grants this run did not ask for: " + strings.Join(grants, ", ") + ". "
	}
	ignored := resumeIgnores(o, sb, run)
	if repoChanged {
		ignored = append(ignored, "the changed repository policy "+packs.RepoPolicyPath)
	}
	next := "pass --new"
	if sb.WorkdirMode == config.OpenShellWorkdirMount && !copyMode {
		// The folder takes one live mount, and it is sb's.
		next = "run with --new --copy, or delete " + sb.Name + " first (`" + CommandName + " delete " + sb.Name + "`)"
	}
	if len(ignored) > 0 {
		// The way to get them is in the question, not only after a yes
		// (GAP-0249).
		question += "Resuming it keeps its own settings and ignores " + strings.Join(ignored, ", ") + ", which only a new sandbox takes (" + next + "). "
	}
	if len(ignored) > 0 || len(grants) > 0 {
		question += "Resume it anyway?"
	} else {
		question += "Resume it?"
	}
	resume, err := a.ask(question, len(ignored) == 0 && len(grants) == 0, false)
	if err != nil || !resume {
		return false, err
	}
	if len(ignored) > 0 {
		a.warn("resuming " + sb.Name + " without " + strings.Join(ignored, ", ") + " (they apply to a new sandbox: " + next + ")")
	}
	return true, a.Connect(ctx, ConnectOptions{Name: sb.Name, Refresh: o.Refresh, Rm: o.Rm, Yes: o.Yes, Prompt: o.Prompt, Args: o.Args})
}

// keptPolicy is the explain of sb's own policy, what a start of it
// resolves (with the repository policy its run read), or nil when the
// daemon cannot tell.
func keptPolicy(ctx context.Context, api API, sb *sandboxapi.Sandbox) *sandboxapi.Explain {
	ex, err := api.Explain(ctx, sandboxapi.ExplainRequest{Sandbox: sb.Name})
	if err != nil {
		return nil
	}
	return ex
}

// startRefusal says why the current policy, as ex (keptPolicy) resolves
// it, would refuse to start sb (a setting it can no longer have, like a
// live mount the organization now runs on a copy, or a harness it no longer
// allows), or "" when a start would go ahead or the daemon cannot tell (ex
// nil). The daemon checks the same at the start.
func startRefusal(ex *sandboxapi.Explain, sb *sandboxapi.Sandbox) string {
	if ex == nil {
		return ""
	}
	for _, v := range ex.Violations {
		if v.Fatal {
			return violationMessage(&v, v.Message, v.Detail, v.Admin)
		}
	}
	if sb.WorkdirMode == config.OpenShellWorkdirMount && settingValue(ex.Settings, "workdir.mode") == config.OpenShellWorkdirCopy {
		why := "it mounts the folder live, and the policy now runs it on a copy"
		for _, s := range ex.Settings {
			if s.Key == "workdir.mode" && s.Source == string(packs.SourceAdmin) {
				why = "it mounts the folder live, and your organization now runs it on a copy (" + s.Origin + ")"
			}
		}
		return why
	}
	if allowed := splitList(settingValue(ex.Settings, "harness.allowed")); len(allowed) > 0 && !slices.Contains(allowed, sb.Harness) {
		return "the policy allows only " + harnessCommands(strings.Join(allowed, ", "))
	}
	return ""
}

// needsCopyText is the warning of a run that falls back to copy mode
// because the folder cannot be mounted live (a linked worktree, a git
// directory outside it): one sentence with the daemon's reason, without
// its advice to pass --copy, which the run follows already.
func (a *App) needsCopyText(project string, e *sandboxapi.Error, name string) string {
	why := ""
	if e != nil {
		why = firstNonEmpty(e.Detail, e.Message)
	}
	why = strings.TrimPrefix(why, "workspace: ")
	if _, after, ok := strings.Cut(why, "cannot be mounted live: "); ok {
		why = after
	}
	for _, advice := range []string{"; run with --copy", "; run it with --copy", "; pass --copy"} {
		if i := strings.Index(why, advice); i >= 0 {
			why = why[:i]
		}
	}
	why = strings.TrimSpace(a.tildeText(why))
	msg := a.tildePath(project) + " can't be mounted live"
	if why != "" && !strings.Contains(why, "cannot be mounted live") {
		msg += " (" + why + ")"
	}
	return msg + ", so it runs on a copy: `" + CommandName + " pull " + name + " --apply` brings the changes back"
}

// warnSecretEnv warns about --env variables whose names say they hold a
// secret: the sandbox gets the value itself, in plain text the agent can
// read, where --credential gives it a placeholder that works only at one
// host.
func (a *App) warnSecretEnv(env map[string]string) {
	var names []string
	for k := range env {
		if secretLooking(k) {
			names = append(names, k)
		}
	}
	sort.Strings(names)
	for _, k := range names {
		a.warn("--env " + k + " looks like a secret: the sandbox holds its value in plain text, which the agent can read; " +
			"`--credential " + k + "=HOST` gives it a placeholder that works only at HOST")
	}
}

// warnUnkeptOptionValue warns when the record of a run stops at an option
// followed by a word with a space (launchOptionsSplit): a later `sandbox
// connect` passes the harness that option without the word, and none of the
// options after it. The run itself is unaffected - it uses the arguments as
// given - and an option written as --option=value is recorded whole. The
// word may have been a prompt instead (a prompt is kept out of the record on
// purpose), so the message names both readings. When it is the last word,
// the common `-- --verbose "fix the tests"`, nothing else is lost and a
// prompt after a switch is recorded right, so it is a one-line note.
func (a *App) warnUnkeptOptionValue(spec *harness.Spec, args []string) {
	_, flag, later := launchOptionsSplit(spec, args)
	switch {
	case flag == "":
	case len(later) == 0:
		a.note("A later `" + CommandName + " connect` passes " + flag + " without the last word; if that word is its value, write " +
			flag + `="…"`)
	default:
		a.warn(flag + " is followed by a word with a space, so the record of this run stops there: a later `" +
			CommandName + " connect` passes " + flag + " without that word and leaves out " + strings.Join(later, " ") +
			". Put a prompt last, or write " + flag + `="…" if the word is its value`)
	}
}

// resumable returns this folder's most recent sandbox of the harness.
func (a *App) resumable(ctx context.Context, api API, project, harnessName string) *sandboxapi.Sandbox {
	list, err := api.List(ctx)
	if err != nil {
		return nil
	}
	var cands []sandboxapi.Sandbox
	for _, sb := range list {
		if sb.Project == project && sb.Harness == harnessName && !sb.Orphaned && sb.Phase != "missing" && sb.Phase != "deleting" &&
			sb.Phase != "deleted" {
			cands = append(cands, sb)
		}
	}
	if len(cands) == 0 {
		return nil
	}
	sort.Slice(cands, func(i, j int) bool { return cands[i].CreatedAt.After(cands[j].CreatedAt) })
	return &cands[0]
}

// resumeIgnores lists the run flags a resume of sb would not honour: they
// shape a sandbox when it is created (its policy, mounts, credentials,
// environment and limits), and sb keeps its own. A flag sb already matches
// is left out: its own settings, and what the run that created it (run,
// when the CLI remembers it) was given.
func resumeIgnores(o RunOptions, sb *sandboxapi.Sandbox, run *runLaunch) []string {
	var out []string
	add := func(set bool, flag string) {
		if set {
			out = append(out, flag)
		}
	}
	had := func(same func(r *runLaunch) bool) bool { return run != nil && same(run) }
	add(o.Safe && sb.Launch.Yolo, "--safe")
	add(o.Pack != "" && o.Pack != sb.Pack, "--pack "+o.Pack)
	add(o.Profile != "" && o.Profile != sb.Profile, "--profile "+o.Profile)
	add(o.Copy && sb.WorkdirMode != config.OpenShellWorkdirCopy, "--copy")
	add(len(o.Context) > 0 && !had(func(r *runLaunch) bool { return sameSet(o.Context, r.Context) }), "--context")
	add(len(o.Unmask) > 0 && !had(func(r *runLaunch) bool { return sameSet(o.Unmask, r.Unmask) }), "--unmask")
	// The grants sb holds already (as the daemon reports them) are kept.
	add(len(o.HostPorts) > 0 && !had(func(r *runLaunch) bool { return samePorts(o.HostPorts, r.HostPorts) }) &&
		slices.ContainsFunc(o.HostPorts, func(p int) bool { return !slices.Contains(sb.HostPorts, p) }), "--host-port")
	add(len(o.Credentials) > 0 && !had(func(r *runLaunch) bool { return sameSet(o.Credentials, r.Credentials) }) &&
		slices.ContainsFunc(o.Credentials, func(spec string) bool {
			return !slices.ContainsFunc(sb.Credentials, func(c sandboxapi.CredentialGrant) bool { return grantMatches(spec, c) })
		}), "--credential")
	add(len(o.Vault) > 0 && !had(func(r *runLaunch) bool { return sameSet(o.Vault, r.Vault) }) &&
		slices.ContainsFunc(o.Vault, func(name string) bool {
			return !slices.ContainsFunc(sb.Credentials, func(c sandboxapi.CredentialGrant) bool { return c.Name == name })
		}), "--vault")
	add(o.GitHubWrite && !had(func(r *runLaunch) bool { return r.GitHubWrite }) && !slices.ContainsFunc(sb.Credentials, githubWrite), "--github-write")
	add(o.NoMCP && !had(func(r *runLaunch) bool { return r.NoMCP }), "--no-mcp")
	add(o.ProcessTree && !sb.ProcessTree, "--process-tree")
	add(o.LLM != "" && !strings.EqualFold(o.LLM, LLMAuto) && !had(func(r *runLaunch) bool { return strings.EqualFold(o.LLM, r.LLM) }), "--llm "+o.LLM)
	add(o.BedrockRegion != "" && o.BedrockRegion != sb.Launch.BedrockRegion &&
		!had(func(r *runLaunch) bool { return o.BedrockRegion == r.BedrockRegion }), "--bedrock-region")
	add(len(o.Env) > 0 && !had(func(r *runLaunch) bool { return envDigest(o.Env) == r.EnvDigest }), "--env")
	add(o.CPU != "" && !had(func(r *runLaunch) bool { return strings.TrimSpace(o.CPU) == r.CPU }), "--cpu")
	add(o.Memory != "" && !had(func(r *runLaunch) bool { return strings.TrimSpace(o.Memory) == r.Memory }), "--memory")
	add(o.NoSnapshot && !had(func(r *runLaunch) bool { return r.NoSnapshot }), "--no-snapshot")
	return out
}

func settingValue(settings []sandboxapi.Setting, key string) string {
	s, _ := settingOf(settings, key)
	return s.Value
}

// settingOf is the setting key of an explain, and whether it has one.
func settingOf(settings []sandboxapi.Setting, key string) (sandboxapi.Setting, bool) {
	for _, s := range settings {
		if s.Key == key {
			return s, true
		}
	}
	return sandboxapi.Setting{}, false
}

// managedRefusal is a run on a managed computer that the preflight would
// refuse. The managed gateway judges it: the create asks it before anything
// is staged or created, and its refusal names the caller's profile and rule
// and is recorded there (GAP-0197). A create it lets through is deleted
// again and the run stays refused with the preflight's words (fail closed).
func (a *App) managedRefusal(ctx context.Context, api API, spec *harness.Spec, project string, o RunOptions, fatal []string) error {
	req := sandboxapi.CreateRequest{
		Name: o.Name, Harness: spec.Name, Project: project, Pack: o.Pack, Profile: o.Profile, Copy: true, Safe: o.Safe,
		Unmask: o.Unmask, HostPorts: o.HostPorts, NoMCP: o.NoMCP, CPU: o.CPU, Memory: o.Memory, ProcessTree: o.ProcessTree,
		Backend: a.Backend,
	}
	sb, err := api.Create(ctx, req)
	if err != nil {
		return apiError(err)
	}
	switch keep, err := a.deleteIfAlone(context.WithoutCancel(ctx), api, sb.Name); {
	case keep != "":
		a.warn("keeping sandbox " + sb.Name + ": " + keep)
	case err != nil:
		a.warn("could not delete " + sb.Name + ": " + err.Error())
	default:
		// The gate the delete took is CLI state too.
		a.forgetCLIState(sb.Name)
	}
	return errors.New(strings.Join(fatal, "\n"))
}

// removeFailedSandbox deletes sandbox name, which a run that failed
// created, unless another session attached to it meanwhile
// (deleteIfAlone): then it is kept, with the way to delete it later.
func (a *App) removeFailedSandbox(ctx context.Context, api API, name string) {
	keep, err := a.deleteIfAlone(ctx, api, name)
	switch {
	case keep != "":
		a.warn("keeping sandbox " + name + " after the failure: " + keep)
	case err != nil:
		a.warn("removing sandbox " + name + " after the failure")
		a.warn("could not delete " + name + ": " + err.Error())
	default:
		a.warn("removing sandbox " + name + " after the failure")
		a.forgetCLIState(name)
	}
}

// createRequest turns the flags into the daemon's create request.
func (a *App) createRequest(spec *harness.Spec, project string, o RunOptions, copyMode bool, env map[string]string) (sandboxapi.CreateRequest, llmChoice, error) {
	req := sandboxapi.CreateRequest{
		Name: strings.TrimSpace(o.Name), Harness: spec.Name, Project: project, Pack: o.Pack, Profile: o.Profile,
		Copy: copyMode, Safe: o.Safe, Context: o.Context, Unmask: o.Unmask, HostPorts: o.HostPorts, NoMCP: o.NoMCP,
		CPU: o.CPU, Memory: o.Memory, NoSnapshot: o.NoSnapshot, NoBuild: o.NoBuild, Env: env, ProcessTree: o.ProcessTree,
		Backend: a.Backend,
		// The sandbox's clock reads like this machine's.
		TimeZone: openshell.HostTimeZone(a.Getenv),
	}
	reserved := map[string]bool{}
	for _, c := range o.Credentials {
		b, err := a.ParseCredential(c)
		if err != nil {
			return req, llmChoice{}, err
		}
		reserved[b.Name] = true
		req.Credentials = append(req.Credentials, b)
	}
	if len(o.Vault) > 0 {
		st := a.vault()
		for _, name := range o.Vault {
			name = strings.TrimSpace(name)
			if reserved[name] {
				return req, llmChoice{}, fmt.Errorf("%s is given twice (--vault and --credential, or --vault twice)", name)
			}
			e, value, err := st.Resolve(name)
			if err != nil {
				return req, llmChoice{}, fmt.Errorf("--vault %s: %w", name, err)
			}
			reserved[name] = true
			req.Credentials = append(req.Credentials, sandboxapi.CredentialBinding{Name: e.Name, Value: value, Host: e.Host, Port: e.Port})
		}
	}
	if o.GitHubWrite {
		token := a.githubToken()
		if token == "" {
			return req, llmChoice{}, errors.New("--github-write needs your GitHub token in GH_TOKEN or GITHUB_TOKEN")
		}
		for _, name := range []string{"GH_TOKEN", "GITHUB_TOKEN"} {
			if !reserved[name] {
				req.Credentials = append(req.Credentials, sandboxapi.CredentialBinding{Name: name, Value: token, Host: "api.github.com"})
				reserved[name] = true
			}
		}
	}
	choice, from, note := a.runLLM(spec, o.LLM)
	if note != "" {
		a.note(note)
	}
	llm, err := a.detectLLM(spec, choice, from, o.BedrockRegion, reserved)
	if err != nil {
		return req, llmChoice{}, err
	}
	if from == llmFromConfig {
		llm.Configured = choice
	}
	req.LLM = llm.Credential
	return req, llm, nil
}

// explainRun is what of the create request req the run files of its
// sandbox depend on (sandboxapi.ExplainRun), without a secret: the values of
// the --env variables spec's run files read (a variable whose name looks
// like a secret's, that holds HTTP headers, or whose value is a URL
// carrying a credential, which the daemon refuses to bake into a run
// image, only by name), and the names of its credentials, never their
// values. It goes in a GET's query, which a log of request URLs keeps.
func explainRun(spec *harness.Spec, req sandboxapi.CreateRequest) *sandboxapi.ExplainRun {
	run := &sandboxapi.ExplainRun{}
	if reader, ok := spec.Provider.(connector.SandboxRunEnvReader); ok {
		for _, k := range reader.SandboxRunEnv() {
			v, set := req.Env[k]
			switch {
			case !set:
			case secretLooking(k) || strings.Contains(strings.ToUpper(k), "HEADERS") || manager.CredentialURL(v):
				run.EnvWithheld = append(run.EnvWithheld, k)
			default:
				if run.Env == nil {
					run.Env = map[string]string{}
				}
				run.Env[k] = v
			}
		}
	}
	for _, c := range req.Credentials {
		run.Credentials = append(run.Credentials, c.Name)
	}
	if req.LLM != nil {
		run.LLMProfile, run.BedrockRegion = req.LLM.Profile, req.LLM.BedrockRegion
		for name := range req.LLM.Credentials {
			run.Credentials = append(run.Credentials, name)
		}
	}
	sort.Strings(run.Credentials)
	sort.Strings(run.EnvWithheld)
	return run
}

// stageCopy stages the copy-mode project with the effective workspace
// policy.
func (a *App) stageCopy(ctx context.Context, spec *harness.Spec, project, name string, o RunOptions, d openshell.Driver,
	repo *packs.RepoPolicy, ws *sandboxapi.WorkspacePolicy) (*workspace.CopyRecord, error) {
	opts, err := a.copyStageOptions(packs.Flags{Pack: o.Pack, Harness: spec.Name, Project: project, Profile: o.Profile, Safe: o.Safe,
		Unmask: o.Unmask, RepoPolicy: repo}, name, ws)
	if err != nil {
		return nil, err
	}
	a.note("Copying " + a.tildePath(project) + " (secrets are held back)…")
	rec, err := a.Workspace.Stage(ctx, opts)
	if err != nil {
		return nil, workspaceFailure("stage the project copy", err, a.stageHint(err, d))
	}
	return rec, nil
}

// stageHint is the way on after a copy could not be staged. A copy above
// the size cap names the setting that raises it; on a gateway that mounts
// no host folders it also says that a copy is the only way the project runs
// there (on Linux it could be mounted live instead), and that the
// sandbox's own disk must then hold the copy with its git history.
func (a *App) stageHint(err error, d openshell.Driver) string {
	var large *workspace.TooLargeError
	if !errors.As(err, &large) || large.Entries {
		return a.diskFullHint(err)
	}
	hint := "raise sandbox.workdir.max_upload_mb (in MB, 500 by default) in " + a.tildePath(a.ConfigPath) + " to copy a larger project"
	if !d.HostMounts {
		hint += "; " + mountRefusal(d) + ", so a copy is the only way this project runs on this gateway, and the sandbox's own disk must hold it with its git history"
		if disk := sandboxDisk(d); disk != "" {
			hint += " (" + disk + ")"
		}
	}
	return hint
}

// discardStagedCopy removes the copy staged for a sandbox the daemon did
// not create, unless a sandbox of that name exists (its copy is not this
// run's to remove).
//
// A create a Ctrl-C cut off is rolled back by the daemon a moment later,
// and a sandbox of the name reads as creating meanwhile: the discard waits
// for it, up to discardWait, or the stage outlived it as leftover data that
// teardown listed (GAP-0360).
func (a *App) discardStagedCopy(ctx context.Context, api API, name string) {
	ctx = context.WithoutCancel(ctx)
	for waited := time.Duration(0); ; waited += discardInterval {
		sb, err := api.Get(ctx, name)
		if sandboxapi.IsCode(err, sandboxapi.CodeNotFound) {
			break
		}
		if err != nil || !passingPhase(sb.Phase) || waited >= discardWait {
			return
		}
		if waited == 0 {
			a.note("waiting for the daemon to undo the create of " + name + " before removing its staged copy…")
		}
		if a.Sleep(ctx, discardInterval) != nil {
			return
		}
	}
	if err := a.Workspace.Discard(a.dataDir(), name); err != nil {
		a.warn("could not remove the staged copy of " + name + ": " + err.Error())
	}
}

// discardWait and discardInterval pace discardStagedCopy's wait for a
// create the daemon rolls back.
const (
	discardWait     = 30 * time.Second
	discardInterval = time.Second
)

// copyStageOptions stages flags.Project for sandbox name with the effective
// workspace policy: masks, exceptions, history depth and the size cap. On a
// managed computer that policy is the daemon's (ws, from its explain). The
// organization's pack decides it, and that pack is the administrator's file,
// which this process cannot read: a local resolve named the pack by name in
// the user's own pack folder and failed (GAP-0478). A managed computer whose
// daemon does not say refuses rather than stage with a guess.
func (a *App) copyStageOptions(flags packs.Flags, name string, ws *sandboxapi.WorkspacePolicy) (workspace.StageOptions, error) {
	home, _ := a.Home()
	opts := workspace.StageOptions{Project: flags.Project, Name: name, DataDir: a.dataDir(), Home: home, UnmaskAsked: flags.Unmask, Replace: true}
	if a.ManagedHost() {
		if ws == nil {
			return workspace.StageOptions{}, errors.New("your sandbox service did not say what your organization's policy holds back from a project copy; " +
				"run this again, and if it persists, " + sandboxapi.RequestAccessFallback)
		}
		opts.GitDepth, opts.MaxBytes, opts.Masks, opts.Unmask = ws.GitDepth, int64(ws.MaxUploadMB)<<20, ws.Masks, ws.Unmask
		return opts, nil
	}
	flags.Copy = true
	eff, _, err := packs.Resolve(a.Cfg, flags)
	if err != nil {
		return workspace.StageOptions{}, err
	}
	opts.GitDepth, opts.MaxBytes, opts.Masks, opts.Unmask = eff.Workspace.GitDepth, int64(eff.Workspace.MaxUploadMB)<<20, eff.Workspace.Masks, eff.Workspace.Unmask
	return opts, nil
}

// bannerInfo is what the launch banner shows beyond the sandbox itself.
type bannerInfo struct {
	llm llmChoice
	// o carries the run's --credential, --github-write and --host-port.
	o RunOptions
	// keptSnapshot marks an undo point an earlier session left (a resume
	// that did not take a new one).
	keptSnapshot bool
	// shown are the violations the preflight printed already (violationKey),
	// and the warnings (warningKey).
	shown map[string]bool
	// policy is the effective policy the sandbox runs under (the daemon's
	// explain): the banner names the large-upload block from it.
	policy []sandboxapi.Setting
	// repo is the project's repository policy the sandbox runs with.
	repo *sandboxapi.RepoPolicy
	// managed is the caller's own policy on a managed computer: the banner
	// adds the Policy line of the plan (profile, description, details).
	managed *sandboxapi.ManagedStatus
}

// launchModel is the banner's model: the one a launch of sb with the
// pass-through args runs (named by args, or its provider profile's default),
// when DefenseClaw knows it.
func launchModel(sb *sandboxapi.Sandbox, args []string) string {
	spec, ok := harness.Get(sb.Harness)
	if !ok {
		return ""
	}
	model, isDefault, flag := spec.Model(sb.Launch.CredentialProfile, args)
	if model != "" && isDefault && flag != "" {
		model += " (the default; -- " + flag + " MODEL picks another)"
	}
	return model
}

func joinNonEmpty(sep string, parts ...string) string {
	var kept []string
	for _, p := range parts {
		if p != "" {
			kept = append(kept, p)
		}
	}
	return strings.Join(kept, sep)
}

// modelChannelNote is the banner line under a model credential: OpenShell's
// provider rule for it opens the model hosts to the harness's network
// binaries (harness.ProbeSpec.NetworkBinaries) directly, not through
// DefenseClaw's egress proxy, and a harness that runs on an interpreter (an
// npm build's node, a Python harness's python) has that interpreter as its
// network binary, which runs any script.
const modelChannelNote = "opened to the harness's own program directly, around DefenseClaw's egress proxy; " +
	"for an npm or Python harness that is its node or python, so a script it runs reaches them too"

// refusesAsks reports a sandbox whose floor refuses every ask
// (user_approvals: none): nothing in it waits for the user's approval.
func refusesAsks(sb *sandboxapi.Sandbox) bool {
	return sb.UserApprovals == config.OpenShellUserApprovalsNone
}

// bannerContact is the organization's request-access contact, or the
// fallback, for a line that sends the user to it.
func bannerContact(m *sandboxapi.ManagedStatus) string {
	if m == nil {
		return sandboxapi.RequestAccessText("")
	}
	return sandboxapi.RequestAccessText(m.RequestAccess)
}

// banner prints the plan's launch banner.
func (a *App) banner(sb *sandboxapi.Sandbox, b bannerInfo) {
	name := firstNonEmpty(sb.HarnessName, sb.Harness)
	perms := a.permissionsText(sb)
	a.println()
	a.printf("%s %s · %s · %s · network: %s\n", a.bold("Sandbox"), a.bold(sb.Name), name, perms, networkLabel(sb))
	// Keep separation even when the label fills the minimum column width.
	row := func(label, text string) { a.line(fmt.Sprintf("%-10s%s", label+"  ", text)) }
	switch {
	case sb.WorkdirMode == config.OpenShellWorkdirCopy:
		row("Project", a.tildePath(sb.Project)+" → "+sb.Workdir+" (copy)   changes come back with `"+CommandName+" pull "+sb.Name+" --apply`")
		row("", "Not visible: everything else on this machine")
	case sb.Workspace != nil:
		sum := workspace.Summary{Project: sb.Workspace.Project, Hidden: sb.Workspace.Hidden, Protected: sb.Workspace.Protected,
			Context: sb.Workspace.Context, Warnings: sb.Workspace.Warnings}
		for i, l := range sum.Lines() {
			if i == 0 && sb.Snapshot != nil {
				l += "   " + a.undoPointText(sb, b.keptSnapshot)
			}
			a.line(l)
		}
	default:
		row("Project", a.tildePath(sb.Project)+" → "+sb.Workdir)
	}
	repoLabel := "Policy"
	if line := managedPolicyLine(b.managed); line != "" {
		row("Policy", line)
		repoLabel = "Repository"
	}
	if line := managedDriverLine(sb, b.managed); line != "" {
		row("Driver", line)
	}
	model := launchModel(sb, b.o.Args)
	switch {
	case b.llm.Credential != nil:
		row("Model", joinNonEmpty(" · ", model, b.llm.Source+" → "+strings.Join(b.llm.Hosts, ", ")+" only (the sandbox sees a placeholder)"))
		row("", modelChannelNote)
	case b.llm.Note != "":
		row("Model", joinNonEmpty(" · ", model, b.llm.Note))
	case model != "":
		row("Model", model)
	}
	for _, c := range bannerCredentials(sb, b.o) {
		row("Secret", c)
	}
	if ports := bannerHostPorts(sb, b.o); len(ports) > 0 {
		var hosts []string
		for _, p := range ports {
			hosts = append(hosts, fmt.Sprintf("localhost:%d", p))
		}
		if refusesAsks(sb) {
			// Nothing to approve under user_approvals: none (GAP-0468).
			row("Host", strings.Join(hosts, " ")+" (stays closed: your profile doesn't let you approve connections to it; "+
				"request access: "+bannerContact(b.managed)+")")
		} else {
			row("Host", strings.Join(hosts, " ")+" (opens when you approve the sandbox's first connection)")
		}
	}
	if text := uploadBlockText(b.policy); text != "" {
		row("Uploads", text)
	}
	if text := repoPolicyText(b.repo); text != "" {
		row(repoLabel, text)
	}
	// Asks (a host port, a private address, a destination the profile
	// does not list) wait for the user while the harness owns the terminal;
	// its screen is the harness's, so a live session announces them in the
	// terminal title (session.notice).
	where := "shown here as they come"
	live := a.IO.TTY && b.o.Prompt == "" && !printMode(specOf(sb), b.o.Args)
	// The Python TUI is not offered on a managed computer, which only has
	// the sandbox commands (GAP-0590).
	tui := ""
	if b.managed == nil && a.tuiOffered() {
		tui = " (or `defenseclaw tui`: 7, then t)"
	}
	switch {
	case refusesAsks(sb):
		// The banner promised approvals the profile refuses (GAP-0468).
		row("Asks", "your profile doesn't let you approve asks, so a new destination stays closed; request access: "+bannerContact(b.managed))
	case b.o.Detach:
		// Nothing in this terminal follows a background run (GAP-0345).
		row("Asks", "the run is in the background, so watch for them: "+CommandName+" approvals --watch --sandbox "+sb.Name+tui)
	case live && titleTakers[sb.Harness]:
		// The harness rewrites the title on and on (Claude Code's
		// spinner): the title cannot be promised (GAP-0239).
		row("Asks", firstNonEmpty(sb.HarnessName, sb.Harness)+" keeps this terminal's title, so watch for them in another terminal: "+
			CommandName+" approvals --watch --sandbox "+sb.Name+tui+"; each one also rings the bell here")
	case live:
		where = "announced in this terminal's title as they come"
		fallthrough
	default:
		row("Asks", where+"; answer them in another terminal: "+CommandName+" approvals --sandbox "+sb.Name+tui)
	}
	if keys := sessionKeys[sb.Harness]; keys != "" && a.IO.TTY && b.o.Prompt == "" && !printMode(specOf(sb), b.o.Args) {
		row("Keys", keys)
	}
	if text := mcpBannerText(sb.MCP); text != "" {
		// Servers left behind and a repository's blocked servers arrive as
		// warnings below, one line each.
		row("MCP", text)
	}
	if text := hooksTierText(sb); text != "" {
		row("Hooks", text)
	}
	for _, v := range sb.Violations {
		if !b.shown[violationKey(v)] {
			a.warn(a.violationText(&v, v.Message, v.Detail, v.Admin))
		}
	}
	for _, w := range sb.Warnings {
		// The project's own warnings came with the Project lines above
		// (GAP-0247).
		if !b.shown[warningKey(w)] && (sb.Workspace == nil || sb.WorkdirMode == config.OpenShellWorkdirCopy || !slices.Contains(sb.Workspace.Warnings, w)) {
			a.warn(w)
		}
	}
	a.println()
}

// titleTakers are the harnesses that keep setting the terminal title
// themselves while they run, so a notice there is overwritten at once:
// Claude Code's spinner, and Codex, which names the project there
// (GAP-0345).
var titleTakers = map[string]bool{"claudecode": true, "codex": true}

// mcpBannerText is the banner's MCP line: the user's servers the run
// brought along and, when the organization's policy left some out, how
// many were included and how many were blocked (the names of those left
// behind follow as a warning). "" when there is nothing to say.
func mcpBannerText(s *sandboxapi.MCPSummary) string {
	if s == nil {
		return ""
	}
	var org, asset int
	for _, l := range s.LeftBehind {
		switch l.Code {
		case sandboxapi.MCPCodeOrganizationBlock:
			org++
		case sandboxapi.MCPCodeAssetPolicy:
			asset++
		}
	}
	names := ""
	if len(s.Imported) > 0 {
		names = strings.Join(s.Imported, " ✓ · ") + " ✓"
	}
	if org+asset == 0 {
		return names
	}
	counts := fmt.Sprintf("%d of your servers included", len(s.Imported))
	if org > 0 {
		counts += fmt.Sprintf("; %d blocked by your organization", org)
	}
	if asset > 0 {
		counts += fmt.Sprintf("; %d left out by your organization's asset policy", asset)
	}
	if names == "" {
		return counts
	}
	return names + " (" + counts + ")"
}

// hooksTierText is the banner's Hooks line for a sandbox whose hooks are
// not in the managed tier: what of them the image protects and what the
// agent can still change, for its harness (harness.Spec.TamperNote), or
// the tier's general meaning for a harness DefenseClaw does not know.
func hooksTierText(sb *sandboxapi.Sandbox) string {
	if sb.TamperTier == "" || sb.TamperTier == "managed" {
		return ""
	}
	note := "the agent or a project can change what runs the hooks"
	if spec, ok := harness.Get(sb.Harness); ok && spec.TamperNote != "" {
		note = spec.TamperNote
	}
	return sb.TamperTier + " tier: " + note + " (" + silenceText(sb.Hooks) + ")"
}

// silenceText says what silent hooks of the sandbox lead to (the pack's
// hooks.on_silence and hooks.silence_after, as the daemon resolved them).
func silenceText(h sandboxapi.HookCoverage) string {
	switch {
	case h.OnSilence == "stop" && h.SilenceAfter != "":
		return "DefenseClaw stops the sandbox when the harness works for " + h.SilenceAfter + " without its hooks"
	case h.OnSilence == "alert" && h.SilenceAfter != "":
		return "DefenseClaw alerts when the harness works for " + h.SilenceAfter + " without its hooks"
	}
	return "hook silence is detected"
}

// bannerHostPorts are the host ports the sandbox may ask to reach, as the
// daemon reports them; from a daemon that does not, the --host-port flags
// the policy accepted: the ones no violation refused (the pack, the
// organization, or a DefenseClaw port). None is open yet: the sandbox's
// first connection to one is an ask.
func bannerHostPorts(sb *sandboxapi.Sandbox, o RunOptions) []int {
	if len(sb.HostPorts) > 0 {
		return sb.HostPorts
	}
	refused := map[string]bool{}
	for _, v := range sb.Violations {
		if v.Key == "mcp.host_ports" {
			refused[v.Attempted] = true
		}
	}
	var out []int
	for _, p := range o.HostPorts {
		if !refused[strconv.Itoa(p)] && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}

// specOf is sb's harness (Claude Code when DefenseClaw does not know
// it, for the checks that need one).
func specOf(sb *sandboxapi.Sandbox) *harness.Spec {
	if spec, ok := harness.Get(sb.Harness); ok {
		return spec
	}
	spec, _ := harness.Get("claudecode")
	return spec
}

// sessionKeys is the banner's Keys line of an interactive session whose
// harness quits on the Ctrl-C a user presses to stop a turn, which ends
// the whole session: OpenCode 1.18 binds Ctrl-C to app_exit (with an empty
// prompt, also while a tool runs) and Esc to session_interrupt.
var sessionKeys = map[string]string{
	"opencode": "Esc interrupts OpenCode's turn; Ctrl-C (with an empty prompt) quits OpenCode, which ends the session",
}

// permissionsText is the banner's permissions: skip-permissions on or off,
// and why it is off.
func (a *App) permissionsText(sb *sandboxapi.Sandbox) string {
	if !sb.Launch.Yolo {
		return "skip-permissions OFF (" + a.promptsKept(sb) + ")"
	}
	return "skip-permissions ON"
}

// promptsKept says why a sandbox keeps the harness's permission prompts.
func (a *App) promptsKept(sb *sandboxapi.Sandbox) string {
	const orgOff = "your organization disables skip-permissions"
	for _, v := range sb.Violations {
		if v.Key == "yolo" && v.Admin {
			if v.Constraint == "openshell.admin.allow_yolo" {
				return orgOff
			}
			return "harness prompts kept by your organization's policy"
		}
	}
	if !a.ManagedHost() && !onManagedHost() && a.managedSeen == nil {
		if ad := packs.BaseFloor(a.Cfg); ad.AllowYolo != nil && !*ad.AllowYolo {
			return orgOff
		}
	}
	return "harness prompts kept"
}

// undoPointText is the banner's note on the mount-mode undo point.
func (a *App) undoPointText(sb *sandboxapi.Sandbox, kept bool) string {
	undo := "`" + CommandName + " undo " + sb.Name + "`"
	if kept {
		return "undo point from " + a.clock(sb.Snapshot.CreatedAt) + " kept → " + undo + " reverts every session since"
	}
	return "undo point taken → " + undo + " restores it"
}

// clock is a local time of day, with the date when it is not today.
func (a *App) clock(t time.Time) string {
	if t.IsZero() {
		return "an earlier session"
	}
	t, now := t.Local(), a.Now().Local()
	if t.Year() == now.Year() && t.YearDay() == now.YearDay() {
		return t.Format("15:04")
	}
	return t.Format("Jan 2 15:04")
}

// githubWriteText is the banner's line for --github-write. OpenShell binds a
// placeholder to a host, not to a repository: the token works there with
// everything it may do, and git's own HTTPS traffic goes to github.com,
// which it is not bound to.
const githubWriteText = "GH_TOKEN/GITHUB_TOKEN → api.github.com only: gh and the GitHub API (pull requests, issues) with everything the token may do, " +
	"in any repository it reaches; `git push` over HTTPS is not authenticated"

// bannerCredentials are the banner's Secret rows: the sandbox's credential
// bindings as the daemon reports them (a resumed sandbox keeps those it was
// created with), else this run's --credential and --github-write.
func bannerCredentials(sb *sandboxapi.Sandbox, o RunOptions) []string {
	if len(sb.Credentials) > 0 {
		return grantTexts(sb.Credentials)
	}
	var out []string
	for _, c := range o.Credentials {
		if name, host, ok := strings.Cut(c, "="); ok {
			out = append(out, name+" → "+host+" only")
		}
	}
	for _, name := range o.Vault {
		out = append(out, name+" (from your vault)")
	}
	if o.GitHubWrite {
		out = append(out, githubWriteText)
	}
	return out
}

// githubWrite reports a --github-write binding: the GitHub token variables
// bound to api.github.com.
func githubWrite(c sandboxapi.CredentialGrant) bool {
	return (c.Name == "GH_TOKEN" || c.Name == "GITHUB_TOKEN") && c.Host == "api.github.com" && (c.Port == 0 || c.Port == 443)
}

// grantTexts renders credential bindings: "NAME → host only", with the
// port when it is not 443, and one line for --github-write's pair.
func grantTexts(list []sandboxapi.CredentialGrant) []string {
	var out []string
	github := false
	for _, c := range list {
		if githubWrite(c) {
			if !github {
				out = append(out, githubWriteText)
				github = true
			}
			continue
		}
		out = append(out, c.Name+" → "+grantEndpoint(c)+" only")
	}
	return out
}

func grantEndpoint(c sandboxapi.CredentialGrant) string {
	if c.Port != 0 && c.Port != 443 {
		return c.Host + ":" + strconv.Itoa(c.Port)
	}
	return c.Host
}

// resumeGrants lists what sb holds that this run did not ask for: a resume
// keeps the credential bindings and host ports sb was created with, which
// the run's own flags cannot take away.
func resumeGrants(o RunOptions, sb *sandboxapi.Sandbox) []string {
	var out []string
	github := false
	for _, c := range sb.Credentials {
		switch {
		case githubWrite(c) && !o.GitHubWrite:
			if !github {
				out = append(out, "--github-write (the GitHub token for api.github.com)")
				github = true
			}
		case !githubWrite(c) && slices.Contains(o.Vault, c.Name):
		case !githubWrite(c) && !slices.ContainsFunc(o.Credentials, func(spec string) bool { return grantMatches(spec, c) }):
			out = append(out, "--credential "+c.Name+" → "+grantEndpoint(c))
		}
	}
	for _, p := range sb.HostPorts {
		if !slices.Contains(o.HostPorts, p) {
			out = append(out, fmt.Sprintf("--host-port %d", p))
		}
	}
	return out
}

// uploadBlockText is the banner's Uploads line: what the large-upload block
// (egress.block_large_uploads) cuts, when it is on in the effective policy,
// else "". The network label ("open + blocklist") says nothing of it. The
// proxy only reports an upload to a host that is exempt from the block
// (egress.exemptFromUploadBlock): one the user unblocked, one on an allow
// list (sandbox.egress.allow, a custom or required pack's egress.allow),
// or one on the organization's allowed list (egress.allow_only). With that
// list set, every host the sandbox may reach is on it, so the block cuts
// nothing and the line says uploads are only reported. Otherwise it names
// the exemptions as the user's own (the curated entries a built-in pack
// allows come from a feed, which the block does not exempt), where the
// organization lets them (openshell.admin.allow_unblock: false drops the
// user's allow entries and refuses unblocks, and explain does not say so).
func uploadBlockText(policy []sandboxapi.Setting) string {
	block, ok := settingOf(policy, "egress.block_large_uploads")
	if !ok || block.Value != "true" {
		return ""
	}
	size := "a large upload"
	if mb, err := strconv.Atoi(settingValue(policy, "egress.large_upload_mb")); err == nil && mb > 0 {
		size = "an upload of more than " + egress.FormatThreshold(int64(mb)<<20)
	}
	whose := "the large-upload block"
	if block.Source == string(packs.SourceAdmin) {
		whose = "your organization's large-upload block"
	}
	if listed(settingValue(policy, "egress.allow_only")) {
		return size + " is reported, not cut: every host this sandbox may reach is on your organization's allowed list, which " +
			whose + " exempts"
	}
	return size + " to a host the sandbox has not contacted before is cut, except to hosts you allowed or unblocked, where your " +
		"organization lets you (" + whose + ")"
}

// listed reports a list setting of explain that names something.
func listed(v string) bool {
	v = strings.TrimSpace(v)
	return v != "" && v != "(none)"
}

func networkLabel(sb *sandboxapi.Sandbox) string {
	switch sb.NetworkMode {
	case packs.NetworkOpen, "":
		return "open + blocklist"
	case packs.NetworkAllowlist:
		return "allowlist (" + sb.Profile + ")"
	case packs.NetworkDeny:
		return "provider hosts only (" + sb.Profile + ")"
	}
	return sb.NetworkMode
}
