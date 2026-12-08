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
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/harness"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell/manager"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell/profiles"
	"github.com/defenseclaw/defenseclaw/internal/sandboxbackend"
)

// Installer installs or upgrades OpenShell, and on a Mac what its MicroVM
// driver needs (openshell.Installer).
type Installer interface {
	Install(ctx context.Context) (*openshell.InstallResult, error)
	Upgrade(ctx context.Context) (*openshell.InstallResult, error)
	InstallE2fsprogs(ctx context.Context) error
	ResignVMDriver(ctx context.Context) error
}

func (a *App) defaultInstaller(consent func(*openshell.InstallPlan) (bool, error)) Installer {
	d := openshell.DiscoverOptions{}
	if a.Cfg != nil {
		d.Gateway = a.Cfg.Sandbox.OpenShell.Gateway.Name
	}
	installer := &openshell.Installer{
		Out: a.IO.Out, Consent: consent, Discover: d,
		ConfirmBreakingUpgrade: func(*openshell.InstallPlan) (bool, error) {
			// Only a person can say the old runtime is backed up: --yes
			// does not answer this.
			ok, err := a.ask("An OpenShell 0.0.x runtime is installed; 0.1 cannot use its state. Have you backed it up and cleaned it up?", false, false)
			if errors.Is(err, ErrNoTerminal) {
				return false, errors.New("an OpenShell 0.0.x runtime is installed and 0.1 cannot use its state; back it up, clean it up " +
					"and run setup again on a terminal")
			}
			return ok, err
		},
	}
	if a.Cfg != nil {
		installer.UpgradeRuntimeImages = func(release openshell.Version, st *openshell.GatewayConfigState) ([]string, string) {
			policy := st.RuntimeImagePullPolicy()
			if a.Cfg.Sandbox.OpenShell.Image.PullPolicy != "" {
				policy = a.Cfg.Sandbox.OpenShell.Image.PullPolicy
			}
			if st != nil && st.ComputeDriver == openshell.DriverVM {
				return nil, policy
			}
			desired, update, _, err := a.upgradeDockerImageSettings(st, release.String())
			if err != nil {
				// Staging reports the receipt error before the installer runs.
				return nil, policy
			}
			if !update {
				return st.RuntimeImages(release), policy
			}
			policy = desired.ImagePullPolicy
			supervisor := desired.SupervisorImage
			if supervisor == "" {
				supervisor = "ghcr.io/nvidia/openshell/supervisor:" + release.String()
			}
			images := []string{supervisor}
			if desired.SupervisorBin == "" {
				sandbox := desired.SandboxRuntimeImage
				if sandbox == "" {
					sandbox = "ghcr.io/nvidia/openshell/sandbox:" + release.String()
				}
				images = append(images, sandbox)
			}
			return images, policy
		}
		installer.StageRuntimeImages = func(ctx context.Context, release openshell.Version, st *openshell.GatewayConfigState) (func(context.Context) error, error) {
			if st == nil || st.ComputeDriver == openshell.DriverVM {
				return nil, nil
			}
			before := st.DockerImageSettings()
			desired, update, configured, err := a.upgradeDockerImageSettings(st, release.String())
			if err != nil || !update {
				return nil, err
			}
			receipt, err := a.loadReceipt()
			if err != nil {
				return nil, err
			}
			alreadyStaged := before == desired && receipt.ImageUpgradeTarget == release.String() && receipt.ImageUpgradeRefs != nil && *receipt.ImageUpgradeRefs == desired
			restoreFrom := before
			if receipt.ImageUpgradeTarget != "" && receipt.ImageUpgradeRefs != nil && *receipt.ImageUpgradeRefs == before {
				markerRelease, err := openshell.ParseVersion(receipt.ImageUpgradeTarget)
				if err != nil {
					return nil, fmt.Errorf("the staged gateway image target is invalid: %w", err)
				}
				if installer.UpgradeFromVersion == (openshell.Version{}) || installer.UpgradeFromVersion.Compare(markerRelease) < 0 {
					if receipt.ImageUpgradeFrom == nil {
						return nil, errors.New("the previous gateway image refs were not saved; inspect the OpenShell gateway configuration before retrying the upgrade")
					}
					// A crashed first attempt may have left target refs in the old
					// gateway. Re-staging different refs must still restore its
					// original state if this attempt fails.
					restoreFrom = *receipt.ImageUpgradeFrom
				}
			}
			undoFor := func(previous openshell.DockerImageSettings) func(context.Context) error {
				return func(undoCtx context.Context) error {
					plan, err := a.Gateway.Plan(undoCtx, openshell.GatewayChanges{DockerImages: &previous})
					if err != nil {
						return err
					}
					if _, err := a.Gateway.Write(undoCtx, plan); err != nil {
						return err
					}
					r, err := a.loadReceipt()
					if err != nil {
						return err
					}
					if r.ImageUpgradeTarget == release.String() && r.ImageUpgradeRefs != nil && *r.ImageUpgradeRefs == desired {
						r.ImageUpgradeTarget, r.ImageUpgradeRefs, r.ImageUpgradeFrom = "", nil, nil
						return a.saveReceipt(r)
					}
					return nil
				}
			}
			if configured && !alreadyStaged && a.Cfg.Sandbox.OpenShell.Image.HasRuntimeRefSelection() {
				fromVersion := ""
				if installer.UpgradeFromVersion != (openshell.Version{}) {
					fromVersion = installer.UpgradeFromVersion.String()
				}
				target := openshell.ResolveEffectiveRuntimeImages(config.OpenShellImageConfig{}, desired, desired, release.String(), "")
				prior := openshell.ResolveEffectiveRuntimeImages(config.OpenShellImageConfig{}, restoreFrom, restoreFrom, fromVersion, "")
				previous := []openshell.ResolvedRuntimeImages{prior}
				if receipt.ImageUpgradeTarget != "" && receipt.ImageUpgradeTarget != release.String() &&
					receipt.ImageUpgradeRefs != nil && *receipt.ImageUpgradeRefs == before {
					previous = append(previous, openshell.ResolveEffectiveRuntimeImages(config.OpenShellImageConfig{}, before, before, receipt.ImageUpgradeTarget, ""))
				}
				for _, old := range previous {
					if reused := target.ReusedRuntimeRef(old); reused != nil {
						return nil, fmt.Errorf("the configured %s image is still an earlier gateway image; stage the target release and update sandbox.openshell.image.%s before upgrading", reused.Label, reused.Field)
					}
				}
			}
			if configured {
				if err := a.recordDockerImageSettings(before, true); err != nil {
					return nil, fmt.Errorf("record the gateway image settings before upgrade: %w", err)
				}
			}
			if desired == before {
				if alreadyStaged {
					return undoFor(restoreFrom), nil
				}
				return nil, nil
			}
			plan, err := a.Gateway.Plan(ctx, openshell.GatewayChanges{DockerImages: &desired})
			if err != nil {
				return nil, fmt.Errorf("plan the target-release gateway images: %w", err)
			}
			if plan.Empty() {
				return nil, nil
			}
			undo := undoFor(restoreFrom)
			receipt, err = a.loadReceipt()
			if err != nil {
				return nil, fmt.Errorf("read the gateway image receipt before staging: %w", err)
			}
			receipt.ImageUpgradeTarget = release.String()
			receipt.ImageUpgradeRefs = &desired
			receipt.ImageUpgradeFrom = &restoreFrom
			if err := a.saveReceipt(receipt); err != nil {
				return nil, fmt.Errorf("record the target gateway image refs before staging: %w", err)
			}
			if _, err := a.Gateway.Write(ctx, plan); err != nil {
				return undo, fmt.Errorf("stage the target-release gateway images: %w", err)
			}
			return undo, nil
		}
		installer.CommitRuntimeImages = func(_ context.Context, release openshell.Version) error {
			receipt, err := a.loadReceipt()
			if err != nil {
				return err
			}
			if receipt.ImageUpgradeTarget != release.String() {
				return nil
			}
			if receipt.ImageUpgradeRefs == nil || a.Gateway == nil {
				return errors.New("the completed OpenShell upgrade has no staged gateway image record")
			}
			state, err := a.Gateway.State()
			if err != nil {
				return fmt.Errorf("read the upgraded gateway image refs: %w", err)
			}
			if *receipt.ImageUpgradeRefs != state.DockerImageSettings() {
				return errors.New("the upgraded gateway image refs differ from those staged before the restart")
			}
			receipt.ImageUpgradeTarget, receipt.ImageUpgradeRefs, receipt.ImageUpgradeFrom = "", nil, nil
			return a.saveReceipt(receipt)
		}
	}
	return installer
}

func configuredDockerImageSettings(cfg *config.Config, original, current openshell.DockerImageSettings, release string) (openshell.DockerImageSettings, bool) {
	if cfg == nil {
		original.SupervisorBin = current.SupervisorBin
		return original, false
	}
	// Per-user setup writes refs for the OpenShell release it actually runs.
	// Managed ensure evaluates the enterprise version pin separately.
	resolved := openshell.ResolveEffectiveRuntimeImages(cfg.Sandbox.OpenShell.Image, original, current, release, release)
	return resolved.Gateway, resolved.Configured
}

// A supported but older gateway must keep its runtime refs until its CLI
// upgrade stages the target release. Otherwise setup can put target IDs in
// the old gateway, and the later upgrade cannot distinguish them from stale
// refs that belonged to the old release.
func refuseRuntimeRefsOnOlderGateway(cfg *config.Config, before, desired openshell.DockerImageSettings, installed string) error {
	if cfg == nil {
		return nil
	}
	beforeImages := openshell.ResolveEffectiveRuntimeImages(config.OpenShellImageConfig{}, before, before, installed, "")
	desiredImages := openshell.ResolveEffectiveRuntimeImages(config.OpenShellImageConfig{}, desired, desired, installed, "")
	if !desiredImages.ChangesRuntimeRefs(beforeImages) {
		return nil
	}
	current, err := openshell.ParseVersion(installed)
	if err != nil {
		return errors.New("the installed OpenShell version could not be checked; keep the current gateway runtime images and rerun sandbox setup after checking the CLI")
	}
	target, err := openshell.ParseVersion(openshell.InstallerVersion)
	if err != nil {
		return fmt.Errorf("the supported OpenShell installer version is invalid: %w", err)
	}
	if current.Compare(target) < 0 {
		return fmt.Errorf("OpenShell %s is still installed; run `%s setup --install-openshell` before applying new supervisor or sandbox runtime image refs", installed, CommandName)
	}
	return nil
}

func refuseStagedRuntimeRefsOnOlderGateway(receipt *setupReceipt, before openshell.DockerImageSettings, installed string) error {
	if receipt == nil || receipt.ImageUpgradeTarget == "" || receipt.ImageUpgradeRefs == nil || *receipt.ImageUpgradeRefs != before {
		return nil
	}
	current, err := openshell.ParseVersion(installed)
	if err != nil {
		return errors.New("staged gateway image refs remain; check the installed OpenShell CLI before setting up or restarting the gateway")
	}
	target, err := openshell.ParseVersion(receipt.ImageUpgradeTarget)
	if err != nil {
		return fmt.Errorf("the staged gateway image target is invalid: %w", err)
	}
	if current.Compare(target) < 0 {
		return fmt.Errorf("OpenShell %s still has image refs staged for %s; run `%s setup --install-openshell` to finish the upgrade before setting up the gateway", installed, receipt.ImageUpgradeTarget, CommandName)
	}
	return nil
}

func (a *App) upgradeDockerImageSettings(st *openshell.GatewayConfigState, release string) (openshell.DockerImageSettings, bool, bool, error) {
	if st == nil {
		return openshell.DockerImageSettings{}, false, false, errors.New("missing gateway configuration")
	}
	before := st.DockerImageSettings()
	receipt, err := a.loadReceipt()
	if err != nil {
		return openshell.DockerImageSettings{}, false, false, err
	}
	original := before
	if receipt.ImageSettingsBefore != nil {
		original = *receipt.ImageSettingsBefore
	}
	desired, configured := configuredDockerImageSettings(a.Cfg, original, before, release)
	return desired, configured || receipt.ImageSettingsBefore != nil, configured, nil
}

// setupTroubleshootingURL is the sandbox guide's troubleshooting section.
const setupTroubleshootingURL = openshell.TroubleshootingURL

// SetupOptions are the `sandbox setup` flags.
type SetupOptions struct {
	InstallOpenShell bool
	DiscardRecovery  bool
	NoMounts         bool
	// Wrappers installs the shell wrappers without asking; NoWrappers
	// never asks.
	Wrappers   bool
	NoWrappers bool
	// NonInteractive never prompts: consented steps run, others are
	// skipped. Yes answers every question with its default.
	NonInteractive    bool
	Yes               bool
	Harnesses         []string
	UpstreamTelemetry bool
	SkipImages        bool
	// RestartGateway lets setup restart the OpenShell gateway to apply its
	// configuration while sandboxes run on it (see consentGatewayRestart).
	RestartGateway bool
}

// Setup is the one-time `sandbox setup` flow: host checks, the consented
// OpenShell install, bind mounts on the local gateway, the upstream
// telemetry choice, harnesses, credentials, shell wrappers and images.
func (a *App) Setup(ctx context.Context, o SetupOptions) (retErr error) {
	a.defaults()
	if o.DiscardRecovery && a.backendName() != sandboxbackend.Box {
		return errors.New("--discard-recovery is available only with --backend box")
	}
	if a.backendName() == sandboxbackend.Box {
		return a.setupBox(ctx, o)
	}
	defer func() {
		if errors.Is(retErr, errInterrupted) {
			// Ctrl-C at a question: say which, and that a new run finishes
			// what is left (GAP-0286).
			at := "a question"
			if a.asked != "" {
				at = fmt.Sprintf("%q", a.asked+"?")
			}
			retErr = &ExitError{Code: exitInterrupted, Err: fmt.Errorf("setup interrupted at %s: that step was not done, and the steps before it are kept; "+
				"run `%s setup` again to finish", at, CommandName)}
		}
		if errors.Is(retErr, errNoAnswer) {
			// Ctrl-D said only "no answer (end of input)" (GAP-0343).
			at := "a question"
			if a.asked != "" {
				at = fmt.Sprintf("%q", a.asked+"?")
			}
			retErr = fmt.Errorf("setup stopped at %s, whose input ended before an answer (end of input): that step was not done, "+
				"and the steps before it are kept; run `%s setup` again to finish", at, CommandName)
		}
	}()
	if err := a.CheckSupported(); err != nil {
		return err
	}
	if onManagedHost() {
		// The administrator's lifecycle installs and runs OpenShell here:
		// what setup would install, start or change (Homebrew, Docker
		// Desktop, the gateway service, its configuration) is not this
		// account's (GAP-0174).
		return errors.New("sandboxes on this computer are set up by your organization, so there is nothing to set up for your account: run `" +
			CommandName + " run claude` in a project folder, and `" + CommandName + " doctor` shows where they stand")
	}
	if a.Cfg == nil {
		return errors.New("DefenseClaw is not set up yet; run `defenseclaw init` first")
	}
	// Setup asks before it changes the OpenShell gateway (and restarts it),
	// the configuration and the shell rc files. Without a terminal nothing
	// answers, and a question further on would fail with the earlier steps
	// done: the user says up front which answers to take. The answers come
	// from standard input: with only the output piped (to tee, to keep a
	// copy) the questions still reach the terminal through the pipe.
	if !a.IO.TTY && a.IO.InTTY {
		a.IO.TTY = true
	}
	if !a.IO.TTY && !o.Yes && !o.NonInteractive {
		return errors.New("`sandbox setup` asks before it changes the OpenShell gateway, the configuration and your shell, and its standard input is not a terminal; " +
			"pass --yes to accept the defaults, or --non-interactive to skip what needs an answer")
	}
	assume := o.Yes || o.NonInteractive
	a.println()
	a.println(a.bold("DefenseClaw sandbox setup"))

	// 1. The machine. The line starts before the checks, which can take
	// a while (Homebrew is slow to answer about its services).
	a.printf("  Checking this machine…  ")
	rep := a.runDoctor(ctx)
	a.printf("%s\n", a.machineLine(rep))
	// On a Mac MicroVMs do not start with OpenShell 0.1.6 to 0.1.8
	// (GAP-0007), and start with 0.1.9 (GAP-1775, openshell.MicroVMStartsOnMac);
	// the docker driver needs the Landlock of the Linux VM Docker runs in.
	// Setup asks on every Mac, also when the gateway already runs the vm
	// driver (the upstream default of a fresh OpenShell): a no, or --yes,
	// moves it to docker rather than writing vm (GAP-1704), also from 0.1.9,
	// which only drops the claim that they do not start. No reason to stop at the Landlock check before that question (step 2).
	macOS := a.GOOS == "darwin"
	onVM := rep.Driver == openshell.DriverVM
	// vmStarts: this OpenShell (the one setup installs, when none is) starts
	// MicroVMs on a Mac. Read again where the end of setup says what a vm
	// gateway does (the install in between may have changed it).
	vmStarts := macOS && openshell.MicroVMStartsOnMac(rep.CLIVersion)
	microVM := onVM
	// A Linux host with KVM may run them too; there the docker driver stays
	// the default, and the kernel's missing Landlock is what makes
	// MicroVMs the way on.
	linuxKVM := a.GOOS == "linux" && !microVM && rep.MicroVM.KVMUsable()
	noLandlock := linuxKVM && failed(rep, openshell.CheckIDLandlock)
	if err := a.machineFailure(rep, macOS || noLandlock); err != nil {
		return err
	}
	// A TLS-inspecting proxy does not stop setup (a provider it leaves
	// alone still works), but every sandbox would fail on the ones it
	// re-signs: say so now, with the key that fixes it.
	if c := rep.Get(CheckIDTLSTrust); c != nil && (c.Status == openshell.StatusFail || c.Status == openshell.StatusWarn) {
		a.warn(c.Title + ": " + c.Detail)
		if c.Fix != nil {
			a.note("→ " + c.Fix.Line())
		}
	}
	// An OpenShell installed another way than the one whose service
	// DefenseClaw starts and restarts the gateway through: setup uses its
	// gateway while it answers, and writes a gateway change for the user
	// to restart it on (restartYourself).
	unmanaged := rep.GatewayUnmanaged()
	// restartYourself: setup wrote a change for that gateway; unwritten:
	// the user declined to have it written, which a restart does not load.
	restartYourself, unwritten := false, false
	// Steps left out say so at the end, with the command that does them.
	var skipped []string
	// dockerRep is the report the docker driver's needs are read from: the
	// gateway's, unless a Mac gateway on vm moves to docker, whose report is
	// the MicroVM driver's view of the machine (Landlock enforced by the
	// MicroVM's kernel, Docker's network and file sharing not used): then
	// the doctor checks the machine again for the docker driver
	// (machineDriver; GAP-1704).
	dockerRep := rep
	var machineDriver openshell.ComputeDriver
	recheck := func() {
		if machineDriver == "" {
			rep = a.runDoctor(ctx)
			dockerRep = rep
			return
		}
		dockerRep = a.runDoctorFor(ctx, machineDriver)
		// A report of this machine for the docker driver, which its
		// machine line names: the gateway's driver stays rep's.
		dockerRep.Driver = machineDriver
	}

	// 2. The compute driver (macOS, and Linux with KVM): OpenShell's MicroVM
	// driver, whose MicroVMs have their own kernel with Landlock.
	if macOS || linuxKVM {
		if c := rep.Get(openshell.CheckIDLandlock); c != nil && c.Status == openshell.StatusFail {
			a.note("Landlock: " + c.Detail + "; MicroVMs have their own kernel, which enforces it")
		}
		if !onVM {
			a.listDockerSandboxes(ctx, rep)
		}
		// Which gateway.toml the service reads is known once OpenShell is
		// installed: on a Mac the formula brings its own, under the
		// Homebrew prefix.
		where := "the gateway's " + openshell.GatewayTOMLFile
		if st, err := a.Gateway.State(); err == nil && st.TOMLPath != "" && !rep.OpenShellInstallNeeded() {
			where = a.tildePath(st.TOMLPath)
		}
		restarts := " and restarts the gateway"
		if unmanaged {
			restarts = "; you restart the gateway yourself to apply it"
		}
		const questionStart = "Run sandboxes in OpenShell MicroVMs? "
		macVMStatus := "MicroVMs need OpenShell " + openshell.MicroVMStartsOnMacMin + " or later"
		if macOS && !vmStarts && rep.OpenShellUpgradeAvailable() && openshell.MicroVMStartsOnMac(openshell.InstallerVersion) {
			macVMStatus = "MicroVMs start once OpenShell " + openshell.InstallerVersion + " is installed"
		}
		question, def := questionStart+macVMStatus+
			`; Docker Desktop 29.8 or newer runs sandboxes on the docker driver (the run-time Landlock check decides). (sets compute_driver = "vm" in `+
			where+restarts+"; OpenShell calls this driver experimental)", false
		if onVM {
			// The gateway is on vm already: the default, no, is the switch.
			question = questionStart + "This gateway runs the MicroVM driver. " + macVMStatus +
				`; no switches it to the docker driver, which runs sandboxes on Docker Desktop 29.8 or newer (the run-time Landlock check decides) (sets compute_driver = "docker" in ` +
				where + restarts + `; sandboxes made on the MicroVM driver cannot start after the switch)`
		}
		if macOS && vmStarts {
			// OpenShell 0.1.9 starts them: a choice that works, not a claim
			// that it does not. The default stays docker (GAP-1704).
			question = `Run sandboxes in OpenShell MicroVMs? Each sandbox gets its own kernel and disk (sets compute_driver = "vm" in ` + where + restarts +
				`; OpenShell calls this driver experimental, and sandboxes made on the docker driver cannot start after the switch)`
			if onVM {
				question = `Run sandboxes in OpenShell MicroVMs? This gateway runs the MicroVM driver; no switches it to the docker driver, which runs sandboxes on Docker Desktop 29.8 or newer ` +
					`(the run-time Landlock check decides) (sets compute_driver = "docker" in ` + where + restarts + `; sandboxes made on the MicroVM driver cannot start after the switch)`
			}
		}
		if linuxKVM {
			// The docker driver is a Linux host's default: MicroVMs are the
			// answer to a kernel without Landlock, and an option otherwise.
			why := "Each sandbox gets its own kernel and disk through KVM."
			if noLandlock {
				why = "This kernel has no usable Landlock, which the docker driver needs, and MicroVMs have their own kernel."
			}
			question = "Run sandboxes in OpenShell MicroVMs? " + why + ` (sets compute_driver = "vm" in ` + where + restarts +
				"; OpenShell calls this driver experimental, and sandboxes made on the docker driver cannot start after the switch)"
			def = noLandlock
		}
		yes, err := a.ask(question, def, assume)
		if err != nil {
			return err
		}
		microVM = yes
		if !yes && macOS && onVM {
			// Check it before anything changes, as on a gateway already on
			// docker.
			machineDriver = openshell.DriverDocker
			a.printf("  Checking this machine for the docker driver…  ")
			recheck()
			a.printf("%s\n", a.machineLine(dockerRep))
		}
		if !yes {
			// The docker driver needs a Docker VM kernel with Landlock (Docker Desktop 29.8+).
			if err := a.machineFailure(dockerRep, false); err != nil {
				return err
			}
		}
	}
	// Off Linux the docker driver runs sandboxes on the kernel of Docker
	// Desktop's Linux VM, which the doctor asks for Landlock in an image
	// already on this machine. With none yet (the check offers to download
	// the base image the harness images are built on), setup downloads it
	// and asks again, before it installs anything that could never run.
	if c := dockerRep.Get(openshell.CheckIDLandlock); !microVM && c != nil && c.Status == openshell.StatusWarn {
		download := c.Fix != nil && c.Fix.Apply != nil
		pull := false
		if download && !o.SkipImages {
			var err error
			pull, err = a.ask("Download the OpenShell base image now to check Docker Desktop's Linux VM for Landlock? (about 4 GB; the harness images are built on it)", true, assume)
			if err != nil {
				return err
			}
		}
		if !pull {
			a.warn("Landlock: " + c.Detail)
			if download {
				skipped = append(skipped, "checking Docker Desktop's Linux VM for Landlock (`"+CommandName+" doctor --fix` downloads the base image and checks it)")
			}
		} else {
			a.note("Downloading the OpenShell base image (about 4 GB)…")
			if err := c.Fix.Apply(ctx); err != nil {
				return fmt.Errorf("download the OpenShell base image: %w", err)
			}
			a.printf("  Checking this machine again…  ")
			recheck()
			a.printf("%s\n", a.machineLine(dockerRep))
			if err := a.machineFailure(dockerRep, false); err != nil {
				return err
			}
		}
	}
	// On a Mac the docker driver also needs Docker Desktop settings setup
	// cannot change: host networking, which the OpenShell supervisor uses,
	// and the home folder shared with Docker, for the project and settings
	// mounts. Setup names the one that is off with its fix and, on a
	// terminal, checks again once it is changed; one left off ends setup
	// not ready (GAP-1704).
	var dockerUnmet []openshell.Check
	// File sharing is only for the project and settings mounts: the mounts
	// question comes first, so a no is never told to share the home folder
	// (rel-1-0-10:GAP-1743). Step 4 takes this answer.
	var mountsAnswer *bool
	skipSharing := o.NoMounts
	if macOS && !microVM && !o.NoMounts {
		if st, err := a.Gateway.State(); err == nil && !st.BindMounts.Enabled() {
			yes, err := a.askMounts(assume)
			if err != nil {
				return err
			}
			mountsAnswer, skipSharing = &yes, !yes
		}
	}
	if macOS && !microVM {
		for {
			dockerUnmet = unmetDockerSettings(dockerRep, skipSharing)
			if len(dockerUnmet) == 0 {
				break
			}
			for _, c := range dockerUnmet {
				a.bad(c.Title + ": " + c.Detail)
				if c.Fix != nil {
					a.note("→ " + c.Fix.Line())
				}
			}
			if assume {
				break
			}
			again, err := a.ask("Check Docker Desktop again? (once you have changed the setting above)", true, false)
			if err != nil {
				return err
			}
			if !again {
				break
			}
			a.printf("  Checking this machine again…  ")
			recheck()
			a.printf("%s\n", a.machineLine(dockerRep))
			if err := a.machineFailure(dockerRep, false); err != nil {
				return err
			}
		}
	}

	// 3. OpenShell. On macOS DefenseClaw starts and restarts the gateway
	// through the Homebrew formula's service, on Linux through the
	// openshell-gateway user unit. The gateway of an OpenShell installed
	// another way (unmanaged) is the user's to start and restart: setup
	// uses it while it answers, and stops, like the doctor, with the way on
	// (the Gateway check's fix) where it would have to start it. The
	// install would not help: DefenseClaw's install step
	// (openshell.Installer.Install), finding its supported CLI, would not
	// run NVIDIA's installer, which would install the formula or set up the
	// unit.
	//
	// The install is offered only where DefenseClaw's install step would
	// run NVIDIA's installer: no CLI, or one it upgrades
	// (DoctorReport.OpenShellInstallNeeded). Over a supported CLI it
	// installs nothing, so a failed Gateway or Gateway service check is
	// the doctor's fix's, which the loop below prints (a stopped service
	// is started, a gateway of another release than the CLI is restarted
	// through its service).
	if rep.OpenShellInstallNeeded() {
		install := o.InstallOpenShell
		if !install && !o.NonInteractive {
			var err error
			install, err = a.ask("Install OpenShell "+openshell.InstallerVersion+" with NVIDIA's installer? ("+a.installerHow()+"; sha256 verified)", false, o.Yes)
			if err != nil {
				return err
			}
		}
		if !install {
			return fmt.Errorf("OpenShell %s is needed; rerun with --install, or install it yourself and rerun setup", openshell.InstallerVersion)
		}
		inst := a.Installer(func(*openshell.InstallPlan) (bool, error) {
			if o.InstallOpenShell || o.Yes {
				return true, nil
			}
			return a.ask("Run this plan?", false, false)
		})
		res, err := inst.Install(ctx)
		if serr := a.homebrewNotWritable(err); serr != nil {
			return serr
		}
		var hb *openshell.HomebrewInstallError
		switch {
		case errors.Is(err, openshell.ErrBrewServicesTmux):
			a.bad("Gateway service: " + openshell.ErrBrewServicesTmux.Error())
			a.note("→ run this command again from a normal terminal (Terminal.app, or an ssh login), not tmux")
			return &Silent{Err: err}
		case errors.As(err, &hb) && hb.FormulaInstalled:
			// The script got past the install and failed after it, in
			// starting the gateway or registering it with the CLI: the
			// checks below name the step that still fails, with its fix.
			a.warn("install OpenShell: the nvidia/openshell formula is installed, but NVIDIA's installer failed after it " +
				"(it starts the gateway and registers it with the OpenShell CLI); what it printed is above")
		case errors.Is(err, openshell.ErrHomebrewInstall):
			a.bad("install OpenShell: Homebrew could not install the nvidia/openshell formula")
			a.note("→ " + homebrewInstallHint(err))
			return &Silent{Err: fmt.Errorf("install OpenShell: %w", err)}
		case errors.Is(err, openshell.ErrHomebrewPrefix):
			a.bad("install OpenShell: " + strings.TrimPrefix(err.Error(), "openshell: "))
			a.note("→ " + homebrewPrefixHint(err))
			return &Silent{Err: fmt.Errorf("install OpenShell: %w", err)}
		case errors.Is(err, openshell.ErrSudo):
			a.bad("install OpenShell: " + strings.TrimPrefix(err.Error(), "openshell: ") + "; nothing was installed")
			a.note("→ an administrator installs the openshell package (`" + CommandName + " setup --install` from an account with sudo), then run `" +
				CommandName + " setup` here")
			return &Silent{Err: fmt.Errorf("install OpenShell: %w", err)}
		case errors.Is(err, openshell.ErrSandboxesRunning), errors.Is(err, openshell.ErrRuntimeImages):
			// The in-place upgrade of an OpenShell older than the window
			// (0.0.37 to 0.1.0) ran nothing (openshell.PrepareUpgrade): it
			// waits for the sandboxes named, and setup cannot finish
			// without it.
			a.bad("OpenShell " + rep.CLIVersion + " is kept: " + strings.TrimPrefix(err.Error(), "openshell: "))
			a.note("→ then upgrade it: `" + CommandName + " setup --install`")
			return &Silent{Err: fmt.Errorf("upgrade OpenShell: %w", err)}
		case err != nil:
			return fmt.Errorf("install OpenShell: %w", err)
		case res.Installed:
			a.ok("OpenShell " + res.CLIVersion.String() + " installed, gateway running")
		default:
			a.ok("OpenShell " + res.CLIVersion.String() + " is already installed")
		}
		rep = a.runDoctor(ctx)
	} else if c := rep.Get(openshell.CheckIDCLI); c != nil && c.Status == openshell.StatusWarn {
		// A supported OpenShell older than the release DefenseClaw
		// installs works, and setup offers the upgrade once its gateway is
		// usable (settleGateway, which may start it first).
		var err error
		if rep, err = a.settleGateway(ctx, rep, assume, true); err != nil {
			return err
		}
		if c := rep.Get(openshell.CheckIDCLI); c != nil && c.Status == openshell.StatusWarn {
			if rep, err = a.offerOpenShellUpgrade(ctx, o, rep, *c); err != nil {
				return err
			}
		}
	}
	var err error
	if rep, err = a.settleGateway(ctx, rep, assume, false); err != nil {
		return err
	}
	if unmanaged = rep.GatewayUnmanaged(); unmanaged {
		// Its gateway answers (the Gateway check passed).
		detail := "no gateway service runs the OpenShell gateway"
		if c := rep.Get(openshell.CheckIDGatewayService); c != nil && c.Detail != "" {
			detail = c.Detail
		}
		a.warn("Gateway service: " + detail)
		a.note("→ setup uses this gateway as it runs: after a gateway change, restart it yourself, the way you started it")
	}
	if microVM {
		var err error
		if rep, err = a.prepareMicroVMs(ctx, o, rep); err != nil {
			return err
		}
	}

	// 4. The gateway configuration: on a Mac the MicroVM driver, else bind
	// mounts; and upstream telemetry. One plan, one restart.
	state, err := a.Gateway.State()
	if err != nil {
		return fmt.Errorf("read the OpenShell gateway configuration: %w", err)
	}
	changes := openshell.GatewayChanges{}
	imageReceipt, err := a.loadReceipt()
	if err != nil {
		return fmt.Errorf("read the sandbox setup receipt: %w", err)
	}
	imageBefore := state.DockerImageSettings()
	if !microVM {
		if err := refuseStagedRuntimeRefsOnOlderGateway(imageReceipt, imageBefore, rep.CLIVersion); err != nil {
			return err
		}
	}
	imageOriginal := imageBefore
	if imageReceipt.ImageSettingsBefore != nil {
		imageOriginal = *imageReceipt.ImageSettingsBefore
	}
	// The local gateway must consume the same refs that image build, doctor,
	// and stage-images use. Keep OpenShell's version defaults when no image
	// setting was given; a registry prefix needs the installed release tag.
	im, imageConfigured := configuredDockerImageSettings(a.Cfg, imageOriginal, imageBefore, rep.CLIVersion)
	if !microVM && imageConfigured {
		if err := refuseRuntimeRefsOnOlderGateway(a.Cfg, imageBefore, im, rep.CLIVersion); err != nil {
			return err
		}
	}
	if !microVM && (imageConfigured || imageReceipt.ImageSettingsBefore != nil) {
		changes.DockerImages = &im
	}
	recordImages := func() {
		if changes.DockerImages == nil {
			return
		}
		if err := a.recordDockerImageSettings(imageBefore, imageConfigured); err != nil {
			a.warn("could not record the gateway image settings for reset: " + err.Error())
		}
	}
	copyOnly := o.NoMounts
	if microVM {
		// A MicroVM mounts no host folders: nothing to ask.
		changes = microVMChanges(rep, state, a.Geteuid())
		copyOnly = true
	} else if d, _ := openshell.LookupDriver(string(openshell.DriverDocker)); !d.HostMounts {
		// On hosts where the docker driver cannot bind-mount host folders
		// (macOS Docker Desktop fakeowner + Landlock), sandboxes always run on
		// a copy and bake run files into an image: nothing to ask.
		copyOnly = true
	} else if !o.NoMounts && !state.BindMounts.Enabled() {
		var yes bool
		if mountsAnswer != nil {
			yes = *mountsAnswer
		} else if yes, err = a.askMounts(assume); err != nil {
			return err
		}
		changes.EnableBindMounts = yes
		copyOnly = !yes
	}
	if !microVM && a.GOOS == "linux" {
		// The account's docker gateway gets a sandbox namespace of its own
		// in the same plan, unless it keeps sandboxes in the shared one
		// (GAP-0579).
		changes.DockerNamespace = a.accountDockerNamespace(ctx, state)
	}
	// A saved sandbox.openshell.upstream_telemetry: true is an earlier answer to
	// keep it, which setup does not ask again.
	keepTelemetry := o.UpstreamTelemetry || a.Cfg.Sandbox.OpenShell.UpstreamTelemetry
	telemetryOff := !keepTelemetry
	if a.GOOS == "darwin" && unmanaged {
		// No Homebrew service: whoever starts the gateway gives it its
		// environment, which DefenseClaw cannot change.
		if telemetryOff {
			a.note("OpenShell's anonymous usage telemetry stays on: no Homebrew service runs this gateway. To turn it off, start the gateway with " +
				openshell.EnvTelemetryEnabled + "=false in its environment")
		}
	} else {
		switch {
		case keepTelemetry && !o.UpstreamTelemetry && state.TelemetryEnabled():
			a.note("OpenShell's anonymous usage telemetry stays on (sandbox.openshell.upstream_telemetry is true in " + a.tildePath(a.ConfigPath) + ")")
		case !keepTelemetry && state.TelemetryEnabled():
			// Say what a yes costs before it is given: an edit of
			// gateway.env (which the Homebrew service's wrapper sources on
			// a Mac) and a restart of the shared gateway.
			envFile := a.tildePath(firstNonEmpty(state.EnvPath, "gateway.env"))
			if a.GOOS == "darwin" {
				envFile += ", which the Homebrew service reads,"
			}
			question := "Disable OpenShell's anonymous usage telemetry?"
			switch {
			case assume:
			case unmanaged:
				question += " (edits " + envFile + "; you restart the gateway yourself, with its variables in the gateway's environment, to apply it)"
			default:
				question += " (edits " + envFile + " and restarts the OpenShell gateway" + a.restartImpact(ctx) + ")"
			}
			yes, err := a.ask(question, true, assume)
			if err != nil {
				return err
			}
			telemetryOff = yes
		}
		if telemetryOff && state.TelemetryEnabled() {
			changes.Env = map[string]string{openshell.EnvTelemetryEnabled: "false"}
		} else if !telemetryOff && !state.TelemetryEnabled() {
			changes.UnsetEnv = []string{openshell.EnvTelemetryEnabled}
		}
	}
	// A gateway on a compute driver DefenseClaw does not drive runs none of
	// its sandboxes: offer the switch to docker in the same plan (GAP-1264).
	if !microVM && a.GOOS != "darwin" {
		if why := undrivenGatewayDriver(rep, state); why != "" {
			yes, err := a.ask("Switch your local OpenShell gateway to the docker compute driver? ("+why+
				"; sandboxes made on the current driver cannot start after the switch)", true, assume)
			if err != nil {
				return err
			}
			if yes {
				changes.ComputeDriver = openshell.DriverDocker
			} else {
				skipped = append(skipped, "the switch to the docker compute driver (no sandbox starts until the OpenShell gateway runs docker)")
			}
		}
	}
	// A Mac gateway on (or configured for) the vm driver whose MicroVMs
	// the answer above turned down moves to docker in the same plan
	// (GAP-1704).
	leavingVM := macOS && !microVM && (onVM || rep.ConfiguredDriver == openshell.DriverVM)
	if leavingVM {
		changes.ComputeDriver = openshell.DriverDocker
	}
	// Switching the driver strands the other driver's sandboxes. The
	// gateway runs MicroVMs once it restarts on them: a restart not given
	// leaves it on docker.
	switching := microVM && rep.Driver != openshell.DriverVM
	var switchTo openshell.ComputeDriver
	switch {
	case switching:
		switchTo = openshell.DriverVM
	case leavingVM && onVM:
		switchTo = openshell.DriverDocker
	}
	leftVM := false
	switched := false
	if changes.EnableBindMounts || changes.ComputeDriver != "" || changes.ServiceUMask != "" || len(changes.Env) > 0 || len(changes.UnsetEnv) > 0 ||
		changes.DockerNamespace != "" || changes.DockerImages != nil {
		plan, err := a.Gateway.Plan(ctx, changes)
		if err != nil {
			return fmt.Errorf("plan the gateway change: %w", err)
		}
		plan.Manual = unmanaged
		if plan.Empty() && !imageConfigured && imageReceipt.ImageSettingsBefore != nil {
			recordImages()
		}
		switch {
		case !plan.Empty():
			for _, l := range strings.Split(strings.TrimRight(plan.String(), "\n"), "\n") {
				a.note(l)
			}
			if id := changes.VMIdentity; id != nil && state.VM.Identity() != *id {
				a.note(fmt.Sprintf("sandbox_uid and sandbox_gid are gateway-wide: every MicroVM sandbox on this gateway, including ones made "+
					"outside DefenseClaw with `openshell sandbox create`, then runs as %s (one whose image expects another user may find its HOME read-only)", id))
			}
			if unmanaged {
				// Nothing restarts: the gateway loads the change when its
				// user restarts it.
				write, err := a.ask("Write this change? DefenseClaw cannot restart this gateway: you restart it, the way you started it, to apply it", true, assume)
				if err != nil {
					return err
				}
				if !write {
					skipped = append(skipped, "the OpenShell gateway change above (`"+CommandName+" setup` writes it; then you restart the gateway, the way you started it)")
					unwritten = true
					break
				}
				res, err := a.Gateway.Write(ctx, plan)
				if rerr := a.recordGatewayApply(res); rerr != nil {
					a.warn("could not record the gateway change for teardown: " + rerr.Error())
				}
				if err != nil {
					return fmt.Errorf("change the gateway configuration: %w", err)
				}
				recordImages()
				a.ok("gateway configuration written; it takes effect when you restart the gateway")
				restartYourself = true
				break
			}
			restart, err := a.consentGatewayRestart(ctx, o, assume, microVM, switchTo)
			if err != nil {
				return err
			}
			if restart {
				res, err := a.Gateway.Apply(ctx, plan)
				if rerr := a.recordGatewayApply(res); rerr != nil {
					a.warn("could not record the gateway change for teardown: " + rerr.Error())
				}
				if err != nil {
					return fmt.Errorf("change the gateway configuration: %w", retryAfterStop(err))
				}
				recordImages()
				switched = switching
				leftVM = switchTo == openshell.DriverDocker
				if microVM {
					a.ok("gateway configured and restarted: it runs sandboxes in OpenShell MicroVMs")
				} else {
					a.ok("gateway configured and restarted")
				}
			} else {
				skipped = append(skipped, "the OpenShell gateway change above (it restarts the gateway; apply it with `"+
					CommandName+" doctor --fix` or `"+CommandName+" setup --restart-gateway`)")
			}
		case switchTo != "":
			// The configuration already selects the driver, but the gateway
			// was not restarted on it.
			named := map[openshell.ComputeDriver]string{openshell.DriverVM: "MicroVM", openshell.DriverDocker: "docker"}[switchTo]
			a.note("the gateway configuration already selects the " + named + " driver; the gateway has not been restarted on it")
			if unmanaged {
				restartYourself = true
				break
			}
			restart, err := a.consentGatewayRestart(ctx, o, assume, microVM, switchTo)
			if err != nil {
				return err
			}
			if !restart {
				skipped = append(skipped, "restarting the OpenShell gateway on the "+named+" driver (`"+CommandName+" doctor --fix` or `"+CommandName+" setup --restart-gateway`)")
				break
			}
			if err := a.Gateway.Restart(ctx); err != nil {
				return fmt.Errorf("restart the OpenShell gateway: %w", retryAfterStop(err))
			}
			if switchTo == openshell.DriverDocker {
				leftVM = true
				a.ok("gateway restarted: it runs sandboxes on the docker driver")
				break
			}
			switched = true
			a.ok("gateway restarted: it runs sandboxes in OpenShell MicroVMs")
		}
	}
	if microVM && !unmanaged {
		a.giveStopSync(ctx)
	}
	onMicroVMs := microVM && (!switching || switched)
	// On a Docker VM without Landlock (Docker Desktop's) no sandbox starts
	// until the gateway runs MicroVMs.
	stuck := microVM && !onMicroVMs && failed(rep, openshell.CheckIDLandlock)
	// A change the user did not let setup write: a restart alone loads
	// nothing.
	once := "once it restarts on them"
	if unwritten {
		once = "once `" + CommandName + " setup` writes the change above and you restart the gateway"
	}
	// Without bind mounts no harness whose settings are mounted can start.
	noMounts := !microVM && copyOnly && !state.BindMounts.Enabled() && !changes.EnableBindMounts
	// Where no sandbox starts on a Mac: not with OpenShell 0.1.9 or later.
	vmWhere := ", where no sandbox starts on a Mac"
	if openshell.MicroVMStartsOnMac(rep.CLIVersion) {
		vmWhere = ""
	}
	switch {
	case onMicroVMs:
		a.note("every run works on a copy (the MicroVM driver mounts no host folders); `" + CommandName + " pull NAME --apply` brings the changes back")
	case switchTo == openshell.DriverDocker && !leftVM:
		a.warn("the gateway still runs the MicroVM driver" + vmWhere + "; it runs sandboxes on the docker driver " + once)
	case stuck:
		kernel := "the Linux VM Docker runs in"
		if a.GOOS == "linux" {
			kernel = "this kernel"
		}
		a.warn("the gateway still runs the docker driver, where no sandbox can start (" + kernel + " has no Landlock); " +
			"it runs sandboxes in MicroVMs " + once)
	case microVM:
		a.note("the gateway still runs the docker driver; it runs sandboxes in MicroVMs " + once)
	case noMounts:
		a.warn("without bind mounts no " + strings.Join(mountedSettingsHarnesses(harness.Names()), " or ") +
			" sandbox can start, a `--copy` run included: DefenseClaw mounts their per-run settings read-only. " +
			"Other harnesses run on a copy; `" + CommandName + " doctor --fix` enables bind mounts")
	case copyOnly:
		a.note("without project mounts every run works on a copy (`--copy`)")
	}

	// 4. Harnesses and credentials. --harness adds to sandbox.harnesses.
	specs, err := a.harnesses(o.Harnesses)
	if err != nil {
		return err
	}
	names := mergeHarnesses(a.Cfg.Sandbox.Harnesses, specs)
	a.printHarnesses(specs, names)

	// 5. The configuration.
	updates := map[string]any{
		config.SandboxKey + ".enabled": true, config.SandboxKey + ".harnesses": names, config.SandboxOpenShellKey + ".upstream_telemetry": !telemetryOff,
	}
	// A sandbox port another program holds (another account's gateway on
	// this account's api_port + 1) keeps the daemon from listening there,
	// and every run is then refused: setup offers a free port, which the
	// daemon moves its listener to when config.yaml changes (GAP-0701).
	moved, err := a.offerFreeSandboxPorts(rep, assume)
	if err != nil {
		return err
	}
	for key, port := range moved {
		updates[key] = port
	}
	// The daemon runs the CLI from the PATH it started with, which may not
	// have the folder this shell found it in (a Homebrew of your own).
	bin := cliBinaryToRecord(a.Cfg.Sandbox.OpenShell.Binary, rep.CLIPath)
	if bin != "" {
		updates[config.SandboxOpenShellKey+".binary"] = bin
	}
	mode := a.Cfg.Sandbox.Workdir.Mode
	switch {
	case microVM:
		// The driver clamps every run to a copy, and `policy explain`
		// names it: sandbox.workdir.mode is not the reason to record.
	case copyOnly && (mode == "" || mode == config.OpenShellWorkdirMount):
		updates[config.SandboxKey+".workdir.mode"] = config.OpenShellWorkdirCopy
	case (changes.EnableBindMounts || !copyOnly) && mode == config.OpenShellWorkdirCopy:
		a.note("sandbox.workdir.mode is copy in " + a.tildePath(a.ConfigPath) + ", so runs still work on a copy; " +
			"set it to mount (or remove it) to mount the folder live")
	}
	if err := a.patchConfig(updates); err != nil {
		return err
	}
	a.Cfg.Sandbox.Enabled, a.Cfg.Sandbox.Harnesses, a.Cfg.Sandbox.OpenShell.UpstreamTelemetry = true, names, !telemetryOff
	a.ok("sandbox.enabled is on in " + a.tildePath(a.ConfigPath))
	if port, ok := moved[ingressPortKey]; ok {
		a.Cfg.Sandbox.IngressPort = port
		a.ok(fmt.Sprintf("%s is %d in %s", a.fileKey(ingressPortKey), port, a.tildePath(a.ConfigPath)))
	}
	if port, ok := moved[egressPortKey]; ok {
		a.Cfg.Sandbox.OpenShell.EgressPort = port
		a.ok(fmt.Sprintf("%s is %d in %s", a.fileKey(egressPortKey), port, a.tildePath(a.ConfigPath)))
	}
	if bin != "" {
		a.Cfg.Sandbox.OpenShell.Binary = bin
		a.note("sandbox.openshell.binary is " + a.tildePath(bin) + ": the daemon runs the OpenShell CLI from there, as that folder may not be on the PATH it started with")
	}

	// 6. Wrappers, for the harness commands people type.
	var wrappable []*harness.Spec
	for _, s := range specs {
		if typed, ok := launchedCommands[s.Command]; ok {
			a.note(fmt.Sprintf("%s gets no shell wrapper: `%s` starts %s itself, which a wrapper cannot catch; start it with `%s run %s`",
				s.DisplayName, typed, s.Command, CommandName, HarnessArg(s)))
			continue
		}
		wrappable = append(wrappable, s)
	}
	if len(wrappable) > 0 {
		wrap := o.Wrappers
		if !wrap && !o.NoWrappers && !o.NonInteractive {
			var cmds []string
			for _, s := range wrappable {
				cmds = append(cmds, "`"+s.Command+"`")
			}
			wrap, err = a.ask("Make "+strings.Join(cmds, " and ")+" run sandboxed automatically? (shell wrapper; undo any time)", false, o.Yes)
			if err != nil {
				return err
			}
		}
		if wrap {
			for _, s := range wrappable {
				if err := a.enableWrapper(s, WrapperOptions{Harness: s.Name}, true); err != nil {
					a.warn("wrapper for " + s.Command + ": " + err.Error())
				}
			}
		} else if o.NonInteractive && !o.NoWrappers {
			skipped = append(skipped, "shell wrappers (not asked with --non-interactive; add one with `"+CommandName+" enable "+HarnessArg(wrappable[0])+"`)")
		}
	}
	// The closing command names a harness that can start: without bind
	// mounts one whose settings are not mounted, if any is set up.
	cmd := "claude"
	if len(specs) > 0 {
		cmd = HarnessArg(specs[0])
	}
	startable := !noMounts
	for _, s := range specs {
		if noMounts && !mountsSettings(s) {
			cmd, startable = HarnessArg(s), true
			break
		}
	}

	// 7. Images, then the ingress provider profile (imported once here:
	// every profile import briefly drops running sandboxes' connections).
	// A harness named with --harness gets its image; on a terminal, setup
	// asks before it downloads one for a harness it picked itself (the
	// defaults, sandbox.harnesses).
	if !o.SkipImages {
		for _, s := range specs {
			build := assume || len(o.Harnesses) > 0
			if !build {
				// A current image is only checked, not built: no need to ask.
				current, err := a.Images.Current(s, microVM)
				build = err == nil && current
			}
			if !build {
				build, err = a.ask(fmt.Sprintf("Build the %s image now? (the first build downloads about 3 GB; otherwise the first `%s run %s` builds it)",
					s.DisplayName, CommandName, HarnessArg(s)), true, false)
				if err != nil {
					return err
				}
			}
			if !build {
				skipped = append(skipped, fmt.Sprintf("the %s image (the first `%s run %s` builds it, or `%s image build %s`)",
					s.DisplayName, CommandName, HarnessArg(s), CommandName, HarnessArg(s)))
				continue
			}
			if err := a.buildImage(ctx, s, microVM, false, false); err != nil {
				return err
			}
		}
	} else {
		skipped = append(skipped, "harness images (--skip-images; the first run builds them, or `"+CommandName+" image build`)")
	}
	if onMicroVMs {
		a.note("the first run of each image uses about 12 GiB while preparing its MicroVM disk (about a minute; OpenShell keeps the prepared disk)")
	}
	a.importIngressProfile(ctx)
	// The vault is sealed before a sandbox can capture a secret into it.
	if err := a.setupSealVault(); err != nil {
		return err
	}

	// 8. The daemon picks the change up, the driver included.
	var driver openshell.ComputeDriver
	if onMicroVMs {
		driver = openshell.DriverVM
	}
	ready, noDockerGroup, down := a.waitDaemon(ctx, driver)
	// File sharing counts only for the mounts the gateway ends up with.
	mountsOn := state.BindMounts.Enabled() || changes.EnableBindMounts
	var unmet []openshell.Check
	for _, c := range dockerUnmet {
		if c.ID != openshell.CheckIDDockerFileSharing || mountsOn {
			unmet = append(unmet, c)
		}
	}
	for _, s := range skipped {
		a.note("skipped: " + s)
	}
	a.println()
	switch {
	case stuck && unwritten:
		a.warn("not ready for sandboxes yet: the gateway change was not written, so a restart alone leaves the gateway on the docker driver. Rerun `" +
			CommandName + " setup` and let it write the change, then restart the OpenShell gateway yourself, the way you started it; then `" +
			CommandName + " run " + cmd + "`")
		return errSetupNotReady()
	case stuck && unmanaged:
		a.warn("not ready for sandboxes yet: restart the OpenShell gateway yourself, the way you started it, so it runs the MicroVM driver; then `" +
			CommandName + " run " + cmd + "`")
		return errSetupNotReady()
	case stuck:
		a.warn("not ready for sandboxes yet: restart the OpenShell gateway on the MicroVM driver (`" + CommandName + " setup --restart-gateway`), then `" +
			CommandName + " run " + cmd + "`")
		return errSetupNotReady()
	case switchTo == openshell.DriverDocker && !leftVM && unwritten:
		a.warn("not ready for sandboxes yet: the gateway change was not written, so a restart alone leaves the gateway on the MicroVM driver" + vmWhere + ". Rerun `" +
			CommandName + " setup` and let it write the change, then restart the OpenShell gateway yourself, the way you started it; then `" +
			CommandName + " run " + cmd + "`")
		return errSetupNotReady()
	case switchTo == openshell.DriverDocker && !leftVM && unmanaged:
		// The restart is the user's, and it stops what runs on the gateway
		// (rel-1-0-10:GAP-1743).
		a.warn("not ready for sandboxes yet: restart the OpenShell gateway yourself, the way you started it, so it runs the docker driver (" +
			a.manualRestartStops(ctx, true, nil) + "); then `" + CommandName + " run " + cmd + "`")
		return errSetupNotReady()
	case switchTo == openshell.DriverDocker && !leftVM:
		a.warn("not ready for sandboxes yet: the gateway still runs the MicroVM driver" + vmWhere + "; restart it on the docker driver (`" +
			CommandName + " setup --restart-gateway`), then `" + CommandName + " run " + cmd + "`")
		return errSetupNotReady()
	case len(unmet) > 0:
		var needs []string
		for _, c := range unmet {
			need := c.Title
			if c.Fix != nil && c.Fix.Summary != "" {
				need += " (" + c.Fix.Summary + ")"
			}
			needs = append(needs, need)
		}
		a.warn("not ready for sandboxes yet: the docker driver needs " + strings.Join(needs, " and ") + "; then `" + CommandName + " run " + cmd + "`")
		return errSetupNotReady()
	case down:
		a.warn("not ready for sandboxes yet: the DefenseClaw daemon is not running; start it with `defenseclaw-gateway start`, then `" +
			CommandName + " run " + cmd + "`")
		return errSetupNotReady()
	case noDockerGroup:
		a.warn("not ready for sandboxes yet: the DefenseClaw daemon started before you joined the docker group, so it cannot reach Docker. " +
			"Restart it so it picks up the group: `defenseclaw-gateway restart`; then `" + CommandName + " run " + cmd + "`")
		return errSetupNotReady()
	case !ready:
		a.warn("not ready for sandboxes yet: the DefenseClaw daemon has not turned sandboxes on; run `" + CommandName +
			" doctor --fix`, then `" + CommandName + " run " + cmd + "`")
		return errSetupNotReady()
	case restartYourself:
		// No flush comes first, as with a restart of DefenseClaw's
		// (consentGatewayRestart): the sandboxes are the user's to stop.
		a.warn("restart the OpenShell gateway yourself, the way you started it, so it runs on the change above (DefenseClaw cannot restart it); " +
			a.manualRestartStops(ctx, rep.Driver == openshell.DriverVM, nil))
	}
	if !startable {
		a.warn("not ready for sandboxes yet: no " + strings.Join(mountedSettingsHarnesses(harness.Names()), " or ") +
			" sandbox can start without bind mounts; enable them with `" + CommandName + " doctor --fix`, then `cd <project> && " +
			CommandName + " run " + cmd + "`")
		return errSetupNotReady()
	}
	a.ok("Done →  cd <project> && " + CommandName + " run " + cmd)
	return nil
}

// errSetupNotReady ends a setup whose last line says it is not ready for
// sandboxes yet (and what to do) with status 1, as `sandbox doctor` ends
// one whose checks failed: it exited 0, so a script or the TUI's Setup form
// that ran it saw success (GAP-0165).
func errSetupNotReady() error {
	return &ExitError{Code: 1, Err: &Silent{Err: errors.New("sandbox setup is not ready for sandboxes yet")}}
}

// gatewayStops are the checks setup stops on, in this order, once
// OpenShell is installed: the gateway must be usable before setup goes on.
// A stopped gateway service comes right after the CLI (gatewayStop).
var gatewayStops = []string{openshell.CheckIDCLI, openshell.CheckIDRegistration, openshell.CheckIDMTLS, openshell.CheckIDGatewayVersion,
	openshell.CheckIDGatewayService}

// gatewayStop is the first check of gatewayStops that fails, nil when none
// does. A gateway service that is installed but stopped comes before the
// registration and the gateway: its gateway does not answer, and one that
// never started has not written the client certificates a registration
// takes. Before the in-place upgrade (beforeUpgrade), a Gateway check that
// fails only because its release runs no sandbox
// (DoctorReport.OpenShellUpgradeNeeded) is the upgrade's to fix.
func gatewayStop(rep *openshell.DoctorReport, beforeUpgrade bool) *openshell.Check {
	order := gatewayStops
	if svc := rep.Service; svc != nil && svc.Installed && !svc.Active {
		order = []string{openshell.CheckIDCLI, openshell.CheckIDGatewayService, openshell.CheckIDRegistration, openshell.CheckIDMTLS, openshell.CheckIDGatewayVersion}
	}
	for _, id := range order {
		if id == openshell.CheckIDGatewayVersion && beforeUpgrade && rep.OpenShellUpgradeNeeded() && rep.OpenShellUpgradeAvailable() {
			continue
		}
		if failed(rep, id) {
			return rep.Get(id)
		}
	}
	return nil
}

// settleGateway returns once no check in gatewayStops fails. The first
// that fails stops setup with its fix, unless the doctor applies that fix
// without restarting a gateway that runs (it starts a stopped gateway
// service, and registers a gateway that never was): setup offers it, as
// `doctor --fix` does, and checks again. It returns the doctor report of
// the machine as it is then.
func (a *App) settleGateway(ctx context.Context, rep *openshell.DoctorReport, assume, beforeUpgrade bool) (*openshell.DoctorReport, error) {
	tried := map[string]bool{}
	for {
		c := gatewayStop(rep, beforeUpgrade)
		if c == nil {
			return rep, nil
		}
		a.bad(c.Title + ": " + c.Detail)
		if f := c.Fix; f != nil && f.Apply != nil && !f.RestartsGateway && !tried[c.ID] {
			tried[c.ID] = true
			yes, err := a.ask(fmt.Sprintf("Fix %q now: %s?", c.Title, f.Summary), true, assume)
			if err != nil {
				return nil, err
			}
			if yes {
				a.note(fmt.Sprintf("fixing %q…", c.Title))
				if err := f.Apply(ctx); err != nil {
					a.bad(fmt.Sprintf("could not fix %q: %s", c.Title, err))
				} else {
					a.ok(fmt.Sprintf("fixed %q", c.Title))
				}
				rep = a.runDoctor(ctx)
				continue
			}
		}
		if c.Fix != nil {
			a.note("→ " + c.Fix.Line())
		}
		return nil, &Silent{Err: fmt.Errorf("the OpenShell gateway is not usable yet (%s); see `%s doctor`", c.Title, CommandName)}
	}
}

// installerHow says how NVIDIA's installer installs OpenShell here: on
// macOS a Homebrew formula, without sudo.
func (a *App) installerHow() string {
	if a.GOOS == "darwin" {
		return "Homebrew"
	}
	return "sudo"
}

// offerOpenShellUpgrade offers a supported OpenShell older than the
// release DefenseClaw installs, whose CLI check (cli) warns, the in-place
// upgrade (DoctorReport.OpenShellUpgradeAvailable). For a supported release
// the question's default is no, as the install's, so --yes and
// --non-interactive keep it; --install upgrades it. A legacy
// release (DoctorReport.OpenShellLegacy: older than openshell.SupportedMin,
// the hosts DefenseClaw 1.0.0 to 1.0.3 left on 0.1.1 to 0.1.4, the 0.1.5
// release, and a 0.1.6 prerelease) runs no sandbox, so the default is yes and --yes takes it;
// --non-interactive keeps it, and setup then stops on the Gateway check,
// with the upgrade as its fix. NVIDIA's installer
// restarts the gateway once it has installed the release, of every owner:
// on the docker driver that drops the connections of the running
// sandboxes, after Docker pulls the release's supervisor images; on the
// MicroVM driver it would stop them without a flush, so while one runs
// the upgrade is not offered, and openshell.PrepareUpgrade checks again
// before the script. A refused upgrade ran nothing: setup warns and goes
// on with the release installed (to that Gateway check). An OpenShell
// installed another way is
// its user's to upgrade: the check's fix says how. It returns the doctor
// report of the machine as it is then.

// openShellUpgradeOneWay is said with every OpenShell upgrade: a newer
// gateway migrates its database, an older one refuses to open it ("migration
// N was previously applied but is missing"), and OpenShell has no down
// migration. Rolling DefenseClaw back leaves OpenShell as it is
// (rel-1-0-10:GAP-1777).
const openShellUpgradeOneWay = "OpenShell upgrades are one-way: rolling DefenseClaw back keeps this OpenShell, " +
	"and an older OpenShell starts only after its gateway database (~/.local/state/openshell/gateway/openshell.db) is moved aside, " +
	"which drops the records of the sandboxes on it"

func (a *App) offerOpenShellUpgrade(ctx context.Context, o SetupOptions, rep *openshell.DoctorReport, cli openshell.Check) (*openshell.DoctorReport, error) {
	keep := func() (*openshell.DoctorReport, error) {
		a.note("OpenShell " + cli.Detail)
		if cli.Fix != nil {
			a.note("→ " + cli.Fix.Line())
		}
		return rep, nil
	}
	if !rep.OpenShellUpgradeAvailable() {
		return keep()
	}
	microVM := rep.Driver == openshell.DriverVM
	running, held, known := a.restartSandboxes(ctx, microVM)
	if len(held) > 0 {
		// The upgrade's own gate (openshell.PrepareUpgrade) refuses it
		// under them: it is not offered.
		a.warn("OpenShell " + rep.CLIVersion + " is kept: the upgrade to " + openshell.InstallerVersion + " restarts the gateway, and " + heldBack(held))
		a.note("→ then upgrade: `" + CommandName + " setup --install`")
		return rep, nil
	}
	// What the restart does to the sandboxes on the gateway, of every
	// owner.
	how := a.installerHow() + "; sha256 verified; "
	if !microVM {
		how += "checks the target release's runtime images with the configured image pull policy; "
	}
	stops := "it drops the connections of every sandbox on it"
	switch {
	case microVM && !known:
		stops = "it does not run while a MicroVM sandbox does, and the sandboxes on it could not be listed"
	case known && len(running) > 0:
		stops = "it drops the connections of the " + plural(int64(len(running)), "sandbox", "sandboxes") + " running on it (" + shortList(running) + ")"
	case known:
		stops = "no sandbox runs on it now"
	}
	upgrade := o.InstallOpenShell
	legacy := rep.OpenShellLegacy()
	if !upgrade && !o.NonInteractive {
		why := ""
		if legacy {
			why = "OpenShell " + rep.CLIVersion + " runs no DefenseClaw sandbox; "
		}
		var err error
		upgrade, err = a.ask("Upgrade OpenShell "+rep.CLIVersion+" to "+openshell.InstallerVersion+" in place with NVIDIA's installer? ("+
			why+how+"restarts the gateway: "+stops+"; "+openShellUpgradeOneWay+")", legacy, o.Yes)
		if err != nil {
			return nil, err
		}
	} else if upgrade {
		a.warn("upgrading OpenShell " + rep.CLIVersion + " to " + openshell.InstallerVersion + " restarts the gateway: " + stops + "; " + openShellUpgradeOneWay)
	}
	if !upgrade {
		return keep()
	}
	inst := a.Installer(func(*openshell.InstallPlan) (bool, error) {
		if o.InstallOpenShell || legacy && o.Yes {
			return true, nil
		}
		return a.ask("Run this plan?", false, false)
	})
	res, err := inst.Upgrade(ctx)
	switch {
	case errors.Is(err, openshell.ErrInstallDeclined):
		return keep()
	case errors.Is(err, openshell.ErrSandboxesRunning), errors.Is(err, openshell.ErrRuntimeImages):
		// Nothing ran (openshell.PrepareUpgrade): the release installed
		// goes on working.
		a.warn("OpenShell " + rep.CLIVersion + " is kept: " + strings.TrimPrefix(err.Error(), "openshell: "))
		return rep, nil
	case errors.Is(err, openshell.ErrSudo):
		// Nothing ran: the release installed goes on working.
		a.warn("OpenShell " + rep.CLIVersion + " is kept, the upgrade did not run: " + strings.TrimPrefix(err.Error(), "openshell: "))
		a.note("→ an administrator upgrades the machine's openshell package (`" + CommandName + " setup --install` from an account with sudo), then `" +
			CommandName + " doctor --fix` here restarts your gateway on it")
		return rep, nil
	case errors.Is(err, openshell.ErrHomebrewPrefix):
		a.warn("OpenShell " + rep.CLIVersion + " is kept, the upgrade did not run: " + strings.TrimPrefix(err.Error(), "openshell: "))
		a.note("→ " + homebrewPrefixHint(err))
		return rep, nil
	case errors.Is(err, openshell.ErrHomebrewInstall):
		a.bad("upgrade OpenShell: Homebrew could not install the nvidia/openshell formula")
		a.note("→ " + homebrewInstallHint(err))
		return nil, &Silent{Err: fmt.Errorf("upgrade OpenShell: %w", err)}
	case err != nil:
		return nil, fmt.Errorf("upgrade OpenShell: %w", err)
	case res.Installed:
		a.ok("OpenShell upgraded to " + res.CLIVersion.String() + ", gateway running")
	default:
		a.ok("OpenShell " + res.CLIVersion.String() + " is already installed")
	}
	rep = a.runDoctor(ctx)
	if c := rep.Get(openshell.CheckIDGatewayVersion); c != nil && c.Status == openshell.StatusWarn {
		// The gateway did not come back on the new release.
		a.warn(c.Title + ": " + c.Detail)
		if c.Fix != nil {
			a.note("→ " + c.Fix.Line())
		}
	}
	return rep, nil
}

// daemonPathDirs are the folders a daemon is taken to find the OpenShell
// CLI in by its bare name, as NVIDIA's installer and the packages place it.
var daemonPathDirs = []string{"/usr/bin", "/usr/local/bin", "/opt/homebrew/bin"}

// cliBinaryToRecord is the full path to record as sandbox.openshell.binary: the
// CLI the doctor found by its bare name, when sandbox.openshell.binary is still the
// default and the CLI lies outside daemonPathDirs. The daemon keeps the
// PATH of its start, and a shell that put a per-user Homebrew on PATH
// afterwards found a CLI the daemon could not run ("openshell: executable
// file not found in $PATH" at the first sandbox). "" when nothing needs
// recording.
func cliBinaryToRecord(configured, found string) string {
	if (configured != "" && configured != openshell.DefaultBinary) || !filepath.IsAbs(found) || slices.Contains(daemonPathDirs, filepath.Dir(found)) {
		return ""
	}
	return found
}

// The config keys of the sandbox listener ports.
const (
	ingressPortKey = config.SandboxKey + ".ingress_port"
	egressPortKey  = config.SandboxOpenShellKey + ".egress_port"
)

// sandboxPortProbe opens a listener to find a free port (net.Listen; tests
// replace it).
var sandboxPortProbe = net.Listen

// offerFreeSandboxPorts offers, for each sandbox listener port the doctor
// found held by another process (not this daemon), the next free port above
// it, and returns the config keys the user took (GAP-0701). A port nobody
// holds, or one the daemon serves, is left as it is; with no free port in
// reach it says how to choose one.
func (a *App) offerFreeSandboxPorts(rep *openshell.DoctorReport, assume bool) (map[string]int, error) {
	moved := map[string]int{}
	if a.Cfg == nil || rep == nil {
		return moved, nil
	}
	ingress, egress := a.Cfg.OpenShellIngressPort(), a.Cfg.OpenShellEgressPort()
	taken := map[int]bool{a.Cfg.Gateway.APIPort: true, ingress: true, egress: true, config.DefaultEnterpriseOpenShellGatewayPort: true}
	for _, p := range []struct {
		name, key string
		port      int
	}{{"ingress", ingressPortKey, ingress}, {"egress", egressPortKey, egress}} {
		c := rep.Get(openshell.CheckIDPortPrefix + p.name)
		if c == nil || c.Status != openshell.StatusFail || !strings.Contains(c.Detail, "in use by another process") {
			continue
		}
		free := freeSandboxPort(p.port, taken)
		if free == 0 {
			a.warn(fmt.Sprintf("the sandbox %s port 127.0.0.1:%d is in use by another process and no free port was found near it; set %s to a free port, then rerun setup",
				p.name, p.port, a.fileKey(p.key)))
			continue
		}
		yes, err := a.ask(fmt.Sprintf("Move the sandbox %s port to %d? 127.0.0.1:%d is in use by another process, so the daemon cannot listen there "+
			"and every sandbox run is refused (sets %s in %s)", p.name, free, p.port, a.fileKey(p.key), a.tildePath(a.ConfigPath)), true, assume)
		if err != nil {
			return nil, err
		}
		if !yes {
			continue
		}
		taken[free] = true
		moved[p.key] = free
	}
	return moved, nil
}

// freeSandboxPort is the first port above from, within 200, that no one
// listens on 127.0.0.1 and that taken does not hold; 0 when none is.
func freeSandboxPort(from int, taken map[int]bool) int {
	for port := from + 1; port <= from+200 && port <= 65535; port++ {
		if taken[port] {
			continue
		}
		ln, err := sandboxPortProbe("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		if err != nil {
			continue
		}
		_ = ln.Close()
		return port
	}
	return 0
}

// homebrewNotWritable reports a Homebrew prefix that belongs to another
// account as the error setup returns, already printed with the way on; nil
// for any other error.
func (a *App) homebrewNotWritable(err error) error {
	var hw *openshell.HomebrewNotWritableError
	if !errors.As(err, &hw) {
		return nil
	}
	a.bad("install OpenShell: " + a.tildeText(hw.Problem()))
	a.note("→ " + a.tildeText(hw.Fix()))
	return &Silent{Err: fmt.Errorf("install OpenShell: %w", err)}
}

// homebrewInstallHint says what to update when Homebrew did not install
// the nvidia/openshell formula. With current Command Line Tools selected,
// what it refuses is an older /Applications/Xcode.app, which it checks
// even so ("Your Xcode (26.2) at /Applications/Xcode.app is too outdated.
// Please update to Xcode 27.0 (or delete it)."): updating the Command Line
// Tools would not help.
func homebrewInstallHint(err error) string {
	again := "run `" + CommandName + " setup` again (see " + setupTroubleshootingURL + ")"
	var hb *openshell.HomebrewInstallError
	if !errors.As(err, &hb) || !hb.Tools.OutdatedXcodeApp() {
		return "Homebrew says why above; most often Xcode or the Command Line Tools are older than it wants. Update them as it says, then " + again
	}
	t := hb.Tools
	return fmt.Sprintf("Homebrew says why above. The Command Line Tools %s, which xcode-select selects, are current for macOS %s, "+
		"but Homebrew checks Xcode %s at %s even so: update that Xcode (from the App Store) or delete it, as Homebrew says; "+
		"updating the Command Line Tools does not help. Then %s", openshell.ShortVersion(t.CLT), t.MacOS, t.Xcode, t.XcodeApp, again)
}

// homebrewPrefixHint is the way on when this account cannot write to the
// Homebrew prefix (openshell.HomebrewPrefixError).
func homebrewPrefixHint(err error) string {
	owner := "the account that owns it"
	var pe *openshell.HomebrewPrefixError
	if errors.As(err, &pe) && pe.Owner != "" {
		owner = pe.Owner
	}
	return "Homebrew installs formulas only as the account that owns its prefix (" + owner + "): install OpenShell from that account (`" +
		CommandName + " setup --install` there), or have it give this account the prefix, then run `" + CommandName + " setup` here"
}

// consentGatewayRestart decides whether setup restarts the OpenShell
// gateway to apply its configuration. The gateway is shared: a restart
// drops the connections of every sandbox on it, of every owner and data
// dir. With none running it restarts; otherwise the user is asked (no by
// default), and --yes, --non-interactive or no terminal restart only with
// --restart-gateway. A gateway whose sandboxes cannot be listed counts as
// running some. Where the gateway's driver stops a MicroVM with no flush,
// a sandbox that OpenShell does not report stopped refuses the restart
// (openshell.CheckSandboxesStopped, which Apply and Restart run again
// right before they restart): setup does not restart, and says how to
// stop each. microVM is a restart on the MicroVM driver; switching one
// onto it, after which no sandbox made on the docker driver can start, so
// any sandbox on the gateway, running or not, is asked about.
// retryAfterStop names the command to retry after a gateway restart that
// OpenShell's own account of a sandbox refused (openshell.ErrUnflushed,
// which names the stop of each one): setup, run again the same way.
func retryAfterStop(err error) error {
	if errors.Is(err, openshell.ErrUnflushed) {
		return fmt.Errorf("%w; after stopping it, rerun `%s setup` with the same flags", err, CommandName)
	}
	return err
}

func (a *App) consentGatewayRestart(ctx context.Context, o SetupOptions, assume, microVM bool, switchTo openshell.ComputeDriver) (bool, error) {
	if o.RestartGateway {
		return true, nil
	}
	switching := switchTo != ""
	to, from := "MicroVM", "docker"
	if switchTo == openshell.DriverDocker {
		to, from = "docker", "MicroVM"
	}
	var sandboxes, held []string
	var known bool
	if switching {
		sandboxes, known = a.gatewaySandboxes(ctx)
	} else {
		sandboxes, held, known = a.restartSandboxes(ctx, microVM)
	}
	if len(held) > 0 {
		a.warn("applying this restarts the OpenShell gateway, and " + heldBack(held))
		return false, nil
	}
	if known && len(sandboxes) == 0 {
		return true, nil
	}
	what := "the sandboxes on it could not be listed, so some may be running"
	switch {
	case known && len(sandboxes) == 0:
		what = "no sandbox runs on it"
	case known:
		what = plural(int64(len(sandboxes)), "sandbox runs", "sandboxes run") + " on it (" + shortList(sandboxes) + ")"
	}
	switch {
	case switching && known:
		a.warn("applying this restarts the OpenShell gateway on the " + to + " driver: the " + plural(int64(len(sandboxes)), "sandbox", "sandboxes") +
			" on it (" + shortList(sandboxes) + ") were made on the " + from + " driver, stop if running, and cannot start again: OpenShell drops them a few minutes after the switch, " +
			"with any copy-mode work in them that was not brought back (`" + CommandName + " pull NAME --apply`, or --branch or --patch-out FILE), so bring it back and confirm the project, branch or patch file contains it before switching")
	case switching:
		a.warn("applying this restarts the OpenShell gateway on the " + to + " driver, and " + what + "; sandboxes made on the " + from + " driver cannot start again after it, and OpenShell drops them a few minutes later with any work not brought back")
	case microVM:
		a.warn("applying this restarts the OpenShell gateway, which DefenseClaw does only once OpenShell reports every MicroVM sandbox on it stopped, and " + what)
	default:
		a.warn("applying this restarts the OpenShell gateway, which drops the connections of every sandbox on it, and " + what)
	}
	return a.ask("Restart the OpenShell gateway now?", false, assume)
}

// restartStops says what a restart of a MicroVM gateway does to the
// sandboxes on it, of every owner, for a doctor fix that restarts it, as
// the restart's own gate (openshell.CheckSandboxesStopped) judges them:
// held, the sandboxes OpenShell does not report stopped, each with how to
// stop it, under which the restart is refused (heldBack); stops, what the
// restart does otherwise, "" when it disrupts nothing.
func (a *App) restartStops(ctx context.Context) (stops, held string) {
	running, lines, known := a.restartSandboxes(ctx, true)
	switch {
	case len(lines) > 0:
		return "", heldBack(lines)
	case !known:
		return "this restarts the OpenShell gateway, which DefenseClaw does only once OpenShell reports every MicroVM sandbox on it stopped, " +
			"and the sandboxes on it could not be listed", ""
	case len(running) > 0:
		return "this restarts the OpenShell gateway, which drops the connections of the " + plural(int64(len(running)), "sandbox", "sandboxes") +
			" running on it (" + shortList(running) + ")", ""
	}
	return "", ""
}

// manualRestartStops ends a line that leaves the restart of the OpenShell
// gateway to its user, for a gateway no gateway service runs: the restart
// stops every sandbox on it, of every owner, and on the MicroVM driver
// (microVM) a sandbox stopped without a flush loses what it wrote since
// its last sync. So each that OpenShell does not report stopped is named
// with how to stop it first (openshell.StopWayOn), but those in gone (ones
// the caller removes before then).
func (a *App) manualRestartStops(ctx context.Context, microVM bool, gone []string) string {
	running, held, known := a.restartSandboxes(ctx, microVM)
	unlisted := func(name string) bool { return slices.Contains(gone, name) }
	running = slices.DeleteFunc(running, unlisted)
	held = slices.DeleteFunc(held, func(line string) bool {
		return slices.ContainsFunc(gone, func(name string) bool { return strings.HasPrefix(line, name+" (") })
	})
	names := ""
	if known && len(running) > 0 {
		names = " (" + shortList(running) + ")"
	}
	stop := "`" + CommandName + " stop NAME` for DefenseClaw sandboxes or, for raw OpenShell sandboxes, save work outside the guest first on a gateway older than 0.1.5 because raw stop may not flush it, then `openshell sandbox stop NAME`"
	switch {
	case !microVM && names != "":
		return "restarting it stops every sandbox on it, and " + plural(int64(len(running)), "sandbox runs", "sandboxes run") + " on it now" + names
	case !microVM:
		return "restarting it stops every sandbox on it"
	case len(held) > 0:
		return "restarting it stops every MicroVM on it with no flush, so first stop each sandbox that OpenShell does not report stopped, " +
			"or what it wrote since its last sync is lost: " + strings.Join(held, "; ")
	case known:
		return "restarting it stops every sandbox on it (none runs now): save or sync a MicroVM guest's work first, then stop it before the restart (" + stop +
			"; DefenseClaw's stop requests a disk sync; raw OpenShell stop on a gateway running 0.1.5 or later requests a guest flush before a planned stop); if a flush fails, changes after the last successful disk sync may be lost"
	}
	return "restarting it stops every sandbox on it: save or sync each MicroVM guest's work first, then stop the sandboxes running on it with " + stop +
		"; DefenseClaw's stop requests a disk sync; raw OpenShell stop on a gateway running 0.1.5 or later requests a guest flush before a planned stop; if a flush fails, changes after the last successful disk sync may be lost"
}

// shortList names at most five of names.
func shortList(names []string) string {
	shown := names
	if len(shown) > 5 {
		shown = append(slices.Clip(shown[:5]), fmt.Sprintf("%d more", len(names)-5))
	}
	return strings.Join(shown, ", ")
}

// runningSandboxes names the sandboxes on the OpenShell gateway that a
// restart would stop with work in them, of every owner (restartSandboxes'
// running). known is false when the gateway could not list them.
func (a *App) runningSandboxes(ctx context.Context) (names []string, known bool) {
	names, _, known = a.restartSandboxes(ctx, false)
	return names, known
}

// restartSandboxes names the sandboxes on the OpenShell gateway, of every
// owner, that a restart of it disrupts, as the restart's own gate judges
// them (openshell.HoldsGateway, on the compute driver the gateway names; a
// MicroVM one when it names none): running, by name, and, where that
// driver's stop does not flush, held, each of them as "NAME (phase): how
// to stop it" (openshell.StopWayOn), under which a restart or upgrade
// DefenseClaw makes is refused. microVM judges them as on the MicroVM
// driver whatever the gateway names (the driver the configuration selects,
// which the restart brings up). known is false when the gateway could not
// list them.
func (a *App) restartSandboxes(ctx context.Context, microVM bool) (running, held []string, known bool) {
	c, _, err := a.OpenShell(ctx)
	if err != nil {
		return nil, nil, false
	}
	defer c.Close()
	list, err := c.ListSandboxes(ctx, nil)
	if err != nil {
		return nil, nil, false
	}
	stopFlushes := false
	if info, err := c.GatewayInfo(ctx); err == nil && !microVM {
		if d, err := openshell.GatewayDriver(info); err == nil {
			stopFlushes = d.StopFlushes
		}
	}
	var release string
	checkedRelease := false
	for _, sb := range list {
		said := openshell.FailureReason(sb)
		if !openshell.HoldsGateway(sb.Status.Phase, said, stopFlushes) {
			continue
		}
		running = append(running, sb.Name)
		if stopFlushes {
			continue
		}
		if !checkedRelease {
			h, err := c.Health(ctx)
			if err == nil && h != nil {
				release = h.RawVersion
			}
			checkedRelease = true
		}
		phase := strings.ToLower(string(sb.Status.Phase))
		if phase == "" {
			phase = "unknown"
		}
		held = append(held, sb.Name+" ("+phase+"): "+openshell.StopWayOn(sb.Name, sb.Status.Phase, said, release))
	}
	sort.Strings(running)
	sort.Strings(held)
	return running, held, true
}

// heldBack says that a restart or upgrade DefenseClaw makes of the
// gateway is refused under the sandboxes held (restartSandboxes), "" for
// none.
func heldBack(held []string) string {
	if len(held) == 0 {
		return ""
	}
	return "DefenseClaw makes it only once OpenShell reports every MicroVM sandbox on the gateway stopped, which it does not for these: " +
		strings.Join(held, "; ") + "; then try again"
}

// gatewaySandboxes names every sandbox on the OpenShell gateway, of every
// owner. known is false when the gateway could not list them.
func (a *App) gatewaySandboxes(ctx context.Context) (names []string, known bool) {
	c, _, err := a.OpenShell(ctx)
	if err != nil {
		return nil, false
	}
	defer c.Close()
	list, err := c.ListSandboxes(ctx, nil)
	if err != nil {
		return nil, false
	}
	for _, sb := range list {
		if sb != nil {
			names = append(names, sb.Name)
		}
	}
	sort.Strings(names)
	return names, true
}

// listDockerSandboxes says, before the question that switches the gateway
// to MicroVMs, which of DefenseClaw's sandboxes the switch strands: they
// were made on the docker driver, and `pull` starts a sandbox, so their
// work comes back only before the switch. On a Docker VM without Landlock
// they never ran.
func (a *App) listDockerSandboxes(ctx context.Context, rep *openshell.DoctorReport) {
	api, err := a.api()
	if err != nil {
		return
	}
	list, err := api.List(ctx)
	if err != nil || len(list) == 0 {
		return
	}
	names := make([]string, 0, len(list))
	for _, sb := range list {
		names = append(names, sb.Name)
	}
	sort.Strings(names)
	if failed(rep, openshell.CheckIDLandlock) {
		a.warn(plural(int64(len(names)), "sandbox was", "sandboxes were") + " made on the docker driver and never ran here (" + shortList(names) +
			"); after the switch they can only be deleted (`" + CommandName + " delete NAME`)")
		return
	}
	a.warn(plural(int64(len(names)), "sandbox runs", "sandboxes run") + " on the docker driver (" + shortList(names) + "): bring back any copy-mode work now (`" +
		CommandName + " pull NAME --apply`, or --branch or --patch-out FILE), then confirm the project, branch or patch file contains the work before switching; afterward it is reachable only by switching back")
}

// microVMChanges are the gateway changes that run sandboxes in MicroVMs:
// the vm driver, this user as every sandbox's (whom the images are built
// for), and the recommended resources where the configuration leaves them
// unset.
func microVMChanges(rep *openshell.DoctorReport, state *openshell.GatewayConfigState, uid int) openshell.GatewayChanges {
	ch := openshell.GatewayChanges{ComputeDriver: openshell.DriverVM}
	id := openshell.VMIdentity{UID: int64(uid), GID: int64(os.Getegid())}
	want := openshell.RecommendedVMResources(0)
	if m := rep.MicroVM; m != nil {
		id, want = m.Identity, m.Recommended
	}
	ch.VMIdentity = &id
	if res := state.VM.Unset(want); res != (openshell.VMResources{}) {
		ch.VMResources = &res
	}
	if rep.MicroVM != nil && rep.MicroVM.UMaskTooStrict {
		// Linux: the guests' root disks are built with the gateway's umask.
		ch.ServiceUMask = openshell.ServiceUMask
	}
	return ch
}

// prepareMicroVMs installs, with consent, what the MicroVM driver needs
// on this Mac: e2fsprogs, and a driver signed for Apple's Hypervisor. It
// follows the OpenShell install's consent: --install or --yes
// consent, --non-interactive alone installs nothing, and a no stops setup
// with the command to run. It returns the doctor report of the machine as
// it is then.
func (a *App) prepareMicroVMs(ctx context.Context, o SetupOptions, rep *openshell.DoctorReport) (*openshell.DoctorReport, error) {
	m := rep.MicroVM
	if m == nil {
		return rep, nil
	}
	if a.GOOS == "linux" {
		return rep, a.prepareLinuxMicroVMs(m)
	}
	consent := func(question string) (bool, error) {
		if o.InstallOpenShell || o.Yes {
			return true, nil
		}
		if o.NonInteractive {
			return false, nil
		}
		return a.ask(question, false, false)
	}
	stop := func(what, command string) error {
		a.bad("MicroVM driver: " + what)
		a.note("→ run `" + command + "`, then `" + CommandName + " setup` again")
		return &Silent{Err: fmt.Errorf("the OpenShell MicroVM driver needs %s", what)}
	}
	changed := false
	if m.E2fsprogs == "" && m.OwnBrewPrefix != "" {
		// An e2fsprogs installed in a per-user Homebrew is never found by
		// the driver, which would then take many minutes to build it from
		// source for nothing.
		a.bad("MicroVM driver: " + a.tildeText(openshell.E2fsprogsOwnPrefixFix(m.OwnBrewPrefix)))
		a.note("→ then run `" + CommandName + " setup` again")
		return nil, &Silent{Err: errors.New("the OpenShell MicroVM driver needs e2fsprogs where it looks for it")}
	}
	if m.E2fsprogs == "" {
		yes, err := consent("Install e2fsprogs with Homebrew? The MicroVM driver formats its disks with it (" + openshell.InstallE2fsprogsCommand + ")")
		if err != nil {
			return nil, err
		}
		if !yes {
			return nil, stop("e2fsprogs, which it formats its disks with", openshell.InstallE2fsprogsCommand)
		}
		a.note("Installing e2fsprogs with Homebrew…")
		if err := a.Installer(nil).InstallE2fsprogs(ctx); err != nil {
			if serr := a.homebrewNotWritable(err); serr != nil {
				return nil, serr
			}
			return nil, fmt.Errorf("install e2fsprogs: %w", err)
		}
		a.ok("e2fsprogs installed")
		changed = true
	}
	if m.DriverBinary != "" && !m.HypervisorSigned && m.SignatureUnknown == "" && !m.DriverFromFormula {
		// The formula's post-install step signs only the formula's driver.
		a.bad("MicroVM driver: " + m.DriverBinary + " is not signed for Apple's Hypervisor")
		a.note("→ " + openshell.VMDriverSigningFix(m.DriverBinary) + ", then run `" + CommandName + " setup` again")
		return nil, &Silent{Err: fmt.Errorf("the OpenShell MicroVM driver needs %s signed for Apple's Hypervisor", m.DriverBinary)}
	}
	if m.DriverBinary != "" && !m.HypervisorSigned && m.SignatureUnknown == "" {
		yes, err := consent("Re-run the OpenShell formula's post-install step so its MicroVM driver is signed for Apple's Hypervisor? (" + openshell.ResignVMDriverCommand + ")")
		if err != nil {
			return nil, err
		}
		if !yes {
			return nil, stop(m.DriverBinary+" signed for Apple's Hypervisor", openshell.ResignVMDriverCommand)
		}
		if err := a.Installer(nil).ResignVMDriver(ctx); err != nil {
			return nil, fmt.Errorf("sign the MicroVM driver: %w", err)
		}
		a.ok("MicroVM driver signed for Apple's Hypervisor")
		changed = true
	}
	if changed {
		rep = a.runDoctor(ctx)
	}
	if rep.MicroVM != nil {
		if problems := rep.MicroVM.Problems(); len(problems) > 0 {
			a.bad("MicroVM driver: " + strings.Join(problems, "; "))
			if c := rep.Get(openshell.CheckIDVMDriver); c != nil && c.Fix != nil {
				a.note("→ " + c.Fix.Line())
			}
			return nil, &Silent{Err: errors.New("this machine cannot run MicroVM sandboxes yet (MicroVM driver)")}
		}
	}
	return rep, nil
}

// prepareLinuxMicroVMs stops setup, with the way on, where this Linux host
// cannot start a MicroVM. Nothing is installed for it: KVM access and
// e2fsprogs need an administrator, and the driver is a download of
// OpenShell's release that its user verifies. A cache the driver built
// under a gateway umask stricter than 0022 is warned about, with how to
// remove it; the umask itself is part of the gateway change setup plans.
func (a *App) prepareLinuxMicroVMs(m *openshell.MicroVMHost) error {
	if problems := m.Problems(); len(problems) > 0 {
		a.bad("MicroVM driver: " + strings.Join(problems, "; "))
		for _, fix := range m.Fixes(a.GOARCH) {
			a.note("→ " + fix.Line())
		}
		a.note("→ then run `" + CommandName + " setup` again")
		return &Silent{Err: errors.New("this machine cannot run MicroVM sandboxes yet (MicroVM driver)")}
	}
	if fix := m.StaleCacheFix(); fix != nil {
		a.warn("MicroVM driver: its cache under " + m.StateDir + " was built while the gateway ran with a umask stricter than " + openshell.ServiceUMask +
			", so no MicroVM prepared from it starts")
		a.note("→ " + fix.Line())
	}
	return nil
}

// machineFailure prints the first machine check that keeps sandboxes
// from running, with the way on, and returns it already printed.
// landlockLater leaves out the Landlock check, which the question that
// switches a Mac to MicroVMs decides.
func (a *App) machineFailure(rep *openshell.DoctorReport, landlockLater bool) error {
	for _, id := range []string{openshell.CheckIDPlatform, openshell.CheckIDUser, openshell.CheckIDGatewayService, openshell.CheckIDLandlock, openshell.CheckIDDocker} {
		if id == openshell.CheckIDLandlock && landlockLater {
			continue
		}
		if id == openshell.CheckIDGatewayService && !rep.GatewayPortElsewhere {
			// Only another account's gateway on the port stops setup
			// here, before the machine checks it decides: this account
			// cannot set up a gateway of its own (GAP-0296).
			continue
		}
		if c := rep.Get(id); c != nil && c.Status == openshell.StatusFail {
			a.bad(c.Title + ": " + c.Detail)
			if c.Fix != nil {
				a.note("→ " + c.Fix.Line())
			}
			return &Silent{Err: fmt.Errorf("this machine cannot run sandboxes yet (%s)", c.Title)}
		}
	}
	return nil
}

// askMounts asks whether sandboxes mount the project folder (bind mounts
// on the local gateway); assume answers yes without asking.
func (a *App) askMounts(assume bool) (bool, error) {
	return a.ask("Allow sandboxes to mount the project folder you launch from? (enables bind mounts on your local OpenShell gateway; "+
		"DefenseClaw mounts only the launch folder and the read-only settings "+strings.Join(mountedSettingsHarnesses(harness.Names()), " and ")+
		" sandboxes need)", true, assume)
}

// unmetDockerSettings are the Docker Desktop settings a Mac's docker
// driver needs that the report finds off: host networking, and file
// sharing unless setup mounts nothing (noMounts). A setting the doctor
// could not read (a warning) does not count.
func unmetDockerSettings(rep *openshell.DoctorReport, noMounts bool) []openshell.Check {
	var out []openshell.Check
	for _, id := range []string{openshell.CheckIDDockerHostNetwork, openshell.CheckIDDockerFileSharing} {
		if id == openshell.CheckIDDockerFileSharing && noMounts {
			continue
		}
		if c := rep.Get(id); c != nil && c.Status == openshell.StatusFail {
			out = append(out, *c)
		}
	}
	return out
}

func failed(rep *openshell.DoctorReport, id string) bool {
	c := rep.Get(id)
	return c != nil && c.Status == openshell.StatusFail
}

// machineLine is "✓ linux/arm64  ✓ Landlock …  ✓ Docker 29.4  ✗ OpenShell not installed".
func (a *App) machineLine(rep *openshell.DoctorReport) string {
	// On a Mac without OpenShell the MicroVM driver is missing for the same
	// reason, and the formula the install brings it with: one mark, not
	// "✗ MicroVM driver  ✗ OpenShell not installed".
	cli, driver := rep.Get(openshell.CheckIDCLI), rep.Get(openshell.CheckIDVMDriver)
	withoutDriver := a.GOOS == "darwin" && cli != nil && cli.Status == openshell.StatusFail && rep.CLIVersion == "" && driver != nil && driver.Status == openshell.StatusFail &&
		rep.MicroVM != nil && rep.MicroVM.DriverBinary == "" && !rep.MicroVM.DriverRunning
	var parts []string
	for _, id := range []string{openshell.CheckIDPlatform, openshell.CheckIDLandlock, openshell.CheckIDDocker, openshell.CheckIDVMDriver, openshell.CheckIDCLI} {
		c := rep.Get(id)
		if c == nil || c.Status == openshell.StatusSkip || (id == openshell.CheckIDVMDriver && withoutDriver) {
			continue
		}
		label, mark := c.Title, a.mark(c.Status != openshell.StatusFail)
		switch id {
		case openshell.CheckIDLandlock:
			switch {
			case rep.Driver == openshell.DriverVM:
				label = "Landlock (MicroVM)"
			case c.Status == openshell.StatusWarn:
				// Off Linux it may not have run (no image to check in yet).
				label, mark = "Landlock not checked", a.style("⚠", ansiYellow)
			}
		case openshell.CheckIDPlatform:
			label = strings.SplitN(c.Detail, ":", 2)[0]
		case openshell.CheckIDDocker:
			if rep.DockerVersion != "" {
				label = "Docker " + rep.DockerVersion
			}
		case openshell.CheckIDCLI:
			switch {
			case a.GOOS == "darwin" && rep.OpenShellOutsideFormula():
				// Its gateway is the user's to start and restart, as the
				// TUI's machine check marks it (RT-A-1): setup says so, or
				// stops where it would have to start it.
				label, mark = "OpenShell", a.style("⚠", ansiYellow)
				if rep.CLIVersion != "" {
					label += " " + rep.CLIVersion
				}
				label += " is not from Homebrew's nvidia/openshell formula"
			case a.GOOS == "linux" && rep.OpenShellOutsideUnit():
				label, mark = "OpenShell", a.style("⚠", ansiYellow)
				if rep.CLIVersion != "" {
					label += " " + rep.CLIVersion
				}
				label += " has no " + openshell.GatewayService + " user service"
			case withoutDriver:
				label = "OpenShell and its MicroVM driver not installed"
			case c.Status == openshell.StatusFail:
				label = "OpenShell not installed"
				if rep.CLIVersion != "" {
					label = "OpenShell " + rep.CLIVersion + " unsupported"
				}
			case c.Status == openshell.StatusWarn && rep.CLIVersion != "":
				// Older than the release setup installs (offered next).
				label, mark = "OpenShell "+rep.CLIVersion+" ("+openshell.InstallerVersion+" available)", a.style("⚠", ansiYellow)
			case rep.CLIVersion != "":
				label = "OpenShell " + rep.CLIVersion
			}
		}
		parts = append(parts, mark+" "+label)
	}
	return strings.Join(parts, "  ")
}

// restartImpact completes "restarts the OpenShell gateway" with what the
// restart disrupts now: the sandboxes running on the shared gateway, of
// every owner.
func (a *App) restartImpact(ctx context.Context) string {
	running, known := a.runningSandboxes(ctx)
	switch {
	case !known:
		return ", which drops the connections of any sandbox running on it"
	case len(running) == 0:
		return "; no sandbox runs on it now"
	}
	return ", which drops the connections of the " + plural(int64(len(running)), "sandbox", "sandboxes") + " running on it"
}

// launchedCommands are harness commands people do not type: another
// command they do type starts them (Kiro's kiro-cli starts kiro-cli-chat,
// the agent the launcher runs). A shell wrapper of such a command never
// runs, and the harness is named by its connector name instead.
var launchedCommands = map[string]string{"kiro-cli-chat": "kiro-cli"}

// namelessCommands are harness commands that do not say which harness they
// run: the harness is named by its connector name, as `image build`,
// `image list` and sandbox.harnesses name it (Antigravity's agy).
var namelessCommands = map[string]bool{"agy": true}

// HarnessArg is how a user names spec on the command line (`sandbox run`,
// --harness, `image build`): the command they type for it (claude, codex),
// or its connector name when that command is one they never type (kiro) or
// does not name the harness (antigravity, whose agy is accepted too).
func HarnessArg(spec *harness.Spec) string {
	if _, ok := launchedCommands[spec.Command]; ok || namelessCommands[spec.Command] {
		return spec.Name
	}
	return spec.Command
}

// HarnessArgs are the names HarnessArg gives every supported harness, for a
// message that names them all (substrate run with no agent, GAP-0722).
func HarnessArgs() []string {
	var out []string
	for _, n := range harness.Names() {
		if spec, ok := harness.Get(n); ok {
			out = append(out, HarnessArg(spec))
		}
	}
	return out
}

// mergeHarnesses is sandbox.harnesses with specs added: setting up one
// more harness keeps those set up before. Entries that name a known
// harness are recorded by its connector name.
func mergeHarnesses(configured []string, specs []*harness.Spec) []string {
	var out []string
	add := func(n string) {
		if n != "" && !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	for _, n := range configured {
		if spec, err := ResolveHarness(n); err == nil {
			n = spec.Name
		}
		add(strings.TrimSpace(n))
	}
	for _, s := range specs {
		add(s.Name)
	}
	return out
}

// printHarnesses shows the harnesses this setup sets up, one line each
// with the model credential a run would share (or how to get one), then
// the ones set up before and the others --harness adds.
func (a *App) printHarnesses(specs []*harness.Spec, configured []string) {
	a.line("Harnesses (add another with `" + CommandName + " setup --harness NAME`):")
	width := 0
	for _, s := range specs {
		width = max(width, len(s.DisplayName)+len(HarnessArg(s))+3)
	}
	for _, s := range specs {
		a.line(fmt.Sprintf("  %-*s  %s", width, s.DisplayName+" ("+HarnessArg(s)+")", a.credentialText(s)))
	}
	var earlier, others []string
	for _, h := range harness.Names() {
		spec, _ := harness.Get(h)
		name := HarnessArg(spec)
		if spec.Verification().Status == harness.Unverified {
			name += " (not verified yet)"
		}
		switch {
		case slices.ContainsFunc(specs, func(s *harness.Spec) bool { return s.Name == h }):
		case slices.Contains(configured, h):
			earlier = append(earlier, name)
		default:
			others = append(others, name)
		}
	}
	sort.Strings(earlier)
	sort.Strings(others)
	if len(earlier) > 0 {
		a.line("Set up before: " + strings.Join(earlier, ", "))
	}
	if len(others) > 0 {
		a.line("Other harnesses: " + strings.Join(others, ", "))
	}
}

// credentialText is the model credential a run of s would share, or the
// next step when there is none. It follows sandbox.llm as a run does: a
// configured provider without its key refuses the run (there is no sandbox
// to log in inside), and none shares nothing whatever keys are set.
func (a *App) credentialText(s *harness.Spec) string {
	choice, from, _ := a.runLLM(s, "")
	llm, err := a.detectLLM(s, choice, from, "", nil)
	switch {
	case err == nil && llm.Credential != nil:
		return "model credential " + llm.Source + " " + a.style("✓", ansiGreen)
	case err != nil && from == llmFromConfig:
		return "model credential " + a.style("none found", ansiYellow) + ": runs are refused until you " +
			a.providerHint(s, choice) + " (" + from + " " + choice + "; `--llm auto` overrides it for one run)"
	case choice == LLMNone:
		return "model credential " + a.style("none shared", ansiYellow) + " (" + from + " none): you log in inside the sandbox on the first run"
	}
	next := "you log in inside the sandbox on the first run"
	if hint := a.llmHint(s, choice); hint != a.llmHint(&harness.Spec{}, choice) {
		next = "before the first run, " + hint + "; or log in inside the sandbox"
	}
	return "model credential " + a.style("none found", ansiYellow) + ": " + next
}

// importIngressProfile imports the provider profile of this config's hook
// ingress listener (profiles.IngressProfileID) when the gateway lacks it
// (best effort: the daemon imports missing profiles at the first run too).
// With token_delivery: env no sandbox uses it.
func (a *App) importIngressProfile(ctx context.Context) {
	if strings.EqualFold(a.Cfg.Sandbox.OpenShell.TokenDelivery, config.OpenShellTokenDeliveryEnv) {
		return
	}
	p, err := profiles.Render(profiles.IngressID, profiles.Input{IngressPort: a.Cfg.OpenShellIngressPort()})
	if err != nil {
		return
	}
	c, reg, err := a.OpenShell(ctx)
	if err != nil {
		return
	}
	defer c.Close()
	if _, err := c.GetProfile(ctx, p.ID); err == nil || !openshell.IsNotFound(err) {
		return
	}
	imp := manager.CLIProfileImporter{Binary: a.Cfg.Sandbox.OpenShell.EffectiveBinary()}
	if err := imp.Import(ctx, reg.Name, p, 0); err != nil {
		a.warn("could not import the " + p.ID + " provider profile (the first run imports it): " + err.Error())
	}
}

// undrivenGatewayDriver says why the local gateway runs, or its
// configuration selects, a compute driver DefenseClaw does not drive, or
// returns "" when it does not.
func undrivenGatewayDriver(rep *openshell.DoctorReport, state *openshell.GatewayConfigState) string {
	if state != nil {
		if _, ok := state.Driver(); !ok {
			return fmt.Sprintf("its configuration selects the %q compute driver, which DefenseClaw does not drive", state.ComputeDriver)
		}
	}
	if rep != nil {
		if c := rep.Get(openshell.CheckIDGatewayDriver); c != nil && c.Status == openshell.StatusFail {
			return c.Detail
		}
	}
	return ""
}

// waitDaemon waits briefly for the daemon to turn sandboxes on and, when
// driver is set, to drive the gateway on it: the daemon learns a driver
// switch when it next asks the gateway. It reports false when the daemon
// answers but has not turned sandboxes on, noDockerGroup when the daemon
// started before its user joined the docker group (GAP-2137), and down
// when it does not answer, or never started (no gateway token yet): setup
// then is not done either (GAP-0145).
func (a *App) waitDaemon(ctx context.Context, driver openshell.ComputeDriver) (ready, noDockerGroup, down bool) {
	api, err := a.api()
	if err != nil {
		return false, false, true
	}
	const wait, poll = 30 * time.Second, 2 * time.Second
	deadline := a.Now().Add(wait)
	for polls := 1; ; polls++ {
		st, err := api.Status(ctx)
		// An older daemon names no driver: docker.
		drives := openshell.DriverDocker
		if err == nil && st.Gateway != nil && st.Gateway.Driver != "" {
			drives = openshell.ComputeDriver(st.Gateway.Driver)
		}
		missingListeners := err == nil && st.Enabled &&
			(st.Available || strings.Contains(st.Reason, "listener is not running in this process")) &&
			(st.IngressAddr == "" || st.EgressAddr == "")
		switch {
		case err != nil:
			return false, false, true
		case st.Enabled && st.Available && !missingListeners && (driver == "" || drives == driver):
			a.ok("the daemon runs the sandbox subsystem (ingress " + st.IngressAddr + ", egress proxy " + st.EgressAddr + ")")
			return true, st.DockerGroupMissing, false
		}
		// The polls bound the wait when the clock does not move.
		if a.Now().After(deadline) || time.Duration(polls)*poll >= wait {
			if missingListeners {
				var missing []string
				if st.IngressAddr == "" {
					missing = append(missing, "ingress (sandbox.ingress_port)")
				}
				if st.EgressAddr == "" {
					missing = append(missing, "egress (sandbox.openshell.egress_port)")
				}
				a.warn("the daemon does not hold its sandbox " + strings.Join(missing, " and ") + " listener; another process may hold the port. Free or move the port, then restart it with `defenseclaw-gateway restart` and rerun setup")
				return false, false, false
			}
			if st.Enabled && st.Available {
				a.warn(fmt.Sprintf("the daemon still drives the OpenShell gateway as the %s driver, not %s; restart it (`defenseclaw-gateway restart`) "+
					"if `%s doctor` says the same", drives, driver, CommandName))
				return true, false, false
			}
			a.warn("the daemon has not turned sandboxes on yet: " + firstNonEmpty(st.Reason, "see `"+CommandName+" doctor`"))
			return false, false, false
		}
		if a.Sleep(ctx, poll) != nil {
			return true, false, false
		}
	}
}

// stopSyncBinary is DefenseClaw's gateway binary, which the stop sync
// runs: this process, by its name on PATH when that is the same file (so
// an upgrade in place keeps the path); a seam for tests.
var stopSyncBinary = func() (string, error) {
	self, err := os.Executable()
	if err != nil {
		return "", err
	}
	if onPath, err := exec.LookPath(filepath.Base(self)); err == nil {
		if abs, err := filepath.Abs(onPath); err == nil {
			fa, aerr := os.Stat(abs)
			fb, berr := os.Stat(self)
			if aerr == nil && berr == nil && os.SameFile(fa, fb) {
				return abs, nil
			}
		}
	}
	return self, nil
}

// stopSyncSpec is the ExecStop the gateway service of a MicroVM gateway
// gets (openshell.StopSync): nil on a managed host, whose administrator's
// lifecycle owns the units, or when this binary cannot be named.
func (a *App) stopSyncSpec() *openshell.StopSync {
	if onManagedHost() {
		return nil
	}
	bin, err := stopSyncBinary()
	if err != nil {
		return nil
	}
	s := &openshell.StopSync{Binary: bin}
	if a.Cfg != nil {
		s.Gateway = a.Cfg.Sandbox.OpenShell.Gateway.Name
	}
	return s
}

// giveStopSync gives the gateway service of a MicroVM gateway the stop
// sync now, with no restart (GAP-0380), when no restart above gave it
// already. It is best effort: without it each DefenseClaw restart syncs
// the running MicroVMs first, and setup goes on.
func (a *App) giveStopSync(ctx context.Context) {
	res, err := a.Gateway.StopSync(ctx)
	if rerr := a.recordGatewayApply(res); rerr != nil {
		a.warn("could not record the gateway change for teardown: " + rerr.Error())
	}
	if err != nil {
		a.note("the " + openshell.GatewayService + " service gets no stop sync of its MicroVMs (" + err.Error() +
			"); each restart DefenseClaw makes syncs them first instead")
		return
	}
	if res != nil && len(res.Files) > 0 {
		a.ok(openshell.StopSyncSummary)
	}
}
