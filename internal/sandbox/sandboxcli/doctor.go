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
	"os"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/harness"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell/image"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell/manager"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/packs"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/wrapper"
	"github.com/defenseclaw/defenseclaw/internal/sandboxbackend"
	"github.com/defenseclaw/defenseclaw/internal/sandboxrelay"
)

// DefenseClaw doctor check IDs (the host checks are openshell.CheckID*).
const (
	CheckIDDaemon              = "defenseclaw-daemon"
	CheckIDImages              = "overlay-images"
	CheckIDBaseImage           = "base-image"
	CheckIDSupervisorImage     = "supervisor-image"
	CheckIDSandboxRuntimeImage = "sandbox-runtime-image"
	CheckIDWrappers            = "shell-wrappers"
	CheckIDAdmin               = "admin-policy"
	CheckIDHooks               = "sandbox-hooks"
	// CheckIDLegacySandbox fails while a sandbox runs the supervisor of an
	// OpenShell release older than openshell.SupportedMin
	// (sandboxapi.Sandbox.OldSupervisor).
	CheckIDLegacySandbox = "legacy-sandbox"
	// CheckIDContainedSandbox fails while a MicroVM runs contained
	// (sandboxapi.UnprotectedContained).
	CheckIDContainedSandbox = "contained-sandbox"
	// CheckIDUnknownSandbox fails while a sandbox that may be a live legacy
	// or contained one has a gateway that has not said whether it runs
	// (sandboxapi.UnprotectedUnknown).
	CheckIDUnknownSandbox = "unknown-sandbox"
	// CheckIDManagedRuntime is a managed computer's OpenShell as the
	// account's daemon reports it.
	CheckIDManagedRuntime = "managed-runtime"
	// CheckIDHostGit fails when this computer has no git DefenseClaw can
	// drive (workspace.HostGit), which every sandbox run needs (GAP-1068).
	CheckIDHostGit = "host-git"
)

// DoctorOptions are the `sandbox doctor` flags.
type DoctorOptions struct {
	Output OutputFormat
	Fix    bool
	Yes    bool
}

func (a *App) defaultDoctor() *openshell.Doctor {
	d := &openshell.Doctor{GatewayApplied: func(res *openshell.GatewayApplyResult) {
		// A fix's gateway edit is DefenseClaw's, as setup's is: teardown
		// restores the file only while it holds what DefenseClaw last wrote.
		if err := a.recordGatewayApply(res); err != nil {
			a.warnErr("could not record the gateway change for teardown: " + err.Error())
		}
	}}
	// A fix's restart gives a MicroVM gateway's service the stop sync
	// first, or syncs its running MicroVMs (GAP-1927, GAP-1928).
	d.StopSync, d.StopSyncOut = a.stopSyncSpec(), a.IO.Err
	if onManagedHost() {
		// The account's gateway runs on the administrator's rendered
		// configuration, not on files of the account's own (GAP-0254).
		d.Rendered = managedRenderedGateway()
	}
	if a.Cfg != nil {
		o := a.Cfg.Sandbox
		d.CLI = o.OpenShell.EffectiveBinary()
		d.Discover = openshell.DiscoverOptions{Gateway: o.OpenShell.Gateway.Name}
		want := o.OpenShell.UpstreamTelemetry
		d.WantTelemetry = &want
		d.BindMountsOptional = o.Workdir.Mode == config.OpenShellWorkdirCopy && len(mountedSettingsHarnesses(o.Harnesses)) == 0
		// Every MicroVM gets the gateway-wide resources, which an
		// organization's maximum must allow. The resolver refuses a
		// malformed one on its own.
		if n, err := config.ParseOpenShellCPU(o.Admin.MaxResources.CPU); err == nil {
			d.MaxCPUMillis = n
		}
		if n, err := config.ParseOpenShellMemory(o.Admin.MaxResources.Memory); err == nil {
			d.MaxMemoryBytes = n
		}
		d.Ports = []openshell.PortRequirement{
			{Name: "ingress", Port: a.Cfg.OpenShellIngressPort()},
			{Name: "egress", Port: a.Cfg.OpenShellEgressPort()},
		}
	}
	// Off Linux the Docker VM's kernel is checked in a local image: the
	// base image, else an overlay image built on it. The doctor's Landlock
	// row and sandbox run read the same probe (rel-1-0-10:GAP-1746). It
	// starts a container: one report asks it once, and the doctor's last
	// line reads that answer (doctorRunRefusal), not a second probe that
	// also counts against the Python and TUI doctor's 90 s
	// (rel-1-0-10:GAP-1758).
	d.ProbeImages = a.harnessImageTags()
	a.doctorLandlock = landlockOnce(a.DockerVMLandlock)
	d.DockerVMLandlockABI = a.doctorLandlock
	return d
}

// runDoctor runs the host checks plus DefenseClaw's own.
func (a *App) runDoctor(ctx context.Context) *openshell.DoctorReport {
	return a.runDoctorFor(ctx, "")
}

// runDoctorFor is runDoctor with a Mac's machine checks made for the
// compute driver machine in place of the gateway's ("": the gateway's;
// openshell.Doctor.MachineDriver).
func (a *App) runDoctorFor(ctx context.Context, machine openshell.ComputeDriver) *openshell.DoctorReport {
	a.defaults()
	d := a.defaultDoctor()
	d.MachineDriver = machine
	var st *statusProbe
	managed := onManagedHost()
	if a.Cfg != nil || managed {
		st = a.probeDaemon(ctx, managed)
		if managed && st.status != nil && st.status.IngressPort > 0 && st.status.EgressPort > 0 {
			d.Ports = []openshell.PortRequirement{
				{Name: "ingress", Port: st.status.IngressPort},
				{Name: "egress", Port: st.status.EgressPort},
			}
		} else if managed {
			// Older daemons did not report the administrator's ports. A
			// per-user config cannot supply their values on a managed host.
			d.Ports = nil
		}
		for i := range d.Ports {
			// A daemon can hold one port while another program owns the other, and
			// an advertised address is not proof that this daemon bound it.
			switch d.Ports[i].Name {
			case "ingress":
				d.Ports[i].ServedByDaemon = st.listenersProven && st.ingressListening
			case "egress":
				d.Ports[i].ServedByDaemon = st.listenersProven && st.egressListening
			}
			if st.status != nil && st.status.PortConflict != nil && st.status.PortConflict.Name == d.Ports[i].Name {
				d.Ports[i].Holder = st.status.PortConflict.Holder
			}
		}
		// The uid the daemon reports (an older one reports none, and the
		// check then has nothing to compare).
		d.DaemonUID = st.daemonUID
		if st.status != nil {
			d.DaemonPID = st.status.DaemonPID
		}
		d.ResponderPID = st.responderPID
		managed = managed || st.managed != nil
	}
	// On a managed computer the host checks are of this account's own
	// process only: OpenShell, its port and its prerequisites are the
	// administrator's, and the daemon's rows below report them as it got
	// them from the managed gateway, the facts the administrator's verify
	// reads (GAP-0173, GAP-0174, GAP-0215, GAP-0367).
	d.Managed = managed
	if managed && a.ManagedAccountHome != nil {
		d.HomeDir = a.ManagedAccountHome
	}
	if managed && a.GOOS == "darwin" && a.ManagedE2fsprogsDir != nil {
		d.AdminE2fsprogsDir, d.AdminE2fsprogsKnown = a.ManagedE2fsprogsDir(ctx)
	}
	rep := a.HostDoctor(ctx, d)
	rep.Managed = rep.Managed || managed
	if st != nil && st.status != nil && st.offKind != sandboxapi.ManagedOffNone {
		// The one reason of `sandbox status` and `sandbox run`: the verdict
		// below names it for every kind, whichever rows are skipped.
		rep.ManagedOffReason = st.status.OffMessage()
	}
	// The host checks set it; the Docker access row below asks it again.
	dockerGroup := d.DockerGroup
	if managed && st != nil && st.managed != nil {
		rep.ConfiguredDriver = openshell.ComputeDriver(sandboxapi.DisplayText(st.managed.Driver))
		rep.Driver = rep.ConfiguredDriver
	} else if managed && a.GOOS == "darwin" {
		// The daemon may be stopped while the administrator's rendered
		// gateway still selects Docker. Use the same applied configuration
		// as the exec shim before deciding which prerequisites to check.
		if driver, err := managedRenderedDoctorDriver(d.Rendered); err == nil {
			rep.ConfiguredDriver, rep.Driver = driver, driver
		} else {
			rep.ConfiguredDriver, rep.Driver = "", ""
			rep.Checks = append(rep.Checks, openshell.Check{
				ID: openshell.CheckIDManagedE2fsprogs, Title: "Sandbox prerequisites",
				Status: openshell.StatusFail,
				Detail: "cannot determine the applied sandbox driver: " + err.Error(),
			})
		}
	}
	if st != nil {
		switch gw := rep.Get(openshell.CheckIDGatewayVersion); {
		case st.unavailable && rep.GatewayPortElsewhere:
			// The daemon's connection error is the other account's
			// certificate refusal (GAP-0201): say what it means, as a
			// consequence of that one cause (GAP-0288).
			st.check.Status, st.check.Fix = openshell.StatusSkip, nil
			st.check.Detail = "running, but sandboxes are unavailable: the OpenShell gateway on its port is another account's (see Gateway service)"
		case st.unavailable && gw != nil && gw.Status == openshell.StatusFail:
			// The daemon's reason repeats the Gateway check's error: one
			// cause, counted once, with its fix there (GAP-0226).
			st.check.Status, st.check.Fix = openshell.StatusSkip, nil
			st.check.Detail = "running; it serves sandboxes once the OpenShell gateway answers (see Gateway)"
		}
		rep.Checks = append(rep.Checks, st.check)
		if st.available {
			// Host checks can take long enough for the daemon's sandbox state
			// to change. Read the hooks/list snapshot at the Sandbox section.
			// Containment rows read status again when each check runs.
			snapshot := &doctorSnapshot{}
			api, err := a.api()
			if err != nil {
				snapshot.apiErr = err
			} else {
				snapshot.list, snapshot.err = api.List(ctx)
				if snapshot.err == nil {
					snapshot.status, _ = api.Status(ctx)
				}
			}
			rep.Checks = append(rep.Checks, a.hooksCheck(ctx, st.ingress, snapshot))
			if c := a.legacySandboxCheck(ctx, snapshot); c != nil {
				rep.Checks = append(rep.Checks, *c)
			}
			if c := a.containedSandboxCheck(ctx); c != nil {
				rep.Checks = append(rep.Checks, *c)
			}
			if c := a.unknownSandboxCheck(ctx); c != nil {
				rep.Checks = append(rep.Checks, *c)
			}
		}
		runDriver, _ := openshell.LookupDriver(string(rep.Driver))
		images := a.imagesCheck(ctx, image.MicroVMTarget(runDriver))
		if st.managed != nil && (st.managed.Unavailable != "" || st.offKind.Closed()) && images.Status == openshell.StatusWarn {
			// Nothing builds while sandboxes can't run for the account (no
			// docker or kvm access, or closed by the organization, the
			// profile or a setting): the Sandbox runtime row names why and
			// whom to ask, and a build now would only fail (GAP-0460). A
			// closed account is not told a run builds them.
			images.Status, images.Fix = openshell.StatusSkip, nil
			if st.offKind.Closed() {
				images.Detail = "not needed: sandboxes are off for your account (see Sandbox runtime)"
			} else {
				images.Detail += "; they are built once sandboxes are available for your account (see Sandbox runtime)"
			}
		}
		rep.Checks = append(rep.Checks, images, a.wrappersCheck(ctx, managed))
		if runDriver.Name == openshell.DriverDocker {
			if images.Status == openshell.StatusSkip {
				for _, item := range []struct{ id, title string }{{CheckIDBaseImage, "Base image"}, {CheckIDSupervisorImage, "Supervisor image"}, {CheckIDSandboxRuntimeImage, "Sandbox runtime image"}} {
					rep.Checks = append(rep.Checks, openshell.Check{ID: item.id, Title: item.title, Status: openshell.StatusSkip,
						Detail: "not checked while sandboxes are unavailable for this account (see Sandbox runtime)"})
				}
			} else {
				base := ""
				if st.status != nil {
					base = st.status.ImageBase
				}
				rep.Checks = append(rep.Checks, a.runtimeImageChecks(ctx, base, firstNonEmpty(rep.GatewayVersion, rep.CLIVersion))...)
			}
		}
		switch {
		case st.managed != nil:
			// A user on a managed computer reads the organization's policy
			// from the daemon, never from a configuration they cannot read.
			rep.Checks = append(rep.Checks, a.managedPolicyCheck(ctx, st.managed, st.offKind), managedRuntimeCheck(st.managed, st.offKind))
			if c := a.managedDriverRow(st.managed, st.offKind, d.Rendered); c != nil {
				rep.Checks = append(rep.Checks, *c)
			}
			if c := otherGatewaysCheck(st.managed); c != nil {
				rep.Checks = append(rep.Checks, *c)
			}
			if a.GOOS == "darwin" {
				rep.Checks = append(rep.Checks, a.managedDockerCheck(ctx, st.managed, st.offKind))
			}
			if c := managedDockerGroupCheck(a.GOOS, st.managed, st.offKind, dockerGroup); c != nil {
				rep.Checks = append(rep.Checks, *c)
			}
		case managed:
			// Without the daemon's answer the policy and the runtime are not
			// known here: the defaults of a configuration this account does
			// not have would misstate them ("no sandbox.admin constraints").
			const unknown = "not known here: your sandbox service did not answer (see DefenseClaw daemon)"
			rep.Checks = append(rep.Checks,
				openshell.Check{ID: CheckIDAdmin, Title: "Organization policy", Status: openshell.StatusSkip, Detail: unknown},
				openshell.Check{ID: CheckIDManagedRuntime, Title: "Sandbox runtime", Status: openshell.StatusSkip, Detail: unknown})
		default:
			rep.Checks = append(rep.Checks, a.adminCheck())
		}
	}
	if st == nil && rep.Driver == openshell.DriverDocker {
		rep.Checks = append(rep.Checks, a.runtimeImageChecks(ctx, "", firstNonEmpty(rep.GatewayVersion, rep.CLIVersion))...)
	}
	if a.Cfg != nil || managed {
		rep.Checks = append(rep.Checks, a.tlsTrustCheck(ctx, managed), a.hostGitCheck(ctx, managed, a.everyRunCopies(managed, string(rep.Driver))))
	}
	if managed && rep.Driver == openshell.DriverVM {
		// The MicroVM driver's disks need room on the account's volume; the
		// managed report has no machine checks of its own (GAP-0259).
		rep.Checks = append(rep.Checks, d.ManagedVMDiskCheck())
	}
	if managed && a.GOOS == "darwin" {
		if rep.Driver == openshell.DriverDocker {
			managedDockerPlatform(rep)
		}
		if rep.Driver == openshell.DriverVM || (st.managed != nil && rep.Driver != openshell.DriverDocker) {
			rep.Checks = append(rep.Checks, d.ManagedE2fsprogsCheck())
		}
		// The per-user job is outside the root gateway's readiness report.
		// Read only this account's gui domain through the host doctor's runner.
		d.GOOS, d.Geteuid = a.GOOS, a.Geteuid
		if c := d.ManagedLaunchAgentCheck(ctx); c != nil {
			rep.Checks = append(rep.Checks, *c)
		}
	}
	return rep
}

// managedDockerPlatform makes the Platform row of a managed Mac whose
// administrator chose the docker driver say so: the row's MicroVM note
// (the vm driver, experimental upstream) is not this computer's setup, and
// the doctor and the exec shim name the same driver in every state
// (GAP-0249).
func managedDockerPlatform(rep *openshell.DoctorReport) {
	for i := range rep.Checks {
		c := &rep.Checks[i]
		if c.ID != openshell.CheckIDPlatform || c.Status != openshell.StatusWarn {
			continue
		}
		platform, _, _ := strings.Cut(c.Detail, ":")
		c.Status = openshell.StatusPass
		c.Detail = platform + ": your organization runs sandboxes on this Mac with the docker driver (in Docker's Linux VM)"
	}
}

func managedRenderedDoctorDriver(paths *openshell.RenderedPaths) (openshell.ComputeDriver, error) {
	if paths == nil || paths.TOML == "" {
		return "", errors.New("the administrator's rendered gateway configuration is unavailable")
	}
	if err := managedRenderedVMConfigTrust(paths.TOML, "OpenShell gateway configuration"); err != nil {
		return "", fmt.Errorf("the administrator's rendered gateway configuration is not trusted: %w", err)
	}
	data, err := os.ReadFile(paths.TOML)
	if err != nil {
		return "", fmt.Errorf("read the administrator's rendered gateway configuration: %w", err)
	}
	rendered, err := openshell.ParseRenderedGateway(data, nil)
	if err != nil {
		return "", err
	}
	if err := rendered.Validate(); err != nil {
		return "", err
	}
	return rendered.ComputeDriver, nil
}

type statusProbe struct {
	status *sandboxapi.Status
	// responderPID is verified against the Unix status response by the
	// kernel; a PID supplied only in status JSON is not port ownership proof.
	responderPID int
	// A configured port is not proof the daemon holds it.
	ingressListening, egressListening bool
	// listenersProven: the daemon's status names only the ports it holds
	// (sandboxapi.Status.ListenersProven).
	listenersProven bool
	unavailable     bool
	// available is set when the daemon serves sandboxes; ingress is its
	// hook ingress address.
	available bool
	ingress   string
	// daemonUID is the uid the answering daemon runs as, when it says.
	daemonUID *int
	// managed is the managed part of the daemon's status (managed computers).
	managed *sandboxapi.ManagedStatus
	// offKind is why sandboxes are off for the caller, by the one decision
	// of sandboxapi.Status.ManagedOff (ManagedOffNone when they are not).
	offKind sandboxapi.ManagedOffKind
	check   openshell.Check
}

// doctorSnapshot is confined to one read-only doctor run. Its error is
// retained so an unavailable list produces the same hooks warning while
// the dependent legacy row stays absent.
type doctorSnapshot struct {
	status *sandboxapi.Status
	list   []sandboxapi.Sandbox
	err    error
	apiErr error
}

// isAre is " is" for one name, " are" for more.
func isAre(names []string) string {
	if len(names) == 1 {
		return " is"
	}
	return " are"
}

// itsTheir is "its" for one name, "their" for more.
func itsTheir(names []string) string {
	if len(names) == 1 {
		return "its"
	}
	return "their"
}

// legacySandboxCheck fails while a sandbox runs the supervisor of an
// OpenShell release older than openshell.SupportedMin
// (sandboxapi.Sandbox.OldSupervisor): that release's network broker can let
// its connections bypass sandbox policy, DefenseClaw cannot contain it, and
// the daemon creates and starts no sandbox while it runs. DefenseClaw stops
// none itself, so the fix names the command that ends each. nil when none
// runs, or when the list cannot be read (the hooks check says so).
func (a *App) legacySandboxCheck(ctx context.Context, cached ...*doctorSnapshot) *openshell.Check {
	var list []sandboxapi.Sandbox
	if len(cached) != 0 {
		if cached[0].err != nil || cached[0].apiErr != nil {
			return nil
		}
		list = cached[0].list
	} else {
		api, err := a.api()
		if err != nil {
			return nil
		}
		list, err = api.List(ctx)
		if err != nil {
			return nil
		}
	}
	// In name order, whatever order the daemon lists them in.
	slices.SortFunc(list, func(a, b sandboxapi.Sandbox) int { return strings.Compare(a.Name, b.Name) })
	var names, ways []string
	for i := range list {
		if sb := &list[i]; sb.OldSupervisor {
			names = append(names, sb.Name)
			ways = append(ways, legacyStopWay(sb))
		}
	}
	if len(names) == 0 {
		return nil
	}
	gone := "it is gone"
	if len(names) > 1 {
		gone = "they are gone"
	}
	return &openshell.Check{ID: CheckIDLegacySandbox, Title: "Legacy sandboxes", Status: openshell.StatusFail,
		Detail: strings.Join(names, ", ") + ": " + sandboxapi.LegacyUnprotected + " (" + itsTheir(names) +
			" session runs the supervisor of an OpenShell release older than " + openshell.SupportedMin +
			", which DefenseClaw cannot verify under the current policy); DefenseClaw stops " + itThem(names) +
			" for nobody, and creates and starts no sandbox until " + gone,
		Fix: &openshell.Fix{Summary: strings.Join(ways, "; ")}}
}

// containedSandboxCheck fails while a MicroVM runs contained, as the
// daemon's status names it (sandboxapi.UnprotectedContained, the one
// account of it the status and the run refusal give too): DefenseClaw had
// to stop it but could not sync its disk first, so it keeps it running
// with the network it added withdrawn, and creates and starts no sandbox
// until it is gone. DefenseClaw stops none itself, so the fix names the
// command that ends each. nil when none runs, or when the status cannot be
// read (the daemon row says so).
func (a *App) containedSandboxCheck(ctx context.Context, cached ...*doctorSnapshot) *openshell.Check {
	var st *sandboxapi.Status
	if len(cached) != 0 {
		if cached[0].apiErr != nil {
			return nil
		}
		st = cached[0].status
	} else {
		api, err := a.api()
		if err != nil {
			return nil
		}
		st, err = api.Status(ctx)
		if err != nil {
			return nil
		}
	}
	if st == nil {
		return nil
	}
	var names, ways []string
	for _, u := range st.Unprotected {
		if u.Reason == sandboxapi.UnprotectedContained {
			names = append(names, u.Name)
			ways = append(ways, "save the work you need in "+u.Name+", then run `"+u.Stop+"`")
		}
	}
	if len(names) == 0 {
		return nil
	}
	gone := "it is gone"
	if len(names) > 1 {
		gone = "they are gone"
	}
	return &openshell.Check{ID: CheckIDContainedSandbox, Title: "Contained sandboxes", Status: openshell.StatusFail,
		Detail: strings.Join(names, ", ") + ": " + sandboxapi.ContainedUnprotected + " (DefenseClaw had to stop " + itThem(names) +
			", but could not sync the MicroVM's disk first, so it keeps " + itThem(names) + " running with the network rules and providers it added withdrawn); " +
			"DefenseClaw stops " + itThem(names) + " for nobody, and creates and starts no sandbox until " + gone,
		Fix: &openshell.Fix{Summary: strings.Join(ways, "; ")}}
}

// hostGitCheck checks the host git DefenseClaw drives (App.HostGit, git
// 2.29 or newer). A copy-mode run copies its project into the sandbox with
// it, so without it no copy-mode run starts (GAP-1068); a mount-mode run
// needs it only for the pre-session snapshot of a git repository, and a
// mount-mode run of any other folder works without it (GAP-2117). So the
// row fails when every run here works on a copy (copyOnly) and warns
// otherwise. The fix says how to install it, or on a managed computer whom
// to ask.
func (a *App) hostGitCheck(ctx context.Context, managed, copyOnly bool) openshell.Check {
	v, err := a.HostGit(ctx)
	if err == nil {
		return openshell.Check{ID: CheckIDHostGit, Title: "Host Git", Status: openshell.StatusPass, Detail: "git " + v}
	}
	fix := "install git 2.29 or newer on this computer (RHEL and Fedora: `sudo dnf install git`; Debian and Ubuntu: `sudo apt-get install git`; " +
		"macOS: `xcode-select --install`), then run `" + CommandName + " doctor` again"
	if managed {
		fix = "ask your administrator to install git 2.29 or newer on this computer"
	}
	why := sandboxapi.DisplayText(strings.TrimPrefix(err.Error(), "workspace: "))
	if copyOnly {
		return openshell.Check{ID: CheckIDHostGit, Title: "Host Git", Status: openshell.StatusFail,
			Detail: "every sandbox run here works on a copy of the project, which it makes and snapshots with this computer's git, so no run starts without it: " + why,
			Fix:    &openshell.Fix{Summary: fix}}
	}
	return openshell.Check{ID: CheckIDHostGit, Title: "Host Git", Status: openshell.StatusWarn,
		Detail: "a copy-mode run (--copy) and the pre-session snapshot of a git repository need this computer's git, so those runs do not start without it; " +
			"a mount-mode run of a folder that is not a git repository works: " + why,
		Fix: &openshell.Fix{Summary: fix}}
}

// everyRunCopies reports whether every sandbox run of this account works
// on a copy of its project: on a managed computer (the floor makes the
// workspace a copy), with sandbox.workdir.mode copy, or on a compute
// driver that mounts no host folders.
func (a *App) everyRunCopies(managed bool, driver string) bool {
	if managed {
		return true
	}
	if a.Cfg != nil && a.Cfg.Sandbox.Workdir.Mode == config.OpenShellWorkdirCopy {
		return true
	}
	d, known := openshell.LookupDriver(driver)
	return known && !d.HostMounts
}

// unknownSandboxCheck fails while a sandbox may run unprotected and its
// gateway has not said whether it runs, as the daemon's status names it
// (sandboxapi.UnprotectedUnknown, the one account of it the status and
// the run refusal give too): DefenseClaw creates and starts no sandbox
// until it does. The fix is the daemon's detail for each. nil when there is
// none, or when the status cannot be read (the daemon row says so).
func (a *App) unknownSandboxCheck(ctx context.Context, cached ...*doctorSnapshot) *openshell.Check {
	var st *sandboxapi.Status
	if len(cached) != 0 {
		if cached[0].apiErr != nil {
			return nil
		}
		st = cached[0].status
	} else {
		api, err := a.api()
		if err != nil {
			return nil
		}
		st, err = api.Status(ctx)
		if err != nil {
			return nil
		}
	}
	if st == nil {
		return nil
	}
	var names, ways []string
	for _, u := range st.Unprotected {
		if u.Reason == sandboxapi.UnprotectedUnknown {
			names = append(names, u.Name)
			ways = append(ways, u.Name+": "+u.Detail)
		}
	}
	if len(names) == 0 {
		return nil
	}
	return &openshell.Check{ID: CheckIDUnknownSandbox, Title: "Unseen sandboxes", Status: openshell.StatusFail,
		Detail: strings.Join(names, ", ") + ": " + sandboxapi.UnknownUnprotected + " (" + itsTheir(names) + " session may run a legacy supervisor, " +
			"or a MicroVM DefenseClaw contained, and " + itsTheir(names) + " gateway has not said whether it runs); DefenseClaw stops " + itThem(names) +
			" for nobody, and creates and starts no sandbox until it does",
		Fix: &openshell.Fix{Summary: strings.Join(ways, "; ")}}
}

// legacyStopWay is how the user ends the legacy sandbox sb
// (sandboxapi.Sandbox.OldSupervisor): the stop of a ready one, which on a
// MicroVM syncs its disk first because that release's stop does not, and
// the delete of a MicroVM whose workload ended, which OpenShell does not
// stop (openshell.EndedVMWayOn: OpenShell 0.1.5 does not start it either).
func legacyStopWay(sb *sandboxapi.Sandbox) string {
	if sb.Phase == "ready" {
		way := "save the work you need in " + sb.Name + ", then run `" + CommandName + " stop " + sb.Name + "`"
		if d, ok := openshell.LookupDriver(sb.Driver); !ok || !d.StopFlushes {
			way += ", which syncs the VM's disk first (that release's stop does not flush it, so what the guest writes after the sync may be lost) " +
				"and, when that sync fails, asks before it stops the VM"
		}
		return way
	}
	return openshell.EndedVMWayOn(sb.Name)
}

// hooksCheck reports the sandboxes whose current session's hooks do not
// reach DefenseClaw, with the daemon's reason for each.
func (a *App) hooksCheck(ctx context.Context, ingress string, cached ...*doctorSnapshot) openshell.Check {
	c := openshell.Check{ID: CheckIDHooks, Title: "Sandbox hooks", Status: openshell.StatusPass}
	var list []sandboxapi.Sandbox
	var st *sandboxapi.Status
	var err error
	if len(cached) != 0 {
		if cached[0].apiErr != nil {
			c.Status, c.Detail = openshell.StatusSkip, cached[0].apiErr.Error()
			return c
		}
		list, st, err = cached[0].list, cached[0].status, cached[0].err
	} else {
		api, apiErr := a.api()
		if apiErr != nil {
			c.Status, c.Detail = openshell.StatusSkip, apiErr.Error()
			return c
		}
		list, err = api.List(ctx)
		if err == nil {
			st, _ = api.Status(ctx)
		}
	}
	if err != nil {
		c.Status, c.Detail = openshell.StatusWarn, "could not list the sandboxes: "+apiError(err).Error()
		return c
	}
	var bad, stopped, stoppedSilent, errored, erroredVMs, timedOut, lingeringVMs, lingeringWayOn []string
	running := 0
	// A sandbox of the compute driver the gateway ran before a switch is in
	// OpenShell's error state because the gateway cannot run it, not because a
	// container stopped or Docker restarted (GAP-0455). A gateway older than
	// openshell.SupportedMin can neither stop nor start a sandbox in that state.
	liveDriver, oldGateway, managed := "", false, false
	if st != nil && st.Gateway != nil {
		liveDriver = st.Gateway.Driver
		oldGateway = !openshell.RunsSandboxes(st.Gateway.Version)
		managed = st.Managed != nil
	}
	// The MicroVMs in the error state that hold the gateway
	// (openshell.HoldsGateway): an OpenShell older than SupportedMin neither
	// stops nor starts them, so the upgrade is refused until they are
	// deleted.
	var heldVMs []string
	otherDriver := otherDriverSandboxes(list, liveDriver)
	otherDriverNames := map[string]bool{}
	for _, sb := range otherDriver {
		otherDriverNames[sb.Name] = true
	}
	for _, sb := range list {
		if sb.Phase == "ready" {
			running++
		}
		switch {
		case sb.Phase != "error" || otherDriverNames[sb.Name]:
		case openshell.ProvisioningTimedOut(sb.PhaseReason):
			timedOut = append(timedOut, sb.Name)
		case sb.Driver == "vm" && openshell.LingeringVM(openshell.PhaseError, sb.PhaseReason, false):
			lingeringVMs = append(lingeringVMs, sb.Name)
			way := openshell.StopWayOn(sb.Name, openshell.PhaseError, sb.PhaseReason, openshell.SupportedMin)
			if !openshell.MainProcessFailed(sb.PhaseReason) {
				way += "; its MicroVM work is kept only through the last successful disk sync"
			}
			lingeringWayOn = append(lingeringWayOn, sb.Name+": "+way)
		case sb.Driver == "vm":
			erroredVMs = append(erroredVMs, sb.Name)
		default:
			errored = append(errored, sb.Name)
		}
		if d, ok := openshell.LookupDriver(sb.Driver); sb.Phase == "error" && !otherDriverNames[sb.Name] && (!ok || !d.StopFlushes) &&
			openshell.HoldsGateway(openshell.PhaseError, sb.PhaseReason, false) {
			heldVMs = append(heldVMs, sb.Name)
		}
		if sb.Phase != "ready" && sb.Phase != "error" && sb.Hooks.Silent && sb.Hooks.OnSilence == "stop" {
			stoppedSilent = append(stoppedSilent, sb.Name)
		}
		switch {
		case !sb.Hooks.Unreachable:
		case sb.Phase == "ready":
			bad = append(bad, sb.Name+": "+firstNonEmpty(sb.Hooks.UnreachableReason, "no hook request reaches DefenseClaw"))
		case sb.Phase != "error":
			// A stopped sandbox keeps its last session's verdict (GAP-0186),
			// and nothing of it runs that could fail closed: it fails no
			// machine check (GAP-0384).
			stopped = append(stopped, sb.Name)
		}
	}
	switch {
	case len(bad) > 0:
		c.Status = openshell.StatusFail
		c.Detail = "hooks do not reach the ingress " + firstNonEmpty(ingress, "(unknown)") + ", so every tool call fails closed: " + strings.Join(bad, "; ")
		c.Fix = &openshell.Fix{Summary: "fix the cause above, then start the session again"}
	case len(errored) > 0 || len(erroredVMs) > 0 || len(timedOut) > 0 || len(lingeringVMs) > 0:
		// A Docker sandbox whose container stopped can stop and start
		// again. A MicroVM still held after its main process failed needs a
		// lossy end or delete; another held VM gets its phase-specific stop
		// advice, and one whose provisioning timed out starts without a stop,
		// which OpenShell refuses for it (NVIDIA/OpenShell#4231, GAP-0278).
		c.Status = openshell.StatusWarn
		var details, fixes []string
		if len(errored) > 0 {
			details = append(details, strings.Join(errored, ", ")+isAre(errored)+" in OpenShell's error state (the container stopped: Docker restarted, or the workload failed)")
			fixes = append(fixes, "fix what stopped "+itThem(errored)+", then `"+CommandName+" stop NAME` and `"+CommandName+
				" start NAME`, which keep the sandbox and its work")
		}
		if len(erroredVMs) > 0 {
			details = append(details, strings.Join(erroredVMs, ", ")+isAre(erroredVMs)+" in OpenShell's error state (the MicroVM failed or exited)")
			fixes = append(fixes, "fix what stopped "+itThem(erroredVMs)+", then `"+CommandName+" stop NAME` and `"+CommandName+
				" start NAME`; the sandbox remains, but its MicroVM work is kept only through the last successful disk sync")
		}
		if len(lingeringVMs) > 0 {
			details = append(details, strings.Join(lingeringVMs, ", ")+isAre(lingeringVMs)+" in OpenShell's error state; "+itThem(lingeringVMs)+" may still have a running MicroVM")
			fixes = append(fixes, lingeringWayOn...)
		}
		if len(timedOut) > 0 {
			details = append(details, strings.Join(timedOut, ", ")+isAre(timedOut)+" in OpenShell's error state because "+
				itsTheir(timedOut)+" provisioning timed out")
			fixes = append(fixes, "for "+strings.Join(timedOut, ", ")+", wait a minute for OpenShell's cleanup, then `"+CommandName+
				" start NAME` with no stop: OpenShell refuses to stop a sandbox whose provisioning timed out")
		}
		c.Detail = strings.Join(details, "; ")
		c.Fix = &openshell.Fix{Summary: strings.Join(fixes, "; ")}
		if oldGateway {
			// The upgrade first; after it, the way on of the upgraded
			// gateway, which still refuses to stop a sandbox whose
			// provisioning timed out. The upgrade (per user, or the
			// administrator's pin move on a managed computer) is refused
			// while OpenShell does not report a MicroVM in the error state
			// stopped (heldVMs), which this OpenShell neither stops nor
			// starts: only its delete lets the upgrade go ahead.
			allErrored := append(slices.Clone(errored), erroredVMs...)
			allErrored = append(allErrored, lingeringVMs...)
			allErrored = append(allErrored, timedOut...)
			c.Detail += ", where this OpenShell can neither stop nor start " + itThem(allErrored)
			upgrade, move, waits := "upgrade OpenShell to "+openshell.InstallerVersion, "the upgrade", []string{"see Gateway"}
			if managed {
				upgrade, move, waits = "your organization's OpenShell setting moves this account to "+openshell.InstallerVersion+
					" on its own where DefenseClaw installs OpenShell (ask IT otherwise)", "the move", nil
			}
			if len(heldVMs) > 0 {
				waits = append(waits, move+" is refused while OpenShell does not report "+strings.Join(heldVMs, ", ")+" stopped, and this OpenShell neither "+
					"stops nor starts a MicroVM in its error state: `"+CommandName+" delete NAME` deletes "+itThem(heldVMs)+" with "+itsTheir(heldVMs)+" work")
			}
			if len(waits) > 0 {
				upgrade += " (" + strings.Join(waits, "; ") + ")"
			}
			// What survives the upgrade: not the MicroVMs deleted for it.
			deleted := func(name string) bool { return slices.Contains(heldVMs, name) }
			errored, erroredVMs = slices.DeleteFunc(errored, deleted), slices.DeleteFunc(erroredVMs, deleted)
			timedOut = slices.DeleteFunc(timedOut, deleted)
			var after []string
			if len(errored) > 0 {
				after = append(after, "`"+CommandName+" stop NAME` and `"+CommandName+" start NAME` for "+strings.Join(errored, ", ")+
					", which keep the sandbox and its work")
			}
			if len(erroredVMs) > 0 {
				after = append(after, "`"+CommandName+" stop NAME` and `"+CommandName+" start NAME` for "+strings.Join(erroredVMs, ", ")+
					"; the sandbox remains, but its MicroVM work is kept only through the last successful disk sync")
			}
			if len(timedOut) > 0 {
				after = append(after, "for "+strings.Join(timedOut, ", ")+" wait a minute for OpenShell's cleanup, then `"+CommandName+
					" start NAME` with no stop: OpenShell "+openshell.SupportedMin+" refuses to stop a sandbox whose provisioning timed out")
			}
			if len(after) > 0 {
				upgrade += ", then " + strings.Join(after, "; ")
			}
			c.Fix = &openshell.Fix{Summary: upgrade}
		}
	case len(stoppedSilent) > 0:
		c.Status = openshell.StatusWarn
		c.Detail = strings.Join(stoppedSilent, ", ") + " stopped after its harness worked without hooks reaching DefenseClaw (hooks.on_silence: stop); no sandbox work runs now"
		c.Fix = &openshell.Fix{Summary: "fix the sandbox harness's hook configuration before starting it again, or delete it"}
	case len(otherDriver) > 0 && len(stopped) == 0:
		c.Status = openshell.StatusWarn
		c.Detail = otherDriverNote(list, liveDriver)
		c.Fix = &openshell.Fix{Summary: "nothing is wrong with the gateway: delete " + itThem(make([]string, len(otherDriver))) + " (`" + CommandName +
			" delete NAME`)"}
	case len(stopped) > 0:
		c.Status = openshell.StatusWarn
		verb, its := " is stopped", "its"
		if len(stopped) > 1 {
			verb, its = " are stopped", "their"
		}
		c.Detail = strings.Join(stopped, ", ") + verb + ", and the hooks of " + its + " last session did not reach DefenseClaw (`" + CommandName +
			" status NAME` says why); nothing of " + itThem(stopped) + " runs now"
		if running > 0 {
			c.Detail = fmt.Sprintf("the hooks of %s reach DefenseClaw (ingress %s); ", plural(int64(running), "running sandbox", "running sandboxes"),
				firstNonEmpty(ingress, "(unknown)")) + c.Detail
		}
		c.Fix = &openshell.Fix{Summary: "fix that cause before you start " + itThem(stopped) + " again, or delete " + itThem(stopped)}
	case running == 0:
		c.Detail = "no sandbox is running"
	default:
		c.Detail = fmt.Sprintf("the hooks of %s reach DefenseClaw (ingress %s)", plural(int64(running), "running sandbox", "running sandboxes"), firstNonEmpty(ingress, "(unknown)"))
	}
	return c
}

// probeDaemon asks the daemon for its status. On a managed computer
// (managed) the daemon is the account's sandbox service, which the
// organization installs and every sandbox command starts: what is wrong
// with it is said as it is, and the way on is the IT help desk, never a
// command for an unmanaged install.
func (a *App) probeDaemon(ctx context.Context, managed bool) *statusProbe {
	c := openshell.Check{ID: CheckIDDaemon, Title: "DefenseClaw daemon"}
	p := &statusProbe{}
	api, err := a.api()
	if err == nil {
		var st *sandboxapi.Status
		var serr error
		if verified, ok := api.(interface {
			StatusWithPeer(context.Context) (*sandboxapi.Status, int, error)
		}); ok {
			st, p.responderPID, serr = verified.StatusWithPeer(ctx)
		} else {
			st, serr = api.Status(ctx)
		}
		if serr == nil {
			p.status = st
			p.daemonUID = st.DaemonUID
			p.managed = st.Managed
			p.ingressListening = st.IngressAddr != ""
			p.egressListening = st.EgressAddr != ""
			p.listenersProven = st.ListenersProven
			p.offKind = st.ManagedOff()
		}
		managed = managed || (serr == nil && st.Managed != nil)
		switch {
		case serr != nil && managed:
			c.Status, c.Detail = openshell.StatusFail, "your sandbox service does not answer: "+managedDaemonError(serr)
			c.Fix = &openshell.Fix{Summary: managedServiceFix()}
		case serr != nil:
			c.Status, c.Detail = openshell.StatusFail, apiError(serr).Error()
			c.Fix = &openshell.Fix{Summary: "start the daemon", Command: "defenseclaw-gateway start"}
		case !st.Enabled && st.Managed != nil:
			// Nothing the user can turn on or hand over: the organization
			// manages it, and another account is only ever "another account".
			c.Status, c.Detail = openshell.StatusSkip, "running; "+managedOffState(st)
		case st.Managed != nil && !st.Available && (st.ManagedOff() == sandboxapi.ManagedOffProfile || st.ManagedOff() == sandboxapi.ManagedOffOrganization):
			// The organization's switch or the profile closes sandboxes for
			// the account: no sandbox runs for it, whatever the gateway
			// does, and it is not another account's fault.
			c.Status, c.Detail = openshell.StatusSkip, "running; "+managedOffState(st)
		case !st.Enabled && st.GatewayElsewhere != "":
			// The Gateway service row names the one cause and the way on;
			// setup would stop there (GAP-0307).
			c.Status, c.Detail = openshell.StatusSkip, "running; sandboxes are off for this account: the OpenShell gateway on this machine is another account's (see Gateway service)"
		case !st.Enabled:
			c.Status, c.Detail = openshell.StatusWarn, "sandbox.enabled is false: sandboxes are off"
			c.Fix = &openshell.Fix{Summary: "turn sandboxes on", Command: CommandName + " setup"}
		case st.Managed != nil && st.PortConflict != nil && st.ManagedOff() != sandboxapi.ManagedOffUnavailable:
			// An install reason (the case below) outranks the port.
			p.unavailable = true
			c.Status, c.Detail = openshell.StatusSkip, "running; sandbox port is occupied (see Sandbox "+st.PortConflict.Name+" port)"
		case !st.Available && st.Managed != nil && st.Managed.Unavailable == "" && st.Running == 0 && st.GatewayElsewhere == "":
			// Before the first sandbox, and after an idle daemon stopped it,
			// the account's OpenShell gateway is not running: the next run
			// starts it, installing OpenShell first in setup mode. Nothing
			// failed (GAP-0439, GAP-0441). Another account's sandboxes
			// holding the port are the busy row below (GAP-0461).
			p.ingressListening, p.egressListening = false, false
			if st.DockerGroupMissing {
				// Nothing has failed yet, but the first run's image build will
				// (GAP-0556): the daemon cannot reach Docker.
				c.Status, c.Detail, c.Fix = dockerGroupMissingRow(true)
				break
			}
			c.Status, c.Detail = openshell.StatusPass, "running; "+a.managedFirstRunText(st.Managed)
		case !st.Available:
			// A daemon that names only the ports it holds (ListenersProven)
			// still serves the one it names: its egress listener while
			// another account holds its ingress port is no other process
			// (GAP-1875). An older daemon's addresses prove nothing here.
			if !p.listenersProven {
				p.ingressListening, p.egressListening = false, false
			}
			p.unavailable = true
			c.Status, c.Detail = openshell.StatusFail, "running, but sandboxes are unavailable: "+sandboxapi.DisplayText(firstNonEmpty(st.Reason, "not connected to OpenShell"))
			switch st.ManagedOff() {
			case sandboxapi.ManagedOffUnavailable:
				// The Sandbox runtime row names the one cause, with the
				// organization's contact: counted once. It comes before
				// another account's gateway, which changes nothing while the
				// install itself cannot run sandboxes.
				c.Status, c.Detail = openshell.StatusSkip, "running; sandboxes are unavailable (see Sandbox runtime)"
			case sandboxapi.ManagedOffElsewhere:
				// Another account's sandboxes hold the one gateway port: no
				// fault of this account's, and it clears (GAP-0461).
				c.Status, c.Detail = openshell.StatusWarn, "running; OpenShell is "+managedAccountBusyText
				c.Fix = &openshell.Fix{Summary: "try again when that account has no sandbox running; " + busyContact(st.Managed.RequestAccess)}
			}
		case st.DockerGroupMissing && managed:
			// The account's user services started before the group was
			// given, and a restart of one keeps their groups: a new login
			// gives them (GAP-0367).
			p.available, p.ingress = true, st.IngressAddr
			c.Status, c.Detail, c.Fix = dockerGroupMissingRow(true)
		case st.DockerGroupMissing:
			p.available, p.ingress = true, st.IngressAddr
			c.Status, c.Detail, c.Fix = dockerGroupMissingRow(false)
		default:
			p.available, p.ingress = true, st.IngressAddr
			c.Status = openshell.StatusPass
			c.Detail = fmt.Sprintf("connected to %s; ingress %s, egress proxy %s", gatewayText(st.Gateway), st.IngressAddr, st.EgressAddr)
		}
	} else {
		c.Status, c.Detail = openshell.StatusFail, err.Error()
		if managed {
			c.Fix = &openshell.Fix{Summary: managedServiceFix()}
		}
	}
	p.check = c
	return p
}

// dockerGroupMissingRow is the daemon row of a daemon that runs, but started
// before its user joined the docker group, so it cannot reach Docker. A
// managed computer's services start with a new login, and the user has no
// `defenseclaw-gateway` to restart (GAP-0367, GAP-0556).
func dockerGroupMissingRow(managed bool) (openshell.CheckStatus, string, *openshell.Fix) {
	const detail = "running, but it started before you joined the docker group, so it cannot reach Docker"
	if managed {
		// The account's user services started before the group was given,
		// and a restart of one keeps their groups: a new login gives them.
		return openshell.StatusFail, detail, &openshell.Fix{Summary: "sign out of every session of this account and sign in again, " +
			"which starts your sandbox service with the group; if it persists, " + sandboxapi.RequestAccessFallback}
	}
	return openshell.StatusFail, detail, &openshell.Fix{Summary: "restart it so it picks up the group", Command: "defenseclaw-gateway restart"}
}

// managedServiceFix is the way on when a managed computer's sandbox service
// does not answer: the organization installs it, and every sandbox command
// starts it.
//
// Only the launcher (`defenseclaw`, the managed symlink to
// defenseclaw-gateway) starts the service: the same sandbox command run as
// defenseclaw-gateway, by its path, does not, and it said every sandbox
// command starts it (rel-1-0-10:GAP-1937).
func managedServiceFix() string {
	if LauncherStartsService {
		return "your organization installs this service and every sandbox command starts it: if it still does not answer, " +
			sandboxapi.RequestAccessFallback + " with this output"
	}
	return "your organization installs this service, and only the `defenseclaw sandbox` commands start it: " +
		"run this as `defenseclaw sandbox …`; if it still does not answer, " + sandboxapi.RequestAccessFallback + " with this output"
}

// LauncherStartsService is set by the managed launcher, whose sandbox
// commands start the account's sandbox service (internal/cli
// launcherSandboxPreRun); managedServiceFix says so only then.
var LauncherStartsService bool

// managedDaemonError is why a managed computer's sandbox service did not
// answer, without the HTTP request the client made (`Get "http://…": `).
func managedDaemonError(err error) string {
	text := err.Error()
	if i := strings.Index(text, `Get "`); i >= 0 {
		if j := strings.Index(text[i:], `": `); j >= 0 {
			text = text[:i] + text[i+j+3:]
		}
	}
	return sandboxapi.DisplayText(text)
}

func gatewayText(g *sandboxapi.Gateway) string {
	if g == nil {
		return "the OpenShell gateway"
	}
	if g.Driver == string(openshell.DriverVM) {
		return "OpenShell " + g.Version + " gateway " + g.Name + " (MicroVM driver)"
	}
	return "OpenShell " + g.Version + " gateway " + g.Name
}

// runtimeImageChecks reports the three independent Docker inputs. A missing
// image is fatal only when policy forbids pulling it on demand.
func (a *App) runtimeImageChecks(ctx context.Context, daemonBase string, release ...string) []openshell.Check {
	managed := a.ManagedHost() || onManagedHost()
	var cfg *config.Config
	if !managed {
		cfg = a.Cfg
	}
	version := ""
	if len(release) > 0 {
		version = release[0]
	}
	if version == "" && a.ImageInspect == nil {
		if _, realRunner := a.ProbeRunner.(openshell.ExecRunner); a.ProbeRunner == nil || realRunner {
			version = installedOpenShellRelease(ctx)
		}
	}
	base, supervisor, sandbox := configuredImageRefsForRelease(cfg, version)
	runtimeImage := true
	policy := ""
	if a.Cfg != nil {
		i := a.Cfg.Sandbox.OpenShell.Image
		if !managed {
			policy = i.PullPolicy
		}
	}
	if a.ManagedHost() || onManagedHost() {
		renderedBase := false
		if r, err := managedDockerImageGateway(); err == nil {
			if r.DefaultImage != "" {
				base = r.DefaultImage
				renderedBase = true
			}
			if r.SupervisorImage != "" {
				supervisor = r.SupervisorImage
			}
			if r.SandboxRuntimeImage != "" {
				sandbox = r.SandboxRuntimeImage
			}
			policy = r.ImagePullPolicy
		}
		if daemonBase != "" && !renderedBase {
			base = daemonBase
		}
	} else if a.Gateway != nil {
		if st, err := a.Gateway.State(); err == nil {
			im := st.DockerImageSettings()
			if im.DefaultImage != "" {
				base = im.DefaultImage
			}
			if im.SupervisorImage != "" {
				supervisor = im.SupervisorImage
			}
			if im.SandboxRuntimeImage != "" {
				sandbox = im.SandboxRuntimeImage
			}
			if im.ImagePullPolicy != "" {
				policy = im.ImagePullPolicy
			}
			runtimeImage = im.SupervisorBin == ""
		}
	}
	refs := []struct{ id, title, ref string }{
		{CheckIDBaseImage, "Base image", base},
		{CheckIDSupervisorImage, "Supervisor image", supervisor},
		{CheckIDSandboxRuntimeImage, "Sandbox runtime image", sandbox},
	}
	var docker image.Docker
	if a.ImageInspect == nil {
		goos := a.GOOS
		if goos == "" {
			goos = runtime.GOOS
		}
		docker = image.ManagedCLI(a.ManagedHost() || onManagedHost(), goos)
	}
	never := policy == "never"
	var rows []openshell.Check
	for _, item := range refs {
		c := openshell.Check{ID: item.id, Title: item.title}
		if policy == "always" {
			c.Status, c.Detail = openshell.StatusFail, "gateway image_pull_policy always would fetch locally built sandbox overlays; use if_not_present or never"
			rows = append(rows, c)
			continue
		}
		if item.id == CheckIDSandboxRuntimeImage && !runtimeImage {
			c.Status, c.Detail = openshell.StatusSkip, "the gateway uses supervisor_bin instead of a sandbox runtime image"
			rows = append(rows, c)
			continue
		}
		if never && !localImageID(item.ref) {
			c.Status, c.Detail = openshell.StatusFail, "offline mode needs an immutable local sha256 image ID for "+item.title+"; set sandbox.openshell.image and stage it"
			rows = append(rows, c)
			continue
		}
		var err error
		if a.ImageInspect != nil {
			err = a.ImageInspect(ctx, item.ref)
		} else {
			err = inspectStagedImage(ctx, docker, item.ref)
		}
		if err == nil {
			c.Status, c.Detail = openshell.StatusPass, item.ref+" is local"
		} else if never {
			c.Status, c.Detail = openshell.StatusFail, item.ref+" is not local; stage it with `defenseclaw sandbox stage-images --from DIR`"
		} else {
			c.Status, c.Detail = openshell.StatusWarn, item.ref+" is not local; the next sandbox start may pull it"
		}
		rows = append(rows, c)
	}
	return rows
}

// imagesCheck reports the hook-verified harness images a sandbox can start
// from on the driver the gateway runs: the MicroVM ones (microVM) on the vm
// driver, which boots no other, else the docker ones. It covers the
// configured harnesses' (sandbox.harnesses, else defaultHarnesses), which
// it warns about when one is not built, and every other harness built for
// this user and DefenseClaw (`sandbox run kiro` builds one without
// configuring it). An image Docker no longer has does not count, whatever
// its record says.
func (a *App) imagesCheck(ctx context.Context, microVM bool) openshell.Check {
	c := openshell.Check{ID: CheckIDImages, Title: "Harness images"}
	specs, err := a.harnesses(nil)
	if err != nil {
		c.Status, c.Detail = openshell.StatusFail, err.Error()
		return c
	}
	specs, forbidden := a.allowedHarnesses(specs)
	if len(specs) == 0 {
		c.Status, c.Detail = openshell.StatusWarn, "no configured harness may run: "+forbidden
		return c
	}
	recs, err := a.Images.List()
	if err != nil {
		c.Status, c.Detail = openshell.StatusWarn, err.Error()
		return c
	}
	// The daemon's store of a managed computer holds the images of one
	// account's one daemon, whose ports are the organization's: the
	// configuration here is not the one they were built under (GAP-0548).
	managed := a.ManagedHost() || onManagedHost()
	// Docker unreachable: the Docker check says so, and the records stand.
	gone, _ := a.Images.Gone(ctx, recs)
	newest := map[string]image.Record{}
	// earlier are the harnesses with an image only another DefenseClaw build
	// made: after an upgrade they read "not built yet" (GAP-0320).
	earlier := map[string]bool{}
	for _, r := range recs {
		if r.HookFireVerified && r.MicroVM == microVM && r.UID == os.Getuid() && !gone[r.Tag] &&
			(a.Cfg == nil || managed || r.IngressPort == a.Cfg.OpenShellIngressPort()) {
			if r.DefenseClawVersion != manager.ImageVersion() {
				earlier[r.Connector] = true
				continue
			}
			if cur, ok := newest[r.Connector]; !ok || r.BuiltAt.After(cur.BuiltAt) {
				newest[r.Connector] = r
			}
		}
	}
	var ready, missing []string
	covered := map[string]bool{}
	for _, spec := range specs {
		covered[spec.Name] = true
		if _, ok := newest[spec.Name]; ok {
			r := newest[spec.Name]
			ready = append(ready, spec.Name+" "+r.HarnessVersion)
		} else {
			missing = append(missing, spec.Name)
		}
	}
	var others []*harness.Spec
	for name := range newest {
		if spec, ok := harness.Get(name); ok && !covered[name] {
			others = append(others, spec)
		}
	}
	others, _ = a.allowedHarnesses(others)
	sort.Slice(others, func(i, j int) bool { return others[i].Name < others[j].Name })
	for _, spec := range others {
		r := newest[spec.Name]
		ready = append(ready, spec.Name+" "+r.HarnessVersion)
	}
	var notes, never, rebuild []string
	for _, name := range missing {
		if earlier[name] {
			rebuild = append(rebuild, name)
		} else {
			never = append(never, name)
		}
	}
	if len(never) > 0 {
		notes = append(notes, "not built yet: "+strings.Join(never, ", ")+" (the first run builds it, which takes a while)")
	}
	if len(rebuild) > 0 {
		notes = append(notes, "built by an earlier DefenseClaw build only: "+strings.Join(rebuild, ", ")+
			" (the next run builds it for this one, which takes a while; then `"+CommandName+" image prune` frees the old one)")
	}
	if len(notes) > 0 && len(ready) > 0 {
		notes = append(notes, "hook-verified: "+strings.Join(ready, ", "))
	}
	switch {
	case len(notes) == 0:
		c.Status, c.Detail = openshell.StatusPass, "hook-verified: "+strings.Join(ready, ", ")
	case len(missing) > 0:
		c.Status, c.Detail = openshell.StatusWarn, strings.Join(notes, "; ")
		c.Fix = &openshell.Fix{Summary: "build the images now", Command: CommandName + " image build " + strings.Join(missing, " ")}
	}
	if forbidden != "" {
		c.Detail += "; " + forbidden
	}
	return c
}

// allowedHarnesses drops the harnesses the sandbox policy (the pack's
// harness.allowed and openshell.admin.allowed_harnesses) does not let run:
// building their images would be for nothing. forbidden says which went,
// and whose policy refuses them; "" when none did. A policy that does not
// resolve filters nothing (the admin check reports it).
func (a *App) allowedHarnesses(specs []*harness.Spec) (allowed []*harness.Spec, forbidden string) {
	if a.Cfg == nil {
		return specs, ""
	}
	eff, _, err := packs.Resolve(a.Cfg, packs.Flags{})
	if err != nil {
		return specs, ""
	}
	var org, pack []string
	for _, s := range specs {
		err := eff.Allow(packs.Action{Kind: packs.ActionHarness, Harness: s.Name})
		var v *packs.Violation
		switch {
		case err == nil:
			allowed = append(allowed, s)
		case errors.As(err, &v) && v.Admin():
			org = append(org, s.Name)
		default:
			pack = append(pack, s.Name)
		}
	}
	var parts []string
	if len(org) > 0 {
		parts = append(parts, strings.Join(org, ", ")+" not allowed by your organization's policy (openshell.admin.allowed_harnesses)")
	}
	if len(pack) > 0 {
		parts = append(parts, strings.Join(pack, ", ")+" not allowed by the sandbox pack (harness.allowed)")
	}
	return allowed, strings.Join(parts, "; ")
}

// wrappersCheck reports the shell wrappers; managed marks a managed
// computer, where the bypass of a wrapper is offered only for an agent the
// organization does not require in a sandbox (wrapperBypassHint).
func (a *App) wrappersCheck(ctx context.Context, managed bool) openshell.Check {
	c := openshell.Check{ID: CheckIDWrappers, Title: "Shell wrappers", Status: openshell.StatusPass}
	if _, err := a.Home(); err != nil {
		c.Status, c.Detail = openshell.StatusSkip, err.Error()
		return c
	}
	var parts, broken, commands []string
	for _, in := range a.wrapperFiles() {
		if in.Err != nil {
			broken = append(broken, a.tildePath(in.Path)+": "+in.Err.Error())
			continue
		}
		parts = append(parts, strings.Join(in.Block.Commands(), ", ")+" in "+a.tildePath(in.Path))
		for _, cmd := range in.Block.Commands() {
			if !slices.Contains(commands, cmd) {
				commands = append(commands, cmd)
			}
		}
		if _, err := os.Stat(in.Block.Binary); err != nil {
			broken = append(broken, a.tildePath(in.Path)+" calls "+in.Block.Binary+", which is missing")
		}
	}
	switch {
	case len(broken) > 0:
		c.Status, c.Detail = openshell.StatusFail, strings.Join(broken, "; ")
		c.Fix = &openshell.Fix{Summary: "re-enable the wrappers (or disable them)", Command: CommandName + " enable <harness>"}
	case len(parts) == 0:
		c.Detail = "none"
		if s := a.wrapperExample(); s != nil {
			c.Detail += " (`" + CommandName + " enable " + HarnessArg(s) + "` makes `" + s.Command + "` run sandboxed)"
		}
	default:
		c.Detail = strings.Join(parts, "; ")
		if hint := a.wrapperBypassHint(ctx, commands, managed); hint != "" {
			c.Detail += " (" + hint + ")"
		}
	}
	return c
}

// wrapperBypassHint is how the wrapped commands run on the host once. On a
// managed computer the hooks refuse a host run of an agent the
// organization requires in a sandbox, so the hint names only the others,
// and none when the daemon does not say which those are (GAP-0489).
func (a *App) wrapperBypassHint(ctx context.Context, commands []string, managed bool) string {
	if !managed {
		return wrapper.EnvBypass + "=1 bypasses"
	}
	api, err := a.api()
	if err != nil {
		return ""
	}
	ex, err := api.Explain(ctx, sandboxapi.ExplainRequest{Backend: a.Backend})
	if err != nil || ex.Managed == nil {
		return ""
	}
	var open []string
	for _, cmd := range commands {
		spec, err := ResolveHarness(cmd)
		if err != nil || ex.Managed.HostRunRefused(spec.Name) {
			continue
		}
		open = append(open, cmd)
	}
	if len(open) == 0 {
		return ""
	}
	return wrapper.EnvBypass + "=1 runs " + strings.Join(open, ", ") + " on the host"
}

// wrapperExample is the harness the wrapper hint names: the first
// configured one that may run and whose command people type (nil when
// none is).
func (a *App) wrapperExample() *harness.Spec {
	specs, err := a.harnesses(nil)
	if err != nil {
		return nil
	}
	specs, _ = a.allowedHarnesses(specs)
	for _, s := range specs {
		if _, launched := launchedCommands[s.Command]; !launched {
			return s
		}
	}
	return nil
}

func (a *App) adminCheck() openshell.Check {
	c := openshell.Check{ID: CheckIDAdmin, Title: "Organization policy", Status: openshell.StatusPass}
	s := packs.AdminStatusFor(a.Cfg)
	if !s.Configured {
		c.Detail = "no sandbox.admin constraints"
		return c
	}
	// What is in force, and once whose it is: the row said "advisory:
	// sandbox.admin is enforced but advisory" and named no constraint
	// (GAP-0252).
	whose := "advisory (you own config.yaml and can change it)"
	if s.Authority == packs.AuthorityAuthoritative {
		whose = "authoritative (an administrator owns config.yaml)"
	}
	floor := packs.BaseFloor(a.Cfg)
	c.Detail = whose + ": " + strings.Join(adminConstraints(floor), ", ")
	if len(floor.RequiredFor) > 0 && !a.Cfg.StandaloneEnterprise() {
		// Only a managed gateway refuses the host runs of a required agent
		// (requireSandboxDecision); here the key changes nothing (#1209).
		c.Detail += "; required_for has no effect on a per-user gateway: only a managed computer refuses host runs"
	}
	return c
}

// adminConstraints names each sandbox.admin constraint in force, briefly.
func adminConstraints(ad config.SandboxAdminConfig) []string {
	var out []string
	no := func(allowed *bool, what string) {
		if allowed != nil && !*allowed {
			out = append(out, what)
		}
	}
	if ad.RequiredPack != "" {
		p := "pack " + ad.RequiredPack + " required"
		if ad.RequiredPackDigest != "" {
			p += " (pinned)"
		}
		out = append(out, p)
	}
	if len(ad.RequiredFor) > 0 {
		out = append(out, "sandbox required for "+strings.Join(ad.RequiredFor, ", "))
	}
	if ad.MinProfile != "" {
		out = append(out, "profile "+ad.MinProfile+" or stricter")
	}
	if len(ad.AllowedHarnesses) > 0 {
		out = append(out, "harnesses "+strings.Join(ad.AllowedHarnesses, ", ")+" only")
	}
	no(ad.AllowYolo, "no skip-permissions")
	no(ad.AllowMount, "copy mode only")
	no(ad.AllowHostPorts, "no --host-port")
	no(ad.AllowUnblock, "no unblocks")
	no(ad.AllowLearnMode, "no learn mode")
	if len(ad.RequireCopyFor) > 0 {
		out = append(out, "copy mode for "+strings.Join(firstN(ad.RequireCopyFor, 2), ", "))
	}
	if n := len(ad.EgressBlock); n > 0 {
		out = append(out, plural(int64(n), "blocked host", "blocked hosts"))
	}
	if n := len(ad.EgressAllowOnly); n > 0 {
		out = append(out, "only "+plural(int64(n), "allowed host", "allowed hosts"))
	}
	if ad.BlockLargeUploads {
		out = append(out, "large uploads blocked")
	}
	if r := ad.MaxResources; r != (config.SandboxResourcesConfig{}) {
		var caps []string
		if r.CPU != "" {
			caps = append(caps, r.CPU+" CPUs")
		}
		if r.Memory != "" {
			caps = append(caps, r.Memory+" memory")
		}
		out = append(out, "at most "+strings.Join(caps, " and "))
	}
	if len(ad.Locked) > 0 {
		out = append(out, "locked: "+strings.Join(ad.Locked, ", "))
	}
	return out
}

// Doctor is `sandbox doctor`.
func (a *App) RunDoctor(ctx context.Context, o DoctorOptions) error {
	a.defaults()
	if a.backendName() == sandboxbackend.Box {
		return a.runBoxDoctor(o)
	}
	rep := a.runDoctor(ctx)
	if o.Fix {
		outcomes, err := rep.ApplyFixes(ctx, func(c openshell.Check) (bool, error) {
			// A fix that restarts the gateway stops every sandbox running
			// on it, of every owner. Where the driver's stop keeps only
			// what was flushed (MicroVMs), with any running (or none
			// known) it is a no by default, and --yes takes that default.
			def := true
			if d, _ := openshell.LookupDriver(string(rep.Driver)); c.Fix.RestartsGateway && !d.StopFlushes {
				why, held := a.restartStops(ctx)
				if held != "" {
					// The restart's own gate refuses it under them.
					def = false
					if o.Output != OutputJSON {
						a.warn(c.Title + ": this restarts the OpenShell gateway, and " + held)
						if o.Yes {
							a.note("not fixed with --yes while OpenShell does not report every MicroVM sandbox on the gateway stopped")
						}
					}
				}
				if why != "" {
					def = false
					if o.Output != OutputJSON {
						a.warn(c.Title + ": " + why)
						if o.Yes {
							a.note("not fixed with --yes while sandboxes run on the gateway; stop them, or run `" + CommandName + " doctor --fix` on a terminal")
						}
					}
				}
			}
			if o.Output == OutputJSON {
				return o.Yes && def, nil
			}
			yes, err := a.ask(fmt.Sprintf("Fix %q: %s?", c.Title, c.Fix.Summary), def, o.Yes)
			if yes && err == nil {
				// A fix that starts or restarts the gateway waits for it.
				a.note(fmt.Sprintf("fixing %q…", c.Title))
			}
			return yes, err
		})
		if err != nil {
			return err
		}
		if o.Output != OutputJSON {
			// Named as the question named them (`Fix "Gateway": …?`), not
			// by their ids.
			for _, out := range outcomes {
				switch {
				case out.Applied:
					a.ok(fmt.Sprintf("fixed %q", out.Title))
				case out.Error != "":
					a.bad(fmt.Sprintf("could not fix %q: %s", out.Title, out.Error))
				case out.Skipped != "":
					a.warn(fmt.Sprintf("did not fix %q: %s", out.Title, out.Skipped))
				}
			}
		}
		restarted := false
		for _, out := range outcomes {
			if c := rep.Get(out.ID); out.Applied && c != nil && c.Fix != nil && c.Fix.RestartsGateway {
				restarted = true
			}
		}
		if restarted && a.Cfg != nil {
			// The daemon reconnects to a restarted gateway a few seconds
			// later; until then it says sandboxes are unavailable.
			if o.Output != OutputJSON {
				a.note("waiting for the DefenseClaw daemon to reconnect to the restarted gateway…")
			}
			a.waitReconnect(ctx)
		}
		if len(outcomes) > 0 {
			rep = a.runDoctor(ctx)
		}
	}
	refusal := a.doctorRunRefusal(ctx, rep)
	if o.Output == OutputJSON {
		_, off := sandboxesOff(rep)
		// One exit contract: a failed check exits 1 in either format, and so
		// do sandboxes that are off for the account on a managed computer, so
		// a script that checks the status alone is not told a host that
		// cannot run sandboxes is fine (GAP-0308, GAP-2036).
		if err := writeJSON(a.IO.Out, struct {
			OK bool `json:"ok"`
			// Ready is OK with sandboxes turned on (sandboxesOff), on a
			// machine where sandbox run does not refuse (doctorRunRefusal).
			Ready bool `json:"ready"`
			// OpenShellInstall is when setup offers the OpenShell install
			// (DoctorReport.OpenShellInstallNeeded), which the TUI presets.
			OpenShellInstall bool `json:"openshell_install"`
			// OpenShellUpgrade is when setup offers the in-place upgrade
			// of a supported OpenShell (DoctorReport.OpenShellUpgradeAvailable),
			// which the TUI shows with the install toggle off.
			OpenShellUpgrade bool `json:"openshell_upgrade"`
			// OpenShellInstallVersion is the release setup installs.
			OpenShellInstallVersion string `json:"openshell_install_version"`
			// Backend is the backend the report checks.
			Backend string `json:"backend"`
			*openshell.DoctorReport
		}{doctorOK(rep), rep.OK() && !off && refusal == nil, rep.OpenShellInstallNeeded(), rep.OpenShellUpgradeAvailable(), openshell.InstallerVersion,
			a.backendName(), rep}); err != nil {
			return err
		}
	} else {
		a.printDoctor(rep, refusal)
	}
	if !doctorOK(rep) {
		return &ExitError{Code: 1, Err: &Silent{Err: errors.New("sandbox doctor found problems")}}
	}
	return nil
}

// doctorOK is the doctor's exit contract: no check failed, and sandboxes are
// not off for the account by a managed reason (sandboxapi.Status.ManagedOff),
// which a run refuses whichever rows were skipped as not needed (GAP-2036).
func doctorOK(rep *openshell.DoctorReport) bool {
	return rep.OK() && rep.ManagedOffReason == ""
}

// waitReconnect waits, at most 30 s, while the daemon runs with sandboxes
// on but unavailable: after a gateway restart it reconnects on its own.
func (a *App) waitReconnect(ctx context.Context) {
	api, err := a.api()
	if err != nil {
		return
	}
	const wait, poll = 30 * time.Second, 2 * time.Second
	deadline := a.Now().Add(wait)
	for polls := 1; ; polls++ {
		if st, err := api.Status(ctx); err != nil || !st.Enabled || st.Available {
			return
		}
		// The polls bound the wait when the clock does not move.
		if a.Now().After(deadline) || time.Duration(polls)*poll >= wait || a.Sleep(ctx, poll) != nil {
			return
		}
	}
}

// doctorRunRefusal is what sandbox run refuses on this machine before it
// builds anything, asked the way run asks it (dockerDesktopRefusal, with
// the probe the Landlock row read): on a Mac whose gateway runs the docker
// driver on Docker Desktop, a Linux VM whose Landlock could not be checked
// left that row a warning and the doctor said ready, while every run was
// refused (rel-1-0-10:GAP-1746). nil elsewhere.
func (a *App) doctorRunRefusal(ctx context.Context, rep *openshell.DoctorReport) error {
	if rep.Driver != openshell.DriverDocker {
		return nil
	}
	probe := a.doctorLandlock
	if probe == nil {
		probe = a.DockerVMLandlock
	}
	return a.dockerDesktopRefusal(ctx, openshell.Driver{Name: rep.Driver}, nil, probe)
}

// landlockOnce is probe asked at most once: later calls get the first
// answer.
func landlockOnce(probe func(context.Context) (int, string, error)) func(context.Context) (int, string, error) {
	var (
		once   sync.Once
		abi    int
		kernel string
		err    error
	)
	return func(ctx context.Context) (int, string, error) {
		once.Do(func() { abi, kernel, err = probe(ctx) })
		return abi, kernel, err
	}
}

// printDoctor prints the checks and the verdict; refusal is what sandbox
// run refuses on this machine (doctorRunRefusal), which is not ready.
func (a *App) printDoctor(rep *openshell.DoctorReport, refusal error) {
	for _, c := range rep.Checks {
		var mark string
		switch c.Status {
		case openshell.StatusPass:
			mark = a.style("✓", ansiGreen)
		case openshell.StatusWarn:
			mark = a.style("⚠", ansiYellow)
		case openshell.StatusFail:
			mark = a.style("✗", ansiRed)
		default:
			mark = a.dim("-")
		}
		a.line(fmt.Sprintf("%s %-26s %s", mark, c.Title, c.Detail))
		if c.Fix != nil && c.Status != openshell.StatusPass {
			fix := c.Fix.Summary
			if c.Fix.Command != "" {
				fix += ": " + c.Fix.Command
			}
			if c.Fix.Automatic && c.Fix.Command != CommandName+" doctor --fix" {
				fix += "  (" + CommandName + " doctor --fix)"
			}
			a.line("  " + a.dim("→ "+fix))
		}
	}
	// The last line is the verdict, a failing one too (it ended on the
	// last check's line, with only the exit status to tell).
	a.println()
	why, off := sandboxesOff(rep)
	failed := failedChecks(rep)
	setupChanging := rep.Get(CheckIDManagedRuntime)
	switch {
	case off && failed == 1 && setupChanging != nil && setupChanging.Status == openshell.StatusFail && setupChanging.Detail == sandboxrelay.UnavailableSetupChanging:
		a.warn("not ready for sandboxes yet: " + why)
	case rep.ManagedOffReason != "":
		// The reason sandbox run refuses with, whatever the rows say.
		a.bad("not ready for sandboxes: " + rep.ManagedOffReason)
	case off && failed == 0:
		a.warn("not ready for sandboxes yet: " + why)
	case failed > 0:
		a.bad("not ready for sandboxes: " + plural(int64(failed), "check", "checks") + " failed")
	case refusal != nil:
		// The run's words, the reason and its way on (the Landlock row's
		// fix is the doctor's own).
		a.warn("not ready for sandboxes yet: sandbox run refuses on this machine: " + refusal.Error())
	default:
		a.ok("ready for sandboxes")
	}
}

// failedChecks counts the checks of rep that failed.
func failedChecks(rep *openshell.DoctorReport) int {
	n := 0
	for _, c := range rep.Checks {
		if c.Status == openshell.StatusFail {
			n++
		}
	}
	return n
}

// sandboxesOff reports a daemon whose sandboxes are turned off, a managed
// setup change that has not finished, or sandboxes off for the account by a
// managed reason (DoctorReport.ManagedOffReason): a run refuses in each state.
func sandboxesOff(rep *openshell.DoctorReport) (string, bool) {
	if c := rep.Get(CheckIDManagedRuntime); c != nil && c.Status == openshell.StatusFail && c.Detail == sandboxrelay.UnavailableSetupChanging {
		return c.Detail, true
	}
	if rep.ManagedOffReason != "" {
		return rep.ManagedOffReason, true
	}
	c := rep.Get(CheckIDDaemon)
	if c == nil || c.Status != openshell.StatusWarn {
		return "", false
	}
	why := c.Detail
	if c.Fix != nil && c.Fix.Command != "" {
		why += " (" + c.Fix.Command + ")"
	}
	return why, true
}
