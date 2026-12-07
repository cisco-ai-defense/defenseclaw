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

package manager

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/safefile"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/packs"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/workspace"
	"github.com/defenseclaw/defenseclaw/internal/sandboxauth"
)

const (
	recordVersion = 1
	recordDirName = "manager"
	// recordMaxBytes bounds one record file, read and written alike: save
	// refuses a record a restart could not read back.
	recordMaxBytes = 8 << 20
)

// runFlags are the `sandbox run` inputs a sandbox was created with. They
// are kept so the sandbox's policy can be re-resolved against the current
// configuration (an administrator change applies to running sandboxes).
type runFlags struct {
	Pack      string   `json:"pack,omitempty"`
	Profile   string   `json:"profile,omitempty"`
	Copy      bool     `json:"copy,omitempty"`
	Safe      bool     `json:"safe,omitempty"`
	Yolo      bool     `json:"yolo,omitempty"`
	Unmask    []string `json:"unmask,omitempty"`
	HostPorts []int    `json:"host_ports,omitempty"`
	NoMCP     bool     `json:"no_mcp,omitempty"`
	Learn     bool     `json:"learn,omitempty"`
	CPU       string   `json:"cpu,omitempty"`
	Memory    string   `json:"memory,omitempty"`
	Context   []string `json:"context,omitempty"`
	// ProcessTree is --process-tree.
	ProcessTree bool `json:"process_tree,omitempty"`
	// RepoPolicy is the project's repository policy as the create read it:
	// the sandbox keeps it, so an edit made during a session applies from
	// the next run on.
	RepoPolicy *packs.RepoPolicy `json:"repo_policy,omitempty"`
}

// gatewayFacts are what the gateway a sandbox runs on adds to its policy
// resolution: its port, reserved like DefenseClaw's own listeners, and its
// compute driver, which may be unable to mount the project.
type gatewayFacts struct {
	Port   int
	Driver openshell.Driver
}

func (f runFlags) packs(harness, project string, gw gatewayFacts) packs.Flags {
	return packs.Flags{
		Pack: f.Pack, Harness: harness, Project: project, Profile: f.Profile, Copy: f.Copy, Safe: f.Safe,
		Yolo: f.Yolo, Unmask: f.Unmask, HostPorts: f.HostPorts, NoMCP: f.NoMCP, Learn: f.Learn,
		CPU: f.CPU, Memory: f.Memory, OpenShellGatewayPort: gw.Port, MountUnsupported: gw.Driver.MountRefusal,
		ProcessTree: f.ProcessTree, RepoPolicy: f.RepoPolicy,
	}
}

// record is the daemon's durable state of one sandbox, kept under
// <data_dir>/sandboxes/manager/<name>.json (owner-only). Secrets are never
// stored: the ingress token lives only as a hash in the binding store and
// in the OpenShell provider, and the egress proxy credential is recovered
// from the sandbox's own environment.
type record struct {
	Version     int       `json:"version"`
	Name        string    `json:"name"`
	ID          string    `json:"id,omitempty"`
	Harness     string    `json:"harness"`
	BindingID   string    `json:"binding_id"`
	Owner       string    `json:"owner"`
	Project     string    `json:"project,omitempty"`
	Flags       runFlags  `json:"flags"`
	WorkdirMode string    `json:"workdir_mode"`
	Workdir     string    `json:"workdir"`
	CreatedAt   time.Time `json:"created_at"`

	Pack        string `json:"pack,omitempty"`
	PackDigest  string `json:"pack_digest,omitempty"`
	Profile     string `json:"profile"`
	NetworkMode string `json:"network_mode,omitempty"`
	Approvals   string `json:"approvals,omitempty"`
	Yolo        bool   `json:"yolo"`

	Image          string `json:"image"`
	ImageID        string `json:"image_id,omitempty"`
	HarnessVersion string `json:"harness_version,omitempty"`
	HookContract   string `json:"hook_contract,omitempty"`
	TamperTier     string `json:"tamper_tier,omitempty"`

	// RegistrationID is the managed gateway registration of a sandbox a
	// managed host's daemon created (empty outside managed mode). What the
	// registration resolved (the guardrail profile, provisional, the
	// digest) is the daemon's (daemonRegistration), which the manager asks
	// (ProfileLookup); records written before carry it unread.
	RegistrationID string `json:"registration_id,omitempty"`

	// Driver is the compute driver of the gateway the sandbox was created
	// on (openshell.ComputeDriver). Empty in records from before it was
	// kept, which were all made on docker (openshell.LookupDriver).
	Driver string `json:"driver,omitempty"`
	// DriverReason is why the sandbox runs on Driver on a managed host
	// (openshell.DriverReason*: configured, kvm_available, or the KVM
	// probe's reason when the docker fallback replaced the MicroVM driver);
	// empty outside managed mode. A sandbox never switches driver.
	DriverReason string `json:"driver_reason,omitempty"`
	// RunImage and RunImageID are the image the sandbox's template names
	// when that is not Image: on a driver that bakes the per-run files into
	// an image (openshell.Driver.RunFilesInImage), the run image, or an
	// alias of Image, under the driver's ImageRepository.
	RunImage   string `json:"run_image,omitempty"`
	RunImageID string `json:"run_image_id,omitempty"`
	// Hostname is the sandbox's own hostname, as the workload check after
	// ready read it: connections to it are the sandbox's own.
	Hostname string `json:"hostname,omitempty"`
	// Verify is what the workload check after ready expects of the
	// sandbox, recorded once at create from what the create delivered.
	// A start compares with it, never with a fresh render, so an upgrade
	// that changes a hook does not refuse the sandboxes made before it.
	Verify *verifyRecord `json:"verify,omitempty"`

	// TokenDelivery is how the sandbox received its ingress token
	// (sandbox.openshell.token_delivery at create).
	TokenDelivery string `json:"token_delivery,omitempty"`

	// Gateway, GatewayEndpoint and GatewayWorkspace say where the sandbox
	// lives: the gateway registration, its endpoint and the OpenShell
	// workspace (a sandbox adopted without a record learns them once
	// reconciliation finds it). While DefenseClaw is connected to another gateway or
	// workspace, not finding the sandbox proves nothing, so it is not
	// released (see gatewayElsewhere).
	Gateway          string `json:"gateway,omitempty"`
	GatewayEndpoint  string `json:"gateway_endpoint,omitempty"`
	GatewayWorkspace string `json:"gateway_workspace,omitempty"`

	CredentialProfile string `json:"credential_profile,omitempty"`
	BedrockRegion     string `json:"bedrock_region,omitempty"`
	HostMintedBedrock bool   `json:"host_minted_bedrock,omitempty"`
	// LLMDigest is the credentialDigest of the model credential DefenseClaw
	// last gave the sandbox's model provider, never the value: OpenShell
	// does not return a provider's values, so a start compares the caller's
	// key with it (refreshModelCredential).
	LLMDigest string   `json:"llm_digest,omitempty"`
	Providers []string `json:"providers,omitempty"`
	// ProviderEndpoints are what the sandbox's --llm and --credential
	// providers open directly, around the egress proxy; every later policy
	// resolution judges them again. DetachedProviders are the providers
	// detached from the sandbox because the policy now refuses their
	// endpoints (enforceProviderEndpoints).
	ProviderEndpoints []providerEndpoint `json:"provider_endpoints,omitempty"`
	DetachedProviders []string           `json:"detached_providers,omitempty"`
	// Credentials are the --credential bindings (names and endpoints, never
	// values), and HostPorts the --host-port ports the policy accepted, at
	// create: shown with the sandbox, since a resume keeps them.
	Credentials []sandboxapi.CredentialGrant `json:"credentials,omitempty"`
	HostPorts   []int                        `json:"host_ports,omitempty"`
	// EgressUser is the proxy credential's username (the password is in
	// the sandbox environment only).
	EgressUser string `json:"egress_user,omitempty"`

	// Phase is the last lifecycle phase recorded for the sandbox, so a
	// restarted daemon reports the transition it observes. PhaseReason is
	// why it is in the error phase, in words (errorPhaseReason).
	Phase       string `json:"phase,omitempty"`
	PhaseReason string `json:"phase_reason,omitempty"`
	// PlacePhase is the last phase the sandbox's own place said of it, and
	// PlacePhaseOf that place (its recordPlace then): a phase given while
	// DefenseClaw was connected there, or a read of it (proveGuests). It
	// outlives a daemon restart and a later read that failed: a guest
	// whose place's last word is that it holds no compute (stopped,
	// deleted, missing) stays released while that place cannot be read
	// (provenPhase, GAP-1176). A start there later is a new word, read
	// once the place answers.
	PlacePhase   string `json:"place_phase,omitempty"`
	PlacePhaseOf string `json:"place_phase_of,omitempty"`
	// ReadyAt is when DefenseClaw saw the sandbox become ready (zero while
	// it is not): a restarted daemon that finds it still ready reports its
	// uptime from then. OpenShell 0.1.1 reports no transition times.
	ReadyAt time.Time `json:"ready_at,omitempty"`
	// UnflushedAt is when the MicroVM last went down without DefenseClaw
	// stopping it, so without a flush: what it wrote in its last seconds
	// may be missing, empty or cut short (GAP-0367).
	UnflushedAt time.Time `json:"unflushed_at,omitzero"`
	// StoppedAt is when the sandbox stopped running, by a stop or because
	// its main process ended (completed); zero while it is in another
	// phase. delete_stopped_after counts from it (deleteExpired).
	StoppedAt time.Time `json:"stopped_at,omitzero"`
	// SessionYolo is the skip-permissions mode the session that began at
	// ReadyAt was launched with (launchYolo then); nil while the sandbox
	// is not ready.
	SessionYolo *bool `json:"session_yolo,omitempty"`
	// Sessions counts the transitions to ready DefenseClaw saw (a create,
	// every start, one outside DefenseClaw a restarted daemon finds): an
	// accept names the session it reviewed (Manager.Accept). A restarted
	// daemon that finds the sandbox still ready counts nothing.
	Sessions int `json:"sessions,omitempty"`
	// SessionRelease is the OpenShell release of the gateway when the
	// latest session began: the sandbox runs that release's supervisor
	// until it stops (openshell.SupportedMin). Empty in records from before
	// it was kept, whose sessions all began on an older release.
	SessionRelease string `json:"session_release,omitempty"`
	// OldSupervisorNetworkClosed records that DefenseClaw withdrew the
	// network rules and providers of a live legacy guest (oldSupervisorLive),
	// confirmed loaded: what it added, not a containment of the old broker
	// (GAP-0831). The next successful start restores only its create-time
	// policy, after OpenShell has replaced that supervisor; it survives a
	// daemon restart.
	OldSupervisorNetworkClosed bool `json:"old_supervisor_network_closed,omitempty"`
	// OldSupervisorProviders are the providers DefenseClaw detached while
	// closing that legacy VM's direct network routes. They are restored only
	// after a new supervisor is ready, and only if current policy allows them.
	OldSupervisorProviders []string `json:"old_supervisor_providers,omitempty"`
	// OldSupervisorNetworkRestore says the next session must get its
	// create-time network back. DefenseClaw records it before it changes
	// any provider or rule of a legacy guest, so a withdrawal cut short
	// after a change (a policy OpenShell did not load, a record that could
	// not be saved) still has the next start restore it.
	OldSupervisorNetworkRestore bool `json:"old_supervisor_network_restore,omitempty"`
	// Contained is why DefenseClaw keeps running, contained, a MicroVM it
	// had to stop on its own (a hook alarm, repeated foreign network rules,
	// a lost listener, a revoked registration, a start that failed) but
	// could not stop without losing what its guest had not synced
	// (containUnsynced, GAP-0902). Its network is withdrawn as a legacy
	// guest's is (the OldSupervisor fields), it is reported unprotected and
	// no new sandbox runs while it lives (containedLive); the next
	// successful start restores its create-time network and clears it.
	Contained string `json:"contained,omitempty"`
	// HookCounts are the hook counters as the daemon last kept them
	// (keepHookCounts): a restarted daemon goes on from them. Copies of a
	// record share them, so they are replaced, never changed in place.
	HookCounts *hookCounts `json:"hook_counts,omitempty"`
	// Cursor resumes the WatchSandbox stream.
	Cursor string `json:"cursor,omitempty"`
	// HostAlias is what OpenShell last reported of host.openshell.internal
	// in the sandbox (noteSyntheticAddress): a watch resumed at Cursor
	// starts past that report.
	HostAlias *hostAliasRecord `json:"host_alias,omitempty"`
	// Unblocks are sandbox-scoped egress unblock patterns.
	Unblocks []string `json:"unblocks,omitempty"`
	// Approved are the hosts off the allowlist the user approved for the
	// sandbox's session when it asked (approveProxyAsk).
	Approved []string `json:"approved,omitempty"`
	// ApprovedRules are the triaged OpenShell rules (allow_*) approvals
	// applied, each with who approved it: automatic (triage, on its own, for
	// any part of the rule) or operator (the user, for all of it, whose
	// approval stays with the rule; see noteApprovedRule). A rule
	// DefenseClaw approved on its own is removed once the policy would no
	// longer approve it on its own (enforceApprovedRules). The map is
	// replaced, never changed in place.
	ApprovedRules map[string]string `json:"approved_rules,omitempty"`

	Workspace *sandboxapi.WorkspaceSummary `json:"workspace,omitempty"`
	MCP       *sandboxapi.MCPSummary       `json:"mcp,omitempty"`
	// RunConfig renders the per-run harness files again on start (nil for
	// a harness without them).
	RunConfig *runConfigRecord `json:"run_config,omitempty"`
	// Resources are the limits the sandbox's template got at create (an
	// empty field is unlimited); nil in records from before they were kept.
	Resources  *packs.Resources       `json:"resources,omitempty"`
	Violations []sandboxapi.Violation `json:"violations,omitempty"`
	Warnings   []string               `json:"warnings,omitempty"`

	// Guard is the nested-repository guard state of the current session
	// (mount mode). Copies of a record share it, so it is replaced, never
	// changed in place.
	Guard *guardRecord `json:"guard,omitempty"`

	// Accepted records that the user kept the changes made on top of the
	// mounted project's current pre-session snapshot (Manager.Accept): the
	// next start takes a fresh snapshot instead of keeping this one for
	// undo. It names the snapshot, so it never applies to another one, and
	// the next start drops it. It is replaced, never changed in place.
	Accepted *acceptedSnapshot `json:"accepted,omitempty"`

	// Retained marks a sandbox that is gone (deleted with --keep-snapshot,
	// or outside DefenseClaw) whose record is kept only for its
	// pre-session snapshot: undo, review and delete still reach it.
	Retained bool `json:"retained,omitempty"`
}

// verifyRecord is what the workload check after ready expects to find in a
// sandbox: the identity the workload runs as, and each file DefenseClaw
// delivered that the agent must not be able to change (the hook
// entrypoints, the per-run files). It is replaced, never changed in place.
type verifyRecord struct {
	UID   int          `json:"uid"`
	GID   int          `json:"gid"`
	Files []verifyFile `json:"files,omitempty"`
	// LocalhostResolver marks a MicroVM created with DefenseClaw's guest
	// localhost check: every check of it runs the image's pinned resolver
	// caller. A MicroVM recorded before (DefenseClaw 1.0.7 and earlier) has
	// no caller in its image; its create passed the hook-fire MicroVM
	// verdict instead, and its starts keep that check. Kept for those
	// sandboxes while 1.0.x upgrades from 1.0.7 are supported.
	LocalhostResolver bool `json:"localhost_resolver,omitempty"`
}

// verifyFile is one file the workload check proves unchanged.
type verifyFile struct {
	// Path is the file's absolute path in the sandbox.
	Path string `json:"path"`
	// SHA256 is the hex digest of its content.
	SHA256 string `json:"sha256"`
	// UID and GID own it, and Mode holds its permission bits (0o644).
	UID  int    `json:"uid"`
	GID  int    `json:"gid"`
	Mode uint32 `json:"mode"`
	// ReadOnlyMount marks a file bind-mounted read-only from the host (a
	// docker run file). The host user who wrote it owns it, and that is
	// the workload's uid, so the read-only mount, not its owner, keeps the
	// agent from changing it.
	ReadOnlyMount bool `json:"read_only_mount,omitempty"`
}

type recordStore struct {
	dir string
	// beforeWrite, when set (tests), runs before each record is written.
	beforeWrite func(name string)
}

func newRecordStore(dataDir string) recordStore {
	return recordStore{dir: filepath.Join(dataDir, "sandboxes", recordDirName)}
}

func (s recordStore) path(name string) (string, error) {
	if !openshell.ValidSandboxName(name) {
		return "", fmt.Errorf("invalid sandbox name %q", name)
	}
	return filepath.Join(s.dir, name+".json"), nil
}

func (s recordStore) save(r *record) error {
	p, err := s.path(r.Name)
	if err != nil {
		return err
	}
	r.Version = recordVersion
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	if len(data)+1 > recordMaxBytes {
		// A restart would skip the file and adopt the sandbox without its
		// run flags; keep the last record that fits instead.
		return fmt.Errorf("the record of sandbox %s would be %d bytes, more than the %d a restart reads back", r.Name, len(data)+1, recordMaxBytes)
	}
	if s.beforeWrite != nil {
		s.beforeWrite(r.Name)
	}
	return safefile.WritePrivate(p, append(data, '\n'))
}

func (s recordStore) remove(name string) error {
	p, err := s.path(name)
	if err != nil {
		return err
	}
	if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

func (s recordStore) has(name string) bool {
	p, err := s.path(name)
	if err != nil {
		return false
	}
	_, err = os.Lstat(p)
	return err == nil
}

// NoSandboxState reports whether dataDir holds no sandbox state at all: no
// record entry of any kind (a valid record, a malformed or oversized one, a
// directory or link named like one) and no leftover sandbox or snapshot
// directory. It answers false when it cannot tell, such as for a folder it
// cannot read, so a caller that acts on "none" never acts on a guess
// (GAP-0917). A missing folder is none.
func NoSandboxState(dataDir string) bool {
	// Every sub-folder of sandboxes/ but the records, and every entry of
	// snapshots/, may be an interrupted create or delete (OrphanedSandboxData).
	leftover := func(dir string, skip string) bool {
		entries, err := os.ReadDir(dir)
		if errors.Is(err, fs.ErrNotExist) {
			return false
		}
		if err != nil {
			return true
		}
		for _, e := range entries {
			if e.Name() != skip && !e.Type().IsRegular() {
				return true
			}
		}
		return false
	}
	if leftover(filepath.Join(dataDir, "sandboxes"), recordDirName) || leftover(filepath.Join(dataDir, orphanSnapshotsDir), "") {
		return false
	}
	entries, err := os.ReadDir(filepath.Join(dataDir, "sandboxes", recordDirName))
	if errors.Is(err, fs.ErrNotExist) {
		return true
	}
	if err != nil {
		return false
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".json") {
			return false
		}
	}
	return true
}

// OrphanedSandboxData lists the sandboxes that have data under
// <data_dir>/sandboxes/<name> (mount state and masks, copy-mode state, run
// files, a kept run log, kept destinations) or a pre-session snapshot under
// <data_dir>/snapshots/<name> (with its refs in the project) but no daemon
// record: an interrupted create or delete left it.
// RemoveOrphanedSandboxData removes it.
func OrphanedSandboxData(dataDir string) []string {
	records := newRecordStore(dataDir)
	seen := map[string]bool{}
	var out []string
	for _, root := range []string{"sandboxes", orphanSnapshotsDir} {
		entries, err := os.ReadDir(filepath.Join(dataDir, root))
		if err != nil {
			continue
		}
		for _, e := range entries {
			name := e.Name()
			if !e.IsDir() || name == recordDirName || seen[name] || !openshell.ValidSandboxName(name) || records.has(name) {
				continue
			}
			seen[name] = true
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// orphanSnapshotsDir is where package workspace keeps the pre-session
// snapshots, one directory per sandbox name.
const orphanSnapshotsDir = "snapshots"

// orphanSnapshotTimeout bounds the removal of an orphaned snapshot, which
// deletes its refs in the project with git.
const orphanSnapshotTimeout = 2 * time.Minute

// RemoveOrphanedSandboxData releases and removes the data an orphaned
// sandbox left (see OrphanedSandboxData): its mount pins and mask files,
// its pre-session snapshot and the refs it holds in the project, its
// copy-mode state, its run files and a kept run log, then the directory. A
// sandbox the daemon still records is refused, and a directory that holds
// anything else is left in place.
func RemoveOrphanedSandboxData(dataDir, name string) error {
	if !openshell.ValidSandboxName(name) || name == recordDirName {
		return fmt.Errorf("invalid sandbox name %q", name)
	}
	if newRecordStore(dataDir).has(name) {
		return fmt.Errorf("sandbox %s is still recorded; delete it with `defenseclaw sandbox delete %s`", name, name)
	}
	var errs []error
	keep := func(err error) {
		if err != nil && !errors.Is(err, openshell.ErrInvalidName) {
			errs = append(errs, err)
		}
	}
	keep(workspace.ReleaseMount(dataDir, name))
	ctx, cancel := context.WithTimeout(context.Background(), orphanSnapshotTimeout)
	defer cancel()
	if err := workspace.DeleteSnapshot(ctx, dataDir, name); !errors.Is(err, workspace.ErrSnapshotNotFound) {
		keep(err)
	}
	keep(workspace.DeleteCopy(dataDir, name))
	dir := filepath.Join(dataDir, "sandboxes", name)
	keep(os.RemoveAll(filepath.Join(dir, runConfigDirName)))
	keep(os.RemoveAll(filepath.Join(dir, runLogDirName)))
	keep(removeIfExists(filepath.Join(dir, destinationsFile)))
	if err := os.Remove(dir); err != nil && !errors.Is(err, fs.ErrNotExist) {
		errs = append(errs, fmt.Errorf("%s holds files DefenseClaw did not write there; it is left in place", dir))
	}
	return errors.Join(errs...)
}

// removeIfExists removes a file, which may be gone already.
func removeIfExists(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// RecordedSandbox is a sandbox the daemon keeps a record of under a data
// dir (RecordedSandboxes).
type RecordedSandbox struct {
	Name string
	// Retained marks a sandbox that is gone, whose record keeps only its
	// pre-session snapshot.
	Retained bool
	// Images are the images it was created from, by tag and by ID: its
	// overlay image and, on a driver sent its own image names, the run
	// image or alias it boots. Empty ones are left out.
	Images []string
}

// RecordedSandboxes lists the sandboxes recorded under dataDir, for sandbox
// teardown while the daemon is not running (RemoveSandboxState).
// Unreadable records are left out.
func RecordedSandboxes(dataDir string) []RecordedSandbox {
	recs, _ := newRecordStore(dataDir).loadAll()
	out := make([]RecordedSandbox, 0, len(recs))
	for _, r := range recs {
		rs := RecordedSandbox{Name: r.Name, Retained: r.Retained}
		for _, ref := range []string{r.Image, r.ImageID, r.RunImage, r.RunImageID} {
			if ref != "" {
				rs.Images = append(rs.Images, ref)
			}
		}
		out = append(out, rs)
	}
	return out
}

// RemoveSandboxState is the local half of the daemon's delete (cleanup and
// deleteRetained) for a sandbox that is gone from the OpenShell gateway
// while the daemon is not running: sandbox teardown deletes it there
// directly, and turns sandbox.enabled off, so no daemon would reconcile
// it later. It releases a live mount (the protection pins PlanMount set in
// the project's .git, and the mask files), deletes the pre-session snapshot
// and its refs or the copy-mode state, the run files, a kept run log and the
// ingress binding, then the record and the sandbox directory. The gateway
// side (the sandbox, its providers) is the caller's, and so is making sure
// no daemon runs on dataDir. Every step is attempted and the errors are
// joined; the record stays while one failed, so a retry finds the sandbox
// again.
func RemoveSandboxState(ctx context.Context, dataDir, name string) error {
	if !openshell.ValidSandboxName(name) || name == recordDirName {
		return fmt.Errorf("invalid sandbox name %q", name)
	}
	store := newRecordStore(dataDir)
	var rec record
	if p, err := store.path(name); err == nil {
		data, err := safefile.ReadRegularFileBounded(p, recordMaxBytes)
		switch {
		case err == nil:
			if err := json.Unmarshal(data, &rec); err != nil || rec.Name != name {
				return fmt.Errorf("sandbox record %s is malformed; it is left in place", name)
			}
		case !errors.Is(err, fs.ErrNotExist):
			return fmt.Errorf("sandbox record %s: %w", name, err)
		}
	}
	var errs []error
	keep := func(err error) {
		if err != nil && !errors.Is(err, openshell.ErrInvalidName) && !errors.Is(err, workspace.ErrSnapshotNotFound) &&
			!errors.Is(err, workspace.ErrCopyNotFound) {
			errs = append(errs, err)
		}
	}
	keep(workspace.ReleaseMount(dataDir, name))
	keep(workspace.DeleteSnapshot(ctx, dataDir, name))
	keep(workspace.DeleteCopy(dataDir, name))
	dir := filepath.Join(dataDir, "sandboxes", name)
	keep(os.RemoveAll(filepath.Join(dir, runConfigDirName)))
	keep(os.RemoveAll(filepath.Join(dir, runLogDirName)))
	keep(removeIfExists(filepath.Join(dir, destinationsFile)))
	if rec.BindingID != "" {
		keep(revokeStoredBinding(dataDir, rec.BindingID))
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	if err := store.remove(name); err != nil {
		return err
	}
	if err := os.Remove(dir); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%s holds files DefenseClaw did not write there; it is left in place", dir)
	}
	return nil
}

// revokeStoredBinding revokes an ingress binding in dataDir's binding store
// directly (the daemon is not running); one already gone is no error.
func revokeStoredBinding(dataDir, id string) error {
	store, err := sandboxauth.OpenFileStore(sandboxauth.DefaultStorePath(dataDir), sandboxauth.WithRefreshInterval(0))
	if err != nil {
		return fmt.Errorf("open the ingress binding store: %w", err)
	}
	if err := store.Revoke(id); err != nil && !errors.Is(err, sandboxauth.ErrNotFound) {
		return fmt.Errorf("revoke the ingress binding %s: %w", id, err)
	}
	return nil
}

type recordLoad struct {
	records     []*record
	errs        []error
	failedNames map[string]bool
	unavailable bool
}

// loadAll reads every record; unreadable files are reported and skipped.
// Callers that also route names use loadAllDetailed so skipped files still
// reserve their names and a failed ReadDir holds every name.
func (s recordStore) loadAll() ([]*record, []error) {
	loaded := s.loadAllDetailed()
	return loaded.records, loaded.errs
}

func (s recordStore) loadAllDetailed() recordLoad {
	if err := safefile.ValidatePrivateDirectory(s.dir); errors.Is(err, fs.ErrNotExist) {
		return recordLoad{}
	} else if err != nil {
		return recordLoad{errs: []error{err}, unavailable: true}
	}
	entries, err := os.ReadDir(s.dir)
	if errors.Is(err, fs.ErrNotExist) {
		return recordLoad{}
	}
	if err != nil {
		return recordLoad{errs: []error{err}, unavailable: true}
	}
	loaded := recordLoad{failedNames: map[string]bool{}}
	for _, e := range entries {
		name, ok := strings.CutSuffix(e.Name(), ".json")
		if !ok || !openshell.ValidSandboxName(name) {
			continue
		}
		if e.IsDir() {
			loaded.errs = append(loaded.errs, fmt.Errorf("sandbox record %s is a directory", name))
			loaded.failedNames[name] = true
			continue
		}
		data, err := safefile.ReadRegularFileBounded(filepath.Join(s.dir, e.Name()), recordMaxBytes)
		if err != nil {
			loaded.errs = append(loaded.errs, fmt.Errorf("sandbox record %s: %w", name, err))
			loaded.failedNames[name] = true
			continue
		}
		var r record
		if err := json.Unmarshal(data, &r); err != nil || r.Name != name {
			loaded.errs = append(loaded.errs, fmt.Errorf("sandbox record %s is malformed", name))
			loaded.failedNames[name] = true
			continue
		}
		loaded.records = append(loaded.records, &r)
	}
	sort.Slice(loaded.records, func(i, j int) bool { return loaded.records[i].Name < loaded.records[j].Name })
	return loaded
}
