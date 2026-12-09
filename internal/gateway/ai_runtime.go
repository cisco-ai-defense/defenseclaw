// Copyright 2026 Cisco Systems, Inc. and its affiliates
// Copyright (c) 2026 Mike Storm. All rights reserved.
//
// Derived from ShadowClaw -- Universal Shadow AI Detector, by Mike Storm,
// Distinguished Engineer, CCIE Security 13847. Reimplemented in Go and
// absorbed into the DefenseClaw gateway; see NOTICE for the modifications.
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

package gateway

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"runtime"
	"sort"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/inventory"
	"github.com/defenseclaw/defenseclaw/internal/managed"
	"github.com/defenseclaw/defenseclaw/internal/observability/pipeline"
	"github.com/defenseclaw/defenseclaw/internal/sensor"
	"github.com/defenseclaw/defenseclaw/internal/sensor/acquire"
	"github.com/defenseclaw/defenseclaw/internal/sensor/correlate"
	"github.com/defenseclaw/defenseclaw/internal/sensor/procprobe"
)

// aiDiscoveryPartialResult is the summary value the inventory scanner writes
// when a scan could not complete.
const aiDiscoveryPartialResult = "partial"

// aiRuntimeHealthInterval is how often the health record is refreshed while
// the planes run. It is independent of the poll interval so a long poll
// interval does not make the subsystem look stalled.
const aiRuntimeHealthInterval = 10 * time.Second

// aiRuntimeShutdownGrace bounds how long shutdown waits for a poll already in
// flight. Longer than any healthy acquisition, short enough that a stuck one
// does not hold the whole gateway open.
const aiRuntimeShutdownGrace = 15 * time.Second

// discoveryCorrelationSource adapts the continuous discovery service to the
// join's snapshot interface.
//
// It reports staleness and completeness rather than only the signals, because
// "the scanner has not produced a snapshot yet" and "the scanner ran and found
// nothing" are the two readings the join must never confuse.
type discoveryCorrelationSource struct{ sidecar *Sidecar }

// CorrelationSnapshot implements sensor.InventoryProvider.
func (d discoveryCorrelationSource) CorrelationSnapshot() correlate.Snapshot {
	service := d.sidecar.aiDiscoverySnapshot()
	if service == nil {
		// Discovery is disabled or has not started. An empty snapshot with no
		// scan time is exactly the unobserved case, which changes no score in
		// either direction.
		return correlate.Snapshot{}
	}
	report := service.Snapshot()
	// A partial scan hit a traversal budget or a permission error, so it cannot
	// conclude that anything is absent. The join treats that as unobserved
	// rather than as disagreement.
	return correlate.Snapshot{
		Signals:  report.Signals,
		ScanTime: report.Summary.ScannedAt,
		Complete: report.Summary.Result != aiDiscoveryPartialResult,
	}
}

// detachAIRuntime drops the runtime service from both the sidecar and the API
// server, so nothing can reach a stopped set of planes.
//
// Turning the feature off has to remove the capability, not just the label.
// A stale pointer here means POST /runtime/scan still reads argv and sockets
// on a host whose operator disabled exactly that.
func (s *Sidecar) detachAIRuntime() {
	s.aiRuntimeMu.Lock()
	s.aiRuntime = nil
	s.aiRuntimeMu.Unlock()
	s.apiSnapshot().SetAIRuntimeService(nil)
}

// runAIRuntime starts the AI Discovery runtime planes when enabled.
func (s *Sidecar) runAIRuntime(ctx context.Context) error {
	// One snapshot, read twice. currentConfig() reads atomically each call, so
	// taking it again below could hand the sensor the home list of one config
	// and the plane settings of another if a reload lands between the two --
	// and the health details would describe only the first.
	activeConfig := s.currentConfig()
	runtimeConfig := activeConfig.AIDiscovery.Runtime
	if !runtimeConfig.Enabled {
		// Detach before parking. On a hot reload from enabled to disabled the
		// old poll loop stops, but the service pointer would otherwise stay
		// reachable: GET would keep reporting the planes enabled and POST
		// /runtime/scan would keep polling it -- reading argv and sockets
		// after the operator switched the feature off.
		s.detachAIRuntime()
		s.health.SetAIRuntime(StateDisabled, "", nil)
		<-ctx.Done()
		return ctx.Err()
	}

	acquirer := ownAccountProcesses(activeConfig, chooseAcquirer(ctx, activeConfig))
	if acquirer.Brokered() {
		defer inventory.SetProcessAccountLookup(brokeredProcessAccounts(ctx, acquirer))()
	}
	service, err := sensor.New(sensor.Options{
		Config:       runtimeConfig,
		SecureClient: activeConfig.SecureClientIntegration(),
		Acquirer:     acquirer,
		Inventory:    discoveryCorrelationSource{sidecar: s},
		// The hook ring labels hook_seen only where hooks are machine policy.
		ManagedHooks: managed.IsManagedEnterprise(activeConfig.DeploymentMode),
		RuntimeLifecycleCountsOnly: acquirer.Brokered() || activeConfig.StandaloneEnterprise() ||
			managed.IsManagedEnterprise(activeConfig.DeploymentMode) || ManagedEnterpriseActive(),
		// The same home list the inventory scanner walks. Under launchd or a
		// Windows service the daemon's own $HOME is not a real user's, so the
		// host plane would watch the wrong paths without this; in
		// managed_enterprise the hook-enumerator already populates it from the
		// eligible-users enumeration that renders targets.yaml.
		HomeDirs: aiRuntimeHomeDirs(activeConfig, runtime.GOOS == "linux" && os.Geteuid() == 0 && !acquirer.Brokered()),
		Owners:   s.aiRuntimeOwnerLookups(activeConfig),
	})
	if err != nil {
		// A platform with no backend is a hard stop rather than a degraded
		// start: a detector that reports nothing on an unknown platform is
		// indistinguishable from one watching a quiet host.
		s.health.SetAIRuntime(StateError, err.Error(), nil)
		return fmt.Errorf("ai runtime: %w", err)
	}
	s.aiRuntimeMu.Lock()
	s.aiRuntime = service
	s.aiRuntimeMu.Unlock()
	// The API server is constructed in its own goroutine and wires whatever
	// services exist at that moment. This one is created here, asynchronously,
	// so it has to push itself in rather than wait to be collected -- otherwise
	// the endpoint reports the planes disabled for as long as the process
	// lives, which is indistinguishable from an operator having turned them
	// off. runAPI's own wiring covers the reverse order.
	s.apiSnapshot().SetAIRuntimeService(service)

	s.health.SetAIRuntime(StateStarting, "", map[string]interface{}{
		"planes":             runtimeConfig.EffectivePlanes(),
		"poll_interval_s":    int(runtimeConfig.EffectivePollInterval().Seconds()),
		"min_risk_to_report": runtimeConfig.EffectiveMinRisk(),
		"host_plane":         runtimeConfig.EnableHostPlane,
		"dns_capture":        runtimeConfig.DNSCapture,
		"correlate":          runtimeConfig.CorrelationEnabled(),
	})

	errCh := make(chan error, 1)
	go func() { errCh <- service.Run(ctx) }()

	ticker := time.NewTicker(aiRuntimeHealthInterval)
	defer ticker.Stop()
	// The scan time of the last snapshot whose findings were emitted.
	var lastEmitted time.Time
	var emittedFindings map[string][sha256.Size]byte
	for {
		select {
		case err := <-errCh:
			if err != nil && ctx.Err() == nil && !isContextTermination(err) {
				s.health.SetAIRuntime(StateError, err.Error(), nil)
				return err
			}
			s.health.SetAIRuntime(StateStopped, "", nil)
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return nil
		case <-ticker.C:
			snapshot := service.Snapshot()
			// Health refreshes on every tick: a subsystem that stops saying
			// anything must not be mistaken for one with nothing to say.
			s.publishAIRuntimeHealth(snapshot)
			// Findings do not. This ticker is deliberately faster than the
			// poll interval, so emitting the snapshot every tick would
			// re-send the same unchanged findings -- 360 times per poll at a
			// one-hour interval -- and the dashboard counts records with
			// count_over_time. Emit once per completed poll instead.
			if !shouldEmitAIRuntimeSnapshot(snapshot.ScannedAt, lastEmitted) {
				continue
			}
			// Take the snapshot to emit: its kernel events are handed over
			// once, and a poll that lands before this read keeps them
			// (rel-1-0-6:GAP-0148).
			snapshot = service.TakeSnapshot()
			lastEmitted = snapshot.ScannedAt
			notifyKernelBlocks(s.OSNotifier(), snapshot)
			var nextFindings map[string][sha256.Size]byte
			snapshot.Findings, nextFindings = newAIRuntimeFindings(
				snapshot.Findings, emittedFindings, activeConfig.SecureClientIntegration(),
			)
			// Emission is best-effort and never blocks the planes. A
			// destination being unreachable must not stop the sensor from
			// observing; the snapshot the API serves is unaffected either way.
			if adapter := newAIRuntimeV8Adapter(s.observabilityV8Emitter()); adapter != nil {
				if err := adapter.EmitSnapshot(ctx, snapshot); err != nil {
					// Do not render the error value: destination errors can wrap
					// context from an operator's configuration. Pipeline codes are
					// a closed, content-free vocabulary suitable for diagnostics.
					errorCode := "unknown"
					var pipelineErr *pipeline.Error
					if errors.As(err, &pipelineErr) {
						errorCode = string(pipelineErr.Code())
					}
					log.Printf(
						"[ai-runtime] canonical snapshot emission failed (error_code=%s); dashboard data may be incomplete",
						errorCode,
					)
				} else {
					emittedFindings = nextFindings
				}
			}
		case <-ctx.Done():
			// Bounded, not indefinite. Poll does not thread its context into
			// process and socket acquisition on every platform, so a poll that
			// is mid-read when cancellation arrives can outlast it. Waiting
			// forever here would hold the sidecar's WaitGroup open and turn a
			// slow probe into a gateway that will not shut down.
			select {
			case err := <-errCh:
				if err != nil && !isContextTermination(err) {
					s.health.SetAIRuntime(StateError, err.Error(), nil)
					return err
				}
				s.health.SetAIRuntime(StateStopped, "", nil)
			case <-time.After(aiRuntimeShutdownGrace):
				// Say so rather than exiting quietly: a plane still reading
				// after shutdown is a fact an operator should see, and
				// "stopped" would be a claim this code cannot make.
				s.health.SetAIRuntime(StateError,
					"runtime planes did not stop within "+aiRuntimeShutdownGrace.String()+
						"; a plane was still acquiring when shutdown began", nil)
			}
			return ctx.Err()
		}
	}
}

// aiRuntimeHomeDirs follows session accounts on a direct, unmanaged root
// gateway. Managed helpers retain their independently enrolled home scope.
func aiRuntimeHomeDirs(cfg *config.Config, directRootLinux bool) []string {
	if cfg == nil {
		return nil
	}
	homes := append([]string(nil), cfg.AIDiscovery.HomeDirs...)
	if directRootLinux && !managed.IsManagedEnterprise(cfg.DeploymentMode) &&
		!cfg.StandaloneEnterprise() && !cfg.SecureClientIntegration() {
		return append(homes, "/home/*", "/sessions/*")
	}
	return homes
}

// newAIRuntimeFindings keeps one emission per observed finding state. The
// cursor contains digests only and is replaced each poll, so an absent finding
// can be reported again if it returns. A failed emission leaves the prior
// cursor in place and the next poll can retry it.
func newAIRuntimeFindings(
	findings []sensor.Finding, previous map[string][sha256.Size]byte, secureClient bool,
) ([]sensor.Finding, map[string][sha256.Size]byte) {
	if secureClient {
		return findings, previous
	}
	next := make(map[string][sha256.Size]byte, len(findings))
	changed := make([]sensor.Finding, 0, len(findings))
	for _, finding := range findings {
		if finding.FindingID == "" {
			changed = append(changed, finding)
			continue
		}
		digest, ok := aiRuntimeFindingDigest(finding)
		if !ok {
			changed = append(changed, finding)
			continue
		}
		if prior, ok := previous[finding.FindingID]; !ok || prior != digest {
			changed = append(changed, finding)
		}
		next[finding.FindingID] = digest
	}
	return changed, next
}

func aiRuntimeFindingDigest(finding sensor.Finding) ([sha256.Size]byte, bool) {
	activities := make([]string, 0, len(finding.Activities))
	for _, activity := range finding.Activities {
		encoded, err := json.Marshal(activity)
		if err != nil {
			return [sha256.Size]byte{}, false
		}
		activities = append(activities, string(encoded))
	}
	sort.Strings(activities)
	state := struct {
		PID, Score               int
		Process, Cmdline, User   string
		UserSID, Attribution     string
		AttributionReason, Agent string
		Severity, Exe, Connector string
		NotEnforcedReason        string
		UID, AUID                *int
		Signals, Providers       []string
		CorrelationVerdict       string
		CorrelationReason        string
		Activities               []string
	}{
		PID: finding.PID, Score: finding.Score,
		Process: finding.Process, Cmdline: finding.Cmdline, User: finding.User,
		UserSID: finding.UserSID, Attribution: finding.Attribution,
		AttributionReason: finding.AttributionReason, Agent: finding.AgentName,
		Severity: string(finding.Severity), Exe: finding.Exe, Connector: finding.Connector,
		NotEnforcedReason: finding.NotEnforcedReason, UID: finding.UID, AUID: finding.AUID,
		Signals: renderRuntimeSignals(finding), Providers: renderRuntimeProviders(finding),
		CorrelationVerdict: string(finding.Correlation.Verdict),
		CorrelationReason:  finding.Correlation.Reason, Activities: activities,
	}
	encoded, err := json.Marshal(state)
	if err != nil {
		return [sha256.Size]byte{}, false
	}
	return sha256.Sum256(encoded), true
}

// shouldEmitAIRuntimeSnapshot reports whether this snapshot's findings have
// already been sent.
//
// The health ticker is deliberately faster than the poll interval so a long
// interval does not make the subsystem look stalled. Emitting findings on that
// cadence would re-send an unchanged snapshot every tick -- 360 times per poll
// at a one-hour interval -- and each emission takes a fresh occurrence id, so
// the packaged dashboard's count_over_time multiplies one finding into
// hundreds. Findings follow the poll; only health follows the ticker.
func shouldEmitAIRuntimeSnapshot(scannedAt, lastEmitted time.Time) bool {
	if scannedAt.IsZero() {
		// No poll has completed yet. There is nothing to report, and a zero
		// time must not be mistaken for a very old one.
		return false
	}
	return scannedAt.After(lastEmitted)
}

// publishAIRuntimeHealth records the current coverage.
//
// Every plane appears, running or not, and a degraded run says why. Reporting
// only the healthy planes would make a dead subscription look identical to a
// clean host.
func (s *Sidecar) publishAIRuntimeHealth(snapshot sensor.Snapshot) {
	planes := make(map[string]interface{}, len(snapshot.Planes))
	for _, health := range snapshot.Planes {
		entry := map[string]interface{}{
			"available": health.Available,
			"running":   health.Running,
		}
		if health.Mechanism != "" {
			entry["mechanism"] = health.Mechanism
		}
		if health.Reason != "" {
			entry["reason"] = health.Reason
		}
		// Plane C's backend on the managed Linux sensor helper, in the same
		// snake_case shape as the runtime API; `defenseclaw-gateway status` reads
		// it here.
		if backend := renderAIRuntimeBackend(health.Backend, snapshot.Kernel); backend != nil {
			entry["backend"] = *backend
		}
		planes[string(health.Plane)] = entry
	}
	details := map[string]interface{}{
		"findings":                 len(snapshot.Findings),
		"processes_observed":       snapshot.ProcessesObserved,
		"processes_skipped":        snapshot.ProcessesSkipped,
		"connections_observed":     snapshot.ConnectionsObserved,
		"connections_unattributed": snapshot.ConnectionsUnattributed,
		"planes":                   planes,
		"degraded":                 snapshot.Degraded,
	}
	if !snapshot.ScannedAt.IsZero() {
		// Omitted before the first poll rather than published as the zero
		// time. 0001-01-01T00:00:00Z is a valid-looking timestamp for a poll
		// that never happened, and a dashboard or an alert reading last_poll
		// has no way to tell the difference.
		details["last_poll"] = snapshot.ScannedAt.Format(time.RFC3339)
	}
	if snapshot.Degraded {
		details["degraded_reasons"] = sensor.SortedDegradedReasons(snapshot)
	}
	state := StateRunning
	if snapshot.ScannedAt.IsZero() {
		state = StateStarting
	}
	s.health.SetAIRuntime(state, "", details)
}

// aiRuntimeSnapshot returns the running service, or nil when the planes are
// disabled or have not started.
func (s *Sidecar) aiRuntimeSnapshot() *sensor.Service {
	if s == nil {
		return nil
	}
	s.aiRuntimeMu.RLock()
	defer s.aiRuntimeMu.RUnlock()
	return s.aiRuntime
}

// brokeredProcessAccounts lets AI discovery name each process's account from
// the sensor helper, which reads every process's token. The managed Windows
// gateway's own restricted token sees neither the token nor the session
// user of another account's process (GAP-2043).
// aiRuntimeOwnerLookups attributes a runtime finding whose process owner
// the gateway service cannot read (GAP-1250): the managed Windows service
// account holds only SeChangeNotifyPrivilege, so another user's token is
// often closed to it. The session's signed-in user and the enrolled-user
// table of the AI Discovery scan come next. Secure Client keeps main's
// process-owner-only attribution (issue #1092).
func (s *Sidecar) aiRuntimeOwnerLookups(activeConfig *config.Config) sensor.OwnerLookups {
	if activeConfig.SecureClientIntegration() {
		return sensor.OwnerLookups{}
	}
	return sensor.OwnerLookups{
		SessionUser: procprobe.SessionUser,
		Accounts: func() []sensor.Account {
			enrolled := s.aiDiscoverySnapshot().EnrolledAccounts()
			accounts := make([]sensor.Account, 0, len(enrolled))
			for _, account := range enrolled {
				accounts = append(accounts, sensor.Account{Name: account.Name, SID: account.SID, Home: account.Home})
			}
			// Off Windows the scan's profile list is empty: the enrolled
			// accounts are the hook guardian's identity records
			// (p0-round GAP-1389).
			return append(accounts, aiRuntimeSpoolAccounts()...)
		},
	}
}

func brokeredProcessAccounts(ctx context.Context, acquirer acquire.Acquirer) func() map[int]inventory.ProcessAccount {
	return func() map[int]inventory.ProcessAccount {
		readCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		rows, _, err := acquirer.Processes(readCtx)
		if err != nil {
			return nil
		}
		accounts := make(map[int]inventory.ProcessAccount, len(rows))
		for _, row := range rows {
			if row.User != "" {
				accounts[row.PID] = inventory.ProcessAccount{Name: row.Name, User: row.User}
			}
		}
		return accounts
	}
}

// ownAccountProcesses limits a per-user, unmanaged gateway's runtime planes
// to this account's processes: other accounts' argv must not reach this
// user's findings and telemetry (GAP-1105). Managed and standalone enterprise
// gateways keep the machine-wide view.
//
// A gateway brokering through a root sensor helper keeps the helper's
// machine-wide view too: root started that helper for this account as the
// machine's sensor, as the Claude Cowork VM package does (packaging/cowork-vm).
func ownAccountProcesses(activeConfig *config.Config, acquirer acquire.Acquirer) acquire.Acquirer {
	if managed.IsManagedEnterprise(activeConfig.DeploymentMode) || activeConfig.StandaloneEnterprise() ||
		acquirer.Brokered() {
		return acquirer
	}
	name, _ := inventory.CurrentProcessOwner()
	if name == "" {
		return acquirer
	}
	return ownerProcessAcquirer{Acquirer: acquirer, owner: name}
}

// ownerProcessAcquirer drops process rows another account owns.
type ownerProcessAcquirer struct {
	acquire.Acquirer
	owner string
}

func (a ownerProcessAcquirer) Processes(ctx context.Context) ([]procprobe.Process, int, error) {
	rows, skipped, err := a.Acquirer.Processes(ctx)
	return a.ownedProcesses(rows), skipped, err
}

func (a ownerProcessAcquirer) ProcessesWithOwnership(ctx context.Context) ([]procprobe.Process, int, error) {
	if source, ok := a.Acquirer.(acquire.FileDropProcessSource); ok {
		rows, skipped, err := source.ProcessesWithOwnership(ctx)
		return a.ownedProcesses(rows), skipped, err
	}
	return a.Processes(ctx)
}

func (a ownerProcessAcquirer) ownedProcesses(rows []procprobe.Process) []procprobe.Process {
	owned := rows[:0]
	for _, row := range rows {
		if row.User == a.owner {
			owned = append(owned, row)
		}
	}
	return owned
}

// chooseAcquirer decides where the privileged reads come from.
//
// It is not "try the helper and fall back". It keys on deployment mode,
// because that is what determines whether this process was de-privileged on
// purpose. A managed install sandboxes the gateway precisely so it cannot read
// what the planes need, so brokering is the only way it sees anything. An
// unmanaged install is the operator's own process with whatever privilege
// they granted it, where inserting a broker would add a failure mode and buy
// nothing. There is no config setting: the managed socket path is part of
// what the installer owns, and an unmanaged gateway normally has no helper to
// ask.
//
// Broker only where this process was de-privileged on purpose and a helper is
// therefore installed. Both halves matter.
//
// Managed alone is not the test: on macOS the managed gateway runs as root,
// because the cloud auth provider has to re-perm its per-machine credential
// store, so it can read everything directly and a broker would add a failure
// mode for nothing. Linux sandboxes its gateway to an unprivileged account
// with no capabilities, and Windows runs it as a virtual service account;
// those are the cases that need the helper.
//
// Privilege alone is not the test either: an unmanaged workstation gateway
// running without sudo also lacks wide coverage, and there is no helper
// installed for it to ask. It should read what it can and report the
// shortfall, not dial a socket nobody is serving.
//
// One unmanaged case brokers: a de-privileged gateway whose service
// environment names a root helper socket (DEFENSECLAW_SENSOR_HELPER_SOCKET),
// as the Claude Cowork VM package does (packaging/cowork-vm/install.sh). The
// variable only names the path: the gateway trusts it only when the socket and
// every folder above it are root-owned and writable by root alone, and the
// serving process is root on every connect (unmanagedHelperSocket). A per-user
// install never sets it, and the helper accepts only the peer uids root allowed.
func chooseAcquirer(ctx context.Context, activeConfig *config.Config) acquire.Acquirer {
	if acquire.NewLocal().WideCoverage() {
		return acquire.NewLocal()
	}
	if managed.IsManagedEnterprise(activeConfig.DeploymentMode) {
		return acquire.NewHelper(acquire.DefaultSocketPath(activeConfig.DataDir, true))
	}
	if socket := unmanagedHelperSocket(ctx); socket != "" {
		return acquire.NewRootHelper(socket)
	}
	return acquire.NewLocal()
}
