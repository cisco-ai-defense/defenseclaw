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

package sensor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/sensor/acquire"
	"github.com/defenseclaw/defenseclaw/internal/sensor/agentchain"
	"github.com/defenseclaw/defenseclaw/internal/sensor/catalog"
	"github.com/defenseclaw/defenseclaw/internal/sensor/correlate"
	"github.com/defenseclaw/defenseclaw/internal/sensor/dnscapture"
	"github.com/defenseclaw/defenseclaw/internal/sensor/netprobe"
	"github.com/defenseclaw/defenseclaw/internal/sensor/plane"
	"github.com/defenseclaw/defenseclaw/internal/sensor/platform"
	"github.com/defenseclaw/defenseclaw/internal/sensor/procprobe"
	"github.com/defenseclaw/defenseclaw/internal/sensor/scoring"
	"github.com/defenseclaw/defenseclaw/internal/sensor/tactics"
)

const (
	// minNamingBudget keeps a short poll interval from starving reverse DNS
	// entirely; maxNamingBudget keeps a long one from letting a stalled
	// resolver hold a poll open past the API client's scan timeout.
	minNamingBudget = 5 * time.Second
	maxNamingBudget = 20 * time.Second

	// kernelStatusInterval is how often the managed Linux sensor helper is
	// asked what its kernel-policy reconciler applied; a pause or an
	// operator override reaches /health within it.
	kernelStatusInterval = 10 * time.Second
	// kernelStatusTimeout bounds one read.
	kernelStatusTimeout = 5 * time.Second
	// kernelStatusUnsupportedRetry is how long a helper that predates the
	// op is left alone: it is upgraded with a restart, not mid-run.
	kernelStatusUnsupportedRetry = 5 * time.Minute
)

// kernelStatusReader is the managed Linux sensor helper's kernel_status op.
type kernelStatusReader interface {
	KernelStatus(ctx context.Context) (acquire.KernelStatus, error)
}

// InventoryProvider supplies the discovery snapshot the join reads.
//
// An interface rather than a direct dependency on the scanner so the service
// can be exercised without one, and so a snapshot that is simply not available
// yet is expressible -- which is the case the join must treat as unobserved.
type InventoryProvider interface {
	CorrelationSnapshot() correlate.Snapshot
}

// Resolver names an egress peer.
type Resolver interface {
	// Resolve returns the hostname for a connection's peer, how confident the
	// naming is, and which source produced it. An empty hostname means the
	// peer could not be named, which is a counted observation rather than a
	// failure.
	//
	// The context carries the poll's remaining naming budget. A resolver that
	// blocks past it must give up and report the peer unnamed: an unnamed peer
	// is a recorded observation, whereas a poll that never returns is a dead
	// sensor that still looks alive.
	Resolve(ctx context.Context, connection netprobe.Connection) (hostname string, confidence float64, source string)
}

// Options configure a Service.
type Options struct {
	Config config.AIRuntimeConfig
	// SecureClient retains the existing Plane C client classification profile.
	SecureClient bool
	Inventory    InventoryProvider
	Resolver     Resolver
	Providers    *catalog.Catalog
	Platform     platform.Platform
	// HomeDirs are the user homes whose credential and agent-config paths the
	// host plane watches. Empty means the daemon's own $HOME, which under
	// launchd or a Windows service is not a real user's -- the caller should
	// pass AIDiscoveryConfig.HomeDirs, which managed deployments already
	// populate from the same eligible-users enumeration that renders
	// targets.yaml.
	HomeDirs []string
	// NewPlaneSource builds the Plane C acquisition. Injectable so the host
	// plane is testable without a kernel event source. When set it overrides
	// whatever the Acquirer would have supplied.
	NewPlaneSource func(homeDirs []string) plane.Source
	// Owners are the account lookups that attribute a finding whose process
	// owner the probe could not read. The zero value skips them.
	Owners OwnerLookups
	// ManagedHooks is set on a managed host, where every agent runs machine
	// policy hooks, so a tool call no hook decision covers is a fact
	// (hook_seen=false). Elsewhere (the Cowork VM, per-user installs) hooks
	// are not machine policy and no hook_seen label is given.
	ManagedHooks bool
	// RuntimeLifecycleCountsOnly keeps account-level lifecycle identifiers
	// off the host-wide runtime API in managed or brokered deployments.
	RuntimeLifecycleCountsOnly bool
	// Acquirer is where the privileged reads come from: directly from this
	// process, or brokered by a helper that holds the privilege the gateway
	// deliberately does not. Defaults to reading directly.
	Acquirer acquire.Acquirer
	// Now is injectable so the poll loop is testable without sleeping.
	Now func() time.Time
}

// Service runs the runtime planes.
type Service struct {
	options Options

	mu                sync.RWMutex
	snapshot          Snapshot
	hostPlaneStartErr string
	dnsCaptureErr     string

	tracker           *agentchain.Tracker
	hostPlane         *hostPlane
	runtimeVisibility *runtimeTracker
	runtimeLifecycle  *runtimeLifecycleLog
	dnsCache          *dnscapture.Cache
	dnsCap            dnscapture.Capturer

	// hostPlaneRetrying is set while Plane C is down and the supervisor will
	// start it again, so the reason says the gap is being closed.
	hostPlaneRetrying bool

	// pollMu serializes Poll. The ticker and an operator-triggered scan can
	// arrive together, and Poll mutates episodes and the lineage tracker
	// without holding mu -- concurrent polls would race the map and can
	// abort the gateway outright with a concurrent map write.
	pollMu sync.Mutex

	// planeAOn and planeBOn record the configured selection. Consulting it
	// only while rendering health would let a host configured for one plane
	// quietly run all of them, which is a privacy boundary, not a display
	// detail.
	planeAOn bool
	planeBOn bool

	// selfPID is this process (os.Getpid). Only its own release manifest
	// fetch is DefenseClaw's egress rather than AI use (GAP-0068).
	selfPID int

	// episodes carries per-process state between polls: the previous CPU
	// reading, first-seen time, and how many distinct unnamed public peers the
	// process has reached. Escalation depends on that history, so it cannot be
	// derived from a single poll.
	//
	// Keyed by process instance, not pid: a process that reuses an exited
	// process's pid starts its own episode, and so its own finding
	// (GAP-1372).
	episodes map[procprobe.ProcKey]*episode
	// externalChannels is allocated only for hosted file-drop evidence. Poll
	// owns it, along with the two socket / process snapshots it correlates.
	externalChannels externalChannelTracker
	// lastNativeFileDrops is owned by Poll. Keep it across a failed sample
	// for session continuity, but do not publish it for attribution.
	lastNativeFileDrops *nativeFileDropSnapshot

	// owners remembers the owner of each process instance the polls have
	// seen, so a finding keeps the owner of the process it saw after that
	// process exits and its pid is reused.
	owners *ownerBook

	// kernelReader is the helper's kernel_status op, nil when the acquirer
	// is not a helper or Plane C does not run. kernel (under mu) is its last
	// answer; kernelNextTry belongs to Run's goroutine.
	kernelReader  kernelStatusReader
	kernel        *KernelState
	kernelNextTry time.Time
	// kernelHits is the growth of the helper's hit totals per read over the
	// last hour, kernelHitTotals the previous read's totals and
	// kernelHitsEpoch their epoch (all under mu): KernelState's hour counts.
	kernelHits      []kernelHitGrowth
	kernelHitTotals *[2]int64
	kernelHitsEpoch int64
	// lastContainerEvents is the container-event count at the previous
	// poll, for the per-cycle figure. Poll owns it (pollMu).
	lastContainerEvents int64
	// kernelTaken (under mu) is set once TakeSnapshot handed the current
	// snapshot's kernel events to the emitter. Until then a newer poll
	// carries them forward instead of dropping them (rel-1-0-6:GAP-0148).
	kernelTaken bool
}

type episode struct {
	firstSeen time.Time
	lastCPU   time.Duration
	lastSeen  time.Time
	// baselined is false until one poll has recorded lastCPU. A process's
	// first sample carries the CPU it burned over its whole lifetime, not
	// over one poll window, so scoring it would hand any long-lived but
	// currently idle interpreter an inference heartbeat the moment the
	// gateway starts. The first sample sets the baseline and scores nothing.
	baselined bool
	// unnamedPeerPolls counts polls in which this process showed at least one
	// unnamed public peer -- not the number of distinct such peers. The
	// escalation exists for a provider connection whose attribution keeps
	// missing poll after poll; counting distinct peers would leave exactly
	// that case pinned at one forever.
	unnamedPeerPolls int
}

// observeCPU folds one CPU sample into the episode and reports the delta plus
// whether it is safe to score.
//
// The first sample of an episode is a baseline and nothing else. A process's
// cumulative CPU time covers its whole life, so treating the first reading as
// one poll window's work would hand every long-lived interpreter on the host
// an inference heartbeat the instant the gateway starts -- the machine looks
// busiest exactly when the sensor knows least about it.
//
// A negative delta means the pid was reused, which restarts the episode for
// the same reason: the counter belongs to a different process now.
func (e *episode) observeCPU(cpuTime time.Duration, now time.Time) (time.Duration, bool) {
	delta := cpuTime - e.lastCPU
	reused := delta < 0
	if reused {
		delta = 0
		e.firstSeen = now
		e.baselined = false
		e.unnamedPeerPolls = 0
	}
	scoreable := e.baselined
	e.lastCPU = cpuTime
	e.lastSeen = now
	e.baselined = true
	return delta, scoreable
}

// observeUnnamedPeers records that this poll saw unnamed public peers for the
// process, counting polls rather than distinct addresses.
//
// The escalation exists for a provider connection whose attribution keeps
// missing: the same address, poll after poll. Counting distinct peers would
// pin exactly that case at one forever and never reach the threshold, which
// is the case the weight was written for.
func (e *episode) observeUnnamedPeers(count int) {
	if count > 0 {
		e.unnamedPeerPolls++
	}
}

// New builds a service. It fails rather than defaulting when the host has no
// platform backend, because a detector that starts on an unknown platform and
// reports nothing is indistinguishable from one watching a quiet host.
func New(options Options) (*Service, error) {
	if options.Platform == nil {
		host, err := platform.Current()
		if err != nil {
			return nil, err
		}
		options.Platform = host
	}
	if options.Providers == nil {
		providers, err := catalog.Shared()
		if err != nil {
			return nil, fmt.Errorf("sensor: load provider catalog: %w", err)
		}
		options.Providers = providers
	}
	if options.Now == nil {
		options.Now = time.Now
	}
	if options.Acquirer == nil {
		options.Acquirer = acquire.NewLocal()
	}
	var (
		dnsCache *dnscapture.Cache
		dnsCap   dnscapture.Capturer
	)
	if options.Config.DNSCapture {
		if externalFileDropSelected(options) {
			dnsCache = dnscapture.NewEvidenceCache()
		} else {
			dnsCache = dnscapture.NewCache()
		}
		dnsCap = options.Acquirer.DNSCapturer()
	}
	if options.Resolver == nil {
		reverse := NewReverseResolver(options.Providers)
		if dnsCache != nil {
			options.Resolver = NewCapturingResolver(dnsCache, reverse)
		} else {
			options.Resolver = reverse
		}
	}
	if options.NewPlaneSource == nil {
		options.NewPlaneSource = options.Acquirer.PlaneSource
	}
	if !options.SecureClient && options.Config.EffectiveFileDropDetection() && !options.Acquirer.Brokered() {
		create := options.NewPlaneSource
		options.NewPlaneSource = func(homes []string) plane.Source {
			source := create(homes)
			plane.SetFileDropRoots(source, options.Config.FileDropRoots)
			return source
		}
	}
	service := &Service{
		options:  options,
		tracker:  agentchain.NewTracker(),
		episodes: make(map[procprobe.ProcKey]*episode),
		owners: newOwnerBook(options.Owners,
			options.Config.EffectiveChainWindow()+2*options.Config.EffectivePollInterval()),
		dnsCache: dnsCache,
		dnsCap:   dnsCap,
		selfPID:  os.Getpid(),
	}
	for _, selected := range options.Config.EffectivePlanes() {
		switch selected {
		case "a":
			service.planeAOn = true
		case "b":
			service.planeBOn = true
		case "d":
			if options.Config.Enabled && !options.SecureClient {
				service.runtimeVisibility = &runtimeTracker{}
				service.runtimeLifecycle = &runtimeLifecycleLog{countsOnly: options.RuntimeLifecycleCountsOnly}
			}
		}
	}
	for _, selected := range options.Config.EffectivePlanes() {
		if selected != "c" {
			continue
		}
		indicators := tactics.Indicators()
		indicators.KeepClientMCP = options.SecureClient
		if options.SecureClient {
			// This profile never uses a client image digest.
			plane.DisableClientImageDigests()
		}
		service.hostPlane = newHostPlane(
			options.NewPlaneSource(options.HomeDirs),
			service.tracker,
			indicators,
			options.Config.EffectiveChainWindow(),
			scoring.KillChainMinStages,
		)
		service.hostPlane.enableFileDropDetection = !options.SecureClient && options.Config.EffectiveFileDropDetection()
		service.hostPlane.fileDropBrokered = options.Acquirer.Brokered()
		service.hostPlane.nativeFileDropOn = runtime.GOOS == "linux" && service.hostPlane.enableFileDropDetection
		if service.RuntimeLifecycleEnabled() {
			service.hostPlane.runtimeTools = newRuntimeObservedTools(service.RecordRuntimeLifecycle, service.noteRuntimeLifecycleLoss)
		}
	}
	if service.hostPlane != nil && options.Acquirer.Brokered() {
		if options.ManagedHooks {
			// On a managed host the hooks that matter are machine policy
			// every agent runs: a tool call no decision covers is a fact
			// (hook_seen=false), not a missing install.
			service.hostPlane.hooks = newHookRing(hookRingSize, hookRingWindow)
		}
		if reader, ok := options.Acquirer.(kernelStatusReader); ok {
			service.kernelReader = reader
		}
	}
	return service, nil
}

// RecordHookDecision hands the host plane a managed hook decision to label
// the tool call's processes with. A no-op where Plane C does not run or the
// host is not managed.
func (s *Service) RecordHookDecision(decision HookDecision) {
	if s == nil || s.hostPlane == nil || s.hostPlane.hooks == nil {
		return
	}
	if decision.At.IsZero() {
		decision.At = time.Now()
	}
	s.hostPlane.hooks.record(decision)
}

// Snapshot returns the most recent poll result, with the sensor helper's
// latest kernel-policy state and Plane C's current backend: both change
// between polls (a Tetragon restart, a pause), and /health reads this every
// few seconds while a poll may be minutes apart.
func (s *Service) Snapshot() Snapshot {
	s.mu.RLock()
	snapshot := s.snapshot
	snapshot.Kernel = copyKernelState(s.kernel)
	s.mu.RUnlock()
	return s.withLiveState(snapshot)
}

// TakeSnapshot is Snapshot for the one consumer that reports the kernel
// events (the gateway's emitter): it also hands them over, so the next poll
// starts a fresh batch. Polls come from several clocks (the poll interval,
// the 10 s kernel-status tick, the supervisor, an operator scan) and the
// emitter reads on its own tick, so two polls can land between two reads; a
// poll that replaces a snapshot nobody took carries that snapshot's kernel
// events forward instead of losing them (rel-1-0-6:GAP-0148: would-blocks
// missing from defenseclaw.kernel.events while the helper counted them).
func (s *Service) TakeSnapshot() Snapshot {
	s.mu.Lock()
	snapshot := s.snapshot
	snapshot.Kernel = copyKernelState(s.kernel)
	s.kernelTaken = true
	s.mu.Unlock()
	return s.withLiveState(snapshot)
}

// withLiveState adds the asynchronous runtime and kernel observations.
func (s *Service) withLiveState(snapshot Snapshot) Snapshot {
	snapshot = s.withRuntimeLifecycle(snapshot)
	if s.hostPlane == nil || len(snapshot.Planes) == 0 {
		return snapshot
	}
	planes := append([]PlaneHealth(nil), snapshot.Planes...)
	for index := range planes {
		if planes[index].Plane == platform.PlaneC && planes[index].Running {
			planes[index].Backend = s.hostPlaneBackend()
		}
	}
	snapshot.Planes = planes
	snapshot.RecentCustomerKernelEvents, _, _ = s.hostPlane.customerSnapshot()
	return snapshot
}

func (s *Service) withRuntimeLifecycle(snapshot Snapshot) Snapshot {
	if !s.RuntimeLifecycleEnabled() {
		return snapshot
	}
	visibility := RuntimeVisibility{Observed: []RuntimeInstance{}, Partial: true}
	if snapshot.RuntimeVisibility != nil {
		visibility = *snapshot.RuntimeVisibility
	}
	visibility.Lifecycle = s.runtimeLifecycle.snapshot()
	snapshot.RuntimeVisibility = &visibility
	return snapshot
}

// SessionRootOf is the session root of the agent a process runs under (a
// managed hook's peer), when the host plane attributes it.
func (s *Service) SessionRootOf(pid int) (int, bool) {
	if s == nil || s.hostPlane == nil || pid <= 0 {
		return 0, false
	}
	lineage, ok := s.tracker.Lineage(pid, "")
	if !ok {
		return 0, false
	}
	return lineage.SessionRoot.PID, true
}

// KernelBlocks returns the attributed kernel denials (DefenseClaw's controls'
// and the host's own Tetragon policies') at or after since, oldest first,
// for the developer notice. nil where Plane C does not run.
func (s *Service) KernelBlocks(since time.Time) []KernelBlock {
	if s == nil || s.hostPlane == nil {
		return nil
	}
	return s.hostPlane.recentBlocks(since)
}

func copyKernelState(state *KernelState) *KernelState {
	if state == nil {
		return nil
	}
	copied := *state
	return &copied
}

// refreshKernelState asks the sensor helper what its kernel-policy
// reconciler applied. A failed read keeps the last answer, marked
// unreachable: policies a stopped helper loaded keep running in the kernel.
func (s *Service) refreshKernelState(ctx context.Context) {
	if s.kernelReader == nil {
		return
	}
	now := s.options.Now()
	if now.Before(s.kernelNextTry) {
		return
	}
	readCtx, cancel := context.WithTimeout(ctx, kernelStatusTimeout)
	status, err := s.kernelReader.KernelStatus(readCtx)
	cancel()
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case errors.Is(err, acquire.ErrKernelStatusUnsupported):
		// A helper that predates the op: nothing to report, and nothing to
		// infer about kernel policies it cannot load.
		s.kernel = nil
		s.kernelHits, s.kernelHitTotals, s.kernelHitsEpoch = nil, nil, 0
		s.kernelNextTry = now.Add(kernelStatusUnsupportedRetry)
	case err != nil:
		state := KernelState{}
		if s.kernel != nil {
			state = *s.kernel
		}
		if state.Reachable || state.UnreachableSince.IsZero() {
			state.UnreachableSince = now
		}
		state.Reachable = false
		state.Error = boundedError(err)
		s.kernel = &state
	default:
		wouldBlock, blocked := s.noteKernelHits(now, status.Counters, status.CountersEpoch)
		s.kernel = &KernelState{Status: status, FetchedAt: now, Reachable: true,
			WouldBlockLastHour: wouldBlock, BlockedLastHour: blocked}
	}
}

// kernelHitWindow is how far back KernelState's hour counts look;
// maxKernelHitReads bounds the reads kept for them (a read with no growth is
// not kept).
const (
	kernelHitWindow   = time.Hour
	maxKernelHitReads = 4096
)

// kernelHitGrowth is how much the helper's hit totals grew since the read
// before.
type kernelHitGrowth struct {
	at                  time.Time
	wouldBlock, blocked int64
}

// noteKernelHits records a read's growth of the helper's would_block_total
// and blocked_total and returns their sums over the last hour. The first
// read is the baseline. epoch is the counters' epoch
// (KernelStatus.CountersEpoch). The caller holds mu.
func (s *Service) noteKernelHits(now time.Time, counters map[string]int64, epoch int64) (wouldBlock, blocked int64) {
	totals := [2]int64{counters["would_block_total"], counters["blocked_total"]}
	if previous := s.kernelHitTotals; previous != nil {
		restarted := countersRestarted(s.kernelHitsEpoch, epoch)
		growth := kernelHitGrowth{
			at:         now,
			wouldBlock: counterGrowth(previous[0], totals[0], restarted),
			blocked:    counterGrowth(previous[1], totals[1], restarted),
		}
		if growth.wouldBlock > 0 || growth.blocked > 0 {
			s.kernelHits = append(s.kernelHits, growth)
		}
	}
	s.kernelHitTotals, s.kernelHitsEpoch = &totals, epoch
	cut := now.Add(-kernelHitWindow)
	kept := s.kernelHits[:0]
	for _, growth := range s.kernelHits {
		if growth.at.After(cut) {
			kept = append(kept, growth)
		}
	}
	if len(kept) > maxKernelHitReads {
		kept = kept[len(kept)-maxKernelHitReads:]
	}
	s.kernelHits = kept
	for _, growth := range kept {
		wouldBlock += growth.wouldBlock
		blocked += growth.blocked
	}
	return wouldBlock, blocked
}

// counterGrowth is how much a since-start counter grew. A restarted one (a
// new epoch, or without epochs a count that went down) counts from zero.
func counterGrowth(previous, current int64, restarted bool) int64 {
	if restarted || current < previous {
		return current
	}
	return current - previous
}

// countersRestarted reports a changed epoch of the helper's since-start
// counters (KernelStatus.CountersEpoch): the helper restarted, and
// its counts began again at zero. A zero epoch, from a helper that predates
// it, tells nothing (cowork-1-0-8 GAP-0080).
func countersRestarted(previous, current int64) bool {
	return previous != 0 && current != 0 && previous != current
}

// boundedError is an error's text cut to a status-sized length.
func boundedError(err error) string {
	text := err.Error()
	if len(text) > 256 {
		text = text[:256]
	}
	return text
}

// Run polls until the context is cancelled.
//
// An error from one poll is recorded in the snapshot and the loop continues. A
// sensor that exits on a transient read failure would go silent, and silence is
// the one thing this subsystem must never produce without saying so.
func (s *Service) Run(ctx context.Context) error {
	interval := s.options.Config.EffectivePollInterval()
	if s.dnsCap != nil {
		// A capture that cannot start is degraded coverage, not fatal: the
		// reverse resolver still names peers, less confidently, and the reason
		// reaches the snapshot instead of the plane going quiet.
		if err := s.dnsCap.Start(ctx, s.dnsCache); err != nil {
			s.mu.Lock()
			s.dnsCaptureErr = err.Error()
			s.mu.Unlock()
		}
		defer func() { _ = s.dnsCap.Close() }()
	}
	if s.hostPlane != nil {
		planeCtx, stopPlane := context.WithCancel(ctx)
		firstTry, supervised := make(chan struct{}), make(chan struct{})
		go func() {
			defer close(supervised)
			s.superviseHostPlane(planeCtx, firstTry)
		}()
		defer func() {
			stopPlane()
			<-supervised
			_ = s.hostPlane.close()
		}()
		// The first snapshot shows Plane C as started when the start answers
		// quickly, but a slow one (a helper still coming up) must not hold
		// Planes A and B back: a poll stalled behind it for a minute.
		select {
		case <-firstTry:
		case <-ctx.Done():
		case <-time.After(hostPlaneFirstStartWait):
		}
	}
	var kernelTick <-chan time.Time
	if s.kernelReader != nil {
		s.refreshKernelState(ctx)
		kernelTicker := time.NewTicker(kernelStatusInterval)
		defer kernelTicker.Stop()
		kernelTick = kernelTicker.C
	}
	// Poll once immediately so a freshly enabled sensor has a snapshot before
	// the first interval elapses, rather than reporting "no data" for a minute.
	s.Poll(ctx)

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			s.Poll(ctx)
		case <-kernelTick:
			s.refreshKernelState(ctx)
		}
	}
}

// Bounds of the wait between two starts of Plane C while it is down.
// Short at first, because the sensor helper restarts in seconds (a package
// upgrade or a config push), and capped so a helper that stays away costs
// one dial every half minute.
const (
	hostPlaneRetryMin = time.Second
	hostPlaneRetryMax = 30 * time.Second
	// hostPlaneFirstStartWait is how long Run's first poll waits for the
	// first start of Plane C.
	hostPlaneFirstStartWait = 2 * time.Second
)

// startHostPlane makes one attempt to start Plane C and reports whether the
// supervisor should keep it up. A source whose stream ended is replaced with
// a fresh one first. A start that could not reach the sensor helper is
// retried (GAP-1255), and so is anything on a brokered source: the helper
// restarts on every package upgrade and on a config push, and the gateway
// kept the closed stream until it was restarted itself (GAP-1418). A refused
// local source is reported and not retried. A nil host plane means Plane C
// is not selected; there is nothing to start (GAP-1810).
func (s *Service) startHostPlane(ctx context.Context) bool {
	if s.hostPlane == nil {
		return false
	}
	if s.hostPlane.ended() && s.options.NewPlaneSource != nil {
		s.hostPlane.replaceSource(s.options.NewPlaneSource(s.options.HomeDirs))
	}
	err := s.hostPlane.start(ctx)
	retry := s.reconnectsHelper() || errors.Is(err, acquire.ErrHelperUnreachable)
	s.mu.Lock()
	s.hostPlaneStartErr = ""
	if err != nil {
		s.hostPlaneStartErr = err.Error()
	}
	s.hostPlaneRetrying = err != nil && retry
	s.mu.Unlock()
	return retry
}

// reconnectsHelper reports a brokered acquisition, whose event stream ends
// whenever the sensor helper restarts.
func (s *Service) reconnectsHelper() bool {
	return s.options.Acquirer != nil && s.options.Acquirer.Brokered()
}

// superviseHostPlane keeps Plane C up for Run's lifetime: it makes the first
// start (closing firstTry after it), waits for the running stream to end and
// starts it again, with a capped exponential backoff between failed starts.
// Each change of state is followed by a poll, so status reports the plane
// down as soon as the stream ends and up again as soon as it is back, rather
// than one poll interval (up to an hour) later.
func (s *Service) superviseHostPlane(ctx context.Context, firstTry chan<- struct{}) {
	began := time.Now()
	retry := s.startHostPlane(ctx)
	close(firstTry)
	if time.Since(began) >= hostPlaneFirstStartWait {
		// Run's first poll went ahead without this start.
		s.Poll(ctx)
	}
	backoff := hostPlaneRetryMin
	for retry {
		if stopped := s.hostPlane.stopped(); stopped != nil {
			select {
			case <-ctx.Done():
				return
			case <-stopped:
			}
			if ctx.Err() != nil || !s.reconnectsHelper() {
				return
			}
			s.mu.Lock()
			s.hostPlaneRetrying = true
			s.mu.Unlock()
			s.Poll(ctx)
			backoff = hostPlaneRetryMin
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		backoff = min(2*backoff, hostPlaneRetryMax)
		retry = s.startHostPlane(ctx)
		if s.hostPlane.stopped() != nil {
			s.Poll(ctx)
		}
	}
}

func (s *Service) processesForPoll(ctx context.Context) ([]procprobe.Process, int, error) {
	if source, ok := s.options.Acquirer.(acquire.FileDropProcessSource); ok && s.externalFileDropEnabled() {
		return source.ProcessesWithOwnership(ctx)
	}
	if s.hostPlane != nil && s.hostPlane.enableFileDropDetection {
		_, _, running, coverage := s.hostPlane.stats()
		if source, ok := s.options.Acquirer.(acquire.FileDropProcessSource); ok && running &&
			coverage.FileDropAccess && !coverage.FileDropPathOnly {
			return source.ProcessesWithOwnership(ctx)
		}
	}
	return s.options.Acquirer.Processes(ctx)
}

// Poll runs one sampling cycle and replaces the snapshot.
func (s *Service) Poll(ctx context.Context) Snapshot {
	s.pollMu.Lock()
	defer s.pollMu.Unlock()

	now := s.options.Now()
	interval := s.options.Config.EffectivePollInterval()

	// Naming peers is the only unbounded work in a poll: each cold address is
	// a synchronous reverse lookup, so a slow resolver and a host with many
	// new peers turn one poll into minutes. Cap the whole naming phase and
	// let the poll's own cancellation reach it -- an unnamed peer is still a
	// recorded observation, a poll that never returns is not.
	processes, processSkipped, processErr := s.processesForPoll(ctx)
	if s.hostPlane != nil && s.hostPlane.nativeFileDropOn {
		var native *nativeFileDropSnapshot
		if processErr == nil {
			native = newNativeFileDropSnapshot(processes, s.lastNativeFileDrops)
			s.lastNativeFileDrops = native
		}
		s.hostPlane.nativeFileDrops.Store(native)
	}
	var visibility *RuntimeVisibility
	if s.runtimeVisibility != nil {
		visibility = s.runtimeVisibility.observe(now, processes, processSkipped, processErr)
	}
	connections, unattributed, connectionErr := s.options.Acquirer.Connections(ctx)
	processesObserved, connectionsObserved := len(processes), len(connections)
	var externalPeers map[int]map[string]bool
	if processErr == nil && connectionErr == nil {
		externalPeers = s.externalFileDropPeers(connections, now)
	}

	// Kernel connects since the last poll (Tetragon, observe and enforce) are
	// connections of their processes: a connect that opened and closed
	// between two reads of the connection table still counts, and a process
	// that exited since is scored from what its events said about it.
	var exited []procprobe.Process
	var connectsDropped int64
	if s.hostPlane != nil {
		var connects []kernelConnect
		connects, connectsDropped = s.hostPlane.drainConnects()
		connections, exited = mergeKernelConnects(processes, connections, connects)
	}

	// The naming budget starts when naming can begin. A slow process or socket
	// read must not consume it before plane B sees its first peer.
	nameCtx, cancelNaming := context.WithTimeout(ctx, namingBudget(interval))
	defer cancelNaming()

	byPID := make(map[int][]netprobe.Connection, len(processes))
	for _, connection := range connections {
		if connection.PID > 0 {
			byPID[connection.PID] = append(byPID[connection.PID], connection)
		}
	}

	rows := make([]agentchain.ProcessRow, 0, len(processes))
	for _, process := range processes {
		row := agentchain.ProcessRow{
			PID: process.PID, PPID: process.PPID,
			Name: process.Name, Cmdline: process.Cmdline, Start: process.StartedAt,
			UserSID: process.UserSID, UID: process.EffectiveUID,
		}
		rows = append(rows, row)
	}
	s.tracker.ObserveProcessTable(rows)
	s.tracker.Reap()
	// Not in the process table the tracker learns from: they are gone.
	processes = append(processes, exited...)

	inventorySnapshot := correlate.Snapshot{}
	if s.options.Config.CorrelationEnabled() && s.options.Inventory != nil {
		inventorySnapshot = s.options.Inventory.CorrelationSnapshot()
	}
	correlator := correlate.New(inventorySnapshot)

	sanctioned := make(map[string]bool, len(s.options.Config.SanctionedEndpoints))
	for _, endpoint := range s.options.Config.SanctionedEndpoints {
		if trimmed := strings.ToLower(strings.TrimSpace(endpoint)); trimmed != "" {
			sanctioned[trimmed] = true
		}
	}
	s.observeExternalFileDrops(ctx, now, processes, externalPeers, sanctioned)

	minRisk := s.options.Config.EffectiveMinRisk()
	findings := make([]Finding, 0, 8)
	live := make(map[procprobe.ProcKey]bool, len(processes))
	if s.hostPlane != nil {
		s.owners.heard(s.hostPlane.takeLifecycle())
	}
	s.owners.observe(processes, now)
	owners := s.owners.resolver()

	for _, process := range processes {
		live[process.Key()] = true
		state := s.episodeFor(process.Key(), now)
		cpuDelta, scoreCPU := state.observeCPU(process.CPUTime, now)

		var signals []scoring.Signal
		if s.planeAOn && scoreCPU {
			signals = append(signals, planeA(process, cpuDelta, interval)...)
		}

		var result planeBResult
		if s.planeBOn {
			resolve := func(connection netprobe.Connection) (string, float64, string) {
				return s.options.Resolver.Resolve(nameCtx, connection)
			}
			processConnections := byPID[process.PID]
			if s.hostPlane != nil && s.selfPID > 0 && process.PID == s.selfPID {
				processConnections = withoutReleaseManifestFetch(processConnections, resolve)
			}
			result = planeB(processConnections, process.Name, s.options.Providers, resolve, sanctioned)
			signals = append(signals, result.signals...)

			// planeB already resolved every public peer and counted the ones
			// it could not name. Walking them again here resolved each a
			// second time and, worse, duplicated the rule for what counts as
			// unnamed in two places that could drift apart.
			state.observeUnnamedPeers(result.unattributedPublicPeers)
			if len(signals) > 0 || result.unattributedPublicPeers > 0 {
				if signal, ok := unattributedEgressSignal(state.unnamedPeerPolls); ok &&
					isScriptable(process.Name) {
					signals = append(signals, signal)
				}
			}
		}
		if len(signals) == 0 {
			continue
		}

		correlation := correlateFinding(correlator, process, result, s.tracker)
		signals = applyCorrelation(signals, correlation)

		score := scoring.Total(signals)
		if score < minRisk {
			continue
		}
		agentName := ""
		instances := []procRef{{PID: process.PID, Start: process.StartedAt, Name: process.Name, At: now}}
		if attribution, ok := s.tracker.Attribute(process.PID); ok {
			agentName = attribution.AgentName
			instances = append(instances, procRef{
				PID: attribution.RootPID, Start: attribution.RootStart, Name: attribution.RootName, At: now,
				Born: attribution.RootBorn, Instance: attribution.RootInstance,
			})
		}
		account := owners.resolve(instances, nil)
		findings = append(findings, Finding{
			FindingID:         findingID(process, state.firstSeen),
			PID:               process.PID,
			Process:           process.Name,
			Cmdline:           process.Cmdline,
			User:              account.User,
			UserSID:           account.SID,
			Attribution:       account.Attribution,
			AttributionReason: account.Reason,
			AgentName:         agentName,
			Score:             score,
			Severity:          scoring.SeverityFor(score),
			Signals:           signals,
			Providers:         result.providers,
			Correlation:       correlation,
			FirstSeen:         state.firstSeen,
			LastSeen:          now,
		})
	}

	for key := range s.episodes {
		if !live[key] {
			delete(s.episodes, key)
		}
	}
	findings = append(findings, s.hostPlaneFindings(now, minRisk, correlator, owners)...)
	sortFindings(findings)

	snapshot := Snapshot{
		ScannedAt:               now,
		Findings:                findings,
		Planes:                  s.planeHealth(now, processErr == nil, connectionErr == nil),
		RuntimeVisibility:       visibility,
		ProcessesObserved:       processesObserved,
		ProcessesSkipped:        processSkipped,
		ConnectionsObserved:     connectionsObserved,
		KernelConnectsDropped:   connectsDropped,
		ConnectionsUnattributed: unattributed,
	}
	if visibility != nil && visibility.Partial && processErr == nil {
		for index := range snapshot.Planes {
			if snapshot.Planes[index].Plane == platform.PlaneD && snapshot.Planes[index].Running {
				snapshot.Planes[index].Reason = "some process instances were inaccessible, missing birth times, or exceeded the observation limit"
			}
		}
	}
	if s.hostPlane != nil {
		classified, gated, _, _ := s.hostPlane.stats()
		snapshot.HostPlaneObservations = classified
		snapshot.HostPlaneGated = gated
		snapshot.HostPlaneContainerEvents = s.hostPlane.containerEvents.Load()
		snapshot.HostPlaneHookUnexpected = s.hostPlane.hookUnexpected.Load()
		snapshot.HostPlaneClientExecs = s.hostPlane.clientExecs.counts()
		snapshot.KernelEvents, snapshot.KernelEventsDropped = s.hostPlane.drainKernelEvents()
		snapshot.CustomerKernelEvents, snapshot.CustomerKernelEventsDropped = s.hostPlane.drainCustomer()
		for index := range snapshot.Planes {
			if snapshot.Planes[index].Plane == platform.PlaneC {
				snapshot.Planes[index].ContainerEvents = snapshot.HostPlaneContainerEvents - s.lastContainerEvents
			}
		}
		s.lastContainerEvents = snapshot.HostPlaneContainerEvents
	}
	if processErr != nil {
		snapshot.DegradedReasons = append(snapshot.DegradedReasons,
			"process table unreadable: "+processErr.Error())
	}
	if connectionErr != nil {
		snapshot.DegradedReasons = append(snapshot.DegradedReasons,
			"connection table unreadable: "+connectionErr.Error())
	}
	snapshot.DegradedReasons = append(snapshot.DegradedReasons, degradedReasonsFor(snapshot)...)
	snapshot.Degraded = len(snapshot.DegradedReasons) > 0

	s.mu.Lock()
	if !s.kernelTaken {
		// The emitter never read the snapshot this poll replaces: keep its
		// kernel events, oldest first, within the per-poll bounds.
		snapshot.KernelEvents, snapshot.KernelEventsDropped = carryForward(
			s.snapshot.KernelEvents, s.snapshot.KernelEventsDropped,
			snapshot.KernelEvents, snapshot.KernelEventsDropped, maxKernelEventsPerPoll)
		snapshot.CustomerKernelEvents, snapshot.CustomerKernelEventsDropped = carryForward(
			s.snapshot.CustomerKernelEvents, s.snapshot.CustomerKernelEventsDropped,
			snapshot.CustomerKernelEvents, snapshot.CustomerKernelEventsDropped, maxCustomerRecordsPerPoll)
	}
	s.kernelTaken = false
	s.snapshot = snapshot
	snapshot.Kernel = copyKernelState(s.kernel)
	s.mu.Unlock()
	return s.withRuntimeLifecycle(snapshot)
}

// carryForward joins the events of a snapshot nobody took with a new poll's,
// oldest first, at most limit of them; the rest count as dropped.
func carryForward[T any](older []T, olderDropped int64, newer []T, newerDropped int64, limit int) ([]T, int64) {
	if len(older) == 0 && olderDropped == 0 {
		return newer, newerDropped
	}
	keptOlder := min(len(older), limit)
	keptNewer := min(len(newer), limit-keptOlder)
	joined := make([]T, 0, keptOlder+keptNewer)
	joined = append(joined, older[:keptOlder]...)
	joined = append(joined, newer[:keptNewer]...)
	dropped := olderDropped + newerDropped + int64(len(older)-keptOlder) + int64(len(newer)-keptNewer)
	return joined, dropped
}

// degradedReasonsFor renders one operator-facing line per plane that is not
// delivering everything it could.
//
// Three states are distinguished because they need three different fixes:
// unavailable is a platform or grant problem, stopped is a runtime failure,
// and partially covered is a privilege gap that leaves the plane useful but
// incomplete. A deselected plane is the only expected gap; once an operator
// selects Plane C, a missing root grant must remain visible as degradation.
func degradedReasonsFor(snapshot Snapshot) []string {
	reasons := make([]string, 0, len(snapshot.Planes))
	for _, health := range snapshot.Planes {
		if planeIsDeselected(health) {
			continue
		}
		switch {
		case !health.Available:
			reasons = append(reasons, health.Plane.Name()+" unavailable: "+planeIdleReason(health))
		case !health.Running:
			reasons = append(reasons,
				health.Plane.Name()+" available but not running: "+planeIdleReason(health))
		case health.Reason != "":
			// Running with a stated limitation is partial coverage, not full.
			// A plane delivering process events but not file events is missing
			// a whole tactic class, and a snapshot that called that complete
			// would let an operator read reduced coverage as a clean host.
			reasons = append(reasons, health.Plane.Name()+" partially covered: "+health.Reason)
		}
	}
	return reasons
}

func planeIsDeselected(health PlaneHealth) bool {
	reason := strings.ToLower(health.Reason)
	return strings.Contains(reason, "not selected") ||
		strings.Contains(reason, "enable_host_plane")
}

const unprivilegedEgressLimit = "egress attribution is limited to this process's own sockets; " +
	"run the gateway elevated for machine-wide coverage"

// namingBudget caps how long one poll may spend naming peers.
//
// Half the poll interval, so naming can never make polls overlap, floored so
// a short interval still gets a usable window and ceilinged well under the
// API client's scan timeout -- an operator-triggered scan has to answer.
func namingBudget(interval time.Duration) time.Duration {
	budget := interval / 2
	if budget < minNamingBudget {
		budget = minNamingBudget
	}
	if budget > maxNamingBudget {
		budget = maxNamingBudget
	}
	return budget
}

func (s *Service) episodeFor(key procprobe.ProcKey, now time.Time) *episode {
	state, ok := s.episodes[key]
	if !ok {
		state = &episode{firstSeen: now}
		s.episodes[key] = state
	}
	return state
}

// planeHealth reports the original planes and Plane D when selected and supported
// by the deployment profile.
//
// Emitted on every tick including zero. If health were reported only while a
// plane was working, a subscription that died would leave no trace, and
// absence is the hardest thing to alert on.
func (s *Service) planeHealth(now time.Time, processOK, connectionOK bool) []PlaneHealth {
	capabilities := s.options.Platform.Capabilities()
	selected := make(map[string]bool, len(platform.Planes))
	for _, plane := range s.options.Config.EffectivePlanes() {
		selected[plane] = true
	}
	health := make([]PlaneHealth, 0, len(platform.Planes))
	for _, plane := range platform.Planes {
		if plane == platform.PlaneD && s.runtimeVisibility == nil {
			continue
		}
		capability := capabilities[plane]
		entry := PlaneHealth{
			Selected:  selected[string(plane)],
			Plane:     plane,
			Available: capability.Available,
			Mechanism: capability.Mechanism,
			Reason:    capability.Reason,
		}
		if !selected[string(plane)] {
			entry.Running = false
			entry.Reason = s.deselectedReason(plane)
			health = append(health, entry)
			continue
		}
		switch plane {
		case platform.PlaneA:
			entry.Running = capability.Available && processOK
		case platform.PlaneB:
			entry.Running = capability.Available && connectionOK
			var limits []string
			if !s.options.Acquirer.WideCoverage() {
				// Without machine-wide privilege the connection table is not
				// the host's, it is this process's own. On macOS that is the
				// dangerous shape: unprivileged lsof simply omits other
				// users' sockets rather than listing them unattributed, so
				// the unattributed count stays near zero and a blinded plane
				// is indistinguishable from a host with no egress. Coverage
				// is reported, never implied.
				limits = append(limits, unprivilegedEgressLimit)
			}
			if s.hostPlane != nil && s.hostPlane.coversConnects() {
				entry.Mechanism += " plus kernel connects (Tetragon)"
			}
			entry.Mechanism = s.egressMechanism(entry.Mechanism)
			if reason := s.dnsCaptureStatus(); reason != "" {
				// The plane still runs on reverse DNS; naming is just less
				// direct, and saying so beats silently downgrading confidence.
				limits = append(limits, reason)
			}
			if len(limits) > 0 {
				entry.Reason = strings.Join(limits, "; ")
			}
		case platform.PlaneC:
			entry.Running, entry.Mechanism, entry.Reason = s.hostPlaneHealth(capability)
			if s.options.Acquirer.Brokered() {
				// The local capability probe answered about the wrong
				// process. It asked whether *this* process can open a
				// netlink socket, and in a managed deployment the answer is
				// deliberately no -- while the helper, which actually holds
				// the plane, is delivering. Availability follows the source
				// that is running, or the plane reports itself unavailable
				// and running in the same breath.
				entry.Available = entry.Running || capability.Available
			}
			if entry.Running {
				entry.Backend = s.hostPlaneBackend()
			}
		case platform.PlaneD:
			entry.Running = capability.Available && processOK
			if capability.Available && !processOK {
				entry.Reason = "process table unreadable"
			}
		}
		if entry.Running {
			entry.ObservedAt = now
		}
		health = append(health, entry)
	}
	return health
}

// planeIdleReason explains a plane that could run and is not. Falls back to a
// plain statement rather than an empty string, because a degradation entry
// with no reason is the thing this subsystem refuses to emit.
func planeIdleReason(health PlaneHealth) string {
	if reason := strings.TrimSpace(health.Reason); reason != "" {
		return reason
	}
	return "not started"
}

// mergeKernelConnects adds kernel connects to the connection table, once
// per process and peer, and returns what the events said about the
// processes that are no longer in the process table.
func mergeKernelConnects(processes []procprobe.Process, connections []netprobe.Connection, connects []kernelConnect) ([]netprobe.Connection, []procprobe.Process) {
	if len(connects) == 0 {
		return connections, nil
	}
	peerOf := func(pid int, ip net.IP, port int) kernelConnectKey {
		return kernelConnectKey{pid: pid, peer: net.JoinHostPort(ip.String(), strconv.Itoa(port))}
	}
	seen := make(map[kernelConnectKey]bool, len(connections))
	for _, connection := range connections {
		if connection.PID > 0 && connection.RemoteIP != nil {
			seen[peerOf(connection.PID, connection.RemoteIP, connection.RemotePort)] = true
		}
	}
	live := make(map[int]bool, len(processes))
	for _, process := range processes {
		live[process.PID] = true
	}
	var exited []procprobe.Process
	for _, connect := range connects {
		if key := peerOf(connect.PID, connect.IP, connect.Port); !seen[key] {
			seen[key] = true
			connections = append(connections, netprobe.Connection{
				PID: connect.PID, RemoteIP: connect.IP, RemotePort: connect.Port, State: netprobe.StateEstablished,
			})
		}
		if !live[connect.PID] {
			live[connect.PID] = true
			exited = append(exited, procprobe.Process{PID: connect.PID, Name: connect.Name, Cmdline: connect.Cmdline, User: connect.User})
		}
	}
	return connections, exited
}

// egressMechanism names how plane B names peers, so status never claims a
// DNS capture that is off or failed to start.
func (s *Service) egressMechanism(base string) string {
	if !s.options.Config.DNSCapture || s.dnsCap == nil {
		return base + "; peers named by reverse DNS (dns_capture off)"
	}
	s.mu.RLock()
	captureErr := s.dnsCaptureErr
	s.mu.RUnlock()
	if captureErr != "" {
		return base + "; peers named by reverse DNS (dns capture unavailable)"
	}
	return base + " and DNS capture (" + s.dnsCap.Mechanism() + ")"
}

// dnsCaptureStatus reports what DNS capture is or is not contributing.
//
// Returns "" when capture is off and was never asked for, because an operator
// who did not enable it does not need to be told it is not running.
func (s *Service) dnsCaptureStatus() string {
	if !s.options.Config.DNSCapture {
		return ""
	}
	s.mu.RLock()
	captureErr := s.dnsCaptureErr
	s.mu.RUnlock()
	if captureErr != "" {
		return "dns capture unavailable, peers named by reverse DNS only: " + captureErr
	}
	if s.dnsCache != nil && s.dnsCache.Observed() == 0 {
		return "dns capture running but has observed no answers yet"
	}
	return ""
}

// deselectedReason names the setting an operator has to change to turn a
// plane on.
//
// Plane C has two gates -- the planes list and the enable_host_plane opt-in --
// and EffectivePlanes drops it when either is unset. Reporting both as "not
// selected in ai_discovery.runtime.planes" sends someone who listed "c" to a
// list that already contains it. Naming the gate that is actually shut is the
// difference between a reason and a redirection.
func (s *Service) deselectedReason(plane platform.Plane) string {
	if plane == platform.PlaneC && s.options.Config.HostPlaneRequestedWithoutOptIn() {
		return "plane c is listed in ai_discovery.runtime.planes but " +
			"ai_discovery.runtime.enable_host_plane is false; the opt-in is where " +
			"the privilege and privacy decision is recorded"
	}
	return "not selected in ai_discovery.runtime.planes"
}

// hostPlaneHealth reports Plane C from the running source rather than from the
// platform capability alone.
//
// The capability says what this host could do; this says what it is actually
// doing, and the two differ in exactly the cases worth reporting -- a source
// that failed to start, or one running with only part of its coverage.
func (s *Service) hostPlaneHealth(capability platform.Capability) (running bool, mechanism, reason string) {
	if s.hostPlane == nil {
		return false, capability.Mechanism, s.deselectedReason(platform.PlaneC)
	}
	s.mu.RLock()
	startErr, retrying := s.hostPlaneStartErr, s.hostPlaneRetrying
	s.mu.RUnlock()
	suffix := ""
	if retrying {
		suffix = "; reconnecting"
	}
	if startErr != "" {
		return false, capability.Mechanism, startErr + suffix
	}
	_, _, up, coverage := s.hostPlane.stats()
	if !up {
		if s.reconnectsHelper() {
			return false, capability.Mechanism, "the sensor helper closed the event stream" + suffix
		}
		return false, capability.Mechanism, "the kernel event source stopped delivering"
	}
	// Partial coverage is running, with the gap named. Reporting it as fully
	// up would hide a whole missing event class; reporting it as down would
	// discard the half that works.
	reason = strings.Join(coverage.Limitations, "; ")
	if s.hostPlane.enableFileDropDetection {
		fileDropLimit := "file-drop detection is limited to the paths watched by this source"
		if !coverage.FileDropAccess {
			fileDropLimit = "file-drop detection is unavailable because this source cannot establish read and write access"
		} else if coverage.FileDropPathOnly {
			fileDropLimit = "file-drop evidence corroborates an audited path without native file identity"
		}
		if reason != "" {
			reason += "; "
		}
		reason += fileDropLimit
	}
	return true, coverage.Mechanism, reason
}

// hostPlaneBackend is a copy of the running Plane C source's backend: what
// the managed Linux helper runs its process half on, with the host's own
// Tetragon policies as the helper's kernel_status and the gateway counted
// them. nil everywhere else.
func (s *Service) hostPlaneBackend() *plane.Backend {
	if s.hostPlane == nil {
		return nil
	}
	_, _, running, coverage := s.hostPlane.stats()
	if !running || coverage.Backend == nil {
		return nil
	}
	backend := *coverage.Backend
	backend.Policies = append([]plane.BackendPolicy(nil), coverage.Backend.Policies...)
	backend.CustomerPolicies = nil
	s.mu.RLock()
	kernel := copyKernelState(s.kernel)
	s.mu.RUnlock()
	_, counts, total := s.hostPlane.customerSnapshot()
	mergeCustomer(&backend, kernel, counts, total)
	return &backend
}

// hostPlaneFindings scores the accumulated agent sessions.
//
// A host-plane finding is per agent session rather than per process: the whole
// point is that five separate per-process findings for one credential-read-to-
// exfiltration sequence would be five alerts nobody joins up.
//
// Each session is attributed to the account that runs its agent (GAP-1250):
// a session no lookup ties to an account is labelled unattributed rather
// than left with an empty user.
func (s *Service) hostPlaneFindings(
	now time.Time, minRisk int, correlator *correlate.Correlator, owners *ownerResolver,
) []Finding {
	if s.hostPlane == nil {
		return nil
	}
	harvested := s.hostPlane.harvest(now, minRisk)
	// What the sessions did since the poll read the process table may follow
	// a pid being handed on: the book hears of it before attributing them.
	owners.book.heard(s.hostPlane.takeLifecycle())
	findings := make([]Finding, 0, len(harvested))
	for _, session := range harvested {
		correlation := correlator.Connector(correlate.Observation{
			PID: session.RootPID, AgentName: session.AgentName, ExeName: session.AgentName,
			StartedAt: session.RootStart,
		})
		account := owner{Attribution: AttributionUnattributed}
		if !session.NativeFileDrop {
			account = owners.resolve(session.Processes, session.ConfigPaths)
		}
		if account.Attribution == AttributionUnattributed && session.Root.UID != nil {
			// The kernel event that started the root process (Tetragon's exec,
			// the Linux helper's or event source's, or the macOS Endpoint
			// Security audit token's euid) named its uid. It is the root
			// instance's own, never a later holder's of its pid. The event
			// source names the account only from a cache, so a uid it saw for
			// the first time is named here, off the event loop (p0-round
			// GAP-1389). A uid no account holds stays unattributed.
			name := session.Root.User
			if name == "" {
				name = accountOfUID(*session.Root.UID)
			}
			if name != "" {
				account = owner{User: name, Attribution: AttributionProcessOwner}
			}
		}
		findings = append(findings, Finding{
			FindingID:         hostFindingID(session),
			PID:               session.RootPID,
			Process:           session.AgentName,
			User:              account.User,
			UserSID:           account.SID,
			Attribution:       account.Attribution,
			AttributionReason: account.Reason,
			AgentName:         session.AgentName,
			Score:             session.Score,
			Severity:          scoring.SeverityFor(session.Score),
			Signals:           session.Signals,
			Correlation:       correlation,
			FirstSeen:         session.FirstSeen,
			LastSeen:          session.LastSeen,
			Exe:               session.Root.Exe,
			UID:               session.Root.UID,
			AUID:              session.Root.AUID,
			Connector:         session.Root.Agent.Connector,
			// A heuristic or IDE-hosted root still attributes the session;
			// it is only never an enforcement anchor.
			NotEnforcedReason: session.Root.Agent.ObserveOnly,
			Activities:        session.Activities,
		})
	}
	return findings
}

// hostFindingID is stable for an agent session so repeated emissions update
// rather than accumulate.
func hostFindingID(session hostFinding) string {
	digest := sha256.Sum256([]byte(fmt.Sprintf("host|%d|%d|%s|%d",
		session.RootPID, procprobe.KeyOf(session.RootPID, session.RootStart).Start,
		session.AgentName, session.FirstSeen.UnixNano())))
	return "chain-" + hex.EncodeToString(digest[:8])
}

// correlateFinding picks the join most specific to what was observed.
func correlateFinding(
	correlator *correlate.Correlator,
	process procprobe.Process,
	result planeBResult,
	tracker *agentchain.Tracker,
) correlate.Result {
	observation := correlate.Observation{
		PID: process.PID, ExeName: process.Name, StartedAt: process.StartedAt,
	}
	if attribution, ok := tracker.Attribute(process.PID); ok {
		observation.AgentName = attribution.AgentName
	}
	if result.localInferenceClient || result.listeningModelPort != "" {
		observation.ModelHint = result.listeningModelPort
		return correlator.LocalModel(observation)
	}
	for _, provider := range result.providers {
		if provider.Category == "sanctioned" {
			continue
		}
		observation.ProviderDomain = provider.Hostname
		return correlator.ProviderDomain(observation)
	}
	return correlator.Connector(observation)
}

// applyCorrelation attenuates or escalates according to the verdict.
//
// Unobserved does neither, and the tag is still attached so the blindness is
// recorded rather than merely not scored.
func applyCorrelation(signals []scoring.Signal, result correlate.Result) []scoring.Signal {
	switch result.Verdict {
	case correlate.VerdictAccounted:
		for index := range signals {
			if !isLocalInferenceSignal(signals[index].ID) {
				continue
			}
			signals[index].Weight = int(float64(signals[index].Weight) * scoring.CorroboratedWeightScale)
		}
	case correlate.VerdictUnaccounted:
		if hasLocalInference(signals) {
			signals = append(signals, scoring.Signal{
				ID:     "uninventoried_local_model",
				Title:  "sustained local inference that discovery cannot account for",
				Detail: result.Reason,
				Weight: scoring.WeightUninventoriedLocalModel,
			})
		}
	}
	return signals
}

func isLocalInferenceSignal(id string) bool {
	switch id {
	case "local_model_runtime", "local_inference_client", "local_model_server_port",
		"inference_heartbeat", "model_resident_memory":
		return true
	}
	return false
}

func hasLocalInference(signals []scoring.Signal) bool {
	for _, signal := range signals {
		if isLocalInferenceSignal(signal.ID) {
			return true
		}
	}
	return false
}

func isScriptable(name string) bool { return scriptableRuntimes[normalizeRuntimeName(name)] }

// findingID is stable for a process episode so repeated emissions update
// rather than accumulate.
//
// The episode start is part of the digest, and has to be: pid, name and user
// alone all repeat after the kernel recycles a pid for the same program under
// the same account, which on a busy host is ordinary rather than exotic. Two
// distinct episodes then share an id, and a consumer that upserts by
// finding_id -- which the telemetry schema says it may, because the id is
// documented as stable for the life of an episode -- overwrites the earlier
// finding with the later one instead of recording both.
//
// The score is deliberately not an input: including it would make every
// re-scoring of the same episode a new finding, which is the opposite
// failure.
func findingID(process procprobe.Process, episodeStart time.Time) string {
	digest := sha256.Sum256([]byte(fmt.Sprintf("%d|%d|%s|%s|%d",
		process.PID, process.Key().Start, process.Name, process.User, episodeStart.UnixNano())))
	return "run-" + hex.EncodeToString(digest[:8])
}

// SortedDegradedReasons is a stable rendering of the degradation list.
func SortedDegradedReasons(snapshot Snapshot) []string {
	reasons := append([]string(nil), snapshot.DegradedReasons...)
	sort.Strings(reasons)
	return reasons
}
