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
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/redaction"
	"github.com/defenseclaw/defenseclaw/internal/sensor/agentchain"
	"github.com/defenseclaw/defenseclaw/internal/sensor/plane"
	"github.com/defenseclaw/defenseclaw/internal/sensor/procprobe"
	"github.com/defenseclaw/defenseclaw/internal/sensor/scoring"
	"github.com/defenseclaw/defenseclaw/internal/sensor/tactics"
)

const (
	// maxKernelEventsPerPoll bounds the kernel control outcomes one poll
	// carries. An agent looping on a denied read must not grow a snapshot
	// without limit; the rest is counted.
	maxKernelEventsPerPoll = 512

	// hookRingSize and hookRingWindow bound the managed hook decisions kept
	// for joining: Claude Code's approval prompt alone delays a tool's exec
	// by 15-20 s after its PreToolUse decision.
	hookRingSize   = 4096
	hookRingWindow = 120 * time.Second
	// hookUntimedWindow is how long a decision for a tool that runs no shell
	// command (a search tool spawning rg) can match a process by time alone.
	hookUntimedWindow = 10 * time.Second
	// hookClockSkew lets a decision stamped by the gateway slightly after
	// the kernel stamped the exec still match it.
	hookClockSkew = 2 * time.Second

	// maxToolJoins bounds the joins kept for tool-call processes.
	maxToolJoins = 8192

	// maxKernelConnects bounds the kernel connects kept between two polls;
	// the rest is counted. The connect policy sends at most one event a
	// minute per process and peer.
	maxKernelConnects = 4096
)

// hostPlane consumes the kernel event stream, attributes each observation to
// the agent responsible for it, and accumulates per-agent sessions.
//
// The lineage gate lives here and nowhere else: an observation whose process
// has no AI agent above it is discarded before it can become a signal. That is
// the difference between this and a mediocre EDR, and it is also the primary
// false-positive control -- these tactics are far too ordinary on a developer
// machine to report without an actor attached.
type hostPlane struct {
	source     plane.Source
	tracker    *agentchain.Tracker
	indicators tactics.IndicatorSet
	// clientChecksums reads the signed release checksums of a Claude Code
	// version, which an exec's source-read image digest is compared with.
	clientChecksums         func(string) ([][32]byte, bool)
	window                  time.Duration
	minStages               int
	enableFileDropDetection bool
	runtimeTools            *runtimeObservedTools
	// hooks holds the managed hook decisions tool-call processes are joined
	// against; nil where decisions are not joined (not a managed host).
	hooks *hookRing
	// wrapperHold is how long a transparent wrapper's record waits for its
	// child's exec; zero records it at once.
	wrapperHold time.Duration
	// wrapperDirs are where the wrappers a Tetragon exec is matched with
	// by image identity are installed (wrapperBinaryDirs).
	wrapperDirs []string
	// coldHold is how long a client exec's record waits for its release
	// manifest, polled every coldPoll; zero records it at once.
	coldHold, coldPoll time.Duration
	// providerConfig decides an agent's read of its own provider config
	// (ownProviderConfigRead).
	providerConfig providerConfigFacts

	mu sync.Mutex
	// wrappers are the transparent wrapper records waiting for their
	// child's exec, by the wrapper's pid (GAP-0055).
	wrappers map[int]*heldWrapper
	// coldClients are the client exec records waiting for the release
	// manifest of their version (GAP-0065) or for their image digest
	// (GAP-0067), by pid.
	coldClients map[int]*heldWrapper
	// linkedWrappers counts the wrapper records that wait with a held child
	// record instead of in wrappers; they count against maxHeldWrappers.
	linkedWrappers int
	// sessions are keyed by the root process instance, not its pid: an agent
	// that reuses an exited agent's pid starts its own session (GAP-1372).
	sessions map[hostSessionKey]*agentchain.Session
	// meta is the per-session detail the scored session does not carry,
	// keyed like sessions.
	meta             map[hostSessionKey]*sessionMeta
	fileDrops        map[fileDropKey]fileDropWrite
	worktrees        plane.FileDropWorktrees
	fileDropBrokered bool
	nativeFileDropOn bool
	nativeFileDrops  atomic.Pointer[nativeFileDropSnapshot]
	// joins are the hook joins of tool-call processes (an agent's direct
	// children), which their descendants' activity inherits.
	joins toolJoins
	// kernelEvents are the kernel control outcomes since the last drain.
	kernelEvents  []KernelEvent
	kernelDropped int64
	// connects are the kernel tcp_connect events since the last drain (the
	// Tetragon backend in observe and enforce), one per process and peer.
	connects        map[kernelConnectKey]kernelConnect
	connectsDropped int64
	// gated counts observations discarded for having no agent above them. It
	// is the denominator that makes the lineage gate auditable rather than
	// invisible.
	gated int64
	// classified counts observations that became a tactic.
	classified int64
	running    bool
	started    bool
	coverage   plane.Coverage
	// retired are the losses (buffer drops, kernel overflows, the backend's
	// events lost) of the sources replaced before the running one started,
	// added to its coverage; pendingRetired those of the source replaced
	// last, which its final coverage (coverage) shows until the next source
	// starts (cowork-1-0-8 GAP-0080).
	retired, pendingRetired plane.Losses

	// handled counts every event consumed; containerEvents those from
	// container processes, routed to that count and never joined to a host
	// session; ownEvents DefenseClaw's own processes (gateway, helper,
	// verified hooks), kept in the lineage and never scored; hookUnexpected
	// the processes started under a verified hook that are not its tools.
	handled         atomic.Int64
	containerEvents atomic.Int64
	ownEvents       atomic.Int64
	hookUnexpected  atomic.Int64
	// clientExecs counts the client exec events by digest state.
	clientExecs clientExecCounts
	// customer holds the events of the host's own Tetragon policies:
	// attributed records, the latest of them and per-policy counts.
	customer customerPlane
	// blocks are the recent attributed denials, DefenseClaw's controls' and
	// customer policies', for the developer notice.
	blocks []KernelBlock

	// done is closed when the consumer of the started source stops: a
	// source whose stream ended is replaced with a fresh one before Plane C
	// starts again (GAP-1418).
	done chan struct{}

	// lifecycle holds the creations and exits seen since the owner book
	// last took them (GAP-1403), at most maxLifecycleEvents of them.
	lifecycle      pidEvents
	lifecycleCount int
}

// hostSessionKey keeps the first pid/start key stable through a late exec or
// a later poll, while instance separates pid reuse when start was unknown.
type hostSessionKey struct {
	process  procprobe.ProcKey
	instance uint64
	// This key is independent of process ancestry learned from Tetragon.
	nativeFileDropTicks uint64
}

// kernelConnect is a process's connection to a peer as a kernel connect
// event reported it, with what the event said about the process.
type kernelConnect struct {
	PID     int
	Name    string
	Cmdline string
	User    string
	IP      net.IP
	Port    int
}

type kernelConnectKey struct {
	pid  int
	peer string
}

// sessionMeta is what one agent session's records say beyond the score.
type sessionMeta struct {
	root       agentchain.ProcessFacts
	activities map[tactics.Tactic]*RuntimeActivity
}

func newHostPlane(
	source plane.Source, tracker *agentchain.Tracker,
	indicators tactics.IndicatorSet, window time.Duration, minStages int,
) *hostPlane {
	return &hostPlane{
		source: source, tracker: tracker, indicators: indicators,
		clientChecksums: claudeReleases.checksums,
		wrapperHold:     wrapperHold,
		wrapperDirs:     wrapperBinaryDirs,
		coldHold:        coldClientHold,
		coldPoll:        coldClientPoll,
		providerConfig:  defaultProviderConfigFacts(),
		window:          window, minStages: minStages,
		sessions: make(map[hostSessionKey]*agentchain.Session),
		meta:     make(map[hostSessionKey]*sessionMeta),
		joins:    newToolJoins(maxToolJoins),
	}
}

// start begins consumption. A source that cannot start is reported to the
// caller rather than retried silently: the capability layer has already said
// the plane should work here, so a failure is a fact an operator needs.
func (h *hostPlane) start(ctx context.Context) error {
	h.mu.Lock()
	source := h.source
	h.mu.Unlock()
	if h.enableFileDropDetection {
		if capture, ok := source.(plane.FileDropSource); ok {
			capture.EnableFileDropAccess()
		}
	}
	if err := source.Start(ctx); err != nil {
		return err
	}
	done := make(chan struct{})
	h.mu.Lock()
	h.running = true
	h.started = true
	h.done = done
	h.retired = h.retired.Add(h.pendingRetired)
	h.pendingRetired = plane.Losses{}
	h.coverage = source.Coverage()
	h.mu.Unlock()

	go h.consume(ctx, source, done)
	return nil
}

func (h *hostPlane) consume(ctx context.Context, source plane.Source, done chan struct{}) {
	defer func() {
		h.mu.Lock()
		h.running = false
		h.mu.Unlock()
		close(done)
	}()
	events := source.Events()
	for {
		select {
		case <-ctx.Done():
			return
		case event, ok := <-events:
			if !ok {
				return
			}
			h.handle(event)
		}
	}
}

// stopped is closed when the consumer of the started source stops; it is
// nil while no source has started.
func (h *hostPlane) stopped() <-chan struct{} {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.done == nil {
		return nil
	}
	return h.done
}

// ended reports a source that started and whose stream has since ended.
func (h *hostPlane) ended() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.started && !h.running
}

// replaceSource closes the source whose stream ended and puts next in its
// place. A brokered stream cannot be started twice (its connection is gone
// and its buffer is closed), so a reconnect needs a fresh source. Sessions,
// counters and the lineage tracker carry over (GAP-1418), and so do the
// ended source's losses (plane.Losses: buffer drops, kernel overflows, the
// backend's events lost): its final coverage stands until the next source
// starts, which then adds them (cowork-1-0-8 GAP-0080).
// The final coverage is read before the swap, and the swap is one step, so
// stats never shows the ended source's start coverage without its drops; a
// source that never started (its start failed) leaves the coverage before
// it standing (g072 review 2 N3).
func (h *hostPlane) replaceSource(next plane.Source) {
	h.mu.Lock()
	previous := h.source
	h.mu.Unlock()
	var final plane.Coverage
	if previous != nil {
		final = previous.Coverage()
	}
	h.mu.Lock()
	if previous != nil {
		if h.started {
			h.coverage = final
		}
		h.pendingRetired = h.pendingRetired.Add(final.Losses())
	}
	h.source = next
	h.started = false
	h.done = nil
	h.mu.Unlock()
	if previous != nil {
		_ = previous.Close()
	}
}

func (h *hostPlane) handle(event plane.Event) {
	defer h.handled.Add(1)
	if event.PolicyOwner == plane.PolicyOwnerCustomer || event.Kind == plane.KindPolicyEvent {
		// An event of the host's own Tetragon policy: a record of its own,
		// never a tactic, a score, a Plane B connect or a kernel control's
		// outcome (customer.go).
		h.handleCustomer(event)
		return
	}
	if event.Kind == plane.KindImageDigest {
		// The image digest of an earlier exec, read after that exec's
		// event went out: it decides that exec's held record, if any. It
		// is no process event of its own.
		h.mu.Lock()
		h.settleImageDigestLocked(event)
		h.mu.Unlock()
		return
	}
	if event.ContainerID != "" {
		// A container process (a devcontainer, a docker run on a managed
		// host): counted, and never joined to a host agent session. Its
		// processes are not the host agent's, whatever their names say, and
		// no host process descends from them.
		h.containerEvents.Add(1)
		return
	}
	at := event.At
	if at.IsZero() {
		at = time.Now()
	}
	// Every exec teaches the tracker, whether or not it classifies. Lineage is
	// built from the whole process tree; discarding non-agent execs would break
	// attribution for the agent -> sh -> cat chain this exists to follow.
	switch event.Kind {
	case plane.KindExec:
		h.tracker.ObserveExecEvent(agentchain.ExecObservation{
			PID: event.PID, PPID: event.PPID, ResponsiblePID: event.ResponsiblePID,
			Name: event.Name, Exe: event.Exe, Cmdline: event.Cmdline, User: event.User,
			UID: event.UID, AUID: event.AUID,
			ExecID: event.ExecID, ParentExecID: event.ParentExecID, StartNS: event.StartNS,
			Created: agentchain.Creation{At: at, SID: event.UserSID},
		})
		h.noteRuntimeToolExec(event)
		if event.UID != nil {
			// Starts the account lookup a provider config read is checked
			// against, where the source did not (Tetragon).
			_ = h.providerConfig.home(*event.UID)
		}
		h.noteLifecycle(event, at)
		if event.Hook == plane.HookUnexpected {
			h.hookUnexpected.Add(1)
		}
		if h.hooks != nil && event.Hook == "" && !event.Self {
			h.joinToolCall(event)
		}
	case plane.KindExit:
		h.noteRuntimeToolExit(event)
		h.tracker.ObserveExitEvent(event.PID, event.ExecID)
		h.noteLifecycle(event, at)
		return
	}
	if event.Self || event.Hook == plane.HookVerified {
		// DefenseClaw's own gateway, helper and verified hooks stay in the
		// lineage, so what they start is attributed through them, and are
		// excluded from scoring. Counted, never hidden.
		h.ownEvents.Add(1)
		return
	}
	if event.Kind == plane.KindConnect {
		// Plane B's evidence, not a host-plane tactic: the next poll scores
		// it as a connection of its process.
		h.recordConnect(event)
		return
	}
	if h.enableFileDropDetection && event.FileAccess != "" {
		h.observeFileDrop(event)
	}
	if event.Kind == plane.KindFileAccess {
		return
	}
	if event.Kind == plane.KindExec && event.Fork && event.ImageVersion != "" && !h.indicators.KeepClientMCP {
		// The fork of a process in a Claude release image: its image and
		// argv are its parent's, already classified on the parent's exec,
		// or, read after the child exec'd, that exec's, whose own event
		// follows. It is never a client exec of its own: classifying or
		// holding it recorded the client a second time (GAP-0067). The
		// tracker has its lineage. Secure Client keeps classifying the
		// client's own argv, so its forks too, as before.
		h.clientExecs.forks.Add(1)
		return
	}

	var (
		lineage    agentchain.Lineage
		attributed bool
		looked     bool
	)
	if event.Outcome == plane.OutcomeWouldBlock || event.Outcome == plane.OutcomeBlocked {
		// A kernel control's verdict is recorded whatever the gateway's own
		// lineage says: the helper's anchors decided the scope, and a denial
		// happened either way.
		lineage, attributed = h.tracker.Lineage(event.PID, event.ExecID)
		looked = true
		h.recordKernelEvent(event, lineage, attributed)
	}

	cmdline := commandWordCmdline(event.Cmdline)
	// The client identity comes from the exec event alone: the image digest
	// its source read at exec time, checked against the signed release
	// manifest. Nothing here reads the process, its image or its account,
	// which an unprivileged gateway cannot and an exited process does not
	// allow. The lineage gate runs first, and the manifest lookup never
	// waits: an attributed client exec of a version not yet cached starts
	// its fetch and is classified as before; holdColdClientLocked keeps its
	// record until the manifest, or a digest still being read, is in.
	claudeClient, verifiedClient := false, false
	if event.Kind == plane.KindExec && !h.indicators.KeepClientMCP && event.ImageVersion != "" && h.clientChecksums != nil {
		if !looked {
			lineage, attributed = h.tracker.Lineage(event.PID, event.ExecID)
			looked = true
		}
		if attributed {
			h.clientExecs.seen[digestStateIndex(event.ImageDigestState)].Add(1)
			checksums, _ := h.clientChecksums(event.ImageVersion)
			lower := strings.ToLower(cmdline)
			verifiedClient = event.ImageSHA256 != "" && signedClaudeRelease(event.ImageSHA256, checksums)
			claudeClient = verifiedClient &&
				(strings.Contains(lower, "mcp") || strings.Contains(lower, "@modelcontextprotocol/"))
		}
	}
	observation := tactics.Observation{
		Kind:         string(event.Kind),
		PID:          event.PID,
		Name:         event.Name,
		ClaudeClient: claudeClient,
		Cmdline:      cmdline,
		Path:         event.Path,
		Detail:       event.Detail,
	}
	match, ok := tactics.Classify(observation, h.indicators)
	if !ok {
		h.mu.Lock()
		h.settleWrappersLocked(event, verifiedClient, false, nil)
		h.mu.Unlock()
		return
	}

	if !looked {
		lineage, attributed = h.tracker.Lineage(event.PID, event.ExecID)
	}
	if !attributed {
		// The lineage gate. A developer running sudo produces nothing here.
		h.mu.Lock()
		h.settleWrappersLocked(event, verifiedClient, true, nil)
		h.gated++
		h.mu.Unlock()
		return
	}
	if ownProviderConfigRead(event, lineage, match, h.indicators, h.providerConfig) {
		// The agent itself loading its own account's config of its model
		// provider (Claude Code on Bedrock, GAP-1189): not credential access.
		return
	}

	instance := h.tracker.InstanceOfProcess(event.PID, event.ExecID)
	h.mu.Lock()
	defer h.mu.Unlock()
	// A held wrapper whose child is this exec waits with this exec's own
	// hold: for its release manifest (GAP-0055 after a gateway start), or for
	// its child when it is a wrapper too (a chain such as timeout 300 nice).
	held := h.holdColdClientLocked(event, lineage, match, at, instance, observation)
	if held == nil {
		held = h.wrapperRecordLocked(event, lineage, match, at, instance)
	}
	h.settleWrappersLocked(event, verifiedClient, true, held)
	switch {
	case held == nil:
		h.recordLocked(event, lineage, match, at, instance)
	case held.level() > 0:
		h.holdWrapperLocked(held)
	default:
		// A client hold whose manifest came in since the lookup above is
		// decided now, with the wrappers just linked to it.
		h.settleColdClientLocked(event.PID, held, false)
	}
}

// recordLocked adds one attributed observation to its agent's session.
func (h *hostPlane) recordLocked(
	event plane.Event, lineage agentchain.Lineage, match tactics.Match, at time.Time, instance agentchain.Instance,
) {
	root := hostSessionKey{
		process:  procprobe.KeyOf(lineage.RootPID, lineage.RootKeyStart),
		instance: lineage.RootInstance,
	}
	h.recordSessionLocked(root, event, lineage, match, at, instance)
}

func (h *hostPlane) recordFileDropLocked(event plane.Event, lineage fileDropLineage, match tactics.Match, at time.Time) {
	if lineage.rootTicks == 0 {
		h.recordLocked(event, lineage.Lineage, match, at, lineage.ActorInstance)
		return
	}
	root := hostSessionKey{
		process: procprobe.ProcKey{PID: lineage.RootPID}, nativeFileDropTicks: lineage.rootTicks,
	}
	// Reuse an ordinary native session only when its root was bound by
	// the same procfs start and owner. A Tetragon image timestamp cannot
	// establish that binding, even if the PID matches.
	nativeRoot, ok := h.tracker.Lineage(lineage.RootPID, "")
	if ok && nativeRoot.RootPID == lineage.RootPID && nativeRoot.Root.ExecID == "" &&
		nativeRoot.Root.StartNS == lineage.Root.StartNS && nativeRoot.Root.UID != nil &&
		lineage.Root.UID != nil && *nativeRoot.Root.UID == *lineage.Root.UID {
		root = hostSessionKey{
			process: procprobe.KeyOf(nativeRoot.RootPID, nativeRoot.RootKeyStart), instance: nativeRoot.RootInstance,
		}
		lineage.Root = nativeRoot.Root
	}
	h.recordSessionLocked(root, event, lineage.Lineage, match, at, lineage.ActorInstance)
}

func (h *hostPlane) recordSessionLocked(
	root hostSessionKey, event plane.Event, lineage agentchain.Lineage, match tactics.Match, at time.Time,
	instance agentchain.Instance,
) {
	user := ""
	if event.UserSID != "" {
		user = event.User
	}
	h.classified++
	if event.Kind == plane.KindExec && event.ImageVersion != "" {
		h.clientExecs.reported[digestStateIndex(event.ImageDigestState)].Add(1)
	}
	session, exists := h.sessions[root]
	if !exists {
		session = agentchain.NewSession(lineage.RootPID, lineage.AgentName, at)
		session.RootName = lineage.RootName
		h.sessions[root] = session
	}
	if session.RootStart.IsZero() && !lineage.RootStart.IsZero() {
		session.RootStart = lineage.RootStart
	}
	if session.RootBorn.IsZero() {
		session.RootBorn = lineage.RootBorn
	}
	session.Record(agentchain.Observation{
		Tactic:     match.Tactic,
		SignalID:   match.SignalID,
		Title:      match.Title,
		Detail:     match.Detail,
		PID:        event.PID,
		Start:      instance.Start,
		Born:       instance.Born,
		Instance:   instance.ID,
		User:       user,
		SID:        event.UserSID,
		Name:       event.Name,
		Path:       event.Path,
		Confidence: match.Confidence,
		At:         at,
	})
	h.noteActivityLocked(root, lineage, match.Tactic, event)
}

// noteActivityLocked folds one observation into its session's per-tactic
// detail.
func (h *hostPlane) noteActivityLocked(
	root hostSessionKey, lineage agentchain.Lineage, tactic tactics.Tactic, event plane.Event,
) {
	meta := h.meta[root]
	if meta == nil {
		meta = &sessionMeta{activities: make(map[tactics.Tactic]*RuntimeActivity)}
		h.meta[root] = meta
	}
	meta.root = lineage.Root
	if tactic == "" {
		return
	}
	activity := meta.activities[tactic]
	if activity == nil {
		activity = &RuntimeActivity{Tactic: tactic}
		meta.activities[tactic] = activity
	}
	if event.Source != "" {
		activity.Source = event.Source
	}
	if event.UID != nil {
		activity.UID, activity.AUID = copyIntPtr(event.UID), copyIntPtr(event.AUID)
	}
	if event.User != "" {
		activity.User = event.User
	}
	switch rank := outcomeRank(event.Outcome); {
	case rank > outcomeRank(activity.Outcome):
		activity.Outcome, activity.Control, activity.Hits = event.Outcome, event.Control, 1
	case rank > 0 && event.Outcome == activity.Outcome && event.Control == activity.Control:
		activity.Hits++
	}
	if h.hooks == nil || lineage.Depth == 0 {
		return
	}
	join, ok := h.joins.get(toolKey(lineage.Child.PID, lineage.Child.ExecID))
	if !ok {
		return
	}
	switch {
	case activity.Hook == nil || (activity.Hook.Seen && join.Seen):
		// The latest joined decision.
		activity.Hook = &join
	case !join.Seen:
		// Any observation outside a hook decision keeps the tactic marked:
		// agent activity without a hook decision is the record worth having.
		activity.Hook = &HookJoin{}
	}
}

// outcomeRank orders kernel outcomes by how much the kernel did.
func outcomeRank(outcome plane.KernelOutcome) int {
	switch outcome {
	case plane.OutcomeBlocked:
		return 3
	case plane.OutcomeWouldBlock:
		return 2
	case plane.OutcomeObserved:
		return 1
	}
	return 0
}

func copyIntPtr(value *int) *int {
	if value == nil {
		return nil
	}
	copied := *value
	return &copied
}

// recordKernelEvent keeps one kernel control outcome for the next poll.
func (h *hostPlane) recordKernelEvent(event plane.Event, lineage agentchain.Lineage, attributed bool) {
	at := event.At
	if at.IsZero() {
		at = time.Now()
	}
	record := KernelEvent{
		At: at, Outcome: event.Outcome, Control: event.Control,
		RuleID: KernelControlRuleID(event.Control), Policy: event.Policy,
		Kind: event.Kind, Path: event.Path, PID: event.PID, ExecID: event.ExecID,
		Process: event.Name, Exe: event.Exe, UID: copyIntPtr(event.UID), AUID: copyIntPtr(event.AUID),
		User: event.User,
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if attributed {
		record.AgentName, record.RootPID = lineage.AgentName, lineage.RootPID
		record.Connector = firstNonEmptyString(lineage.SessionRoot.Agent.Connector, lineage.Root.Agent.Connector)
		if h.hooks != nil && lineage.Depth > 0 {
			if join, ok := h.joins.get(toolKey(lineage.Child.PID, lineage.Child.ExecID)); ok {
				record.Hook = &join
			}
		}
		if record.Outcome == plane.OutcomeBlocked {
			block := KernelBlock{
				At: at, Owner: plane.PolicyOwnerDefenseClaw, Control: record.Control, RuleID: record.RuleID,
				Policy: record.Policy, Process: record.Process, Target: record.Path, UID: copyIntPtr(record.UID),
				RootPID: record.RootPID, SessionRootPID: lineage.SessionRoot.PID, Connector: record.Connector,
			}
			if record.Hook != nil && record.Hook.Seen {
				block.SessionID, block.ToolInvocationID = record.Hook.SessionID, record.Hook.ToolInvocationID
			}
			block.ID = kernelBlockID(block.Owner, record.Policy, record.ExecID, record.PID, record.Path, at)
			h.noteBlockLocked(block)
		}
	}
	if len(h.kernelEvents) >= maxKernelEventsPerPoll {
		h.kernelDropped++
		return
	}
	h.kernelEvents = append(h.kernelEvents, record)
}

// drainKernelEvents hands over the kernel outcomes since the last drain.
// recordConnect keeps one kernel connect for the next poll.
func (h *hostPlane) recordConnect(event plane.Event) {
	host, portText, err := net.SplitHostPort(event.Remote)
	if err != nil || event.PID <= 0 {
		return
	}
	ip := net.ParseIP(host)
	port, err := strconv.Atoi(portText)
	if ip == nil || err != nil {
		return
	}
	key := kernelConnectKey{pid: event.PID, peer: event.Remote}
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, seen := h.connects[key]; seen {
		return
	}
	if len(h.connects) >= maxKernelConnects {
		h.connectsDropped++
		return
	}
	if h.connects == nil {
		h.connects = make(map[kernelConnectKey]kernelConnect)
	}
	h.connects[key] = kernelConnect{PID: event.PID, Name: event.Name, Cmdline: event.Cmdline, User: event.User, IP: ip, Port: port}
}

// drainConnects returns the kernel connects since the last drain, in pid
// and peer order, and how many did not fit.
func (h *hostPlane) drainConnects() ([]kernelConnect, int64) {
	h.mu.Lock()
	connects, dropped := h.connects, h.connectsDropped
	h.connects, h.connectsDropped = nil, 0
	h.mu.Unlock()
	keys := make([]kernelConnectKey, 0, len(connects))
	for key := range connects {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].pid != keys[j].pid {
			return keys[i].pid < keys[j].pid
		}
		return keys[i].peer < keys[j].peer
	})
	out := make([]kernelConnect, 0, len(keys))
	for _, key := range keys {
		out = append(out, connects[key])
	}
	return out, dropped
}

// coversConnects reports whether the running source delivers kernel
// connects.
func (h *hostPlane) coversConnects() bool {
	_, _, running, coverage := h.stats()
	if !running {
		return false
	}
	for _, kind := range coverage.Kinds {
		if kind == plane.KindConnect {
			return true
		}
	}
	return false
}

func (h *hostPlane) drainKernelEvents() ([]KernelEvent, int64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	events, dropped := h.kernelEvents, h.kernelDropped
	h.kernelEvents, h.kernelDropped = nil, 0
	return events, dropped
}

// joinToolCall labels a process an agent started directly -- a tool call's
// shell -- with the managed hook decision that covered it, at exec time: the
// decision is recorded before the hook answers, so it is already there when
// the tool runs. Its descendants inherit the label.
func (h *hostPlane) joinToolCall(event plane.Event) {
	if isHookLauncher(event.Cmdline) {
		// The vendor's launcher of a DefenseClaw hook is not a tool call.
		return
	}
	lineage, ok := h.tracker.Lineage(event.PID, event.ExecID)
	if !ok || lineage.Depth != 1 {
		return
	}
	connector := firstNonEmptyString(lineage.SessionRoot.Agent.Connector, lineage.Root.Agent.Connector)
	if isAgentShellSetup(connector, event.Cmdline) {
		// The agent's own setup shell is not a tool call either.
		return
	}
	at := event.At
	if at.IsZero() {
		at = time.Now()
	}
	uid := copyIntPtr(event.UID)
	if uid == nil {
		uid = lineage.SessionRoot.UID
	}
	join := h.hooks.join(hookExec{
		RootPID:   lineage.SessionRoot.PID,
		Connector: connector,
		UID:       uid,
		At:        at,
		Hashes:    shellCommandHashes(event.Cmdline),
		Shell:     isShellName(tactics.BaseName(firstNonEmptyString(event.Exe, firstField(event.Cmdline), event.Name))),
	}, func(peerPID int) (int, bool) {
		peer, ok := h.tracker.Lineage(peerPID, "")
		if !ok {
			return 0, false
		}
		return peer.SessionRoot.PID, true
	})
	h.mu.Lock()
	h.joins.put(toolKey(event.PID, event.ExecID), join, at)
	h.mu.Unlock()
}

// commandWordCmdline is a command line with its program named as a shell
// command names it. Tetragon reports argv[0] as the resolved binary
// (/usr/bin/sudo), and the classifier's command patterns are anchored on the
// command word (sudo -i), so an unreduced path would hide every one of them.
func commandWordCmdline(cmdline string) string {
	trimmed := strings.TrimLeft(cmdline, " \t")
	end := strings.IndexAny(trimmed, " \t")
	if end < 0 {
		end = len(trimmed)
	}
	first := trimmed[:end]
	if !strings.ContainsAny(first, `/\`) {
		return cmdline
	}
	return tactics.BaseName(first) + trimmed[end:]
}

// isHookLauncher reports a command line that runs a DefenseClaw hook. The
// quotes are ignored: Claude Code starts each hook as
// sh -c "'/opt/defenseclaw/bin/defenseclaw-hook' hook ...", and that shell,
// a direct child of the agent, took a tool call's decision by agent and time
// when the call waited for approval: the PermissionRequest hook's launcher
// starts a few milliseconds after the PreToolUse decision, before the tool's
// own shell (GAP-0023).
func isHookLauncher(cmdline string) bool {
	unquoted := hookLauncherQuotes.Replace(cmdline)
	return strings.Contains(unquoted, "defenseclaw-hook ") || strings.Contains(unquoted, "/.defenseclaw/hooks/")
}

var hookLauncherQuotes = strings.NewReplacer(`'`, "", `"`, "", `\`, "")

// isAgentShellSetup reports a shell Claude Code starts for itself before the
// first Bash call of a session: `bash -c env` (it reads the login
// environment) and `bash -c -l "SNAPSHOT_FILE=..."` (it writes the shell
// snapshot that its tool shells source). Both start between the PreToolUse
// decision and the tool's own shell, `bash -c "source <snapshot> && eval
// '...'"`, and took the first call's decision by agent and time (GAP-0023).
// A tool call never runs as either: Claude Code runs every Bash command
// through the snapshot shell.
func isAgentShellSetup(connector, cmdline string) bool {
	if connector != "claudecode" {
		return false
	}
	script, ok := shellScript(cmdline)
	if !ok {
		return false
	}
	return script == "env" || strings.HasPrefix(strings.TrimPrefix(script, `"`), "SNAPSHOT_FILE=")
}

// firstField is a command line's first word without its quotes.
func firstField(cmdline string) string {
	fields := strings.Fields(cmdline)
	if len(fields) == 0 {
		return ""
	}
	return strings.Trim(fields[0], `"'`)
}

func firstNonEmptyString(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

// maxLifecycleEvents bounds the creations and exits kept between two polls.
const maxLifecycleEvents = maxOwnerInstances

// noteLifecycle keeps a creation or exit for the owner book, which must hear
// that a pid was handed on before it attributes what the pid did next. It is
// called once the tracker has learnt the event, so it names the tracker's
// instance the event concerned.
func (h *hostPlane) noteLifecycle(event plane.Event, at time.Time) {
	if event.PID <= 0 {
		return
	}
	instance := h.tracker.InstanceOfProcess(event.PID, event.ExecID).ID
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.lifecycleCount >= maxLifecycleEvents {
		if h.lifecycle.Overflow.IsZero() {
			h.lifecycle.Overflow = at
		}
		return
	}
	if h.lifecycle.ByPID == nil {
		h.lifecycle.ByPID = map[int][]pidEvent{}
	}
	noted := pidEvent{At: at, Exit: event.Kind == plane.KindExit, Instance: instance}
	if !noted.Exit {
		noted.User, noted.SID = event.User, event.UserSID
	}
	h.lifecycle.ByPID[event.PID] = append(h.lifecycle.ByPID[event.PID], noted)
	h.lifecycleCount++
}

// takeLifecycle hands the creations and exits seen so far to the owner book.
func (h *hostPlane) takeLifecycle() pidEvents {
	h.mu.Lock()
	defer h.mu.Unlock()
	taken := h.lifecycle
	taken.Taken = time.Now()
	h.lifecycle, h.lifecycleCount = pidEvents{}, 0
	return taken
}

// hostFinding is one agent session, scored.
type hostFinding struct {
	RootPID int
	// NativeFileDrop roots have an account verified in the procfs sample.
	NativeFileDrop bool
	// RootStart is when the root process was created, zero when unknown.
	RootStart time.Time
	AgentName string
	// Processes are the session's process instances, root first, and
	// ConfigPaths the agent configuration files it wrote: what attributes
	// it to an account.
	Processes   []procRef
	ConfigPaths []string
	Score       int
	Signals     []scoring.Signal
	Stages      []tactics.Tactic
	FirstSeen   time.Time
	LastSeen    time.Time
	Root        agentchain.ProcessFacts
	Activities  []RuntimeActivity
}

// harvest expires stale observations and returns the sessions that currently
// score at or above the floor.
//
// Expiry runs on every harvest rather than on a timer, so a chain is a chain
// within its window rather than over the lifetime of a long-running agent, and
// a session that has gone quiet decays out instead of scoring forever.
func (h *hostPlane) harvest(now time.Time, minRisk int) []hostFinding {
	cutoff := now.Add(-h.window)
	h.mu.Lock()
	defer h.mu.Unlock()
	h.joins.expire(now.Add(-h.window - hookRingWindow))
	for key, write := range h.fileDrops {
		if write.at.Before(cutoff) {
			delete(h.fileDrops, key)
		}
	}

	findings := make([]hostFinding, 0, len(h.sessions))
	for root, session := range h.sessions {
		session.Expire(cutoff)
		if len(session.Observations()) == 0 {
			delete(h.sessions, root)
			delete(h.meta, root)
			continue
		}
		stages := session.TacticsSeen()
		meta := h.meta[root]
		activities := make([]RuntimeActivity, 0, len(stages))
		present := make(map[tactics.Tactic]bool, len(stages))
		for _, tactic := range stages {
			present[tactic] = true
			activity := RuntimeActivity{Tactic: tactic}
			if meta != nil && meta.activities[tactic] != nil {
				activity = copyActivity(*meta.activities[tactic])
			}
			activities = append(activities, activity)
		}
		var rootFacts agentchain.ProcessFacts
		if meta != nil {
			rootFacts = meta.root
			for tactic := range meta.activities {
				if !present[tactic] {
					delete(meta.activities, tactic)
				}
			}
		}
		score, signals := session.Score(h.minStages)
		if score < minRisk {
			continue
		}
		processes, configPaths := sessionOwnerEvidence(procRef{
			PID: root.process.PID, Start: session.RootStart, Born: session.RootBorn, Instance: root.instance,
			Name: session.RootName, At: session.LastSeen,
		}, session.Observations())
		findings = append(findings, hostFinding{
			RootPID: root.process.PID, RootStart: session.RootStart, AgentName: session.AgentName,
			NativeFileDrop: root.nativeFileDropTicks != 0,
			Processes:      processes, ConfigPaths: configPaths,
			Score: score, Signals: signals, Stages: stages,
			FirstSeen: session.FirstSeen, LastSeen: session.LastSeen,
			Root: rootFacts, Activities: activities,
		})
	}
	return findings
}

func copyActivity(activity RuntimeActivity) RuntimeActivity {
	activity.UID, activity.AUID = copyIntPtr(activity.UID), copyIntPtr(activity.AUID)
	if activity.Hook != nil {
		join := *activity.Hook
		join.RuleIDs = append([]string(nil), join.RuleIDs...)
		activity.Hook = &join
	}
	return activity
}

// sessionOwnerEvidence lists a session's process instances, root first,
// each with when the session last saw it and the account its events named,
// and the agent configuration files it wrote.
func sessionOwnerEvidence(root procRef, observations []agentchain.Observation) ([]procRef, []string) {
	type refKey struct {
		process  procprobe.ProcKey
		instance uint64
		sid      string
	}
	processes := []procRef{root}
	seen := map[refKey]int{{process: procprobe.KeyOf(root.PID, root.Start), instance: root.Instance}: 0}
	var configPaths []string
	for _, observation := range observations {
		if observation.PID > 0 {
			key := refKey{
				process:  procprobe.KeyOf(observation.PID, observation.Start),
				instance: observation.Instance, sid: strings.ToUpper(observation.SID),
			}
			if index, ok := seen[key]; !ok {
				seen[key] = len(processes)
				processes = append(processes, procRef{
					PID: observation.PID, Start: observation.Start, Name: observation.Name, At: observation.At,
					Born: observation.Born, Instance: observation.Instance, User: observation.User, SID: observation.SID,
					Descendant: observation.PID != root.PID,
				})
			} else if observation.At.After(processes[index].At) {
				processes[index].At = observation.At
			}
		}
		if observation.SignalID == "agent_config_persistence" && observation.Path != "" {
			configPaths = append(configPaths, observation.Path)
		}
	}
	return processes, configPaths
}

// stats reports what the gate did, so the lineage filter is auditable.
// stats reads the coverage from the running source each time rather than
// the copy taken at start: a source that falls behind reports it while it
// lasts and stops once it has caught up (GAP-1473), and the managed
// helper's Tetragon backend can fall back to cn_proc and come back while
// the stream runs.
func (h *hostPlane) stats() (classified, gated int64, running bool, coverage plane.Coverage) {
	h.mu.Lock()
	classified, gated, running, coverage = h.classified, h.gated, h.running, h.coverage
	source, retired := h.source, h.retired
	h.mu.Unlock()
	if running && source != nil {
		coverage = source.Coverage()
	}
	return classified, gated, running, plane.WithRetiredLosses(coverage, retired)
}

func (h *hostPlane) close() error {
	h.mu.Lock()
	source := h.source
	h.mu.Unlock()
	if source == nil {
		return nil
	}
	return source.Close()
}

// HookDecision is one managed hook decision, as the gateway's hook socket
// recorded it, for joining the processes of the tool call it covered.
type HookDecision struct {
	// Connector is the decision's connector ("claudecode").
	Connector        string
	SessionID        string
	ToolInvocationID string
	// CommandHash is HookCommandHash of the tool call's shell command; ""
	// for a tool that runs no command.
	CommandHash string
	// PeerPID and PeerUID are the hook process's kernel credentials
	// (SO_PEERCRED), never anything the caller sent.
	PeerPID int
	PeerUID int
	At      time.Time
	// Action is the decision's verdict for the tool it let run (allow or
	// alert) and RuleIDs its rule ids; the join keeps the first
	// MaxHookRuleIDs.
	Action  string
	RuleIDs []string
}

// hookExec is a tool-call process as the join sees it.
type hookExec struct {
	// RootPID is the session root of the agent that started it.
	RootPID   int
	Connector string
	UID       *int
	At        time.Time
	// Hashes are the hashes of the shell commands its command line may be
	// running (shellCommandHashes).
	Hashes []string
	// Shell marks a shell (sh, bash, ...). A shell tool's call runs in one,
	// so only a shell can take a command decision by agent and time: the
	// agent's own helpers (Claude Code's file index runs its own binary as
	// ripgrep, git) start beside a tool call, often just before it.
	Shell bool
}

// hookRing is a bounded ring of managed hook decisions.
type hookRing struct {
	mu      sync.Mutex
	entries []hookEntry
	next    int
	window  time.Duration
}

type hookEntry struct {
	HookDecision
	valid bool
	// used marks a command decision joined exactly: its command's shell.
	used bool
	// timed marks a command decision a shell took by agent and time only. No
	// other shell takes it by time, but the shell whose command hashes match
	// it still takes it exactly: another shell the agent starts between the
	// decision and the tool's shell (a status line command) must not leave
	// the tool call unjoined.
	timed bool
}

func newHookRing(capacity int, window time.Duration) *hookRing {
	return &hookRing{entries: make([]hookEntry, capacity), window: window}
}

func (r *hookRing) record(decision HookDecision) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.entries[r.next] = hookEntry{HookDecision: decision, valid: true}
	r.next = (r.next + 1) % len(r.entries)
}

// join matches a tool-call process to the oldest decision it can belong to:
// exact when its shell command hashes equal a decision's of the same agent
// (or, when the decision's hook process is not in the lineage table, of the
// same user and connector), temporal when only the agent and the time agree,
// and for a command decision only when the process is a shell. A command
// decision joins one process exactly and at most one by time (that one may be
// another shell of the agent's, so it never keeps the decision from the
// process its command hashes match); a decision for a tool that runs no
// command (a search spawning rg) can label several, within a short window.
// rootOf resolves a hook process pid to its agent's session root.
func (r *hookRing) join(exec hookExec, rootOf func(pid int) (int, bool)) HookJoin {
	r.mu.Lock()
	defer r.mu.Unlock()
	roots := map[int][2]int{}
	resolve := func(pid int) (int, bool) {
		if cached, ok := roots[pid]; ok {
			return cached[0], cached[1] == 1
		}
		root, known := rootOf(pid)
		flag := 0
		if known {
			flag = 1
		}
		roots[pid] = [2]int{root, flag}
		return root, known
	}
	var exact, timed *hookEntry
	for step := 1; step <= len(r.entries); step++ {
		entry := &r.entries[(r.next-step+len(r.entries))%len(r.entries)]
		if !entry.valid {
			break
		}
		age := exec.At.Sub(entry.At)
		if age > r.window {
			// Newest first: everything older is out of the window too.
			break
		}
		if age < -hookClockSkew || entry.used {
			continue
		}
		root, known := resolve(entry.PeerPID)
		sameRoot := known && root == exec.RootPID
		sameUser := !known && exec.UID != nil && *exec.UID == entry.PeerUID &&
			exec.Connector != "" && exec.Connector == entry.Connector
		if entry.CommandHash != "" && containsString(exec.Hashes, entry.CommandHash) && (sameRoot || sameUser) {
			exact = entry
		}
		if sameRoot && ((entry.CommandHash != "" && exec.Shell && !entry.timed) || (entry.CommandHash == "" && age <= hookUntimedWindow)) {
			timed = entry
		}
	}
	picked, confidence := exact, HookJoinExact
	if picked == nil {
		picked, confidence = timed, HookJoinTemporal
	}
	if picked == nil {
		return HookJoin{}
	}
	if picked.CommandHash != "" {
		if confidence == HookJoinExact {
			picked.used = true
		} else {
			picked.timed = true
		}
	}
	join := HookJoin{
		Seen: true, Confidence: confidence, Connector: picked.Connector,
		SessionID: picked.SessionID, ToolInvocationID: picked.ToolInvocationID,
		Action: picked.Action,
	}
	if len(picked.RuleIDs) > 0 {
		join.RuleIDs = append([]string(nil), picked.RuleIDs[:min(len(picked.RuleIDs), MaxHookRuleIDs)]...)
	}
	return join
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

// toolJoins is a bounded map of the hook joins of tool-call processes.
type toolJoins struct {
	limit   int
	entries map[string]toolJoin
	order   []string
}

type toolJoin struct {
	join HookJoin
	at   time.Time
}

func newToolJoins(limit int) toolJoins {
	return toolJoins{limit: limit, entries: make(map[string]toolJoin)}
}

func toolKey(pid int, execID string) string {
	if execID != "" {
		return execID
	}
	return "pid:" + strconv.Itoa(pid)
}

// put records a join. toolJoins has no lock of its own: the host plane's
// mutex guards it.
func (j *toolJoins) put(key string, join HookJoin, at time.Time) {
	if _, exists := j.entries[key]; !exists {
		j.order = append(j.order, key)
	}
	j.entries[key] = toolJoin{join: join, at: at}
	for len(j.order) > j.limit {
		delete(j.entries, j.order[0])
		j.order = j.order[1:]
	}
}

func (j *toolJoins) get(key string) (HookJoin, bool) {
	entry, ok := j.entries[key]
	return entry.join, ok
}

// expire drops joins recorded before cutoff.
func (j *toolJoins) expire(cutoff time.Time) {
	kept := j.order[:0]
	for _, key := range j.order {
		entry, ok := j.entries[key]
		if !ok {
			continue
		}
		if entry.at.Before(cutoff) {
			delete(j.entries, key)
			continue
		}
		kept = append(kept, key)
	}
	j.order = kept
}

// HookCommandHash is the join hash of a hook decision's shell command: the
// command split into words, each passed through the command-line redaction
// the sensor helper applies to every kernel-sourced command line (the quotes
// a word starts or ends with set aside, as the helper does), joined with
// single spaces and hashed. "" for an empty command.
func HookCommandHash(command string) string {
	words := strings.Fields(command)
	if len(words) == 0 {
		return ""
	}
	// A leading shell word stands in for the program the helper saw first
	// (bash -c ...), so argv[0]-dependent rules decide the same way.
	argv := append(append(make([]string, 0, len(words)+1), "sh"), words...)
	return commandDigest(strings.Join(redaction.CommandArgs(argv)[1:], " "))
}

// HookArgvCommand is the shell command an argv-shaped tool input runs: the
// script of a `sh -c` form, else the words joined.
func HookArgvCommand(argv []string) string {
	if len(argv) >= 3 && isShellName(tactics.BaseName(argv[0])) && isShellCommandFlag(argv[1]) {
		return argv[2]
	}
	return strings.Join(argv, " ")
}

func commandDigest(normalized string) string {
	if normalized == "" {
		return ""
	}
	digest := sha256.Sum256([]byte(normalized))
	return hex.EncodeToString(digest[:16])
}

// shellCommandHashes are the hashes of the shell commands a tool-call
// process may be running, read from its forwarded command line (already
// redacted by the helper): the script of `bash -c` / `bash -lc` (Codex), the
// argument of an `eval '...'` inside it (Claude Code), and the program with
// its arguments (a tool that ran one directly).
func shellCommandHashes(cmdline string) []string {
	fields := strings.Fields(cmdline)
	if len(fields) == 0 {
		return nil
	}
	var candidates []string
	if script, ok := shellScript(cmdline); ok {
		candidates = append(candidates, script)
		if inner, ok := evalArgument(script); ok {
			candidates = append(candidates, inner)
		}
	}
	candidates = append(candidates, strings.Join(append([]string{tactics.BaseName(fields[0])}, fields[1:]...), " "))
	hashes := make([]string, 0, len(candidates))
	for _, candidate := range candidates {
		if hash := commandDigest(strings.Join(strings.Fields(candidate), " ")); hash != "" {
			hashes = append(hashes, hash)
		}
	}
	return hashes
}

// shellScript is the script of a `sh -c` command line as Tetragon forwards
// it: the words after -c (or a cluster holding c) and any of the shell's own
// options, joined with single spaces, without the double quotes Tetragon
// wraps an argument that holds a space in. false when the command line is not
// a shell running a script.
func shellScript(cmdline string) (string, bool) {
	fields := strings.Fields(cmdline)
	if len(fields) == 0 || !isShellName(tactics.BaseName(strings.Trim(fields[0], `"'`))) {
		return "", false
	}
	for index := 1; index < len(fields); index++ {
		field := fields[index]
		if !isShellCommandFlag(field) {
			if strings.HasPrefix(field, "-") {
				continue
			}
			return "", false
		}
		rest := fields[index+1:]
		for len(rest) > 0 && isShellOption(rest[0]) {
			rest = rest[1:]
		}
		script := strings.Join(rest, " ")
		if len(script) >= 2 && strings.HasPrefix(script, `"`) && strings.HasSuffix(script, `"`) {
			script = script[1 : len(script)-1]
		}
		return script, true
	}
	return "", false
}

// evalArgument is the shell word that follows the first `eval` in a script.
func evalArgument(script string) (string, bool) {
	for offset := 0; offset < len(script); {
		index := strings.Index(script[offset:], "eval ")
		if index < 0 {
			return "", false
		}
		at := offset + index
		if at == 0 || strings.ContainsRune(" \t;&|(", rune(script[at-1])) {
			return shellWord(strings.TrimLeft(script[at+len("eval "):], " \t"))
		}
		offset = at + len("eval ")
	}
	return "", false
}

// shellWord reads one POSIX shell word: quoted runs are unquoted, and the
// word ends at unquoted white space. false for an unterminated quote (a
// command line cut at its length bound).
func shellWord(text string) (string, bool) {
	var word strings.Builder
	for index := 0; index < len(text); {
		switch char := text[index]; {
		case char == '\'':
			end := strings.IndexByte(text[index+1:], '\'')
			if end < 0 {
				return "", false
			}
			word.WriteString(text[index+1 : index+1+end])
			index += end + 2
		case char == '"':
			closed := false
			cursor := index + 1
			for cursor < len(text) {
				if text[cursor] == '\\' && cursor+1 < len(text) {
					word.WriteByte(text[cursor+1])
					cursor += 2
					continue
				}
				if text[cursor] == '"' {
					closed = true
					break
				}
				word.WriteByte(text[cursor])
				cursor++
			}
			if !closed {
				return "", false
			}
			index = cursor + 1
		case char == '\\' && index+1 < len(text):
			word.WriteByte(text[index+1])
			index += 2
		case char == ' ' || char == '\t':
			return word.String(), word.Len() > 0
		default:
			word.WriteByte(char)
			index++
		}
	}
	return word.String(), word.Len() > 0
}

func isShellName(name string) bool {
	switch strings.ToLower(name) {
	case "sh", "bash", "zsh", "dash", "ksh":
		return true
	}
	return false
}

// isShellCommandFlag is -c, alone or in a cluster (-lc, -ic, -ec).
func isShellCommandFlag(flag string) bool {
	if len(flag) < 2 || flag[0] != '-' || flag[1] == '-' {
		return false
	}
	for _, char := range flag[1:] {
		if (char < 'a' || char > 'z') && (char < 'A' || char > 'Z') {
			return false
		}
	}
	return strings.ContainsRune(flag[1:], 'c')
}

// isShellOption is a short option a shell takes after -c and before the
// script (bash -c -l "...").
func isShellOption(word string) bool {
	return word == "-l" || word == "-i" || word == "--login" || word == "-e" || word == "-x"
}
