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

// Package plane is the Plane C acquisition seam: kernel process, file, and
// identity events, normalised into one platform-neutral stream.
//
// Every backend produces the same Event values, so the classification above it
// -- tactics, agent lineage, chain scoring -- never branches on the operating
// system. What varies is only how the events are obtained: Endpoint Security
// on macOS, the netlink process connector plus fanotify on Linux, and the
// Security event log on Windows. The managed Linux sensor helper can also use
// a customer-run Tetragon for the process half (NewTetragonSource), with the
// native halves live inside the same stream as its fallback.
//
// # Degradation is a value, not a silence
//
// A source that cannot start says why, and a source that starts with only part
// of its coverage says which part. A blinded plane reporting nothing is
// indistinguishable, on a dashboard, from a host where nothing happened, and
// that is the confusion this whole subsystem exists to prevent.
package plane

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"time"
)

// Kind is the category of a kernel observation.
type Kind string

// FileAccess distinguishes a source-confirmed data mode from the broader
// read/write kinds used by tactic classification.
type FileAccess string

const (
	FileAccessRead  FileAccess = "read"
	FileAccessWrite FileAccess = "write"
)

// FileAccessEvidence describes how a source established a data direction.
// The zero value describes an Endpoint Security open with a file identity.
type FileAccessEvidence string

const (
	FileAccessEvidenceKernelIO  FileAccessEvidence = "kernel_io"
	FileAccessEvidenceAuditPath FileAccessEvidence = "audit_path"
	FileAccessEvidenceESWrite   FileAccessEvidence = "es_write"
)

const (
	// KindExec is a process replacing its image. This is the authoritative
	// lineage source: it carries the parent at the moment of exec, which a
	// later process-table poll cannot recover once the parent has exited, and
	// it catches the eight-millisecond `cat` that polling never sees.
	KindExec Kind = "exec"
	// KindExit is a process ending.
	KindExit Kind = "exit"
	// KindFileRead is a process reading a file.
	KindFileRead Kind = "file_read"
	// KindFileWrite is a process creating, writing, renaming, or unlinking one.
	KindFileWrite Kind = "file_write"
	// KindFileAccess is supplemental evidence for file-drop correlation.
	// It does not enter the general tactic classifier.
	KindFileAccess Kind = "file_access"
	// KindIdentity is an account or credential principal being created or
	// modified.
	KindIdentity Kind = "identity"
	// KindPrivilege is a process acquiring rights it did not start with.
	KindPrivilege Kind = "privilege"
	// KindConnect is a process opening a TCP connection to a peer outside
	// the host (Remote). Only the Tetragon backend's connect policy produces
	// it; the classifier has no tactic for it, so it never scores alone.
	KindConnect Kind = "connect"
	// KindPolicyEvent is a kprobe or LSM event of one of the host's own
	// Tetragon policies (PolicyOwner customer): a record of its own, typed
	// and bounded in the helper. It never enters the classifier, a score,
	// Plane B or the fanotify hand-off, which are DefenseClaw's.
	KindPolicyEvent Kind = "policy_event"
	// KindImageDigest is the image digest of an earlier exec whose event
	// went out while the image was still being hashed (ImageDigestState
	// pending): PID, At and ImageVersion are that exec event's, and
	// ImageSHA256 and ImageDigestState (read or failed) say how the read
	// ended. It is no process event of its own (cowork-1-0-8 GAP-0067).
	KindImageDigest Kind = "image_digest"
)

// DigestState is how the image digest of an exec stands when its event is
// delivered (Event.ImageDigestState).
type DigestState string

const (
	// DigestRead is an event that carries the digest.
	DigestRead DigestState = "read"
	// DigestPending is an image being hashed: a KindImageDigest event for the
	// same exec follows once the read ends.
	DigestPending DigestState = "pending"
	// DigestFailed is an image whose digest is not coming: it could not be
	// pinned or read, hashing is off, or its hash could not be queued.
	DigestFailed DigestState = "failed"
)

// Policy owners of a kprobe or LSM event (Event.PolicyOwner).
const (
	// PolicyOwnerDefenseClaw is a policy this helper recorded loading.
	PolicyOwnerDefenseClaw = "defenseclaw"
	// PolicyOwnerCustomer is every other policy: the host's own, including
	// one named in DefenseClaw's pattern that this helper did not load.
	PolicyOwnerCustomer = "customer"
)

// EventSource names the backend that produced an event.
type EventSource string

const (
	// SourceTetragon is a customer-run Tetragon agent, read by the managed
	// Linux sensor helper.
	SourceTetragon EventSource = "tetragon"
	// SourceCNProc is the netlink process connector.
	SourceCNProc EventSource = "cn_proc"
	// SourceFanotify is a fanotify notification group.
	SourceFanotify EventSource = "fanotify"
	// SourceShirudo is a record of the DefenseClaw agent shield on a
	// Shirudo-enforcing host, read from the Shirudo map export.
	SourceShirudo EventSource = "shirudo"
)

// KernelOutcome is what a kernel policy did to the access an event reports.
type KernelOutcome string

const (
	// OutcomeObserved is a post-only policy recording the access.
	OutcomeObserved KernelOutcome = "observed"
	// OutcomeWouldBlock is a deny selector that matched while its policy ran
	// in monitor mode: counted, not applied.
	OutcomeWouldBlock KernelOutcome = "would_block"
	// OutcomeBlocked is a deny selector that matched while its policy was
	// enforcing: the kernel returned EPERM.
	OutcomeBlocked KernelOutcome = "blocked"
)

// HookMark is the self-filter's verdict on a process at or under a
// DefenseClaw hook (section 8.1 of the Tetragon spec).
type HookMark string

const (
	// HookVerified is the exec or exit of a verified hook: the exact rendered
	// hook command, launched by the agent root (or its one sh -c launcher)
	// as the root's own uid. Its argv is reduced to the fixed hook tokens.
	HookVerified HookMark = "verified"
	// HookUnexpected is a process under a verified hook that is not one of
	// the hook's own tools. It is forwarded like any other event, marked.
	HookUnexpected HookMark = "hook_subtree_unexpected"
)

// Event is one normalised kernel observation.
//
// Deliberately flat and small. Everything a backend cannot supply is left
// zero, and the classifier treats a zero field as "not observed" rather than
// as a value -- a backend that guessed would put a fabricated fact into a
// finding.
type Event struct {
	Kind Kind
	PID  int
	PPID int
	// ResponsiblePID is the process the platform holds answerable, where it
	// differs from the parent. On macOS a shell spawned by an agent is
	// reparented, and this is what survives that.
	ResponsiblePID int
	// Name is the executable basename.
	Name string
	// Cmdline is the argument vector, when the backend supplies one.
	Cmdline string
	// Path is the file an event concerns, for file kinds.
	Path string
	// FileAccess is a qualified read or write. FileDevice and FileInode
	// identify the regular file when the source can provide native identity.
	FileAccess         FileAccess
	FileAccessEvidence FileAccessEvidence
	FileDevice         int64
	FileInode          uint64
	// NativeStartTicks is Linux procfs field 22, read while the fanotify
	// actor's pidfd still identifies the live process.
	NativeStartTicks uint64
	// Detail carries backend-specific context an operator would want in the
	// finding -- the account name for an identity event, the privilege for a
	// privilege event.
	Detail string
	// User is the owning username, when cheaply available.
	User string
	// UserSID is the SID of the account the event itself names as the
	// process's: the writer's token for a file access, the new process's
	// account for a process creation. Empty when the event names none.
	UserSID string
	At      time.Time

	// Exe is the executable path the backend resolved: Tetragon's binary,
	// or /proc/<pid>/exe for a native Linux event read in the helper.
	// Identity prefers it to Name, whose basename can be a version number
	// (a native Claude install runs as .../versions/2.1.292).
	Exe string
	// ImageSHA256 and ImageVersion identify the image of an exec whose install
	// layout names a Claude Code release: the hex SHA-256 the source read at
	// exec time, and the version the layout names (clientimage.go). Empty when
	// the image is no such layout or could not be read; the host plane then
	// grants the image nothing.
	ImageSHA256, ImageVersion string
	// ImageDigestState is set with ImageVersion: whether this event carries
	// the digest, a KindImageDigest event follows with it, or none is
	// coming. Empty from a source that predates it.
	ImageDigestState DigestState
	// UID and AUID are the process's kernel uid and audit login uid. nil is
	// "not observed": uid 0 is root, which is a value, not an absence.
	UID  *int
	AUID *int
	// ExecID and ParentExecID are the backend's process identities (Tetragon
	// exec_id). Unlike a pid they are never reused, so lineage keyed on them
	// does not have to guess at pid reuse.
	ExecID       string
	ParentExecID string
	// StartNS is the process start time in Unix nanoseconds.
	StartNS int64
	// ContainerID is set for a process inside a container. Such an event is
	// counted in the container bucket and never joins a host agent session.
	ContainerID string
	// Source names the backend that produced the event.
	Source EventSource

	// Policy and Outcome are set on kprobe and LSM events of a Tetragon
	// policy: its name and what it did. PolicyOwner says whose policy it is
	// (PolicyOwnerDefenseClaw for one this helper recorded loading,
	// PolicyOwnerCustomer for the host's own). Control is set on events of
	// DefenseClaw's controls policy: the control id
	// (kernel.ssh_private_key_read or kernel.persistence_write).
	Policy      string
	PolicyOwner string
	Outcome     KernelOutcome
	Control     string
	// Remote is the peer of a KindConnect event, as host:port.
	Remote string

	// The fields below describe a KindPolicyEvent, typed and bounded in the
	// helper. Nothing else of the raw event crosses: no string, byte or
	// integer argument, no data, no stack trace, no return value.
	//
	// KernelHookType is kprobe or lsm; KernelFunction the hooked symbol
	// (security_file_open, tcp_connect). KernelAction is the policy action
	// in lower case without its prefix (post, override, sigkill, signal,
	// notify_enforcer, set, ...), other for an unknown one. PolicyMode is
	// enforce, monitor or unknown, from the helper's latest listing (an event
	// within one listing interval of a mode change can carry the old mode).
	KernelHookType string
	KernelFunction string
	KernelAction   string
	PolicyMode     string
	// PolicyTags and PolicyMessage are the policy's own tags and message.
	PolicyTags    []string
	PolicyMessage string
	// Target is what the hook concerned: the first file, path or binprm
	// argument's path, or a socket argument's peer as ip:port.
	Target string
	// Count is how many identical events this one stands for: repeats of
	// the same policy, process, function, action and target within a minute
	// are folded into one. 0 means 1.
	Count int

	// Self marks DefenseClaw's own gateway, helper and ACP processes. They
	// are excluded from scoring, never hidden.
	Self bool
	// Fork marks a KindExec event that is the kernel's fork of the process,
	// not an exec (cn_proc): its snapshot runs the parent's image and argv
	// or, read after the child exec'd, that exec's, which has an event of
	// its own (cowork-1-0-8 GAP-0067). False from a source that reports no
	// forks or predates the flag.
	Fork bool
	// Hook is the self-filter's verdict (empty for everything else).
	Hook HookMark
	// HookTools, on a verified hook's exit, counts the hook's own tool
	// processes (jq, curl, ...) that were summarized instead of forwarded.
	HookTools int
}

// Coverage describes what a running source can and cannot see.
//
// Both halves matter. A source can be up and still be missing an entire class
// of events -- fanotify without CAP_SYS_ADMIN, or a Windows Security log
// without Advanced Audit Policy -- and reporting that as full coverage would
// be the substitution this package refuses.
type Coverage struct {
	// Mechanism names what is actually running.
	Mechanism string
	// Kinds are the event kinds this source can currently deliver.
	Kinds []Kind
	// MissingKinds are the kinds it cannot, paired with Limitations.
	MissingKinds []Kind
	// Limitations are operator-facing reasons, one per missing capability.
	Limitations []string
	// FileDropAccess reports qualified read/write evidence within the watched
	// scope. FileDropPathOnly means it cannot identify the underlying file.
	FileDropAccess   bool
	FileDropPathOnly bool
	// Backend describes the process backend of the managed Linux sensor
	// helper: Tetragon, or the native one with the reason Tetragon is not in
	// use. nil everywhere else.
	Backend *Backend
	// BufferDropped is how many events DefenseClaw's own event buffers
	// dropped under back-pressure, each named in Limitations by
	// WithBufferDrops. Tetragon's own losses are Backend.EventsLost.
	BufferDropped int64
	// KernelOverflows is how many times the kernel dropped process events
	// before the source read them (cn_proc ENOBUFS), named in Limitations by
	// WithKernelOverflows.
	//
	// BufferDropped, KernelOverflows and Backend.EventsLost are the source's
	// Losses: the host plane adds those of the sources a restart replaced
	// (WithRetiredLosses), so they outlive a helper reconnect
	// (cowork-1-0-8 GAP-0080).
	KernelOverflows int64
}

// FileDropSource can report scoped access evidence for file-drop detection.
// A caller opts in before Start.
type FileDropSource interface {
	Source
	EnableFileDropAccess()
}

// SetFileDropRoots applies extra roots to a supporting Unix source. For
// brokered acquisition, the helper calls this with its trusted configuration.
func SetFileDropRoots(source Source, roots []string) {
	if scoped, ok := source.(interface{ SetFileDropRoots([]string) }); ok {
		scoped.SetFileDropRoots(roots)
	}
}

// Backend kinds.
const (
	BackendTetragon = "tetragon"
	BackendNative   = "native"
	// BackendShirudo is a Shirudo-enforcing host (Preview): native process
	// and file events plus the DefenseClaw agent shield's records.
	BackendShirudo = "shirudo"
)

// Backend is what the managed Linux helper's Plane C process half runs on.
type Backend struct {
	// Kind is BackendTetragon or BackendNative.
	Kind string
	// Version is Tetragon's version (v1.7.1) when it answered GetVersion.
	Version string
	// Mode is the effective enterprise.tetragon mode the helper runs:
	// off, consume, observe or enforce.
	Mode string
	// Socket is the unix socket the helper dialled.
	Socket string
	// PID is the Tetragon agent's pid from its info file. The helper's
	// reconciler reports it; it does not travel to the gateway.
	PID int
	// EventsLost is how many events the backend reported losing since the
	// source started: rate-limit drops in the stream, plus Tetragon's own
	// loss counters when LossKnown. The host plane adds the losses of the
	// sources a restart replaced, so the gateway reports it for its own
	// life and across backends: after a change from Tetragon to the native
	// backend it still includes Tetragon's losses (WithRetiredLosses,
	// cowork-1-0-8 GAP-0080 and its review L2).
	EventsLost int64
	// LossKnown is true when Tetragon's loss counters could be read
	// (metrics on loopback, served by the Tetragon pid). Display only.
	LossKnown bool
	// FallbackReason says why the native backend runs although Tetragon is
	// wanted: a reason code, a colon and the detail
	// ("tetragon_unavailable: no /var/run/tetragon/tetragon-info.json").
	FallbackReason string
	// Policies are the DefenseClaw policies Tetragon has loaded.
	Policies []BackendPolicy
	// CustomerPolicies are the host's own Tetragon policies (at most 64)
	// with what was counted of their kprobe and LSM events; CustomerEvents
	// totals every policy, listed or not. The sensor helper's kernel_status
	// carries its counts and the gateway adds its own (Service.Snapshot).
	CustomerPolicies []CustomerPolicy
	CustomerEvents   CustomerEvents
}

// CustomerPolicy is one of the host's own Tetragon policies. DefenseClaw
// reads its events and never changes it.
type CustomerPolicy struct {
	Name string
	// Mode and State are as Tetragon last listed them (Mode enforce,
	// monitor, monitor_only or unknown); empty when it was not listed.
	Mode  string
	State string
	CustomerEvents
}

// CustomerEvents count kprobe and LSM events of the host's own policies.
type CustomerEvents struct {
	// Seen, Forwarded, Dropped and Container are the sensor helper's: every
	// event it received; the ones it forwarded to the gateway (repeats
	// folded into a forwarded one included); the ones it did not (over the
	// volume budget, DefenseClaw's own processes, customer_events off); and
	// those of container processes, never forwarded. Capped are the dropped
	// ones over the volume budget.
	Seen, Forwarded, Dropped, Container, Capped int64
	// Attributed and Gated are the gateway's: forwarded events below an AI
	// agent, which become records, and the rest, which are only counted.
	Attributed, Gated int64
}

// BackendPolicy is one loaded Tetragon policy as ListTracingPolicies
// reported it.
type BackendPolicy struct {
	Name string
	// Mode is enforce, monitor or unknown. TP_MODE_MONITOR_ONLY and an
	// unknown mode both count as not enforcing.
	Mode string
	// State is enabled, disabled, load_error, error, loading, unloading or
	// unknown.
	State string
	Error string
}

// CoverageWatcher is implemented by a source whose coverage can change while
// it runs: the Tetragon backend falling back to the native one and back, or
// handing the file half from fanotify to its observe policy. A receive on
// the channel means "read Coverage again"; it is closed when the source
// stops.
type CoverageWatcher interface {
	CoverageChanges() <-chan struct{}
}

// KernelFeed is one connected session to a kernel event backend that runs
// outside DefenseClaw (a customer's Tetragon). The backend's own client
// package implements it; this package only consumes it, so the plane
// carries no gRPC dependency.
type KernelFeed interface {
	// Recv blocks for the next batch. An error ends the session.
	Recv() (KernelBatch, error)
	// Backend describes the connected backend now: version, socket, the
	// DefenseClaw policies it has loaded and what it lost.
	Backend() Backend
	// Close ends the session and unblocks Recv.
	Close() error
}

// KernelBatch is what one backend message became.
type KernelBatch struct {
	// Events are the plane events, already mapped, filtered and redacted.
	Events []Event
	// ThrottleStart and ThrottleStop report the backend starting or
	// stopping to throttle a cgroup's events.
	ThrottleStart, ThrottleStop bool
	// Dropped counts events the backend says it dropped (rate limiting).
	Dropped int64
}

// KernelDialer opens a KernelFeed. Its error starts with the reason code the
// coverage reports (tetragon_unavailable, tetragon_tcp_api,
// tetragon_untrusted_endpoint, tetragon_unsupported_version).
type KernelDialer func(ctx context.Context) (KernelFeed, error)

// TetragonOptions configure NewTetragonSource.
type TetragonOptions struct {
	// Mode is the effective enterprise.tetragon mode: consume, observe or
	// enforce. Off never builds this source.
	Mode string
	// Dial opens the Tetragon session. Required.
	Dial KernelDialer
	// OwnObservePolicy reports whether a loaded policy is DefenseClaw's
	// observe policy, as the helper recorded it. nil keeps fanotify running
	// for as long as the source runs: the hand-off never happens.
	OwnObservePolicy func(name string) bool
	// Tap, when set, sees every Tetragon batch before it is forwarded: the
	// helper's kernel-policy reconciler counts its controls hits and the
	// loss signals there, from the stream it can vouch for. It must not
	// block.
	Tap func(KernelBatch)
	// Stream, when set, is told when the Tetragon event stream connects,
	// when it ends and when a dial fails with a new reason: burn-in time
	// accrues only while it is up, and in consume the helper's published
	// Tetragon status comes from it. It must not block.
	Stream func(StreamState)
}

// StreamState is the Tetragon event stream as the source sees it.
type StreamState struct {
	Connected bool
	// Version and PID describe the connected Tetragon.
	Version string
	PID     int
	// Reason says why the stream is down: a reason code, a colon and the
	// detail ("tetragon_unavailable: ..."). Empty when the source closed.
	Reason string
}

// Complete reports whether the source is delivering every kind it knows about.
func (c Coverage) Complete() bool { return len(c.MissingKinds) == 0 }

// Source is one platform's Plane C acquisition.
type Source interface {
	// Start begins delivery. It returns an error the operator can act on when
	// the source cannot run at all.
	Start(ctx context.Context) error
	// Events is the delivery channel. It is closed when the source stops.
	Events() <-chan Event
	// Coverage describes what this source is delivering, and what it is not.
	// Valid only after a successful Start.
	Coverage() Coverage
	// Close stops delivery and releases resources.
	Close() error
}

// eventBuffer bounds how many events a source may queue.
//
// A busy host can produce kernel events faster than the classifier drains
// them. Dropping the newest event under pressure is wrong -- the interesting
// one is usually the most recent -- so backends drop the oldest and count what
// they dropped, which the service reports as reduced coverage rather than
// hiding.
const eventBuffer = 4096

// Buffer is a bounded, oldest-dropping event queue shared by the backends.
type Buffer struct {
	events chan Event
	// dropped is atomic because the Linux source runs two readers over one
	// buffer -- cn_proc and fanotify -- and both call Push. A plain counter
	// races, and lost increments understate the drop count, which is the
	// number reported as reduced coverage. Undercounting the drops is the
	// silent degradation this package exists to make impossible.
	dropped atomic.Int64
	// late are the image digests that found the buffer full, at most
	// maxLateDigests, delivered by the next Push that finds room (lateCount
	// lets every other Push skip the lock).
	lateMu    sync.Mutex
	late      []Event
	lateCount atomic.Int32
}

// maxLateDigests bounds the image digests kept for a full buffer: one per
// pending client exec, which the image hasher bounds the same way.
const maxLateDigests = 64

// NewBuffer returns an empty buffer.
func NewBuffer() *Buffer { return &Buffer{events: make(chan Event, eventBuffer)} }

// Push enqueues an event. When the buffer is full, what gets dropped
// depends on what the event is for.
//
// Exec and exit events are not interchangeable with file events. They build
// the process tree, and the process tree is the lineage gate -- the control
// that decides whether any other event is attributable to an agent at all.
// Lose a file read and one signal is missing; lose the exec above it and
// every signal from that subtree becomes unattributable, so the plane gates
// them all and reports a busy machine as quiet.
//
// That is not a theoretical ordering. Measured on macOS with an AI agent
// running: 18,546 file reads against 41 execs in fifteen seconds, nearly
// all of them the agent reading its own config directory. Uniform
// drop-oldest evicted the execs first, and the host plane classified
// nothing while Endpoint Security was delivering perfectly.
//
// So a lineage event may evict to make room, and a file event may not. The
// bias costs nothing when the buffer is keeping up and preserves
// attribution when it is not.
func (b *Buffer) Push(event Event) {
	lineage := event.Kind.lineage()
	if !lineage && b.lateCount.Load() > 0 {
		// A kept image digest goes ahead of a file event or a digest.
		b.deliverLate()
	}
	select {
	case b.events <- event:
		if lineage && b.lateCount.Load() > 0 {
			// It never takes the room an exec or exit needs: it follows it.
			b.deliverLate()
		}
		return
	default:
	}
	if event.Kind == KindImageDigest {
		// An image digest displaces nothing, the tree least of all, but it
		// is the one event a held client record waits for, and it comes
		// when a client's start floods the buffer (cowork-1-0-8 GAP-0067).
		// It waits for the next Push that finds room; past maxLateDigests
		// it is dropped, and the hold records the client at its deadline.
		b.lateMu.Lock()
		if len(b.late) < maxLateDigests {
			b.late = append(b.late, event)
			b.lateCount.Add(1)
		} else {
			b.dropped.Add(1)
		}
		b.lateMu.Unlock()
		return
	}
	if !lineage {
		// A file event that arrives at a full buffer is simply late. It does
		// not get to displace the tree.
		b.dropped.Add(1)
		return
	}
	select {
	case <-b.events:
		b.dropped.Add(1)
	default:
	}
	select {
	case b.events <- event:
	default:
		b.dropped.Add(1)
	}
}

// deliverLate queues the image digests that found the buffer full, oldest
// first, while there is room.
func (b *Buffer) deliverLate() {
	b.lateMu.Lock()
	defer b.lateMu.Unlock()
	for len(b.late) > 0 {
		select {
		case b.events <- b.late[0]:
			b.late = b.late[1:]
			b.lateCount.Add(-1)
		default:
			return
		}
	}
}

// lineage reports whether an event kind builds the process tree.
func (k Kind) lineage() bool { return k == KindExec || k == KindExit }

// Events is the delivery channel.
func (b *Buffer) Events() <-chan Event { return b.events }

// Dropped is how many events were discarded under back-pressure.
func (b *Buffer) Dropped() int64 { return b.dropped.Load() }

// The buffers a drop line names (WithBufferDrops).
const (
	// SensorEventBuffer is a host sensor source's own buffer.
	SensorEventBuffer = "the sensor's event buffer"
	// HelperStreamBuffer is the gateway's buffer for the sensor helper's
	// event stream: a host plane that falls behind drops there, not in the
	// helper (GAP-0071).
	HelperStreamBuffer = "the gateway's event buffer for the sensor helper's stream"
)

// WithBufferDrops ends every source's Coverage: it names the events a
// DefenseClaw Buffer dropped under back-pressure after the OS delivered
// them, as the ENOBUFS loss is named, so a loss is reduced coverage and
// never a silence. The count is cumulative for the life of the buffer's
// source: a dropped event stays lost after the source catches up. The
// limitations are copied, so the coverage a source recorded at Start does
// not grow. Linux native and Tetragon (GAP-0071), macOS and Windows, and the
// gateway's buffer for the helper stream (cowork-1-0-8 GAP-0072) report it
// with this one function; TestEveryCoverageNamesItsBufferDrops checks the
// sources. The count is added to BufferDropped, which the host plane
// carries across a restart of the source (WithRetiredLosses, cowork-1-0-8
// GAP-0080).
func WithBufferDrops(coverage Coverage, dropped int64, buffer string) Coverage {
	if dropped > 0 {
		coverage.Limitations = append(append([]string(nil), coverage.Limitations...), bufferDropLimitation(dropped, buffer))
		coverage.BufferDropped += dropped
	}
	return coverage
}

// WithKernelOverflows names the times the kernel dropped process events
// before the source read them: the cn_proc socket's receive buffer
// overflowed (ENOBUFS). Reduced, not absent: the reader carries on after an
// overflow. The count is added to KernelOverflows, which the host plane
// carries across a restart of the source (cowork-1-0-8 GAP-0080); the
// limitations are copied.
func WithKernelOverflows(coverage Coverage, overflows int64) Coverage {
	if overflows > 0 {
		coverage.Limitations = append(append([]string(nil), coverage.Limitations...), fmt.Sprintf(
			"process events were lost %d times when the netlink receive buffer overflowed (ENOBUFS)", overflows))
		coverage.KernelOverflows += overflows
	}
	return coverage
}

// Losses are the loss counts of one Plane C source, each cumulative for the
// life of that source: the events DefenseClaw's buffers dropped
// (Coverage.BufferDropped), the kernel's receive-buffer overflows
// (Coverage.KernelOverflows) and the events the backend reported losing
// (Backend.EventsLost).
//
// A restart of the source starts them at zero: a helper reconnect, a
// package upgrade and a config push all replace it. The host plane sees
// every replacement, so it keeps the final Losses of each replaced source
// and adds them to the coverage of the next (WithRetiredLosses): for the
// gateway every one counts for its own life, and a gateway restart is told
// apart by the new service.instance.id on its telemetry (cowork-1-0-8
// GAP-0080).
type Losses struct {
	BufferDropped, KernelOverflows, BackendLost int64
}

// Losses are the loss counts the coverage reports.
func (c Coverage) Losses() Losses {
	losses := Losses{BufferDropped: c.BufferDropped, KernelOverflows: c.KernelOverflows}
	if c.Backend != nil {
		losses.BackendLost = c.Backend.EventsLost
	}
	return losses
}

// Add is the sum of both tallies.
func (l Losses) Add(other Losses) Losses {
	return Losses{
		BufferDropped:   l.BufferDropped + other.BufferDropped,
		KernelOverflows: l.KernelOverflows + other.KernelOverflows,
		BackendLost:     l.BackendLost + other.BackendLost,
	}
}

// WithRetiredLosses adds to coverage the losses of the sources a restart
// replaced, which otherwise vanished from status and telemetry with them
// (cowork-1-0-8 GAP-0080). Buffer drops and kernel overflows are one line
// each of their own and add to BufferDropped and KernelOverflows; the
// backend's add to Backend.EventsLost, so the telemetry's events_lost never
// goes back. They are shown on whatever backend the coverage names, of any
// kind: the count spans backends for the life of the gateway. A coverage
// without a backend has nowhere to show the backend's losses: the caller
// keeps its tally, and the next backend shows them. The
// limitations and the backend are copied, never changed in place.
func WithRetiredLosses(coverage Coverage, retired Losses) Coverage {
	if retired.BufferDropped > 0 {
		coverage.Limitations = append(append([]string(nil), coverage.Limitations...), fmt.Sprintf(
			"%d events were dropped under back-pressure in earlier event streams of the sensor", retired.BufferDropped))
		coverage.BufferDropped += retired.BufferDropped
	}
	if retired.KernelOverflows > 0 {
		coverage.Limitations = append(append([]string(nil), coverage.Limitations...), fmt.Sprintf(
			"process events were lost %d times when the netlink receive buffer overflowed (ENOBUFS) "+
				"in earlier event streams of the sensor", retired.KernelOverflows))
		coverage.KernelOverflows += retired.KernelOverflows
	}
	if retired.BackendLost > 0 && coverage.Backend != nil {
		backend := *coverage.Backend
		backend.EventsLost += retired.BackendLost
		coverage.Backend = &backend
	}
	return coverage
}

// bufferDropLimitation is the limitation WithBufferDrops adds.
func bufferDropLimitation(dropped int64, buffer string) string {
	return fmt.Sprintf("%d events were dropped from %s under back-pressure "+
		"(file events first; process events displaced the oldest)", dropped, buffer)
}

// Close closes the delivery channel.
func (b *Buffer) Close() { close(b.events) }
