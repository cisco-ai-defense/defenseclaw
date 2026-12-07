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

// Package manager is the DefenseClaw daemon's OpenShell sandbox controller.
//
// It is the single writer of everything a sandbox owns outside the project
// folder: the ingress binding (sandboxauth), the OpenShell providers that
// deliver the binding token and the harness credentials as placeholders,
// the egress proxy credential, the sandbox itself, its policy approvals and
// its egress unblocks. Create resolves the effective pack and admin policy,
// selects a hook-verified overlay image, mints the binding, plans the live
// project mount, renders the policy and creates the sandbox, and rolls every
// step back when a later one fails. A watcher per sandbox maps the
// WatchSandbox stream onto the v8 sandbox telemetry, feeds draft proposals
// to triage and detects harness activity without hook traffic.
package manager

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/user"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/defenseclaw/defenseclaw/internal/audit"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/gatewaylog"
	"github.com/defenseclaw/defenseclaw/internal/lazyregexp"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/backend"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/destinations"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/egress"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/feed"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell/triage"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/packs"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
	"github.com/defenseclaw/defenseclaw/internal/sandboxauth"
	"github.com/defenseclaw/defenseclaw/internal/sensor/catalog"
	"github.com/defenseclaw/defenseclaw/internal/useridentity"
)

// Defaults.
const (
	// DefaultSettleDelay covers OpenShell's first settings poll after a
	// start, which closes in-flight connections ~10-12 s in (FINDINGS P1).
	DefaultSettleDelay       = 15 * time.Second
	DefaultReconcileInterval = 5 * time.Minute
	DefaultTriageInterval    = 30 * time.Second
	defaultConnectRetry      = 30 * time.Second
	// connectBackoff bounds how often API requests redial a gateway that
	// just failed.
	connectBackoff   = 5 * time.Second
	defaultOpTimeout = 5 * time.Minute
	// defaultCreateTimeout bounds a create, which may build an image.
	defaultCreateTimeout = 45 * time.Minute
	rollbackTimeout      = 2 * time.Minute
	// undoTimeout bounds an undo: the stop, the restore and the restart.
	undoTimeout = 3 * defaultOpTimeout
)

// detached is ctx without its cancellation, bounded by timeout: for work
// that must run to its end once started (a delete's cleanup, an undo's
// restore), which a caller going away would otherwise cut short. It keeps
// ctx's values.
func detached(ctx context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), timeout)
}

// HostUser is the account the sandbox runs as in mount mode.
type HostUser struct {
	UID  int
	GID  int
	Name string
}

// ProxyControl is the running egress proxy. *egress.Proxy satisfies it.
// Each sandbox's proxy credential carries the sandbox's own decider; the
// manager sets the default after re-registering them (refreshEgress). The
// proxy decides a tunnel when it opens, so whenever the manager revokes or
// re-registers a credential it rechecks that binding's open tunnels
// (recheckEgress).
type ProxyControl interface {
	SetDecider(d *egress.Decider) error
	Recheck(bindingID string) int
	Counter() *egress.Counter
}

// Options configure a Manager.
type Options struct {
	// DataDir is the DefenseClaw data directory. Required.
	DataDir string
	// Owner labels the sandboxes this data dir owns (image.Store.Owner), so
	// two data dirs sharing a gateway never reconcile each other's. A
	// sandbox the data dir recorded under an earlier owner id keeps that
	// one (see loadRecords).
	Owner string
	// Config returns the current configuration snapshot. Required.
	Config func() *config.Config
	// ConfigForSandbox returns the policy snapshot for an existing sandbox.
	// Managed daemons use its confirmed registration's floor. A nil result
	// fails closed instead of applying another sandbox's floor.
	ConfigForSandbox func(name string) *config.Config
	// ConstraintSourcesForSandbox is the confirmed gateway provenance of
	// the managed sandbox floor. Nil on an ordinary per-user gateway.
	ConstraintSourcesForSandbox func(name string) map[string]string
	// Connect opens the OpenShell gateway connection. Required.
	Connect Connector
	// Bindings is the ingress binding store. Required.
	Bindings Bindings
	// BindingHeldElsewhere keeps this backend's orphan sweep from revoking a
	// binding owned by another registered backend. An unavailable inventory
	// also keeps it held until its owner can prove whether it is orphaned.
	// That backend is responsible for sweeping its own bindings.
	BindingHeldElsewhere func(sandboxauth.Binding) backend.Hold
	// Feed is the daemon-owned activity feed shared with other backends.
	// When nil, this manager owns a private feed and closes it on Run exit.
	Feed *feed.Feed
	// Images selects overlay images. Required for Create.
	Images Images
	// Workspace defaults to DefaultWorkspace.
	Workspace Workspace
	// Profiles imports missing provider profiles; nil refuses to create a
	// sandbox whose profiles are not imported yet.
	Profiles ProfileImporter
	// MCP lists the user's MCP servers a run may bring along; nil brings
	// none (every sandbox still gets the per-run MCP lockdown).
	MCP MCPInventory
	// Telemetry receives the v8 sandbox records; nil drops them.
	Telemetry audit.SandboxTelemetry
	// Persist keeps "always" decisions in config.yaml; nil refuses them.
	Persist triage.Persister
	// SyncConfig loads config.yaml into the snapshot Config returns before
	// a decision that must see the user's latest write (the reload watcher
	// follows the file a second or so later); nil decides on the snapshot.
	SyncConfig func(context.Context) error
	// ConfirmPolicy brings an existing sandbox's policy up to date before a
	// decision its person makes for it is judged (an unblock, an answer to
	// an ask): a managed daemon confirms the sandbox's registration with the
	// managed gateway, as its egress proxy does before a new connection, so
	// the decision and `sandbox policy explain` name the same profile after
	// an administrator's change (GAP-0132). nil decides on the policy in
	// force.
	ConfirmPolicy func(ctx context.Context, sandbox string)
	// Quiesce is the ingress in-flight tracker approvals wait on.
	Quiesce triage.Quiescer
	// ForgetBinding drops the ingress's per-binding state after a revoke.
	ForgetBinding func(bindingID string)
	// IngressPort and EgressPort are the DefenseClaw listeners (required);
	// APIPort is the main API, zero meaning config.DefaultGatewayAPIPort.
	IngressPort int
	EgressPort  int
	APIPort     int
	// IngressAddr and EgressAddr are reported by Status.
	IngressAddr string
	EgressAddr  string
	// HostUser defaults to the current user.
	HostUser *HostUser
	// Watch defaults to StreamWatch.
	Watch WatchFunc
	// Resolver resolves the destination names of approvals for the egress
	// proxy's dial-time checks; nil uses net.DefaultResolver.
	Resolver egress.Resolver
	// DefenseClawVersion is part of the image content hash.
	DefenseClawVersion string
	// GatewayResources reads the cpu and memory every sandbox gets on a
	// gateway whose compute driver sets no per-sandbox limits
	// (openshell.Driver.SandboxLimits false): the vm driver's gateway-wide
	// [openshell.drivers.vm] vcpus and mem_mib, its defaults included, from
	// the gateway's configuration, which the daemon's user owns. Nil, or an
	// error, leaves them unknown: an openshell.admin.max_resources then
	// refuses every such sandbox, since it cannot be judged.
	GatewayResources func() (packs.Resources, error)
	// VMDiskFree reports, on a gateway whose compute driver prepares a disk
	// from each image it boots (openshell.Driver.ImageCache: the vm
	// driver's), where it keeps them and the free space there, which the
	// daemon's user shares with the gateway. A create whose image has no
	// disk prepared yet is refused when the room for one is missing
	// (openshell.VMDiskShortage). Nil, or an error, skips that check.
	VMDiskFree func() (dir string, free uint64, err error)
	// SettleDelay waits for the first settings poll after a start
	// (DefaultSettleDelay); negative skips it.
	SettleDelay       time.Duration
	ReconcileInterval time.Duration
	// HookReachWindow is how long a session's harness may work before its
	// first authenticated hook is overdue and the session is flagged as
	// not reaching DefenseClaw (DefaultHookReachWindow; see reach.go).
	HookReachWindow time.Duration
	// ConnectRetry paces gateway reconnects.
	ConnectRetry time.Duration
	// TriageInterval paces the draft poll of ready sandboxes
	// (DefaultTriageInterval).
	TriageInterval time.Duration
	// Now overrides the clock.
	Now func() time.Time
	// Logf receives operational messages; nil writes to stderr.
	Logf func(format string, args ...any)
	// OnGateway is told about every gateway connection attempt: nil once
	// connected, the error when the gateway is unavailable.
	OnGateway func(err error)
	// Listeners reports whether this process holds the sandbox ingress and
	// egress listeners. OpenShell relays host.openshell.internal:<port> to
	// whatever listens on that host port, handing it the sandbox's ingress
	// token, so while it returns an error Create and Start are refused.
	// Nil assumes the caller holds them.
	Listeners func() error
	// DiscoveryRemoved is told the name of a sandbox whose AI discovery
	// record a delete removed, so the AI inventory drops its signals now
	// instead of at its next scan (GAP-0184). It must not block; nil does
	// nothing.
	DiscoveryRemoved func(name string)
	// Guard runs the nested-repository guard of a mounted project while
	// its sandbox is ready (default: package nestguard). GuardGitlinks
	// lists a project's index gitlinks (default: the host git through
	// gitsafe).
	Guard         GuardFunc
	GuardGitlinks func(ctx context.Context, root string) ([]string, error)
	// KernelFeed opens the sandbox kernel feed, whose Tetragon exec records
	// join the process trees of docker sandboxes (kernelfeed.go). Nil uses
	// DefaultKernelFeedDialer: the feed's socket on Linux, none elsewhere.
	KernelFeed KernelFeedDialer
	// StartLock takes the gateway's lifecycle lock that a create or a start
	// holds, shared, over OpenShell's call, and that DefenseClaw's restarts
	// and upgrades of the gateway hold exclusively
	// (openshell.LockSandboxStart): it fails with openshell.ErrGatewayBusy
	// while one of them runs. Nil holds none.
	StartLock func() (unlock func(), err error)
	// MigrateBootstrap moves the Docker bootstrap that an OpenShell before
	// 0.1.5 left for the sandbox of an OpenShell id to the format 0.1.5
	// reads (openshell.MigrateDockerBootstrap), and names the files it
	// rewrote. A start on a docker gateway runs it first (GAP-0300). Nil
	// moves none.
	MigrateBootstrap func(sandboxID string) ([]string, error)
	// ManagedAccount marks a managed computer's per-user sandbox daemon: a
	// user service the organization installs, which starts at login. What a
	// failure tells the user to do names signing in again, never a command
	// for an unmanaged install (GAP-0556).
	ManagedAccount bool
	// OtherGateways connects to the account's OpenShell gateways besides
	// managed, the one Connect opened, that answer: a managed daemon stops
	// or reports what they run as foreign sandboxes (GAP-0678). The caller
	// closes each. nil connects to none.
	OtherGateways func(ctx context.Context, managed *Gateway) []*Gateway
	// GatewayAt connects to the account's gateway registration name in
	// workspace (RegistrationGateway), which a record names as the place
	// its sandbox lives when that is not the connected gateway: the guest
	// inventory reads the sandbox there (proveGuests). The caller closes
	// it. nil connects to none, and such a guest is not proven.
	GatewayAt func(ctx context.Context, name, workspace string) (*Gateway, error)
}

// Manager implements the gateway's SandboxController.
type Manager struct {
	opts Options
	// startedAt is when this daemon's manager was made: OpenShell records
	// from before it are replays (see ocsfEvent).
	startedAt time.Time
	ws        Workspace
	tel       *telemetryGuard
	records   recordStore
	// failedRecordNames and recordsUnavailable are guarded with boxes by mu:
	// a repaired record moves into boxes before its failed name is cleared.
	failedRecordNames  map[string]bool
	recordsUnavailable bool
	now                func() time.Time
	logf               func(string, ...any)
	host               HostUser

	feed    *feed.Feed
	ownFeed bool
	// egressFeed paces each sandbox's egress events onto the shared feed
	// (publishEgress).
	egressFeed *rateGate
	creds      *egress.CredentialStore
	unblocks   *egress.MemoryUnblocks
	// approved are the asks for hosts off the allowlist the user approved
	// for a sandbox's session (approveProxyAsk), scoped to the sandbox.
	approved *egress.MemoryUnblocks
	batcher  *triage.Batcher
	sink     *egressSink
	// refusals keeps each binding's recent CONNECT refusals for its agent
	// (EgressRefusals).
	refusals  *refusalMemory
	toolCalls *hookTamperTracker
	// signatures is the AI signature catalog of the sandbox discoveries.
	signatures discoveryCatalog
	// tamperStops tracks the stops DefenseClaw starts on its own: for a hook
	// alarm, and of a session on an old supervisor.
	tamperStops sync.WaitGroup

	runMu  sync.Mutex
	runCtx context.Context

	gwMu sync.RWMutex
	gw   *Gateway
	// gwGone is closed when gw is dropped or closed: the watchers built on
	// its stream connection end then and follow the next connection.
	gwGone chan struct{}
	gwErr  error
	// gwErrAt paces reconnects: requests arriving within connectBackoff of
	// a failed attempt get its error instead of dialing again.
	gwErrAt time.Time
	// pendingSeen records the first and last delete refusals in one observed
	// error-phase episode. A gap or recovery starts a new episode.
	pendingMu   sync.Mutex
	pendingSeen map[string]pendingEpisode
	// gwStopped is set while the caller stopped the gateway on purpose
	// (GatewayStopped): the failed dials until it runs again are no
	// degraded health.
	gwStopped bool
	// gwPort is the connected gateway's port, and gwDriver its compute
	// driver (nil until a gateway answered), readable while a connect is
	// in progress.
	gwPort   atomic.Int64
	gwDriver atomic.Pointer[openshell.Driver]
	// gwCheckedAt is when the connected gateway last said which driver it
	// runs (UnixNano; recheckDriver).
	gwCheckedAt atomic.Int64
	// lastGw is the gateway DefenseClaw is connected to, or was last (nil
	// before any): the place the guest inventory counts a box at when its
	// record names it (unprotectedKind). proveMu serializes the reads of
	// guests' places (proveGuests).
	lastGw  atomic.Pointer[Gateway]
	proveMu sync.Mutex
	// runGate orders the last run check of a create or a start and its
	// gateway call (lockRun, shared) against a guest recorded contained
	// (containUnsynced, exclusive). Taken after the start lock, before mu.
	runGate sync.RWMutex
	// refreshMu orders overlapping policy refreshes (refreshEgress): a
	// configuration check and an explicit adoption that arrive together
	// re-register the proxy credentials and the default decider in order.
	refreshMu sync.Mutex

	mu    sync.Mutex
	boxes map[string]*liveSandbox
	// undone are the names of creates this daemon rolled back (a Ctrl-C, a
	// failure), with when: the OpenShell sandbox of such a create may outlive
	// its rollback (a MicroVM still provisioning), and is this daemon's own
	// leftover, not a foreign sandbox (undone.go).
	undone        map[string]time.Time
	approvals     map[string]*approval
	proxy         ProxyControl
	lastReconcile time.Time
	// cfgSeen is the configuration the egress deciders were last built
	// from (refreshEgress); cfgEnforced the one configLoop last enforced
	// on approved rules (enforceAll). refreshEgress also runs after creates
	// and deletes, so it cannot tell configLoop what was enforced.
	cfgSeen     *config.Config
	cfgEnforced *config.Config
	reconcileMu sync.Mutex
	// profileMu serializes this daemon's provider profile imports, so
	// concurrent creates do not race each other to import the same one.
	profileMu sync.Mutex
	// destMu guards dests, each sandbox's destinations (destinations.go).
	// It is never taken with mu held, nor mu with it.
	destMu sync.Mutex
	dests  map[string]*destinations.Table
	// catalog classifies destinations (destinationCatalog); procs gives
	// their lineage: the manager's own process tree (Lineage), which knows
	// a sandbox's processes only while its process tree is on.
	catalogOnce sync.Once
	catalog     *catalog.Catalog
	procs       ProcessLookup
	// kfeed is the sandbox kernel feed connection (kernelfeed.go).
	kfeed *kernelFeed
	// procGate paces each sandbox's process and SSH records.
	procGate *rateGate
	// ownExecs are DefenseClaw's own execs, whose SSH OPEN records are
	// dropped.
	ownExecs ownExecs
	// authFails paces the proxy's refusals of invalid credentials into
	// health records (authFailed).
	authFails authFailures

	// credentialGC keeps a delete from removing a --credential profile
	// between a create's import of it and the provider that uses it:
	// creates hold it shared from import to provider, the collection of
	// unused profiles exclusively.
	credentialGC sync.RWMutex
}

// New validates opts and returns a Manager. Run must be running for
// watchers, reconciliation, approvals and egress telemetry.
func New(opts Options) (*Manager, error) {
	switch {
	case opts.DataDir == "":
		return nil, errors.New("sandbox manager: a data directory is required")
	case opts.Config == nil:
		return nil, errors.New("sandbox manager: a configuration source is required")
	case opts.Connect == nil:
		return nil, errors.New("sandbox manager: a gateway connector is required")
	case opts.Bindings == nil:
		return nil, errors.New("sandbox manager: a binding store is required")
	case opts.IngressPort <= 0 || opts.EgressPort <= 0:
		return nil, errors.New("sandbox manager: ingress and egress ports are required")
	}
	if opts.Owner == "" {
		return nil, errors.New("sandbox manager: an owner id is required")
	}
	if opts.APIPort <= 0 {
		opts.APIPort = config.DefaultGatewayAPIPort
	}
	if opts.Workspace == nil {
		opts.Workspace = DefaultWorkspace{}
	}
	if opts.Watch == nil {
		opts.Watch = StreamWatch
	}
	if opts.Guard == nil {
		opts.Guard = runNestGuard
	}
	if opts.SettleDelay == 0 {
		opts.SettleDelay = DefaultSettleDelay
	}
	if opts.ReconcileInterval <= 0 {
		opts.ReconcileInterval = DefaultReconcileInterval
	}
	if opts.HookReachWindow <= 0 {
		opts.HookReachWindow = DefaultHookReachWindow
	}
	if opts.ConnectRetry <= 0 {
		opts.ConnectRetry = defaultConnectRetry
	}
	if opts.TriageInterval <= 0 {
		opts.TriageInterval = DefaultTriageInterval
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Logf == nil {
		opts.Logf = func(format string, args ...any) {
			fmt.Fprintf(os.Stderr, "[sandbox] "+format+"\n", args...)
		}
	}
	host, err := ResolveHostUser(opts.HostUser)
	if err != nil {
		return nil, err
	}
	unblocks, _ := egress.NewMemoryUnblocks()
	approved, _ := egress.NewMemoryUnblocks()
	activityFeed := opts.Feed
	if activityFeed == nil {
		activityFeed = feed.New(feed.DefaultSize, opts.Now)
	}
	m := &Manager{
		opts:       opts,
		ws:         opts.Workspace,
		tel:        newTelemetryGuard(opts.Telemetry, host, opts.Logf, opts.Now),
		records:    newRecordStore(opts.DataDir),
		now:        opts.Now,
		logf:       opts.Logf,
		host:       host,
		feed:       activityFeed,
		ownFeed:    opts.Feed == nil,
		egressFeed: newRateGate(feedBurst, feedRate),
		creds:      egress.NewCredentialStore(),
		unblocks:   unblocks,
		approved:   approved,
		refusals:   newRefusalMemory(),
		toolCalls:  newHookTamperTracker(),
		boxes:      map[string]*liveSandbox{},
		undone:     map[string]time.Time{},
		approvals:  map[string]*approval{},
		startedAt:  opts.Now(),
		dests:      map[string]*destinations.Table{},
		procGate:   newRateGate(activityBurst, activityRate),
	}
	m.procs = m
	if opts.KernelFeed == nil {
		opts.KernelFeed = DefaultKernelFeedDialer()
	}
	m.kfeed = newKernelFeed(opts.KernelFeed, opts.DefenseClawVersion, opts.Logf)
	m.sink = newEgressSink(m)
	debounce := time.Duration(config.DefaultOpenShellApprovalDebounceMs) * time.Millisecond
	if cfg := opts.Config(); cfg != nil && cfg.Sandbox.Approvals.DebounceMs > 0 {
		debounce = time.Duration(cfg.Sandbox.Approvals.DebounceMs) * time.Millisecond
	}
	m.batcher = triage.NewBatcher(triage.BatcherOptions{
		Apply:    batchApplier{m: m},
		Quiesce:  opts.Quiesce,
		Tunnels:  proxyTunnels{m: m},
		Debounce: debounce,
		OnResult: m.approvalsApplied,
		Recheck:  m.recheckApproval,
	})
	if err := m.loadRecords(); err != nil {
		return nil, err
	}
	m.publishUnsyncedStops()
	return m, nil
}

// ResolveHostUser returns the account identity shared by sandbox backends.
// A root daemon cannot mint a sandbox host identity.
func ResolveHostUser(h *HostUser) (HostUser, error) {
	if h != nil {
		if h.UID <= 0 || h.GID <= 0 {
			return HostUser{}, errors.New("sandbox manager: sandboxes never run as root")
		}
		out := *h
		if out.Name == "" {
			// A managed host's sandbox daemon passes its own uid and gid;
			// the account name comes from the account database, as below.
			if u, err := user.LookupId(strconv.Itoa(out.UID)); err == nil {
				out.Name = useridentity.BareAccountName(u.Username)
			}
		}
		return out, nil
	}
	uid, gid := os.Getuid(), os.Getgid()
	if uid <= 0 || gid <= 0 {
		return HostUser{}, errors.New("sandbox manager: the DefenseClaw daemon must not run as root to manage sandboxes")
	}
	out := HostUser{UID: uid, GID: gid}
	if u, err := user.LookupId(strconv.Itoa(uid)); err == nil {
		// The bare account: a binding refuses SSSD's alice@realm form.
		out.Name = useridentity.BareAccountName(u.Username)
	}
	return out, nil
}

// Feed returns the activity feed.
func (m *Manager) Feed() *feed.Feed { return m.feed }

// EgressAuthenticator is the proxy credential store the egress proxy
// authenticates sandboxes with.
func (m *Manager) EgressAuthenticator() egress.Authenticator { return m.creds }

// EgressSink receives the proxy's events for telemetry and the feed.
func (m *Manager) EgressSink() egress.EventSink { return m.sink }

// proxyTunnels reports the attached egress proxy's traffic per binding to
// the approval batcher (triage.TunnelActivity), so a policy reload waits
// for the sandbox's proxied transfers; nothing while no proxy that reports
// it is attached.
type proxyTunnels struct{ m *Manager }

func (t proxyTunnels) BindingActivity(bindingID string) (int, int64) {
	t.m.mu.Lock()
	p := t.m.proxy
	t.m.mu.Unlock()
	if a, ok := p.(triage.TunnelActivity); ok {
		return a.BindingActivity(bindingID)
	}
	return 0, 0
}

// AttachProxy connects the running egress proxy, whose decider the manager
// rebuilds when the configuration or the set of sandboxes changes.
func (m *Manager) AttachProxy(p ProxyControl) {
	m.mu.Lock()
	m.proxy = p
	m.mu.Unlock()
	m.refreshEgress()
}

// Run connects to the gateway, reconciles, and serves watchers, approvals
// and egress telemetry until ctx ends.
func (m *Manager) Run(ctx context.Context) error {
	m.runMu.Lock()
	if m.runCtx != nil {
		m.runMu.Unlock()
		return errors.New("sandbox manager is already running")
	}
	m.runCtx = ctx
	m.runMu.Unlock()
	defer func() {
		m.stopWatchers()
		m.closeGateway()
		if m.ownFeed {
			m.feed.Close()
		}
		m.runMu.Lock()
		m.runCtx = nil
		m.runMu.Unlock()
	}()

	var wg sync.WaitGroup
	defer wg.Wait()
	wg.Add(4)
	go func() { defer wg.Done(); _ = m.batcher.Run(ctx) }()
	go func() { defer wg.Done(); m.sink.run(ctx) }()
	go func() { defer wg.Done(); m.configLoop(ctx) }()
	go func() { defer wg.Done(); m.kfeed.run(ctx, m) }()

	startup := true
	reconcile := time.NewTimer(0)
	defer reconcile.Stop()
	silence := time.NewTicker(hookSilenceInterval)
	defer silence.Stop()
	reach := time.NewTicker(hookReachInterval)
	defer reach.Stop()
	drafts := time.NewTicker(m.opts.TriageInterval)
	defer drafts.Stop()
	destinations := time.NewTicker(destinationFlushEvery)
	defer destinations.Stop()
	defer m.flushDestinations("")
	defer m.keepHookCounts()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-destinations.C:
			m.flushDestinations("")
			m.keepHookCounts()
		case <-silence.C:
			m.checkHookSilence(ctx)
			m.pruneToolCalls()
		case <-reach.C:
			m.checkHookReach(ctx)
		case <-drafts.C:
			if m.gatewayUp() {
				m.triageSweep()
			}
		case <-reconcile.C:
			if _, err := m.gateway(ctx); err != nil {
				m.reportWithoutGateway(ctx)
				reconcile.Reset(m.opts.ConnectRetry)
				continue
			}
			if err := m.reconcile(ctx, startup); err != nil {
				m.logf("reconcile: %v", err)
				reconcile.Reset(m.opts.ConnectRetry)
				continue
			}
			startup = false
			reconcile.Reset(m.opts.ReconcileInterval)
		}
	}
}

// ForgetGatewayError drops the last failed connection attempt, so the next
// request dials at once instead of waiting out connectBackoff: the caller
// (a managed host's sandbox daemon) has just started the gateway.
func (m *Manager) ForgetGatewayError() {
	m.gwMu.Lock()
	defer m.gwMu.Unlock()
	m.gwErr = nil
}

// GatewayStopped drops the connection to an OpenShell gateway the caller
// stopped on purpose (a managed host's sandbox daemon whose account has no
// sandbox running, which frees the one gateway port for the next account):
// until a connection succeeds again, a failed dial is no degraded health and
// no log line.
func (m *Manager) GatewayStopped() {
	m.gwMu.Lock()
	defer m.gwMu.Unlock()
	if m.gw != nil && m.gw.Close != nil {
		_ = m.gw.Close()
	}
	m.gw, m.gwStopped = nil, true
	m.goneLocked()
}

// gateway returns the live connection, connecting when there is none.
func (m *Manager) gateway(ctx context.Context) (*Gateway, error) {
	gw, _, err := m.connection(ctx)
	return gw, err
}

// connection is gateway with a channel that is closed once the connection
// is dropped (dropGateway) or closed (closeGateway), for the work that
// lives on it, such as a watcher's stream.
func (m *Manager) connection(ctx context.Context) (*Gateway, <-chan struct{}, error) {
	m.gwMu.RLock()
	gw, gone := m.gw, m.gwGone
	m.gwMu.RUnlock()
	if gw != nil {
		return gw, gone, nil
	}
	m.gwMu.Lock()
	defer m.gwMu.Unlock()
	if m.gw != nil {
		return m.gw, m.gwGone, nil
	}
	if m.gwErr != nil && m.now().Sub(m.gwErrAt) < connectBackoff {
		return nil, nil, gatewayUnavailableError(m.gwErr)
	}
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	gw, err := m.opts.Connect(cctx)
	if err != nil {
		if !m.gwStopped && (m.gwErr == nil || m.gwErr.Error() != err.Error()) {
			m.logf("OpenShell gateway unavailable: %v", err)
			m.health(ctx, audit.SandboxHealthDegraded, gatewaylog.ErrCodeOpenShellUnavailable, gatewayUnavailableSummary(err))
		}
		m.gwErr, m.gwErrAt = err, m.now()
		if m.opts.OnGateway != nil {
			m.opts.OnGateway(err)
		}
		return nil, nil, gatewayUnavailableError(err)
	}
	if m.gwErr != nil && !m.gwStopped {
		m.health(ctx, audit.SandboxHealthRestored, "", "")
	} else {
		m.health(ctx, audit.SandboxHealthReady, "", "")
	}
	// A new connection may be recovering an earlier error-phase sandbox.
	m.forgetAllPending()
	m.gw, m.gwGone, m.gwErr, m.gwStopped = gw, make(chan struct{}), nil, false
	if m.opts.OnGateway != nil {
		m.opts.OnGateway(nil)
	}
	m.gwPort.Store(int64(gw.Port))
	m.lastGw.Store(gw)
	driver := gw.Driver
	m.gwDriver.Store(&driver)
	m.gwCheckedAt.Store(m.now().UnixNano())
	return gw, m.gwGone, nil
}

// driverRecheck is how long Status trusts the compute driver the
// connected gateway last reported before it asks again.
const driverRecheck = 5 * time.Second

// driverGateway is gateway for the work that depends on the compute driver
// the gateway runs (create, start, reconcile): it asks the gateway again
// which driver it runs (recheckDriver).
func (m *Manager) driverGateway(ctx context.Context) (*Gateway, error) {
	gw, err := m.gateway(ctx)
	if err != nil {
		return nil, err
	}
	return m.recheckDriver(ctx, gw)
}

// recheckDriver asks a connection's gateway which compute driver and
// release it runs now. A connection outlives a restart of its gateway
// (gRPC dials again on its own), and `sandbox setup` or `sandbox doctor
// --fix` restart the gateway on another driver, or (setup's in-place
// upgrade) on another release: a connection whose gateway now runs
// another driver or release, or does not say which driver, is dropped, and
// the connection that replaces it reads them, and checks the release
// against the supported window.
func (m *Manager) recheckDriver(ctx context.Context, gw *Gateway) (*Gateway, error) {
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	info, err := gw.Client.GatewayInfo(cctx)
	cancel()
	var d openshell.Driver
	if err != nil {
		err = fmt.Errorf("ask the OpenShell gateway which compute driver it runs: %w", err)
	} else {
		d, err = openshell.GatewayDriver(info)
	}
	release := otherRelease(gw.Version, info)
	if err == nil && d.Name == gw.Driver.Name && release == "" {
		m.gwCheckedAt.Store(m.now().UnixNano())
		return gw, nil
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	switch {
	case err == nil && d.Name != gw.Driver.Name:
		err = fmt.Errorf("the OpenShell gateway now runs the %s compute driver, not %s", d.Name, gw.Driver.Name)
		m.logf("%v; connecting to it again", err)
	case err == nil:
		err = fmt.Errorf("the OpenShell gateway now runs release %s, not %s", release, gw.Version)
		m.logf("%v; connecting to it again", err)
	}
	m.forgetGateway(gw, err)
	return m.gateway(ctx)
}

// otherRelease is the release info reports when it is another than the
// connection's (version, as the gateway's health reported it at connect):
// "" when they agree or either cannot be read.
func otherRelease(version string, info *openshell.GatewayInfo) string {
	if info == nil {
		return ""
	}
	was, err := openshell.ParseVersion(version)
	if err != nil {
		return ""
	}
	now, err := openshell.ParseVersion(info.Version)
	if err != nil || now.Compare(was) == 0 {
		return ""
	}
	return info.Version
}

// gatewayRelease is the release of the connected gateway as its health
// reported it, without dialing; "" with no connection.
func (m *Manager) gatewayRelease() string {
	m.gwMu.RLock()
	defer m.gwMu.RUnlock()
	if m.gw == nil {
		return ""
	}
	return m.gw.Version
}

// gatewayUp reports whether a gateway connection is held, without dialing.
func (m *Manager) gatewayUp() bool {
	m.gwMu.RLock()
	defer m.gwMu.RUnlock()
	return m.gw != nil
}

// dropGateway forgets a connection that failed, so the next call redials.
func (m *Manager) dropGateway(gw *Gateway, err error) {
	if gw == nil || !openshell.IsUnavailable(err) {
		return
	}
	m.forgetGateway(gw, err)
}

// forgetGateway forgets a connection, so the next call dials again at once.
func (m *Manager) forgetGateway(gw *Gateway, err error) {
	m.gwMu.Lock()
	if m.gw == gw {
		m.gw, m.gwErr, m.gwErrAt = nil, err, time.Time{}
		m.goneLocked()
		if gw.Close != nil {
			_ = gw.Close()
		}
	}
	m.gwMu.Unlock()
}

func (m *Manager) closeGateway() {
	m.gwMu.Lock()
	defer m.gwMu.Unlock()
	if m.gw != nil && m.gw.Close != nil {
		_ = m.gw.Close()
	}
	m.gw = nil
	m.goneLocked()
}

// goneLocked tells the work living on the connection that was just
// dropped or closed that it is gone. Callers hold gwMu.
func (m *Manager) goneLocked() {
	m.forgetAllPending()
	if m.gwGone != nil {
		close(m.gwGone)
		m.gwGone = nil
	}
}

func (m *Manager) health(ctx context.Context, state audit.SandboxHealthState, code gatewaylog.ErrorCode, summary string) {
	m.tel.RecordSandboxHealth(ctx, audit.SandboxHealthEvent{
		State: state, ErrorCode: errorToken(code), ErrorSummary: truncate(summary, 512), Timestamp: m.now(),
	})
}

// gatewayUnavailableSummary is the degraded health record of a failed
// connection to the OpenShell gateway: what happened in words and the next
// step (GAP-0169). The client's text alone ("tls: failed to verify
// certificate: x509: certificate signed by unknown authority" while another
// account's gateway held the port) said neither. Only a failure it cannot
// name keeps the client's error last; the daemon log has it either way
// (GAP-0317).
func gatewayUnavailableSummary(err error) string {
	what, known := gatewayUnavailableText(err)
	if !known {
		return what + "; run `defenseclaw sandbox doctor` (" + err.Error() + ")"
	}
	return what + "; run `defenseclaw sandbox doctor`"
}

// gatewayUnavailableError is the API's answer while the OpenShell gateway
// does not answer: what happened in words, which `sandbox run`, status and
// the TUI print. A stopped gateway read "the OpenShell gateway is not
// available: openshell: health: Unavailable: connection error: desc =
// \"transport: Error while dialing: ...\"" (GAP-0317).
func gatewayUnavailableError(err error) error {
	what, known := gatewayUnavailableText(err)
	if !known {
		what = "the OpenShell gateway is not available: " + err.Error()
	}
	return sandboxapi.Errorf(sandboxapi.CodeUnavailable, "%s", what)
}

// dialAddress is the address a gRPC "Error while dialing: dial tcp ADDR:"
// failure names.
var dialAddress = lazyregexp.New(`dial tcp ([^\s"]+?):\s`)

// gatewayUnavailableText says in words why the OpenShell gateway does not
// answer; known is false for a failure it cannot name.
func gatewayUnavailableText(err error) (what string, known bool) {
	raw := err.Error()
	switch {
	case strings.Contains(raw, "certificate signed by unknown authority"):
		// Its certificate is not from this account's OpenShell CA, which says
		// nothing a user can act on (GAP-0461).
		return "the OpenShell gateway on this account's port is not this account's: sandboxes run for one account at a time " +
			"on this computer, and another account may be using them", true
	case strings.Contains(raw, "connection refused"):
		if m := dialAddress.FindStringSubmatch(raw); m != nil {
			return "the OpenShell gateway is not running: nothing listens on " + m[1], true
		}
		return "the OpenShell gateway is not running (nothing listens on its port)", true
	}
	return "the OpenShell gateway does not answer", false
}

// errorToken is a gateway error code as audit records carry it: a stable
// token, which is lower case (OPENSHELL_UNAVAILABLE is recorded as
// openshell_unavailable). The recorder refuses the upper-case form.
func errorToken(code gatewaylog.ErrorCode) string {
	return strings.ToLower(string(code))
}

// Reason codes of the sandbox policy records (audit.SandboxPolicyEvent
// Reason): stable tokens, as the recorder refuses anything else.
const (
	// policyReasonApproval: an approved proposal was merged.
	policyReasonApproval = "approval"
	// policyReasonUnblock: an egress unblock was added.
	policyReasonUnblock = "egress_unblock"
	// policyReasonAdmin: an approved rule the organization's policy now
	// refuses was removed.
	policyReasonAdmin = "admin_policy"
	// policyReasonAdminRefused: the organization's policy refused the
	// request (a create, start, unblock or approval); nothing changed.
	policyReasonAdminRefused = "admin_refused"
	// policyReasonBlocklist: an approved rule to a destination a block list
	// or the blocklist feed now refuses was removed.
	policyReasonBlocklist = "egress_blocklist"
	// policyReasonResolvesToHost: an approved rule whose destination now
	// resolves to this machine was removed.
	policyReasonResolvesToHost = "rule_resolves_to_host"
	// policyReasonUnresolved: an approved rule was removed because no
	// policy, not even the organization's, can be resolved for the sandbox.
	policyReasonUnresolved = "policy_unresolved"
	// policyReasonApprovalRequired: a rule DefenseClaw approved on its own
	// was removed because the policy now leaves it to the user.
	policyReasonApprovalRequired = "approval_required"
)

// listenersReady refuses a create or start while this process does not
// hold its sandbox listeners (Options.Listeners): another program on the
// ingress or egress port would receive the sandbox's hooks, token and
// traffic.
func (m *Manager) listenersReady() error {
	if m.opts.Listeners == nil {
		return nil
	}
	if err := m.opts.Listeners(); err != nil {
		return &sandboxapi.Error{Code: sandboxapi.CodeUnavailable,
			Message: "DefenseClaw does not hold its sandbox listeners, so a sandbox's hooks and egress could reach another program; run `defenseclaw sandbox doctor`",
			Detail:  err.Error()}
	}
	return nil
}

func (m *Manager) config() *config.Config {
	cfg := m.opts.Config()
	if cfg == nil {
		cfg = &config.Config{}
	}
	return cfg
}

// configForSandbox keeps fallback policy checks under the same floor as
// normal resolution. A managed sandbox without a confirmed policy has no
// configuration to borrow from another sandbox. A sandbox a managed create
// made resolves under the configuration that create pinned until the
// daemon keeps its registration (box.createCfg). Callers must not hold
// Manager.mu.
func (m *Manager) configForSandbox(name string) *config.Config {
	m.mu.Lock()
	var pinned *config.Config
	if b := m.boxes[name]; b != nil {
		pinned = b.createCfg
	}
	m.mu.Unlock()
	if pinned != nil {
		return pinned
	}
	if m.opts.ConfigForSandbox != nil {
		return m.opts.ConfigForSandbox(name)
	}
	return m.config()
}

// EndCreate tells the manager the daemon is done with the managed create
// of the sandbox name (OpenShell id), whether it kept the registration or
// not: the sandbox's policy follows its registration from now on
// (ConfigForSandbox; the closed floor without one), and every sandbox's
// policy is resolved again (RefreshPolicies).
func (m *Manager) EndCreate(name, id string) {
	m.mu.Lock()
	if b := m.boxes[name]; b != nil && b.rec.ID == id {
		b.createCfg = nil
	}
	m.mu.Unlock()
	m.RefreshPolicies()
}

// keepIgnored is what a mounted project's undo point keeps a copy of
// (sandbox.workdir.undo_ignored): the directory names and the cap on the
// copies, or nothing while the key is off.
func (m *Manager) keepIgnored() ([]string, int64) {
	u := m.config().Sandbox.Workdir.UndoIgnored
	if !u.Enabled {
		return nil, 0
	}
	return u.EffectiveDirs(), u.EffectiveMaxBytes()
}

// configLoop re-resolves policies and the egress decider when the
// configuration snapshot changes (a ConfigManager reload publishes a new
// one).
func (m *Manager) configLoop(ctx context.Context) {
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			cfg := m.opts.Config()
			m.mu.Lock()
			refresh, enforce := cfg != m.cfgSeen, cfg != m.cfgEnforced
			m.mu.Unlock()
			if refresh {
				m.refreshEgress()
			}
			// Approved rules bypass the egress proxy, so a change must reach
			// them even when a create or delete rebuilt the deciders first.
			// While the gateway is down the reconcile after it reconnects
			// enforces, and so does the next tick here.
			if enforce && m.gatewayUp() && m.enforceAll(ctx) {
				m.mu.Lock()
				m.cfgEnforced = cfg
				m.mu.Unlock()
			}
		}
	}
}

// running reports the manager's Run context, for goroutines that outlive
// a request.
func (m *Manager) running() context.Context {
	m.runMu.Lock()
	defer m.runMu.Unlock()
	return m.runCtx
}

// truncate cuts s to at most n bytes without splitting a UTF-8 sequence, so
// valid text stays valid in the telemetry, feed and API fields it bounds.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for i := n; i > 0 && i > n-utf8.UTFMax; i-- {
		if utf8.RuneStart(s[i]) {
			return s[:i]
		}
	}
	return s[:n]
}
