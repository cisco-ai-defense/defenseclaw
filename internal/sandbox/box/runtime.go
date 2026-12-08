// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

// Package box owns the host-side Strands Box runtime. A Box record is
// installed before its conservative name hold can be released.
package box

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/backend"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/workspace"
	"github.com/defenseclaw/defenseclaw/internal/sandboxauth"
	"github.com/defenseclaw/defenseclaw/internal/sandboxbackend"
	"github.com/defenseclaw/defenseclaw/internal/winpath"
)

type Options struct {
	DataDir     string
	Config      func() *config.Config
	Feed        backend.Feed
	Bindings    BindingStore
	BoxRoot     string
	Logf        func(string, ...any)
	AuditSecret func(context.Context, string, string, string) error
	// MasterToken is the configured main API credential. A helper capability
	// equal to it cannot be minted, even if its random bytes collide.
	MasterToken string
	// IngressReady must be a nonblocking in-process read of the shared hook
	// listener owned by this daemon. A configured port alone is insufficient.
	IngressReady func() bool
	// scopeStopper is a test seam for the host's cgroup stop operation.
	// Production always uses stopBoxScope.
	scopeStopper func(context.Context, string, string, string) error
}

// BindingStore is the shared daemon-owned ingress table. Box never creates a
// second table or revokes a binding whose Box identity it cannot prove.
type BindingStore interface {
	Mint(sandboxauth.Spec) (sandboxauth.Binding, string, error)
	Rotate(string) (sandboxauth.Binding, string, error)
	RevokeMatching(string, string, string) (bool, error)
	Lookup(string) (sandboxauth.Binding, error)
	List() []sandboxauth.Binding
}

type runtimeCore struct {
	store          recordStore
	config         func() *config.Config
	logf           func(string, ...any)
	reloadMu       sync.Mutex
	mu             sync.Mutex
	records        map[string]*record
	bindingIndexes map[string]bindingIndex
	activeCreates  map[string]string
	// watchedScopes are ready scopes launched by this daemon. A recovery
	// reload must leave them alone while their process watchers are active.
	watchedScopes    map[string]scopeIdentity
	renderedHashes   map[string]renderedDigest
	failed           map[string]bool
	unavailable      bool
	recoveryInFlight bool
	recoveryRetryAt  time.Time
	// scopeIsolated names scopes whose launch is uncertain while the complete
	// record inventory is still known. Box admission stays unavailable, but
	// the router can prove another backend's distinct name is not held here.
	scopeIsolated   map[string]bool
	runStarted      bool
	closing         bool
	ingressLost     bool
	uncertainLaunch bool
	boxRoot         string
	auditSecret     func(context.Context, string, string, string) error
	feed            backend.Feed
	bindings        BindingStore
	secretState
	masterToken  string
	randomSource io.Reader
	scopeStopper func(context.Context, string, string, string) error
	ingressReady func() bool
	ingressSeen  atomic.Bool
}

func New(opts Options) (*Runtime, error) {
	if !filepath.IsAbs(opts.DataDir) || filepath.Clean(opts.DataDir) != opts.DataDir {
		return nil, errors.New("box runtime: a clean absolute data directory is required")
	}
	if opts.Logf == nil {
		opts.Logf = func(string, ...any) {}
	}
	if opts.BoxRoot == "" {
		opts.BoxRoot = filepath.Join(opts.DataDir, "sandbox", "box")
	}
	if !filepath.IsAbs(opts.BoxRoot) || filepath.Clean(opts.BoxRoot) != opts.BoxRoot {
		return nil, errors.New("box runtime: a clean absolute Box root is required")
	}
	if opts.scopeStopper == nil {
		opts.scopeStopper = stopBoxScope
	}
	r := &Runtime{runtimeCore: runtimeCore{store: newRecordStore(opts.DataDir), config: opts.Config, logf: opts.Logf,
		records: map[string]*record{}, bindingIndexes: map[string]bindingIndex{}, activeCreates: map[string]string{}, watchedScopes: map[string]scopeIdentity{}, renderedHashes: map[string]renderedDigest{}, failed: map[string]bool{},
		boxRoot: opts.BoxRoot, auditSecret: opts.AuditSecret, feed: opts.Feed, bindings: opts.Bindings,
		masterToken: opts.MasterToken, randomSource: rand.Reader,
		secretState: newSecretState(), scopeStopper: opts.scopeStopper}}
	r.ingressReady = opts.IngressReady
	loaded := r.loadRecords()
	r.installLoaded(loaded)
	return r, nil
}

func (r *Runtime) loadRecords() recordLoad {
	loaded := r.store.loadAll()
	loaded.bindingIndexes, loaded.bindingIndexErr = r.loadBindingIndexes()
	if loaded.bindingIndexErr != nil {
		loaded.globalUnavailable()
		loaded.errs = append(loaded.errs, loaded.bindingIndexErr)
	}
	for _, rec := range loaded.records {
		if indexed, ok := loaded.bindingIndexes[rec.ID]; ok && indexed.Name != rec.Name {
			loaded.globalUnavailable()
			loaded.errs = append(loaded.errs, errors.New("box binding index conflicts with a record"))
		}
	}
	loaded.inventorySound = !loaded.unavailable && len(loaded.failedNames) == 0
	for _, err := range loaded.errs {
		r.logf("%v", err)
	}
	r.reconcileRecordLoad(&loaded)
	r.reconcileMissingMemoryScopes(&loaded)
	return loaded
}

// A failed stop may leave a live scope in memory even when its private
// record disappears. Reconstruct a stopped record only after this exact
// identity is stopped again; a daemon restart must then see that proof.
func (r *Runtime) reconcileMissingMemoryScopes(loaded *recordLoad) {
	if !loaded.inventorySound {
		return
	}
	onDisk := make(map[string]bool, len(loaded.records))
	for _, rec := range loaded.records {
		onDisk[rec.Name] = true
	}
	r.mu.Lock()
	var missing []record
	for name, rec := range r.records {
		if !onDisk[name] && rec != nil && rec.Phase == "error" &&
			rec.ScopeNonce != "" && rec.ScopeInvocation != "" {
			// A watched ready scope is still this daemon's live session.
			// Only a failed-stop identity may be retried from memory.
			missing = append(missing, *rec)
		}
	}
	r.mu.Unlock()
	for _, rec := range missing {
		before := scopeIdentity{id: rec.ID, nonce: rec.ScopeNonce, invocation: rec.ScopeInvocation}
		phase := "error"
		if rec.Options != nil && rec.RepoPolicyDigest != "" {
			phase = "stopped"
		}
		updated, err := r.stopRecordScope(&rec, phase)
		if err != nil {
			loaded.globalUnavailable()
			loaded.scopeAttemptFailed = true
			r.logf("box runtime: missing record scope could not be reconciled for %s", rec.Name)
			continue
		}
		loaded.records = append(loaded.records, updated)
		if loaded.stoppedScopes == nil {
			loaded.stoppedScopes = make(map[string]scopeIdentity)
		}
		loaded.stoppedScopes[rec.Name] = before
	}
}

func (r *Runtime) installLoaded(loaded recordLoad) {
	r.mu.Lock()
	defer r.mu.Unlock()
	wasUnavailable := r.unavailable
	unsafeMismatch := false
	loadedNames := make(map[string]bool, len(loaded.records))
	for _, rec := range loaded.records {
		loadedNames[rec.Name] = true
		existing, held := r.records[rec.Name]
		reconciled := false
		if wasUnavailable && existing != nil && existing.ID == rec.ID {
			// A demoted record can replace a live one only if this reload
			// stopped the same scope identity. Neither an error phase nor a
			// different identity in a file proves the old scope is gone.
			stopped, provedStop := loaded.stoppedScopes[rec.Name]
			identityMatches := provedStop && stopped == (scopeIdentity{
				id: existing.ID, nonce: existing.ScopeNonce, invocation: existing.ScopeInvocation,
			})
			noScopeBoth := existing.ScopeNonce == "" && existing.ScopeInvocation == "" &&
				rec.ScopeNonce == "" && rec.ScopeInvocation == ""
			noScopeRestart := existing.Restarting &&
				(existing.Phase == "creating" || existing.Phase == "error") &&
				existing.ScopeNonce == "" && existing.ScopeInvocation == ""
			if rec.Phase == "error" && rec.ScopeNonce == "" && rec.ScopeInvocation == "" {
				reconciled = identityMatches || noScopeBoth
			}
			if rec.Phase == "stopped" && !rec.Restarting &&
				rec.ScopeNonce == "" && rec.ScopeInvocation == "" {
				reconciled = reconciled || noScopeRestart || identityMatches
			}
		}
		if held && existing != nil && !reconciled && (existing.ID != rec.ID ||
			existing.ScopeNonce != rec.ScopeNonce || existing.ScopeInvocation != rec.ScopeInvocation) {
			unsafeMismatch = true
		}
		if !held || reconciled {
			r.records[rec.Name] = rec
		}
	}
	for name, existing := range r.records {
		if !loadedNames[name] && existing != nil &&
			(existing.ScopeNonce != "" || existing.ScopeInvocation != "") {
			// A failed stop can leave a live scope after its record file is
			// removed. No disk read can prove that scope was stopped.
			unsafeMismatch = true
		}
	}
	// A live record remains held even if its file disappeared while this
	// daemon ran. The store's failed names and unavailable state replace the
	// old conservative view only after all repaired records are installed.
	r.failed = loaded.failedNames
	if loaded.bindingIndexErr == nil {
		r.bindingIndexes = loaded.bindingIndexes
	}
	r.unavailable = loaded.unavailable || unsafeMismatch
	if r.unavailable && loaded.scopeAttemptFailed {
		r.recoveryRetryAt = time.Now().Add(30 * time.Second)
	} else {
		r.recoveryRetryAt = time.Time{}
	}
	r.scopeIsolated = nil
	if loaded.inventorySound && !loaded.otherUnavailable && !unsafeMismatch && len(loaded.scopedUncertain) != 0 {
		r.scopeIsolated = loaded.scopedUncertain
	}
}

func (r *Runtime) Name() string { return sandboxbackend.Box }

// BindingHold answers the OpenShell orphan sweep for bindings in Box's ID
// namespace. A missing or unreadable Box record is uncertain until Box's
// own binding-index sweep can prove it orphaned; OpenShell must not revoke
// that credential merely because it has no OpenShell sandbox by this name.
func (r *Runtime) BindingHold(binding sandboxauth.Binding) backend.Hold {
	// An empty binding id is the manager's name-only probe after Lookup.
	// A Box create can reserve that name before it has a binding to inspect.
	if binding.ID == "" && binding.SandboxID == "" && binding.SandboxName != "" {
		return r.Holds(binding.SandboxName)
	}
	id, boxOwned := strings.CutPrefix(binding.SandboxID, "box:")
	if !boxOwned || !validBoxID(id) {
		return backend.NotHeld
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closing || r.unavailable || r.uncertainLaunch || r.failed[binding.SandboxName] {
		return backend.Unavailable
	}
	rec := r.records[binding.SandboxName]
	if rec != nil && rec.ID == id && rec.BindingID == binding.ID {
		return backend.Held
	}
	if rec != nil && rec.ID == id && rec.BindingID != "" {
		return backend.Unavailable
	}
	if indexed, ok := r.bindingIndexes[id]; ok && indexed.Name == binding.SandboxName {
		return backend.Held
	}
	return backend.Unavailable
}

func (r *Runtime) ApprovalPrefix() string { return "box-" }

// admissionClosedLocked is read under mu at every durable launch boundary.
// Ingress loss is latched even if the listener later returns.
func (r *Runtime) admissionClosedLocked() bool { return r.closing || r.ingressLost }

func (r *Runtime) RequiresIngress() bool { return true }

func (r *Runtime) SandboxIngressRequired(name string) bool { return name == sandboxbackend.Box }

func (r *Runtime) ingressLive() bool {
	if r.ingressReady == nil {
		return false
	}
	live := r.ingressReady()
	r.mu.Lock()
	lost := r.ingressLost
	r.mu.Unlock()
	if lost {
		return false
	}
	if live {
		r.ingressSeen.Store(true)
	}
	return live
}

// AdmitsIngressBinding permits only the binding of a live, owned Box start.
// A recovered creating record without an active transaction cannot answer
// hooks; a ready record must still have this daemon's scope watcher. The
// gateway calls this after token matching and before dispatching a request.
func (r *Runtime) AdmitsIngressBinding(binding sandboxauth.Binding) bool {
	if r == nil || binding.ID == "" || binding.SandboxName == "" ||
		!strings.HasPrefix(binding.SandboxID, "box:") || !r.ingressLive() {
		return false
	}
	id := strings.TrimPrefix(binding.SandboxID, "box:")
	if !validBoxID(id) {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.admissionClosedLocked() || r.unavailable || r.uncertainLaunch ||
		r.failed[binding.SandboxName] {
		return false
	}
	rec := r.records[binding.SandboxName]
	if rec == nil || rec.ID != id || rec.BindingID != binding.ID ||
		rec.Harness != binding.Connector {
		return false
	}
	switch rec.Phase {
	case "creating":
		return r.activeCreates[rec.Name] == rec.ID
	case "ready":
		return rec.ScopeNonce != "" && rec.ScopeInvocation != "" &&
			r.watchedScopes[rec.Name] == (scopeIdentity{id: rec.ID, nonce: rec.ScopeNonce, invocation: rec.ScopeInvocation})
	default:
		return false
	}
}

func (r *Runtime) Holds(name string) backend.Hold {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closing || r.uncertainLaunch || r.unavailable {
		return backend.Unavailable
	}
	if r.records[name] != nil || r.failed[name] || r.activeCreates[name] != "" {
		return backend.Held
	}
	if r.indexHoldsNameLocked(name) {
		return backend.Held
	}
	return backend.NotHeld
}

func (r *Runtime) RefreshHold(name string) backend.Hold {
	r.mu.Lock()
	if r.recoveryInFlight {
		r.mu.Unlock()
		return backend.Unavailable
	}
	if len(r.scopeIsolated) != 0 {
		// This process may still watch other live Box scopes. A read must
		// not invoke startup recovery, which would stop those scopes. The
		// router can prove unrelated names through ExcludesName instead.
		r.mu.Unlock()
		return backend.Unavailable
	}
	if r.unavailable && time.Now().Before(r.recoveryRetryAt) {
		// A failed scope stop has a bounded retry cadence. Repeated
		// unrelated backend reads must not each wait on the same kill.
		r.mu.Unlock()
		return backend.Unavailable
	}
	if r.closing || r.uncertainLaunch {
		r.mu.Unlock()
		return backend.Unavailable
	}
	need := r.unavailable || r.failed[name] || name == "" && len(r.failed) != 0
	if need {
		r.recoveryInFlight = true
	}
	r.mu.Unlock()
	if need {
		r.reloadMu.Lock()
		r.mu.Lock()
		// A reload is crash recovery. It must not treat this process's
		// in-flight create or restart as an abandoned transaction.
		blocked := r.closing || r.uncertainLaunch || len(r.activeCreates) != 0 ||
			len(r.scopeIsolated) != 0 || r.unavailable && time.Now().Before(r.recoveryRetryAt)
		r.mu.Unlock()
		if blocked {
			r.reloadMu.Unlock()
			r.mu.Lock()
			r.recoveryInFlight = false
			r.mu.Unlock()
			return backend.Unavailable
		}
		loaded := r.loadRecords()
		r.installLoaded(loaded)
		r.reloadMu.Unlock()
		r.mu.Lock()
		r.recoveryInFlight = false
		r.mu.Unlock()
	}
	return r.Holds(name)
}

// ExcludesName is a narrow proof for the router when one Box scope is
// uncertain but the record directory was read completely. The uncertain
// name and every other Box-held name still fail closed.
func (r *Runtime) ExcludesName(name string) bool {
	if name == "" {
		return false
	}
	records, sound := r.knownScopedRecords(context.Background())
	if !sound {
		return false
	}
	for _, rec := range records {
		if rec.Name == name {
			return false
		}
	}
	return true
}

// knownScopedRecords re-reads the private directory while holding the same
// lock as lifecycle writes. A scope-only failure is not permission to trust
// a stale in-memory name set if a record appeared or changed on disk.
func (r *Runtime) knownScopedRecords(ctx context.Context) ([]sandboxapi.Sandbox, bool) {
	if ctx.Err() != nil {
		return nil, false
	}
	r.mu.Lock()
	possible := !r.closing && !r.uncertainLaunch && r.unavailable &&
		len(r.scopeIsolated) != 0 && len(r.failed) == 0 && len(r.activeCreates) == 0
	r.mu.Unlock()
	if !possible {
		return nil, false
	}
	r.reloadMu.Lock()
	defer r.reloadMu.Unlock()
	loaded := r.store.loadAll()
	if loaded.unavailable || len(loaded.failedNames) != 0 || len(loaded.errs) != 0 || ctx.Err() != nil {
		return nil, false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closing || r.uncertainLaunch || !r.unavailable || len(r.scopeIsolated) == 0 || len(r.failed) != 0 ||
		len(r.activeCreates) != 0 || len(loaded.records) != len(r.records) {
		return nil, false
	}
	for _, disk := range loaded.records {
		memory := r.records[disk.Name]
		if memory == nil || memory.ID != disk.ID || memory.Phase != disk.Phase ||
			memory.ScopeNonce != disk.ScopeNonce || memory.ScopeInvocation != disk.ScopeInvocation {
			return nil, false
		}
	}
	for name := range r.scopeIsolated {
		rec := r.records[name]
		if !isolatedScopeIdentity(rec) {
			return nil, false
		}
	}
	return r.listLocked(), true
}

func isolatedScopeIdentity(rec *record) bool {
	return rec != nil && rec.Phase == "uncertain" &&
		validScopeInvocation(rec.ScopeNonce) && rec.ScopeInvocation == ""
}

// recordsReadable is the inventory rule used by status and list. A failed
// individual record makes an unnamed Box operation unsafe even when the
// whole directory is readable; a repair gets the same refresh opportunity
// as a named ownership check.
func (r *Runtime) recordsReadable() bool {
	r.RefreshHold("")
	r.mu.Lock()
	defer r.mu.Unlock()
	return !r.closing && !r.uncertainLaunch && !r.unavailable && len(r.failed) == 0
}

func (r *Runtime) CreateName(req sandboxapi.CreateRequest) (string, error) {
	if name := strings.TrimSpace(req.Name); name != "" {
		return name, nil
	}
	if !filepath.IsAbs(req.Project) || filepath.Clean(req.Project) != req.Project {
		return "", errors.New("box runtime: a clean absolute project path is required")
	}
	project, err := winpath.EvalLinks(req.Project)
	if err != nil {
		return "", err
	}
	return workspace.GenerateSandboxName(project)
}

// reserveCreatingRecord holds the name and id before Create writes a layout
// or opens a credential route. A failed publication may have reached disk,
// so the runtime becomes unavailable rather than freeing an uncertain name.
func (r *Runtime) reserveCreatingRecord(requested *record) (*record, error) {
	if requested == nil || !requested.valid(requested.Name) || !validBoxID(requested.ID) || requested.Phase != "creating" ||
		requested.ScopeNonce != "" || requested.ScopeInvocation != "" {
		return nil, sandboxapi.Errorf(sandboxapi.CodeInvalid, "invalid Box creation record")
	}
	r.reloadMu.Lock()
	defer r.reloadMu.Unlock()
	r.mu.Lock()
	if r.admissionClosedLocked() || r.unavailable || r.uncertainLaunch || len(r.failed) != 0 {
		r.mu.Unlock()
		return nil, sandboxapi.Errorf(sandboxapi.CodeUnavailable, "Box records cannot be read safely")
	}
	if r.records[requested.Name] != nil || r.failed[requested.Name] || r.indexHoldsNameLocked(requested.Name) {
		r.mu.Unlock()
		return nil, sandboxapi.Errorf(sandboxapi.CodeConflict, "a Box sandbox named %s already exists", requested.Name)
	}
	for _, existing := range r.records {
		if existing.ID == requested.ID {
			r.mu.Unlock()
			return nil, sandboxapi.Errorf(sandboxapi.CodeConflict, "Box sandbox id is already reserved")
		}
	}
	if !noLinkedComponents(r.boxRoot) {
		r.mu.Unlock()
		return nil, sandboxapi.Errorf(sandboxapi.CodeUnavailable, "Box layout root cannot be read safely")
	}
	if _, err := os.Lstat(filepath.Join(r.boxRoot, requested.ID)); err == nil {
		r.mu.Unlock()
		return nil, sandboxapi.Errorf(sandboxapi.CodeConflict, "Box sandbox id already has a layout")
	} else if !errors.Is(err, fs.ErrNotExist) {
		r.mu.Unlock()
		return nil, sandboxapi.Errorf(sandboxapi.CodeUnavailable, "Box layout root cannot be read safely")
	}
	held := *requested
	r.records[held.Name] = &held
	saved := held
	r.mu.Unlock()
	if err := r.store.save(&saved); err != nil {
		r.mu.Lock()
		r.unavailable = true
		r.mu.Unlock()
		return nil, sandboxapi.Errorf(sandboxapi.CodeUnavailable, "Box creation intent could not be saved")
	}
	r.mu.Lock()
	if r.records[held.Name] != &held || held != saved {
		// A later lifecycle operation must never inherit another record's
		// successful save. The disk outcome is now ambiguous for this name.
		r.unavailable = true
		r.mu.Unlock()
		return nil, sandboxapi.Errorf(sandboxapi.CodeUnavailable, "Box creation intent changed during publication")
	}
	held.persisted = true
	result := held
	r.mu.Unlock()
	return &result, nil
}

func (r *Runtime) hasCreatingID(id string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.admissionClosedLocked() || r.unavailable || r.uncertainLaunch || len(r.failed) != 0 {
		return false
	}
	for _, rec := range r.records {
		if rec.ID == id && rec.Phase == "creating" && rec.persisted {
			return true
		}
	}
	return false
}

// Run owns the runtime lifetime. A daemon shutdown cannot return cleanly
// while a Box cgroup is still known to be live.
func (r *Runtime) Run(ctx context.Context) error {
	r.mu.Lock()
	if r.runStarted {
		r.mu.Unlock()
		return errors.New("box runtime is already running")
	}
	r.runStarted = true
	r.mu.Unlock()
	ingressLost := false
	if r.ingressReady != nil {
		// The ingress can bind after Run starts. Once it has been live,
		// losing it stops every owned scope while Run stays alive for the
		// shared router's other backends.
		seenLive := r.ingressSeen.Load() || r.ingressLive()
		// A slow but returning probe must still contain repeated failures.
		// Production's probe is an in-process flag read.
		var missed [10]bool
		nextSample, missingSamples := 0, 0
		ticker := time.NewTicker(100 * time.Millisecond)
		defer ticker.Stop()
	monitor:
		for {
			select {
			case <-ctx.Done():
				break monitor
			case <-ticker.C:
				live := r.ingressLive()
				seenLive = seenLive || r.ingressSeen.Load()
				if seenLive {
					if missed[nextSample] {
						missingSamples--
					}
					missed[nextSample] = !live
					if !live {
						missingSamples++
					}
					nextSample = (nextSample + 1) % len(missed)
					if missingSamples >= 2 {
						ingressLost = true
						break monitor
					}
				}
				seenLive = seenLive || live
			}
		}
	} else {
		<-ctx.Done()
	}
	var failures []error
	if ingressLost {
		r.mu.Lock()
		r.ingressLost = true
		r.mu.Unlock()
		failures = append(failures, r.containScopes(false)...)
		// A Box listener failure must not cancel the peer OpenShell runtime.
		// The ingress loss is latched, so later listener recovery cannot
		// silently admit Box launches without a fresh daemon start.
		<-ctx.Done()
		failures = append(failures, errors.New("box runtime: shared sandbox ingress stopped serving"))
	}
	r.mu.Lock()
	r.closing = true
	r.mu.Unlock()
	failures = append(failures, r.containScopes(true)...)
	return errors.Join(failures...)
}

// containScopes revokes helpers before any potentially slow scope stop.
// Ingress loss keeps the name inventory available to the shared router;
// daemon shutdown closes it after the peer backends have stopped too.
func (r *Runtime) containScopes(shutdown bool) []error {
	// Revoke the in-memory helper capability before waiting for any slow
	// recovery or scope stop. A lingering cgroup cannot fetch model keys
	// after its hook ingress has disappeared.
	r.disableSecretSessions()
	r.reloadMu.Lock()
	defer r.reloadMu.Unlock()
	r.mu.Lock()
	damagedRecords := r.unavailable || r.uncertainLaunch || len(r.failed) != 0
	var active []*record
	for name, rec := range r.records {
		if rec.ScopeNonce == "" && rec.ScopeInvocation == "" && rec.Phase != "ready" {
			continue
		}
		copy := *rec
		active = append(active, &copy)
		pending := copy
		pending.Phase = "error"
		r.records[name] = &pending
	}
	if shutdown {
		// Once Run is ending, the router must never route a new name here
		// through a stale NotHeld answer.
		r.unavailable = true
	}
	r.mu.Unlock()
	var failures []error
	if damagedRecords {
		failures = append(failures, errors.New("box runtime: cannot prove all scopes stopped while records are damaged or unavailable"))
	}
	for _, rec := range active {
		updated, err := r.stopRecordScope(rec, "stopped")
		r.mu.Lock()
		r.records[rec.Name] = updated
		r.mu.Unlock()
		if err != nil {
			failures = append(failures, err)
			r.mu.Lock()
			r.unavailable = true
			r.mu.Unlock()
			r.logf("box runtime: scope could not be stopped during containment for %s", rec.Name)
		}
	}
	return failures
}
