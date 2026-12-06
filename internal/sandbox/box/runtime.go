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

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/backend"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell/manager"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
	"github.com/defenseclaw/defenseclaw/internal/sandboxbackend"
)

type Options struct {
	DataDir     string
	Config      func() *config.Config
	Feed        backend.Feed
	BoxRoot     string
	Logf        func(string, ...any)
	AuditSecret func(context.Context, string, string, string) error
	// MasterToken is the configured main API credential. A helper capability
	// equal to it cannot be minted, even if its random bytes collide.
	MasterToken string
	// scopeStopper is a test seam for the host's cgroup stop operation.
	// Production always uses stopBoxScope.
	scopeStopper func(context.Context, string, string, string) error
}

type runtimeCore struct {
	store          recordStore
	config         func() *config.Config
	logf           func(string, ...any)
	reloadMu       sync.Mutex
	mu             sync.Mutex
	records        map[string]*record
	activeCreates  map[string]string
	renderedHashes map[string]renderedDigest
	failed         map[string]bool
	unavailable    bool
	// scopeIsolated names scopes whose launch is uncertain while the complete
	// record inventory is still known. Box admission stays unavailable, but
	// the router can prove another backend's distinct name is not held here.
	scopeIsolated   map[string]bool
	runStarted      bool
	closing         bool
	uncertainLaunch bool
	boxRoot         string
	auditSecret     func(context.Context, string, string, string) error
	feed            backend.Feed
	secretState
	masterToken  string
	randomSource io.Reader
	scopeStopper func(context.Context, string, string, string) error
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
		records: map[string]*record{}, activeCreates: map[string]string{}, renderedHashes: map[string]renderedDigest{}, failed: map[string]bool{},
		boxRoot: opts.BoxRoot, auditSecret: opts.AuditSecret, feed: opts.Feed,
		masterToken: opts.MasterToken, randomSource: rand.Reader,
		secretState: newSecretState(), scopeStopper: opts.scopeStopper}}
	loaded := r.loadRecords()
	r.installLoaded(loaded)
	return r, nil
}

func (r *Runtime) loadRecords() recordLoad {
	loaded := r.store.loadAll()
	loaded.inventorySound = !loaded.unavailable && len(loaded.failedNames) == 0
	for _, err := range loaded.errs {
		r.logf("%v", err)
	}
	r.reconcileRecordLoad(&loaded)
	return loaded
}

func (r *Runtime) installLoaded(loaded recordLoad) {
	r.mu.Lock()
	defer r.mu.Unlock()
	wasUnavailable := r.unavailable
	unsafeMismatch := false
	for _, rec := range loaded.records {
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
	// A live record remains held even if its file disappeared while this
	// daemon ran. The store's failed names and unavailable state replace the
	// old conservative view only after all repaired records are installed.
	r.failed = loaded.failedNames
	r.unavailable = loaded.unavailable || unsafeMismatch
	r.scopeIsolated = nil
	if loaded.inventorySound && !loaded.otherUnavailable && !unsafeMismatch && len(loaded.scopedUncertain) != 0 {
		r.scopeIsolated = loaded.scopedUncertain
	}
}

func (r *Runtime) Name() string { return sandboxbackend.Box }

func (r *Runtime) ApprovalPrefix() string { return "box-" }

func (r *Runtime) Holds(name string) backend.Hold {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closing || r.uncertainLaunch || r.unavailable {
		return backend.Unavailable
	}
	if r.records[name] != nil || r.failed[name] || r.activeCreates[name] != "" {
		return backend.Held
	}
	return backend.NotHeld
}

func (r *Runtime) RefreshHold(name string) backend.Hold {
	r.mu.Lock()
	if len(r.scopeIsolated) != 0 && name != "" && !r.scopeIsolated[name] {
		// The router asks separately whether this known inventory excludes
		// the name. Reloading an unrelated request can only broaden doubt.
		r.mu.Unlock()
		return backend.Unavailable
	}
	if r.closing || r.uncertainLaunch {
		r.mu.Unlock()
		return backend.Unavailable
	}
	need := r.unavailable || r.failed[name] || name == "" && len(r.failed) != 0
	r.mu.Unlock()
	if need {
		r.reloadMu.Lock()
		r.mu.Lock()
		// A reload is crash recovery. It must not treat this process's
		// in-flight create or restart as an abandoned transaction.
		blocked := r.closing || r.uncertainLaunch || len(r.activeCreates) != 0
		r.mu.Unlock()
		if blocked {
			r.reloadMu.Unlock()
			return backend.Unavailable
		}
		loaded := r.loadRecords()
		r.installLoaded(loaded)
		r.reloadMu.Unlock()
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
	r.reloadMu.Lock()
	defer r.reloadMu.Unlock()
	loaded := r.store.loadAll()
	if loaded.unavailable || len(loaded.failedNames) != 0 || len(loaded.errs) != 0 || ctx.Err() != nil {
		return nil, false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closing || !r.unavailable || len(r.scopeIsolated) == 0 || len(r.failed) != 0 ||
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
		if rec == nil || rec.Phase != "uncertain" || !validScopeInvocation(rec.ScopeNonce) || rec.ScopeInvocation != "" {
			return nil, false
		}
	}
	return r.listLocked(), true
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
	project, err := filepath.EvalSymlinks(req.Project)
	if err != nil {
		return "", err
	}
	return manager.GenerateName(project)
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
	if r.closing || r.unavailable || r.uncertainLaunch || len(r.failed) != 0 {
		r.mu.Unlock()
		return nil, sandboxapi.Errorf(sandboxapi.CodeUnavailable, "Box records cannot be read safely")
	}
	if r.records[requested.Name] != nil || r.failed[requested.Name] {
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
	if r.closing || r.unavailable || r.uncertainLaunch || len(r.failed) != 0 {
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
	<-ctx.Done()
	r.mu.Lock()
	r.closing = true
	r.mu.Unlock()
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
	// Once Run is ending, the router must never route a new name here or to
	// another backend through a stale NotHeld answer.
	r.unavailable = true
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
			r.logf("box runtime: scope could not be stopped during shutdown for %s", rec.Name)
		}
	}
	return errors.Join(failures...)
}
