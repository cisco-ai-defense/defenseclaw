//go:build !windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/emergencystop"
	"github.com/defenseclaw/defenseclaw/internal/emergencystop/contain"
	"github.com/defenseclaw/defenseclaw/internal/enterprisehooks"
	"github.com/defenseclaw/defenseclaw/internal/enterprisehooks/guardianstate"
	"github.com/defenseclaw/defenseclaw/internal/enterprisepolicy"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
	"github.com/defenseclaw/defenseclaw/internal/hookcli"
	"github.com/defenseclaw/defenseclaw/internal/managed"
	"github.com/defenseclaw/defenseclaw/internal/unixidentity"
)

// Standalone Unix guardian. Reconcile and verify dispatch every user-home
// operation to the per-user apply-target worker, classify unavailable
// homes as pending rather than failures, remember the uid and home inode
// each target was protected under, and serialize reconciles with an
// exclusive lock. None of this runs for the Secure Client profile: every
// entry point is gated on enterpriseHooksStandaloneUnixActive.

const (
	enterpriseHookReconcileLockFile    = managed.HookGuardianReconcileLockFile
	enterpriseHookUnixBindingsFile     = "unix_target_bindings.json"
	enterpriseHookUnixBindingsMaxBytes = 4 << 20
	enterpriseHookUnixBindingsVersion  = 1
	enterpriseHookHomeCheckTimeout     = 5 * time.Second
	enterpriseHookWorkerResultMaxBytes = 64 << 10

	enterpriseHookCapSetgid = 6
	enterpriseHookCapSetuid = 7
)

var (
	enterpriseHookProcStatusPath = "/proc/self/status"
	// enterpriseHookReconcileLockWait bounds how long a reconcile waits
	// for another one to finish.
	enterpriseHookReconcileLockWait = 2 * time.Minute
	// enterpriseHookStandaloneRuntimeCheck validates the managed data and
	// authorization directories; replaceable in unprivileged tests.
	enterpriseHookStandaloneRuntimeCheck = validateEnterpriseHookManagedRuntime
)

// enterpriseHooksStandaloneUnixActive reports the standalone profile on a
// Unix host.
func enterpriseHooksStandaloneUnixActive() bool {
	return cfg != nil && cfg.StandaloneEnterprise()
}

// configureEnterpriseHooksStandaloneUnix switches the enterprisehooks
// package to the standalone Unix rules once the config is loaded. The
// resolver it installs outlives the command that installs it, so it is bound
// to context.Background: each lookup gets its own timeout. A resolver bound
// to the context of the caller failed every directory lookup once that
// context ended ("getent timed out: context canceled" from policy show and
// verify --user, GAP-0740).
func configureEnterpriseHooksStandaloneUnix() {
	active := enterpriseHooksStandaloneUnixActive()
	enterprisehooks.SetStandaloneUnix(active)
	if active {
		enterprisehooks.SetStandaloneResolver(unixidentity.Default(context.Background()))
	}
}

// enterpriseHookStandaloneLookupFallback resolves a user os/user could not
// (directory-backed accounts on CGO_ENABLED=0 Linux builds).
func enterpriseHookStandaloneLookupFallback(name string, lookupErr error) (*user.User, error) {
	if !enterpriseHooksStandaloneUnixActive() {
		return nil, lookupErr
	}
	account, err := enterprisehooks.StandaloneResolver().LookupUser(name)
	if err != nil {
		return nil, fmt.Errorf("%w (directory: %v)", lookupErr, err)
	}
	return &user.User{
		Uid:      strconv.Itoa(account.UID),
		Gid:      strconv.Itoa(account.GID),
		Username: account.Name,
		Name:     account.Gecos,
		HomeDir:  account.Home,
	}, nil
}

// enterpriseHookStandaloneMutationPreflight requires a root guardian that
// still holds CAP_SETUID and CAP_SETGID; without them it cannot start the
// per-user worker.
func enterpriseHookStandaloneMutationPreflight() error {
	if !enterpriseHooksStandaloneUnixActive() {
		return nil
	}
	if os.Geteuid() != 0 {
		return fmt.Errorf("enterprise hooks: the standalone guardian must run as root (euid=%d)", os.Geteuid())
	}
	if runtime.GOOS != "linux" {
		return nil
	}
	status, err := os.ReadFile(enterpriseHookProcStatusPath)
	if err != nil {
		return fmt.Errorf("enterprise hooks: read process capabilities: %w", err)
	}
	return enterpriseHookCheckWorkerCapabilities(string(status))
}

func enterpriseHookCheckWorkerCapabilities(status string) error {
	for _, line := range strings.Split(status, "\n") {
		value, ok := strings.CutPrefix(line, "CapEff:")
		if !ok {
			continue
		}
		mask, err := strconv.ParseUint(strings.TrimSpace(value), 16, 64)
		if err != nil {
			return fmt.Errorf("enterprise hooks: parse process capabilities: %w", err)
		}
		if mask&(1<<enterpriseHookCapSetuid) == 0 || mask&(1<<enterpriseHookCapSetgid) == 0 {
			return errors.New("enterprise hooks: the standalone guardian needs CAP_SETUID and CAP_SETGID to start per-user workers")
		}
		return nil
	}
	return errors.New("enterprise hooks: process capabilities are unavailable")
}

// enterpriseHookFilesystemPassGroupReuse is how old a worker group list a
// pass armed by a file change may reuse: about the default one-minute interval
// pass, which always resolves them again.
var enterpriseHookFilesystemPassGroupReuse = 90 * time.Second

// lockEnterpriseHookReconcile takes the exclusive reconcile lock inside the
// root-owned authorization directory so the watcher and a manual
// reconcile never interleave ledger writes.
func lockEnterpriseHookReconcile(ctx context.Context) (func(), error) {
	dir := managed.HookGuardianAuthorizationDir(cfg.DataDir)
	if err := ensureEnterpriseHookStandaloneAuthDir(dir); err != nil {
		return nil, err
	}
	unlock, err := enterprisehooks.LockUnixGuardianReconcile(ctx, dir, enterpriseHookReconcileLockWait)
	if err != nil {
		return nil, fmt.Errorf("enterprise hooks: %w", err)
	}
	return unlock, nil
}

// ensureEnterpriseHookStandaloneAuthDir creates or re-hardens the
// root-owned authorization directory the gateway reads.
func ensureEnterpriseHookStandaloneAuthDir(dir string) error {
	if info, err := os.Lstat(dir); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return fmt.Errorf("hook guardian authorization path is not a trusted directory: %s", dir)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect hook guardian authorization directory: %w", err)
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("create hook guardian authorization directory: %w", err)
	}
	if err := os.Chmod(dir, 0o750); err != nil {
		return fmt.Errorf("harden hook guardian authorization directory: %w", err)
	}
	if err := enterpriseHookAuthorizationOwnershipSetter(dir); err != nil {
		return fmt.Errorf("set hook guardian authorization directory ownership: %w", err)
	}
	return enterpriseHookAuthorizationDirTrustCheck(dir)
}

// Identity bindings remember the uid, home inode and recovery timestamps
// each target was protected under. They are root-only (0600) and separate
// from the ledger, whose schema the gateway parses strictly. A binding
// keeps a target's repair rights while its home is temporarily pending,
// and a mismatch (uid reuse, recreated home) drops them so the next
// install follows first-install rules.

type enterpriseHookUnixBinding struct {
	UID            int    `json:"uid"`
	Home           string `json:"home"`
	HomeInode      uint64 `json:"home_inode,omitempty"`
	LockUpdatedAt  string `json:"hook_contract_lock_updated_at,omitempty"`
	EntryUpdatedAt string `json:"hook_contract_entry_updated_at,omitempty"`
}

type enterpriseHookUnixBindings struct {
	Version  int                                  `json:"version"`
	Bindings map[string]enterpriseHookUnixBinding `json:"bindings"`
}

func enterpriseHookUnixBindingsPath() string {
	return filepath.Join(managed.HookGuardianAuthorizationDir(cfg.DataDir), enterpriseHookUnixBindingsFile)
}

func loadEnterpriseHookUnixBindings() enterpriseHookUnixBindings {
	return loadEnterpriseHookUnixBindingsFile(enterpriseHookUnixBindingsPath())
}

// loadEnterpriseHookUnixBindingsFile reads the bindings at path; a missing,
// oversized or unreadable file is no bindings.
func loadEnterpriseHookUnixBindingsFile(path string) enterpriseHookUnixBindings {
	empty := enterpriseHookUnixBindings{Version: enterpriseHookUnixBindingsVersion, Bindings: map[string]enterpriseHookUnixBinding{}}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > enterpriseHookUnixBindingsMaxBytes {
		return empty
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return empty
	}
	var parsed enterpriseHookUnixBindings
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&parsed) != nil || parsed.Version != enterpriseHookUnixBindingsVersion || parsed.Bindings == nil {
		return empty
	}
	return parsed
}

func saveEnterpriseHookUnixBindings(bindings enterpriseHookUnixBindings) error {
	bindings.Version = enterpriseHookUnixBindingsVersion
	data, err := json.MarshalIndent(bindings, "", "  ")
	if err != nil {
		return err
	}
	path := enterpriseHookUnixBindingsPath()
	if err := writeEnterpriseHookProtectedFile(path, append(data, '\n')); err != nil {
		return err
	}
	return os.Chmod(path, 0o600)
}

// lookup returns the binding for key. ok is false when none exists; match
// is false on uid reuse or a recreated home.
func (b enterpriseHookUnixBindings) lookup(key string, uid int, home string, inode uint64) (binding enterpriseHookUnixBinding, ok, match bool) {
	binding, ok = b.Bindings[key]
	if !ok {
		return binding, false, false
	}
	match = binding.UID == uid && filepath.Clean(binding.Home) == filepath.Clean(home) &&
		(binding.HomeInode == 0 || inode == 0 || binding.HomeInode == inode)
	return binding, true, match
}

// restoreDepartedEnterpriseHookMachineRoutes takes back, as each account,
// the route-only render of a route-capable connector (Claude Code, Codex)
// whose row left this pass (routing turned off, the connector left
// route_only.connectors or the descriptor, the account left the
// enrollment), rel-1-0-10 GAP-0568. It does not depend on the descriptor
// (unreadable mid-upgrade) and is a no-op where nothing was rendered. Without it the
// agent kept a base URL to a route the gateway no longer serves. The
// restore touches no file when nothing was rendered; a failed one keeps
// the binding, so the next pass tries again.
func restoreDepartedEnterpriseHookMachineRoutes(ctx context.Context, previous, next enterpriseHookUnixBindings, resolver unixidentity.Resolver) {
	keys := make([]string, 0, len(previous.Bindings))
	for key := range previous.Bindings {
		if _, kept := next.Bindings[key]; !kept {
			keys = append(keys, key)
		}
	}
	slices.Sort(keys)
	jobs := map[int]*enterpriseHookWorkerJob{}
	byIndex := map[int]string{}
	for _, key := range keys {
		parts := strings.SplitN(key, "\x00", 3)
		if len(parts) != 3 || (parts[1] != "user" && parts[1] != "home") {
			continue
		}
		if !slices.Contains(config.RouteOnlyCapableConnectors, parts[0]) {
			continue
		}
		binding := previous.Bindings[key]
		uid := binding.UID
		target := enterprisehooks.ManifestTarget{Connector: parts[0], UID: &uid, UserHome: binding.Home}
		if parts[1] == "user" {
			target.User = parts[2]
		}
		account, pendingReason, err := resolveEnterpriseHookStandaloneAccount(target, resolver)
		if errors.Is(err, errEnterpriseHookTargetNotFound) || (err == nil && pendingReason == "" && (account.UID != binding.UID || account.UID <= 0)) {
			// The account is gone or the name is another account now:
			// nothing of this binding's is left to take back.
			continue
		}
		if err != nil || pendingReason != "" {
			// Not resolvable now (directory down, home pending): keep the
			// binding, so a later pass takes the render back.
			next.Bindings[key] = binding
			continue
		}
		index := len(byIndex)
		byIndex[index] = key
		job, ok := jobs[account.UID]
		if !ok {
			job = &enterpriseHookWorkerJob{Account: account, Request: enterpriseHookWorkerRequest{Operation: enterpriseHookWorkerOpApply, Standalone: true}}
			jobs[account.UID] = job
		}
		job.Request.Targets = append(job.Request.Targets, enterpriseHookWorkerTarget{
			Index: index, Mode: enterpriseHookWorkerModeRestoreMachineRoute,
			Options: enterpriseHookWorkerOptionsFrom(enterprisehooks.InstallOptions{
				ConnectorName: parts[0], UserHome: account.Home, OwnerUID: account.UID, OwnerGID: account.GID,
			}),
		})
	}
	if len(jobs) == 0 {
		return
	}
	outcomes := dispatchEnterpriseHookStandaloneJobs(ctx, jobs)
	for index, key := range byIndex {
		if outcome, ok := outcomes[index]; ok && outcome.ok {
			continue
		}
		next.Bindings[key] = previous.Bindings[key]
		fmt.Fprintf(enterpriseHookWorkerLog, "[hook-guardian] warn: %s: the route-only render was not taken back yet; retrying next pass\n", strings.ReplaceAll(key, "\x00", " "))
	}
}

// resolveEnterpriseHookStandaloneAccount resolves a manifest row to the
// account its worker runs as. pendingReason is set when the directory
// cannot answer right now and the row carries no complete identity.
func resolveEnterpriseHookStandaloneAccount(
	target enterprisehooks.ManifestTarget,
	resolver unixidentity.Resolver,
) (enterpriseHookWorkerAccount, string, error) {
	name := strings.TrimSpace(target.User)
	home := strings.TrimSpace(target.UserHome)
	explicit := target.UID != nil && target.GID != nil && home != ""
	var account unixidentity.Account
	var lookupErr error
	switch {
	case name != "":
		account, lookupErr = resolver.LookupUser(name)
	case target.UID != nil:
		account, lookupErr = resolver.LookupUID(*target.UID)
	case home != "":
		uid, err := enterpriseHookHomeOwner(home)
		if err != nil {
			if enterprisehooks.PendingTargetError(err) {
				return enterpriseHookWorkerAccount{}, fmt.Sprintf("user home %s is not available: %v", home, err), nil
			}
			return enterpriseHookWorkerAccount{}, "", err
		}
		account, lookupErr = resolver.LookupUID(uid)
	default:
		return enterpriseHookWorkerAccount{}, "", errors.New("enterprise hooks: target requires user, uid or user_home")
	}
	label := firstNonEmpty(name, home)
	if lookupErr != nil {
		if unixidentity.IsNotFound(lookupErr) {
			return enterpriseHookWorkerAccount{}, "", fmt.Errorf("enterprise hooks: target account %q does not exist: %w", label, errEnterpriseHookTargetNotFound)
		}
		if explicit {
			// Honor the administrator-published identity while the
			// directory is unreachable; an NSS error never means the
			// account is gone.
			return enterpriseHookWorkerAccount{UID: *target.UID, GID: *target.GID, User: firstNonEmpty(name, strconv.Itoa(*target.UID)), Home: filepath.Clean(home)}, "", nil
		}
		return enterpriseHookWorkerAccount{}, fmt.Sprintf("directory lookup for %q is unavailable: %v", label, lookupErr), nil
	}
	if target.UID != nil && *target.UID != account.UID {
		return enterpriseHookWorkerAccount{}, "", fmt.Errorf("enterprise hooks: target %q uid %d no longer matches the directory uid %d: %w", account.Name, *target.UID, account.UID, errEnterpriseHookTargetUIDChanged)
	}
	if target.GID != nil && *target.GID != account.GID {
		return enterpriseHookWorkerAccount{}, "", fmt.Errorf("enterprise hooks: target %q gid %d no longer matches the directory primary gid %d", account.Name, *target.GID, account.GID)
	}
	if home == "" {
		home = account.Home
	}
	if strings.TrimSpace(account.Home) != "" && filepath.Clean(home) != filepath.Clean(account.Home) {
		return enterpriseHookWorkerAccount{}, "", &enterpriseHookTargetHomeChangedError{name: account.Name, home: home, directoryHome: account.Home}
	}
	if account.UID <= 0 {
		return enterpriseHookWorkerAccount{}, "", fmt.Errorf("enterprise hooks: refusing to target uid %d", account.UID)
	}
	if !filepath.IsAbs(home) {
		return enterpriseHookWorkerAccount{}, "", fmt.Errorf("enterprise hooks: target %q has no absolute home", account.Name)
	}
	return enterpriseHookWorkerAccount{UID: account.UID, GID: account.GID, User: account.Name, Home: filepath.Clean(home)}, "", nil
}

var (
	errEnterpriseHookTargetNotFound   = errors.New("no such account")
	errEnterpriseHookTargetUIDChanged = errors.New("the account's uid changed")
)

// enterpriseHookTargetHomeChangedError is a target whose recorded home is
// not the home the directory now gives its account: a re-homed directory
// account, or a removed macOS mobile account, whose Active Directory record
// answers with /var/empty (GAP-0543). home is the recorded one.
type enterpriseHookTargetHomeChangedError struct {
	name, home, directoryHome string
}

// enterpriseHookTargetNoHomeReason is the pending reason of a manifest
// target whose account the directory now gives no home (a removed macOS
// mobile account answers with /var/empty): no agent of that account runs
// on this computer, so it is waiting, not a protection failure. Status and
// verify stayed failed (guardian_target_failed) until a reinstall
// (rel-1-0-3 GAP-0177). The row goes when the enumerator drops the account,
// or is protected again when it gets a home. Any other error is "".
func enterpriseHookTargetNoHomeReason(err error) string {
	var changed *enterpriseHookTargetHomeChangedError
	if !errors.As(err, &changed) || !enterpriseHookDirectoryNoHome(changed.directoryHome) {
		return ""
	}
	return fmt.Sprintf("the directory now gives account %q no home on this computer (%s instead of %s): it looks removed here, so the enrollment waits until the account is dropped from enrollment or gets a home again",
		changed.name, changed.directoryHome, changed.home)
}

func (e *enterpriseHookTargetHomeChangedError) Error() string {
	return fmt.Sprintf("enterprise hooks: target %q home %s no longer matches the directory home %s", e.name, e.home, e.directoryHome)
}

// enterpriseHookStandaloneIdentityReassigned reports a failed resolution
// after which the uid the target was last protected under may belong to
// someone else: its name now maps to another uid, or its name is gone and
// that uid now resolves to another account. A name that is gone while its
// uid resolves to nobody keeps its protection: that is also what a
// directory outage looks like, and no other account can hold the uid.
func enterpriseHookStandaloneIdentityReassigned(err error, target enterprisehooks.ManifestTarget, binding *enterpriseHookUnixBinding, resolver unixidentity.Resolver) bool {
	if errors.Is(err, errEnterpriseHookTargetUIDChanged) {
		return true
	}
	if !errors.Is(err, errEnterpriseHookTargetNotFound) {
		return false
	}
	name := strings.TrimSpace(target.User)
	var uids []int
	if target.UID != nil {
		uids = append(uids, *target.UID)
	}
	if binding != nil {
		uids = append(uids, binding.UID)
	}
	for _, uid := range uids {
		if uid <= 0 {
			continue
		}
		if holder, lookupErr := resolver.LookupUID(uid); lookupErr == nil && holder.Name != name {
			return true
		}
	}
	return false
}

func enterpriseHookHomeOwner(home string) (int, error) {
	info, err := enterprisehooks.BoundedLstat(home, enterpriseHookHomeCheckTimeout)
	if err != nil {
		return 0, fmt.Errorf("enterprise hooks: inspect user home %s: %w", home, err)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, fmt.Errorf("enterprise hooks: cannot inspect user home %s owner", home)
	}
	return int(st.Uid), nil
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}

// enterpriseHookCheckHome classifies a home without letting a hung network
// filesystem stall the guardian: a check that does not answer in time is
// pending, and while it is still blocked no further blocking check of that
// home is started, so rows, passes and reconciles cannot pile up blocked
// threads.
var enterpriseHookCheckHome = func(home string, uid int) enterprisehooks.HomeCheck {
	return enterprisehooks.BoundedCheckUnixTargetHome(home, uid, enterpriseHookHomeCheckTimeout)
}

// validateEnterpriseHookWorkerResult treats the worker's answer as
// untrusted: the worker runs as the target user, who may be able to
// ptrace it. A success must name exactly the requested connector and home
// and stay small enough for the gateway's bounded ledger read.
func validateEnterpriseHookWorkerResult(target enterpriseHookWorkerTarget, result enterpriseHookWorkerTargetResult) error {
	if target.Mode == enterpriseHookWorkerModeRemove {
		if err := validateEnterpriseHookWorkerRemoveReport(result); err != nil {
			return err
		}
	} else if result.PathsReported || len(result.CleanedPaths) != 0 || result.Remaining != "" || result.Unverified != "" {
		return errors.New("worker reported removal paths for a non-remove target")
	}
	if !result.OK {
		if result.Result != nil {
			return errors.New("worker reported a failed target with a result")
		}
		if len(result.Error) > enterpriseHookWorkerResultMaxBytes {
			return errors.New("worker error message is too large")
		}
		return nil
	}
	if target.Mode == enterpriseHookWorkerModeRemove {
		if result.Pending || result.Result != nil || strings.TrimSpace(result.Error) != "" {
			return errors.New("worker reported an inconsistent successful removal")
		}
		return nil
	}
	if result.Pending || result.Result == nil || strings.TrimSpace(result.Error) != "" {
		return errors.New("worker reported an inconsistent successful target")
	}
	if !strings.EqualFold(strings.TrimSpace(result.Result.Connector), strings.TrimSpace(target.Options.ConnectorName)) {
		return fmt.Errorf("worker result names connector %q, want %q", result.Result.Connector, target.Options.ConnectorName)
	}
	if filepath.Clean(result.Result.UserHome) != filepath.Clean(target.Options.UserHome) {
		return fmt.Errorf("worker result names home %q, want %q", result.Result.UserHome, target.Options.UserHome)
	}
	encoded, err := json.Marshal(result.Result)
	if err != nil || len(encoded) > enterpriseHookWorkerResultMaxBytes {
		return errors.New("worker result is too large")
	}
	if !connector.ValidAgentConfigStatus(result.AgentConfig) {
		return errors.New("worker result names an unknown agent config status")
	}
	return nil
}

const (
	enterpriseHookWorkerRemovePathMax  = 512
	enterpriseHookWorkerRemovePathsMax = 64
	enterpriseHookWorkerRemainingMax   = 1024
)

func validateEnterpriseHookWorkerRemoveReport(result enterpriseHookWorkerTargetResult) error {
	if !result.PathsReported && (len(result.CleanedPaths) != 0 || result.Remaining != "") {
		return errors.New("worker removal paths lack a report marker")
	}
	if result.PathsReported && result.Unverified != "" {
		return errors.New("worker reported both removal paths and an unverified reason")
	}
	if len(result.Unverified) > enterpriseHookWorkerRemainingMax ||
		!utf8.ValidString(result.Unverified) || strings.IndexFunc(result.Unverified, unicode.IsControl) >= 0 {
		return errors.New("worker reported an invalid unverified reason")
	}
	if len(result.CleanedPaths) > enterpriseHookWorkerRemovePathsMax {
		return errors.New("worker reported too many removal paths")
	}
	for _, path := range result.CleanedPaths {
		if len(path) > enterpriseHookWorkerRemovePathMax || !filepath.IsAbs(path) ||
			filepath.Clean(path) != path || strings.TrimSpace(path) != path ||
			!utf8.ValidString(path) || strings.IndexFunc(path, unicode.IsControl) >= 0 {
			display := path
			if len(display) > 96 && filepath.IsAbs(display) {
				display = shortEnterpriseHookReportPath(display)
			} else if len(display) > 96 {
				display = boundedString(display, 96)
			}
			return fmt.Errorf("worker reported an invalid removal path %q", display)
		}
	}
	if len(result.Remaining) > enterpriseHookWorkerRemainingMax ||
		!utf8.ValidString(result.Remaining) || strings.IndexFunc(result.Remaining, unicode.IsControl) >= 0 {
		return errors.New("worker reported an invalid remaining-entry reason")
	}
	return nil
}

func enterpriseHookWorkerPathWithin(home, path string) bool {
	if !filepath.IsAbs(home) || !filepath.IsAbs(path) {
		return false
	}
	rel, err := filepath.Rel(filepath.Clean(home), filepath.Clean(path))
	return err == nil && rel != "." && !filepath.IsAbs(rel) && rel != ".." &&
		!strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// enterpriseHookRecheckTouches reports whether the running pass's trigger
// paths name a file in one of dirs (an account's home, a target's watched
// folders), so that account's pass gets the recheck window.
func enterpriseHookRecheckTouches(dirs ...string) bool {
	if enterpriseHookReconcileRecheckAll {
		return true
	}
	for _, path := range enterpriseHookReconcileRecheckPaths {
		for _, dir := range dirs {
			if dir != "" && enterpriseHookWorkerPathWithin(filepath.Clean(dir), path) {
				return true
			}
		}
	}
	return false
}

// enterpriseHookStandaloneOutcome is one row's worker disposition.
type enterpriseHookStandaloneOutcome struct {
	ok      bool
	pending bool
	// repaired: the worker rewrote the target. The guardian own writes are
	// told from a tamper by it, and a rewritten target is not recorded
	// verified.
	repaired bool
	// restored names the protected elements the worker put back, whether or
	// not the target is healthy after it (GAP-0754). It alone is counted,
	// audited and recorded as a restore.
	restored []string
	// restoredChanges says what happened to each restored element, in the
	// same order (enterprisehooks.HookChange*), or "" where it is unknown.
	restoredChanges []string
	err             string
	result          *enterprisehooks.InstallResult
	// agentConfig is the worker's connector.AgentConfigStatus code.
	agentConfig string
	// routeDrift is why the worker could not apply the account's route-only
	// render of a machine-policy row (GAP-0568); the row itself stands.
	routeDrift string
}

// dispatchEnterpriseHookStandaloneJobs runs the worker pool and maps every
// dispatched row index to its validated outcome. A row without a valid
// answer is a failure, never a success.
func dispatchEnterpriseHookStandaloneJobs(
	ctx context.Context,
	jobs map[int]*enterpriseHookWorkerJob,
) map[int]enterpriseHookStandaloneOutcome {
	outcomes := map[int]enterpriseHookStandaloneOutcome{}
	for _, run := range runEnterpriseHookWorkerPool(ctx, sortedWorkerJobs(jobs), enterpriseHookWorkerParallelism) {
		byIndex := map[int]enterpriseHookWorkerTargetResult{}
		duplicate := map[int]bool{}
		for _, result := range run.Response.Targets {
			if _, seen := byIndex[result.Index]; seen {
				duplicate[result.Index] = true
			}
			byIndex[result.Index] = result
		}
		for _, target := range run.Job.Request.Targets {
			result, answered := byIndex[target.Index]
			switch {
			case duplicate[target.Index]:
				outcomes[target.Index] = enterpriseHookStandaloneOutcome{err: "worker answered this target more than once"}
			case !answered && run.Err != nil:
				if errors.Is(run.Err, context.DeadlineExceeded) &&
					enterpriseHookCheckHome(target.Options.UserHome, target.Options.OwnerUID).State == enterprisehooks.HomePending {
					outcomes[target.Index] = enterpriseHookStandaloneOutcome{pending: true}
					continue
				}
				outcomes[target.Index] = enterpriseHookStandaloneOutcome{err: run.Err.Error()}
			case !answered:
				outcomes[target.Index] = enterpriseHookStandaloneOutcome{err: errEnterpriseHookWorkerNoResult.Error()}
			case result.Pending:
				if result.OK || result.Result != nil {
					outcomes[target.Index] = enterpriseHookStandaloneOutcome{err: "worker reported an inconsistent pending target"}
					continue
				}
				outcomes[target.Index] = enterpriseHookStandaloneOutcome{pending: true}
			default:
				if err := validateEnterpriseHookWorkerResult(target, result); err != nil {
					outcomes[target.Index] = enterpriseHookStandaloneOutcome{err: err.Error()}
					continue
				}
				if !result.OK {
					// repaired: the target failed, and the worker (or the files)
					// show it put hook files back first (GAP-0754).
					restored, changes := knownEnterpriseHookElements(result.RestoredElements, result.RestoredChanges)
					outcomes[target.Index] = enterpriseHookStandaloneOutcome{repaired: result.Repaired, restored: restored, restoredChanges: changes, err: firstNonEmpty(result.Error, "worker reported an unspecified failure")}
					continue
				}
				restored, changes := knownEnterpriseHookElements(result.RestoredElements, result.RestoredChanges)
				outcomes[target.Index] = enterpriseHookStandaloneOutcome{ok: true, repaired: result.Repaired, restored: restored, restoredChanges: changes, result: result.Result, agentConfig: result.AgentConfig, routeDrift: result.RouteDrift}
			}
		}
	}
	return outcomes
}

// watchEnterpriseHookManagedCodexConfig makes a change of the account's Codex
// user config start a pass, so a conflicting features.hooks key is removed
// soon after the user writes it.
func watchEnterpriseHookManagedCodexConfig(home string, watchDirs, sharedFiles map[string]struct{}) {
	configDir := filepath.Join(home, ".codex")
	watchDirs[home] = struct{}{}
	watchDirs[configDir] = struct{}{}
	sharedFiles[configDir] = struct{}{} // Creation after enrollment is a repair signal.
	sharedFiles[filepath.Join(configDir, "config.toml")] = struct{}{}
}

// enterpriseHookStandaloneSlot tracks one dispatched manifest row.
type enterpriseHookStandaloneSlot struct {
	key     string
	account enterpriseHookWorkerAccount
	inode   uint64
	binding *enterpriseHookUnixBinding
	// verifiable: the worker verifies the target before repairing it (a
	// target that was not protected before is installed without a verify).
	verifiable bool
	// credentialID fingerprints the hook credential rendered for the
	// target (connector.UserScopedCredentialKeyID).
	credentialID string
}

// enterpriseHookStandaloneProductCredentialDigests are the digests of the
// product credentials an exporter in an account's own agent configuration
// may carry: the gateway token (replaceable in tests). The foreign cleanup
// hands them to its as-the-user worker (GAP-2376).
var enterpriseHookStandaloneProductCredentialDigests = func() []connector.NativeOTLPCredentialDigest {
	if cfg == nil {
		return nil
	}
	if digest, ok := connector.NativeOTLPCredentialDigestOf(cfg.Gateway.ResolvedToken()); ok {
		return []connector.NativeOTLPCredentialDigest{digest}
	}
	return nil
}

// runEnterpriseHookReconcileOnceStandaloneUnix is the standalone Unix
// reconcile. The Secure Client reconcile is untouched.
func runEnterpriseHookReconcileOnceStandaloneUnix(ctx context.Context) (enterpriseHookReconcileRun, error) {
	run := enterpriseHookReconcileRun{Manifest: enterpriseHookManifest}
	if err := enterpriseHooksManagedMutationPreflight(); err != nil {
		return run, err
	}
	if err := enterpriseHookManifestFileTrustCheck(enterpriseHookManifest); err != nil {
		return run, fmt.Errorf("enterprise hooks reconcile: manifest trust check failed: %w", err)
	}
	if err := enterpriseHookStandaloneRuntimeCheck(); err != nil {
		return run, err
	}
	unlock, err := lockEnterpriseHookReconcile(ctx)
	if err != nil {
		return run, err
	}
	defer unlock()
	manifest, manifestSHA256, err := enterprisehooks.LoadManifestWithSHA256(enterpriseHookManifest)
	if err != nil {
		return run, err
	}
	previousState, previousStateExists, previousStateErr := loadEnterpriseHookGuardianState(cfg.DataDir)
	run.ManifestSHA256 = manifestSHA256
	// until 1.1: the OpenHands/OmniGent rows a 1.0.2-1.0.4 enumerator wrote
	// are not enrolled targets (GAP-2504).
	manifest.Targets = withoutRemovedConnectorTargets(manifest.Targets)
	apiAddr, proxyAddr := enterpriseHookListenAddrs()
	hookSocket, serviceUID, transportErr := enterpriseHookStandaloneHookTransport()
	resolver := enterprisehooks.StandaloneResolver()
	if caching, ok := resolver.(*unixidentity.CachingResolver); ok {
		if enterpriseHookReconcileRecheckWindow > 0 {
			// A pass a file change armed reuses the workers' recent group
			// lists (ResetKeepingGroupIDs); interval, startup and retry
			// passes ask the directory for everything again.
			caching.ResetKeepingGroupIDs(enterpriseHookFilesystemPassGroupReuse)
		} else {
			caching.Reset()
		}
	}
	registry := newEnterpriseHooksConnectorRegistry()
	bindings := loadEnterpriseHookUnixBindings()
	priorUIDs := map[string][]int{}
	if previousStateErr == nil && previousStateExists {
		for _, prior := range previousState.Results {
			if key := enterpriseHookProtectedTargetKey(prior); key != "" {
				priorUIDs[key] = append(priorUIDs[key], prior.UID)
			}
		}
	}
	if authorization, exists, err := loadEnterpriseHookGuardianAuthorization(cfg.DataDir); err == nil && exists {
		for _, prior := range authorization.ProtectedTargets {
			if key := enterpriseHookProtectedTargetKey(prior); key != "" {
				priorUIDs[key] = append(priorUIDs[key], prior.UID)
			}
		}
	}
	for key, binding := range bindings.Bindings {
		priorUIDs[key] = append(priorUIDs[key], binding.UID)
	}
	machinePolicy := enterpriseHookStandaloneMachinePolicySet()
	// Remove DefenseClaw's own registrations from the homes of targets the
	// manifest no longer enrolls, as each user, before this run's state
	// drops their rows. A ledger that cannot be written is reported with
	// the state: the revoked rows must still leave the authorization.
	cleanupErr := reconcileEnterpriseHookStandaloneUnixCleanups(ctx, enterpriseHookWorkerLog, manifest, bindings, machinePolicy, resolver, time.Now())
	next := enterpriseHookUnixBindings{Bindings: map[string]enterpriseHookUnixBinding{}}
	carryBinding := func(key string) {
		if previous, ok := bindings.Bindings[key]; ok && key != "" {
			next.Bindings[key] = previous
		}
	}

	rows := make([]enterpriseHookReconcileRow, 0, len(manifest.Targets))
	jobs := map[int]*enterpriseHookWorkerJob{}
	slots := map[int]enterpriseHookStandaloneSlot{}
	var machineWorkerRows []int
	// codexFeatureRepair: accounts whose job already removes a conflicting
	// user features.hooks key (a machine-policy Codex row queued it).
	codexFeatureRepair := map[int]bool{}
	watchDirs := map[string]struct{}{}
	exclusiveFiles := map[string]struct{}{}
	sharedFiles := map[string]struct{}{}
	watchPathOwners := map[string][]string{}
	// ownedByRow is each dispatched target's exclusive-writer files, which
	// the pass records the fingerprints of for status (GAP-0044).
	ownedByRow := map[int][]string{}
	// recheckAccounts are the accounts this pass's filesystem events named
	// (enterpriseHookRecheckTouches): only their jobs get the recheck window.
	recheckAccounts := map[int]bool{}
	for _, target := range manifest.Targets {
		if !target.IsEnabled() {
			continue
		}
		row := enterpriseHookReconcileRow{
			User:      strings.TrimSpace(target.User),
			UserHome:  strings.TrimSpace(target.UserHome),
			Connector: strings.TrimSpace(target.Connector),
		}
		proofRow := row
		if target.UID == nil {
			proofRow.UID = enterpriseHookGuardianPriorUID(priorUIDs[enterpriseHookProtectedTargetKey(row)]...)
		}
		pendingRow := func(reason string) {
			row.Pending = true
			rows = append(rows, row)
			carryBinding(enterpriseHookProtectedTargetKey(row))
			fmt.Fprintf(enterpriseHookWorkerLog, "[hook-guardian] %s pending: %s\n", enterpriseHookTargetLabel(row), reason)
		}
		failRow := func(err error) {
			row.Error = err.Error()
			rows = append(rows, row)
			if !row.RevokeProtection {
				carryBinding(enterpriseHookProtectedTargetKey(row))
			}
		}
		account, pendingReason, err := resolveEnterpriseHookStandaloneAccount(target, resolver)
		if enterpriseHookGuardianTargetRemoved(ctx, target, proofRow, err) {
			row.Removed = true
			row.RevokeProtection = true
			switch {
			case target.UID != nil && *target.UID > 0:
				row.UID = *target.UID
			case proofRow.UID > 0:
				row.UID = proofRow.UID
			case account.UID > 0:
				row.UID = account.UID
			default:
				if binding, ok := bindings.Bindings[enterpriseHookProtectedTargetKey(row)]; ok {
					row.UID = binding.UID
				}
			}
			row.Error = fmt.Sprintf("enterprise hooks: target account %q does not exist: %s", row.User, errEnterpriseHookTargetNotFound)
			rows = append(rows, row)
			continue
		}
		if reason := enterpriseHookTargetNoHomeReason(err); reason != "" {
			pendingRow(reason)
			continue
		}
		if err != nil {
			var binding *enterpriseHookUnixBinding
			if previous, ok := bindings.Bindings[enterpriseHookProtectedTargetKey(row)]; ok {
				binding = &previous
			}
			if enterpriseHookStandaloneIdentityReassigned(err, target, binding, resolver) {
				row.RevokeProtection = true
				fmt.Fprintf(enterpriseHookWorkerLog, "[hook-guardian] %s: the account's uid was reassigned; revoking its previous protection\n", enterpriseHookTargetLabel(row))
			}
			failRow(err)
			continue
		}
		if pendingReason != "" {
			pendingRow(pendingReason)
			continue
		}
		if protected, ok := bindings.Bindings[enterpriseHookProtectedTargetKey(row)]; ok && protected.UID != account.UID {
			// The name was protected under another uid, which the prior
			// ledger row still carries: if this pass fails, that uid must
			// not stay authorized.
			row.RevokeProtection = true
		}
		tightenHome := false
		row.UserHome = account.Home
		row.UID = account.UID
		check := enterpriseHookCheckHome(account.Home, account.UID)
		row.HomeInode = check.Inode
		switch check.State {
		case enterprisehooks.HomePending:
			if _, protectedBefore := bindings.Bindings[enterpriseHookProtectedTargetKey(row)]; check.AccessDenied && protectedBefore {
				// A home the guardian could inspect when it protected the
				// target now refuses it: that is a change on the host (for
				// example a filesystem the user mounted over it), not a
				// home that is still being created.
				failRow(fmt.Errorf("enterprise hooks: %s; it was available when this target was protected", check.Reason))
				continue
			}
			pendingRow(check.Reason)
			continue
		case enterprisehooks.HomeUntrusted:
			if _, published := machinePolicy[strings.ToLower(row.Connector)]; !check.LooseMode || published {
				failRow(errors.New("enterprise hooks: " + check.Reason))
				continue
			}
			// An enrolled user loosened their own home's mode. Failing the
			// row stopped every repair of their hooks; the user's own
			// worker removes group/other write (as the owner may) and then
			// repairs as usual.
			tightenHome = true
			fmt.Fprintf(enterpriseHookWorkerLog, "[hook-guardian] warn: %s: %s; the user's worker removes group/other write before repair\n", enterpriseHookTargetLabel(row), check.Reason)
		}
		if target.HomeInode != 0 && check.Inode != target.HomeInode {
			pendingRow(fmt.Sprintf("home %s was recreated after enumeration; waiting for the enumerator to re-enroll it", account.Home))
			continue
		}
		if _, published := machinePolicy[strings.ToLower(row.Connector)]; published {
			// Machine policy already hooks this connector for every user;
			// with unenrolled_users: deny the row only records that this
			// uid is enrolled. Installing per-user hooks as well would
			// fight the managed-hooks lock the policy sets.
			covered, err := enterpriseHookStandaloneMachinePolicyCovered(row.Connector)
			switch {
			case err != nil:
				failRow(fmt.Errorf("enterprise hooks: %s machine policy is unreadable: %w", row.Connector, err))
			case !covered:
				failRow(fmt.Errorf("enterprise hooks: %s machine policy is not in place", row.Connector))
			default:
				index := len(rows)
				if strings.EqualFold(row.Connector, "claudecode") || strings.EqualFold(row.Connector, "codex") {
					// An older personal install can leave a second hook in
					// settings.json. The managed hook is already published;
					// neutralize that personal script as the target user. Codex
					// can also leave a disallowed user features.hooks key that
					// breaks an unrelated project trust write; remove that key
					// as the user while machine policy keeps hooks pinned true.
					job, exists := jobs[account.UID]
					if !exists {
						job = &enterpriseHookWorkerJob{Account: account, Request: enterpriseHookWorkerRequest{Operation: enterpriseHookWorkerOpApply, Standalone: true}}
						jobs[account.UID] = job
					}
					mode := enterpriseHookWorkerModeBlockPersonalClaude
					if strings.EqualFold(row.Connector, "codex") {
						mode = enterpriseHookWorkerModeRepairManagedCodexFeature
						watchEnterpriseHookManagedCodexConfig(account.Home, watchDirs, sharedFiles)
						codexFeatureRepair[account.UID] = true
					}
					// The account's own route render rides on the same job
					// (nil takes an earlier render back), rel-1-0-10 GAP-0568.
					job.Request.Targets = append(job.Request.Targets, enterpriseHookWorkerTarget{Index: index,
						Mode: mode, MachineRoute: slices.Contains(config.RouteOnlyCapableConnectors, strings.ToLower(row.Connector)),
						Options: enterpriseHookWorkerOptionsFrom(enterprisehooks.InstallOptions{
							ConnectorName: row.Connector, UserHome: account.Home, OwnerUID: account.UID, OwnerGID: account.GID,
							DataDir:   strings.TrimSpace(target.DataDir),
							RouteOnly: enterpriseHookRouteOnly(row.Connector, account.User, strconv.Itoa(account.UID), apiAddr),
						})})
					machineWorkerRows = append(machineWorkerRows, index)
				} else {
					row.OK = true
				}
				rows = append(rows, row)
				next.Bindings[enterpriseHookProtectedTargetKey(row)] = enterpriseHookUnixBinding{
					UID: account.UID, Home: account.Home, HomeInode: check.Inode,
				}
			}
			continue
		}
		previousProtection, err := previousEnterpriseHookProtection(cfg.DataDir, target.User, account.Home, "", target.Connector)
		if err != nil {
			failRow(err)
			continue
		}
		key := enterpriseHookProtectedTargetKey(row)
		binding, hasBinding, bindingMatches := bindings.lookup(key, account.UID, account.Home, check.Inode)
		switch {
		case hasBinding && !bindingMatches:
			fmt.Fprintf(enterpriseHookWorkerLog, "[hook-guardian] %s: uid or home changed since it was protected; installing with first-install rules\n", enterpriseHookTargetLabel(row))
			previousProtection = enterpriseHookPreviousProtection{}
		case hasBinding && !previousProtection.PreviouslyProtected:
			// Protected before its home went pending: the ledger revoked
			// the row, the binding keeps its repair rights.
			previousProtection = enterpriseHookPreviousProtection{
				PreviouslyProtected:        true,
				HookContractLockUpdatedAt:  binding.LockUpdatedAt,
				HookContractEntryUpdatedAt: binding.EntryUpdatedAt,
			}
		}
		if transportErr != nil {
			// Per-user hooks and plugins reach the gateway only through the
			// hook socket; without it there is nothing safe to render.
			failRow(transportErr)
			continue
		}
		identity := strconv.Itoa(account.UID)
		token, otlpToken, err := enterpriseHookUserTokenMinter(cfg.DataDir, target.Connector, identity)
		if err != nil {
			failRow(err)
			continue
		}
		opts := enterprisehooks.InstallOptions{
			ConnectorName:                      target.Connector,
			UserHome:                           account.Home,
			OwnerUID:                           account.UID,
			OwnerGID:                           account.GID,
			DataDir:                            strings.TrimSpace(target.DataDir),
			APIAddr:                            apiAddr,
			ProxyAddr:                          proxyAddr,
			APIToken:                           token,
			OTLPPathToken:                      otlpToken,
			HookFailMode:                       cfg.EffectiveHookFailModeForConnector(target.Connector),
			GuardrailMode:                      cfg.EffectiveGuardrailModeForConnector(target.Connector),
			HILTEnabled:                        cfg.EffectiveHILTForConnector(target.Connector).Enabled,
			AgentVersion:                       strings.TrimSpace(target.AgentVersion),
			WorkspaceDir:                       cfg.ConnectorWorkspaceDir(),
			Registry:                           registry,
			AllowMissingHookConfigRepair:       previousProtection.PreviouslyProtected,
			RecoveryHookContractLockUpdatedAt:  previousProtection.HookContractLockUpdatedAt,
			RecoveryHookContractEntryUpdatedAt: previousProtection.HookContractEntryUpdatedAt,
			ManagedHookSocket:                  hookSocket,
			ManagedServiceUID:                  serviceUID,
			HookCredentialIdentity:             identity,
			ForeignHookGuardBinary:             standaloneForeignHookGuardBinary(target.Connector),
			ManagedHookBinary:                  standaloneManagedHookBinary(),
			RouteOnly:                          enterpriseHookRouteOnly(target.Connector, account.User, identity, apiAddr),
		}
		if dirs, watchErr := enterprisehooks.WatchDirs(opts); watchErr == nil {
			for _, dir := range dirs {
				watchDirs[dir] = struct{}{}
			}
		}
		var ownedExclusive []string
		if own, filesErr := enterprisehooks.WatchOwnedFiles(opts); filesErr == nil {
			ownedExclusive = own.ExclusiveWriter
			for _, f := range own.ExclusiveWriter {
				exclusiveFiles[f] = struct{}{}
				enterpriseHookWatchAddPathOwner(watchPathOwners, f, key)
			}
			for _, f := range own.SharedWriter {
				sharedFiles[f] = struct{}{}
				enterpriseHookWatchAddPathOwner(watchPathOwners, f, key)
			}
		}
		index := len(rows)
		ownedByRow[index] = ownedExclusive
		rows = append(rows, row)
		slot := enterpriseHookStandaloneSlot{
			key: key, account: account, inode: check.Inode, verifiable: previousProtection.PreviouslyProtected,
			credentialID: connector.UserScopedCredentialKeyID(token),
		}
		if hasBinding && bindingMatches {
			slot.binding = &binding
		}
		slots[index] = slot
		job, ok := jobs[account.UID]
		if !ok {
			job = &enterpriseHookWorkerJob{Account: account, Request: enterpriseHookWorkerRequest{Operation: enterpriseHookWorkerOpApply, Standalone: true}}
			jobs[account.UID] = job
		}
		if dirs, watchErr := enterprisehooks.WatchDirs(opts); watchErr == nil && enterpriseHookRecheckTouches(dirs...) {
			recheckAccounts[account.UID] = true
		}
		job.Request.TightenHome = job.Request.TightenHome || tightenHome
		job.Request.Targets = append(job.Request.Targets, enterpriseHookWorkerTarget{
			Index:               index,
			Mode:                enterpriseHookWorkerModeVerifyOrRepair,
			PreviouslyProtected: previousProtection.PreviouslyProtected,
			Options:             enterpriseHookWorkerOptionsFrom(opts),
			PriorCredentials:    enterpriseHookPriorUserTokens(cfg.DataDir, target.Connector, identity),
		})
	}

	// Machine policy pins Codex hooks on for every user, so the enumerator
	// need not list a Codex row for an account it enrolls for another
	// connector (a managed macOS account enrolled only for Hermes). Its own
	// `codex features disable hooks` still writes features.hooks=false, and
	// Codex then refuses every project trust write. Remove that key, as the
	// user, for every account this pass dispatches, as the Codex row does
	// (GAP-0791). Its outcome changes no row: hooks stay pinned on either way.
	var codexFeatureOnly []int
	if _, published := machinePolicy["codex"]; published {
		if covered, err := enterpriseHookStandaloneMachinePolicyCovered("codex"); err == nil && covered {
			uids := make([]int, 0, len(jobs))
			for uid := range jobs {
				uids = append(uids, uid)
			}
			slices.Sort(uids)
			for _, uid := range uids {
				job := jobs[uid]
				account := job.Account
				if codexFeatureRepair[account.UID] {
					continue
				}
				codexFeatureRepair[account.UID] = true
				index := len(manifest.Targets) + len(codexFeatureOnly)
				codexFeatureOnly = append(codexFeatureOnly, index)
				watchEnterpriseHookManagedCodexConfig(account.Home, watchDirs, sharedFiles)
				job.Request.Targets = append(job.Request.Targets, enterpriseHookWorkerTarget{Index: index,
					Mode: enterpriseHookWorkerModeRepairManagedCodexFeature,
					Options: enterpriseHookWorkerOptionsFrom(enterprisehooks.InstallOptions{
						ConnectorName: "codex", UserHome: account.Home, OwnerUID: account.UID, OwnerGID: account.GID,
					})})
			}
		}
	}

	// Every job of an account the events named gets the window, whichever
	// target created it: a job a machine-policy Claude Code or Codex row
	// created first had none, so the account's Hermes was checked once
	// (GAP-1825 review R4-1).
	if window := int(enterpriseHookReconcileRecheckWindow / time.Millisecond); window > 0 {
		for uid, job := range jobs {
			if recheckAccounts[uid] || enterpriseHookRecheckTouches(job.Account.Home) {
				job.Request.RecheckMillis = window
			}
		}
	}
	// A filesystem pass must not spend its worker slots repeating failures
	// from unrelated accounts before it can repair the account named by the
	// event. Keep each omitted row failed; its own event or retry still runs
	// its worker. A changed manifest or an overflow gets a full pass.
	cachedFailures := map[int]enterpriseHookStandaloneOutcome{}
	jobsToRun := make(map[int]*enterpriseHookWorkerJob, len(jobs))
	for uid, job := range jobs {
		jobsToRun[uid] = job
	}
	if prior, ok := ctx.Value(enterpriseHookWatchPriorRunKey{}).(enterpriseHookReconcileRun); ok &&
		prior.ManifestSHA256 == manifestSHA256 && !enterpriseHookReconcileRecheckAll {
		priorFailures := map[string]string{}
		for _, row := range prior.Rows {
			if !row.OK && !row.Pending && row.Error != "" {
				priorFailures[enterpriseHookProtectedTargetKey(row)] = row.Error
			}
		}
		for uid, job := range jobs {
			if recheckAccounts[uid] || enterpriseHookRecheckTouches(job.Account.Home) {
				continue
			}
			failures := map[int]enterpriseHookStandaloneOutcome{}
			for _, target := range job.Request.Targets {
				if target.Mode != enterpriseHookWorkerModeVerifyOrRepair || target.Index >= len(rows) {
					failures = nil
					break
				}
				err := priorFailures[enterpriseHookProtectedTargetKey(rows[target.Index])]
				if err == "" {
					failures = nil
					break
				}
				failures[target.Index] = enterpriseHookStandaloneOutcome{err: err}
			}
			if len(failures) == 0 {
				continue
			}
			for index, outcome := range failures {
				cachedFailures[index] = outcome
			}
			delete(jobsToRun, uid)
		}
	}
	outcomes := dispatchEnterpriseHookStandaloneJobs(withEnterpriseHookWorkerInterruptDrain(ctx), jobsToRun)
	if err := ctx.Err(); err != nil {
		// The watch loop interrupted the pass after workers that had
		// finished put their targets back: those repairs still happened and
		// are reported, because the next pass finds the files in order
		// (GAP-0754). The dispatch gave each running worker the interrupt
		// drain to answer, so a worker that restored an element is not killed
		// before it says so.
		run.RepairedTargets, run.Repairs = reportEnterpriseHookStandaloneInterruptedRepairs(cfg.DataDir, hookSocket, slots, rows, outcomes)
		return run, err
	}
	for index, outcome := range cachedFailures {
		outcomes[index] = outcome
	}
	for _, index := range codexFeatureOnly {
		if outcome := outcomes[index]; !outcome.ok && !outcome.pending {
			fmt.Fprintf(enterpriseHookWorkerLog, "[hook-guardian] warn: codex: the user features.hooks preference was not removed: %s\n",
				firstNonEmpty(outcome.err, errEnterpriseHookWorkerNoResult.Error()))
		}
	}
	for _, index := range machineWorkerRows {
		row := rows[index]
		outcome, ok := outcomes[index]
		switch {
		case !ok:
			row.Error = errEnterpriseHookWorkerNoResult.Error()
		case outcome.pending:
			row.Pending = true
		case outcome.ok:
			row.OK = true
		default:
			row.Error = outcome.err
		}
		if ok && outcome.routeDrift != "" {
			// The enrollment row stands (a failed row would refuse the
			// account's tool calls under unenrolled_users: deny); the route
			// render is repaired on the next pass.
			fmt.Fprintf(enterpriseHookWorkerLog, "[hook-guardian] warn: %s: route-only render not applied (route_config_drift): %s\n", enterpriseHookTargetLabel(row), outcome.routeDrift)
		}
		rows[index] = row
	}
	repairs := 0
	repairedTargets := make(map[string]bool)
	var repaired []enterpriseHookGuardianRepair
	var auditRepairs []enterpriseHookGuardianAuditReport
	var notices []enterpriseHookGuardianNotice
	verified := map[int]bool{}
	for index, slot := range slots {
		row := rows[index]
		outcome, ok := outcomes[index]
		switch {
		case !ok:
			row.Error = errEnterpriseHookWorkerNoResult.Error()
		case outcome.pending:
			row.Pending = true
			fmt.Fprintf(enterpriseHookWorkerLog, "[hook-guardian] %s pending: its home became unavailable during repair\n", enterpriseHookTargetLabel(row))
		case outcome.ok:
			row.OK = true
			row.Result = outcome.result
			row.UserHome = outcome.result.UserHome
			row.Connector = outcome.result.Connector
			verified[index] = slot.verifiable && !outcome.repaired
			if outcome.agentConfig != "" {
				notices = append(notices, enterpriseHookGuardianNotice{User: row.User, Connector: row.Connector, AgentConfig: outcome.agentConfig})
			}
		default:
			row.Error = outcome.err
		}
		if ok && outcome.repaired && !outcome.pending {
			repairedTargets[slot.key] = true
		}
		if ok && len(outcome.restored) > 0 && !outcome.pending {
			// A restore counts whether or not the target is healthy after it:
			// a target the worker put back in part stays failed, and its
			// retry must not be the only trace of the elements it restored.
			// Only a protected element that went from not matching to
			// matching is a restore.
			fmt.Fprintf(enterpriseHookWorkerLog, "[hook-guardian] %s restored: %s\n", enterpriseHookTargetLabel(row), strings.Join(outcome.restored, ", "))
			repaired = append(repaired, enterpriseHookGuardianRepair{User: row.User, Connector: row.Connector})
			auditRepairs = append(auditRepairs, enterpriseHookRestoreAudits(row.User, slot.account.UID, row.Connector, outcome.restored, outcome.restoredChanges)...)
			repairs += len(outcome.restored)
		}
		rows[index] = row
		if row.OK {
			next.Bindings[slot.key] = enterpriseHookUnixBinding{
				UID:            slot.account.UID,
				Home:           slot.account.Home,
				HomeInode:      slot.inode,
				LockUpdatedAt:  strings.TrimSpace(row.Result.HookContractLockUpdatedAt),
				EntryUpdatedAt: strings.TrimSpace(row.Result.HookContractEntryUpdatedAt),
			}
		} else if slot.binding != nil {
			next.Bindings[slot.key] = *slot.binding
		}
	}
	failures, pending := 0, 0
	for _, row := range rows {
		switch {
		case row.Pending:
			pending++
		case !row.OK:
			failures++
		}
	}

	restoreDepartedEnterpriseHookMachineRoutes(ctx, bindings, next, resolver)
	bindingsErr := saveEnterpriseHookUnixBindings(next)
	writeEnterpriseHookGuardianRepairs(cfg.DataDir, repaired)
	writeEnterpriseHookGuardianNotices(enterpriseHookWorkerLog, cfg.DataDir, notices)
	reportEnterpriseHookGuardianRepairs(ctx, hookSocket, auditRepairs)
	stateErr := writeEnterpriseHookGuardianState(cfg.DataDir, enterpriseHookManifest, manifestSHA256, rows, failures, true)
	if stateErr == nil {
		removed := logEnterpriseHookRemovedTransitions(enterpriseHookWorkerLog, previousState.Results, rows)
		reportEnterpriseHookGuardianRemoved(ctx, hookSocket, removed)
	}
	if stateErr == nil && bindingsErr != nil {
		stateErr = fmt.Errorf("persist protected target identity bindings: %w", bindingsErr)
	}
	if stateErr == nil && cleanupErr != nil {
		stateErr = fmt.Errorf("persist the per-user cleanup ledger: %w", cleanupErr)
	}
	uids := make(map[int]int, len(slots))
	for index, slot := range slots {
		uids[index] = slot.account.UID
	}
	if err := writeEnterpriseHookGuardianOwnedFiles(enterpriseHookWorkerLog, cfg.DataDir, rows, uids, ownedByRow); err != nil && stateErr == nil {
		// Status would compare the files with an earlier pass: retry with
		// the repair backoff.
		stateErr = fmt.Errorf("record the verified hook files: %w", err)
	}
	if err := writeEnterpriseHookCredentialAttestation(manifestSHA256, rows, slots, verified, stateErr == nil); err != nil && stateErr == nil {
		stateErr = fmt.Errorf("publish the guardian credential attestation: %w", err)
	}
	run.Rows = rows
	run.Targets = manifest.Targets
	run.Failures = failures
	run.Pending = pending
	run.Repairs = repairs
	run.RepairedTargets = repairedTargets
	run.StateErr = stateErr
	dropEnterpriseHookAccountHomeWatchDirs(watchDirs, manifest.Targets, jobs)
	run.WatchDirs = sortedEnterpriseHookWatchDirs(watchDirs)
	run.WatchExclusiveFiles = sortedEnterpriseHookWatchDirs(exclusiveFiles)
	run.WatchSharedFiles = sortedEnterpriseHookWatchDirs(sharedFiles)
	run.WatchPathOwners = watchPathOwners
	if repairs > 0 {
		requestEnterpriseHookForeignCleanupNow()
	}
	runEnterpriseHookStandaloneForeignCleanup(ctx, os.Stderr, time.Now(), manifest, enterpriseHookPerUserEnrolled(manifest, machinePolicy), hookSocket)
	return run, nil
}

// reportEnterpriseHookStandaloneInterruptedRepairs accounts the targets the
// workers of an interrupted pass restored a protected element of, exactly as a
// pass that ran to its end does: the repairs record, the audit report to the gateway
// (the report sender detaches from the pass context), the agent config notice the
// worker returned and the restore entry, recorded now because the pass that
// records them may not come soon. It returns the rewritten targets by slot key
// (the watch loop tells the writes of the guardian from a tamper by them) and
// the number of restores, which the caller counts as the pass repairs
// (GAP-0754).
func reportEnterpriseHookStandaloneInterruptedRepairs(dataDir, hookSocket string, slots map[int]enterpriseHookStandaloneSlot,
	rows []enterpriseHookReconcileRow, outcomes map[int]enterpriseHookStandaloneOutcome) (map[string]bool, int) {
	repairedTargets := map[string]bool{}
	var repaired []enterpriseHookGuardianRepair
	var audits []enterpriseHookGuardianAuditReport
	var restored []enterpriseHookGuardianRestore
	var notices []enterpriseHookGuardianNotice
	count := 0
	answered := map[string]bool{}
	restoredAt := time.Now().UTC().Format(time.RFC3339Nano)
	for index, slot := range slots {
		outcome, ok := outcomes[index]
		if !ok || outcome.pending || index >= len(rows) {
			continue
		}
		if outcome.repaired {
			repairedTargets[slot.key] = true
		}
		if len(outcome.restored) == 0 {
			continue
		}
		user, name := rows[index].User, rows[index].Connector
		uid := slot.account.UID
		fmt.Fprintf(enterpriseHookWorkerLog, "[hook-guardian] %s restored: %s\n", enterpriseHookTargetLabel(rows[index]), strings.Join(outcome.restored, ", "))
		repaired = append(repaired, enterpriseHookGuardianRepair{User: user, Connector: name})
		audits = append(audits, enterpriseHookRestoreAudits(user, uid, name, outcome.restored, outcome.restoredChanges)...)
		count += len(outcome.restored)
		restored = append(restored, enterpriseHookGuardianRestore{UID: &uid, User: user, Connector: name, RestoredAt: restoredAt})
		answered[user+"\x00"+strings.ToLower(name)] = true
		if outcome.agentConfig != "" {
			notices = append(notices, enterpriseHookGuardianNotice{User: user, Connector: name, AgentConfig: outcome.agentConfig})
		}
	}
	if len(repaired) == 0 {
		return repairedTargets, 0
	}
	requestEnterpriseHookForeignCleanupNow()
	writeEnterpriseHookGuardianRepairs(dataDir, repaired)
	// The record holds every target notice, and this pass answered only some:
	// replace the notices of the repaired targets and keep the others.
	merged := notices
	for _, notice := range readEnterpriseHookGuardianNotices(dataDir) {
		if !answered[notice.User+"\x00"+strings.ToLower(notice.Connector)] {
			merged = append(merged, notice)
		}
	}
	writeEnterpriseHookGuardianNotices(enterpriseHookWorkerLog, dataDir, merged)
	reportEnterpriseHookGuardianRepairs(context.Background(), hookSocket, audits)
	// A failed record is kept in memory and written by a later pass.
	_ = recordEnterpriseHookGuardianRestores(enterpriseHookWorkerLog, dataDir, rows, restored)
	return repairedTargets, count
}

// enterpriseHookRestoreAudits is the audit report of one restore: one record
// per protected element that went from not matching to matching, each naming
// its element and what happened to it (changes, in the same order), so a
// restored script and a restored entry are two counted and audited repairs on
// every path (GAP-0754).
func enterpriseHookRestoreAudits(user string, uid int, connectorName string, elements, changes []string) []enterpriseHookGuardianAuditReport {
	reports := make([]enterpriseHookGuardianAuditReport, 0, len(elements))
	for i, element := range elements {
		report := enterpriseHookGuardianAuditReport{User: user, UID: uid, Connector: connectorName, Element: element}
		if i < len(changes) {
			report.Change = changes[i]
		}
		reports = append(reports, report)
	}
	return reports
}

// knownEnterpriseHookElements keeps the protected element names the guardian
// knows from what a worker, which runs as the user, reported, each once, with
// the change kind reported for it when that is one the guardian knows: a name
// it made up is no restore.
func knownEnterpriseHookElements(names, changes []string) (known, knownChanges []string) {
	for i, name := range names {
		if !enterprisehooks.KnownHookElement(name) || slices.Contains(known, name) {
			continue
		}
		change := ""
		if i < len(changes) && enterprisehooks.KnownHookChange(changes[i]) {
			change = changes[i]
		}
		known = append(known, name)
		knownChanges = append(knownChanges, change)
	}
	return known, knownChanges
}

// enterpriseHookCredentialKeyID names the per-user credential key a
// reconcile rendered from; a seam for tests, whose minter reads no key.
var enterpriseHookCredentialKeyID = currentEnterpriseHookUserTokenKeyID

// enterpriseHookPriorUserTokens returns a target credentials from the key
// of the held credential rotation that this run does not render from: the
// committed key while a prepare renders the staged one, the staged key while
// a rollback renders the committed one. They are the credentials the target
// held when the rotation previous step reached it, so a rewrite that only
// replaces them is configuration, not repair. Nil without a rotation whose
// recorded keys are both present.
func enterpriseHookPriorUserTokens(dataDir, connectorName, identity string) *enterprisehooks.HookCredentials {
	transaction, err := loadEnterpriseHookCredentialTransaction(dataDir)
	if err != nil || transaction == nil {
		return nil
	}
	if validateEnterpriseHookUserTokenKeyLocation(dataDir) != nil {
		return nil
	}
	committed, err := connector.LoadUserScopedTokenKey(dataDir)
	if err != nil {
		return nil
	}
	next := loadEnterpriseHookRotationNextKey(dataDir, *transaction)
	key := enterpriseHookPriorUserTokenKey(*transaction, committed, next)
	if key == "" {
		return nil
	}
	api, err := connector.UserScopedHookAPIToken(key, connectorName, identity)
	if err != nil {
		return nil
	}
	prior := &enterprisehooks.HookCredentials{APIToken: api}
	if scope, ok := connector.OTLPPathTokenScopeForConnector(connectorName); ok {
		if prior.OTLPPathToken, err = connector.UserScopedOTLPPathToken(key, scope, identity); err != nil {
			return nil
		}
	}
	return prior
}

// loadEnterpriseHookRotationNextKey reads the transaction next key from
// where its phase keeps it, with the committed key location and trust
// checks and the transaction own fingerprint: the staged file while the
// rotation prepares, and while it rolls back the retiring file the lifecycle
// renames the staged one to (the staged file itself until that rename).
// It returns "" when no such key matches the transaction.
func loadEnterpriseHookRotationNextKey(dataDir string, transaction enterprisehooks.CredentialTransaction) string {
	type source struct {
		path func(string) (string, error)
		load func(string) (string, error)
	}
	pending := source{connector.PendingUserScopedTokenKeyPath, connector.LoadPendingUserScopedTokenKey}
	retiring := source{connector.RetiringUserScopedTokenKeyPath, connector.LoadRetiringUserScopedTokenKey}
	sources := []source{pending}
	if transaction.Phase == enterprisehooks.CredentialPhaseRollback {
		sources = []source{retiring, pending}
	}
	for _, src := range sources {
		path, err := src.path(dataDir)
		if err != nil || validateEnterpriseHookTokenPathLocation(dataDir, path, "rotation per-user credential key") != nil {
			continue
		}
		if key, err := src.load(dataDir); err == nil && key != "" &&
			connector.UserScopedTokenKeyFingerprint(key) == transaction.NextKeyID {
			return key
		}
	}
	return ""
}

// enterpriseHookPriorUserTokenKey selects the rotation key a run does not
// render from, or "" when the committed and next keys are not the
// transaction's two keys.
func enterpriseHookPriorUserTokenKey(transaction enterprisehooks.CredentialTransaction, committed, staged string) string {
	if committed == "" || staged == "" ||
		connector.UserScopedTokenKeyFingerprint(committed) != transaction.PreviousKeyID ||
		connector.UserScopedTokenKeyFingerprint(staged) != transaction.NextKeyID {
		return ""
	}
	if transaction.RendersNext(transaction.PreviousKeyID, transaction.NextKeyID) {
		return committed
	}
	return staged
}

// writeEnterpriseHookCredentialAttestation publishes what this reconcile did
// to each enabled target (enterprisehooks.CredentialAttestation), root-only
// next to the ledger. When this run persisted the ledger and the rest of its
// state (bound), the record is bound to the ledger bytes in place; an
// unbound record is never taken as current readiness. It runs under the
// reconcile lock, which a credential rotation also takes to stage or commit
// a key, so neither the key nor the ledger can change between rendering the
// targets and naming them here.
func writeEnterpriseHookCredentialAttestation(
	manifestSHA256 string,
	rows []enterpriseHookReconcileRow,
	slots map[int]enterpriseHookStandaloneSlot,
	verified map[int]bool,
	bound bool,
) error {
	keyID, err := enterpriseHookCredentialKeyID(cfg.DataDir)
	if err != nil {
		return err
	}
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		return err
	}
	attestation := enterprisehooks.CredentialAttestation{
		Version:        enterprisehooks.CredentialAttestationVersion,
		ID:             hex.EncodeToString(id),
		UpdatedAt:      time.Now().UTC().Format(time.RFC3339Nano),
		ManifestSHA256: manifestSHA256,
		KeyID:          keyID,
		Targets:        make([]enterprisehooks.CredentialAttestationTarget, 0, len(rows)),
	}
	// Name the rotation this run acted under, so the rotation takes only a
	// reconcile of its own phase as proof. The record cannot change while
	// this run holds the reconcile lock.
	if transaction, err := loadEnterpriseHookCredentialTransaction(cfg.DataDir); err == nil && transaction != nil {
		attestation.OperationID, attestation.Phase = transaction.OperationID, transaction.Phase
	} else if err != nil {
		fmt.Fprintf(enterpriseHookWorkerLog, "[hook-guardian] warn: ignoring the credential transaction record: %v\n", err)
	}
	ledgerPath := managed.HookGuardianAuthorizationPath(cfg.DataDir)
	if info, err := os.Lstat(ledgerPath); bound && err == nil {
		if ledger, err := readEnterpriseHookBoundedFile(ledgerPath, info, enterprisehooks.CredentialAttestationMaxBytes, "hook guardian authorization"); err == nil {
			sum := sha256.Sum256(ledger)
			attestation.AuthorizationSHA256 = hex.EncodeToString(sum[:])
		}
	}
	for index, row := range rows {
		target := enterprisehooks.CredentialAttestationTarget{
			Connector: row.Connector,
			User:      row.User,
			UserHome:  row.UserHome,
			UID:       -1,
			State:     enterprisehooks.CredentialTargetFailed,
		}
		if row.UID > 0 {
			target.UID = row.UID
		}
		switch {
		case row.Pending:
			target.State = enterprisehooks.CredentialTargetPending
		case row.OK:
			target.State = enterprisehooks.CredentialTargetCurrent
			if slot, dispatched := slots[index]; dispatched && keyID != "" {
				target.UID = slot.account.UID
				target.Credentials = true
				target.Verified = verified[index]
				target.CredentialID = slot.credentialID
			}
		}
		attestation.Targets = append(attestation.Targets, target)
	}
	data, err := json.MarshalIndent(attestation, "", "  ")
	if err != nil {
		return err
	}
	path := filepath.Join(managed.HookGuardianAuthorizationDir(cfg.DataDir), managed.HookGuardianCredentialAttestationFile)
	if err := writeEnterpriseHookProtectedFile(path, append(data, '\n')); err != nil {
		return err
	}
	return os.Chmod(path, 0o600)
}

func enterpriseHookListenAddrs() (string, string) {
	apiAddr := strings.TrimSpace(enterpriseHookAPIAddr)
	if apiAddr == "" {
		apiAddr = fmt.Sprintf("127.0.0.1:%d", cfg.Gateway.APIPort)
	}
	proxyAddr := strings.TrimSpace(enterpriseHookProxyAddr)
	if proxyAddr == "" {
		proxyAddr = fmt.Sprintf("127.0.0.1:%d", cfg.Guardrail.Port)
	}
	return apiAddr, proxyAddr
}

// enterpriseHookInstallTarget routes the single-target install through the
// worker for the standalone profile, with the same hook socket transport and
// per-user credentials the guardian's reconcile renders.
func enterpriseHookInstallTarget(ctx context.Context, opts enterprisehooks.InstallOptions) (enterprisehooks.InstallResult, error) {
	if !enterpriseHooksStandaloneUnixActive() {
		return enterprisehooks.Install(ctx, opts)
	}
	account, err := enterpriseHookStandaloneInstallAccount(opts)
	if err != nil {
		return enterprisehooks.InstallResult{}, err
	}
	opts.UserHome, opts.OwnerUID, opts.OwnerGID = account.Home, account.UID, account.GID
	hookSocket, serviceUID, err := enterpriseHookStandaloneHookTransport()
	if err != nil {
		return enterprisehooks.InstallResult{}, err
	}
	identity := strconv.Itoa(account.UID)
	token, otlpToken, err := enterpriseHookUserTokenMinter(cfg.DataDir, opts.ConnectorName, identity)
	if err != nil {
		return enterprisehooks.InstallResult{}, err
	}
	opts.APIToken, opts.OTLPPathToken = token, otlpToken
	opts.ManagedHookSocket, opts.ManagedServiceUID = hookSocket, serviceUID
	opts.HookCredentialIdentity = identity
	opts.RouteOnly = enterpriseHookRouteOnly(opts.ConnectorName, account.User, identity, opts.APIAddr)
	target := enterpriseHookWorkerTarget{Index: 0, Mode: enterpriseHookWorkerModeInstall, PreviouslyProtected: opts.AllowMissingHookConfigRepair, Options: enterpriseHookWorkerOptionsFrom(opts)}
	outcomes := dispatchEnterpriseHookStandaloneJobs(ctx, map[int]*enterpriseHookWorkerJob{
		account.UID: {Account: account, Request: enterpriseHookWorkerRequest{Operation: enterpriseHookWorkerOpApply, Standalone: true, Targets: []enterpriseHookWorkerTarget{target}}},
	})
	outcome := outcomes[0]
	switch {
	case outcome.ok:
		return *outcome.result, nil
	case outcome.pending:
		return enterprisehooks.InstallResult{}, fmt.Errorf("enterprise hooks: %s is not available right now; retry later", account.Home)
	default:
		return enterprisehooks.InstallResult{}, errors.New(firstNonEmpty(outcome.err, errEnterpriseHookWorkerNoResult.Error()))
	}
}

func enterpriseHookStandaloneInstallAccount(opts enterprisehooks.InstallOptions) (enterpriseHookWorkerAccount, error) {
	home := filepath.Clean(strings.TrimSpace(opts.UserHome))
	uid, gid := opts.OwnerUID, opts.OwnerGID
	var err error
	if uid < 0 {
		if uid, err = enterpriseHookHomeOwner(home); err != nil {
			return enterpriseHookWorkerAccount{}, err
		}
	}
	name := strconv.Itoa(uid)
	account, lookupErr := enterprisehooks.StandaloneResolver().LookupUID(uid)
	if lookupErr == nil {
		name = account.Name
	}
	if gid < 0 {
		if lookupErr != nil {
			return enterpriseHookWorkerAccount{}, fmt.Errorf("enterprise hooks: resolve uid %d: %w", uid, lookupErr)
		}
		gid = account.GID
	}
	if uid <= 0 {
		return enterpriseHookWorkerAccount{}, fmt.Errorf("enterprise hooks: refusing to target uid %d", uid)
	}
	if check := enterpriseHookCheckHome(home, uid); check.State != enterprisehooks.HomeAvailable {
		return enterpriseHookWorkerAccount{}, errors.New("enterprise hooks: " + check.Reason)
	}
	return enterpriseHookWorkerAccount{UID: uid, GID: gid, User: name, Home: home}, nil
}

// writeEnterpriseHookStandaloneGuardianStateOrLog writes the .state file
// inside the root-owned authorization directory, where the standalone
// gateway reads it through its group.
func writeEnterpriseHookStandaloneGuardianStateOrLog(w io.Writer, state string) {
	dir := managed.HookGuardianAuthorizationDir(cfg.DataDir)
	path := guardianstate.PathForPlatform(true, cfg.DataDir, dir)
	err := ensureEnterpriseHookStandaloneAuthDir(dir)
	if err == nil {
		err = guardianstate.WriteState(path, state)
	}
	if err == nil {
		err = os.Chmod(path, 0o640)
	}
	if err == nil {
		err = enterpriseHookAuthorizationOwnershipSetter(path)
	}
	if err != nil {
		fmt.Fprintf(w, "[hook-guardian] warn: could not write %s state file %s: %v\n", state, path, err)
	}
}

// enterpriseHookStandaloneServiceUser is the gateway account that reads
// the guardian's records: DEFENSECLAW_UNIX_SERVICE_ACCOUNT when packaging
// sets it (the same override the runtime trust checks honor), else the
// standalone layout's account.
func enterpriseHookStandaloneServiceUser() string {
	if name := strings.TrimSpace(os.Getenv(managed.UnixServiceAccountEnv)); name != "" {
		return name
	}
	if runtime.GOOS == "darwin" {
		return managed.StandaloneDarwinServiceUser
	}
	return managed.StandaloneLinuxServiceUser
}

// enterpriseHookStandaloneConfigFingerprint hashes the managed config so
// the watcher can exit (0) and let the service manager restart it with a
// changed config. It is empty outside the standalone profile.
func enterpriseHookStandaloneConfigFingerprint() string {
	if !enterpriseHooksStandaloneUnixActive() || strings.TrimSpace(cfg.ConfigFilePath) == "" {
		return ""
	}
	file, err := os.Open(cfg.ConfigFilePath)
	if err != nil {
		return ""
	}
	defer file.Close()
	digest := sha256.New()
	if _, err := io.Copy(digest, io.LimitReader(file, 8<<20)); err != nil {
		return ""
	}
	return hex.EncodeToString(digest.Sum(nil))
}

// enterpriseHookStandaloneConfigValidator is replaceable in tests.
var enterpriseHookStandaloneConfigValidator = func(path string) error {
	_, _, err := loadGatewayConfigV8(path)
	return err
}

// enterpriseHookStandaloneConfigChanged reports a changed config that
// still loads. An invalid edit is logged and ignored so a typo cannot stop
// repair.
func enterpriseHookStandaloneConfigChanged(startup string, w io.Writer) bool {
	if startup == "" || !enterpriseHooksStandaloneUnixActive() {
		return false
	}
	current := enterpriseHookStandaloneConfigFingerprint()
	if current == "" || current == startup {
		return false
	}
	if err := enterpriseHookStandaloneConfigValidator(cfg.ConfigFilePath); err != nil {
		fmt.Fprintf(w, "[hook-guardian] managed config changed but does not load; keeping the running config: %v\n", err)
		return false
	}
	fmt.Fprintf(w, "[hook-guardian] managed config changed; exiting so the service manager restarts the guardian with it\n")
	return true
}

// enterpriseHookStandaloneConfigRefresh is the Windows in-place config
// reload; the Unix guardian exits on a changed config instead
// (enterpriseHookStandaloneConfigChanged).
func enterpriseHookStandaloneConfigRefresh(io.Writer) {}

// enterpriseHookStandaloneHookTransport returns the gateway's unix hook socket
// and service uid from the root-owned runtime descriptor. Per-user hooks and
// in-agent plugins use only that peer-authorized socket: a descriptor that
// cannot be read or names no socket is an error, never a TCP fallback.
// Replaced in tests.
var enterpriseHookStandaloneHookTransport = func() (string, int, error) {
	layout, err := managed.StandaloneLayoutFor(runtime.GOOS)
	if err != nil {
		return "", 0, fmt.Errorf("enterprise hooks: standalone layout: %w", err)
	}
	descriptor, err := managed.LoadRuntimeDescriptor(layout.DescriptorPath)
	if err != nil {
		return "", 0, fmt.Errorf("enterprise hooks: the runtime descriptor that names the hook socket is unavailable: %w", err)
	}
	return standaloneHookTransportFromDescriptor(descriptor)
}

func standaloneHookTransportFromDescriptor(descriptor *managed.RuntimeDescriptor) (string, int, error) {
	if descriptor == nil {
		return "", 0, errors.New("enterprise hooks: the runtime descriptor is unavailable")
	}
	socket := strings.TrimSpace(descriptor.HookSocket)
	if socket == "" || !filepath.IsAbs(socket) {
		return "", 0, errors.New("enterprise hooks: the runtime descriptor names no hook socket; per-user hooks have no TCP fallback")
	}
	if descriptor.ServiceUID < 0 {
		return filepath.Clean(socket), 0, nil
	}
	return filepath.Clean(socket), descriptor.ServiceUID, nil
}

// enterpriseHookStandaloneMachinePolicySet names the connectors the
// lifecycle published through vendor machine policy, from the root-owned
// runtime descriptor. It is nil when the descriptor cannot be read (for
// example mid-upgrade): the published set is then unknown, not empty
// (GAP-1889). Replaced in tests.
var enterpriseHookStandaloneMachinePolicySet = func() map[string]struct{} {
	layout, err := managed.StandaloneLayoutFor(runtime.GOOS)
	if err != nil {
		return nil
	}
	descriptor, err := managed.LoadRuntimeDescriptor(layout.DescriptorPath)
	if err != nil {
		return nil
	}
	out := map[string]struct{}{}
	for _, name := range descriptor.MachinePolicyConnectors {
		out[strings.ToLower(strings.TrimSpace(name))] = struct{}{}
	}
	return out
}

// enterpriseHookStandaloneMachinePolicyCovered reports whether the
// DefenseClaw entries of connector machine policy are in place. Replaced
// in tests.
var enterpriseHookStandaloneMachinePolicyCovered = func(connectorName string) (bool, error) {
	opts, ok := hookcli.StandaloneMachinePolicyOptions(runtime.GOOS)
	if !ok {
		return false, errors.New("no standalone layout for this platform")
	}
	return enterprisepolicy.MachinePolicyPresent(opts, connectorName)
}

// hookGuardianRepairsFile lists the targets the last standalone Unix
// reconcile rewrote because they no longer verified, which the lifecycle's
// repair reports. It is its own file: the state and authorization files keep
// the schema a prior binary reads strictly.
const hookGuardianRepairsFile = "hook_guardian_repairs.json"

type enterpriseHookGuardianRepair struct {
	User      string `json:"user"`
	Connector string `json:"connector"`
}

// writeEnterpriseHookGuardianRepairs records this reconcile's repairs, if
// any, before its state report; a reconcile that repaired nothing keeps the
// last record, which the lifecycle reads only when it is newer than its
// change. It is best effort: only the repair report reads it.
func writeEnterpriseHookGuardianRepairs(dataDir string, repaired []enterpriseHookGuardianRepair) {
	if len(repaired) == 0 {
		return
	}
	data, err := json.Marshal(struct {
		UpdatedAt string                         `json:"updated_at"`
		Repaired  []enterpriseHookGuardianRepair `json:"repaired"`
	}{time.Now().UTC().Format(time.RFC3339Nano), repaired})
	if err != nil || strings.TrimSpace(dataDir) == "" {
		return
	}
	path := filepath.Join(dataDir, hookGuardianRepairsFile)
	if err := writeEnterpriseHookProtectedFile(path, append(data, '\n')); err != nil {
		fmt.Fprintf(enterpriseHookWorkerLog, "[hook-guardian] warn: record repaired targets: %v\n", err)
	}
}

// enterpriseHookWatchSkipsAccountHomes says whether the guardian leaves the
// home folder of an enrolled account itself out of its watch set. On macOS
// fsnotify's kqueue backend opens every entry of a watched folder, and an
// open of a privacy-protected entry of a home (~/.Trash, ~/Movies) can block
// for good: the guardian then stopped reconciling and re-publishing its
// ledger a minute after any restart, so verify failed (GAP-2454). The
// folders below the home stay watched; a change of a file directly in a home
// is taken by the interval pass. Replaceable in tests.
var enterpriseHookWatchSkipsAccountHomes = func() bool { return runtime.GOOS == "darwin" }

// dropEnterpriseHookAccountHomeWatchDirs removes the home folder of every
// enrolled account and dispatched job from watchDirs where
// enterpriseHookWatchSkipsAccountHomes says so.
func dropEnterpriseHookAccountHomeWatchDirs(watchDirs map[string]struct{}, targets []enterprisehooks.ManifestTarget, jobs map[int]*enterpriseHookWorkerJob) {
	if len(watchDirs) == 0 || !enterpriseHookWatchSkipsAccountHomes() {
		return
	}
	drop := func(home string) {
		if home = strings.TrimSpace(home); home != "" {
			delete(watchDirs, filepath.Clean(home))
		}
	}
	for _, target := range targets {
		drop(target.UserHome)
	}
	for _, job := range jobs {
		if job != nil {
			drop(job.Account.Home)
		}
	}
}

// Emergency Stop Layer 4 (continuous process containment) on the standalone
// Unix guardian. The guardian loop selects on Guardian.SweepC and ExpiryC,
// which are nil channels (no timer, no goroutine) while nothing is engaged.

// drainEmergencyStopInboxPlatform is a no-op on Unix, where the signed
// Emergency Stop drop-in inbox is drained by its dedicated systemd path unit
// or launchd WatchPaths job.
func drainEmergencyStopInboxPlatform(context.Context, io.Writer) bool { return false }

// emergencyStopInboxWatchDirPlatform is "" on Unix: the guardian adds no
// inbox watch, the path unit or WatchPaths job drains the inbox.
func emergencyStopInboxWatchDirPlatform() string { return "" }

// newEnterpriseHookEmergencyStopGuard returns the guardian's containment
// controller, or nil outside the standalone Unix profile.
func newEnterpriseHookEmergencyStopGuard(w io.Writer) *contain.Guardian {
	if !enterpriseHooksStandaloneUnixActive() {
		return nil
	}
	layout, err := managed.StandaloneLayoutFor(runtime.GOOS)
	if err != nil || layout.EmergencyStopDir == "" {
		return nil
	}
	return newEmergencyStopGuardian(emergencystop.ManagedLayout(
		layout.EmergencyStopDir,
		layout.EmergencyStopLockPath,
		layout.EmergencyStopLatchPath,
		layout.EmergencyStopContainedPath,
		layout.GuardianAuthDir,
	), managed.ValidateTrustedFilePath, w)
}

// emergencyStopManagedInstallRoots are the DefenseClaw install roots of a
// standalone Unix host; no executable under them is ever signaled.
func emergencyStopManagedInstallRoots() []string {
	layout, err := managed.StandaloneLayoutFor(runtime.GOOS)
	if err != nil {
		return nil
	}
	return []string{layout.InstallRoot, layout.BinDir}
}

// postEmergencyStopEnforcementManaged sends one zero-PII process-layer row to
// the gateway over the root-owned hook socket; the route accepts only a
// kernel-verified peer UID 0 (the guardian or the root Z0 CLI).
func postEmergencyStopEnforcementManaged(ctx context.Context, row contain.EnforcementReport) error {
	socket, serviceUID, err := enterpriseHookStandaloneHookTransport()
	if err != nil {
		return err
	}
	client, err := guardianAuditClientFactory(2*time.Second, socket, serviceUID)
	if err != nil {
		return err
	}
	if transport, ok := client.Transport.(*http.Transport); ok {
		defer transport.CloseIdleConnections()
	}
	body, err := json.Marshal(row)
	if err != nil {
		return fmt.Errorf("%w: %v", contain.ErrRejected, err)
	}
	reportCtx, cancel := guardianAuditReportContext(ctx)
	defer cancel()
	request, err := http.NewRequestWithContext(reportCtx, http.MethodPost,
		"http://defenseclaw-hook"+emergencyStopEnforcementAPIPath, bytes.NewReader(body))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-DefenseClaw-Client", "hook-guardian")
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
	if response.StatusCode == http.StatusOK {
		return nil
	}
	err = fmt.Errorf("gateway answered HTTP %d", response.StatusCode)
	if emergencyStopEnforcementStatusRejected(response.StatusCode) {
		return fmt.Errorf("%w: %v", contain.ErrRejected, err)
	}
	return err
}
