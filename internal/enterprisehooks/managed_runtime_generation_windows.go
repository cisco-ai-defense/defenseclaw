// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package enterprisehooks

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"time"
	"unsafe"

	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
	"github.com/defenseclaw/defenseclaw/internal/managed"
	"github.com/defenseclaw/defenseclaw/internal/winpath"
	"golang.org/x/sys/windows"
)

const (
	windowsManagedRuntimeGenerationSchema                = 1
	windowsManagedRuntimeSelectorFile                    = ".defenseclaw-managed-runtime-selector.state"
	windowsManagedRuntimeSelectorLockFile                = ".defenseclaw-managed-runtime-selector.lock"
	windowsManagedRuntimeSelectorMaxBytes          int64 = 1 << 20
	windowsManagedRuntimeBundleMaxBytes            int64 = 128 << 10
	windowsManagedRuntimeSelectorMaxTargets              = 128
	windowsManagedRuntimeSelectorReadAttempts            = 3
	windowsManagedRuntimeGenerationAttempts              = 128
	windowsManagedRuntimeGenerationGCMaxCandidates       = 256
)

var (
	windowsManagedRuntimeGenerationEntropy         io.Reader = rand.Reader
	windowsManagedRuntimeSelectorPathResolver                = defaultWindowsManagedRuntimeSelectorPath
	windowsManagedRuntimeSelectorWriter                      = writeWindowsManagedFile
	windowsManagedRuntimeSelectorLockTimeout                 = 10 * time.Second
	windowsManagedRuntimeSelectorLockRetry                   = 50 * time.Millisecond
	windowsManagedRuntimeSelectorMutationAuthorize           = requireWindowsEnterpriseAdministrator
	windowsManagedRuntimeSelectorVerifyAuthorize             = requireWindowsEnterpriseAdministrator
	// A guardian repair of a per-user connector gives <data dir> and
	// <data dir>\hooks the owner-private setup DACL for the length of the
	// connector's setup (relaxWindowsStandalonePerUserDirectory), about a
	// third of a second live. A hook resolving meanwhile waits up to this
	// long for the canonical DACL to return (GAP-1502).
	windowsManagedRuntimeSetupRelaxWait = 2 * time.Second
	windowsManagedRuntimeSetupRelaxPoll = 25 * time.Millisecond
	// windowsManagedRuntimeResolveSelectorRead runs after each first selector
	// read of a resolve attempt; a seam for the publication race test.
	windowsManagedRuntimeResolveSelectorRead = func() {}
	// Generation GC deletes under the selector lock, which concurrent
	// selector transactions wait on for windowsManagedRuntimeSelectorLockTimeout.
	// Its DELETE opens therefore retry a sharing violation at most once, after
	// windowsManagedRuntimeGCOpenRetryDelay, and spend no more than
	// windowsManagedRuntimeGCOpenRetryBudget sleeping across the whole pass; a
	// bundle still held is left for the next pass.
	windowsManagedRuntimeGCOpenRetryDelay  = 100 * time.Millisecond
	windowsManagedRuntimeGCOpenRetryBudget = 1 * time.Second
	windowsManagedRuntimeGCOpenSleep       = time.Sleep
)

// windowsManagedRuntimeGCOpenRetry is the GC pass's shared retry budget for
// DELETE opens; see windowsManagedRuntimeGCOpenRetryDelay.
type windowsManagedRuntimeGCOpenRetry struct {
	remaining time.Duration
}

func newWindowsManagedRuntimeGCOpenRetry() *windowsManagedRuntimeGCOpenRetry {
	return &windowsManagedRuntimeGCOpenRetry{remaining: windowsManagedRuntimeGCOpenRetryBudget}
}

func (r *windowsManagedRuntimeGCOpenRetry) open(
	open func() (windows.Handle, error),
) (windows.Handle, error) {
	handle, err := open()
	if err == nil || !managed.IsTransientWindowsError(err) || r.remaining <= 0 {
		return handle, err
	}
	delay := windowsManagedRuntimeGCOpenRetryDelay
	if delay > r.remaining {
		delay = r.remaining
	}
	r.remaining -= delay
	windowsManagedRuntimeGCOpenSleep(delay)
	return open()
}

type windowsManagedRuntimeSelector struct {
	SchemaVersion int                                   `json:"schema_version"`
	Connector     string                                `json:"connector"`
	Targets       []windowsManagedRuntimeSelectorTarget `json:"targets"`
}

type windowsManagedRuntimeSelectorTarget struct {
	Connector          string `json:"connector"`
	SID                string `json:"sid"`
	DataDir            string `json:"data_dir"`
	HookExecutable     string `json:"hook_executable"`
	GatewayAddr        string `json:"gateway_addr"`
	GatewayServiceName string `json:"gateway_service_name"`
	GenerationID       string `json:"generation_id"`
	BundleSHA256       string `json:"bundle_sha256"`
}

type windowsManagedRuntimeBundle struct {
	SchemaVersion              int    `json:"schema_version"`
	GenerationID               string `json:"generation_id"`
	Connector                  string `json:"connector"`
	TargetSID                  string `json:"target_sid"`
	DataDir                    string `json:"data_dir"`
	HookExecutable             string `json:"hook_executable"`
	GatewayAddr                string `json:"gateway_addr"`
	GatewayServiceName         string `json:"gateway_service_name"`
	FailMode                   string `json:"fail_mode"`
	ScopedToken                string `json:"scoped_token"`
	HookContractID             string `json:"hook_contract_id"`
	HookContractLockUpdatedAt  string `json:"hook_contract_lock_updated_at"`
	HookContractEntryUpdatedAt string `json:"hook_contract_entry_updated_at"`
	// CodeASTScriptBodiesDisabled is omitted when false, so a bundle of an
	// earlier release stays canonical and a default one keeps its bytes.
	CodeASTScriptBodiesDisabled bool `json:"code_ast_script_bodies_disabled,omitempty"`
}

func prepareWindowsManagedRuntimeGenerationPlatform(
	desired WindowsManagedRuntimeGenerationDesired,
) (WindowsManagedRuntimeGenerationPublication, error) {
	var result WindowsManagedRuntimeGenerationPublication
	desired, target, err := validateWindowsManagedRuntimeGenerationDesired(desired)
	if err != nil {
		return result, err
	}
	if err := requireWindowsManagedRuntimeEffectiveTarget(target); err != nil {
		return result, err
	}
	if err := validateWindowsManagedRuntimeGenerationRoots(desired.DataDir, target); err != nil {
		return result, err
	}

	selector, _, exists, err := readWindowsManagedRuntimeSelector(desired.Connector, true)
	if err != nil {
		return result, err
	}
	var previous *windowsManagedRuntimeSelectorTarget
	if exists {
		if current, ok := windowsManagedRuntimeSelectorTargetForSID(selector, desired.TargetSID); ok {
			copy := current
			previous = &copy
			if windowsManagedRuntimeSelectorTargetMatchesDesired(current, desired) {
				bundle, data, path, loadErr := loadWindowsManagedRuntimeBundle(current, target)
				if loadErr == nil && windowsManagedRuntimeBundleMatchesDesired(bundle, desired) {
					return WindowsManagedRuntimeGenerationPublication{
						desired:        desired,
						generationID:   current.GenerationID,
						bundleSHA256:   current.BundleSHA256,
						bundlePath:     path,
						bundleBytes:    data,
						previousTarget: previous,
						reused:         true,
					}, nil
				}
			}
		}
	}

	for attempt := 0; attempt < windowsManagedRuntimeGenerationAttempts; attempt++ {
		generationID, err := newWindowsManagedRuntimeGenerationID()
		if err != nil {
			return result, err
		}
		bundle := windowsManagedRuntimeBundleFromDesired(desired, generationID)
		data, err := marshalWindowsManagedRuntimeBundle(bundle)
		if err != nil {
			return result, err
		}
		path, err := windowsManagedRuntimeBundlePath(
			desired.DataDir,
			desired.Connector,
			generationID,
		)
		if err != nil {
			return result, err
		}
		if err := connector.PublishManagedTargetRuntimeFileNoReplace(path, data); err != nil {
			if errors.Is(err, os.ErrExist) {
				continue
			}
			return result, fmt.Errorf(
				"enterprise hooks: publish immutable managed runtime generation: %w",
				err,
			)
		}
		digest := windowsManagedRuntimeSHA256(data)
		entry := windowsManagedRuntimeSelectorTargetFromDesired(
			desired,
			generationID,
			digest,
		)
		loaded, loadedData, loadedPath, err := loadWindowsManagedRuntimeBundle(entry, target)
		if err != nil {
			verifyErr := fmt.Errorf(
				"enterprise hooks: verify immutable managed runtime generation: %w",
				err,
			)
			return result, errors.Join(
				verifyErr,
				deleteWindowsManagedRuntimeBundle(entry, target, data),
			)
		}
		if !bytes.Equal(loadedData, data) || loadedPath != path ||
			!windowsManagedRuntimeBundleMatchesDesired(loaded, desired) {
			return result, errors.Join(
				errors.New("enterprise hooks: immutable managed runtime generation changed during publication"),
				deleteWindowsManagedRuntimeBundle(entry, target, data),
			)
		}
		return WindowsManagedRuntimeGenerationPublication{
			desired:        desired,
			generationID:   generationID,
			bundleSHA256:   digest,
			bundlePath:     path,
			bundleBytes:    append([]byte(nil), data...),
			previousTarget: previous,
		}, nil
	}
	return result, errors.New(
		"enterprise hooks: exhausted immutable managed runtime generation collisions",
	)
}

func commitWindowsManagedRuntimeGenerationPlatform(
	publication WindowsManagedRuntimeGenerationPublication,
) (WindowsManagedRuntimeSelectorCommit, error) {
	var receipt WindowsManagedRuntimeSelectorCommit
	desired, target, err := validateWindowsManagedRuntimeGenerationPublication(publication)
	if err != nil {
		return receipt, err
	}
	if err := windowsManagedRuntimeSelectorMutationAuthorize(); err != nil {
		return receipt, err
	}
	entry := windowsManagedRuntimeSelectorTargetFromDesired(
		desired,
		publication.generationID,
		publication.bundleSHA256,
	)
	if _, data, path, err := loadWindowsManagedRuntimeBundle(entry, target); err != nil {
		return receipt, fmt.Errorf(
			"enterprise hooks: validate managed runtime generation before selection: %w",
			err,
		)
	} else if !bytes.Equal(data, publication.bundleBytes) || path != publication.bundlePath {
		return receipt, errors.New(
			"enterprise hooks: prepared managed runtime generation no longer matches its publication receipt",
		)
	}

	err = withWindowsManagedRuntimeSelectorTransaction(desired.Connector, func() error {
		selector, _, exists, err := readWindowsManagedRuntimeSelector(desired.Connector, true)
		if err != nil {
			return err
		}
		if !exists {
			selector = windowsManagedRuntimeSelector{
				SchemaVersion: windowsManagedRuntimeGenerationSchema,
				Connector:     desired.Connector,
				Targets:       []windowsManagedRuntimeSelectorTarget{},
			}
		}
		current, currentExists := windowsManagedRuntimeSelectorTargetForSID(
			selector,
			desired.TargetSID,
		)
		if !windowsManagedRuntimeOptionalSelectorTargetsEqual(
			current,
			currentExists,
			publication.previousTarget,
		) {
			return ErrWindowsManagedRuntimeGenerationConflict
		}
		previous := publication.previousTarget
		if currentExists && reflect.DeepEqual(current, entry) {
			receipt = WindowsManagedRuntimeSelectorCommit{
				connector:       desired.Connector,
				targetSID:       desired.TargetSID,
				previousTarget:  cloneWindowsManagedRuntimeSelectorTarget(previous),
				publishedTarget: cloneWindowsManagedRuntimeSelectorTarget(&entry),
			}
			return nil
		}
		if !currentExists && len(selector.Targets) >= windowsManagedRuntimeSelectorMaxTargets {
			// The selector is full. Skip only this user, with a clear
			// reason; every already enrolled user keeps working and the
			// Guardian reports this one as failed and retries it.
			managed.EmitResilienceEvent(managed.MarkerSkip, map[string]string{
				"unit": desired.Connector + "@" + strings.ToUpper(desired.TargetSID),
				"reason": fmt.Sprintf(
					"managed runtime selector already enrolls %d users, the maximum",
					windowsManagedRuntimeSelectorMaxTargets,
				),
			})
			return fmt.Errorf(
				"enterprise hooks: %s managed runtime selector is full (%d users); target %s skipped",
				desired.Connector,
				windowsManagedRuntimeSelectorMaxTargets,
				desired.TargetSID,
			)
		}
		selector = setWindowsManagedRuntimeSelectorTarget(selector, &entry)
		if err := publishWindowsManagedRuntimeSelector(selector); err != nil {
			return err
		}
		receipt = WindowsManagedRuntimeSelectorCommit{
			connector:       desired.Connector,
			targetSID:       desired.TargetSID,
			previousTarget:  cloneWindowsManagedRuntimeSelectorTarget(previous),
			publishedTarget: cloneWindowsManagedRuntimeSelectorTarget(&entry),
			changed:         true,
		}
		return nil
	})
	return receipt, err
}

func windowsManagedRuntimeGenerationPublicationTargetCASPlatform(
	publication WindowsManagedRuntimeGenerationPublication,
) WindowsManagedRuntimeSelectorTargetCAS {
	desired, _, err := validateWindowsManagedRuntimeGenerationPublication(publication)
	if err != nil {
		return WindowsManagedRuntimeSelectorTargetCAS{}
	}
	entry := windowsManagedRuntimeSelectorTargetFromDesired(
		desired,
		publication.generationID,
		publication.bundleSHA256,
	)
	return windowsManagedRuntimeSelectorTargetCAS(&entry)
}

func resolveWindowsManagedRuntimeGenerationPlatform(
	opts WindowsManagedRuntimeGenerationResolveOptions,
) (WindowsManagedRuntimeGenerationResolved, error) {
	var result WindowsManagedRuntimeGenerationResolved
	opts, target, err := validateWindowsManagedRuntimeGenerationResolveOptions(opts)
	if err != nil {
		return result, err
	}
	if !opts.MachinePolicyRegistered {
		return result, fmt.Errorf(
			"%w: connector %s SID %s is not enrolled by the primary machine policy",
			ErrWindowsManagedSIDUnregistered,
			opts.Connector,
			opts.TargetSID,
		)
	}
	if err := requireWindowsManagedRuntimeProcessTarget(target); err != nil {
		return result, err
	}
	if err := windowsEnterpriseHookTrustCheck(opts.HookExecutable); err != nil {
		return result, fmt.Errorf(
			"enterprise hooks: managed runtime generation hook trust check failed: %w",
			err,
		)
	}

	for attempt := 0; attempt < windowsManagedRuntimeSelectorReadAttempts; attempt++ {
		selector, first, exists, err := readWindowsManagedRuntimeSelector(opts.Connector, true)
		if err != nil {
			return result, err
		}
		if !exists {
			return result, fmt.Errorf(
				"enterprise hooks: managed runtime generation selector is absent: %w",
				ErrWindowsManagedRuntimeGenerationPending,
			)
		}
		windowsManagedRuntimeResolveSelectorRead()
		entry, ok := windowsManagedRuntimeSelectorTargetForSID(selector, opts.TargetSID)
		if !ok {
			return result, fmt.Errorf(
				"enterprise hooks: registered SID is absent from the managed runtime generation selector: %w",
				ErrWindowsManagedRuntimeGenerationPending,
			)
		}
		if err := validateWindowsManagedRuntimeSelectorTargetAgainstResolve(entry, opts); err != nil {
			return result, err
		}
		if err := settledWindowsManagedRuntimeGenerationRoots(opts.DataDir, target); err != nil {
			return result, err
		}
		bundle, _, _, err := loadWindowsManagedRuntimeBundle(entry, target)
		if err != nil {
			// A reconcile that published a new generation retires the
			// bundle this attempt's selector named. Only a selector that
			// changed since that read makes a missing bundle a retry.
			if errors.Is(err, os.ErrNotExist) && windowsManagedRuntimeSelectorChangedSince(opts.Connector, first) {
				continue
			}
			return result, err
		}
		if err := validateWindowsManagedRuntimeBundleAgainstSelector(bundle, entry); err != nil {
			return result, err
		}
		_, second, secondExists, err := readWindowsManagedRuntimeSelector(opts.Connector, false)
		if err != nil {
			return result, err
		}
		if !secondExists || !bytes.Equal(first, second) {
			continue
		}
		return WindowsManagedRuntimeGenerationResolved{
			Connector:                  bundle.Connector,
			TargetSID:                  bundle.TargetSID,
			DataDir:                    bundle.DataDir,
			HookExecutable:             bundle.HookExecutable,
			GatewayAddr:                bundle.GatewayAddr,
			GatewayServiceName:         bundle.GatewayServiceName,
			FailMode:                   bundle.FailMode,
			GenerationID:               bundle.GenerationID,
			BundleSHA256:               entry.BundleSHA256,
			HookContractID:             bundle.HookContractID,
			HookContractLockUpdatedAt:  bundle.HookContractLockUpdatedAt,
			HookContractEntryUpdatedAt: bundle.HookContractEntryUpdatedAt,
			scopedToken:                bundle.ScopedToken,

			CodeASTScriptBodiesDisabled: bundle.CodeASTScriptBodiesDisabled,
		}, nil
	}
	return result, ErrWindowsManagedRuntimeGenerationConflict
}

func verifyWindowsManagedRuntimeGenerationPlatform(
	desired WindowsManagedRuntimeGenerationDesired,
) error {
	desired, target, err := validateWindowsManagedRuntimeGenerationDesired(desired)
	if err != nil {
		return err
	}
	if err := windowsManagedRuntimeSelectorVerifyAuthorize(); err != nil {
		return err
	}
	if err := windowsEnterpriseHookTrustCheck(desired.HookExecutable); err != nil {
		return fmt.Errorf(
			"enterprise hooks: managed runtime generation hook trust check failed: %w",
			err,
		)
	}
	for attempt := 0; attempt < windowsManagedRuntimeSelectorReadAttempts; attempt++ {
		selector, first, _, err := readWindowsManagedRuntimeSelector(desired.Connector, false)
		if err != nil {
			return err
		}
		entry, ok := windowsManagedRuntimeSelectorTargetForSID(selector, desired.TargetSID)
		if !ok || !windowsManagedRuntimeSelectorTargetMatchesDesired(entry, desired) {
			return errors.New(
				"enterprise hooks: managed runtime generation selector does not match the verified target",
			)
		}
		if err := validateWindowsManagedRuntimeGenerationRoots(desired.DataDir, target); err != nil {
			return err
		}
		bundle, _, _, err := loadWindowsManagedRuntimeBundle(entry, target)
		if err != nil {
			return err
		}
		if !windowsManagedRuntimeBundleMatchesDesired(bundle, desired) {
			return errors.New(
				"enterprise hooks: immutable managed runtime generation does not match the verified connector contract",
			)
		}
		_, second, _, err := readWindowsManagedRuntimeSelector(desired.Connector, false)
		if err != nil {
			return err
		}
		if bytes.Equal(first, second) {
			return nil
		}
	}
	return ErrWindowsManagedRuntimeGenerationConflict
}

func removeWindowsManagedRuntimeGenerationEnrollmentPlatform(
	opts WindowsManagedRuntimeGenerationRemovalOptions,
) (WindowsManagedRuntimeSelectorCommit, error) {
	var receipt WindowsManagedRuntimeSelectorCommit
	opts, _, err := validateWindowsManagedRuntimeGenerationRemovalOptions(opts)
	if err != nil {
		return receipt, err
	}
	if !opts.PrimaryEnrollmentRemoved {
		return receipt, errors.New(
			"enterprise hooks: primary machine-policy enrollment must be removed before runtime selector revocation",
		)
	}
	if err := windowsManagedRuntimeSelectorMutationAuthorize(); err != nil {
		return receipt, err
	}
	err = withWindowsManagedRuntimeSelectorTeardownTransaction(opts.Connector, func() error {
		selector, _, exists, err := readWindowsManagedRuntimeSelector(opts.Connector, true)
		if err != nil {
			return err
		}
		if !exists {
			return nil
		}
		current, ok := windowsManagedRuntimeSelectorTargetForSID(selector, opts.TargetSID)
		if !ok {
			return nil
		}
		if err := validateWindowsManagedRuntimeSelectorTargetAgainstRemoval(current, opts); err != nil {
			return err
		}
		selector = setWindowsManagedRuntimeSelectorTarget(selector, nilForSID(opts.TargetSID))
		if err := publishOrRemoveWindowsManagedRuntimeSelector(selector); err != nil {
			return err
		}
		receipt = WindowsManagedRuntimeSelectorCommit{
			connector:      opts.Connector,
			targetSID:      opts.TargetSID,
			previousTarget: cloneWindowsManagedRuntimeSelectorTarget(&current),
			changed:        true,
		}
		return nil
	})
	return receipt, err
}

func rollbackWindowsManagedRuntimeSelectorCommitPlatform(
	receipt WindowsManagedRuntimeSelectorCommit,
) error {
	if !receipt.changed {
		return nil
	}
	connectorName, err := canonicalWindowsManagedRuntimeConnector(receipt.connector)
	if err != nil || connectorName != receipt.connector {
		return errors.New("enterprise hooks: invalid managed runtime selector rollback receipt")
	}
	if _, err := validateWindowsEnterpriseTargetSID(receipt.targetSID); err != nil {
		return errors.New("enterprise hooks: invalid managed runtime selector rollback SID")
	}
	if err := windowsManagedRuntimeSelectorMutationAuthorize(); err != nil {
		return err
	}
	return withWindowsManagedRuntimeSelectorTransaction(receipt.connector, func() error {
		selector, _, exists, err := readWindowsManagedRuntimeSelector(receipt.connector, true)
		if err != nil {
			return err
		}
		if !exists {
			selector = windowsManagedRuntimeSelector{
				SchemaVersion: windowsManagedRuntimeGenerationSchema,
				Connector:     receipt.connector,
				Targets:       []windowsManagedRuntimeSelectorTarget{},
			}
		}
		current, currentExists := windowsManagedRuntimeSelectorTargetForSID(
			selector,
			receipt.targetSID,
		)
		if !windowsManagedRuntimeOptionalSelectorTargetsEqual(
			current,
			currentExists,
			receipt.publishedTarget,
		) {
			return ErrWindowsManagedRuntimeGenerationConflict
		}
		// A first-time selection has receipt.previousTarget == nil.
		// setWindowsManagedRuntimeSelectorTarget returns the selector
		// unchanged when target == nil, so passing nil would republish
		// the selector that still contains receipt.publishedTarget and
		// silently un-revoke the rollback. Match the sentinel used by
		// restoreWindowsManagedRuntimeSelectorTargetCASPlatform for
		// the absent-preimage case: nilForSID clears the entry so the
		// caller's "revoked" status matches the persisted state.
		restored := receipt.previousTarget
		if restored == nil {
			restored = nilForSID(receipt.targetSID)
		}
		selector = setWindowsManagedRuntimeSelectorTarget(selector, restored)
		return publishOrRemoveWindowsManagedRuntimeSelector(selector)
	})
}

func finalizeWindowsManagedRuntimeSelectorCommitPlatform(
	receipt WindowsManagedRuntimeSelectorCommit,
) error {
	if !receipt.changed || receipt.previousTarget == nil {
		return nil
	}
	connectorName, err := canonicalWindowsManagedRuntimeConnector(receipt.connector)
	if err != nil || connectorName != receipt.connector {
		return errors.New("enterprise hooks: invalid managed runtime selector finalization receipt")
	}
	target, err := validateWindowsEnterpriseTargetSID(receipt.targetSID)
	if err != nil || target.String() != receipt.targetSID {
		return errors.New("enterprise hooks: invalid managed runtime selector finalization SID")
	}
	if err := validateWindowsManagedRuntimeSelectorTarget(*receipt.previousTarget, receipt.connector); err != nil {
		return errors.New("enterprise hooks: invalid managed runtime selector finalization preimage")
	}
	if receipt.publishedTarget != nil &&
		receipt.publishedTarget.GenerationID == receipt.previousTarget.GenerationID {
		return nil
	}
	if err := windowsManagedRuntimeSelectorMutationAuthorize(); err != nil {
		return err
	}
	return withWindowsManagedRuntimeSelectorTransaction(receipt.connector, func() error {
		selector, _, exists, err := readWindowsManagedRuntimeSelector(receipt.connector, true)
		if err != nil {
			return err
		}
		var current windowsManagedRuntimeSelectorTarget
		currentExists := false
		if exists {
			current, currentExists = windowsManagedRuntimeSelectorTargetForSID(
				selector,
				receipt.targetSID,
			)
		}
		if !windowsManagedRuntimeOptionalSelectorTargetsEqual(
			current,
			currentExists,
			receipt.publishedTarget,
		) {
			return ErrWindowsManagedRuntimeGenerationConflict
		}
		return retireWindowsManagedRuntimeSelectorTargetBundle(
			*receipt.previousTarget,
			target,
		)
	})
}

func captureWindowsManagedRuntimeSelectorTargetPlatform(
	opts WindowsManagedRuntimeSelectorSnapshotOptions,
) (WindowsManagedRuntimeSelectorTargetSnapshot, error) {
	var snapshot WindowsManagedRuntimeSelectorTargetSnapshot
	opts, _, err := validateWindowsManagedRuntimeSelectorSnapshotOptions(opts)
	if err != nil {
		return snapshot, err
	}
	if err := windowsManagedRuntimeSelectorMutationAuthorize(); err != nil {
		return snapshot, err
	}
	snapshot = WindowsManagedRuntimeSelectorTargetSnapshot{
		SchemaVersion: windowsManagedRuntimeGenerationSchema,
		Connector:     opts.Connector,
		TargetSID:     opts.TargetSID,
		CAS:           WindowsManagedRuntimeSelectorTargetCAS{},
	}
	err = withWindowsManagedRuntimeSelectorTeardownTransaction(opts.Connector, func() error {
		selector, _, exists, err := readWindowsManagedRuntimeSelector(opts.Connector, true)
		if err != nil {
			return err
		}
		if !exists {
			return nil
		}
		entry, ok := windowsManagedRuntimeSelectorTargetForSID(selector, opts.TargetSID)
		if !ok {
			return nil
		}
		if err := validateWindowsManagedRuntimeSelectorTargetAgainstSnapshot(entry, opts); err != nil {
			return err
		}
		data, err := marshalWindowsManagedRuntimeSelectorTarget(entry)
		if err != nil {
			return err
		}
		snapshot.Existed = true
		snapshot.Target = data
		snapshot.TargetSHA256 = windowsManagedRuntimeSHA256(data)
		snapshot.CAS = windowsManagedRuntimeSelectorTargetCAS(&entry)
		return nil
	})
	return snapshot, err
}

// verifyWindowsManagedRuntimeSelectorTargetAbsentPlatform is the read-only
// pending-enrollment proof. It deliberately does not acquire/create the
// selector mutation lock: the selector itself is published atomically, and a
// later concurrent selection merely makes the next hook/Guardian pass active.
func verifyWindowsManagedRuntimeSelectorTargetAbsentPlatform(
	opts WindowsManagedRuntimeSelectorSnapshotOptions,
) error {
	opts, _, err := validateWindowsManagedRuntimeSelectorSnapshotOptions(opts)
	if err != nil {
		return err
	}
	selector, _, exists, err := readWindowsManagedRuntimeSelector(opts.Connector, true)
	if err != nil {
		return err
	}
	if !exists {
		return nil
	}
	entry, selected := windowsManagedRuntimeSelectorTargetForSID(selector, opts.TargetSID)
	if !selected {
		return nil
	}
	if err := validateWindowsManagedRuntimeSelectorTargetAgainstSnapshot(entry, opts); err != nil {
		return fmt.Errorf(
			"enterprise hooks: deferred target has a mismatched selected runtime: %w",
			err,
		)
	}
	return errors.New(
		"enterprise hooks: deferred target already has a selected runtime without protected Guardian authorization",
	)
}

// windowsMachinePolicyRegisteredSIDs lists, upper-cased, the SIDs
// connectorName's primary machine policy (the Claude Code policy target set,
// the Codex requirements registry, the Cursor policy target set) registers:
// the same check the hook makes before it reads the runtime selector.
// Replaceable in tests.
var windowsMachinePolicyRegisteredSIDs = func(connectorName, hookExecutable string) (map[string]bool, error) {
	var registered []string
	switch connectorName {
	case "claudecode":
		targets, active, err := readWindowsClaudeManagedPolicyTargetsForHook(hookExecutable)
		if err != nil || !active {
			return nil, err
		}
		registered = targets
	case "codex":
		registry, err := connector.ResolveWindowsCodexManagedRuntimeRegistry(hookExecutable)
		if err != nil || !registry.Active {
			return nil, err
		}
		for _, target := range registry.Targets {
			registered = append(registered, target.SID)
		}
	case "cursor":
		targets, active, err := ReadWindowsCursorManagedPolicyTargets()
		if err != nil || !active {
			return nil, err
		}
		for _, target := range targets {
			registered = append(registered, target.SID)
		}
	default:
		return nil, fmt.Errorf("enterprise hooks: %q has no primary machine policy", connectorName)
	}
	out := make(map[string]bool, len(registered))
	for _, sid := range registered {
		out[strings.ToUpper(strings.TrimSpace(sid))] = true
	}
	return out, nil
}

// RetireWindowsUnregisteredRuntimeSelections removes this deployment's Claude
// Code, Codex and Cursor runtime selections for SIDs their primary machine
// policy no longer registers (GAP-0262). Revocation (a disabled connector, a
// removed user, `enterprise hooks uninstall`) narrows only the primary policy,
// so the selection stayed behind, and once the SID was enrolled again its
// deferred pending proof refused it: "already has a selected runtime without
// protected Guardian authorization". Such a selection is inert, since the hook
// refuses an unregistered SID before it reads the selector. The policy is read
// once per connector per pass; only a SID it does not register is re-checked
// under its runtime transaction lock, which a secure install holds from
// selection through registration (GAP-0271: one lock and one policy read per
// selection made every pass cost about 600 policy reads at 200 users). A selection made with another hook
// executable belongs to another deployment and stays for the pending proof to
// refuse, unless that hook executable is gone: then the deployment was
// uninstalled without purge, and a reinstall into another folder could never
// enroll the user over its selection (GAP-0273), so it is retired too. A
// selection recorded with an older launch image or the transition image of
// this install is this deployment's own (GAP-0751). The
// selection's bundle is retired best effort: without the
// selection it is unreachable, and generation GC collects what is left.
// Standalone only; Secure Client keeps its selections as before.
func RetireWindowsUnregisteredRuntimeSelections() error {
	if !windowsEnterpriseStandaloneProcess() {
		return nil
	}
	hookExecutable, err := windowsEnterpriseHookExecutable()
	if err != nil {
		return err
	}
	hookExecutable = filepath.Clean(hookExecutable)
	var errs []error
	for _, name := range []string{"claudecode", "codex", "cursor"} {
		selector, _, exists, err := readWindowsManagedRuntimeSelector(name, true)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s runtime selector: %w", name, err))
			continue
		}
		if !exists {
			continue
		}
		var registered map[string]bool
		read := false
		for _, entry := range selector.Targets {
			if !sameWindowsManagedHookImageExact(entry.HookExecutable, hookExecutable) {
				if windowsRuntimeSelectionHookGone(entry.HookExecutable) {
					if err := retireWindowsOrphanedRuntimeSelection(name, entry); err != nil {
						errs = append(errs, fmt.Errorf("%s runtime selection of %s left by %s: %w", name, entry.SID, entry.HookExecutable, err))
					}
				}
				continue
			}
			if !read {
				if registered, err = windowsMachinePolicyRegisteredSIDs(name, hookExecutable); err != nil {
					errs = append(errs, fmt.Errorf("%s machine policy: %w", name, err))
					break
				}
				read = true
			}
			if registered[strings.ToUpper(entry.SID)] {
				continue
			}
			if err := retireWindowsUnregisteredRuntimeSelection(name, entry.SID, hookExecutable); err != nil {
				errs = append(errs, fmt.Errorf("%s runtime selection of %s: %w", name, entry.SID, err))
			}
		}
	}
	return errors.Join(errs...)
}

// windowsRuntimeSelectionHookGone reports a selection whose hook executable no
// longer exists: nothing can read the selection any more.
func windowsRuntimeSelectionHookGone(hookExecutable string) bool {
	_, err := os.Lstat(hookExecutable)
	return errors.Is(err, os.ErrNotExist)
}

// retireWindowsOrphanedRuntimeSelection removes a selection an uninstalled
// deployment left, re-checked under the user's runtime transaction lock.
func retireWindowsOrphanedRuntimeSelection(connectorName string, entry windowsManagedRuntimeSelectorTarget) error {
	unlock, err := lockWindowsUserRuntimeTransaction(entry.SID)
	if err != nil {
		return err
	}
	defer unlock()
	if !windowsRuntimeSelectionHookGone(entry.HookExecutable) {
		return nil
	}
	commit, err := RemoveWindowsManagedRuntimeGenerationEnrollment(WindowsManagedRuntimeGenerationRemovalOptions{
		Connector:                connectorName,
		TargetSID:                entry.SID,
		HookExecutable:           entry.HookExecutable,
		PrimaryEnrollmentRemoved: true,
	})
	if err != nil {
		return err
	}
	_ = commit.Finalize()
	return nil
}

func retireWindowsUnregisteredRuntimeSelection(connectorName, sid, hookExecutable string) error {
	unlock, err := lockWindowsUserRuntimeTransaction(sid)
	if err != nil {
		return err
	}
	defer unlock()
	registered, err := windowsMachinePolicyRegisteredSIDs(connectorName, hookExecutable)
	if err != nil || registered[strings.ToUpper(sid)] {
		return err
	}
	commit, err := RemoveWindowsManagedRuntimeGenerationEnrollment(WindowsManagedRuntimeGenerationRemovalOptions{
		Connector:                connectorName,
		TargetSID:                sid,
		HookExecutable:           hookExecutable,
		PrimaryEnrollmentRemoved: true,
	})
	if err != nil {
		return err
	}
	_ = commit.Finalize()
	return nil
}

func restoreWindowsManagedRuntimeSelectorTargetCASPlatform(
	opts WindowsManagedRuntimeSelectorRestoreOptions,
) error {
	snapshot, restoredTarget, targetSID, err := validateWindowsManagedRuntimeSelectorSnapshot(
		opts.Snapshot,
	)
	if err != nil {
		return err
	}
	if err := validateWindowsManagedRuntimeSelectorTargetCAS(opts.ExpectedCurrent); err != nil {
		return fmt.Errorf("enterprise hooks: invalid expected managed runtime selector CAS: %w", err)
	}
	if err := windowsManagedRuntimeSelectorMutationAuthorize(); err != nil {
		return err
	}
	return windowsManagedRuntimeSelectorTransactionFor(restoredTarget == nil)(snapshot.Connector, func() error {
		selector, _, exists, err := readWindowsManagedRuntimeSelector(snapshot.Connector, true)
		if err != nil {
			return err
		}
		if !exists {
			selector = windowsManagedRuntimeSelector{
				SchemaVersion: windowsManagedRuntimeGenerationSchema,
				Connector:     snapshot.Connector,
				Targets:       []windowsManagedRuntimeSelectorTarget{},
			}
		}
		current, currentExists := windowsManagedRuntimeSelectorTargetForSID(
			selector,
			snapshot.TargetSID,
		)
		if !reflect.DeepEqual(
			windowsManagedRuntimeSelectorTargetCAS(optionalWindowsManagedRuntimeSelectorTarget(current, currentExists)),
			opts.ExpectedCurrent,
		) {
			return ErrWindowsManagedRuntimeGenerationConflict
		}
		if restoredTarget != nil {
			if _, _, _, err := loadWindowsManagedRuntimeBundle(*restoredTarget, targetSID); err != nil {
				return fmt.Errorf(
					"enterprise hooks: refusing selector restore with invalid preimage bundle: %w",
					err,
				)
			}
			selector = setWindowsManagedRuntimeSelectorTarget(selector, restoredTarget)
		} else {
			selector = setWindowsManagedRuntimeSelectorTarget(
				selector,
				nilForSID(snapshot.TargetSID),
			)
		}
		return publishOrRemoveWindowsManagedRuntimeSelector(selector)
	})
}

func captureWindowsManagedRuntimeSelectorPlatform(
	connectorName string,
) (WindowsManagedRuntimeSelectorSnapshot, error) {
	var snapshot WindowsManagedRuntimeSelectorSnapshot
	name, err := canonicalWindowsManagedRuntimeConnector(connectorName)
	if err != nil || name != connectorName {
		return snapshot, errors.New("enterprise hooks: managed runtime selector snapshot connector is not canonical")
	}
	if err := windowsManagedRuntimeSelectorMutationAuthorize(); err != nil {
		return snapshot, err
	}
	snapshot = WindowsManagedRuntimeSelectorSnapshot{
		SchemaVersion: windowsManagedRuntimeGenerationSchema,
		Connector:     connectorName,
		CAS:           WindowsManagedRuntimeSelectorCAS{},
	}
	err = withWindowsManagedRuntimeSelectorTeardownTransaction(connectorName, func() error {
		_, data, exists, err := readWindowsManagedRuntimeSelector(connectorName, true)
		if err != nil {
			return err
		}
		if !exists {
			return nil
		}
		snapshot.Existed = true
		snapshot.Selector = append([]byte(nil), data...)
		snapshot.SelectorSHA256 = windowsManagedRuntimeSHA256(data)
		snapshot.CAS = WindowsManagedRuntimeSelectorCAS{
			Exists: true,
			SHA256: snapshot.SelectorSHA256,
		}
		return nil
	})
	return snapshot, err
}

func readWindowsManagedRuntimeSelectorCASPlatform(
	connectorName string,
) (WindowsManagedRuntimeSelectorCAS, error) {
	var cas WindowsManagedRuntimeSelectorCAS
	name, err := canonicalWindowsManagedRuntimeConnector(connectorName)
	if err != nil || name != connectorName {
		return cas, errors.New(
			"enterprise hooks: managed runtime selector read connector is not canonical",
		)
	}
	if err := windowsManagedRuntimeSelectorVerifyAuthorize(); err != nil {
		return cas, err
	}
	_, data, exists, err := readWindowsManagedRuntimeSelector(connectorName, true)
	if err != nil {
		return cas, err
	}
	cas.Exists = exists
	if exists {
		cas.SHA256 = windowsManagedRuntimeSHA256(data)
	}
	return cas, nil
}

func restoreWindowsManagedRuntimeSelectorCASPlatform(
	opts WindowsManagedRuntimeSelectorFullRestoreOptions,
) (WindowsManagedRuntimeSelectorCAS, error) {
	var published WindowsManagedRuntimeSelectorCAS
	snapshot, restored, err := validateWindowsManagedRuntimeSelectorSnapshotFull(opts.Snapshot)
	if err != nil {
		return published, err
	}
	if err := validateWindowsManagedRuntimeSelectorCAS(opts.ExpectedCurrent); err != nil {
		return published, fmt.Errorf("enterprise hooks: invalid expected full selector CAS: %w", err)
	}
	if err := windowsManagedRuntimeSelectorMutationAuthorize(); err != nil {
		return published, err
	}
	err = windowsManagedRuntimeSelectorTransactionFor(restored == nil)(snapshot.Connector, func() error {
		_, currentData, currentExists, err := readWindowsManagedRuntimeSelector(
			snapshot.Connector,
			true,
		)
		if err != nil {
			return err
		}
		currentCAS := WindowsManagedRuntimeSelectorCAS{Exists: currentExists}
		if currentExists {
			currentCAS.SHA256 = windowsManagedRuntimeSHA256(currentData)
		}
		if !reflect.DeepEqual(currentCAS, opts.ExpectedCurrent) {
			return ErrWindowsManagedRuntimeGenerationConflict
		}
		if restored == nil {
			path, err := windowsManagedRuntimeSelectorPath(snapshot.Connector)
			if err != nil {
				return err
			}
			if currentExists {
				if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
					return fmt.Errorf("enterprise hooks: remove selector during exact lifecycle restore: %w", err)
				}
			}
			if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
				return errors.New(
					"enterprise hooks: selector survived absent lifecycle restore",
				)
			}
			return nil
		}
		// One user's drifted bundle drops only that user's entry; a missing
		// one is restored exactly (see below).
		kept := make([]windowsManagedRuntimeSelectorTarget, 0, len(restored.Targets))
		for _, entry := range restored.Targets {
			target, err := validateWindowsEnterpriseTargetSID(entry.SID)
			if err != nil {
				return err
			}
			if _, _, _, err := loadWindowsManagedRuntimeBundle(entry, target); err != nil {
				// A snapshot entry whose bundle no longer exists, such as a
				// deleted account's, was already unusable before the
				// transaction: restoring it exactly keeps that account failing
				// closed, while refusing would leave the whole rollback pending
				// with the services stopped.
				if errors.Is(err, os.ErrNotExist) {
					kept = append(kept, entry)
					continue
				}
				// A bundle that exists but fails its checks (antivirus, ACL
				// drift) drops only that user's entry; the others are
				// restored, and the Guardian republishes the dropped user on
				// its next pass.
				managed.EmitResilienceEvent(managed.MarkerSkip, map[string]string{
					"connector": snapshot.Connector,
					"sid":       entry.SID,
					"path":      entry.DataDir,
					"reason":    "selector_restore_entry_dropped: " + err.Error(),
				})
				continue
			}
			kept = append(kept, entry)
		}
		reduced := *restored
		reduced.Targets = kept
		if err := publishWindowsManagedRuntimeSelector(reduced); err != nil {
			return err
		}
		// Recapture what was actually published: a dropped entry makes it
		// differ from the snapshot, and a compensating restore must expect
		// this CAS, not the snapshot's.
		_, publishedData, publishedExists, err := readWindowsManagedRuntimeSelector(
			snapshot.Connector,
			true,
		)
		if err != nil {
			return err
		}
		if !publishedExists {
			return errors.New("enterprise hooks: restored selector is missing after publication")
		}
		published = WindowsManagedRuntimeSelectorCAS{
			Exists: true,
			SHA256: windowsManagedRuntimeSHA256(publishedData),
		}
		return nil
	})
	if err != nil {
		return WindowsManagedRuntimeSelectorCAS{}, err
	}
	return published, nil
}

func discardWindowsManagedRuntimeGenerationPublicationPlatform(
	publication WindowsManagedRuntimeGenerationPublication,
) error {
	if publication.reused {
		return nil
	}
	desired, target, err := validateWindowsManagedRuntimeGenerationPublication(publication)
	if err != nil {
		return err
	}
	if err := windowsManagedRuntimeSelectorMutationAuthorize(); err != nil {
		return err
	}
	return withWindowsManagedRuntimeSelectorTransaction(desired.Connector, func() error {
		selector, _, exists, err := readWindowsManagedRuntimeSelector(desired.Connector, true)
		if err != nil {
			return err
		}
		if exists {
			if selected, ok := windowsManagedRuntimeSelectorTargetForSID(selector, desired.TargetSID); ok &&
				selected.GenerationID == publication.generationID {
				return ErrWindowsManagedRuntimeGenerationConflict
			}
		}
		entry := windowsManagedRuntimeSelectorTargetFromDesired(
			desired,
			publication.generationID,
			publication.bundleSHA256,
		)
		return deleteWindowsManagedRuntimeBundle(entry, target, publication.bundleBytes)
	})
}

func garbageCollectWindowsManagedRuntimeGenerationsPlatform(
	opts WindowsManagedRuntimeGenerationGCOptions,
) (int, error) {
	return collectWindowsManagedRuntimeGenerations(opts, false)
}

// ClassifyWindowsManagedRuntimeGenerations applies to every bundle of the
// target the classification GC applies before it deletes, and changes
// nothing: no bundle is deleted and no folder permission is repaired. A
// folder in the guardian's exact setup shape, which GC would first repair, is
// read as it is (GAP-1818); a folder GC cannot trust is reported as
// ErrWindowsManagedRuntimeGenerationDirectoryUntrusted and left to the retire
// that collects. Setup runs it with the replacement gateway before an upgrade
// or repair opens its transaction, so a bundle the new release refuses stops
// the lifecycle with nothing changed (GAP-0822).
func ClassifyWindowsManagedRuntimeGenerations(opts WindowsManagedRuntimeGenerationGCOptions) error {
	_, err := collectWindowsManagedRuntimeGenerations(opts, true)
	return err
}

// windowsManagedRuntimeGenerationGCMinAge bounds the time between a
// guardian's prepare, which writes a bundle outside the selector lock, and the
// commit that selects it. GC leaves an unselected bundle younger than this:
// deleting it in between failed that guardian publication for the interval
// (GAP-1768). An old unselected bundle is inert and goes on a later GC.
var windowsManagedRuntimeGenerationGCMinAge = 10 * time.Minute

func windowsManagedRuntimeBundleYoung(dataDir, connectorName, generationID string) bool {
	path, err := windowsManagedRuntimeBundlePath(dataDir, connectorName, generationID)
	if err != nil {
		return false
	}
	info, err := os.Lstat(path)
	return err == nil && time.Since(info.ModTime()) < windowsManagedRuntimeGenerationGCMinAge
}

// ErrWindowsManagedRuntimeBundleRefused marks a classification that refused a
// bundle itself (malformed, unsupported, over the candidate limit). Every
// other error of the same loop (an absent selected folder, a selector that
// cannot be read or locked) is not about a bundle, so the pre-transaction
// check must not stop a lifecycle with the damaged-bundle remedy for it
// (GAP-1910).
var ErrWindowsManagedRuntimeBundleRefused = errors.New("enterprise hooks: managed runtime bundle refused")

// windowsManagedRuntimeBundleRefusal keeps the refusal's text and adds the
// sentinel to its chain.
type windowsManagedRuntimeBundleRefusal struct{ err error }

func (r windowsManagedRuntimeBundleRefusal) Error() string { return r.err.Error() }
func (r windowsManagedRuntimeBundleRefusal) Unwrap() []error {
	return []error{ErrWindowsManagedRuntimeBundleRefused, r.err}
}

func collectWindowsManagedRuntimeGenerations(
	opts WindowsManagedRuntimeGenerationGCOptions,
	classifyOnly bool,
) (int, error) {
	removed := 0
	snapshotOpts := WindowsManagedRuntimeSelectorSnapshotOptions{
		Connector:      opts.Connector,
		TargetSID:      opts.TargetSID,
		DataDir:        opts.DataDir,
		HookExecutable: opts.HookExecutable,
	}
	validated, target, err := validateWindowsManagedRuntimeSelectorSnapshotOptions(snapshotOpts)
	if err != nil {
		return 0, err
	}
	if validated.DataDir == "" {
		return 0, errors.New("enterprise hooks: managed runtime generation GC requires an exact data directory")
	}
	if err := windowsManagedRuntimeSelectorMutationAuthorize(); err != nil {
		return 0, err
	}
	if _, err := os.Lstat(validated.DataDir); errors.Is(err, os.ErrNotExist) {
		return 0, nil
	} else if err != nil {
		return 0, err
	}
	// GC is also used to retire a committed lifecycle journal before Guardian
	// has published the first immutable generation. Authenticate the existing
	// target-owned data root independently so that an absent hooks child can be
	// distinguished from an untrusted data root without weakening the strict
	// two-root validator used by publication and verification. A standalone
	// data directory the account created itself holds no managed runtime (it
	// has no hooks child), so it has nothing to retire, as for an absent one:
	// before enrollment, or after an enrolled account moved DefenseClaw's
	// folder, and its selected generation with it, away. The guardian adopts
	// it in the account's session.
	if !classifyOnly {
		// An owner write took the OWNER RIGHTS entry out of a root
		// (rel-1-0-6:GAP-0303): put it back. The checks below accept that
		// exact shape either way; a classification only reads.
		restoreWindowsManagedRuntimeRootsOwnerRights(validated.DataDir, target)
	}
	accountCreated := false
	accountLink := false
	// relaxed is a classification over a root left in the guardian's exact
	// setup shape: it reads, never repairs (GAP-1818).
	relaxed := false
	if err := validateWindowsUserPathElementOrOwnerRewritten(validated.DataDir, target, true); err != nil {
		switch {
		case windowsEnterpriseStandaloneDeferredDataDirAccountCreated(validated.DataDir, target):
			accountCreated = true
		case windowsEnterpriseStandaloneDeferredDataDirAccountLink(filepath.Dir(validated.DataDir), validated.DataDir, target):
			// A link the account made at its DefenseClaw folder is never
			// followed: nothing DefenseClaw wrote is behind it, so there
			// is nothing to retire, as for a folder the account created
			// (GAP-0193). The enrollment moves it aside.
			accountLink = true
		case !classifyOnly && recoverStaleWindowsSetupRelaxedDataDir(validated.DataDir, target):
		case classifyOnly && windowsManagedRuntimeDirSetupRelaxedPlain(validated.DataDir, target):
			relaxed = true
		default:
			return 0, fmt.Errorf("%w: %w", ErrWindowsManagedRuntimeGenerationDirectoryUntrusted, err)
		}
	}
	// The uninstall finalize runs after the selectors stopped naming the target
	// (Retired). A link kept at the selector folder is not read, so no selector
	// names the target there either: the collection goes on without reading or
	// locking anything behind the link, and removes the target's bundles. Every
	// other collection leaves them alone, as the teardown transaction does
	// (GAP-0773).
	collection := withWindowsManagedRuntimeSelectorTeardownTransaction
	selectorKept := false
	if opts.Retired && !classifyOnly {
		selectorPath, err := windowsManagedRuntimeSelectorPath(validated.Connector)
		if err != nil {
			return 0, err
		}
		if selectorKept, err = windowsManagedPolicyLinkKept(filepath.Dir(selectorPath)); err != nil {
			return 0, fmt.Errorf("enterprise hooks: inspect managed runtime selector directory: %w", err)
		}
		if selectorKept {
			collection = func(_ string, fn func() error) error { return fn() }
		}
	}
	err = collection(validated.Connector, func() error {
		var selector windowsManagedRuntimeSelector
		exists := false
		if !selectorKept {
			var err error
			selector, _, exists, err = readWindowsManagedRuntimeSelector(validated.Connector, true)
			if err != nil {
				return err
			}
		}
		selected := false
		selectedGenerationID := ""
		if exists {
			if current, ok := windowsManagedRuntimeSelectorTargetForSID(selector, validated.TargetSID); ok {
				if err := validateWindowsManagedRuntimeSelectorTargetAgainstSnapshot(current, validated); err != nil {
					return err
				}
				selected = true
				selectedGenerationID = current.GenerationID
			}
		}

		// Re-authenticate DataDir while holding the selector transaction before
		// using selector absence to authorize the empty pre-activation case.
		if accountCreated {
			if !windowsEnterpriseStandaloneDeferredDataDirAccountCreated(validated.DataDir, target) {
				return errors.New("enterprise hooks: managed runtime generation directory changed while it was retired")
			}
			return nil
		}
		if accountLink {
			if !windowsEnterpriseStandaloneDeferredDataDirAccountLink(filepath.Dir(validated.DataDir), validated.DataDir, target) {
				return errors.New("enterprise hooks: managed runtime generation directory changed while it was retired")
			}
			return nil
		}
		if err := validateWindowsUserPathElementOrOwnerRewritten(validated.DataDir, target, true); err != nil && (!relaxed || !windowsManagedRuntimeDirSetupRelaxedPlain(validated.DataDir, target)) {
			return fmt.Errorf("%w: %w", ErrWindowsManagedRuntimeGenerationDirectoryUntrusted, err)
		}

		hookDir := filepath.Join(validated.DataDir, "hooks")
		if _, err := os.Lstat(hookDir); errors.Is(err, os.ErrNotExist) {
			if selected {
				return fmt.Errorf(
					"enterprise hooks: selected managed runtime generation directory is absent: %w",
					os.ErrNotExist,
				)
			}
			return nil
		} else if err != nil {
			return err
		}
		if err := validateWindowsManagedRuntimeGenerationCollectionRoots(validated.DataDir, target); err != nil && classifyOnly {
			// The retire after the commit restores a root a stopped
			// guardian left in its setup shape and then classifies its
			// bundles, so a bundle it refuses failed an upgrade that had
			// already committed (GAP-0822). The classification before the
			// transaction reads those folders as they are (LocalSystem
			// holds full control in that shape) and refuses the same
			// bundles; it repairs nothing. Any other shape stays untrusted
			// and is left to that retire (GAP-1818).
			if !windowsManagedRuntimeRootsCanonicalOrSetupRelaxed(validated.DataDir, target) {
				return fmt.Errorf("%w: %w", ErrWindowsManagedRuntimeGenerationDirectoryUntrusted, err)
			}
			relaxed = true
		} else if err != nil {
			// A guardian stopped between relaxing the hooks directory for a
			// connector setup and hardening it again leaves the relaxed
			// owner-private DACL behind. Restore the canonical DACL instead
			// of refusing every lifecycle retire for this user; any other
			// shape stays refused.
			if windowsManagedRuntimeDirSetupRelaxed(hookDir, target) && !windowsSetupRelaxIsStale(hookDir, target) {
				// A running guardian's own setup relax: skip the account
				// rather than harden it under that setup (GAP-1765).
				return fmt.Errorf("%w: %w", ErrWindowsManagedRuntimeGenerationDirectoryUntrusted, err)
			}
			recovered, recoverErr := windowsRecoverSetupRelaxedHookDirectory(validated.DataDir, target)
			if recoverErr != nil || !recovered {
				return errors.Join(err, recoverErr)
			}
			if err := validateWindowsManagedRuntimeGenerationCollectionRoots(validated.DataDir, target); err != nil {
				return err
			}
		}

		entries, err := os.ReadDir(hookDir)
		if err != nil {
			if relaxed {
				// An elevated administrator cannot list the setup shape;
				// the retire after the commit classifies it, as before.
				return fmt.Errorf("%w: %w", ErrWindowsManagedRuntimeGenerationDirectoryUntrusted, err)
			}
			return err
		}
		// Classify every bundle of this target before deleting any. One
		// refused bundle, the selected one included, leaves the folder as it
		// was, whatever order the names sort in. Deletion itself is
		// housekeeping: a classified bundle that cannot be deleted (an admin
		// owner after a backup restore, ACL drift) is logged and left in
		// place for the next pass, and the rest are still collected.
		type collectable struct {
			entry windowsManagedRuntimeSelectorTarget
			data  []byte
			name  string
		}
		var collect []collectable
		candidates := 0
		gcRetry := newWindowsManagedRuntimeGCOpenRetry()
		for _, directoryEntry := range entries {
			connectorName, generationID, ok := parseWindowsManagedRuntimeBundleLeaf(
				directoryEntry.Name(),
			)
			if !ok || connectorName != validated.Connector {
				continue
			}
			candidates++
			if candidates > windowsManagedRuntimeGenerationGCMaxCandidates {
				return windowsManagedRuntimeBundleRefusal{errors.New("enterprise hooks: managed runtime generation GC candidate limit exceeded")}
			}
			if !classifyOnly {
				// An owner write removed the bundle's OWNER RIGHTS entry
				// (rel-1-0-6:GAP-0303): put it back on a bundle that stays
				// (selected or young). The classification below accepts
				// that exact shape either way; a classification only reads.
				restoreWindowsManagedRuntimeBundleOwnerRights(validated, target, generationID)
			}
			// The selected bundle is classified with the rules this GC will
			// apply once a later publication unselects it, so a retire before
			// a transaction refuses what that transaction's retire would
			// refuse after its commit. The hook may still read it, so it is
			// never deleted here.
			entry, data, err := loadUnselectedWindowsManagedRuntimeBundle(
				validated,
				target,
				generationID,
			)
			if err != nil {
				return windowsManagedRuntimeBundleRefusal{err}
			}
			if generationID == selectedGenerationID {
				continue
			}
			if !opts.Retired && windowsManagedRuntimeBundleYoung(validated.DataDir, validated.Connector, generationID) {
				// Prepared outside the selector lock and possibly about to
				// be selected: a later GC collects it (GAP-1768). An
				// uninstall finalize has no later GC (GAP-1986).
				continue
			}
			collect = append(collect, collectable{entry: entry, data: data, name: directoryEntry.Name()})
		}
		if classifyOnly {
			return nil
		}
		for _, bundle := range collect {
			if err := deleteWindowsManagedRuntimeBundleWithOpenRetry(bundle.entry, target, bundle.data, gcRetry.open); err != nil {
				managed.EmitResilienceEvent(managed.MarkerSkip, map[string]string{
					"connector": validated.Connector,
					"sid":       validated.TargetSID,
					"path":      filepath.Join(hookDir, bundle.name),
					"reason":    "runtime_generation_gc_skipped: " + err.Error(),
				})
				continue
			}
			removed++
		}
		return nil
	})
	return removed, err
}

// restoreWindowsManagedRuntimeBundleOwnerRights restores the canonical DACL
// of one generation bundle left in the owner-rewritten shape. A failure is
// reported and left to the trust check, which accepts that shape.
func restoreWindowsManagedRuntimeBundleOwnerRights(
	opts WindowsManagedRuntimeSelectorSnapshotOptions,
	target *windows.SID,
	generationID string,
) {
	path, err := windowsManagedRuntimeBundlePath(opts.DataDir, opts.Connector, generationID)
	if err != nil {
		return
	}
	reportWindowsOwnerRightsRestore(path, func() (bool, error) {
		return windowsManagedRuntimeBundleRestoreOwnerRights(path, target)
	})
}

func loadUnselectedWindowsManagedRuntimeBundle(
	opts WindowsManagedRuntimeSelectorSnapshotOptions,
	target *windows.SID,
	generationID string,
) (windowsManagedRuntimeSelectorTarget, []byte, error) {
	var entry windowsManagedRuntimeSelectorTarget
	path, err := windowsManagedRuntimeBundlePath(opts.DataDir, opts.Connector, generationID)
	if err != nil {
		return entry, nil, err
	}
	data, err := loadWindowsManagedRuntimeBundleAtPath(path, target)
	if err != nil {
		return entry, nil, err
	}
	bundle, err := decodeWindowsManagedRuntimeBundle(data)
	if err != nil {
		return entry, nil, err
	}
	if bundle.GenerationID != generationID || bundle.Connector != opts.Connector ||
		bundle.TargetSID != opts.TargetSID {
		// Connector + TargetSID + GenerationID mismatch is structural
		// (caller asked for the wrong bundle). Stays fatal.
		return entry, nil, fmt.Errorf(
			"enterprise hooks: refusing to collect a managed runtime bundle with a foreign identity: %s: "+
				"it names another connector, account or generation than its file name and this deployment do",
			path,
		)
	}
	if bundle.SchemaVersion != windowsManagedRuntimeGenerationSchema {
		return entry, nil, fmt.Errorf(
			"enterprise hooks: refusing to collect managed runtime bundle %s: unsupported schema version %d",
			path, bundle.SchemaVersion,
		)
	}
	if bundle.FailMode != "closed" && bundle.FailMode != "open" {
		return entry, nil, fmt.Errorf(
			"enterprise hooks: refusing to collect managed runtime bundle %s: invalid fail mode",
			path,
		)
	}
	if bundle.DataDir != opts.DataDir ||
		!sameWindowsEnterprisePath(bundle.DataDir, opts.DataDir) ||
		bundle.HookExecutable != opts.HookExecutable ||
		!sameWindowsEnterprisePath(bundle.HookExecutable, opts.HookExecutable) {
		// GC reads and deletes only the canonical bundle path under this
		// authenticated target's data root. A previous install can have named
		// another data directory or hook binary in that unselected bundle;
		// neither old path is followed or used as deletion authority. The
		// connector, SID and generation must still match this owned file.
		if managed.TrustStrictAncestors() {
			return entry, nil, fmt.Errorf(
				"enterprise hooks: refusing to collect managed runtime "+
					"bundle for %s/%s/%s - bundle DataDir=%q HookExecutable=%q "+
					"does not match current install DataDir=%q HookExecutable=%q",
				opts.Connector, opts.TargetSID, generationID,
				bundle.DataDir, bundle.HookExecutable,
				opts.DataDir, opts.HookExecutable,
			)
		}
		// Validate against the current install's paths in memory, then delete
		// the original file at the authenticated current DataDir. No old path
		// is read or written, and publication makes a new bundle separately.
		fmt.Fprintf(os.Stderr,
			"[enterprise-hooks] reclaiming identity-drifted managed runtime bundle "+
				"for %s/%s/%s: bundle DataDir=%q HookExecutable=%q, current "+
				"install DataDir=%q HookExecutable=%q\n",
			opts.Connector, opts.TargetSID, generationID,
			bundle.DataDir, bundle.HookExecutable,
			opts.DataDir, opts.HookExecutable)
		bundle.DataDir = opts.DataDir
		bundle.HookExecutable = opts.HookExecutable
	}
	desired := WindowsManagedRuntimeGenerationDesired{
		Connector:                  bundle.Connector,
		TargetSID:                  bundle.TargetSID,
		DataDir:                    bundle.DataDir,
		HookExecutable:             bundle.HookExecutable,
		GatewayAddr:                bundle.GatewayAddr,
		GatewayServiceName:         bundle.GatewayServiceName,
		FailMode:                   bundle.FailMode,
		ScopedToken:                bundle.ScopedToken,
		HookContractID:             bundle.HookContractID,
		HookContractLockUpdatedAt:  bundle.HookContractLockUpdatedAt,
		HookContractEntryUpdatedAt: bundle.HookContractEntryUpdatedAt,
	}
	// An unselected bundle is only deleted here, so its identity authorizes
	// the collection; its token and hook-contract fields are content. A
	// bundle an older release wrote can carry a contract this build no longer
	// accepts (1.0.1 wrote Kiro bundles with no contract ID), and refusing it
	// failed every later upgrade, repair and uninstall (GAP-1322).
	if _, err := validateWindowsManagedRuntimeGenerationIdentity(desired); err != nil {
		return entry, nil, fmt.Errorf(
			"enterprise hooks: refusing to collect an invalid managed runtime bundle: %s: %s",
			path,
			strings.TrimPrefix(err.Error(), "enterprise hooks: "),
		)
	}
	entry = windowsManagedRuntimeSelectorTargetFromDesired(
		desired,
		generationID,
		windowsManagedRuntimeSHA256(data),
	)
	if !windowsManagedRuntimeBundleMatchesSelectorIdentity(bundle, entry) {
		return entry, nil, errors.New("enterprise hooks: managed runtime bundle does not match its protected selector")
	}
	return entry, data, nil
}

func validateWindowsManagedRuntimeGenerationDesired(
	desired WindowsManagedRuntimeGenerationDesired,
) (WindowsManagedRuntimeGenerationDesired, *windows.SID, error) {
	if desired.FailMode != "" && desired.FailMode != "open" && desired.FailMode != "closed" {
		return desired, nil, errors.New("enterprise hooks: managed runtime fail mode is invalid")
	}
	desired.FailMode = canonicalHookFailMode(desired.FailMode)
	target, err := validateWindowsManagedRuntimeGenerationIdentity(desired)
	if err != nil {
		return desired, nil, err
	}
	if desired.ScopedToken == "" || desired.ScopedToken != strings.TrimSpace(desired.ScopedToken) ||
		len(desired.ScopedToken) > int(windowsEnterpriseTokenMaxBytes) ||
		strings.ContainsAny(desired.ScopedToken, "\x00\r\n") {
		return desired, nil, errors.New("enterprise hooks: managed runtime scoped token is invalid")
	}
	if !windowsManagedRuntimeValidContract(desired.Connector, desired.HookContractID) {
		return desired, nil, errors.New("enterprise hooks: managed runtime hook contract is invalid")
	}
	lockTime, err := time.Parse(time.RFC3339Nano, desired.HookContractLockUpdatedAt)
	if err != nil {
		return desired, nil, errors.New("enterprise hooks: managed runtime hook contract lock timestamp is invalid")
	}
	entryTime, err := time.Parse(time.RFC3339Nano, desired.HookContractEntryUpdatedAt)
	if err != nil || entryTime.After(lockTime) {
		return desired, nil, errors.New("enterprise hooks: managed runtime hook contract entry timestamp is invalid")
	}
	return desired, target, nil
}

// validateWindowsManagedRuntimeGenerationIdentity checks the fields that
// name a generation's owner and runtime: connector, target SID, data
// directory, hook executable, gateway address and service.
func validateWindowsManagedRuntimeGenerationIdentity(
	desired WindowsManagedRuntimeGenerationDesired,
) (*windows.SID, error) {
	connectorName, err := canonicalWindowsManagedRuntimeConnector(desired.Connector)
	if err != nil || connectorName != desired.Connector {
		return nil, errors.New(
			"enterprise hooks: managed runtime generation connector is not canonical",
		)
	}
	target, err := validateWindowsEnterpriseTargetSID(desired.TargetSID)
	if err != nil || target.String() != desired.TargetSID {
		return nil, errors.New(
			"enterprise hooks: managed runtime generation target SID is not canonical",
		)
	}
	if err := validateWindowsManagedRuntimeGenerationPath(desired.DataDir, ".defenseclaw"); err != nil {
		return nil, fmt.Errorf("enterprise hooks: invalid managed runtime data directory: %w", err)
	}
	if err := validateWindowsManagedRuntimeGenerationPath(desired.HookExecutable, ""); err != nil {
		return nil, fmt.Errorf("enterprise hooks: invalid managed hook executable: %w", err)
	}
	if !strings.EqualFold(filepath.Ext(desired.HookExecutable), ".exe") {
		return nil, errors.New("enterprise hooks: managed hook executable is not an .exe file")
	}
	gatewayAddr, err := connector.NormalizeWindowsManagedGatewayAddr(desired.GatewayAddr)
	if err != nil || gatewayAddr != desired.GatewayAddr {
		return nil, errors.New("enterprise hooks: managed runtime gateway address is not canonical")
	}
	if err := connector.ValidateWindowsManagedGatewayServiceName(desired.GatewayServiceName); err != nil {
		return nil, err
	}
	return target, nil
}

func validateWindowsManagedRuntimeGenerationResolveOptions(
	opts WindowsManagedRuntimeGenerationResolveOptions,
) (WindowsManagedRuntimeGenerationResolveOptions, *windows.SID, error) {
	desired := WindowsManagedRuntimeGenerationDesired{
		Connector:      opts.Connector,
		TargetSID:      opts.TargetSID,
		DataDir:        opts.DataDir,
		HookExecutable: opts.HookExecutable,
	}
	name, err := canonicalWindowsManagedRuntimeConnector(desired.Connector)
	if err != nil || name != desired.Connector {
		return opts, nil, errors.New("enterprise hooks: managed runtime connector is not canonical")
	}
	target, err := validateWindowsEnterpriseTargetSID(desired.TargetSID)
	if err != nil || target.String() != desired.TargetSID {
		return opts, nil, errors.New("enterprise hooks: managed runtime target SID is not canonical")
	}
	if err := validateWindowsManagedRuntimeGenerationPath(desired.DataDir, ".defenseclaw"); err != nil {
		return opts, nil, err
	}
	if err := validateWindowsManagedRuntimeGenerationPath(desired.HookExecutable, ""); err != nil ||
		!strings.EqualFold(filepath.Ext(desired.HookExecutable), ".exe") {
		return opts, nil, errors.New("enterprise hooks: managed runtime hook executable is invalid")
	}
	return opts, target, nil
}

func validateWindowsManagedRuntimeGenerationRemovalOptions(
	opts WindowsManagedRuntimeGenerationRemovalOptions,
) (WindowsManagedRuntimeGenerationRemovalOptions, *windows.SID, error) {
	name, err := canonicalWindowsManagedRuntimeConnector(opts.Connector)
	if err != nil || name != opts.Connector {
		return opts, nil, errors.New("enterprise hooks: managed runtime removal connector is not canonical")
	}
	target, err := validateWindowsEnterpriseTargetSID(opts.TargetSID)
	if err != nil || target.String() != opts.TargetSID {
		return opts, nil, errors.New("enterprise hooks: managed runtime removal SID is not canonical")
	}
	if opts.DataDir != "" {
		if err := validateWindowsManagedRuntimeGenerationPath(opts.DataDir, ".defenseclaw"); err != nil {
			return opts, nil, errors.New("enterprise hooks: managed runtime removal data directory is invalid")
		}
	}
	if err := validateWindowsManagedRuntimeGenerationPath(opts.HookExecutable, ""); err != nil ||
		!strings.EqualFold(filepath.Ext(opts.HookExecutable), ".exe") {
		return opts, nil, errors.New("enterprise hooks: managed runtime removal hook executable is invalid")
	}
	return opts, target, nil
}

func validateWindowsManagedRuntimeSelectorSnapshotOptions(
	opts WindowsManagedRuntimeSelectorSnapshotOptions,
) (WindowsManagedRuntimeSelectorSnapshotOptions, *windows.SID, error) {
	removal := WindowsManagedRuntimeGenerationRemovalOptions{
		Connector:      opts.Connector,
		TargetSID:      opts.TargetSID,
		DataDir:        opts.DataDir,
		HookExecutable: opts.HookExecutable,
	}
	_, target, err := validateWindowsManagedRuntimeGenerationRemovalOptions(removal)
	return opts, target, err
}

func validateWindowsManagedRuntimeSelectorTargetAgainstSnapshot(
	entry windowsManagedRuntimeSelectorTarget,
	opts WindowsManagedRuntimeSelectorSnapshotOptions,
) error {
	removal := WindowsManagedRuntimeGenerationRemovalOptions{
		Connector:      opts.Connector,
		TargetSID:      opts.TargetSID,
		DataDir:        opts.DataDir,
		HookExecutable: opts.HookExecutable,
	}
	return validateWindowsManagedRuntimeSelectorTargetAgainstRemoval(entry, removal)
}

func marshalWindowsManagedRuntimeSelectorTarget(
	entry windowsManagedRuntimeSelectorTarget,
) ([]byte, error) {
	data, err := json.Marshal(entry)
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

func decodeWindowsManagedRuntimeSelectorTarget(
	data []byte,
	connectorName,
	targetSID string,
) (windowsManagedRuntimeSelectorTarget, error) {
	var entry windowsManagedRuntimeSelectorTarget
	if int64(len(data)) > windowsManagedRuntimeSelectorMaxBytes {
		return entry, errors.New("enterprise hooks: selector target snapshot exceeds size limit")
	}
	if err := decodeWindowsManagedRuntimeExactJSON(data, &entry); err != nil {
		return entry, err
	}
	if err := validateWindowsManagedRuntimeSelectorTarget(entry, connectorName); err != nil ||
		entry.SID != targetSID {
		return entry, errors.New("enterprise hooks: selector target snapshot identity is invalid")
	}
	canonical, err := marshalWindowsManagedRuntimeSelectorTarget(entry)
	if err != nil || !bytes.Equal(canonical, data) {
		return entry, errors.New("enterprise hooks: selector target snapshot is noncanonical")
	}
	return entry, nil
}

func windowsManagedRuntimeSelectorTargetCAS(
	entry *windowsManagedRuntimeSelectorTarget,
) WindowsManagedRuntimeSelectorTargetCAS {
	if entry == nil {
		return WindowsManagedRuntimeSelectorTargetCAS{}
	}
	data, err := marshalWindowsManagedRuntimeSelectorTarget(*entry)
	if err != nil {
		return WindowsManagedRuntimeSelectorTargetCAS{}
	}
	return WindowsManagedRuntimeSelectorTargetCAS{
		Exists:       true,
		GenerationID: entry.GenerationID,
		BundleSHA256: entry.BundleSHA256,
		TargetSHA256: windowsManagedRuntimeSHA256(data),
	}
}

func optionalWindowsManagedRuntimeSelectorTarget(
	entry windowsManagedRuntimeSelectorTarget,
	exists bool,
) *windowsManagedRuntimeSelectorTarget {
	if !exists {
		return nil
	}
	return &entry
}

func validateWindowsManagedRuntimeSelectorTargetCAS(
	cas WindowsManagedRuntimeSelectorTargetCAS,
) error {
	if !cas.Exists {
		if cas.GenerationID != "" || cas.BundleSHA256 != "" || cas.TargetSHA256 != "" {
			return errors.New("absent selector target CAS contains an identity")
		}
		return nil
	}
	if !validWindowsManagedRuntimeGenerationID(cas.GenerationID) ||
		!validWindowsManagedRuntimeSHA256(cas.BundleSHA256) ||
		!validWindowsManagedRuntimeSHA256(cas.TargetSHA256) {
		return errors.New("selector target CAS identity is invalid")
	}
	return nil
}

func validateWindowsManagedRuntimeSelectorSnapshot(
	snapshot WindowsManagedRuntimeSelectorTargetSnapshot,
) (WindowsManagedRuntimeSelectorTargetSnapshot, *windowsManagedRuntimeSelectorTarget, *windows.SID, error) {
	if snapshot.SchemaVersion != windowsManagedRuntimeGenerationSchema {
		return snapshot, nil, nil, errors.New("enterprise hooks: selector target snapshot schema is unsupported")
	}
	name, err := canonicalWindowsManagedRuntimeConnector(snapshot.Connector)
	if err != nil || name != snapshot.Connector {
		return snapshot, nil, nil, errors.New("enterprise hooks: selector target snapshot connector is invalid")
	}
	targetSID, err := validateWindowsEnterpriseTargetSID(snapshot.TargetSID)
	if err != nil || targetSID.String() != snapshot.TargetSID {
		return snapshot, nil, nil, errors.New("enterprise hooks: selector target snapshot SID is invalid")
	}
	if err := validateWindowsManagedRuntimeSelectorTargetCAS(snapshot.CAS); err != nil {
		return snapshot, nil, nil, err
	}
	if !snapshot.Existed {
		if len(snapshot.Target) != 0 || snapshot.TargetSHA256 != "" || snapshot.CAS.Exists {
			return snapshot, nil, nil, errors.New("enterprise hooks: absent selector target snapshot contains state")
		}
		return snapshot, nil, targetSID, nil
	}
	entry, err := decodeWindowsManagedRuntimeSelectorTarget(
		snapshot.Target,
		snapshot.Connector,
		snapshot.TargetSID,
	)
	if err != nil {
		return snapshot, nil, nil, err
	}
	digest := windowsManagedRuntimeSHA256(snapshot.Target)
	if snapshot.TargetSHA256 != digest ||
		!reflect.DeepEqual(snapshot.CAS, windowsManagedRuntimeSelectorTargetCAS(&entry)) {
		return snapshot, nil, nil, errors.New("enterprise hooks: selector target snapshot digest does not match its state")
	}
	return snapshot, &entry, targetSID, nil
}

func validateWindowsManagedRuntimeSelectorCAS(cas WindowsManagedRuntimeSelectorCAS) error {
	if !cas.Exists {
		if cas.SHA256 != "" {
			return errors.New("absent full selector CAS contains a digest")
		}
		return nil
	}
	if !validWindowsManagedRuntimeSHA256(cas.SHA256) {
		return errors.New("full selector CAS digest is invalid")
	}
	return nil
}

func validateWindowsManagedRuntimeSelectorSnapshotFull(
	snapshot WindowsManagedRuntimeSelectorSnapshot,
) (WindowsManagedRuntimeSelectorSnapshot, *windowsManagedRuntimeSelector, error) {
	if snapshot.SchemaVersion != windowsManagedRuntimeGenerationSchema {
		return snapshot, nil, errors.New("enterprise hooks: full selector snapshot schema is unsupported")
	}
	name, err := canonicalWindowsManagedRuntimeConnector(snapshot.Connector)
	if err != nil || name != snapshot.Connector {
		return snapshot, nil, errors.New("enterprise hooks: full selector snapshot connector is invalid")
	}
	if err := validateWindowsManagedRuntimeSelectorCAS(snapshot.CAS); err != nil {
		return snapshot, nil, err
	}
	if !snapshot.Existed {
		if len(snapshot.Selector) != 0 || snapshot.SelectorSHA256 != "" || snapshot.CAS.Exists {
			return snapshot, nil, errors.New("enterprise hooks: absent full selector snapshot contains state")
		}
		return snapshot, nil, nil
	}
	selector, err := decodeWindowsManagedRuntimeSelector(snapshot.Selector, snapshot.Connector)
	if err != nil {
		return snapshot, nil, err
	}
	digest := windowsManagedRuntimeSHA256(snapshot.Selector)
	if snapshot.SelectorSHA256 != digest ||
		!reflect.DeepEqual(snapshot.CAS, WindowsManagedRuntimeSelectorCAS{Exists: true, SHA256: digest}) {
		return snapshot, nil, errors.New("enterprise hooks: full selector snapshot digest does not match its state")
	}
	return snapshot, &selector, nil
}

func validateWindowsManagedRuntimeGenerationPublication(
	publication WindowsManagedRuntimeGenerationPublication,
) (WindowsManagedRuntimeGenerationDesired, *windows.SID, error) {
	desired, target, err := validateWindowsManagedRuntimeGenerationDesired(publication.desired)
	if err != nil {
		return desired, nil, err
	}
	if !validWindowsManagedRuntimeGenerationID(publication.generationID) ||
		!validWindowsManagedRuntimeSHA256(publication.bundleSHA256) ||
		windowsManagedRuntimeSHA256(publication.bundleBytes) != publication.bundleSHA256 {
		return desired, nil, errors.New("enterprise hooks: invalid managed runtime generation publication receipt")
	}
	expectedPath, err := windowsManagedRuntimeBundlePath(
		desired.DataDir,
		desired.Connector,
		publication.generationID,
	)
	if err != nil || publication.bundlePath != expectedPath {
		return desired, nil, errors.New("enterprise hooks: managed runtime generation publication path is invalid")
	}
	return desired, target, nil
}

func canonicalWindowsManagedRuntimeConnector(raw string) (string, error) {
	if raw != strings.TrimSpace(raw) || raw != strings.ToLower(raw) {
		return "", errors.New("connector is not canonical")
	}
	switch raw {
	case "claudecode", "codex", "cursor":
		return raw, nil
	}
	// Standalone per-user connectors. Hook-binary connectors publish their
	// selector beside the per-user machine enrollment, their primary
	// registration; plugin connectors never publish one, so teardown can
	// still prove its absence.
	if _, ok := windowsStandalonePerUserConnector(raw); ok {
		return raw, nil
	}
	return "", fmt.Errorf("unsupported managed connector %q", raw)
}

func validateWindowsManagedRuntimeGenerationPath(path, requiredLeaf string) error {
	if path == "" || path != strings.TrimSpace(path) || !filepath.IsAbs(path) ||
		filepath.Clean(path) != path {
		return errors.New("path is not absolute and canonical")
	}
	if requiredLeaf != "" && !strings.EqualFold(filepath.Base(path), requiredLeaf) {
		return fmt.Errorf("path leaf is not %s", requiredLeaf)
	}
	return nil
}

func validWindowsManagedRuntimeText(value string, maximum int) bool {
	return value != "" && value == strings.TrimSpace(value) && len(value) <= maximum &&
		!strings.ContainsAny(value, "\x00\r\n")
}

// windowsManagedRuntimeValidContract accepts a hook contract ID registered
// for the connector on this host, the managed Windows Kiro contracts
// included. Every managed footprint pins one.
func windowsManagedRuntimeValidContract(connectorName, contractID string) bool {
	return validWindowsManagedRuntimeText(contractID, 256) &&
		connector.HookContractRegistered(connectorName, contractID)
}

func requireWindowsManagedRuntimeEffectiveTarget(target *windows.SID) error {
	if target == nil {
		return errors.New("enterprise hooks: managed runtime target SID is unavailable")
	}
	user, err := windows.GetCurrentThreadEffectiveToken().GetTokenUser()
	if err != nil || user == nil || user.User.Sid == nil {
		return fmt.Errorf("enterprise hooks: resolve effective managed runtime SID: %w", err)
	}
	if !user.User.Sid.Equals(target) {
		return fmt.Errorf(
			"enterprise hooks: effective managed runtime SID %s does not match target SID %s",
			user.User.Sid,
			target,
		)
	}
	return nil
}

func requireWindowsManagedRuntimeProcessTarget(target *windows.SID) error {
	if target == nil {
		return errors.New("enterprise hooks: managed runtime target SID is unavailable")
	}
	// GetCurrentThreadEffectiveToken resolves the process token for an ordinary
	// native hook process and the pinned target token for Guardian verification
	// performed inside the authenticated impersonation boundary.
	user, err := windows.GetCurrentThreadEffectiveToken().GetTokenUser()
	if err != nil || user == nil || user.User.Sid == nil {
		return fmt.Errorf("enterprise hooks: resolve managed hook effective SID: %w", err)
	}
	if !user.User.Sid.Equals(target) {
		return fmt.Errorf(
			"enterprise hooks: managed hook effective SID %s does not match enrolled SID %s",
			user.User.Sid,
			target,
		)
	}
	return nil
}

func validateWindowsManagedRuntimeGenerationRoots(dataDir string, target *windows.SID) error {
	hookDir := filepath.Join(dataDir, "hooks")
	for _, path := range []string{dataDir, hookDir} {
		if err := validateWindowsUserPathElement(path, target, true, true, true); err != nil {
			return fmt.Errorf("%w: %w", ErrWindowsManagedRuntimeGenerationDirectoryUntrusted, err)
		}
	}
	return nil
}

// settledWindowsManagedRuntimeGenerationRoots is the hook-side root check.
// The guardian relaxes <data dir> (Hermes) and <data dir>\hooks to the exact
// owner-private setup DACL while it runs a per-user connector's setup or
// teardown, then hardens them again. Every managed hook of that account
// resolving in that window was refused as "not set up correctly" (GAP-1502).
// Only that exact target-owned shape waits, at most
// windowsManagedRuntimeSetupRelaxWait, and the check then runs once more; any
// other DACL, and a relaxed one that does not return, fails as before.
func settledWindowsManagedRuntimeGenerationRoots(dataDir string, target *windows.SID) error {
	err := validateWindowsManagedRuntimeGenerationRoots(dataDir, target)
	if err == nil || !windowsManagedRuntimeRootsSetupRelaxed(dataDir, target) {
		return err
	}
	deadline := time.Now().Add(windowsManagedRuntimeSetupRelaxWait)
	for windowsManagedRuntimeRootsSetupRelaxed(dataDir, target) && time.Now().Before(deadline) {
		time.Sleep(windowsManagedRuntimeSetupRelaxPoll)
	}
	err = validateWindowsManagedRuntimeGenerationRoots(dataDir, target)
	if err != nil && windowsManagedRuntimeRootsSetupRelaxedByLiveGuardian(dataDir, target) {
		// A Hermes repair of the running guardian can hold that shape past
		// the wait (GAP-1528). It is the guardian's own shape on folders the
		// account owns, and the bundle the selector names is still checked
		// against its protected digest, so the other enrolled routes are not
		// refused for it. A relax no running guardian made stays refused
		// until a lifecycle restores it (GAP-1765), as does any other DACL.
		return nil
	}
	return err
}

// windowsManagedRuntimeRootsSetupRelaxedByLiveGuardian reports whether every
// relaxed root (<data dir>, <data dir>\hooks) is in the guardian's exact setup
// shape and was relaxed by the guardian that runs now.
func windowsManagedRuntimeRootsSetupRelaxedByLiveGuardian(dataDir string, target *windows.SID) bool {
	relaxed := false
	for _, path := range []string{dataDir, filepath.Join(dataDir, "hooks")} {
		if windowsManagedRuntimeDirSetupRelaxed(path, target) {
			if !windowsSetupRelaxByLiveGuardian(path, target) {
				return false
			}
			relaxed = true
			continue
		}
		// Every root not in the setup shape must be canonical.
		if validateWindowsUserPathElement(path, target, true, true, true) != nil {
			return false
		}
	}
	return relaxed
}

// recoverStaleWindowsSetupRelaxedDataDir reports whether dataDir validates
// after a guardian setup relax of it ended. The exact target-owned setup
// shape is waited out as the hook side does (GAP-1502); one that stays is a
// guardian stopped before it hardened the folder again, and LocalSystem
// restores the canonical DACL (GAP-1334). Any other DACL stays refused.
func recoverStaleWindowsSetupRelaxedDataDir(dataDir string, target *windows.SID) bool {
	if !windowsManagedRuntimeDirSetupRelaxed(dataDir, target) {
		return false
	}
	// The setup shape is also the DACL a per-user install puts on its
	// folder: that folder is never re-stamped, here or by the generation GC
	// (GAP-1733).
	if windowsPerUserInstallLeftover(dataDir) != "" {
		return false
	}
	deadline := time.Now().Add(windowsManagedRuntimeSetupRelaxWait)
	for windowsManagedRuntimeDirSetupRelaxed(dataDir, target) && time.Now().Before(deadline) {
		time.Sleep(windowsManagedRuntimeSetupRelaxPoll)
	}
	if windowsManagedRuntimeDirSetupRelaxed(dataDir, target) {
		// A running guardian may be in the middle of its own Hermes setup
		// of this folder, which can last past the wait (GAP-1528):
		// hardening it under that setup fails it. Only a relax older than
		// the running guardian is stale (GAP-1765).
		if !windowsSetupRelaxIsStale(dataDir, target) {
			return false
		}
		if _, err := windowsRecoverSetupRelaxedDataDirectory(dataDir, target); err != nil {
			return false
		}
	}
	return validateWindowsUserPathElement(dataDir, target, true, true, true) == nil
}

// windowsSetupRelaxIsStale reports whether the setup relax on path was left
// by a setup that no longer runs: no live setup relax record exists for the
// account (GAP-1985). A seam for tests.
var windowsSetupRelaxIsStale = func(path string, target *windows.SID) bool {
	return !windowsSetupRelaxInProgress(target)
}

// windowsSetupRelaxByLiveGuardian reports, only on positive proof, that the
// setup relax on path belongs to a connector setup that runs now: a live
// setup relax record for the account (GAP-1985). The folder's change time is
// no proof: it moves whenever an entry inside the folder changes. A seam for
// tests.
var windowsSetupRelaxByLiveGuardian = func(path string, target *windows.SID) bool {
	return windowsSetupRelaxInProgress(target)
}

// windowsManagedRuntimeRootsSetupRelaxed reports whether <data dir> or its
// hooks child is a plain directory owned by target whose DACL is exactly the
// guardian's setup shape (managed.WindowsSetupRelaxedDirectorySDDL).
func windowsManagedRuntimeRootsSetupRelaxed(dataDir string, target *windows.SID) bool {
	for _, path := range []string{dataDir, filepath.Join(dataDir, "hooks")} {
		if windowsManagedRuntimeDirSetupRelaxed(path, target) {
			return true
		}
	}
	return false
}

// windowsManagedRuntimeDirSetupRelaxedPlain is windowsManagedRuntimeDirSetupRelaxed
// on a path with no reparse point on it or above it.
func windowsManagedRuntimeDirSetupRelaxedPlain(path string, target *windows.SID) bool {
	return winpath.RejectReparseChain(path) == nil && windowsManagedRuntimeDirSetupRelaxed(path, target)
}

// windowsManagedRuntimeRootsCanonicalOrSetupRelaxed reports whether each of
// <data dir> and <data dir>\hooks is canonical or in the guardian's exact
// target-owned setup shape, at least one of them relaxed (GAP-1818).
func windowsManagedRuntimeRootsCanonicalOrSetupRelaxed(dataDir string, target *windows.SID) bool {
	relaxed := false
	for _, path := range []string{dataDir, filepath.Join(dataDir, "hooks")} {
		if windowsManagedRuntimeDirSetupRelaxedPlain(path, target) {
			relaxed = true
			continue
		}
		if validateWindowsUserPathElement(path, target, true, true, true) != nil {
			return false
		}
	}
	return relaxed
}

func windowsManagedRuntimeDirSetupRelaxed(path string, target *windows.SID) bool {
	if target == nil {
		return false
	}
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return false
	}
	extended, err := winpath.Extended(path)
	if err != nil {
		return false
	}
	sd, err := windows.GetNamedSecurityInfo(extended, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil || !owner.Equals(target) {
		return false
	}
	relaxed, err := managed.IsWindowsSetupRelaxedDirectoryDACL(sd)
	return err == nil && relaxed
}

// windowsManagedRuntimeSelectorChangedSince reports whether the connector's
// protected selector now differs from the bytes first read.
func windowsManagedRuntimeSelectorChangedSince(connectorName string, first []byte) bool {
	_, current, exists, err := readWindowsManagedRuntimeSelector(connectorName, true)
	return err == nil && exists && !bytes.Equal(first, current)
}

func newWindowsManagedRuntimeGenerationID() (string, error) {
	var value [16]byte
	if _, err := io.ReadFull(windowsManagedRuntimeGenerationEntropy, value[:]); err != nil {
		return "", fmt.Errorf("enterprise hooks: generate managed runtime generation ID: %w", err)
	}
	return hex.EncodeToString(value[:]), nil
}

func validWindowsManagedRuntimeGenerationID(value string) bool {
	if len(value) != 32 || value != strings.ToLower(value) {
		return false
	}
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == 16
}

func windowsManagedRuntimeSHA256(data []byte) string {
	digest := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(digest[:])
}

func validWindowsManagedRuntimeSHA256(value string) bool {
	if len(value) != len("sha256:")+sha256.Size*2 ||
		!strings.HasPrefix(value, "sha256:") || value != strings.ToLower(value) {
		return false
	}
	decoded, err := hex.DecodeString(strings.TrimPrefix(value, "sha256:"))
	return err == nil && len(decoded) == sha256.Size
}

func windowsManagedRuntimeBundleLeaf(connectorName, generationID string) (string, error) {
	name, err := canonicalWindowsManagedRuntimeConnector(connectorName)
	if err != nil || name != connectorName || !validWindowsManagedRuntimeGenerationID(generationID) {
		return "", errors.New("enterprise hooks: invalid managed runtime bundle identity")
	}
	return ".managed-runtime-" + name + "-" + generationID + ".json", nil
}

func parseWindowsManagedRuntimeBundleLeaf(leaf string) (string, string, bool) {
	if filepath.Base(leaf) != leaf || !strings.HasPrefix(leaf, ".managed-runtime-") ||
		!strings.HasSuffix(leaf, ".json") {
		return "", "", false
	}
	identity := strings.TrimSuffix(strings.TrimPrefix(leaf, ".managed-runtime-"), ".json")
	for _, connectorName := range []string{"claudecode", "codex", "cursor", "copilot", "antigravity", "devin", "hermes", "kiro", "opencode"} {
		prefix := connectorName + "-"
		if !strings.HasPrefix(identity, prefix) {
			continue
		}
		generationID := strings.TrimPrefix(identity, prefix)
		expected, err := windowsManagedRuntimeBundleLeaf(connectorName, generationID)
		if err == nil && expected == leaf {
			return connectorName, generationID, true
		}
	}
	return "", "", false
}

func windowsManagedRuntimeBundlePath(dataDir, connectorName, generationID string) (string, error) {
	if err := validateWindowsManagedRuntimeGenerationPath(dataDir, ".defenseclaw"); err != nil {
		return "", err
	}
	leaf, err := windowsManagedRuntimeBundleLeaf(connectorName, generationID)
	if err != nil {
		return "", err
	}
	return filepath.Join(dataDir, "hooks", leaf), nil
}

func windowsManagedRuntimeBundleFromDesired(
	desired WindowsManagedRuntimeGenerationDesired,
	generationID string,
) windowsManagedRuntimeBundle {
	return windowsManagedRuntimeBundle{
		SchemaVersion:              windowsManagedRuntimeGenerationSchema,
		GenerationID:               generationID,
		Connector:                  desired.Connector,
		TargetSID:                  desired.TargetSID,
		DataDir:                    desired.DataDir,
		HookExecutable:             desired.HookExecutable,
		GatewayAddr:                desired.GatewayAddr,
		GatewayServiceName:         desired.GatewayServiceName,
		FailMode:                   windowsManagedGenerationFailMode([]string{desired.FailMode}),
		ScopedToken:                desired.ScopedToken,
		HookContractID:             desired.HookContractID,
		HookContractLockUpdatedAt:  desired.HookContractLockUpdatedAt,
		HookContractEntryUpdatedAt: desired.HookContractEntryUpdatedAt,

		CodeASTScriptBodiesDisabled: desired.CodeASTScriptBodiesDisabled,
	}
}

func windowsManagedRuntimeSelectorTargetFromDesired(
	desired WindowsManagedRuntimeGenerationDesired,
	generationID, bundleSHA256 string,
) windowsManagedRuntimeSelectorTarget {
	return windowsManagedRuntimeSelectorTarget{
		Connector:          desired.Connector,
		SID:                desired.TargetSID,
		DataDir:            desired.DataDir,
		HookExecutable:     desired.HookExecutable,
		GatewayAddr:        desired.GatewayAddr,
		GatewayServiceName: desired.GatewayServiceName,
		GenerationID:       generationID,
		BundleSHA256:       bundleSHA256,
	}
}

func marshalWindowsManagedRuntimeBundle(bundle windowsManagedRuntimeBundle) ([]byte, error) {
	data, err := json.Marshal(bundle)
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

func decodeWindowsManagedRuntimeBundle(data []byte) (windowsManagedRuntimeBundle, error) {
	var bundle windowsManagedRuntimeBundle
	if int64(len(data)) > windowsManagedRuntimeBundleMaxBytes {
		return bundle, errors.New("enterprise hooks: managed runtime bundle exceeds size limit")
	}
	if err := decodeWindowsManagedRuntimeExactJSON(data, &bundle); err != nil {
		return bundle, fmt.Errorf("enterprise hooks: decode managed runtime bundle: %w", err)
	}
	canonical, err := marshalWindowsManagedRuntimeBundle(bundle)
	if err != nil || !bytes.Equal(data, canonical) {
		return bundle, errors.New("enterprise hooks: managed runtime bundle JSON is noncanonical")
	}
	return bundle, nil
}

func validateWindowsManagedRuntimeBundleAgainstSelector(
	bundle windowsManagedRuntimeBundle,
	entry windowsManagedRuntimeSelectorTarget,
) error {
	if !windowsManagedRuntimeBundleMatchesSelectorIdentity(bundle, entry) {
		return errors.New("enterprise hooks: managed runtime bundle does not match its protected selector")
	}
	desired := WindowsManagedRuntimeGenerationDesired{
		Connector:                  bundle.Connector,
		TargetSID:                  bundle.TargetSID,
		DataDir:                    bundle.DataDir,
		HookExecutable:             bundle.HookExecutable,
		GatewayAddr:                bundle.GatewayAddr,
		GatewayServiceName:         bundle.GatewayServiceName,
		FailMode:                   bundle.FailMode,
		ScopedToken:                bundle.ScopedToken,
		HookContractID:             bundle.HookContractID,
		HookContractLockUpdatedAt:  bundle.HookContractLockUpdatedAt,
		HookContractEntryUpdatedAt: bundle.HookContractEntryUpdatedAt,
	}
	if _, _, err := validateWindowsManagedRuntimeGenerationDesired(desired); err != nil {
		return errors.New("enterprise hooks: managed runtime bundle contains invalid authenticated fields")
	}
	return nil
}

func windowsManagedRuntimeBundleMatchesSelectorIdentity(
	bundle windowsManagedRuntimeBundle,
	entry windowsManagedRuntimeSelectorTarget,
) bool {
	return bundle.SchemaVersion == windowsManagedRuntimeGenerationSchema &&
		bundle.GenerationID == entry.GenerationID &&
		bundle.Connector == entry.Connector && bundle.TargetSID == entry.SID &&
		sameWindowsEnterprisePath(bundle.DataDir, entry.DataDir) && bundle.DataDir == entry.DataDir &&
		sameWindowsEnterprisePath(bundle.HookExecutable, entry.HookExecutable) && bundle.HookExecutable == entry.HookExecutable &&
		bundle.GatewayAddr == entry.GatewayAddr &&
		bundle.GatewayServiceName == entry.GatewayServiceName &&
		(bundle.FailMode == "closed" || bundle.FailMode == "open")
}

func windowsManagedRuntimeBundleMatchesDesired(
	bundle windowsManagedRuntimeBundle,
	desired WindowsManagedRuntimeGenerationDesired,
) bool {
	return bundle.Connector == desired.Connector &&
		bundle.TargetSID == desired.TargetSID && bundle.DataDir == desired.DataDir &&
		bundle.HookExecutable == desired.HookExecutable &&
		bundle.GatewayAddr == desired.GatewayAddr &&
		bundle.GatewayServiceName == desired.GatewayServiceName &&
		bundle.FailMode == windowsManagedGenerationFailMode([]string{desired.FailMode}) &&
		subtle.ConstantTimeCompare([]byte(bundle.ScopedToken), []byte(desired.ScopedToken)) == 1 &&
		bundle.HookContractID == desired.HookContractID &&
		bundle.CodeASTScriptBodiesDisabled == desired.CodeASTScriptBodiesDisabled &&
		// The lock timestamp is audit metadata for the shared, multi-connector
		// hook_contract_lock.json. A later authenticated update to a different
		// connector advances it without changing this connector's contract.
		// HookContractEntryUpdatedAt is the stable connector-scoped identity.
		bundle.HookContractEntryUpdatedAt == desired.HookContractEntryUpdatedAt
}

func loadWindowsManagedRuntimeBundle(
	entry windowsManagedRuntimeSelectorTarget,
	target *windows.SID,
) (windowsManagedRuntimeBundle, []byte, string, error) {
	bundle, data, path, err := loadWindowsManagedRuntimeBundleBytes(entry, target)
	if err != nil {
		return bundle, nil, path, err
	}
	if err := validateWindowsManagedRuntimeBundleAgainstSelector(bundle, entry); err != nil {
		return bundle, nil, path, err
	}
	return bundle, data, path, nil
}

// loadWindowsManagedRuntimeBundleBytes reads the bundle a selector entry
// names from its owned path and checks the digest the entry pins and the
// canonical encoding. The caller authenticates the fields it relies on.
func loadWindowsManagedRuntimeBundleBytes(
	entry windowsManagedRuntimeSelectorTarget,
	target *windows.SID,
) (windowsManagedRuntimeBundle, []byte, string, error) {
	var bundle windowsManagedRuntimeBundle
	if err := validateWindowsManagedRuntimeSelectorTarget(entry, ""); err != nil {
		return bundle, nil, "", err
	}
	path, err := windowsManagedRuntimeBundlePath(entry.DataDir, entry.Connector, entry.GenerationID)
	if err != nil {
		return bundle, nil, "", err
	}
	data, err := loadWindowsManagedRuntimeBundleAtPath(path, target)
	if err != nil {
		return bundle, nil, path, err
	}
	if windowsManagedRuntimeSHA256(data) != entry.BundleSHA256 {
		return bundle, nil, path, windowsManagedRuntimeBoundaryError(
			errors.New("enterprise hooks: managed runtime bundle digest does not match protected selector"),
		)
	}
	bundle, err = decodeWindowsManagedRuntimeBundle(data)
	if err != nil {
		return bundle, nil, path, err
	}
	return bundle, data, path, nil
}

func loadWindowsManagedRuntimeBundleAtPath(
	path string,
	target *windows.SID,
) ([]byte, error) {
	if target == nil {
		return nil, errors.New("enterprise hooks: managed runtime bundle target SID is unavailable")
	}
	if err := validateWindowsManagedRuntimeBundleElement(path, target); err != nil {
		return nil, windowsManagedRuntimeSelectedBundleReadError(
			fmt.Errorf("enterprise hooks: managed runtime bundle trust check failed: %w", err),
		)
	}
	data, err := connector.ReadManagedHookRuntimeFile(
		path,
		"immutable managed runtime generation",
		windowsManagedRuntimeBundleMaxBytes,
	)
	if err != nil {
		return nil, windowsManagedRuntimeSelectedBundleReadError(
			fmt.Errorf("enterprise hooks: read immutable managed runtime generation: %w", err),
		)
	}
	if err := validateWindowsManagedRuntimeBundleElement(path, target); err != nil {
		return nil, windowsManagedRuntimeSelectedBundleReadError(
			fmt.Errorf("enterprise hooks: managed runtime bundle changed protection during read: %w", err),
		)
	}
	return data, nil
}

// windowsManagedRuntimeSelectedBundleReadError types a selected-bundle read
// failure the target user can cause by deleting or enlarging the bundle as a
// boundary, so a later probe that finds the bundle restored cannot turn it
// into drift. ACL, owner and busy-handle failures are returned unchanged.
func windowsManagedRuntimeSelectedBundleReadError(err error) error {
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, connector.ErrManagedRuntimeFileTooLarge) {
		return windowsManagedRuntimeBoundaryError(err)
	}
	return err
}

func defaultWindowsManagedRuntimeSelectorPath(connectorName string) (string, error) {
	name, err := canonicalWindowsManagedRuntimeConnector(connectorName)
	if err != nil {
		return "", err
	}
	var directory string
	switch name {
	case "claudecode":
		policyPath, err := windowsClaudeManagedPolicyPath()
		if err != nil {
			return "", err
		}
		directory = filepath.Dir(policyPath)
	case "cursor":
		cursorPaths, err := windowsCursorManagedPaths()
		if err != nil {
			return "", err
		}
		directory = cursorPaths.Root
	case "codex":
		requirementsPath, err := windowsCodexMachineRequirementsPath()
		if err != nil {
			return "", err
		}
		directory = filepath.Dir(requirementsPath)
	case "copilot", "antigravity", "devin", "hermes", "kiro", "opencode", "amp":
		directory, err = windowsPerUserManagedRuntimeDir(name)
		if err != nil {
			return "", err
		}
	default:
		return "", fmt.Errorf("enterprise hooks: unsupported managed runtime selector connector %q", name)
	}
	return filepath.Join(directory, windowsManagedRuntimeSelectorFile), nil
}

func windowsManagedRuntimeSelectorPath(connectorName string) (string, error) {
	name, err := canonicalWindowsManagedRuntimeConnector(connectorName)
	if err != nil || name != connectorName {
		return "", errors.New("enterprise hooks: managed runtime selector connector is not canonical")
	}
	path, err := windowsManagedRuntimeSelectorPathResolver(name)
	if err != nil {
		return "", err
	}
	if !filepath.IsAbs(path) || filepath.Clean(path) != path ||
		filepath.Base(path) != windowsManagedRuntimeSelectorFile {
		return "", fmt.Errorf("enterprise hooks: refusing noncanonical managed runtime selector path: %s", path)
	}
	return path, nil
}

func readWindowsManagedRuntimeSelector(
	connectorName string,
	allowMissing bool,
) (windowsManagedRuntimeSelector, []byte, bool, error) {
	var selector windowsManagedRuntimeSelector
	path, err := windowsManagedRuntimeSelectorPath(connectorName)
	if err != nil {
		return selector, nil, false, err
	}
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		if allowMissing {
			return selector, nil, false, nil
		}
		return selector, nil, false, fmt.Errorf(
			"enterprise hooks: managed runtime selector is absent: %w",
			os.ErrNotExist,
		)
	}
	if err != nil {
		return selector, nil, false, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 ||
		info.Size() < 0 || info.Size() > windowsManagedRuntimeSelectorMaxBytes {
		return selector, nil, false, errors.New(
			"enterprise hooks: managed runtime selector is not a bounded regular file",
		)
	}
	if err := validateWindowsManagedRuntimeSelectorForRead(path); err != nil {
		return selector, nil, false, err
	}
	data, err := connector.ReadManagedHookRuntimeFile(
		path,
		"machine-protected managed runtime selector",
		windowsManagedRuntimeSelectorMaxBytes,
	)
	if err != nil {
		return selector, nil, false, err
	}
	if err := validateWindowsManagedRuntimeSelectorForRead(path); err != nil {
		return selector, nil, false, err
	}
	selector, err = decodeWindowsManagedRuntimeSelector(data, connectorName)
	if err != nil {
		return selector, nil, false, err
	}
	return selector, data, true, nil
}

// validateWindowsManagedRuntimeSelectorForRead judges a selector read outside
// the selector transaction (prepare, verify, resolve, compare-and-swap). The
// exact canonical descriptor is preferred; a drifted one (inheritance switched
// back on by icacls /reset, an extra reader, another trusted owner) is
// re-stamped when the caller holds the privileges to do so, and otherwise
// accepted and logged as long as no untrusted principal can write the file.
// The next selector transaction re-stamps it under the lock. Structure and an
// untrusted writer stay fatal. On standalone a selector an untrusted account
// can write or owns is not re-stamped, and the read returns that refusal
// (GAP-0633, g582 review 3 M1).
func validateWindowsManagedRuntimeSelectorForRead(path string) error {
	exactErr := validateWindowsManagedRuntimeMachineFileProtection(path, true)
	if exactErr == nil {
		return nil
	}
	if err := rejectWindowsReparseChain(path); err != nil {
		return err
	}
	repaired, repairErr := repairWindowsManagedRuntimeMachineFile(path, true)
	if repairErr == nil && repaired {
		return nil
	}
	var refused *managed.StandaloneContentDriftError
	if errors.As(repairErr, &refused) {
		return repairErr
	}
	if err := windowsManagedPolicyFileTrustCheck(path); err != nil {
		return errors.Join(exactErr, err)
	}
	managed.EmitResilienceEvent(managed.MarkerAccept, map[string]string{
		"path":   path,
		"reason": "managed runtime selector descriptor is not canonical but grants no untrusted write: " + exactErr.Error(),
	})
	return nil
}

func marshalWindowsManagedRuntimeSelector(
	selector windowsManagedRuntimeSelector,
) ([]byte, error) {
	data, err := json.Marshal(selector)
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

func decodeWindowsManagedRuntimeSelector(
	data []byte,
	expectedConnector string,
) (windowsManagedRuntimeSelector, error) {
	var selector windowsManagedRuntimeSelector
	if int64(len(data)) > windowsManagedRuntimeSelectorMaxBytes {
		return selector, errors.New("enterprise hooks: managed runtime selector exceeds size limit")
	}
	if err := decodeWindowsManagedRuntimeExactJSON(data, &selector); err != nil {
		return selector, fmt.Errorf("enterprise hooks: decode managed runtime selector: %w", err)
	}
	if err := validateWindowsManagedRuntimeSelector(selector, expectedConnector); err != nil {
		return selector, err
	}
	canonical, err := marshalWindowsManagedRuntimeSelector(selector)
	if err != nil || !bytes.Equal(data, canonical) {
		return selector, errors.New("enterprise hooks: managed runtime selector JSON is noncanonical")
	}
	return selector, nil
}

func decodeWindowsManagedRuntimeExactJSON(data []byte, destination any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("trailing JSON value")
		}
		return err
	}
	return nil
}

func validateWindowsManagedRuntimeSelector(
	selector windowsManagedRuntimeSelector,
	expectedConnector string,
) error {
	name, err := canonicalWindowsManagedRuntimeConnector(selector.Connector)
	if err != nil || name != selector.Connector || selector.Connector != expectedConnector {
		return errors.New("enterprise hooks: managed runtime selector connector is invalid")
	}
	if selector.SchemaVersion != windowsManagedRuntimeGenerationSchema {
		return errors.New("enterprise hooks: managed runtime selector schema version is unsupported")
	}
	if selector.Targets == nil || len(selector.Targets) > windowsManagedRuntimeSelectorMaxTargets {
		return errors.New("enterprise hooks: managed runtime selector target set is invalid")
	}
	previous := ""
	for index, target := range selector.Targets {
		if err := validateWindowsManagedRuntimeSelectorTarget(target, selector.Connector); err != nil {
			return fmt.Errorf("enterprise hooks: invalid managed runtime selector target %d: %w", index, err)
		}
		if index > 0 && target.SID <= previous {
			return errors.New("enterprise hooks: managed runtime selector targets are not strictly sorted")
		}
		previous = target.SID
	}
	return nil
}

func validateWindowsManagedRuntimeSelectorTarget(
	entry windowsManagedRuntimeSelectorTarget,
	expectedConnector string,
) error {
	name, err := canonicalWindowsManagedRuntimeConnector(entry.Connector)
	if err != nil || name != entry.Connector ||
		(expectedConnector != "" && entry.Connector != expectedConnector) {
		return errors.New("selector target connector is invalid")
	}
	sid, err := validateWindowsEnterpriseTargetSID(entry.SID)
	if err != nil || sid.String() != entry.SID {
		return errors.New("selector target SID is invalid")
	}
	if err := validateWindowsManagedRuntimeGenerationPath(entry.DataDir, ".defenseclaw"); err != nil {
		return errors.New("selector target data directory is invalid")
	}
	if err := validateWindowsManagedRuntimeGenerationPath(entry.HookExecutable, ""); err != nil ||
		!strings.EqualFold(filepath.Ext(entry.HookExecutable), ".exe") {
		return errors.New("selector target hook executable is invalid")
	}
	if normalized, err := connector.NormalizeWindowsManagedGatewayAddr(entry.GatewayAddr); err != nil ||
		normalized != entry.GatewayAddr {
		return errors.New("selector target gateway address is invalid")
	}
	if err := connector.ValidateWindowsManagedGatewayServiceName(entry.GatewayServiceName); err != nil {
		return err
	}
	if !validWindowsManagedRuntimeGenerationID(entry.GenerationID) ||
		!validWindowsManagedRuntimeSHA256(entry.BundleSHA256) {
		return errors.New("selector target generation binding is invalid")
	}
	return nil
}

func validateWindowsManagedRuntimeSelectorTargetAgainstResolve(
	entry windowsManagedRuntimeSelectorTarget,
	opts WindowsManagedRuntimeGenerationResolveOptions,
) error {
	// The invoking hook may be an older launch image of this install (an
	// agent session that read its command before an upgrade, GAP-0751).
	if entry.Connector != opts.Connector || entry.SID != opts.TargetSID ||
		!sameWindowsManagedHookImageExact(entry.HookExecutable, opts.HookExecutable) {
		return errors.New(
			"enterprise hooks: managed runtime selector does not match authenticated primary machine policy",
		)
	}
	if opts.DataDir != "" && (entry.DataDir != opts.DataDir ||
		!sameWindowsEnterprisePath(entry.DataDir, opts.DataDir)) {
		return errors.New(
			"enterprise hooks: managed runtime selector does not match the authenticated primary data directory",
		)
	}
	return nil
}

func validateWindowsManagedRuntimeSelectorTargetAgainstRemoval(
	entry windowsManagedRuntimeSelectorTarget,
	opts WindowsManagedRuntimeGenerationRemovalOptions,
) error {
	if entry.Connector != opts.Connector || entry.SID != opts.TargetSID {
		// Connector/SID mismatch is structural - the caller asked to
		// remove the wrong entry. Keep fatal.
		return errors.New(
			"enterprise hooks: refusing to remove a managed runtime selector entry owned by another deployment",
		)
	}
	if windowsEnterpriseStandaloneProcess() {
		// The standalone profile keeps main's refusal: the bulldoze reclaim
		// below (#1068) is a Secure Client recovery. A selection another
		// deployment left behind is reported as a mismatched selected
		// runtime, not silently retired. A selection recorded with an older
		// launch image of this install, or its transition image, is this
		// deployment's (GAP-0751).
		if !sameWindowsManagedHookImageExact(entry.HookExecutable, opts.HookExecutable) {
			return errors.New(
				"enterprise hooks: refusing to remove a managed runtime selector entry owned by another deployment",
			)
		}
		if opts.DataDir != "" && (entry.DataDir != opts.DataDir ||
			!sameWindowsEnterprisePath(entry.DataDir, opts.DataDir)) {
			return errors.New(
				"enterprise hooks: refusing to remove a managed runtime selector entry with a different data directory",
			)
		}
		return nil
	}
	strict := managed.TrustStrictAncestors()
	if entry.HookExecutable != opts.HookExecutable ||
		!sameWindowsEnterprisePath(entry.HookExecutable, opts.HookExecutable) {
		if strict {
			// Strict mode preserves refuse-on-drift: a hardened deployment
			// MUST fail removal when the stored selector entry's hook
			// executable path does not match the current install. Silently
			// retiring it masks tampering with the hook-launcher binding.
			return fmt.Errorf(
				"enterprise hooks: refusing to remove managed runtime selector "+
					"for %s/%s - stored HookExecutable %q does not match current %q",
				opts.Connector, opts.TargetSID,
				entry.HookExecutable, opts.HookExecutable,
			)
		}
		// Bulldoze: the entry has a stale HookExecutable path (prior
		// unsigned-certification install at a different scoped InstallRoot
		// left a runtime selector pointing at its now-dead bin/
		// defenseclaw-hook.exe). The connector+SID match confirms the
		// entry is ours by role; allow the removal so the install reconcile
		// can retire the orphan entry and publish a fresh one.
		managed.EmitResilienceEvent(managed.MarkerRecover, map[string]string{
			"connector":               opts.Connector,
			"target_sid":              opts.TargetSID,
			"entry_hook_executable":   entry.HookExecutable,
			"current_hook_executable": opts.HookExecutable,
			"reason":                  "reclaiming stale managed runtime selector entry: hook executable differs from the current install",
		})
	}
	if opts.DataDir != "" && (entry.DataDir != opts.DataDir ||
		!sameWindowsEnterprisePath(entry.DataDir, opts.DataDir)) {
		if strict {
			return fmt.Errorf(
				"enterprise hooks: refusing to remove managed runtime selector "+
					"for %s/%s - stored DataDir %q does not match current %q",
				opts.Connector, opts.TargetSID,
				entry.DataDir, opts.DataDir,
			)
		}
		// Bulldoze: same posture as the HookExecutable mismatch above. A
		// stale DataDir from a prior install's per-user runtime path does
		// not block removal; the install reconcile replaces it with the
		// current scope's DataDir.
		managed.EmitResilienceEvent(managed.MarkerRecover, map[string]string{
			"connector":        opts.Connector,
			"target_sid":       opts.TargetSID,
			"entry_data_dir":   entry.DataDir,
			"current_data_dir": opts.DataDir,
			"reason":           "reclaiming stale managed runtime selector entry: data directory differs from the current install",
		})
	}
	return nil
}

func windowsManagedRuntimeSelectorTargetMatchesDesired(
	entry windowsManagedRuntimeSelectorTarget,
	desired WindowsManagedRuntimeGenerationDesired,
) bool {
	return entry.Connector == desired.Connector && entry.SID == desired.TargetSID &&
		entry.DataDir == desired.DataDir && entry.HookExecutable == desired.HookExecutable &&
		entry.GatewayAddr == desired.GatewayAddr &&
		entry.GatewayServiceName == desired.GatewayServiceName
}

func windowsManagedRuntimeSelectorTargetForSID(
	selector windowsManagedRuntimeSelector,
	sid string,
) (windowsManagedRuntimeSelectorTarget, bool) {
	index := sort.Search(len(selector.Targets), func(index int) bool {
		return selector.Targets[index].SID >= sid
	})
	if index >= len(selector.Targets) || selector.Targets[index].SID != sid {
		return windowsManagedRuntimeSelectorTarget{}, false
	}
	return selector.Targets[index], true
}

func setWindowsManagedRuntimeSelectorTarget(
	selector windowsManagedRuntimeSelector,
	target *windowsManagedRuntimeSelectorTarget,
) windowsManagedRuntimeSelector {
	if target == nil {
		return selector
	}
	result := selector
	result.Targets = make([]windowsManagedRuntimeSelectorTarget, 0, len(selector.Targets)+1)
	removed := target.GenerationID == ""
	for _, current := range selector.Targets {
		if current.SID != target.SID {
			result.Targets = append(result.Targets, current)
		}
	}
	if !removed {
		result.Targets = append(result.Targets, *target)
	}
	sort.Slice(result.Targets, func(left, right int) bool {
		return result.Targets[left].SID < result.Targets[right].SID
	})
	return result
}

func nilForSID(sid string) *windowsManagedRuntimeSelectorTarget {
	return &windowsManagedRuntimeSelectorTarget{SID: sid}
}

func windowsManagedRuntimeOptionalSelectorTargetsEqual(
	current windowsManagedRuntimeSelectorTarget,
	currentExists bool,
	expected *windowsManagedRuntimeSelectorTarget,
) bool {
	if expected == nil {
		return !currentExists
	}
	return currentExists && reflect.DeepEqual(current, *expected)
}

func cloneWindowsManagedRuntimeSelectorTarget(
	target *windowsManagedRuntimeSelectorTarget,
) *windowsManagedRuntimeSelectorTarget {
	if target == nil {
		return nil
	}
	copy := *target
	return &copy
}

func publishWindowsManagedRuntimeSelector(selector windowsManagedRuntimeSelector) error {
	if err := validateWindowsManagedRuntimeSelector(selector, selector.Connector); err != nil {
		return err
	}
	data, err := marshalWindowsManagedRuntimeSelector(selector)
	if err != nil {
		return err
	}
	if int64(len(data)) > windowsManagedRuntimeSelectorMaxBytes {
		return errors.New("enterprise hooks: managed runtime selector exceeds size limit")
	}
	path, err := windowsManagedRuntimeSelectorPath(selector.Connector)
	if err != nil {
		return err
	}
	if err := windowsManagedRuntimeSelectorWriter(path, data, true); err != nil {
		return fmt.Errorf("enterprise hooks: publish managed runtime selector: %w", err)
	}
	if err := setWindowsManagedPolicyProtection(path, false, true); err != nil {
		return fmt.Errorf("enterprise hooks: harden managed runtime selector: %w", err)
	}
	if err := validateWindowsManagedRuntimeMachineFileProtection(path, true); err != nil {
		return err
	}
	_, persisted, exists, err := readWindowsManagedRuntimeSelector(selector.Connector, false)
	if err != nil || !exists {
		return fmt.Errorf("enterprise hooks: verify managed runtime selector publication: %w", err)
	}
	if !bytes.Equal(persisted, data) {
		return errors.New("enterprise hooks: persisted managed runtime selector bytes differ from publication")
	}
	return nil
}

func publishOrRemoveWindowsManagedRuntimeSelector(
	selector windowsManagedRuntimeSelector,
) error {
	if len(selector.Targets) != 0 {
		return publishWindowsManagedRuntimeSelector(selector)
	}
	path, err := windowsManagedRuntimeSelectorPath(selector.Connector)
	if err != nil {
		return err
	}
	if _, _, exists, err := readWindowsManagedRuntimeSelector(selector.Connector, true); err != nil {
		return err
	} else if !exists {
		return nil
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("enterprise hooks: remove empty managed runtime selector: %w", err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		return errors.New("enterprise hooks: empty managed runtime selector survived removal")
	}
	return nil
}

// withWindowsManagedRuntimeSelectorTeardownTransaction is the selector
// transaction of a removal, a snapshot and a collection (GAP-0758). It creates
// no machine-policy folder: an absent folder holds no selector, so fn runs
// without a lock and finds none; a link kept at the folder (a stale vendor
// path a user later made a junction) is not followed, and fn is skipped, which
// is what a missing selector gives each caller. A real folder takes the usual
// transaction, and so does Secure Client.
func withWindowsManagedRuntimeSelectorTeardownTransaction(
	connectorName string,
	fn func() error,
) error {
	path, err := windowsManagedRuntimeSelectorPath(connectorName)
	if err != nil {
		return err
	}
	state, err := windowsManagedPolicyTeardownState(filepath.Dir(path))
	if err != nil {
		return fmt.Errorf("enterprise hooks: inspect managed runtime selector directory: %w", err)
	}
	switch state {
	case windowsManagedPolicyDirKept:
		return nil
	case windowsManagedPolicyDirAbsent:
		return fn()
	}
	return withWindowsManagedRuntimeSelectorTransaction(connectorName, fn)
}

// windowsManagedRuntimeSelectorTransactionFor picks the transaction that
// restores a selector snapshot: one that held no selector puts nothing back,
// so it must not create or take over the folder, or refuse a link at it (a
// capture over a kept link read as empty); one that held a selector writes it
// and keeps the refusing, creating transaction (GAP-0758).
func windowsManagedRuntimeSelectorTransactionFor(snapshotAbsent bool) func(string, func() error) error {
	if snapshotAbsent {
		return withWindowsManagedRuntimeSelectorTeardownTransaction
	}
	return withWindowsManagedRuntimeSelectorTransaction
}

func withWindowsManagedRuntimeSelectorTransaction(
	connectorName string,
	fn func() error,
) error {
	path, err := windowsManagedRuntimeSelectorPath(connectorName)
	if err != nil {
		return err
	}
	directory := filepath.Dir(path)
	if err := ensureWindowsManagedPolicyDirectory(directory); err != nil {
		return fmt.Errorf("enterprise hooks: prepare managed runtime selector directory: %w", err)
	}
	if err := rejectWindowsReparseChain(directory); err != nil {
		return err
	}
	if err := windowsManagedPolicyDirTrustCheck(directory); err != nil {
		return fmt.Errorf("enterprise hooks: managed runtime selector directory is untrusted: %w", err)
	}
	lockPath := filepath.Join(directory, windowsManagedRuntimeSelectorLockFile)
	if info, statErr := os.Lstat(lockPath); statErr == nil {
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return errors.New("enterprise hooks: managed runtime selector lock is not a regular file")
		}
		if _, err := repairWindowsManagedLockFile(lockPath, false, func(path string) error {
			return validateWindowsManagedRuntimeMachineFileProtection(path, false)
		}); err != nil {
			return fmt.Errorf("enterprise hooks: managed runtime selector lock is untrusted: %w", err)
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return statErr
	}

	deadline := time.Now().Add(windowsManagedRuntimeSelectorLockTimeout)
	for {
		lock, lockErr := openWindowsClaudeManagedPolicyLockFile(lockPath)
		if lockErr == nil {
			defer windows.CloseHandle(lock)
			if err := setWindowsManagedPolicyProtection(lockPath, false, false); err != nil {
				return fmt.Errorf("enterprise hooks: harden managed runtime selector lock: %w", err)
			}
			if err := validateWindowsManagedRuntimeMachineFileProtection(lockPath, false); err != nil {
				return fmt.Errorf("enterprise hooks: verify managed runtime selector lock: %w", err)
			}
			// Repair a drifted selector under the lock before anything reads
			// it. One ACE added by a tool, an owner reset by a restore, or
			// inheritance switched back on otherwise breaks every enrolled
			// user of this connector until someone fixes it by hand.
			if info, statErr := os.Lstat(path); statErr == nil && info.Mode().IsRegular() &&
				info.Mode()&os.ModeSymlink == 0 {
				if _, err := repairWindowsManagedRuntimeMachineFile(path, true); err != nil {
					return fmt.Errorf("enterprise hooks: managed runtime selector is untrusted: %w", err)
				}
			}
			return fn()
		}
		if !errors.Is(lockErr, windows.ERROR_SHARING_VIOLATION) &&
			!errors.Is(lockErr, windows.ERROR_LOCK_VIOLATION) {
			return fmt.Errorf("enterprise hooks: acquire managed runtime selector lock: %w", lockErr)
		}
		if !time.Now().Before(deadline) {
			return errors.New("enterprise hooks: timed out waiting for managed runtime selector lock")
		}
		delay := windowsManagedRuntimeSelectorLockRetry
		if remaining := time.Until(deadline); remaining < delay {
			delay = remaining
		}
		if delay > 0 {
			time.Sleep(delay)
		}
	}
}

// repairWindowsManagedRuntimeMachineFile re-stamps the canonical protection
// on a selector whose owner or DACL drifted, under the owner, structure and
// standalone rules of repairWindowsManagedMachineFile. It reports whether a
// repair was made. Only elevated callers reach it.
func repairWindowsManagedRuntimeMachineFile(path string, userReadable bool) (bool, error) {
	return repairWindowsManagedMachineFile(path, userReadable, func(path string) error {
		return validateWindowsManagedRuntimeMachineFileProtection(path, userReadable)
	})
}

// repairWindowsManagedMachineFile re-stamps the canonical machine-policy
// protection on one administrator-owned DefenseClaw file (a runtime selector,
// a Claude Code, Codex or Cursor state record, the Cursor rollback receipt)
// when validate rejects it. Structure stays fatal: a reparse point anywhere on
// the path or a hard-linked file is never adopted. The owner must be SYSTEM,
// Administrators, TrustedInstaller or an administrator principal the trust
// walk already accepts as drift (the built-in Administrator, Domain or
// Enterprise Admins, a local Administrators member, which an elevated takeown
// or manual edit leaves behind); a standard-user owner is never adopted. It
// reports whether a repair was made. Only elevated callers reach it.
//
// On standalone a file an untrusted account can write or owns is never
// re-stamped in place, by any caller (GAP-0633, g582 review 3 M1): that
// account may have changed it or may still hold a handle to it, so a re-stamp
// would make every reader trust bytes it chose. The refusal
// (windowsManagedPolicySelfHealRefusal) is returned with the drift and
// nothing is written. Transaction locks carry no content and go through
// repairWindowsManagedLockFile instead.
func repairWindowsManagedMachineFile(
	path string,
	userReadable bool,
	validate func(string) error,
) (bool, error) {
	return restampWindowsManagedMachineFile(path, userReadable, false, validate)
}

// repairWindowsManagedLockFile is repairWindowsManagedMachineFile for a
// transaction lock file. A lock carries no content anything reads, and a
// replacement planted by another account is owned by it and refused by the
// owner check, so a lock keeps the in-place repair in every profile.
func repairWindowsManagedLockFile(
	path string,
	userReadable bool,
	validate func(string) error,
) (bool, error) {
	return restampWindowsManagedMachineFile(path, userReadable, true, validate)
}

func restampWindowsManagedMachineFile(
	path string,
	userReadable bool,
	lock bool,
	validate func(string) error,
) (bool, error) {
	drift := validate(path)
	if drift == nil {
		return false, nil
	}
	if err := rejectWindowsReparseChain(path); err != nil {
		return false, err
	}
	if !lock {
		// The refusal also runs the trust walk every reader of the file runs
		// (fail closed on a descriptor it cannot read), as the self-heal
		// does, so no file a reader refuses is re-stamped (g582 review 4 F1).
		if refused := windowsManagedPolicySelfHealRefusal(
			path, managed.ObjectInstallFile, windowsManagedPolicyFileTrustCheck,
		); refused != nil {
			return false, errors.Join(drift, refused)
		}
	}
	// Type, link count and owner are judged on the same no-follow handle
	// that carries the re-stamp, so nothing is resolved by path in between.
	err := RunWithWindowsOwnerRestorePrivilege(func() error {
		return setWindowsManagedPolicyProtectionNoFollow(path, false, userReadable, func(owner *windows.SID) error {
			if !windowsEnterpriseAdminIdentity(owner) && !managed.WindowsAdminEquivalentPrincipal(owner) {
				return fmt.Errorf("managed machine file owner %s is not trusted", owner)
			}
			return nil
		})
	})
	if err != nil {
		return false, errors.Join(drift, fmt.Errorf("repair refused: %w", err))
	}
	if err := validate(path); err != nil {
		return false, errors.Join(drift, fmt.Errorf("still untrusted after repair: %w", err))
	}
	managed.EmitResilienceEvent(managed.MarkerRepair, map[string]string{
		"path":   path,
		"reason": "managed machine file protection drifted: " + drift.Error(),
	})
	return true, nil
}

func validateWindowsManagedRuntimeMachineFileProtection(
	path string,
	userReadable bool,
) error {
	if err := rejectWindowsReparseChain(path); err != nil {
		return err
	}
	if err := windowsManagedPolicyFileTrustCheck(path); err != nil {
		return err
	}
	return validateWindowsManagedMachineFileDescriptor(path, userReadable)
}

// validateWindowsManagedMachineFileDescriptor checks only the file's own
// owner, protection and exact DACL, without walking its ancestors.
func validateWindowsManagedMachineFileDescriptor(path string, userReadable bool) error {
	extended, err := winpath.Extended(path)
	if err != nil {
		return err
	}
	descriptor, err := windows.GetNamedSecurityInfo(
		extended,
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil || descriptor == nil {
		return fmt.Errorf("enterprise hooks: inspect managed runtime machine file protection: %w", err)
	}
	owner, err := windowsManagedPolicyOwnerSID()
	if err != nil || owner == nil {
		return errors.New("enterprise hooks: managed runtime machine file owner SID is unavailable")
	}
	actualOwner, _, err := descriptor.Owner()
	if err != nil || actualOwner == nil || !actualOwner.Equals(owner) {
		return errors.New("enterprise hooks: managed runtime machine file owner is noncanonical")
	}
	control, _, err := descriptor.Control()
	if err != nil || control&windows.SE_DACL_PROTECTED == 0 {
		return errors.New("enterprise hooks: managed runtime machine file DACL is not protected")
	}
	dacl, _, err := descriptor.DACL()
	if err != nil || dacl == nil {
		return errors.New("enterprise hooks: managed runtime machine file DACL is unavailable")
	}
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return err
	}
	users, err := windows.CreateWellKnownSid(windows.WinBuiltinUsersSid)
	if err != nil {
		return err
	}
	type expectedACE struct {
		sid   *windows.SID
		masks map[windows.ACCESS_MASK]struct{}
	}
	maskSet := func(generic windows.ACCESS_MASK) map[windows.ACCESS_MASK]struct{} {
		return map[windows.ACCESS_MASK]struct{}{
			generic:                                {},
			mapWindowsUserPathGenericMask(generic): {},
		}
	}
	expected := []expectedACE{
		{sid: owner, masks: maskSet(windows.GENERIC_ALL)},
		{sid: system, masks: maskSet(windows.GENERIC_ALL)},
	}
	if userReadable {
		expected = append(expected, expectedACE{
			sid:   users,
			masks: maskSet(windows.GENERIC_READ),
		})
	}
	if int(dacl.AceCount) != len(expected) {
		return errors.New("enterprise hooks: managed runtime machine file DACL has a noncanonical ACE count")
	}
	seen := make([]bool, len(expected))
	for index := uint16(0); index < dacl.AceCount; index++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, uint32(index), &ace); err != nil {
			return err
		}
		if ace == nil || ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE ||
			ace.Header.AceFlags != 0 {
			return errors.New("enterprise hooks: managed runtime machine file contains a noncanonical ACE")
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		matched := -1
		for candidate, expectedACE := range expected {
			if seen[candidate] || !sid.Equals(expectedACE.sid) {
				continue
			}
			if _, ok := expectedACE.masks[ace.Mask]; ok {
				matched = candidate
				break
			}
		}
		if matched < 0 {
			return errors.New("enterprise hooks: managed runtime machine file contains an unexpected ACE")
		}
		seen[matched] = true
	}
	return nil
}

func retireWindowsManagedRuntimeSelectorTargetBundle(
	entry windowsManagedRuntimeSelectorTarget,
	target *windows.SID,
) error {
	path, err := windowsManagedRuntimeBundlePath(entry.DataDir, entry.Connector, entry.GenerationID)
	if err != nil {
		return err
	}
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	bundle, data, path, err := loadWindowsManagedRuntimeBundleBytes(entry, target)
	if err == nil {
		err = validateRetiredWindowsManagedRuntimeBundle(bundle, entry)
	}
	if err != nil {
		return fmt.Errorf("enterprise hooks: retire managed runtime bundle %s: %w", path, err)
	}
	return deleteWindowsManagedRuntimeBundle(entry, target, data)
}

// validateRetiredWindowsManagedRuntimeBundle authorizes deleting the bundle a
// protected selector entry named before it was revoked or replaced. The
// entry pins the bundle's digest, so the bundle's identity (connector,
// account, generation, paths, gateway) authorizes the deletion, as for an
// unselected bundle (GAP-1322); its token and hook-contract fields are
// content. A bundle an older release selected can name a contract this build
// no longer ships: 1.0.5 selected OpenCode bundles with the V1 contract that
// 1.0.6 removed, and every revoke or replacement of such a selection after
// the upgrade failed with "invalid authenticated fields" and left the bundle
// behind (rel-1-0-6:GAP-0199). Nothing is resolved or run from a retired
// bundle, so its contract is not checked here.
func validateRetiredWindowsManagedRuntimeBundle(
	bundle windowsManagedRuntimeBundle,
	entry windowsManagedRuntimeSelectorTarget,
) error {
	if !windowsManagedRuntimeBundleMatchesSelectorIdentity(bundle, entry) {
		return errors.New("enterprise hooks: managed runtime bundle does not match its protected selector")
	}
	if _, err := validateWindowsManagedRuntimeGenerationIdentity(WindowsManagedRuntimeGenerationDesired{
		Connector:          bundle.Connector,
		TargetSID:          bundle.TargetSID,
		DataDir:            bundle.DataDir,
		HookExecutable:     bundle.HookExecutable,
		GatewayAddr:        bundle.GatewayAddr,
		GatewayServiceName: bundle.GatewayServiceName,
	}); err != nil {
		return errors.New("enterprise hooks: managed runtime bundle contains an invalid identity")
	}
	return nil
}

func deleteWindowsManagedRuntimeBundle(
	entry windowsManagedRuntimeSelectorTarget,
	target *windows.SID,
	expected []byte,
) error {
	return deleteWindowsManagedRuntimeBundleWithOpenRetry(entry, target, expected, managed.RetryTransientOpen)
}

// deleteWindowsManagedRuntimeBundleWithOpenRetry is deleteWindowsManagedRuntimeBundle
// with the DELETE open's sharing-violation retry supplied by the caller:
// single deletions keep managed.RetryTransientOpen's budget, generation GC
// passes its own bounded one.
func deleteWindowsManagedRuntimeBundleWithOpenRetry(
	entry windowsManagedRuntimeSelectorTarget,
	target *windows.SID,
	expected []byte,
	retryOpen func(func() (windows.Handle, error)) (windows.Handle, error),
) error {
	if err := validateWindowsManagedRuntimeGenerationCollectionRoots(entry.DataDir, target); err != nil {
		return err
	}
	path, err := windowsManagedRuntimeBundlePath(entry.DataDir, entry.Connector, entry.GenerationID)
	if err != nil {
		return err
	}
	if err := validateWindowsManagedRuntimeBundleElement(path, target); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	extended, err := winpath.Extended(path)
	if err != nil {
		return err
	}
	pathPtr, err := windows.UTF16PtrFromString(extended)
	if err != nil {
		return err
	}
	// A hook still reading this generation holds it without FILE_SHARE_DELETE,
	// so the DELETE open briefly sees a sharing violation; retry it.
	handle, err := retryOpen(func() (windows.Handle, error) {
		return windows.CreateFile(
			pathPtr,
			windows.GENERIC_READ|windows.DELETE|windows.READ_CONTROL|
				windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE,
			windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
			nil,
			windows.OPEN_EXISTING,
			windows.FILE_FLAG_OPEN_REPARSE_POINT,
			0,
		)
	})
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("enterprise hooks: open unselected managed runtime generation for deletion: %w", err)
	}
	handleOwned := true
	defer func() {
		if handleOwned {
			_ = windows.CloseHandle(handle)
		}
	}()
	var identity windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &identity); err != nil {
		return err
	}
	if identity.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
		identity.NumberOfLinks != 1 {
		return errors.New("enterprise hooks: unselected managed runtime generation is redirected or linked")
	}
	descriptor, err := windows.GetSecurityInfo(
		handle,
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil || descriptor == nil {
		return fmt.Errorf("enterprise hooks: inspect unselected managed runtime generation protection: %w", err)
	}
	owner, _, err := descriptor.Owner()
	if err != nil || owner == nil || !owner.Equals(target) {
		return errors.New("enterprise hooks: unselected managed runtime generation owner changed")
	}
	dacl, _, err := descriptor.DACL()
	if err != nil || dacl == nil {
		return errors.New("enterprise hooks: unselected managed runtime generation DACL is unavailable")
	}
	if err := validateWindowsUserPathProtectionACL(path, descriptor, dacl, target, false); err != nil &&
		!windowsManagedFileOwnerRewrittenDescriptor(descriptor, target) {
		return err
	}
	file := os.NewFile(uintptr(handle), filepath.Base(path))
	if file == nil {
		return errors.New("enterprise hooks: wrap unselected managed runtime generation handle")
	}
	handleOwned = false
	data, err := io.ReadAll(io.LimitReader(file, windowsManagedRuntimeBundleMaxBytes+1))
	if err != nil {
		_ = file.Close()
		return err
	}
	if int64(len(data)) > windowsManagedRuntimeBundleMaxBytes ||
		!bytes.Equal(data, expected) || windowsManagedRuntimeSHA256(data) != entry.BundleSHA256 {
		_ = file.Close()
		return errors.New("enterprise hooks: unselected managed runtime generation changed before deletion")
	}
	flags := uint32(
		windows.FILE_DISPOSITION_DELETE |
			windows.FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE,
	)
	deleteErr := windows.SetFileInformationByHandle(
		windows.Handle(file.Fd()),
		windows.FileDispositionInfoEx,
		(*byte)(unsafe.Pointer(&flags)),
		uint32(unsafe.Sizeof(flags)),
	)
	if deleteErr != nil {
		deleteFile := byte(1)
		if fallbackErr := windows.SetFileInformationByHandle(
			windows.Handle(file.Fd()),
			windows.FileDispositionInfo,
			&deleteFile,
			1,
		); fallbackErr != nil {
			_ = file.Close()
			return fmt.Errorf(
				"enterprise hooks: delete unselected managed runtime generation by handle: %w",
				fallbackErr,
			)
		}
	}
	closeErr := file.Close()
	if closeErr != nil {
		return closeErr
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		return errors.New("enterprise hooks: unselected managed runtime generation survived deletion")
	}
	return nil
}
