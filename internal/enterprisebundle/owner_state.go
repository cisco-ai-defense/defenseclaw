// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package enterprisebundle

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/config/configwrite"
	"github.com/defenseclaw/defenseclaw/internal/lazyregexp"
)

// owner-state.json is the machine owner decision of a standalone device,
// next to bundle-state.json in the root-only
// lifecycle directory. internal/enterpriseowner decides it; the apply
// transaction writes it once the config it decided is committed, so the
// current bundle's config is always config.yaml with Overlay merged
// (Store.OwnerOverlayFor). It names profile keys, an overlay key, counts and
// a digest of the enrolled accounts: never a user name, uid or SID.

const (
	// OwnerStateFileName is the owner decision in the lifecycle directory.
	OwnerStateFileName = "owner-state.json"
	// OwnerStateSchemaVersion is the owner-state.json schema.
	OwnerStateSchemaVersion = 1

	// Owner decision reasons.
	OwnerReasonBundleApply = "bundle_apply"
	OwnerReasonOwnerChange = "owner_change"
	OwnerReasonReselect    = "reselect"
)

var (
	ownerStateNamePattern = lazyregexp.New(`^[a-z0-9][a-z0-9_-]{0,63}$`)
)

// OwnerState is owner-state.json.
type OwnerState struct {
	SchemaVersion int `json:"schema_version"`
	// BundleID, BundleVersion and ManifestSHA256 name the bundle whose
	// config.yaml the decision was made from and whose overlay it names.
	BundleID       string `json:"bundle_id"`
	BundleVersion  uint64 `json:"bundle_version"`
	ManifestSHA256 string `json:"manifest_sha256"`
	// Owner is the profile that owns the machine ("" when no enrolled
	// account matches a ranked profile: the default policy), Overlay its
	// machine_overlay ("" for none: config.yaml's own machine settings).
	Owner   string `json:"owner_profile"`
	Overlay string `json:"overlay,omitempty"`
	// PopulationDigest is "sha256:" of the sorted account IDs of the
	// enrolled population (enterpriseowner.PopulationDigest); Enrolled
	// their count and Uncertain how many of them the directory could not
	// fully answer for.
	PopulationDigest string `json:"population_digest"`
	Enrolled         int    `json:"enrolled_count"`
	Uncertain        int    `json:"uncertain_count"`
	// Provisional is a decision made while an account's directory facts
	// were missing and no definitive owner was kept: it is retried with
	// backoff (Retry) and never reported as definitive.
	Provisional bool   `json:"provisional"`
	DecidedAt   string `json:"decided_at"`
	Reason      string `json:"reason"`
	// Retry is the backoff of an uncertain decision; nil when every account
	// was answered.
	Retry *OwnerRetry `json:"retry,omitempty"`
}

// OwnerRetry is the backoff of an uncertain owner decision.
type OwnerRetry struct {
	Attempts  int    `json:"attempts"`
	NotBefore string `json:"not_before"`
}

// Validate checks every field against its closed form.
func (s *OwnerState) Validate() error {
	switch {
	case s == nil:
		return errors.New("owner state is empty")
	case s.SchemaVersion != OwnerStateSchemaVersion:
		return fmt.Errorf("%s schema_version %d is not %d", OwnerStateFileName, s.SchemaVersion, OwnerStateSchemaVersion)
	case !ValidBundleID(s.BundleID) || s.BundleVersion == 0:
		return fmt.Errorf("%s names no bundle", OwnerStateFileName)
	case !sha256Pattern.MatchString(s.ManifestSHA256):
		return fmt.Errorf("%s manifest_sha256 is not 64 lowercase hex", OwnerStateFileName)
	case s.Owner != "" && !ownerStateNamePattern.MatchString(s.Owner):
		return fmt.Errorf("%s owner_profile is not a profile name", OwnerStateFileName)
	case s.Overlay != "" && !ownerStateNamePattern.MatchString(s.Overlay):
		return fmt.Errorf("%s overlay is not an overlay key", OwnerStateFileName)
	case s.PopulationDigest != "" && !digestPattern.MatchString(s.PopulationDigest):
		return fmt.Errorf("%s population_digest is not sha256:<hex>", OwnerStateFileName)
	case s.Enrolled < 0 || s.Uncertain < 0 || s.Uncertain > s.Enrolled:
		return fmt.Errorf("%s counts are not valid", OwnerStateFileName)
	}
	switch s.Reason {
	case OwnerReasonBundleApply, OwnerReasonOwnerChange, OwnerReasonReselect:
	default:
		return fmt.Errorf("%s reason %q is not registered", OwnerStateFileName, s.Reason)
	}
	return nil
}

// Names reports whether s decided for the bundle ref names.
func (s *OwnerState) Names(ref *Ref) bool {
	return s != nil && ref != nil && s.BundleID == ref.BundleID && s.BundleVersion == ref.Version &&
		(ref.ManifestSHA256 == "" || strings.EqualFold(s.ManifestSHA256, ref.ManifestSHA256))
}

// SameOwner reports whether s and other decide the same machine settings
// and the same provisional state.
func (s *OwnerState) SameOwner(other *OwnerState) bool {
	if s == nil || other == nil {
		return s == nil && other == nil
	}
	return s.Owner == other.Owner && s.Overlay == other.Overlay && s.Provisional == other.Provisional
}

// ownerStateFile is owner-state.json: the committed decision (Current) and
// the decision of a bundle being applied (Pending), kept until that bundle
// is confirmed or another is applied. Pending lets every reader render a
// bundle confirmed late (the settle of an interrupted apply) with the overlay
// its apply installed.
type ownerStateFile struct {
	SchemaVersion int         `json:"schema_version"`
	Current       *OwnerState `json:"current,omitempty"`
	Pending       *OwnerState `json:"pending,omitempty"`
}

// OwnerStatePath is the owner-state.json path.
func (s *Store) OwnerStatePath() string { return filepath.Join(s.LifecycleDir, OwnerStateFileName) }

// LoadOwnerStates reads owner-state.json: the committed and the pending
// decision, each nil when there is none. A file that is not a valid state
// is an error.
func (s *Store) LoadOwnerStates() (current, pending *OwnerState, err error) {
	raw, err := readStoreFile(s.OwnerStatePath())
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	var file ownerStateFile
	if err := json.Unmarshal(raw, &file); err != nil {
		return nil, nil, fmt.Errorf("%s is not valid: %w", OwnerStateFileName, err)
	}
	if file.SchemaVersion != OwnerStateSchemaVersion {
		return nil, nil, fmt.Errorf("%s schema_version %d is not %d", OwnerStateFileName, file.SchemaVersion, OwnerStateSchemaVersion)
	}
	for _, st := range []*OwnerState{file.Current, file.Pending} {
		if st == nil {
			continue
		}
		if err := st.Validate(); err != nil {
			return nil, nil, err
		}
	}
	return file.Current, file.Pending, nil
}

// LoadOwnerState is the committed owner decision (nil for none).
func (s *Store) LoadOwnerState() (*OwnerState, error) {
	current, _, err := s.LoadOwnerStates()
	return current, err
}

// SaveOwnerState commits st: it becomes the current decision. A pending
// decision for another bundle is kept; one for st's bundle is done.
func (s *Store) SaveOwnerState(st *OwnerState) error {
	if st == nil {
		return errors.New("owner state is empty")
	}
	st.SchemaVersion = OwnerStateSchemaVersion
	if err := st.Validate(); err != nil {
		return err
	}
	_, pending, err := s.LoadOwnerStates()
	if err != nil {
		pending = nil // an unreadable file is replaced by the commit
	}
	if pending != nil && pending.BundleID == st.BundleID && pending.BundleVersion == st.BundleVersion {
		pending = nil
	}
	return s.writeOwnerStates(st, pending)
}

// SaveOwnerPending records st as the decision of the bundle being applied,
// keeping the committed one.
func (s *Store) SaveOwnerPending(st *OwnerState) error {
	if st == nil {
		return errors.New("owner state is empty")
	}
	st.SchemaVersion = OwnerStateSchemaVersion
	if err := st.Validate(); err != nil {
		return err
	}
	current, pending, err := s.LoadOwnerStates()
	if err != nil {
		return err
	}
	// A confirmed bundle can still have a pending decision when the
	// post-confirm promotion failed. Carry it forward before replacing the
	// pending slot for a later bundle.
	if pending != nil {
		bundleState, err := s.LoadState()
		if err != nil {
			return err
		}
		if pending.Names(bundleState.Current) && !current.Names(bundleState.Current) {
			current = pending
		}
	}
	return s.writeOwnerStates(current, st)
}

// promoteOwnerPending makes the pending decision current once its bundle
// (ref) is confirmed. Nothing to do is not an error.
func (s *Store) promoteOwnerPending(ref *Ref) error {
	_, pending, err := s.LoadOwnerStates()
	if err != nil || !pending.Names(ref) {
		return err
	}
	return s.writeOwnerStates(pending, nil)
}

// writeOwnerStates replaces owner-state.json atomically (temp file, fsync,
// rename, directory fsync), root-only like bundle-state.json.
func (s *Store) writeOwnerStates(current, pending *OwnerState) error {
	data, err := json.MarshalIndent(ownerStateFile{SchemaVersion: OwnerStateSchemaVersion, Current: current, Pending: pending}, "", "  ")
	if err != nil {
		return err
	}
	if err := s.ensurePrivateDirectory(s.LifecycleDir); err != nil {
		return err
	}
	if err := configwrite.WriteFileDurable(s.OwnerStatePath(), append(data, '\n'), 0o600); err != nil {
		return err
	}
	return s.publishPrivateFile(s.OwnerStatePath())
}

// OwnerOverlayFor is the overlay the owner decision names for the bundle
// ref names: the committed decision's when it names that bundle, else the
// pending one's (a bundle confirmed after its apply was interrupted), else
// "": no decision names that bundle (none was made, the feature is off).
// An unreadable owner record is an error, never a fallback to base config.
func (s *Store) OwnerOverlayFor(ref *Ref) (string, error) {
	if s == nil || ref == nil {
		return "", nil
	}
	current, pending, err := s.LoadOwnerStates()
	if err != nil {
		return "", err
	}
	switch {
	case current.Names(ref):
		return current.Overlay, nil
	case pending.Names(ref):
		return pending.Overlay, nil
	}
	return "", nil
}
