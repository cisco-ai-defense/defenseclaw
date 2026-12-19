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

package emergencystop

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/emergencystop/latch"
)

const (
	StateFileName            = "state.json"
	ReceiptFileName          = "receipt.json"
	HistoryDirName           = "history"
	InboxDirName             = "inbox"
	QuarantineDirName        = "quarantine"
	LockFileName             = "emergency-stop.lock"
	OSSPublicLatchFileName   = latch.OSSFileName
	EnforcementQueueFileName = "emergency-enforcement-queue.json"

	DefaultLockTimeout = 5 * time.Second
)

var (
	// ErrLockBusy is returned when the dedicated emergency-stop store lock
	// cannot be acquired within the timeout.
	ErrLockBusy = errors.New("emergencystop: store lock busy")
	// ErrStateInvalid is returned when state.json or the latch is corrupt,
	// untrusted, or epoch-inverted.
	ErrStateInvalid = errors.New("EMERGENCY_STOP_STATE_INVALID")
	// ErrReplay is returned when directive seq <= floor[issuer].
	ErrReplay = errors.New("EMERGENCY_STOP_REPLAY")
	// ErrChainGap is returned when a chained issuer's prev_seq != floor[issuer].
	ErrChainGap = errors.New("EMERGENCY_STOP_CHAIN_GAP")
	// ErrExpiredDelivery is returned when a directive arrives past not_after + skew.
	ErrExpiredDelivery = errors.New("EMERGENCY_STOP_EXPIRED_DELIVERY")
	// ErrDuplicateDirectiveID is returned when engaging an already-active directive ID.
	ErrDuplicateDirectiveID = errors.New("EMERGENCY_STOP_DUPLICATE_ID")
	// ErrDisabled is returned when config disables emergency_stop.enabled on engage.
	ErrDisabled = errors.New("EMERGENCY_STOP_DISABLED")
)

// Layout holds the concrete filesystem paths for an Emergency Stop store.
// Callers inject either OSSLayout(dataDir) or ManagedLayout(...) so
// internal/emergencystop stays decoupled from deployment profile detection.
type Layout struct {
	StateDir             string
	StatePath            string
	HistoryDir           string
	ReceiptPath          string
	InboxDir             string
	LockPath             string
	LatchPath            string
	ContainedPath        string
	EnforcementQueuePath string
	// Managed indicates a standalone managed host where root writes Z3 state
	// (0750/0640 root:service), root writes public latch (0644), and read paths
	// enforce trusted ownership.
	Managed bool
}

// OSSLayout returns the per-user Open Source layout rooted at dataDir.
func OSSLayout(dataDir string) Layout {
	stateDir := filepath.Join(dataDir, "emergency-stop")
	return Layout{
		StateDir:             stateDir,
		StatePath:            filepath.Join(stateDir, StateFileName),
		HistoryDir:           filepath.Join(stateDir, HistoryDirName),
		ReceiptPath:          filepath.Join(stateDir, ReceiptFileName),
		InboxDir:             filepath.Join(stateDir, InboxDirName),
		LockPath:             filepath.Join(stateDir, LockFileName),
		LatchPath:            filepath.Join(dataDir, OSSPublicLatchFileName),
		ContainedPath:        filepath.Join(stateDir, "contained.json"),
		EnforcementQueuePath: filepath.Join(stateDir, EnforcementQueueFileName),
		Managed:              false,
	}
}

// ManagedLayout builds a Layout from standalone managed paths.
func ManagedLayout(stateDir, lockPath, latchPath, containedPath, guardianAuthDir string) Layout {
	queueDir := guardianAuthDir
	if queueDir == "" {
		queueDir = filepath.Dir(containedPath)
	}
	return Layout{
		StateDir:             stateDir,
		StatePath:            filepath.Join(stateDir, StateFileName),
		HistoryDir:           filepath.Join(stateDir, HistoryDirName),
		ReceiptPath:          filepath.Join(stateDir, ReceiptFileName),
		InboxDir:             filepath.Join(stateDir, InboxDirName),
		LockPath:             lockPath,
		LatchPath:            latchPath,
		ContainedPath:        containedPath,
		EnforcementQueuePath: filepath.Join(queueDir, EnforcementQueueFileName),
		Managed:              true,
	}
}

// TrustCheck validates path ownership/ACL/ancestor trust before reading.
type TrustCheck func(path, label string) error

// PublishFunc applies final ownership, permissions, or DACLs to a staged temp
// file before it is atomically renamed over the destination.
type PublishFunc func(tmpPath string, isPublicLatch bool) error

// Store abstracts durable Emergency Stop persistence and locking so M5 Secure
// Client or unit-test crash-injection harnesses can swap implementations.
type Store interface {
	Layout() Layout
	Lock(ctx context.Context) (unlock func(), err error)
	LoadState() (state *State, existed bool, err error)
	WriteState(state *State) (sha256Hex string, err error)
	ReadLatch() (doc latch.Document, existed bool, err error)
	WriteLatch(epoch uint64, entries []latch.Entry) error
	RemoveLatch() error
	WriteReceipt(receipt Receipt) error
	ReadReceipt() (*Receipt, bool, error)
	AppendHistory(entry HistoryEntry) error
	ReadHistoryAfter(afterEpoch uint64) ([]HistoryEntry, error)
	QuarantineCorrupt(now time.Time) (quarantined []string, err error)
}

// FileStoreOptions configures a FileStore.
type FileStoreOptions struct {
	Layout      Layout
	TrustCheck  TrustCheck
	Publish     PublishFunc
	LockTimeout time.Duration
	// EnsureDir optionally prepares directories with managed owners/ACLs.
	EnsureDir func(dir string, isSecret bool) error
}

// FileStore is the production filesystem Store implementation.
type FileStore struct {
	layout      Layout
	trustCheck  TrustCheck
	publish     PublishFunc
	ensureDir   func(dir string, isSecret bool) error
	lockTimeout time.Duration
}

// NewFileStore constructs a FileStore.
func NewFileStore(opts FileStoreOptions) *FileStore {
	timeout := opts.LockTimeout
	if timeout <= 0 {
		timeout = DefaultLockTimeout
	}
	return &FileStore{
		layout:      opts.Layout,
		trustCheck:  opts.TrustCheck,
		publish:     opts.Publish,
		ensureDir:   opts.EnsureDir,
		lockTimeout: timeout,
	}
}

// Layout returns the store's Layout.
func (s *FileStore) Layout() Layout { return s.layout }

// Lock acquires the dedicated emergency-stop store lock (never the lifecycle lock).
func (s *FileStore) Lock(ctx context.Context) (func(), error) {
	if s.layout.LockPath == "" {
		return nil, errors.New("emergencystop: lock path is empty")
	}
	if err := s.mkdir(filepath.Dir(s.layout.LockPath), true); err != nil {
		return nil, fmt.Errorf("emergencystop: prepare lock dir: %w", err)
	}
	return acquireFileLock(ctx, s.layout.LockPath, s.lockTimeout)
}

func (s *FileStore) mkdir(dir string, isSecret bool) error {
	if dir == "" {
		return nil
	}
	if s.ensureDir != nil {
		return s.ensureDir(dir, isSecret)
	}
	mode := os.FileMode(0o700)
	if s.layout.Managed && !isSecret {
		mode = 0o750
	}
	return os.MkdirAll(dir, mode)
}

// LoadState reads and strictly validates state.json without following symlinks.
func (s *FileStore) LoadState() (*State, bool, error) {
	path := s.layout.StatePath
	if path == "" {
		return nil, false, nil
	}
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, true, fmt.Errorf("emergencystop: stat state: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, true, errors.New("emergencystop: state file must be a regular non-symlink file")
	}
	if info.Size() > MaxStateBytes {
		return nil, true, fmt.Errorf("emergencystop: state file exceeds %d bytes", MaxStateBytes)
	}
	if s.trustCheck != nil {
		if err := s.trustCheck(path, "emergency-stop state"); err != nil {
			return nil, true, fmt.Errorf("emergencystop: state trust check failed: %w", err)
		}
	}
	raw, err := readRegularBounded(path, MaxStateBytes)
	if err != nil {
		return nil, true, fmt.Errorf("emergencystop: read state: %w", err)
	}
	st, err := DecodeState(raw)
	if err != nil {
		return nil, true, err
	}
	return st, true, nil
}

// WriteState atomically writes state.json via temp + fsync + optional Publish + rename + dir fsync.
func (s *FileStore) WriteState(state *State) (string, error) {
	if err := state.Validate(); err != nil {
		return "", fmt.Errorf("emergencystop: %w", err)
	}
	raw, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return "", fmt.Errorf("emergencystop: marshal state: %w", err)
	}
	raw = append(raw, '\n')
	if len(raw) > MaxStateBytes {
		return "", fmt.Errorf("emergencystop: marshaled state exceeds %d bytes", MaxStateBytes)
	}
	if err := s.mkdir(s.layout.StateDir, false); err != nil {
		return "", fmt.Errorf("emergencystop: create state dir: %w", err)
	}
	mode := os.FileMode(0o600)
	if s.layout.Managed {
		mode = 0o640
	}
	var pub func(string) error
	if s.publish != nil {
		pub = func(tmp string) error { return s.publish(tmp, false) }
	}
	if err := writeFileAtomic(s.layout.StatePath, raw, mode, pub); err != nil {
		return "", fmt.Errorf("emergencystop: write state: %w", err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// ReadLatch reads and strictly validates the public zero-PII outage latch.
func (s *FileStore) ReadLatch() (latch.Document, bool, error) {
	if s.layout.LatchPath == "" {
		return latch.Document{}, false, nil
	}
	var tc func(string) error
	if s.trustCheck != nil {
		tc = func(p string) error { return s.trustCheck(p, "emergency-stop latch") }
	}
	return latch.ReadFile(s.layout.LatchPath, latch.Options{
		RequireTrustedOwner: s.layout.Managed && s.trustCheck == nil,
		TrustCheck:          tc,
	})
}

// WriteLatch atomically writes the zero-PII multi-line latch file.
func (s *FileStore) WriteLatch(epoch uint64, entries []latch.Entry) error {
	if s.layout.LatchPath == "" {
		return nil
	}
	raw, err := latch.Render(epoch, entries)
	if err != nil {
		return fmt.Errorf("emergencystop: render latch: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(s.layout.LatchPath), 0o755); err != nil {
		return fmt.Errorf("emergencystop: create latch dir: %w", err)
	}
	mode := os.FileMode(0o600)
	if s.layout.Managed {
		mode = 0o644
	}
	var pub func(string) error
	if s.publish != nil {
		pub = func(tmp string) error { return s.publish(tmp, true) }
	}
	if err := writeFileAtomic(s.layout.LatchPath, raw, mode, pub); err != nil {
		return fmt.Errorf("emergencystop: write latch: %w", err)
	}
	return nil
}

// RemoveLatch removes the public latch file and fsyncs its parent directory.
func (s *FileStore) RemoveLatch() error {
	if s.layout.LatchPath == "" {
		return nil
	}
	err := os.Remove(s.layout.LatchPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("emergencystop: remove latch: %w", err)
	}
	_ = syncDir(filepath.Dir(s.layout.LatchPath))
	return nil
}

// WriteReceipt atomically writes receipt.json.
func (s *FileStore) WriteReceipt(receipt Receipt) error {
	if s.layout.ReceiptPath == "" {
		return nil
	}
	receipt.Schema = ReceiptSchema
	raw, err := json.MarshalIndent(receipt, "", "  ")
	if err != nil {
		return fmt.Errorf("emergencystop: marshal receipt: %w", err)
	}
	raw = append(raw, '\n')
	if err := s.mkdir(filepath.Dir(s.layout.ReceiptPath), false); err != nil {
		return err
	}
	mode := os.FileMode(0o600)
	if s.layout.Managed {
		mode = 0o640
	}
	var pub func(string) error
	if s.publish != nil {
		pub = func(tmp string) error { return s.publish(tmp, false) }
	}
	return writeFileAtomic(s.layout.ReceiptPath, raw, mode, pub)
}

// ReadReceipt reads receipt.json if present.
func (s *FileStore) ReadReceipt() (*Receipt, bool, error) {
	if s.layout.ReceiptPath == "" {
		return nil, false, nil
	}
	raw, err := readRegularBounded(s.layout.ReceiptPath, MaxDirectiveBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, true, err
	}
	var r Receipt
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, true, err
	}
	return &r, true, nil
}

// AppendHistory writes an immutable history entry under history/.
func (s *FileStore) AppendHistory(entry HistoryEntry) error {
	if s.layout.HistoryDir == "" {
		return nil
	}
	entry.Schema = HistorySchema
	raw, err := json.MarshalIndent(entry, "", "  ")
	if err != nil {
		return fmt.Errorf("emergencystop: marshal history: %w", err)
	}
	raw = append(raw, '\n')
	if err := s.mkdir(s.layout.HistoryDir, false); err != nil {
		return err
	}
	name := fmt.Sprintf("%s%012d-%s.json", historyFilePrefix, entry.Epoch, sanitizeFilenameToken(entry.Directive.ID))
	target := filepath.Join(s.layout.HistoryDir, name)
	mode := os.FileMode(0o600)
	if s.layout.Managed {
		mode = 0o640
	}
	var pub func(string) error
	if s.publish != nil {
		pub = func(tmp string) error { return s.publish(tmp, false) }
	}
	if err := writeFileAtomic(target, raw, mode, pub); err != nil {
		return err
	}
	s.pruneHistory()
	return nil
}

// historyFilePrefix is the name prefix of every history entry. The epoch
// that follows is zero-padded, so names sort in epoch order.
const historyFilePrefix = "epoch-"

// MaxHistoryEntries bounds history/: AppendHistory keeps the newest
// MaxHistoryEntries entries, plus the newest entry of every issuer, so a
// --reset-store of a corrupt state.json still recovers every issuer's
// anti-replay floor (recoverFloors) however long ago it last wrote.
const MaxHistoryEntries = 200

// pruneHistory removes the history entries beyond MaxHistoryEntries. It is
// best effort: a failure keeps the extra entries for the next append.
func (s *FileStore) pruneHistory() {
	dirEntries, err := os.ReadDir(s.layout.HistoryDir)
	if err != nil {
		return
	}
	var names []string
	for _, de := range dirEntries {
		if de.IsDir() || !strings.HasPrefix(de.Name(), historyFilePrefix) || !strings.HasSuffix(de.Name(), ".json") {
			continue
		}
		names = append(names, de.Name())
	}
	if len(names) <= MaxHistoryEntries {
		return
	}
	sort.Strings(names)
	cut := len(names) - MaxHistoryEntries
	// The issuers the retained entries already cover.
	covered := make(map[string]struct{})
	for _, name := range names[cut:] {
		if issuer, ok := s.historyIssuer(name); ok {
			covered[issuer] = struct{}{}
		}
	}
	// Older entries, newest first: keep the newest one of an issuer the
	// retained set does not cover, remove the rest.
	for i := cut - 1; i >= 0; i-- {
		issuer, ok := s.historyIssuer(names[i])
		if ok {
			if _, seen := covered[issuer]; !seen {
				covered[issuer] = struct{}{}
				continue
			}
		}
		_ = os.Remove(filepath.Join(s.layout.HistoryDir, names[i]))
	}
	_ = syncDir(s.layout.HistoryDir)
}

// historyIssuer reads the directive issuer of history entry name.
func (s *FileStore) historyIssuer(name string) (string, bool) {
	raw, err := readRegularBounded(filepath.Join(s.layout.HistoryDir, name), MaxDirectiveBytes)
	if err != nil {
		return "", false
	}
	var h HistoryEntry
	if err := json.Unmarshal(raw, &h); err != nil || h.Directive.Issuer == "" {
		return "", false
	}
	return h.Directive.Issuer, true
}

// ReadHistoryAfter returns history entries with Epoch > afterEpoch in ascending epoch order.
func (s *FileStore) ReadHistoryAfter(afterEpoch uint64) ([]HistoryEntry, error) {
	if s.layout.HistoryDir == "" {
		return nil, nil
	}
	dirEntries, err := os.ReadDir(s.layout.HistoryDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var out []HistoryEntry
	for _, de := range dirEntries {
		if de.IsDir() || !strings.HasSuffix(de.Name(), ".json") {
			continue
		}
		p := filepath.Join(s.layout.HistoryDir, de.Name())
		raw, err := readRegularBounded(p, MaxDirectiveBytes)
		if err != nil {
			continue
		}
		var h HistoryEntry
		if err := json.Unmarshal(raw, &h); err != nil {
			continue
		}
		if h.Epoch > afterEpoch {
			out = append(out, h)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Epoch < out[j].Epoch })
	return out, nil
}

// QuarantineCorrupt moves corrupt state.json and/or latch into a timestamped
// quarantine folder so Z0 release --all --reset-store can safely recover
// without losing forensic artifacts.
func (s *FileStore) QuarantineCorrupt(now time.Time) ([]string, error) {
	qDir := filepath.Join(s.layout.StateDir, QuarantineDirName, now.UTC().Format("20060102T150405Z"))
	var moved []string
	moveOne := func(src, destName string) error {
		if src == "" {
			return nil
		}
		if _, err := os.Lstat(src); errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err := s.mkdir(qDir, true); err != nil {
			return err
		}
		dst := filepath.Join(qDir, destName)
		if err := os.Rename(src, dst); err != nil {
			// Cross-device fallback (e.g. Windows ProgramData\HookRuntime -> ProgramData\DefenseClaw):
			// copy bytes if regular, then remove.
			// readRegularBounded never follows a symlink, never blocks on a
			// planted FIFO and never reads more than MaxStateBytes.
			if raw, rerr := readRegularBounded(src, MaxStateBytes); rerr == nil {
				_ = os.WriteFile(dst, raw, 0o600)
			}
			if rerr := os.Remove(src); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
				return rerr
			}
		}
		moved = append(moved, dst)
		return nil
	}
	if err := moveOne(s.layout.StatePath, "state.json.corrupt"); err != nil {
		return moved, err
	}
	if err := moveOne(s.layout.LatchPath, "latch.corrupt"); err != nil {
		return moved, err
	}
	return moved, nil
}

func sanitizeFilenameToken(s string) string {
	var b strings.Builder
	for i := 0; i < len(s) && i < 64; i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			b.WriteByte(c)
		} else {
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "unknown"
	}
	return b.String()
}

// LoadStatus summarizes the recovery state observed by LoadSnapshot.
type LoadStatus struct {
	StateExisted      bool
	LatchExisted      bool
	StateEpoch        uint64
	LatchEpoch        uint64
	Invalid           bool
	InvalidReason     string
	NeedsLatchRepair  bool
	NeedsLatchRemoval bool
	ActiveCount       int
}

// LoadSnapshot loads state.json and the public latch and enforces all four
// fail-closed recovery invariants:
//  1. state.json missing & latch absent -> disengaged (nil snapshot).
//  2. state.json corrupt/untrusted, latch corrupt/untrusted, latch without
//     state.json, or latch.epoch > state.epoch -> invalid (fail-closed deny).
//  3. state valid with 0 active directives:
//     - latch absent -> disengaged (nil).
//     - latch.epoch < state.epoch -> release in flight / interrupted release
//     (disengaged, NeedsLatchRemoval=true).
//     - latch.epoch >= state.epoch -> invalid (tampering/epoch mismatch).
//  4. state valid with >0 active directives -> active Snapshot (with
//     NeedsLatchRepair=true if latch is missing, older, or content-mismatched).
func LoadSnapshot(store Store, now time.Time) (*Snapshot, LoadStatus) {
	if store == nil {
		return nil, LoadStatus{}
	}
	state, stateExisted, stateErr := store.LoadState()
	latchDoc, latchExisted, latchErr := store.ReadLatch()

	status := LoadStatus{
		StateExisted: stateExisted,
		LatchExisted: latchExisted,
	}
	if state != nil {
		status.StateEpoch = state.Epoch
	}
	if latchExisted && latchErr == nil {
		status.LatchEpoch = latchDoc.Epoch
	}

	// Invariant 1: both absent -> cleanly disengaged.
	if !stateExisted && !latchExisted {
		return nil, status
	}
	// Invariant 2a: corrupt/untrusted state.json.
	if stateErr != nil {
		status.Invalid = true
		status.InvalidReason = stateErr.Error()
		return InvalidSnapshot(status.LatchEpoch, status.InvalidReason), status
	}
	// Invariant 2b: latch exists without state.json.
	if !stateExisted && latchExisted {
		status.Invalid = true
		status.InvalidReason = "emergency-stop latch present without state.json"
		return InvalidSnapshot(status.LatchEpoch, status.InvalidReason), status
	}
	// Invariant 2c: corrupt/untrusted latch.
	if latchErr != nil {
		status.Invalid = true
		status.InvalidReason = latchErr.Error()
		return InvalidSnapshot(state.Epoch, status.InvalidReason), status
	}
	// Invariant 2d: epoch inversion (latch ahead of state.json).
	if latchExisted && latchDoc.Epoch > state.Epoch {
		status.Invalid = true
		status.InvalidReason = fmt.Sprintf("latch epoch (%d) exceeds state epoch (%d)", latchDoc.Epoch, state.Epoch)
		return InvalidSnapshot(latchDoc.Epoch, status.InvalidReason), status
	}

	snap := CompileSnapshot(state)
	active := snap.ActiveDirectives(now)
	status.ActiveCount = len(active)

	// Invariant 3: zero active (or all expired) directives.
	if len(active) == 0 {
		if latchExisted {
			// If state itself has 0 stored directives and latch is at the SAME
			// epoch, someone tampered with or failed to clear the latch at a
			// released epoch; fail closed. If latch.Epoch < state.Epoch, this is
			// the valid release-in-flight / interrupted-release window.
			if len(state.ActiveDirectives) == 0 && latchDoc.Epoch == state.Epoch {
				status.Invalid = true
				status.InvalidReason = fmt.Sprintf("latch present at epoch %d while state has no active directives", state.Epoch)
				return InvalidSnapshot(state.Epoch, status.InvalidReason), status
			}
			status.NeedsLatchRemoval = true
		}
		return nil, status
	}

	// Invariant 4: active directives present. Check latch parity for self-heal.
	wantEntries := snap.LatchEntries(now)
	if len(wantEntries) == 0 {
		if latchExisted {
			status.NeedsLatchRemoval = true
		}
	} else {
		wantRaw, err := latch.Render(state.Epoch, wantEntries)
		if err != nil {
			status.NeedsLatchRepair = true
		} else if !latchExisted || latchDoc.Epoch < state.Epoch {
			status.NeedsLatchRepair = true
		} else {
			gotRaw, rerr := latch.Render(latchDoc.Epoch, latchDoc.Entries)
			if rerr != nil || !bytes.Equal(gotRaw, wantRaw) {
				status.NeedsLatchRepair = true
			}
		}
	}
	return snap, status
}

// Repair reconciles invariants 3 and 4 under the store lock (used by ensure,
// repair, and CLI recovery). It never clears an Invalid state; only Z0
// release --all --reset-store clears Invalid.
func Repair(ctx context.Context, store Store, now time.Time) (repaired bool, status LoadStatus, err error) {
	unlock, err := store.Lock(ctx)
	if err != nil {
		return false, LoadStatus{}, err
	}
	defer unlock()

	snap, status := LoadSnapshot(store, now)
	if status.Invalid {
		return false, status, fmt.Errorf("%w: %s", ErrStateInvalid, status.InvalidReason)
	}
	if status.NeedsLatchRemoval {
		if err := store.RemoveLatch(); err != nil {
			return false, status, err
		}
		status.NeedsLatchRemoval = false
		return true, status, nil
	}
	if status.NeedsLatchRepair && snap != nil {
		entries := snap.LatchEntries(now)
		if len(entries) > 0 {
			if err := store.WriteLatch(snap.Epoch, entries); err != nil {
				return false, status, err
			}
			status.NeedsLatchRepair = false
			return true, status, nil
		}
	}
	return false, status, nil
}

func readRegularBounded(path string, maxBytes int64) ([]byte, error) {
	f, err := openRegularNoFollow(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	if info.Size() > maxBytes {
		return nil, fmt.Errorf("file exceeds %d bytes", maxBytes)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > maxBytes {
		return nil, fmt.Errorf("file exceeds %d bytes", maxBytes)
	}
	return raw, nil
}
