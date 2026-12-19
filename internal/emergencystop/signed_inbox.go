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
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// ---------------------------------------------------------------------------
// Ingest
// ---------------------------------------------------------------------------

// IngestOptions configures IngestFile and IngestInboxDir.
type IngestOptions struct {
	Store   Store
	Anchors *SignedAnchors
	Actor   string
	Now     func() time.Time
	Enabled *bool
	// RefuseAll, when non-nil, rejects every inbox entry with this error
	// without verifying it (signed_inbox disabled, anchors missing or
	// invalid), so the drain still empties the inbox and a trigger never
	// re-fires on the same file.
	RefuseAll error
	// TrustCheck (optional) checks the inbox folder before it is drained.
	TrustCheck          TrustCheck
	PokeGateway         func(ctx context.Context) error
	PokeHelper          func(ctx context.Context) error
	AfterStateCommitted func(ctx context.Context, snap *Snapshot, res *ApplyResult) error
	// MaxFiles bounds the entries one drain handles (default MaxInboxFilesPerDrain).
	MaxFiles int
	// LockRetries bounds retries of a busy store lock (default 3).
	LockRetries int
	// LockRetryDelay is the wait between lock retries (default 1s).
	LockRetryDelay time.Duration
	// PartialGrace is how long a drain waits for in-progress dot-files
	// (default DefaultPartialGrace); negative leaves them for a later drain.
	PartialGrace time.Duration
}

func (o IngestOptions) now() time.Time {
	if o.Now != nil {
		return o.Now().UTC()
	}
	return time.Now().UTC()
}

// IngestReceipt records the outcome of one signed directive.
type IngestReceipt struct {
	Schema         string   `json:"schema"`
	Source         string   `json:"source"`
	EnvelopeSHA256 string   `json:"envelope_sha256,omitempty"`
	ReceivedAt     string   `json:"received_at"`
	Outcome        string   `json:"outcome"`
	Code           string   `json:"code,omitempty"`
	Error          string   `json:"error,omitempty"`
	KeyID          string   `json:"key_id,omitempty"`
	DirectiveID    string   `json:"directive_id,omitempty"`
	Issuer         string   `json:"issuer,omitempty"`
	Action         Action   `json:"action,omitempty"`
	Seq            uint64   `json:"seq,omitempty"`
	Epoch          uint64   `json:"epoch,omitempty"`
	ActiveCount    int      `json:"active_count"`
	ReleasedIDs    []string `json:"released_ids,omitempty"`
	StateSHA256    string   `json:"state_sha256,omitempty"`
	Warnings       []string `json:"warnings,omitempty"`
	MovedTo        string   `json:"moved_to,omitempty"`
}

// InboxDrainResult summarizes one inbox drain (persisted as inbox-receipt.json).
type InboxDrainResult struct {
	Schema    string          `json:"schema"`
	InboxDir  string          `json:"inbox_dir"`
	DrainedAt string          `json:"drained_at"`
	Applied   int             `json:"applied"`
	Rejected  int             `json:"rejected"`
	Deferred  int             `json:"deferred"`
	Remaining int             `json:"remaining"`
	Receipts  []IngestReceipt `json:"receipts"`
}

func newIngestReceipt(source string, now time.Time) IngestReceipt {
	return IngestReceipt{
		Schema:     IngestReceiptSchema,
		Source:     source,
		ReceivedAt: now.Format(time.RFC3339),
	}
}

func (r *IngestReceipt) fail(outcome string, err error) {
	r.Outcome = outcome
	r.Code = ErrorCode(err)
	r.Error = err.Error()
}

// transientIngestError reports whether err may succeed on a later attempt
// with the same file (the file then stays in the inbox).
func transientIngestError(err error) bool {
	return errors.Is(err, ErrLockBusy) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

// IngestFile verifies and applies one signed envelope file. The file is
// opened without following symlinks and must be a regular file within
// MaxSignedEnvelopeBytes; it is never moved. The returned receipt is always
// non-nil; err is non-nil when the directive was not applied (or applied
// with a post-commit failure, Outcome "applied" with Code set).
func IngestFile(ctx context.Context, path string, opts IngestOptions) (*IngestReceipt, error) {
	now := opts.now()
	rec := newIngestReceipt(filepath.Base(path), now)
	if opts.Store == nil {
		err := errors.New("emergencystop: Store is required")
		rec.fail(IngestRejected, err)
		return &rec, err
	}
	if opts.RefuseAll != nil {
		rec.fail(IngestRejected, opts.RefuseAll)
		return &rec, opts.RefuseAll
	}
	raw, err := readSignedEntry(path)
	if err != nil {
		rec.fail(IngestRejected, err)
		return &rec, err
	}
	err = ingestBytes(ctx, raw, opts, now, &rec)
	return &rec, err
}

func readSignedEntry(path string) ([]byte, error) {
	name := filepath.Base(path)
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInboxEntryInvalid, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: %s is a symlink", ErrInboxEntryInvalid, name)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s is not a regular file", ErrInboxEntryInvalid, name)
	}
	if info.Size() > MaxSignedEnvelopeBytes {
		return nil, fmt.Errorf("%w: %s exceeds %d bytes", ErrInboxEntryInvalid, name, MaxSignedEnvelopeBytes)
	}
	raw, err := readRegularBounded(path, MaxSignedEnvelopeBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: read %s: %v", ErrInboxEntryInvalid, name, err)
	}
	return raw, nil
}

// ingestBytes verifies raw and commits it through Apply with chained
// sequences required, filling rec.
func ingestBytes(ctx context.Context, raw []byte, opts IngestOptions, now time.Time, rec *IngestReceipt) error {
	sum := sha256.Sum256(raw)
	rec.EnvelopeSHA256 = hex.EncodeToString(sum[:])
	vd, err := VerifySignedDirective(raw, opts.Anchors, now)
	if err != nil {
		rec.fail(IngestRejected, err)
		return err
	}
	d := vd.Directive
	rec.KeyID = vd.KeyID
	rec.DirectiveID = d.ID
	rec.Issuer = d.Issuer
	rec.Action = d.Action
	rec.Seq = d.Seq

	actor := strings.TrimSpace(opts.Actor)
	if actor == "" {
		actor = "signed-inbox"
	}
	applyOpts := ApplyOptions{
		Store:               opts.Store,
		Actor:               actor + " key=" + vd.KeyID,
		Now:                 opts.Now,
		RequireChainedSeq:   true,
		Enabled:             opts.Enabled,
		PokeGateway:         opts.PokeGateway,
		PokeHelper:          opts.PokeHelper,
		AfterStateCommitted: opts.AfterStateCommitted,
	}
	retries := opts.LockRetries
	if retries <= 0 {
		retries = defaultLockRetries
	}
	delay := opts.LockRetryDelay
	if delay <= 0 {
		delay = time.Second
	}
	var res *ApplyResult
	for attempt := 0; ; attempt++ {
		res, err = Apply(ctx, d, applyOpts)
		if err == nil || !errors.Is(err, ErrLockBusy) || attempt >= retries {
			break
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			err = ctx.Err()
		case <-timer.C:
		}
		if ctx.Err() != nil {
			break
		}
	}
	if res != nil {
		// State committed (a post-commit step may still have failed): the
		// directive is consumed and its seq is now the issuer floor.
		rec.Outcome = IngestApplied
		rec.Epoch = res.Epoch
		rec.ActiveCount = res.ActiveCount
		rec.ReleasedIDs = res.ReleasedIDs
		rec.StateSHA256 = res.StateSHA256
		rec.Warnings = append(rec.Warnings, res.Warnings...)
		if err != nil {
			rec.Code = ErrorCode(err)
			rec.Error = err.Error()
		}
		return err
	}
	if transientIngestError(err) {
		rec.fail(IngestDeferred, err)
	} else {
		rec.fail(IngestRejected, err)
	}
	return err
}

type pendingInboxEntry struct {
	name string
	path string
	raw  []byte
	rec  IngestReceipt
}

// IngestInboxDir drains Layout().InboxDir: entries are handled in name
// order; each regular *.json file is verified and applied, then moved to
// processed/ (applied) or rejected/ (refused) next to the inbox with a
// .receipt.json sidecar. Symlinks, folders and other files are moved to
// rejected/ unread. A dot-file is a writer's in-progress temp file: the
// drain waits up to PartialGrace for it to be renamed into place and then
// rejects it, so a drain never leaves an entry that would re-fire a
// DirectoryNotEmpty trigger. Only a transient failure (store lock busy,
// context canceled) leaves a file in place and stops the drain. A chain gap
// is retried after the rest of the batch while the batch makes progress, so
// directives of one issuer that arrive together apply in sequence order. The
// drain summary is persisted to <StateDir>/inbox-receipt.json.
func IngestInboxDir(ctx context.Context, opts IngestOptions) (*InboxDrainResult, error) {
	if opts.Store == nil {
		return nil, errors.New("emergencystop: Store is required")
	}
	layout := opts.Store.Layout()
	inbox := layout.InboxDir
	if inbox == "" {
		return nil, errors.New("emergencystop: inbox path is empty")
	}
	now := opts.now()
	result := &InboxDrainResult{
		Schema:    InboxDrainSchema,
		InboxDir:  inbox,
		DrainedAt: now.Format(time.RFC3339),
		Receipts:  []IngestReceipt{},
	}
	info, err := os.Lstat(inbox)
	if errors.Is(err, os.ErrNotExist) {
		return result, nil
	}
	if err != nil {
		return result, fmt.Errorf("emergencystop: inspect inbox: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return result, fmt.Errorf("%w: inbox %s is not a real directory", ErrInboxEntryInvalid, inbox)
	}
	if opts.TrustCheck != nil {
		if err := opts.TrustCheck(inbox, "emergency-stop inbox"); err != nil {
			return result, fmt.Errorf("emergencystop: inbox trust check failed: %w", err)
		}
	}
	stateDir := layout.StateDir
	if stateDir == "" {
		stateDir = filepath.Dir(inbox)
	}
	unlock, err := acquireFileLock(ctx, filepath.Join(stateDir, inboxDrainLockName), DefaultLockTimeout)
	if err != nil {
		return result, err
	}
	defer unlock()

	grace := opts.PartialGrace
	if grace == 0 {
		grace = DefaultPartialGrace
	}
	d := &inboxDrain{
		ctx:          ctx,
		opts:         opts,
		inbox:        inbox,
		processedDir: filepath.Join(stateDir, InboxProcessedDirName),
		rejectedDir:  filepath.Join(stateDir, InboxRejectedDirName),
		result:       result,
	}
	waitUntil := time.Now().Add(grace)
	var drainErr error
	for {
		young, rerr := d.round(opts.now(), false)
		if rerr != nil {
			drainErr = rerr
			break
		}
		if young == 0 || grace < 0 {
			break
		}
		if !time.Now().Before(waitUntil) {
			// The grace is over: reject what is still a partial write.
			if _, rerr := d.round(opts.now(), true); rerr != nil {
				drainErr = rerr
			}
			break
		}
		timer := time.NewTimer(partialPollInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			drainErr = ctx.Err()
		case <-timer.C:
		}
		if drainErr != nil {
			break
		}
	}

	pruneInboxArchive(d.processedDir, 2*MaxRetainedInboxRecords)
	pruneInboxArchive(d.rejectedDir, 2*MaxRetainedInboxRecords)
	if werr := writeInboxDrainReceipt(opts.Store, stateDir, result); werr != nil && drainErr == nil {
		drainErr = fmt.Errorf("emergencystop: write inbox receipt: %w", werr)
	}
	return result, drainErr
}

// inboxDrain is one IngestInboxDir run; round may run several times while
// in-progress partial writes settle.
type inboxDrain struct {
	ctx          context.Context
	opts         IngestOptions
	inbox        string
	processedDir string
	rejectedDir  string
	result       *InboxDrainResult
	handled      int
}

// finish archives one handled entry with its receipt sidecar.
func (d *inboxDrain) finish(p pendingInboxEntry, now time.Time) error {
	dst := d.rejectedDir
	if p.rec.Outcome == IngestApplied {
		dst = d.processedDir
		d.result.Applied++
	} else {
		d.result.Rejected++
	}
	moved, merr := archiveInboxEntry(d.opts.Store, p.path, dst, p.name, now)
	if merr != nil {
		p.rec.Warnings = append(p.rec.Warnings, merr.Error())
	}
	p.rec.MovedTo = moved
	if moved != "" {
		if serr := writeIngestSidecar(moved+".receipt.json", p.rec); serr != nil {
			p.rec.Warnings = append(p.rec.Warnings, "write receipt sidecar: "+serr.Error())
		}
	}
	d.result.Receipts = append(d.result.Receipts, p.rec)
	// An entry that could be neither archived nor removed would re-fire the
	// trigger: stop the drain and report it.
	if _, err := os.Lstat(p.path); err == nil {
		return fmt.Errorf("%w: %s could not be moved out of the inbox: %v", ErrInboxEntryInvalid, p.name, merr)
	}
	return nil
}

// round handles the current inbox entries once and returns how many young
// partial writes it left in place. rejectPartials rejects them instead.
func (d *inboxDrain) round(now time.Time, rejectPartials bool) (int, error) {
	entries, err := os.ReadDir(d.inbox)
	if err != nil {
		return 0, fmt.Errorf("emergencystop: read inbox: %w", err)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	maxFiles := d.opts.MaxFiles
	if maxFiles <= 0 {
		maxFiles = MaxInboxFilesPerDrain
	}
	d.result.Remaining = 0
	var (
		chainRetry []pendingInboxEntry
		drainErr   error
		young      int
	)
	for idx, de := range entries {
		if drainErr != nil || d.handled >= maxFiles {
			d.result.Remaining += len(entries) - idx
			break
		}
		name := de.Name()
		full := filepath.Join(d.inbox, name)
		linfo, lerr := os.Lstat(full)
		if errors.Is(lerr, os.ErrNotExist) {
			continue
		}
		p := pendingInboxEntry{name: name, path: full, rec: newIngestReceipt(name, now)}
		switch {
		case lerr != nil:
			p.rec.fail(IngestRejected, fmt.Errorf("%w: %v", ErrInboxEntryInvalid, lerr))
		case linfo.Mode()&os.ModeSymlink != 0:
			p.rec.fail(IngestRejected, fmt.Errorf("%w: %s is a symlink", ErrInboxEntryInvalid, name))
		case !linfo.Mode().IsRegular():
			p.rec.fail(IngestRejected, fmt.Errorf("%w: %s is not a regular file", ErrInboxEntryInvalid, name))
		case strings.HasPrefix(name, "."):
			if !rejectPartials && now.Sub(linfo.ModTime()) < stalePartialAge {
				// A writer's in-progress temp file: leave it for its rename.
				young++
				d.result.Remaining++
				continue
			}
			p.rec.fail(IngestRejected, fmt.Errorf("%w: %s is an abandoned partial write (write elsewhere and rename into the inbox)", ErrInboxEntryInvalid, name))
		case !strings.HasSuffix(strings.ToLower(name), ".json"):
			p.rec.fail(IngestRejected, fmt.Errorf("%w: %s is not a *.json envelope", ErrInboxEntryInvalid, name))
		case d.opts.RefuseAll != nil:
			p.rec.fail(IngestRejected, d.opts.RefuseAll)
		default:
			raw, rerr := readSignedEntry(full)
			if rerr != nil {
				p.rec.fail(IngestRejected, rerr)
				break
			}
			p.raw = raw
			ierr := ingestBytes(d.ctx, raw, d.opts, now, &p.rec)
			if ierr != nil && p.rec.Outcome == IngestDeferred {
				// The file stays in the inbox; the loop's top check counts
				// the entries after it.
				d.result.Deferred++
				d.result.Receipts = append(d.result.Receipts, p.rec)
				d.result.Remaining++
				drainErr = ierr
				continue
			}
			if ierr != nil && errors.Is(ierr, ErrChainGap) && p.rec.Outcome == IngestRejected {
				chainRetry = append(chainRetry, p)
				d.handled++
				continue
			}
		}
		d.handled++
		if merr := d.finish(p, now); merr != nil && drainErr == nil {
			drainErr = merr
		}
	}

	// Retry chain gaps while the batch makes progress (bounded by its size).
	for drainErr == nil && len(chainRetry) > 0 {
		var still []pendingInboxEntry
		progressed := false
		for _, p := range chainRetry {
			if drainErr != nil {
				still = append(still, p)
				continue
			}
			p.rec = newIngestReceipt(p.name, now)
			ierr := ingestBytes(d.ctx, p.raw, d.opts, now, &p.rec)
			switch {
			case ierr != nil && p.rec.Outcome == IngestDeferred:
				d.result.Deferred++
				d.result.Receipts = append(d.result.Receipts, p.rec)
				drainErr = ierr
				still = append(still, p)
			case ierr != nil && errors.Is(ierr, ErrChainGap) && p.rec.Outcome == IngestRejected:
				still = append(still, p)
			default:
				progressed = true
				if merr := d.finish(p, now); merr != nil && drainErr == nil {
					drainErr = merr
				}
			}
		}
		chainRetry = still
		if !progressed {
			break
		}
	}
	if drainErr == nil {
		// Still a gap after every retry: reject so the inbox never loops on
		// it (an operator recovers with `emergency-stop resync`).
		for _, p := range chainRetry {
			if merr := d.finish(p, now); merr != nil && drainErr == nil {
				drainErr = merr
			}
		}
	} else {
		d.result.Remaining += len(chainRetry)
	}
	return young, drainErr
}

// archiveInboxEntry moves src (never following a symlink: rename moves the
// link itself) into dstDir under a timestamped name. When the move fails the
// entry is removed so the inbox never re-triggers on it.
func archiveInboxEntry(store Store, src, dstDir, name string, now time.Time) (string, error) {
	if err := ensureArchiveDir(store, dstDir); err != nil {
		if rerr := os.RemoveAll(src); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
			return "", fmt.Errorf("emergencystop: archive dir %s: %v; remove %s: %w", dstDir, err, name, rerr)
		}
		return "", fmt.Errorf("emergencystop: archive dir %s: %v (entry removed)", dstDir, err)
	}
	stem := now.UTC().Format("20060102T150405.000000000Z") + "-" + sanitizeFilenameToken(strings.TrimSuffix(name, filepath.Ext(name)))
	dst := filepath.Join(dstDir, stem+".json")
	for i := 1; i < 1000; i++ {
		if _, err := os.Lstat(dst); errors.Is(err, os.ErrNotExist) {
			break
		}
		dst = filepath.Join(dstDir, fmt.Sprintf("%s.%d.json", stem, i))
	}
	if err := os.Rename(src, dst); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		if rerr := os.RemoveAll(src); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
			return "", fmt.Errorf("emergencystop: archive %s: %v; remove: %w", name, err, rerr)
		}
		return "", fmt.Errorf("emergencystop: archive %s: %v (entry removed)", name, err)
	}
	_ = syncDir(filepath.Dir(src))
	_ = syncDir(dstDir)
	return dst, nil
}

func ensureArchiveDir(store Store, dir string) error {
	if fs, ok := store.(*FileStore); ok {
		return fs.mkdir(dir, true)
	}
	return os.MkdirAll(dir, 0o700)
}

func writeIngestSidecar(path string, rec IngestReceipt) error {
	raw, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(path, append(raw, '\n'), 0o600, nil)
}

func writeInboxDrainReceipt(store Store, stateDir string, result *InboxDrainResult) error {
	raw, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	mode := os.FileMode(0o600)
	var pub func(string) error
	if fs, ok := store.(*FileStore); ok {
		if fs.layout.Managed {
			mode = 0o640
		}
		if fs.publish != nil {
			pub = func(tmp string) error { return fs.publish(tmp, false) }
		}
	}
	return writeFileAtomic(filepath.Join(stateDir, InboxReceiptFileName), raw, mode, pub)
}

// pruneInboxArchive keeps the newest keep entries of dir (names start with a
// UTC timestamp, so name order is age order).
func pruneInboxArchive(dir string, keep int) {
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) <= keep {
		return
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	for _, n := range names[:len(names)-keep] {
		_ = os.RemoveAll(filepath.Join(dir, n))
	}
}
