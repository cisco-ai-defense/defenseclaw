// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package managed

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"

	"golang.org/x/sys/windows"
)

// RightsOnlyHeal is one standalone heal of a managed file whose access list
// changed while its bytes did not (GAP-2388): rights-only drift is healed
// when the content hash matches the record; content drift keeps the GAP-0651
// refusal.
type RightsOnlyHeal struct {
	// Path is the managed file and Label names it in messages.
	Path, Label string
	// Record is the SHA-256 (hex, with or without a "sha256:" prefix) of the
	// bytes DefenseClaw wrote at Path, read by the caller under Path's own
	// lock from a record only administrators can write. Empty means no
	// record: nothing is healed.
	Record string
	// Limit bounds the read of Path.
	Limit int64
	// Publish writes verified as a new file object at Path under Path's
	// canonical descriptor and replaces the name atomically, even when the
	// bytes equal the file's: the old object, and every handle opened on it
	// while it was writable, is left behind.
	Publish func(verified []byte) error
}

// ErrRightsOnlyContentDrift marks a drifted file whose bytes are not the ones
// its record keeps: it is content drift and keeps its refusal.
var ErrRightsOnlyContentDrift = errors.New("its content differs from DefenseClaw's record, so it is not healed")

// RightsOnlyHealAction names the heal in the repair event.
const RightsOnlyHealAction = "rights_only_heal"

// RightsOnlyHealed is one heal HealStandaloneRightsOnlyDrift made: the file,
// its label and the principal (or access list) the drift had let change it.
type RightsOnlyHealed struct {
	Path, Label, Removed string
}

var (
	rightsOnlyHealRecorderMu sync.Mutex
	rightsOnlyHealRecorder   func(RightsOnlyHealed)
)

// RecordRightsOnlyHeals sends every heal made until the returned function
// is called to record, after its repair line, so the caller can write it to
// its audit trail. A process runs one heal pass at a time.
func RecordRightsOnlyHeals(record func(RightsOnlyHealed)) (restore func()) {
	rightsOnlyHealRecorderMu.Lock()
	previous := rightsOnlyHealRecorder
	rightsOnlyHealRecorder = record
	rightsOnlyHealRecorderMu.Unlock()
	return func() {
		rightsOnlyHealRecorderMu.Lock()
		rightsOnlyHealRecorder = previous
		rightsOnlyHealRecorderMu.Unlock()
	}
}

// NoteRightsOnlyHeal sends h to the recorder RecordRightsOnlyHeals set, if
// any. HealStandaloneRightsOnlyDrift calls it for each heal.
func NoteRightsOnlyHeal(h RightsOnlyHealed) {
	rightsOnlyHealRecorderMu.Lock()
	record := rightsOnlyHealRecorder
	rightsOnlyHealRecorderMu.Unlock()
	if record != nil {
		record(h)
	}
}

// HealStandaloneRightsOnlyDrift heals h.Path when every one of these holds,
// and otherwise reports false and leaves the file as it is:
//   - the standalone profile refuses content drift (Secure Client keeps its
//     own repair);
//   - the token is elevated (the guardian's LocalSystem or an administrator;
//     never the gateway service, a user or a hook);
//   - the standalone walk's only objection is h.Path's own owner or access
//     list (StandaloneFileLeafDrift): a folder above it, a reparse point or a
//     second name is never healed;
//   - the file, opened without following a link and shared for reading only
//     (no writer may hold it open meanwhile), is one plain file whose SHA-256
//     is h.Record.
//
// The bytes read on that handle are what h.Publish writes, so a byte changed
// after the read is never published. After it the strict standalone check
// must pass, or the heal reports failure. A digest that differs returns an
// error wrapping ErrRightsOnlyContentDrift; the caller keeps its refusal.
func HealStandaloneRightsOnlyDrift(h RightsOnlyHeal) (bool, error) {
	label := h.Label
	if label == "" {
		label = "managed file"
	}
	if !StandaloneRefusesContentDrift() || h.Publish == nil || h.Limit <= 0 {
		return false, nil
	}
	leaf := rightsOnlyLeafDrift(h.Path, label)
	if leaf == nil || !rightsOnlyHealToken() {
		return false, nil
	}
	record := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(h.Record)), "sha256:")
	if !isSHA256Hex(record) {
		return false, nil
	}
	data, err := readRightsOnlyHealFile(h.Path, h.Limit)
	if err != nil {
		return false, fmt.Errorf("%s %s: not healed: %w", label, h.Path, err)
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != record {
		return false, fmt.Errorf("%s %s: %w", label, h.Path, ErrRightsOnlyContentDrift)
	}
	if err := h.Publish(data); err != nil {
		return false, fmt.Errorf("%s %s: write the recorded bytes again: %w", label, h.Path, err)
	}
	if err := rightsOnlyStrictCheck(h.Path, label); err != nil {
		return false, fmt.Errorf("%s %s: still untrusted after the heal: %w", label, h.Path, err)
	}
	removed := leaf.SID
	if removed == "" {
		removed = leaf.ACL
	}
	EmitResilienceEvent(MarkerRepair, map[string]string{
		"action":  RightsOnlyHealAction,
		"path":    h.Path,
		"removed": removed,
		"reason": "the file's access list let an account other than the administrators change it while its content " +
			"still matched DefenseClaw's record; a new file with the same bytes and the administrator-only access list " +
			"took its name",
	})
	NoteRightsOnlyHeal(RightsOnlyHealed{Path: h.Path, Label: label, Removed: removed})
	return true, nil
}

// rightsOnlyLeafDrift and rightsOnlyStrictCheck are the standalone walk's
// leaf verdict and strict check; tests whose temp folders the walk does not
// trust replace them with a judgement of the file's own descriptor.
var (
	rightsOnlyLeafDrift   = StandaloneFileLeafDrift
	rightsOnlyStrictCheck = ValidateTrustedFilePathStandalone
)

// rightsOnlyHealToken reports whether the effective token may heal: an
// elevated one. Tests replace it.
var rightsOnlyHealToken = func() bool {
	return windows.GetCurrentThreadEffectiveToken().IsElevated()
}

func isSHA256Hex(value string) bool {
	if len(value) != sha256.Size*2 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

// readRightsOnlyHealFile reads path on one handle that follows no link and
// shares reading only, after checking it is one plain file.
func readRightsOnlyHealFile(path string, limit int64) ([]byte, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	handle, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		if errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
			return nil, fmt.Errorf("another process holds it open for writing: %w", err)
		}
		return nil, err
	}
	file := os.NewFile(uintptr(handle), path)
	defer file.Close()
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		return nil, err
	}
	if info.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 {
		return nil, errors.New("it is not a plain file")
	}
	if info.NumberOfLinks != 1 {
		return nil, fmt.Errorf("it has %d names", info.NumberOfLinks)
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("it is larger than %d bytes", limit)
	}
	return data, nil
}
