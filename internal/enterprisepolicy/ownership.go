// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package enterprisepolicy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/lazyregexp"
)

const (
	ownershipSchemaVersion   = 1
	secureClientCoworkRecord = "secure-client-cowork"
)

// Flapping: this many rewrites of an owned file within the window means a
// second writer (an MDM template, config management) keeps replacing it.
const (
	flapThreshold = 3
	flapWindow    = 24 * time.Hour
	flapKeep      = 10
)

// ownershipRecord remembers what DefenseClaw changed in one vendor file so
// removal can restore the administrator's exact preimage.
type ownershipRecord struct {
	SchemaVersion   int      `json:"schema_version"`
	Connector       string   `json:"connector"`
	Path            string   `json:"path"`
	PreimageExisted bool     `json:"preimage_existed"`
	Preimage        []byte   `json:"preimage,omitempty"`
	PreimageSHA256  string   `json:"preimage_sha256"`
	PostimageSHA256 string   `json:"postimage_sha256"`
	CreatedDirs     []string `json:"created_dirs,omitempty"`
	Rewrites        []string `json:"rewrites,omitempty"`
	UpdatedAt       string   `json:"updated_at"`
	// OwnedKeys names the values DefenseClaw added to a shared policy
	// store it does not own whole (the VS Code device policies).
	OwnedKeys []string `json:"owned_keys,omitempty"`
	// RestoredAt is when DefenseClaw last wrote the file back after
	// another writer changed or removed it (Linux and macOS). An agent
	// session open through that change can keep what it loaded then.
	RestoredAt string `json:"restored_at,omitempty"`
}

var recordNamePattern = lazyregexp.New(`^[a-z][a-z0-9_-]{0,63}$`)

func recordPath(opts Options, connector string) (string, error) {
	if opts.StateDir == "" {
		return "", errors.New("enterprise policy: ownership state directory is required")
	}
	if !recordNamePattern.MatchString(connector) {
		return "", fmt.Errorf("enterprise policy: invalid connector name %q", connector)
	}
	return filepath.Join(opts.StateDir, connector+".json"), nil
}

func loadRecord(opts Options, connector string) (*ownershipRecord, error) {
	path, err := recordPath(opts, connector)
	if err != nil {
		return nil, err
	}
	data, _, exists, err := readRecordFile(path)
	if err != nil || !exists {
		return nil, err
	}
	return decodeRecord(path, connector, data)
}

// recordFileLimit bounds an ownership record, which holds a preimage.
const recordFileLimit = 2 * policyFileLimit

// readRecordFile returns the bytes of the ownership record file at path and
// the identity of the file they were read from (exists false: no record).
func readRecordFile(path string) ([]byte, os.FileInfo, bool, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil, false, nil
	}
	if err != nil {
		return nil, nil, false, err
	}
	if !info.Mode().IsRegular() {
		return nil, nil, false, fmt.Errorf("%s is not a regular file", path)
	}
	file, err := openNoFollow(path)
	if err != nil {
		return nil, nil, false, err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil {
		return nil, nil, false, err
	}
	data, err := readBounded(file, recordFileLimit)
	if err != nil {
		return nil, nil, false, err
	}
	return data, opened, true, nil
}

// decodeRecord decodes the ownership record of connector read from path.
func decodeRecord(path, connector string, data []byte) (*ownershipRecord, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var record ownershipRecord
	if err := decoder.Decode(&record); err != nil {
		return nil, fmt.Errorf("decode %s: %w", path, err)
	}
	if record.SchemaVersion != ownershipSchemaVersion || record.Connector != connector {
		return nil, fmt.Errorf("%s is not a %s ownership record", path, connector)
	}
	if record.PreimageExisted && sha256Hex(record.Preimage) != record.PreimageSHA256 {
		return nil, fmt.Errorf("%s preimage digest does not match its bytes", path)
	}
	return &record, nil
}

func saveRecord(opts Options, record *ownershipRecord) error {
	path, err := recordPath(opts, record.Connector)
	if err != nil {
		return err
	}
	if err := ensurePrivateDir(opts.StateDir); err != nil {
		return err
	}
	record.SchemaVersion = ownershipSchemaVersion
	record.UpdatedAt = opts.now().Format(time.RFC3339)
	data, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		return err
	}
	return atomicWrite(opts, path, append(data, '\n'), false)
}

func deleteRecord(opts Options, connector string) error {
	path, err := recordPath(opts, connector)
	if err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// reservedDropIn reports whether the record names a drop-in whose file
// name DefenseClaw reserves for itself: 90-defenseclaw.json for the Claude
// Code hooks. Once the record says DefenseClaw
// published it, the file is DefenseClaw's whatever bytes it holds. A copy
// someone edited (hook paths pointed at another folder or binary name) is
// tamper that the next publish repairs, never the administrator's preimage,
// and removal deletes it. Ownership is never read from the shape of the hook
// commands inside, which an edit can change: an edited copy recorded as
// administrator content was restored by uninstall --purge, so every Claude
// Code call ran a missing hook (GAP-1099). Administrator settings belong in
// another drop-in, which DefenseClaw never touches. Copilot can share its
// drop-in with independent handlers, which its surgical strip preserves.
// On Linux and macOS the Claude Code version floor drop-in is reserved the
// same way (claudeFloorKeptWhole); the Windows floor keeps its own rule, where
// a changed floor is the administrator's.
func reservedDropIn(opts Options, connector string) bool {
	return connector == ConnectorClaudeCode || connector == secureClientCoworkRecord ||
		connector == claudeVersionFloorRecord && opts.goos() != "windows"
}

// keepsRecordedPreimage reports whether a publish over a file changed since
// DefenseClaw last wrote it keeps the recorded preimage: a reserved drop-in
// keeps the preimage of its first publish, and the Codex requirements file
// keeps it unless the publish adopts administrator edits (codexAdminText).
func keepsRecordedPreimage(opts Options, connector string, record *ownershipRecord, path string) bool {
	if !publishedByRecord(record, path) {
		return false
	}
	return reservedDropIn(opts, connector) || (connector == codexConnector && !opts.AdoptAdministratorEdits)
}

// publishedByRecord reports whether record says DefenseClaw published path.
func publishedByRecord(record *ownershipRecord, path string) bool {
	return record != nil && record.Path == path && record.PostimageSHA256 != ""
}

// stripFunc removes DefenseClaw-owned content from one vendor file. It
// returns the administrator's remaining bytes and whether any DefenseClaw
// content was found. With nothing owned it must return current unchanged,
// so a file DefenseClaw never touched is never re-encoded.
type stripFunc func(current []byte) (admin []byte, owned bool, err error)

// wholeFileStrip is the stripFunc of a file DefenseClaw owns entirely (its
// 90-defenseclaw.json drop-ins, the Cursor PowerShell adapter): a file that
// carries DefenseClaw's entries is DefenseClaw's, and any other content
// under that name belongs to someone else and is left alone.
func wholeFileStrip(isOwned func([]byte) bool) stripFunc {
	return func(current []byte) ([]byte, bool, error) {
		if isOwned(current) {
			return nil, true, nil
		}
		return current, false, nil
	}
}

// blank reports whether data holds no content worth restoring. An empty
// JSON drop-in is not valid JSON (Claude Code refuses to start with one),
// so blank administrator content means "no file".
func blank(data []byte) bool {
	return len(bytes.TrimSpace(data)) == 0
}

// capturePreimage records what the administrator, not DefenseClaw, keeps in
// path: the current bytes with DefenseClaw's content stripped. A file that
// held only DefenseClaw content (an admin-deployed `policy export`, a file
// left by a crash before the record was saved) has no preimage, so removal
// never puts DefenseClaw's hooks or lock back.
func (r *ownershipRecord) capturePreimage(current []byte, exists bool, strip stripFunc) error {
	r.PreimageExisted, r.Preimage, r.PreimageSHA256 = false, nil, ""
	if !exists {
		return nil
	}
	admin, _, err := strip(current)
	if err != nil {
		return err
	}
	if blank(admin) {
		return nil
	}
	r.PreimageExisted = true
	r.Preimage = append([]byte(nil), admin...)
	r.PreimageSHA256 = sha256Hex(admin)
	return nil
}

// keepCopilotPreimageThroughMalformed retains the last parseable hooks when
// a published drop-in is damaged. Independent root values added alongside
// the damage can still be recovered without restoring the broken hooks.
func (r *ownershipRecord) keepCopilotPreimageThroughMalformed(current []byte) error {
	doc, err := decodeOrderedObject(current)
	if err != nil {
		return nil
	}
	admin := newObject()
	if r.PreimageExisted {
		admin, err = decodeOrderedObject(r.Preimage)
		if err != nil {
			return nil // preserve an original malformed preimage byte for byte
		}
	} else {
		admin.set("version", json.Number("1"))
	}
	changed := false
	for _, key := range doc.keys {
		if key == "version" || key == "hooks" {
			continue
		}
		value, _ := doc.get(key)
		old, present := admin.get(key)
		if !present || !reflect.DeepEqual(old, value) {
			admin.set(key, value)
			changed = true
		}
	}
	if !changed {
		return nil
	}
	data, err := encodeOrdered(admin)
	if err != nil {
		return err
	}
	r.PreimageExisted = true
	r.Preimage = data
	r.PreimageSHA256 = sha256Hex(data)
	return nil
}

// noteRewrite records that the owned entries were found missing from a
// file DefenseClaw had written; it returns how many rewrites happened in
// the flap window.
func (r *ownershipRecord) noteRewrite(now time.Time) int {
	r.Rewrites = append(r.Rewrites, now.Format(time.RFC3339))
	if len(r.Rewrites) > flapKeep {
		r.Rewrites = r.Rewrites[len(r.Rewrites)-flapKeep:]
	}
	count := 0
	for _, stamp := range r.Rewrites {
		when, err := time.Parse(time.RFC3339, stamp)
		if err == nil && now.Sub(when) <= flapWindow {
			count++
		}
	}
	return count
}

// flapConflict reports a second writer that keeps replacing a file
// DefenseClaw owns. The Claude Code version floor drop-in never gets here: a
// floor file that changed is the administrator's, and DefenseClaw does not
// rewrite it.
func flapConflict(goos string, state *State, connector, path string, count int) {
	if count >= flapThreshold {
		state.conflict("another writer replaced %s %d times in 24h and removed DefenseClaw's hooks each time; if an MDM or configuration tool owns this file, set enterprise.machine_policy.connectors.%s.ownership: verify_only and deploy the output of %s through that tool",
			path, count, connector, policyExportCommand(goos, "--connector", connector))
	}
}

// errPublishedDirExposes is the error of a directory above a published file
// that restorePublishedDirs (Unix) leaves as it is: the access users need to reach
// DefenseClaw's file would also reach an administrator's other files there.
var errPublishedDirExposes = errors.New("cannot restore user access to machine policy")

// publishWithRecord writes rendered when it differs from current and keeps
// the ownership record in sync. It returns whether the file changed.
// alsoCreated names directories the caller created for this file (a
// vendor directory that replaced a planted object), recorded like the ones
// the write creates so removal deletes them when empty.
//
// The preimage follows the administrator: whenever the file on disk is not
// what DefenseClaw last wrote (someone edited, replaced or deleted it), the
// administrator content of that version replaces the recorded preimage
// before DefenseClaw merges into it. Otherwise a reconcile would fold the
// edit into the postimage and removal would restore the stale install-time
// preimage, dropping the edit (or resurrecting deleted content). The Codex
// requirements file is the exception: only a publish that adopts
// administrator edits (reconcile) takes the edited text; any other publish
// puts the recorded text back (codexAdminText), so the preimage stays too.
func publishWithRecord(opts Options, connector, path string, current []byte, exists bool, rendered []byte, ownedWasPresent bool, strip stripFunc, state *State, alsoCreated ...string) (bool, error) {
	record, err := loadRecord(opts, connector)
	if err != nil {
		return false, err
	}
	outside := false
	switch {
	case record == nil || record.Path != path:
		record = &ownershipRecord{Connector: connector, Path: path}
		if err := record.capturePreimage(current, exists, strip); err != nil {
			return false, err
		}
	case !exists || sha256Hex(current) != record.PostimageSHA256:
		outside = record.PostimageSHA256 != ""
		if record.PostimageSHA256 != "" && exists && !ownedWasPresent {
			flapConflict(opts.goos(), state, connector, path, record.noteRewrite(opts.now()))
		}
		// A reserved drop-in keeps the preimage of its first publish.
		// Copilot's shared drop-in follows parseable administrator edits,
		// but broken hooks in a previously published file are damage to
		// repair, not a new administrator preimage for removal.
		if connector == copilotConnector && publishedByRecord(record, path) && exists && copilotPostPublicationMalformed(current) {
			if err := record.keepCopilotPreimageThroughMalformed(current); err != nil {
				return false, err
			}
		} else if !keepsRecordedPreimage(opts, connector, record, path) {
			if err := record.capturePreimage(current, exists, strip); err != nil {
				return false, err
			}
		}
	}
	record.CreatedDirs = appendUnique(record.CreatedDirs, alsoCreated...)
	changed := !exists || !bytes.Equal(current, rendered)
	if !changed {
		// Same bytes, but a mode or owner an agent may not be able to read
		// through (an administrator's chmod 0600): write it again, which
		// restores both.
		if problem := publishedFileProblem(opts, path); problem != "" {
			changed = true
			state.detail("restored %s to mode 0644 and administrator ownership (it had %s)", path, problem)
		}
	}
	if changed {
		created, err := writePolicyFileOver(opts, path, state.policyFileBase(opts, path, exists, current), rendered)
		record.CreatedDirs = appendUnique(record.CreatedDirs, created...)
		if err != nil {
			return false, err
		}
		if outside && opts.goos() != "windows" {
			record.RestoredAt = opts.now().UTC().Format(time.RFC3339)
		}
	}
	// A directory above the file that users cannot list or pass (an
	// administrator's chmod 0700) hides the policy from every agent; one
	// another account can write lets it change the policy (GAP-0410).
	dirsRestored := false
	problem, writeProblem := publishedDirProblem(opts, path), publishedDirWriteProblem(opts, path)
	if problem != "" || writeProblem != "" {
		restored, err := restorePublishedDirs(opts, path)
		if errors.Is(err, errPublishedDirExposes) {
			// The administrator restricts or moves those files; the
			// connector is not covered until then.
			state.conflict("%v", err)
			err = nil
		}
		if err != nil {
			return changed, err
		}
		if len(restored) > 0 {
			dirsRestored = true
			if problem != "" {
				state.detail("restored user access through %s to %s (%s)", strings.Join(restored, ", "), path, problem)
			}
			if writeProblem != "" {
				state.detail("took write away from other accounts on %s above %s (%s)", strings.Join(restored, ", "), path, writeProblem)
			}
		}
	}
	record.PostimageSHA256 = sha256Hex(rendered)
	if err := saveRecord(opts, record); err != nil {
		return changed || dirsRestored, err
	}
	return changed || dirsRestored, nil
}

// ownershipRecordNames lists the ownership records connector's machine
// policy can hold.
func ownershipRecordNames(opts Options, connector string) []string {
	names := []string{connector}
	if connector == ConnectorCursor && opts.goos() == "windows" {
		names = append(names, cursorAdapterRecord)
	}
	if connector == ConnectorClaudeCode {
		names = append(names, claudeVersionFloorRecord)
	}
	if connector == ConnectorCopilot {
		names = append(names, vscodePolicyRecord)
	}
	if connector == ConnectorDevinCascade {
		names = append(names, devinCascadeLegacyRecord)
	}
	return names
}

// verifyPublishedFiles reports, as drift, each policy file DefenseClaw
// published for connector (named by an ownership record) whose mode or
// owner changed since: agents may not be able to read it, and the next
// publish restores it. A file an administrator also edited is checked too:
// the publish merges into it and rewrites it with the published mode, and a
// 0600 file hides intact hooks from every user (GAP-1485). Only the Claude
// Code version floor drop-in is skipped once changed: on Windows it is then
// the administrator's and DefenseClaw no longer writes it; on Linux and macOS
// its digest drift is reported and the next publish restores it
// (claudeFloorKeptWhole). Only ownership: merge
// publishes, so only it is checked.
func verifyPublishedFiles(opts Options, connector string, state *State) {
	if opts.PolicyFor(connector).Ownership != config.MachinePolicyOwnershipMerge {
		return
	}
	dirsReported := map[string]bool{}
	for _, name := range ownershipRecordNames(opts, connector) {
		record, err := loadRecord(opts, name)
		if err != nil || record == nil {
			continue
		}
		current, exists, err := readPolicyFile(opts, record.Path)
		if err != nil || !exists || (name == claudeVersionFloorRecord && sha256Hex(current) != record.PostimageSHA256) {
			continue
		}
		if problem := publishedFileProblem(opts, record.Path); problem != "" {
			state.Drift = true
			state.conflict("%s has %s; DefenseClaw publishes it with mode 0644, owned by root, so every user's agent can read it; the next lifecycle run that applies changes (ensure, repair or reconcile) restores it", record.Path, problem)
		}
		if problem := publishedDirProblem(opts, record.Path); problem != "" && !dirsReported[problem] {
			dirsReported[problem] = true
			state.Drift = true
			state.conflict("users cannot read %s: %s, so their agents run without DefenseClaw's machine policy there; DefenseClaw keeps the directories above the files it publishes accessible, and the hook guardian or the next lifecycle run that applies changes (ensure, repair or reconcile) restores them", record.Path, problem)
		}
		if problem := publishedDirWriteProblem(opts, record.Path); problem != "" && !dirsReported[problem] {
			dirsReported[problem] = true
			state.Drift = true
			state.conflict("other accounts can write a directory above %s: %s, so they can add or replace machine policy there; DefenseClaw keeps the directories above the files it publishes writable by administrators only, and the hook guardian or the next lifecycle run that applies changes (ensure, repair or reconcile) takes that write away", record.Path, problem)
		}
	}
	state.finish()
}

// RestorePublishedPolicyDirs gives the directories above every policy file
// DefenseClaw publishes (ownership: merge) back the access users need to
// read it, and takes the write of other accounts away (restorePublishedDirs). The hook guardian runs it on each pass, so an administrator's
// chmod 0700 of /etc/claude-code/managed-settings.d does not leave Claude
// Code without managed settings until the next repair (GAP-0913). It returns
// the directories it changed.
func RestorePublishedPolicyDirs(opts Options) ([]string, error) {
	var restored []string
	var errs []error
	for _, name := range append(targetNames(), companionNames()...) {
		if opts.PolicyFor(name).Ownership != config.MachinePolicyOwnershipMerge {
			continue
		}
		for _, recordName := range ownershipRecordNames(opts, name) {
			record, err := loadRecord(opts, recordName)
			if err != nil || record == nil {
				continue
			}
			if _, err := os.Lstat(platformPath(opts, record.Path)); err != nil {
				continue
			}
			dirs, err := restorePublishedDirs(opts, record.Path)
			restored = appendUnique(restored, dirs...)
			if err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", record.Path, err))
			}
		}
	}
	return restored, errors.Join(errs...)
}

// restoreOrStrip removes DefenseClaw's content from path. When the file is
// exactly what DefenseClaw last wrote, the recorded administrator content
// is restored byte for byte (or the file removed when there was none);
// otherwise strip is applied to the current bytes so later administrator
// edits survive. A file without DefenseClaw content is never rewritten or
// deleted, and a file left with nothing but DefenseClaw content is removed,
// never truncated to an empty (unparsable) policy file.
//
// wholeFile marks a drop-in DefenseClaw owns entirely. Without an ownership
// record such a file was deployed by the administrator (for example the
// `policy export` output under verify_only), so it is left in place.
func restoreOrStrip(opts Options, connector, path string, strip stripFunc, wholeFile bool, state *State) error {
	record, err := loadRecord(opts, connector)
	if err != nil {
		return err
	}
	recordedPath := path
	if record != nil && record.Path != "" {
		recordedPath = record.Path
	}
	if folder, ok := opts.unprotectedFolderOf(recordedPath); ok {
		return restoreOrStripUnprotected(opts, connector, record, strip, folder, state)
	}
	current, exists, err := readPolicyFile(opts, path)
	var untrusted *untrustedPolicyFileError
	if errors.As(err, &untrusted) && opts.removing && opts.goos() == "windows" && reclaimRefusesContentDrift() {
		return keepUntrustedRecordedFile(opts, connector, record, path, untrusted, state)
	}
	if err != nil {
		return err
	}
	// Every write and removal below is of this read: a save another writer
	// makes meanwhile is kept, and the caller renders again (GAP-0896).
	base := policyFileBase{exists: exists, data: current, owned: reservedDropIn(opts, connector)}
	switch {
	case !exists:
	case record == nil && wholeFile:
		state.detail("left %s in place: DefenseClaw has no record of writing it", path)
	case record != nil && record.Path == path && sha256Hex(current) == record.PostimageSHA256,
		reservedDropIn(opts, connector) && publishedByRecord(record, path):
		var admin []byte
		if record.PreimageExisted {
			// Records written before preimages were stripped can hold
			// DefenseClaw's own entries; never restore those.
			if admin, _, err = strip(record.Preimage); err != nil {
				return err
			}
		}
		if blank(admin) {
			if err := removePolicyFileOver(opts, path, base); err != nil {
				return err
			}
			if sha256Hex(current) != record.PostimageSHA256 {
				state.detail("removed %s, DefenseClaw's drop-in (it was changed after DefenseClaw wrote it)", path)
			} else {
				state.detail("removed %s (it held no administrator content besides DefenseClaw's)", path)
			}
		} else {
			if _, err := writePolicyFileOver(opts, path, base, admin); err != nil {
				return err
			}
			state.detail("restored the administrator content of %s", path)
		}
		state.Changed = true
	default:
		admin, owned, err := strip(current)
		if err != nil {
			if record == nil {
				// No record says DefenseClaw ever wrote this file, and its
				// content cannot be parsed: it is its owner's to fix.
				state.detail("left %s unchanged: %v", path, err)
				break
			}
			return err
		}
		switch {
		case !owned:
			if record != nil {
				state.detail("%s no longer holds DefenseClaw entries; left it unchanged", path)
			}
		case blank(admin):
			if err := removePolicyFileOver(opts, path, base); err != nil {
				return err
			}
			state.Changed = true
			state.detail("removed %s (only DefenseClaw content remained)", path)
		default:
			if _, err := writePolicyFileOver(opts, path, base, admin); err != nil {
				return err
			}
			state.Changed = true
			state.detail("%s changed after DefenseClaw wrote it; removed only DefenseClaw entries", path)
		}
	}
	if record != nil {
		removeRecordedCreatedDirs(opts, record, state, false)
	}
	return deleteRecord(opts, connector)
}

// removeRecordedCreatedDirs removes the folders DefenseClaw created for a
// record that are still empty. Deepest first: a directory recorded later can
// be the parent of one recorded earlier. With trustedParents (a vendor folder
// that does not protect the file, restoreOrStripUnprotected) a folder whose
// parent an untrusted account can change is left, since removal there is not
// DefenseClaw's to do (g582 round 9 L3).
func removeRecordedCreatedDirs(opts Options, record *ownershipRecord, state *State, trustedParents bool) {
	dirs := append([]string(nil), record.CreatedDirs...)
	sort.SliceStable(dirs, func(i, j int) bool { return len(dirs[i]) > len(dirs[j]) })
	for _, dir := range dirs {
		if trustedParents && !opts.SkipTrustChecks {
			if err := validateTrustedAncestors(opts, platformPath(opts, dir)); err != nil {
				state.detail("left %s in place: %v", dir, err)
				continue
			}
		}
		if err := removeDirIfEmpty(opts, dir); err != nil {
			state.detail("left %s in place: %v", dir, err)
		}
	}
}

// keepUntrustedRecordedFile is the removal of a recorded policy file that
// another account owns or can change (Windows standalone, GAP-0761): the
// bytes may no longer be DefenseClaw's or the administrator's, so the
// uninstall never writes through the file. It leaves it byte for byte, drops
// DefenseClaw's record, removes the empty folders DefenseClaw created, and
// warns once: the file may still hold DefenseClaw's hook entries, which now
// name programs the uninstall removed, what the agent does with them, and how
// to take the account's entry off the file and the hook entries out of it.
// Failing the uninstall instead would keep DefenseClaw's services and its
// binaries only to protect nothing it still claims.
func keepUntrustedRecordedFile(opts Options, connector string, record *ownershipRecord, path string, untrusted *untrustedPolicyFileError, state *State) error {
	state.detail("left %s as it is: %v", path, untrusted.err)
	state.warn("%s was left byte for byte because another account can change it: %v. It may still hold DefenseClaw's hook entries, "+
		"which now name programs this uninstall removed; the agent runs them at its next tool call, the program is not there, and "+
		"depending on the agent the call fails or is blocked until they are gone. To finish: remove that account's access entry "+
		"(the Fix command in this message), check the file, then delete the entries whose command names DefenseClaw's hook "+
		"(defenseclaw-hook.exe), or restore the file from a backup", path, untrusted.err)
	if record != nil {
		removeRecordedCreatedDirs(opts, record, state, true)
	}
	return deleteRecord(opts, connector)
}

// restoreOrStripUnprotected is restoreOrStrip for a recorded file in a
// vendor folder DefenseClaw did not create and that does not protect it
// (Windows, case c; g582 review 7 S1). The removal neither takes the folder
// over nor fails closed on it. It works only on a file it can trust: a
// regular single-link file only SYSTEM, Administrators and TrustedInstaller
// own and can change. Such a file that is still byte for byte what DefenseClaw
// wrote gets the administrator's original back, or goes. One that an
// administrator changed since has DefenseClaw's entries stripped and the
// rest kept, as for any trusted file (g582 round 9 L4). A file it cannot trust
// is left as it is, since its content may no longer be DefenseClaw's or the
// administrator's, and the warning says that its DefenseClaw hook entries now
// name binaries the uninstall removed and how to take them out. Either way
// DefenseClaw's record goes, and one warning names the folder and the fix.
func restoreOrStripUnprotected(opts Options, connector string, record *ownershipRecord, strip stripFunc, folder unprotectedVendorFolder, state *State) error {
	if record == nil {
		return nil
	}
	path := record.Path
	current, exists, why := readUnprotectedRecordedFile(opts, path)
	outcome := ""
	// staleEntries: the file stays and may still hold DefenseClaw's entries.
	staleEntries := false
	switch {
	case why != "":
		outcome = fmt.Sprintf("left %s as it is (%s)", path, why)
		staleEntries = true
	case !exists:
		outcome = fmt.Sprintf("%s is already gone", path)
	case sha256Hex(current) != record.PostimageSHA256:
		admin, owned, err := strip(current)
		base := policyFileBase{exists: true, data: current}
		switch {
		case err != nil:
			outcome = fmt.Sprintf("left %s as it is (it changed after DefenseClaw wrote it and cannot be read: %v)", path, err)
			staleEntries = true
		case !owned:
			outcome = fmt.Sprintf("%s no longer holds DefenseClaw entries; left it unchanged", path)
		case blank(admin):
			if err := removePolicyFileOver(opts, path, base); err != nil {
				return err
			}
			outcome = fmt.Sprintf("removed %s (only DefenseClaw content remained)", path)
			state.Changed = true
		default:
			if err := atomicWriteOver(opts, platformPath(opts, path), base, admin); err != nil {
				return err
			}
			outcome = fmt.Sprintf("%s changed after DefenseClaw wrote it; removed only DefenseClaw entries", path)
			state.Changed = true
		}
	default:
		var admin []byte
		if record.PreimageExisted {
			stripped, _, err := strip(record.Preimage)
			if err != nil {
				return err
			}
			admin = stripped
		}
		base := policyFileBase{exists: true, data: current}
		if blank(admin) {
			if err := removePolicyFileOver(opts, path, base); err != nil {
				return err
			}
			outcome = fmt.Sprintf("removed %s, DefenseClaw's file", path)
		} else {
			if err := atomicWriteOver(opts, platformPath(opts, path), base, admin); err != nil {
				return err
			}
			outcome = fmt.Sprintf("restored the administrator content of %s", path)
		}
		state.Changed = true
	}
	state.detail("%s", outcome)
	// The folders DefenseClaw itself created above the vendor's folder go as
	// they do for any record, when their own parents are trusted.
	removeRecordedCreatedDirs(opts, record, state, true)
	stale := ""
	if staleEntries {
		stale = fmt.Sprintf(" DefenseClaw's hook entries in %s now name binaries the uninstall removed: delete the "+
			"entries whose command names DefenseClaw's hook (after the commands below) or restore the file from a backup.", path)
	}
	state.warn("%s; the uninstall %s and dropped DefenseClaw's record without taking the folder over.%s "+
		"To protect the folder, from an elevated prompt run %s", folder.reason, outcome, stale, folder.fix)
	return deleteRecord(opts, connector)
}

func appendUnique(list []string, values ...string) []string {
	for _, value := range values {
		found := false
		for _, existing := range list {
			if existing == value {
				found = true
				break
			}
		}
		if !found {
			list = append(list, value)
		}
	}
	return list
}
