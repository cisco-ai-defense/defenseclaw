//go:build windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/audit"
	"github.com/defenseclaw/defenseclaw/internal/hookcli"
	"github.com/defenseclaw/defenseclaw/internal/managed"
)

// Every rights-only heal (GAP-2388) is also an audit row: DefenseClaw
// replaced a managed security file whose access list another account could
// write. The process that heals (the guardian, Setup, an administrator's
// repair) saves the row as one administrator-only file in the guardian's
// state folder, and the guardian sends the files to the gateway, oldest
// first, at each check: Setup and a repair often run while the gateway is
// stopped, and a file outlives a guardian restart. A release before this one
// does not read these files; rows saved before a downgrade wait for the next
// upgrade, and the purge removes them with the state folder.
const (
	windowsRightsOnlyHealAuditPrefix   = "rights-only-heal-audit-"
	windowsRightsOnlyHealAuditSuffix   = ".json"
	windowsRightsOnlyHealAuditMaxFiles = 256
	windowsRightsOnlyHealAuditMaxBytes = 64 << 10
)

// Seams for tests.
var (
	windowsRightsOnlyHealAuditDir = func() (string, error) {
		roots, err := hookcli.WindowsManagedLayout.Roots(managed.ProfileStandalone)
		if err != nil {
			return "", err
		}
		return filepath.Join(roots.StateRoot, "hook-guardian"), nil
	}
	windowsRightsOnlyHealAuditWrite   = writeWindowsBundleAdminFile
	windowsRightsOnlyHealAuditTrusted = managed.WindowsAdminOnlyRecord
	windowsRightsOnlyHealAuditPost    = postWindowsManagedAuditEvent
	windowsRightsOnlyHealAuditNow     = time.Now
	windowsRightsOnlyHealAuditSeq     atomic.Uint64
)

// The guardian's delivery state.
var (
	windowsRightsOnlyHealAuditMu        sync.Mutex
	windowsRightsOnlyHealAuditFails     int
	windowsRightsOnlyHealAuditNext      time.Time
	windowsRightsOnlyHealAuditLastErr   string
	windowsRightsOnlyHealAuditRejects   = map[string]int{}
	windowsRightsOnlyHealAuditCompleted = map[string]struct{}{}
)

// windowsRightsOnlyHealAuditEvent is the audit row of one heal by actor.
func windowsRightsOnlyHealAuditEvent(actor string, h managed.RightsOnlyHealed, at time.Time) audit.Event {
	return audit.Event{
		Timestamp: at,
		Action:    string(audit.ActionRightsOnlyHeal),
		Target:    h.Path,
		Actor:     actor,
		Severity:  "HIGH",
		Details: fmt.Sprintf("The access list of %s (%s) let an account other than the administrators change it (%s) "+
			"while its content still matched DefenseClaw's record. DefenseClaw wrote the same content again as a new "+
			"file with the administrator-only access list.", h.Label, h.Path, h.Removed),
		Structured: map[string]any{"path": h.Path, "file": h.Label, "removed": h.Removed, "healed_by": actor},
	}
}

// saveWindowsRightsOnlyHealAudit saves the audit row of one heal for the
// guardian to send. A row it cannot save is logged.
func saveWindowsRightsOnlyHealAudit(actor string, h managed.RightsOnlyHealed) {
	at := windowsRightsOnlyHealAuditNow().UTC()
	dir, err := windowsRightsOnlyHealAuditDir()
	var data []byte
	if err == nil {
		data, err = json.Marshal(windowsRightsOnlyHealAuditEvent(actor, h, at))
	}
	if err == nil {
		if names := windowsRightsOnlyHealAuditFiles(dir); len(names) >= windowsRightsOnlyHealAuditMaxFiles {
			for _, name := range names[:len(names)-windowsRightsOnlyHealAuditMaxFiles+1] {
				_ = os.Remove(filepath.Join(dir, name))
			}
			managed.EmitResilienceEvent(managed.MarkerBoundary, map[string]string{
				"action": managed.RightsOnlyHealAction,
				"path":   dir,
				"reason": fmt.Sprintf("%d rights-only heal audit rows were waiting for the gateway; dropped the oldest", len(names)),
			})
		}
		name := fmt.Sprintf("%s%020d-%d-%020d%s", windowsRightsOnlyHealAuditPrefix, at.UnixNano(), os.Getpid(), windowsRightsOnlyHealAuditSeq.Add(1), windowsRightsOnlyHealAuditSuffix)
		err = windowsRightsOnlyHealAuditWrite(filepath.Join(dir, name), data)
	}
	if err != nil {
		managed.EmitResilienceEvent(managed.MarkerBoundary, map[string]string{
			"action": managed.RightsOnlyHealAction,
			"path":   h.Path,
			"reason": "the audit row of the heal could not be saved for the gateway: " + err.Error(),
		})
	}
}

// windowsRightsOnlyHealAuditFiles lists the saved rows in dir, oldest first
// (the names start with the time the row was made). A writer's temporary
// file is not a row.
func windowsRightsOnlyHealAuditFiles(dir string) []string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var names []string
	for _, entry := range entries {
		name := entry.Name()
		if entry.Type().IsRegular() && strings.HasPrefix(name, windowsRightsOnlyHealAuditPrefix) &&
			strings.HasSuffix(name, windowsRightsOnlyHealAuditSuffix) {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}

// windowsRightsOnlyHealAuditInvalid is a saved row the guardian removes:
// it is not a trusted rights-only heal row, and reading it again cannot
// change that.
type windowsRightsOnlyHealAuditInvalid struct{ reason string }

func (e windowsRightsOnlyHealAuditInvalid) Error() string { return e.reason }

// readWindowsRightsOnlyHealAudit reads one saved row: an administrator-only
// file, at most windowsRightsOnlyHealAuditMaxBytes, holding a rights-only
// heal event. A file that fails one of those checks is a
// windowsRightsOnlyHealAuditInvalid error; an error opening or reading it is
// returned as it is. The trust check opens the file for its attributes and
// descriptor only, which another process's sharing mode or byte-range lock
// does not refuse, so a file held by a scanner or backup tool is judged on
// its access list and only its read fails.
func readWindowsRightsOnlyHealAudit(path string) (audit.Event, error) {
	var event audit.Event
	if _, err := os.Lstat(path); err != nil {
		return event, err
	}
	if !windowsRightsOnlyHealAuditTrusted(path) {
		if _, err := os.Lstat(path); err != nil {
			return event, err
		}
		return event, windowsRightsOnlyHealAuditInvalid{"an account other than the administrators can change it"}
	}
	file, err := os.Open(path)
	if err != nil {
		return event, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, windowsRightsOnlyHealAuditMaxBytes+1))
	if err != nil {
		return event, err
	}
	if len(data) > windowsRightsOnlyHealAuditMaxBytes {
		return event, windowsRightsOnlyHealAuditInvalid{fmt.Sprintf("it is larger than %d bytes", windowsRightsOnlyHealAuditMaxBytes)}
	}
	if err := json.Unmarshal(data, &event); err != nil {
		return event, windowsRightsOnlyHealAuditInvalid{"it is not an audit row: " + err.Error()}
	}
	if event.Action != string(audit.ActionRightsOnlyHeal) {
		return event, windowsRightsOnlyHealAuditInvalid{fmt.Sprintf("it holds a %q row", event.Action)}
	}
	return event, nil
}

// deliverWindowsRightsOnlyHealAudit sends the saved rows to the gateway,
// oldest first, and stops at the first one it cannot send; the next try
// comes after a backoff (10 s, doubling to 5 min). A row the gateway refuses
// for good windowsHolderAuditMaxRejects times, or one that is not a trusted
// rights-only heal row, is removed with a log line. A row it cannot read
// (another process holds it: a sharing or lock violation) is kept for the
// next try after the backoff, and the rows after it are still sent. The
// guardian calls it after each check.
func deliverWindowsRightsOnlyHealAudit(stderr io.Writer) {
	if !windowsRightsOnlyHealAuditMu.TryLock() {
		return
	}
	defer windowsRightsOnlyHealAuditMu.Unlock()
	if windowsHeldSwapNow().Before(windowsRightsOnlyHealAuditNext) {
		return
	}
	dir, err := windowsRightsOnlyHealAuditDir()
	if err != nil {
		return
	}
	for name := range windowsRightsOnlyHealAuditCompleted {
		if _, err := os.Lstat(filepath.Join(dir, name)); errors.Is(err, fs.ErrNotExist) {
			delete(windowsRightsOnlyHealAuditCompleted, name)
		}
	}
	var failure, unread error
	for _, name := range windowsRightsOnlyHealAuditFiles(dir) {
		path := filepath.Join(dir, name)
		if _, completed := windowsRightsOnlyHealAuditCompleted[name]; completed {
			if err := os.Remove(path); err == nil || errors.Is(err, fs.ErrNotExist) {
				delete(windowsRightsOnlyHealAuditCompleted, name)
			} else {
				unread = err
			}
			continue
		}
		event, err := readWindowsRightsOnlyHealAudit(path)
		var invalid windowsRightsOnlyHealAuditInvalid
		switch {
		case errors.As(err, &invalid):
			if removeErr := os.Remove(path); removeErr == nil || errors.Is(removeErr, fs.ErrNotExist) {
				fmt.Fprintf(stderr, "[hook-guardian] warn: removed the rights-only heal audit row %s, which it cannot send: %v\n", path, err)
			} else {
				unread = removeErr
			}
			continue
		case errors.Is(err, fs.ErrNotExist):
			continue
		case err != nil:
			unread = err
			continue
		}
		if failure = windowsRightsOnlyHealAuditPost(event); failure == nil {
			windowsRightsOnlyHealAuditCompleted[name] = struct{}{}
			if removeErr := os.Remove(path); removeErr == nil || errors.Is(removeErr, fs.ErrNotExist) {
				delete(windowsRightsOnlyHealAuditCompleted, name)
			} else {
				unread = removeErr
			}
			delete(windowsRightsOnlyHealAuditRejects, name)
			continue
		}
		var refusal windowsHolderAuditRefusal
		if errors.As(failure, &refusal) && refusal.permanent() {
			if windowsRightsOnlyHealAuditRejects[name]++; windowsRightsOnlyHealAuditRejects[name] >= windowsHolderAuditMaxRejects {
				refusals := windowsRightsOnlyHealAuditRejects[name]
				postErr := failure
				windowsRightsOnlyHealAuditCompleted[name] = struct{}{}
				if removeErr := os.Remove(path); removeErr == nil || errors.Is(removeErr, fs.ErrNotExist) {
					delete(windowsRightsOnlyHealAuditCompleted, name)
					fmt.Fprintf(stderr, "[hook-guardian] warn: dropped the rights-only heal audit row for %s (%s): the gateway refused it %d times (%v)\n",
						event.Target, event.Timestamp.Format(time.RFC3339), refusals, postErr)
				} else {
					unread = removeErr
				}
				delete(windowsRightsOnlyHealAuditRejects, name)
				failure = nil
				continue
			}
		}
		break
	}
	if failure == nil {
		failure = unread
	}
	if failure == nil {
		windowsRightsOnlyHealAuditFails, windowsRightsOnlyHealAuditNext, windowsRightsOnlyHealAuditLastErr = 0, time.Time{}, ""
		return
	}
	windowsRightsOnlyHealAuditFails++
	windowsRightsOnlyHealAuditNext = windowsHeldSwapNow().Add(windowsHeldSwapDelay(windowsRightsOnlyHealAuditFails))
	if text := failure.Error(); text != windowsRightsOnlyHealAuditLastErr {
		windowsRightsOnlyHealAuditLastErr = text
		fmt.Fprintf(stderr, "[hook-guardian] warn: could not record the rights-only heal audit row (it is kept and retried): %v\n", failure)
	}
}
