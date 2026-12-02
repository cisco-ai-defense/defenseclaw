//go:build windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/audit"
	"github.com/defenseclaw/defenseclaw/internal/managed"
	"golang.org/x/sys/windows"
)

// rightsOnlyHealAuditFixture points the heal's audit rows at a temp folder,
// trusts the files there, and records each post.
func rightsOnlyHealAuditFixture(t *testing.T) (string, *[]audit.Event, *error) {
	t.Helper()
	dir := t.TempDir()
	prevDir, prevWrite, prevTrusted, prevPost := windowsRightsOnlyHealAuditDir, windowsRightsOnlyHealAuditWrite,
		windowsRightsOnlyHealAuditTrusted, windowsRightsOnlyHealAuditPost
	prevNow := windowsHeldSwapNow
	t.Cleanup(func() {
		windowsRightsOnlyHealAuditDir, windowsRightsOnlyHealAuditWrite = prevDir, prevWrite
		windowsRightsOnlyHealAuditTrusted, windowsRightsOnlyHealAuditPost = prevTrusted, prevPost
		windowsHeldSwapNow = prevNow
		windowsRightsOnlyHealAuditFails, windowsRightsOnlyHealAuditNext, windowsRightsOnlyHealAuditLastErr = 0, time.Time{}, ""
		windowsRightsOnlyHealAuditRejects = map[string]int{}
	})
	windowsRightsOnlyHealAuditFails, windowsRightsOnlyHealAuditNext, windowsRightsOnlyHealAuditLastErr = 0, time.Time{}, ""
	windowsRightsOnlyHealAuditRejects = map[string]int{}
	windowsRightsOnlyHealAuditDir = func() (string, error) { return dir, nil }
	windowsRightsOnlyHealAuditWrite = func(path string, data []byte) error { return os.WriteFile(path, data, 0o600) }
	windowsRightsOnlyHealAuditTrusted = func(string) bool { return true }
	var posted []audit.Event
	var failure error
	windowsRightsOnlyHealAuditPost = func(event audit.Event) error {
		if failure != nil {
			return failure
		}
		posted = append(posted, event)
		return nil
	}
	return dir, &posted, &failure
}

// rel-1-0-10 GAP-2388: each rights-only heal is a HIGH rights-only-heal audit
// row naming the file, the principal the drift let in and the healer. The
// healing process saves it; the guardian sends the saved rows oldest first
// and removes each one the gateway took.
func TestGAP2388RightsOnlyHealWritesAnAuditRow(t *testing.T) {
	dir, posted, _ := rightsOnlyHealAuditFixture(t)
	managed.MarkStandaloneLifecycleProcess()
	t.Cleanup(managed.UnmarkStandaloneLifecycleProcess)
	claude, codex, config := windowsRightsOnlyHealClaude, windowsRightsOnlyHealCodex, windowsRightsOnlyHealConfig
	t.Cleanup(func() {
		windowsRightsOnlyHealClaude, windowsRightsOnlyHealCodex, windowsRightsOnlyHealConfig = claude, codex, config
	})
	dropIn := `C:\ProgramData\ClaudeCode\managed-settings.d\90-defenseclaw.json`
	windowsRightsOnlyHealClaude = func() (bool, error) {
		managed.NoteRightsOnlyHeal(managed.RightsOnlyHealed{Path: dropIn, Label: "Claude Code managed policy drop-in", Removed: "S-1-5-32-545"})
		time.Sleep(2 * time.Millisecond)
		managed.NoteRightsOnlyHeal(managed.RightsOnlyHealed{Path: dropIn + ".second", Label: "second", Removed: "S-1-1-0"})
		return true, nil
	}
	windowsRightsOnlyHealCodex = func(string) (bool, error) { return false, nil }
	windowsRightsOnlyHealConfig = func(string, func() managedConfigOwnership) (bool, error) { return false, nil }

	healWindowsStandaloneRightsOnlyDrift(windowsRightsOnlyHealScope{actor: windowsRightsOnlyHealByLifecycle})
	managed.NoteRightsOnlyHeal(managed.RightsOnlyHealed{Path: "after the pass"})
	saved := windowsRightsOnlyHealAuditFiles(dir)
	if len(saved) != 2 || len(*posted) != 0 {
		t.Fatalf("saved %v, posted %d; want two rows saved for the guardian and none sent by the healer", saved, len(*posted))
	}

	var log strings.Builder
	deliverWindowsRightsOnlyHealAudit(&log)
	if len(*posted) != 2 {
		t.Fatalf("delivered %d rows (log %q), want 2", len(*posted), log.String())
	}
	first := (*posted)[0]
	if first.Action != string(audit.ActionRightsOnlyHeal) || first.Target != dropIn || first.Severity != "HIGH" ||
		first.Actor != windowsRightsOnlyHealByLifecycle || first.Structured["removed"] != "S-1-5-32-545" ||
		!strings.Contains(first.Details, "administrator-only access list") {
		t.Fatalf("first row %+v", first)
	}
	if (*posted)[1].Target != dropIn+".second" {
		t.Fatalf("rows out of order: %q then %q", first.Target, (*posted)[1].Target)
	}
	if left := windowsRightsOnlyHealAuditFiles(dir); len(left) != 0 {
		t.Fatalf("rows left after delivery: %v", left)
	}
	if !audit.IsKnownAction(first.Action) {
		t.Fatalf("the gateway does not know the %q action", first.Action)
	}
}

// A gateway that is down keeps the rows, in order, until a later check after
// the backoff; a row the gateway refuses for good is dropped after
// windowsHolderAuditMaxRejects refusals; a row that is not a trusted
// rights-only heal row is removed unsent.
func TestGAP2388RightsOnlyHealAuditDelivery(t *testing.T) {
	t.Run("gateway down", func(t *testing.T) {
		dir, posted, failure := rightsOnlyHealAuditFixture(t)
		now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
		windowsHeldSwapNow = func() time.Time { return now }
		saveWindowsRightsOnlyHealAudit("hook-guardian", managed.RightsOnlyHealed{Path: "a", Label: "a"})
		*failure = errors.New("connection refused")
		var log strings.Builder
		deliverWindowsRightsOnlyHealAudit(&log)
		if len(windowsRightsOnlyHealAuditFiles(dir)) != 1 || !strings.Contains(log.String(), "kept and retried") {
			t.Fatalf("after a failed send: files %v, log %q", windowsRightsOnlyHealAuditFiles(dir), log.String())
		}
		*failure = nil
		deliverWindowsRightsOnlyHealAudit(&log)
		if len(*posted) != 0 {
			t.Fatal("sent again before the backoff ended")
		}
		now = now.Add(time.Hour)
		deliverWindowsRightsOnlyHealAudit(&log)
		if len(*posted) != 1 || len(windowsRightsOnlyHealAuditFiles(dir)) != 0 {
			t.Fatalf("after the backoff: posted %d, files %v", len(*posted), windowsRightsOnlyHealAuditFiles(dir))
		}
	})
	t.Run("refused for good", func(t *testing.T) {
		dir, posted, failure := rightsOnlyHealAuditFixture(t)
		saveWindowsRightsOnlyHealAudit("hook-guardian", managed.RightsOnlyHealed{Path: "a", Label: "a"})
		*failure = windowsHolderAuditRefusal{Status: 400}
		var log strings.Builder
		for i := 0; i < windowsHolderAuditMaxRejects; i++ {
			windowsRightsOnlyHealAuditNext = time.Time{}
			deliverWindowsRightsOnlyHealAudit(&log)
		}
		if len(windowsRightsOnlyHealAuditFiles(dir)) != 0 || len(*posted) != 0 || !strings.Contains(log.String(), "dropped") {
			t.Fatalf("files %v, posted %d, log %q; want the row dropped", windowsRightsOnlyHealAuditFiles(dir), len(*posted), log.String())
		}
	})
	t.Run("untrusted or foreign row", func(t *testing.T) {
		dir, posted, _ := rightsOnlyHealAuditFixture(t)
		foreign := filepath.Join(dir, windowsRightsOnlyHealAuditPrefix+"1"+windowsRightsOnlyHealAuditSuffix)
		if err := os.WriteFile(foreign, []byte(`{"action":"connector-hook-tampered","target":"x"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		temporary := filepath.Join(dir, windowsRightsOnlyHealAuditPrefix+"2"+windowsRightsOnlyHealAuditSuffix+".tmp-7")
		if err := os.WriteFile(temporary, []byte(`{}`), 0o600); err != nil {
			t.Fatal(err)
		}
		saveWindowsRightsOnlyHealAudit("hook-guardian", managed.RightsOnlyHealed{Path: "a", Label: "a"})
		windowsRightsOnlyHealAuditTrusted = func(path string) bool { return path != foreign }
		var log strings.Builder
		deliverWindowsRightsOnlyHealAudit(&log)
		if len(*posted) != 1 || (*posted)[0].Target != "a" {
			t.Fatalf("posted %+v, want only the trusted heal row", *posted)
		}
		if _, err := os.Stat(foreign); !os.IsNotExist(err) || !strings.Contains(log.String(), "cannot send") {
			t.Fatalf("the untrusted row was not removed (%v, log %q)", err, log.String())
		}
		if _, err := os.Stat(temporary); err != nil {
			t.Fatalf("a writer's temporary file is not a row: %v", err)
		}
	})
	t.Run("valid row in an untrusted file", func(t *testing.T) {
		// The trust check is the only refusal here: the row is a well-formed
		// rights-only heal row, so only the file's access list keeps it out.
		dir, posted, _ := rightsOnlyHealAuditFixture(t)
		saveWindowsRightsOnlyHealAudit("hook-guardian", managed.RightsOnlyHealed{Path: "forged", Label: "forged"})
		saved := windowsRightsOnlyHealAuditFiles(dir)
		if len(saved) != 1 {
			t.Fatalf("saved %v, want one row", saved)
		}
		untrusted := filepath.Join(dir, saved[0])
		if event, err := readWindowsRightsOnlyHealAudit(untrusted); err != nil || event.Target != "forged" {
			t.Fatalf("the fixture row is not a valid rights-only heal row: %+v %v", event, err)
		}
		windowsRightsOnlyHealAuditTrusted = func(path string) bool { return path != untrusted }
		var log strings.Builder
		deliverWindowsRightsOnlyHealAudit(&log)
		if len(*posted) != 0 {
			t.Fatalf("posted %+v from a file another account can change", *posted)
		}
		if _, err := os.Stat(untrusted); !os.IsNotExist(err) || !strings.Contains(log.String(), "other than the administrators") {
			t.Fatalf("the untrusted row was not removed with its reason (%v, log %q)", err, log.String())
		}
	})
	t.Run("bounded", func(t *testing.T) {
		dir, _, _ := rightsOnlyHealAuditFixture(t)
		for i := 0; i < windowsRightsOnlyHealAuditMaxFiles+3; i++ {
			saveWindowsRightsOnlyHealAudit("hook-guardian", managed.RightsOnlyHealed{Path: "a", Label: "a"})
		}
		if n := len(windowsRightsOnlyHealAuditFiles(dir)); n != windowsRightsOnlyHealAuditMaxFiles {
			t.Fatalf("%d rows kept, want %d", n, windowsRightsOnlyHealAuditMaxFiles)
		}
	})
}

// rel-1-0-10 GAP-2593: the real writer's row is trusted by the real check and sent; the same valid
// row in a file whose access list also lets BUILTIN\Users change it is
// refused by the real check and removed unsent.
func TestGAP2593RightsOnlyHealAuditRefusesAUserWritableRow(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("needs an elevated token (the real writer sets an Administrators owner)")
	}
	dir, posted, _ := rightsOnlyHealAuditFixture(t)
	windowsRightsOnlyHealAuditWrite = writeWindowsBundleAdminFile
	windowsRightsOnlyHealAuditTrusted = managed.WindowsAdminOnlyRecord

	saveWindowsRightsOnlyHealAudit("hook-guardian", managed.RightsOnlyHealed{Path: "loosened", Label: "loosened"})
	saved := windowsRightsOnlyHealAuditFiles(dir)
	if len(saved) != 1 {
		t.Fatalf("saved %v, want one row", saved)
	}
	loosened := filepath.Join(dir, saved[0])
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1301bf;;;BU)")
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(loosened, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
	time.Sleep(2 * time.Millisecond)
	saveWindowsRightsOnlyHealAudit("hook-guardian", managed.RightsOnlyHealed{Path: "kept", Label: "kept"})
	if n := len(windowsRightsOnlyHealAuditFiles(dir)); n != 2 {
		t.Fatalf("%d rows saved, want 2", n)
	}

	var log strings.Builder
	deliverWindowsRightsOnlyHealAudit(&log)
	if len(*posted) != 1 || (*posted)[0].Target != "kept" {
		t.Fatalf("posted %+v (log %q), want only the administrator-only row", *posted, log.String())
	}
	if _, err := os.Stat(loosened); !os.IsNotExist(err) || !strings.Contains(log.String(), "other than the administrators") {
		t.Fatalf("the Users-writable row was not removed with its reason (%v, log %q)", err, log.String())
	}
	if left := windowsRightsOnlyHealAuditFiles(dir); len(left) != 0 {
		t.Fatalf("rows left: %v", left)
	}
}
