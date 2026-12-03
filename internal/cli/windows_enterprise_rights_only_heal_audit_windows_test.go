//go:build windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"errors"
	"fmt"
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
	prevAuditNow := windowsRightsOnlyHealAuditNow
	t.Cleanup(func() {
		windowsRightsOnlyHealAuditDir, windowsRightsOnlyHealAuditWrite = prevDir, prevWrite
		windowsRightsOnlyHealAuditTrusted, windowsRightsOnlyHealAuditPost = prevTrusted, prevPost
		windowsHeldSwapNow = prevNow
		windowsRightsOnlyHealAuditNow = prevAuditNow
		windowsRightsOnlyHealAuditFails, windowsRightsOnlyHealAuditNext, windowsRightsOnlyHealAuditLastErr = 0, time.Time{}, ""
		windowsRightsOnlyHealAuditRejects = map[string]int{}
		windowsRightsOnlyHealAuditCompleted = map[string]struct{}{}
	})
	windowsRightsOnlyHealAuditFails, windowsRightsOnlyHealAuditNext, windowsRightsOnlyHealAuditLastErr = 0, time.Time{}, ""
	windowsRightsOnlyHealAuditRejects = map[string]int{}
	windowsRightsOnlyHealAuditCompleted = map[string]struct{}{}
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
		malformed := filepath.Join(dir, windowsRightsOnlyHealAuditPrefix+"3"+windowsRightsOnlyHealAuditSuffix)
		if err := os.WriteFile(malformed, []byte(`{"action":"rights-only-heal",`), 0o600); err != nil {
			t.Fatal(err)
		}
		temporary := filepath.Join(dir, windowsRightsOnlyHealAuditPrefix+"2"+windowsRightsOnlyHealAuditSuffix+".tmp-7")
		if err := os.WriteFile(temporary, []byte(`{}`), 0o600); err != nil {
			t.Fatal(err)
		}
		saveWindowsRightsOnlyHealAudit("hook-guardian", managed.RightsOnlyHealed{Path: "a", Label: "a"})
		var log strings.Builder
		deliverWindowsRightsOnlyHealAudit(&log)
		if len(*posted) != 1 || (*posted)[0].Target != "a" {
			t.Fatalf("posted %+v, want only the trusted heal row", *posted)
		}
		if _, err := os.Stat(foreign); !os.IsNotExist(err) || !strings.Contains(log.String(), "holds a") {
			t.Fatalf("the trusted foreign-action row was not removed with its reason (%v, log %q)", err, log.String())
		}
		if _, err := os.Stat(malformed); !os.IsNotExist(err) || !strings.Contains(log.String(), "not an audit row") {
			t.Fatalf("the malformed row was not removed with its reason (%v, log %q)", err, log.String())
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

// holdWindowsRightsOnlyHealAuditRow opens path the way a scanner or backup
// tool can: with no sharing (a later open fails with a sharing violation) or
// with a byte-range lock on the whole file (a later read fails with a lock
// violation). release closes the handle.
func holdWindowsRightsOnlyHealAuditRow(t *testing.T, path string, lock bool) (release func()) {
	t.Helper()
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	share := uint32(0)
	if lock {
		share = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE
	}
	handle, err := windows.CreateFile(name, windows.GENERIC_READ, share, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatalf("hold %s: %v", path, err)
	}
	if lock {
		var overlapped windows.Overlapped
		if err := windows.LockFileEx(handle, windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, ^uint32(0), ^uint32(0), &overlapped); err != nil {
			_ = windows.CloseHandle(handle)
			t.Fatalf("lock %s: %v", path, err)
		}
	}
	released := false
	release = func() {
		if !released {
			released = true
			_ = windows.CloseHandle(handle)
		}
	}
	t.Cleanup(release)
	return release
}

// rel-1-0-10 GAP-2594: a row another process holds (a sharing or a lock
// violation on the read) is kept and sent at the first try after the
// backoff once it is released; the rows after it are still sent at once.
// With the real writer and the real trust check (elevated) the held row is
// still judged trusted, so it is never removed for being held.
func TestGAP2594HeldRightsOnlyHealAuditRowIsKept(t *testing.T) {
	for _, tc := range []struct {
		name string
		lock bool
		real bool
	}{
		{"sharing violation", false, false},
		{"lock violation", true, false},
		{"sharing violation real check", false, true},
		{"lock violation real check", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.real && !windows.GetCurrentProcessToken().IsElevated() {
				t.Skip("needs an elevated token (the real writer sets an Administrators owner)")
			}
			dir, posted, _ := rightsOnlyHealAuditFixture(t)
			if tc.real {
				windowsRightsOnlyHealAuditWrite = writeWindowsBundleAdminFile
				windowsRightsOnlyHealAuditTrusted = managed.WindowsAdminOnlyRecord
			}
			now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
			windowsHeldSwapNow = func() time.Time { return now }
			saveWindowsRightsOnlyHealAudit("hook-guardian", managed.RightsOnlyHealed{Path: "held", Label: "held"})
			saveWindowsRightsOnlyHealAudit("hook-guardian", managed.RightsOnlyHealed{Path: "after", Label: "after"})
			saved := windowsRightsOnlyHealAuditFiles(dir)
			if len(saved) != 2 {
				t.Fatalf("saved %v, want two rows", saved)
			}
			held := filepath.Join(dir, saved[0])
			release := holdWindowsRightsOnlyHealAuditRow(t, held, tc.lock)

			var log strings.Builder
			deliverWindowsRightsOnlyHealAudit(&log)
			if len(*posted) != 1 || (*posted)[0].Target != "after" {
				t.Fatalf("posted %+v (log %q), want only the row after the held one", *posted, log.String())
			}
			if left := windowsRightsOnlyHealAuditFiles(dir); len(left) != 1 || left[0] != saved[0] {
				t.Fatalf("rows left %v (log %q), want the held row kept", left, log.String())
			}
			if strings.Contains(log.String(), "removed") || !strings.Contains(log.String(), "kept and retried") {
				t.Fatalf("log %q, want the held row named as kept", log.String())
			}

			release()
			deliverWindowsRightsOnlyHealAudit(&log)
			if len(*posted) != 1 {
				t.Fatal("tried again before the backoff ended")
			}
			now = now.Add(time.Hour)
			deliverWindowsRightsOnlyHealAudit(&log)
			if len(*posted) != 2 || (*posted)[1].Target != "held" || len(windowsRightsOnlyHealAuditFiles(dir)) != 0 {
				t.Fatalf("after release and backoff: posted %+v, rows %v", *posted, windowsRightsOnlyHealAuditFiles(dir))
			}
		})
	}
}

func TestGAP2694RightsOnlyHealAuditRowsKeepDistinctNames(t *testing.T) {
	t.Run("tight saves", func(t *testing.T) {
		dir, _, _ := rightsOnlyHealAuditFixture(t)
		windowsRightsOnlyHealAuditNow = func() time.Time { return time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC) }
		for i := 0; i < 100; i++ {
			saveWindowsRightsOnlyHealAudit("hook-guardian", managed.RightsOnlyHealed{Path: fmt.Sprintf("heal-%d", i)})
		}
		if got := len(windowsRightsOnlyHealAuditFiles(dir)); got != 100 {
			t.Fatalf("%d rows saved, want 100", got)
		}
	})
	t.Run("one heal pass", func(t *testing.T) {
		dir, _, _ := rightsOnlyHealAuditFixture(t)
		windowsRightsOnlyHealAuditNow = func() time.Time { return time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC) }
		managed.MarkStandaloneLifecycleProcess()
		t.Cleanup(managed.UnmarkStandaloneLifecycleProcess)
		claude, codex, config := windowsRightsOnlyHealClaude, windowsRightsOnlyHealCodex, windowsRightsOnlyHealConfig
		t.Cleanup(func() {
			windowsRightsOnlyHealClaude, windowsRightsOnlyHealCodex, windowsRightsOnlyHealConfig = claude, codex, config
		})
		windowsRightsOnlyHealClaude = func() (bool, error) {
			for i := 0; i < 90; i++ {
				managed.NoteRightsOnlyHeal(managed.RightsOnlyHealed{Path: fmt.Sprintf("heal-%d", i)})
			}
			return true, nil
		}
		windowsRightsOnlyHealCodex = func(string) (bool, error) { return false, nil }
		windowsRightsOnlyHealConfig = func(string, func() managedConfigOwnership) (bool, error) { return false, nil }
		healWindowsStandaloneRightsOnlyDrift(windowsRightsOnlyHealScope{actor: windowsRightsOnlyHealByLifecycle})
		if got := len(windowsRightsOnlyHealAuditFiles(dir)); got != 90 {
			t.Fatalf("%d rows saved for 90 heals", got)
		}
	})
}

func TestGAP2695RightsOnlyHealAuditDeleteFailure(t *testing.T) {
	for _, invalid := range []bool{false, true} {
		name := "sent"
		if invalid {
			name = "invalid"
		}
		t.Run(name, func(t *testing.T) {
			dir, posted, _ := rightsOnlyHealAuditFixture(t)
			saveWindowsRightsOnlyHealAudit("hook-guardian", managed.RightsOnlyHealed{Path: "held"})
			row := filepath.Join(dir, windowsRightsOnlyHealAuditFiles(dir)[0])
			if invalid {
				if err := os.WriteFile(row, []byte(`{"action":"other"}`), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			release := holdWindowsRightsOnlyHealAuditWithoutDelete(t, row)
			var log strings.Builder
			for i := 0; i < 3; i++ {
				windowsRightsOnlyHealAuditNext = time.Time{}
				deliverWindowsRightsOnlyHealAudit(&log)
			}
			if _, err := os.Stat(row); err != nil {
				t.Fatalf("held row disappeared: %v", err)
			}
			if invalid {
				if len(*posted) != 0 || strings.Contains(log.String(), "removed the rights-only") || !strings.Contains(log.String(), "kept and retried") {
					t.Fatalf("invalid row: posts %d, log %q", len(*posted), log.String())
				}
			} else if len(*posted) != 1 {
				t.Fatalf("sent row posted %d times, want once (log %q)", len(*posted), log.String())
			}
			release()
			windowsRightsOnlyHealAuditNext = time.Time{}
			deliverWindowsRightsOnlyHealAudit(&log)
			if _, err := os.Stat(row); !os.IsNotExist(err) {
				t.Fatalf("row not removed after release: %v", err)
			}
			if !invalid && len(*posted) != 1 {
				t.Fatalf("row posted %d times after release", len(*posted))
			}
			if len(windowsRightsOnlyHealAuditCompleted) != 0 {
				t.Fatalf("completed names retained after deletion: %v", windowsRightsOnlyHealAuditCompleted)
			}
		})
	}
	t.Run("refused while held", func(t *testing.T) {
		dir, _, _ := rightsOnlyHealAuditFixture(t)
		saveWindowsRightsOnlyHealAudit("hook-guardian", managed.RightsOnlyHealed{Path: "refused"})
		row := filepath.Join(dir, windowsRightsOnlyHealAuditFiles(dir)[0])
		release := holdWindowsRightsOnlyHealAuditWithoutDelete(t, row)
		attempts := 0
		windowsRightsOnlyHealAuditPost = func(audit.Event) error {
			attempts++
			return windowsHolderAuditRefusal{Status: 400}
		}
		var log strings.Builder
		for i := 0; i < windowsHolderAuditMaxRejects+2; i++ {
			windowsRightsOnlyHealAuditNext = time.Time{}
			deliverWindowsRightsOnlyHealAudit(&log)
		}
		if attempts != windowsHolderAuditMaxRejects || strings.Contains(log.String(), "dropped") || !strings.Contains(log.String(), "kept and retried") {
			t.Fatalf("refused row: %d posts, log %q", attempts, log.String())
		}
		release()
		windowsRightsOnlyHealAuditNext = time.Time{}
		deliverWindowsRightsOnlyHealAudit(&log)
		if attempts != windowsHolderAuditMaxRejects || len(windowsRightsOnlyHealAuditFiles(dir)) != 0 || len(windowsRightsOnlyHealAuditCompleted) != 0 {
			t.Fatalf("refused row after release: %d posts, files %v, completed %v", attempts, windowsRightsOnlyHealAuditFiles(dir), windowsRightsOnlyHealAuditCompleted)
		}
	})
	t.Run("externally removed", func(t *testing.T) {
		dir, posted, _ := rightsOnlyHealAuditFixture(t)
		saveWindowsRightsOnlyHealAudit("hook-guardian", managed.RightsOnlyHealed{Path: "gone"})
		row := filepath.Join(dir, windowsRightsOnlyHealAuditFiles(dir)[0])
		release := holdWindowsRightsOnlyHealAuditWithoutDelete(t, row)
		var log strings.Builder
		deliverWindowsRightsOnlyHealAudit(&log)
		release()
		if err := os.Remove(row); err != nil {
			t.Fatal(err)
		}
		windowsRightsOnlyHealAuditNext = time.Time{}
		deliverWindowsRightsOnlyHealAudit(&log)
		if len(*posted) != 1 || len(windowsRightsOnlyHealAuditCompleted) != 0 {
			t.Fatalf("externally removed row: %d posts, completed %v", len(*posted), windowsRightsOnlyHealAuditCompleted)
		}
	})
}

func holdWindowsRightsOnlyHealAuditWithoutDelete(t *testing.T, path string) func() {
	t.Helper()
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	handle, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatal(err)
	}
	released := false
	release := func() {
		if !released {
			released = true
			_ = windows.CloseHandle(handle)
		}
	}
	t.Cleanup(release)
	return release
}

func TestGAP2696RightsOnlyHealAuditRefusals(t *testing.T) {
	t.Run("oversize", func(t *testing.T) {
		dir, posted, _ := rightsOnlyHealAuditFixture(t)
		path := filepath.Join(dir, windowsRightsOnlyHealAuditPrefix+"oversize"+windowsRightsOnlyHealAuditSuffix)
		if err := os.WriteFile(path, []byte(strings.Repeat("x", windowsRightsOnlyHealAuditMaxBytes+1)), 0o600); err != nil {
			t.Fatal(err)
		}
		var log strings.Builder
		deliverWindowsRightsOnlyHealAudit(&log)
		if len(*posted) != 0 || !strings.Contains(log.String(), "larger than") {
			t.Fatalf("oversize row: posts %d, log %q", len(*posted), log.String())
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("oversize row kept: %v", err)
		}
	})
	t.Run("vanished", func(t *testing.T) {
		dir, posted, _ := rightsOnlyHealAuditFixture(t)
		path := filepath.Join(dir, windowsRightsOnlyHealAuditPrefix+"vanished"+windowsRightsOnlyHealAuditSuffix)
		windowsRightsOnlyHealAuditTrusted = func(string) bool { return false }
		_, err := readWindowsRightsOnlyHealAudit(path)
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("vanished row reported as %v", err)
		}
		if err := os.WriteFile(path, []byte(`{"action":"rights-only-heal"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		windowsRightsOnlyHealAuditTrusted = func(p string) bool { _ = os.Remove(p); return true }
		var log strings.Builder
		deliverWindowsRightsOnlyHealAudit(&log)
		if len(*posted) != 0 || strings.Contains(log.String(), "other than the administrators") || strings.Contains(log.String(), "kept and retried") {
			t.Fatalf("vanished row: posts %d, log %q", len(*posted), log.String())
		}
	})
	t.Run("vanished during trust check", func(t *testing.T) {
		dir, _, _ := rightsOnlyHealAuditFixture(t)
		path := filepath.Join(dir, windowsRightsOnlyHealAuditPrefix+"vanished-during-trust"+windowsRightsOnlyHealAuditSuffix)
		if err := os.WriteFile(path, []byte(`{"action":"rights-only-heal"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		windowsRightsOnlyHealAuditTrusted = func(p string) bool { _ = os.Remove(p); return false }
		_, err := readWindowsRightsOnlyHealAudit(path)
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("row that vanished during the trust check reported as %v", err)
		}
	})
}
