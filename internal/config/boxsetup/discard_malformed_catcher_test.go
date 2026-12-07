// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package boxsetup

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/safefile"
)

func TestBoxDiscardArchivesMalformedJournalAfterLaterConfigEdit(t *testing.T) {
	in := setupInput(t, true)
	later := []byte(sourceV9 + "# later owner edit\n")
	if err := os.WriteFile(in.ConfigPath, later, 0o640); err != nil {
		t.Fatal(err)
	}
	sandboxDir := filepath.Join(in.DataDir, "sandbox")
	journalPath := filepath.Join(sandboxDir, journalName)
	malformed := []byte("not a recovery journal\n")
	if err := os.WriteFile(journalPath, malformed, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := safefile.ProtectFile(journalPath); err != nil {
		t.Fatal(err)
	}
	if recovered, err := Recover(context.Background(), in); err == nil || recovered ||
		!strings.Contains(err.Error(), "unreadable recovery journal") {
		t.Fatalf("malformed journal was recovered: recovered=%t err=%v", recovered, err)
	}
	// The return type changed from bool to the archive path. Assert the disk
	// effect so this same catcher can run at the real pre-fix commit.
	var reportedArchive string
	switch discard := any(DiscardRecovery).(type) {
	case func(context.Context, Input) (bool, error):
		if _, err := discard(context.Background(), in); err != nil {
			t.Fatal(err)
		}
	case func(context.Context, Input) (string, error):
		var err error
		reportedArchive, err = discard(context.Background(), in)
		if err != nil {
			t.Fatal(err)
		}
	default:
		t.Fatal("unexpected discard signature")
	}
	if got, err := os.ReadFile(in.ConfigPath); err != nil || !bytes.Equal(got, later) {
		t.Fatalf("discard changed the later config: %v", err)
	}
	archived, err := filepath.Glob(filepath.Join(sandboxDir, ".box-setup-recovery.discarded.*.json"))
	if err != nil || len(archived) != 1 {
		t.Fatalf("discard did not keep exactly one private journal archive: count=%d err=%v", len(archived), err)
	}
	if reportedArchive != "" && reportedArchive != archived[0] {
		t.Fatalf("discard reported a different archive: %q", reportedArchive)
	}
	if got, err := os.ReadFile(archived[0]); err != nil || !bytes.Equal(got, malformed) {
		t.Fatalf("discard changed the malformed journal archive: %v", err)
	}
	if _, err := os.Lstat(journalPath); !os.IsNotExist(err) {
		t.Fatalf("discard left the active journal: %v", err)
	}
}
