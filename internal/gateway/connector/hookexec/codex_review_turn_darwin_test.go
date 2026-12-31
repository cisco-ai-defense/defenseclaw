// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookexec

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCodexReviewTurnHasOneConcurrentOwner(t *testing.T) {
	home := t.TempDir()
	request := CodexNativeReviewRequest{SessionID: "session", TurnID: "turn"}
	const callers = 8
	type result struct {
		turn *codexReviewTurn
		err  error
	}
	start := make(chan struct{})
	results := make(chan result, callers)
	for range callers {
		go func() {
			<-start
			turn, err := acquireCodexReviewTurn(home, request)
			results <- result{turn, err}
		}()
	}
	close(start)
	var owner *codexReviewTurn
	for range callers {
		got := <-results
		if got.err != nil {
			t.Errorf("acquire: %v", got.err)
			continue
		}
		defer got.turn.close()
		if !got.turn.stopped {
			if owner != nil {
				t.Error("multiple hooks reserved the same turn")
			}
			owner = got.turn
		}
	}
	if owner == nil {
		t.Fatal("no hook reserved the turn")
	}
	owner.close()
	entries, err := os.ReadDir(filepath.Join(home, codexReviewTurnsDirectory))
	if err != nil || len(entries) != 0 {
		t.Fatalf("normal release left turn state: %v, %v", entries, err)
	}
	turn, err := acquireCodexReviewTurn(home, request)
	if err != nil || turn.stopped {
		t.Fatalf("normal release stopped a sequential call: %v", err)
	}
	turn.close()
}

func TestCodexReviewTurnStopAndUncertainExitRetainReservation(t *testing.T) {
	for _, action := range []string{"stop", "abrupt exit"} {
		t.Run(action, func(t *testing.T) {
			home := t.TempDir()
			request := CodexNativeReviewRequest{SessionID: "session", TurnID: "turn", ToolUseID: "previous-call"}
			turn, err := acquireCodexReviewTurn(home, request)
			if err != nil || turn.stopped {
				t.Fatalf("initial reservation: %v", err)
			}
			if action == "stop" {
				if err := turn.stop(); err != nil {
					t.Fatal(err)
				}
				turn.close()
			} else {
				// Process death releases descriptors without running close.
				for _, fd := range []*os.File{turn.reservation, turn.directory, turn.home} {
					if err := fd.Close(); err != nil {
						t.Fatal(err)
					}
				}
			}
			request.ToolUseID = "later-call"
			later, err := acquireCodexReviewTurn(home, request)
			if err != nil || !later.stopped {
				t.Fatalf("a new call in a stopped or uncertain turn was accepted: %v", err)
			}
			later.close()
			for _, next := range []CodexNativeReviewRequest{
				{SessionID: "session", TurnID: "later-turn"},
				{SessionID: "other-session", TurnID: "turn"},
			} {
				separate, err := acquireCodexReviewTurn(home, next)
				if err != nil || separate.stopped {
					t.Fatalf("independent session or turn was blocked: %v", err)
				}
				separate.close()
			}
		})
	}
}

func TestCodexReviewTurnDoesNotFollowOrRemoveReplacedNames(t *testing.T) {
	request := CodexNativeReviewRequest{SessionID: "session", TurnID: "turn"}
	t.Run("redirected directory", func(t *testing.T) {
		home, outside := t.TempDir(), t.TempDir()
		if err := os.Symlink(outside, filepath.Join(home, codexReviewTurnsDirectory)); err != nil {
			t.Fatal(err)
		}
		if _, err := acquireCodexReviewTurn(home, request); err == nil {
			t.Fatal("the turn directory symlink was followed")
		}
		entries, err := os.ReadDir(outside)
		if err != nil || len(entries) != 0 {
			t.Fatalf("unexpected write outside the configured data directory: %v, %v", entries, err)
		}
	})
	t.Run("replaced reservation", func(t *testing.T) {
		home := t.TempDir()
		turn, err := acquireCodexReviewTurn(home, request)
		if err != nil || turn.stopped {
			t.Fatalf("initial reservation: %v", err)
		}
		defer turn.close()
		path := filepath.Join(home, codexReviewTurnsDirectory, turn.name)
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("other file"), 0o600); err != nil {
			t.Fatal(err)
		}
		turn.close()
		contents, err := os.ReadFile(path)
		if err != nil || string(contents) != "other file" {
			t.Fatalf("the replacement did not survive cleanup: %q, %v", contents, err)
		}
	})
}
